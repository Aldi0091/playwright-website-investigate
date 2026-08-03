from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from playwright.async_api import async_playwright

SENSITIVE_HEADER = re.compile(r"^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token)$", re.I)
SENSITIVE_KEY = re.compile(r"(password|secret|token|authorization|api[_-]?key|session|credit|card|cvv|ssn|email|phone)", re.I)
SENSITIVE_QUERY = re.compile(r"^(token|access_token|auth|authorization|api[_-]?key|key|secret|password|signature|code|session)$", re.I)
TEXT_CONTENT = re.compile(r"^(text/|application/(json|.+\+json|javascript|xml|graphql|x-www-form-urlencoded))", re.I)
DANGEROUS_TEXT = re.compile(r"\b(delete|remove|purchase|buy now|pay|checkout|place order|submit order|logout|cancel subscription|confirm)\b", re.I)


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def redact_url(value: str) -> str:
    try:
        parsed = urlparse(value)
        query = [(k, "[REDACTED]" if SENSITIVE_QUERY.search(k) else v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
        return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))
    except Exception:
        return value


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k: "[REDACTED]" if SENSITIVE_HEADER.search(k) else v for k, v in headers.items()}


def redact(value: Any, key: str = "") -> Any:
    if SENSITIVE_KEY.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def parse_body(text: str | None) -> Any:
    if not text:
        return None
    try:
        return redact(json.loads(text))
    except Exception:
        return text


class Investigator:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.out = args.output
        self.requests: list[dict[str, Any]] = []
        self.responses: list[dict[str, Any]] = []
        self.failed: list[dict[str, Any]] = []
        self.console: list[dict[str, Any]] = []
        self.page_errors: list[dict[str, Any]] = []
        self.websockets: list[dict[str, Any]] = []
        self.interactions: list[dict[str, Any]] = []
        self.request_ids: dict[int, str] = {}
        self.started_at = now()
        self.page_data: dict[str, Any] = {}
        self.storage: dict[str, Any] = {}
        self.performance: dict[str, Any] = {}
        self.fatal_error: str | None = None

    async def run(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=self.args.headless)
            options: dict[str, Any] = {
                "viewport": {"width": self.args.width, "height": self.args.height},
                "record_har_path": str(self.out / "network.har.zip"),
                "record_har_mode": "full",
                "record_har_content": "attach",
            }
            if not self.args.no_video:
                (self.out / "video").mkdir(exist_ok=True)
                options["record_video_dir"] = str(self.out / "video")
                options["record_video_size"] = {"width": self.args.width, "height": self.args.height}
            context = await browser.new_context(**options)
            await context.tracing.start(screenshots=True, snapshots=True, sources=True)
            page = await context.new_page()
            cdp = await context.new_cdp_session(page)
            await cdp.send("Performance.enable")
            self.attach(page)
            try:
                await page.goto(self.args.url, wait_until="domcontentloaded", timeout=self.args.timeout_ms)
                await page.wait_for_timeout(self.args.settle_ms)
                await self.scroll(page)
                if self.args.auto_explore:
                    await self.auto_explore(page)
                if not self.args.no_manual and not self.args.headless:
                    print("\nCapture is active. Interact with the browser, then press Enter here to finish.\n")
                    await asyncio.get_running_loop().run_in_executor(None, sys.stdin.readline)
                await page.wait_for_timeout(1000)
                await self.collect(page, context, cdp)
                await page.screenshot(path=str(self.out / "full-page.png"), full_page=True)
            except Exception as exc:
                self.fatal_error = f"{type(exc).__name__}: {exc}"
            finally:
                await context.tracing.stop(path=str(self.out / "trace.zip"))
                await context.close()
                await browser.close()
                self.write_report()

    def attach(self, page: Any) -> None:
        page.on("request", self.on_request)
        page.on("response", self.on_response)
        page.on("requestfailed", self.on_failed)
        page.on("console", self.on_console)
        page.on("pageerror", lambda e: self.page_errors.append({"timestamp": now(), "message": str(e)}))
        page.on("websocket", self.on_websocket)
        page.on("dialog", lambda d: asyncio.create_task(self.dismiss_dialog(d)))

    def on_request(self, request: Any) -> None:
        rid = f"r{len(self.requests) + 1}"
        self.request_ids[id(request)] = rid
        self.requests.append({
            "id": rid,
            "timestamp": now(),
            "url": redact_url(request.url),
            "method": request.method,
            "resource_type": request.resource_type,
            "navigation": request.is_navigation_request(),
            "headers": redact_headers(request.headers),
            "post_data": parse_body(request.post_data),
            "redirected_from": redact_url(request.redirected_from.url) if request.redirected_from else None,
            "timing": request.timing,
        })

    async def on_response(self, response: Any) -> None:
        request = response.request
        try:
            headers = await response.all_headers()
        except Exception:
            headers = response.headers
        content_type = headers.get("content-type", "")
        body = None
        body_meta: dict[str, Any] = {}
        if not self.args.no_bodies and TEXT_CONTENT.search(content_type):
            try:
                raw = await response.body()
                body_meta = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                if len(raw) <= self.args.max_body_bytes:
                    body = parse_body(raw.decode("utf-8", errors="replace"))
                else:
                    body_meta["omitted"] = "body exceeded limit"
            except Exception as exc:
                body_meta["error"] = str(exc)
        try:
            sizes = await request.sizes()
        except Exception:
            sizes = None
        try:
            security = await response.security_details()
        except Exception:
            security = None
        self.responses.append({
            "request_id": self.request_ids.get(id(request)),
            "timestamp": now(),
            "url": redact_url(response.url),
            "status": response.status,
            "status_text": response.status_text,
            "ok": response.ok,
            "from_service_worker": response.from_service_worker,
            "headers": redact_headers(headers),
            "content_type": content_type,
            "body": body,
            "body_meta": body_meta,
            "sizes": sizes,
            "security_details": security,
        })

    def on_failed(self, request: Any) -> None:
        self.failed.append({
            "request_id": self.request_ids.get(id(request)),
            "timestamp": now(),
            "url": redact_url(request.url),
            "method": request.method,
            "resource_type": request.resource_type,
            "failure": request.failure,
        })

    async def on_console(self, message: Any) -> None:
        values = []
        for handle in message.args:
            try:
                values.append(redact(await handle.json_value()))
            except Exception:
                values.append("[UNSERIALIZABLE]")
        self.console.append({"timestamp": now(), "type": message.type, "text": message.text, "location": message.location, "args": values})

    async def dismiss_dialog(self, dialog: Any) -> None:
        self.interactions.append({"timestamp": now(), "type": "dialog", "message": dialog.message})
        await dialog.dismiss()

    def on_websocket(self, socket: Any) -> None:
        record = {"url": redact_url(socket.url), "opened_at": now(), "closed_at": None, "sent": [], "received": [], "errors": []}
        self.websockets.append(record)
        socket.on("framesent", lambda e: record["sent"].append(self.ws_frame(e.payload)))
        socket.on("framereceived", lambda e: record["received"].append(self.ws_frame(e.payload)))
        socket.on("socketerror", lambda e: record["errors"].append({"timestamp": now(), "error": str(e)}))
        socket.on("close", lambda: record.update({"closed_at": now()}))

    @staticmethod
    def ws_frame(payload: Any) -> dict[str, Any]:
        if isinstance(payload, bytes):
            value: Any = {"binary_bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
        else:
            value = parse_body(str(payload))
        return {"timestamp": now(), "payload": value}

    async def scroll(self, page: Any) -> None:
        await page.evaluate("""
        async () => {
          const delay = ms => new Promise(r => setTimeout(r, ms));
          const max = document.documentElement.scrollHeight;
          for (let y = 0; y < max; y += Math.max(500, innerHeight * .8)) { scrollTo(0, y); await delay(250); }
          scrollTo(0, 0);
        }
        """)

    async def auto_explore(self, page: Any) -> None:
        items = page.locator("button:visible,[role=button]:visible,summary:visible,input[type=checkbox]:visible,input[type=radio]:visible")
        for index in range(min(await items.count(), self.args.max_actions)):
            item = items.nth(index)
            try:
                text = ((await item.inner_text(timeout=800)) or await item.get_attribute("aria-label") or "").strip()[:200]
                if DANGEROUS_TEXT.search(text):
                    continue
                before = page.url
                await item.click(timeout=1200)
                await page.wait_for_timeout(350)
                self.interactions.append({"timestamp": now(), "type": "auto_click", "label": text, "url_before": redact_url(before), "url_after": redact_url(page.url)})
                if page.url != before:
                    await page.go_back(wait_until="domcontentloaded")
            except Exception:
                continue

    async def collect(self, page: Any, context: Any, cdp: Any) -> None:
        self.page_data = redact(await page.evaluate("""
        () => {
          const visible = el => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
          return {
            final_url: location.href,
            title: document.title,
            html_language: document.documentElement.lang || null,
            canonical: document.querySelector('link[rel=canonical]')?.href || null,
            links: [...document.links].map(x => ({text:x.innerText.trim().slice(0,200),href:x.href,visible:visible(x)})),
            forms: [...document.forms].map(f => ({action:f.action,method:f.method,fields:[...f.elements].map(x => ({tag:x.tagName,type:x.type||null,name:x.name||null,id:x.id||null,required:!!x.required,autocomplete:x.autocomplete||null,visible:visible(x)}))})),
            buttons: [...document.querySelectorAll('button,[role=button]')].map(x => ({text:x.innerText.trim().slice(0,200),aria_label:x.getAttribute('aria-label'),disabled:!!x.disabled,visible:visible(x)})),
            scripts: [...document.scripts].map(x => ({src:x.src||null,type:x.type||null,async:x.async,defer:x.defer})),
            stylesheets: [...document.querySelectorAll('link[rel=stylesheet]')].map(x => x.href),
            images: [...document.images].map(x => ({src:x.currentSrc||x.src,alt:x.alt,width:x.naturalWidth,height:x.naturalHeight,loading:x.loading})),
            iframes: [...document.querySelectorAll('iframe')].map(x => ({src:x.src,title:x.title,loading:x.loading})),
            accessibility_hints: {
              images_without_alt:[...document.images].filter(x=>!x.hasAttribute('alt')).length,
              inputs_without_label:[...document.querySelectorAll('input,select,textarea')].filter(x=>!x.labels?.length&&!x.getAttribute('aria-label')).length,
              duplicate_ids:Object.entries([...document.querySelectorAll('[id]')].reduce((a,e)=>(a[e.id]=(a[e.id]||0)+1,a),{})).filter(([,n])=>n>1)
            },
            service_worker_controlled: !!navigator.serviceWorker?.controller,
            user_agent: navigator.userAgent
          };
        }
        """))
        browser_storage = await page.evaluate("() => ({local_storage:{...localStorage},session_storage:{...sessionStorage}})")
        cookies = await context.cookies()
        self.storage = {**redact(browser_storage), "cookies": [{**c, "value": "[REDACTED]"} for c in cookies]}
        browser_perf = await page.evaluate("""
        () => {
          const nav=performance.getEntriesByType('navigation')[0];
          const resources=performance.getEntriesByType('resource');
          return {navigation:nav?nav.toJSON():null,paints:Object.fromEntries(performance.getEntriesByType('paint').map(x=>[x.name,x.startTime])),resource_count:resources.length,transfer_size:resources.reduce((n,r)=>n+(r.transferSize||0),0),decoded_body_size:resources.reduce((n,r)=>n+(r.decodedBodySize||0),0),largest_resources:resources.map(r=>({name:r.name,initiatorType:r.initiatorType,duration:r.duration,transferSize:r.transferSize})).sort((a,b)=>b.transferSize-a.transferSize).slice(0,30),long_tasks:performance.getEntriesByType('longtask').map(x=>({startTime:x.startTime,duration:x.duration}))};
        }
        """)
        try:
            raw = await cdp.send("Performance.getMetrics")
            metrics = {x["name"]: x["value"] for x in raw.get("metrics", [])}
        except Exception as exc:
            metrics = {"error": str(exc)}
        self.performance = {"browser": browser_perf, "cdp": metrics}

    def security(self) -> dict[str, Any]:
        doc = next((r for r in self.responses if r.get("request_id") == "r1"), {})
        headers = {k.lower(): v for k, v in doc.get("headers", {}).items()}
        expected = ["content-security-policy", "strict-transport-security", "x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy"]
        cookies = self.storage.get("cookies", [])
        return {
            "passive_only": True,
            "main_document_headers": {k: headers.get(k) for k in expected},
            "missing_recommended_headers": [k for k in expected if not headers.get(k)],
            "cookies_without_secure": [c.get("name") for c in cookies if not c.get("secure")],
            "cookies_without_httponly": [c.get("name") for c in cookies if not c.get("httpOnly")],
            "mixed_content_requests": [r["url"] for r in self.requests if r["url"].startswith("http://")],
            "server_disclosure": {k: headers.get(k) for k in ("server", "x-powered-by") if headers.get(k)},
            "note": "Passive signals are not proof of a vulnerability. Confirm manually and test only authorized systems."
        }

    def cache_analysis(self) -> dict[str, Any]:
        rows = []
        for r in self.responses:
            h = {k.lower(): v for k, v in r.get("headers", {}).items()}
            rows.append({"url":r.get("url"),"status":r.get("status"),"content_type":r.get("content_type"),"cache_control":h.get("cache-control"),"age":h.get("age"),"etag":h.get("etag"),"last_modified":h.get("last-modified"),"vary":h.get("vary"),"cdn_cache":h.get("cf-cache-status") or h.get("x-cache")})
        return {"responses": rows, "without_cache_control": sum(1 for r in rows if not r["cache_control"]), "with_no_store": sum(1 for r in rows if "no-store" in (r["cache_control"] or "")), "with_etag": sum(1 for r in rows if r["etag"])}

    def write_report(self) -> None:
        status = Counter(f"{r['status']//100}xx" for r in self.responses)
        types = Counter(r["resource_type"] for r in self.requests)
        methods = Counter(r["method"] for r in self.requests)
        first = urlparse(self.args.url).hostname or ""
        domains = sorted({urlparse(r["url"]).hostname for r in self.requests if urlparse(r["url"]).hostname and urlparse(r["url"]).hostname != first and not urlparse(r["url"]).hostname.endswith("." + first)})
        summary = {"requests":len(self.requests),"responses":len(self.responses),"failed_requests":len(self.failed),"console_errors":sum(1 for m in self.console if m["type"]=="error"),"page_errors":len(self.page_errors),"websockets":len(self.websockets),"interactions":len(self.interactions),"third_party_domains":len(domains),"status_groups":dict(status),"resource_types":dict(types),"methods":dict(methods)}
        result = {"target_url":self.args.url,"started_at":self.started_at,"finished_at":now(),"fatal_error":self.fatal_error,"summary":summary,"page":self.page_data,"requests":self.requests,"responses":self.responses,"failed_requests":self.failed,"console":self.console,"page_errors":self.page_errors,"websockets":self.websockets,"interactions":self.interactions,"browser_storage":self.storage,"performance":self.performance,"security":self.security(),"cache_analysis":self.cache_analysis(),"third_party_domains":domains}
        (self.out / "audit.json").write_text(json.dumps(result, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        apis = [r for r in self.requests if r["resource_type"] in {"xhr", "fetch", "eventsource"}]
        (self.out / "api-requests.json").write_text(json.dumps(apis, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        sec = result["security"]
        perf = self.performance.get("browser", {})
        report = f"""# Website investigation report

- Target: `{self.args.url}`
- Final URL: `{self.page_data.get('final_url')}`
- Requests: {summary['requests']}
- Failed requests: {summary['failed_requests']}
- Console errors: {summary['console_errors']}
- Page errors: {summary['page_errors']}
- Third-party domains: {summary['third_party_domains']}

## Passive security signals

- Missing recommended headers: {', '.join(sec['missing_recommended_headers']) or 'none detected'}
- Mixed-content requests: {len(sec['mixed_content_requests'])}
- Cookies without Secure: {len(sec['cookies_without_secure'])}
- Cookies without HttpOnly: {len(sec['cookies_without_httponly'])}

## Performance snapshot

- Resource count: {perf.get('resource_count')}
- Transfer size: {perf.get('transfer_size')} bytes
- Decoded size: {perf.get('decoded_body_size')} bytes

## Files

- `audit.json`: complete structured capture
- `api-requests.json`: XHR, Fetch and EventSource requests
- `network.har.zip`: full HAR
- `trace.zip`: Playwright trace
- `full-page.png`: final screenshot
- `video/`: session recording when enabled

> Security findings are passive indicators, not confirmed vulnerabilities. Use only on websites you own or are authorized to test.
"""
        (self.out / "report.md").write_text(report, encoding="utf-8")
        print(f"\nAudit written to {self.out.resolve()}")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Capture network, browser, performance, caching and passive security evidence for a website audit.")
    p.add_argument("url")
    p.add_argument("-o", "--output", type=Path, default=Path("audit-output"))
    p.add_argument("--headless", action="store_true")
    p.add_argument("--no-manual", action="store_true")
    p.add_argument("--auto-explore", action="store_true")
    p.add_argument("--max-actions", type=int, default=30)
    p.add_argument("--max-body-bytes", type=int, default=1_000_000)
    p.add_argument("--timeout-ms", type=int, default=60_000)
    p.add_argument("--settle-ms", type=int, default=5_000)
    p.add_argument("--width", type=int, default=1440)
    p.add_argument("--height", type=int, default=1000)
    p.add_argument("--no-video", action="store_true")
    p.add_argument("--no-bodies", action="store_true")
    return p


def main() -> None:
    args = parser().parse_args()
    if not re.match(r"^https?://", args.url, re.I):
        raise SystemExit("URL must start with http:// or https://")
    asyncio.run(Investigator(args).run())


if __name__ == "__main__":
    main()
