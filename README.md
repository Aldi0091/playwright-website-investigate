# Playwright Website Investigator

A reusable Python CLI that opens any website in Chromium and captures evidence for a complex technical audit:

- requests, responses, redirects, headers, timings and failed resources
- XHR, Fetch, EventSource and WebSocket traffic
- selected textual response bodies with size limits and SHA-256 hashes
- console messages, JavaScript errors, dialogs, workers and downloads
- cookies, local storage and session storage with sensitive values redacted
- links, forms, fields, buttons, scripts, stylesheets, images and iframes
- passive security-header, cookie and mixed-content signals
- cache headers, ETags, CDN cache indicators and service-worker usage
- browser performance entries, transfer sizes, long tasks and CDP metrics
- HAR, Playwright trace, video, screenshot, JSON and Markdown report

This is a browser-observation tool. It does not scan private backend infrastructure, source code, databases, internal queues, or server-side logs. Security results are passive indicators, not confirmed vulnerabilities.

## Safety

Use it only on websites you own or have permission to assess. HAR files and response bodies may contain personal data, session information or proprietary API payloads. Redaction is best-effort; review output before sharing or committing it.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
playwright install chromium
```

On Linux, Playwright may need browser system dependencies:

```bash
playwright install --with-deps chromium
```

## Basic usage

```bash
website-investigate https://pet-printed.com/ -o pet-printed-audit
```

The browser stays open. Navigate, open menus, configure products, test filters and reproduce issues. Return to the terminal and press Enter to finish the capture.

Run directly without installing the console command:

```bash
python -m site_investigator.cli https://example.com -o example-audit
```

## Conservative automatic exploration

```bash
website-investigate https://example.com \
  -o example-audit \
  --auto-explore \
  --no-manual
```

Auto-explore clicks a limited number of visible buttons, summaries, checkboxes and radio controls. It skips controls whose accessible text appears destructive or transactional. It deliberately does not fill or submit forms. Manual exploration is still the most reliable option for complex configurators and authenticated flows.

## Headless CI-style capture

```bash
website-investigate https://example.com \
  --headless \
  --no-manual \
  --no-video \
  -o example-audit
```

## Useful options

```text
--auto-explore             Click safe-looking visible controls
--max-actions 30           Limit automatic interactions
--max-body-bytes 1000000   Limit each captured textual response body
--no-bodies                Capture metadata only
--no-video                 Disable session video
--settle-ms 5000           Wait for delayed scripts after load
--timeout-ms 60000         Navigation timeout
```

## Output

```text
pet-printed-audit/
├── audit.json
├── api-requests.json
├── report.md
├── network.har.zip
├── trace.zip
├── full-page.png
└── video/
```

Open the Playwright trace:

```bash
playwright show-trace pet-printed-audit/trace.zip
```

The strongest audit workflow is:

1. Run once on desktop and manually exercise the main customer journey.
2. Run again with a mobile viewport after changing the defaults or extending the CLI.
3. Compare normal load, repeat load and an incognito load for cache behavior.
4. Inspect non-2xx requests, console errors, slow resources and large third-party scripts.
5. Review API payload consistency across UI state, cart state and confirmation state.
6. Validate every passive security signal manually before reporting it as an issue.

## Important limitations

A browser can observe only what the browser receives or sends. It cannot establish whether backend authorization, webhook idempotency, database constraints, supplier retry queues or secret storage are correct. Those require repository access, API documentation, test accounts, server logs and infrastructure review.
