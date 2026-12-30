# JM Web Audit — browser edition

Local HTML source inspection, no server-side scanner. Open the public Site to paste or upload HTML and export a JSON report. All source analysis happens in the browser. The JSON report can include the page title; review it before sharing.

## Run locally

Run `python -m http.server 8000 --bind 127.0.0.1 --directory dist`, then open http://127.0.0.1:8000. No npm install is needed. Run tests using Node.js 20 or newer: `node --test tests/audit.test.mjs`.

This is a lightweight heuristic parser, not a full HTML5 parser. It does not execute markup, load external assets, request URLs, assess network performance, verify server headers, or certify compliance. The Arabic interface translates navigation and summary; individual technical findings remain in English.

MIT license. Source and issue tracker: https://github.com/jafarweb/jm-web-audit.
