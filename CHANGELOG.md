# Changelog

## 0.3.0
- Browser-only HTML inspection with twelve weighted static checks, sample input, file opening, review filters and JSON export.
- English and Arabic interface; no server-side URL fetching or execution of submitted markup.
- Offline Node.js CLI for auditing UTF-8 HTML files, JSON output and optional score thresholds without network access.
- Optional minimum-score gate in the Python CLI, with reports still generated on failure.
- Automated versioned GitHub releases after CI passes, with a Python wheel and source archives.
- Expanded Python and Node.js test suites, a CI example and improved contribution instructions.

## 0.2.0
- Local web dashboard with audit settings, finding filters, HTML and JSON downloads.
- Loopback-only server, host and origin checks, a session form token, one active scan, and bounded report retention.
- Canonical, indexing, Open Graph, cache and permissions-policy signals.
- Heading hierarchy and form-control naming heuristics.
- Safer handling of malformed HTML references and interrupted HTTP responses.
- Expanded unit and end-to-end local HTTP tests, bilingual documentation and contribution issue forms.

## 0.1.0
- Initial CLI with bounded HTTP/HTML checks and optional certificate expiry inspection.
- JSON and standalone HTML reporting.
- Local test fixtures, contribution instructions and a CI workflow.
