# JM Web Audit

A small, dependency-free command-line toolkit for reviewing the public HTTP and HTML signals of websites you own or have permission to inspect. Designed for freelancers, small businesses and web developers who need reproducible reports without a hosted service.

## Quick start

Python 3.10 or newer is required.

```bash
python -m jm_web_audit https://example.com --html report.html --json report.json
```

Alternatively install the package from this source directory:

```bash
python -m pip install .
jm-web-audit https://example.com --html report.html
```

Open the generated HTML file in any browser. It is fully offline and has no external script or network dependency.

## What it checks

- HTTP response status and final HTTPS scheme
- TLS certificate expiration (when independently available)
- Selected security-header signals: CSP, HSTS, nosniff, referrer policy and framing protection
- Sampled HTTP fetch time and response bytes (not browser performance)
- Document title, description, language, viewport and H1 structure
- Static image alt-attribute presence and explicit mixed-content references
- A bounded sample of same-origin internal links

Set `--max-links 0` for a single-page audit without link requests. `--max-links` is limited to 30, and links are checked sequentially. Link checks omit query strings and common destructive/logout paths and do not follow off-origin redirects. Do not run this against websites you are not authorized to inspect.

## Interpreting output

The score is an equal-weight heuristic: pass = 1, warning = 0.5, failure = 0, and informational or skipped checks are excluded. An HTTP failure produces a nonzero CLI exit code; warnings alone do not. A 403, 429, server error or network failure during link checking is treated as unverified, not definitively broken. Only 404 and 410 are classified as broken.

This is **not** a penetration test, browser performance measurement, accessibility compliance audit, or guarantee of security. It does not run JavaScript, evaluate CSP effectiveness, inspect CSS responsiveness, authenticate, or test exploits. Only fetched HTML is analyzed. Bodies are capped at 2 MB. Independent TLS checks can differ from HTTP results when using proxies. The per-request socket timeout is not a strict total runtime limit. Reports can contain URLs, so handle sensitive query strings in input URLs with care.

## Development

```bash
python -m unittest discover -s tests -v
```

Tests run against an isolated local HTTP fixture; no external website is required. The GitHub Actions workflow is included for future public CI, but it has not yet run on GitHub.

Read [CONTRIBUTING.md](CONTRIBUTING.md) for ways to help and [README.ar.md](README.ar.md) for Arabic instructions.

## License

MIT — see [LICENSE](LICENSE). Maintainer: Jafar Mohsen (jafar.lol).

## Example reports

The [HTML example](examples/sample-report.html) and [JSON example](examples/sample-report.json) were generated from the local test fixture, not a production site.
