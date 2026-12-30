# Add an offline HTML quality gate to your GitHub Actions

Use the offline Node.js CLI on generated static HTML or on a checked-in HTML file. This inspects the source only: no HTTP requests, browser execution or deployment permissions are needed.

Save the following as `.github/workflows/html-audit.yml` **in your own repository** and change `index.html` to the file your project produces. Add your existing build step before the audit if needed.

```yaml
name: HTML audit
on:
  push:
  pull_request:
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          repository: jafarweb/jm-web-audit
          ref: v0.3.0
          path: .jm-audit
          persist-credentials: false
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - run: node .jm-audit/web/cli.mjs index.html --min-score 80 --json > audit.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: html-audit
          path: audit.json
          if-no-files-found: ignore
```

The report may contain the page title. Do not upload reports from confidential input to a public workflow. Use `--min-score` only when your project has chosen a suitable heuristic threshold. The example does not certify SEO, accessibility, security or performance.

You can test without setting up a workflow by cloning JM Web Audit and running from its root:

```bash
node web/cli.mjs examples/ci/example.html --min-score 80 --json
```
