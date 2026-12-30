# Contributing

Thanks for helping improve JM Web Audit. We welcome focused improvements, reproducible bug reports, translations and documentation feedback.

## Start here

- [Try the public browser edition](https://jm-web-audit.sassyjellyfish32.chatgpt.site/).
- [Browse good first issues](https://github.com/jafarweb/jm-web-audit/labels/good%20first%20issue) or report a reproducible bug.
- Python 3.10+ is used for the network audit and local dashboard; Node.js 20+ is used for the offline file audit. No runtime dependencies need to be installed.

```bash
git clone https://github.com/jafarweb/jm-web-audit.git
cd jm-web-audit
python -m unittest discover -s tests -v
node --test web/tests/*.test.mjs
```

## Submit a change

1. Comment on an existing issue if you would like to work on it, or open a new issue describing a useful change. Discuss larger changes before coding.
2. Fork the repository and create a focused branch. Add a regression test where relevant.
3. Run both test suites. To inspect the browser UI locally, run `python -m http.server 8000 --bind 127.0.0.1 --directory web/dist` and open the local address.
4. Open a pull request. Explain the problem, change, how to reproduce/test it, and any limitations. For translations, preserve technical meaning and placeholders.

Keep checks read-only, bounded and transparent. Do not add brute-force, authentication bypass, exploit payloads or external network dependencies to tests. Never include credentials or private customer data in reports or examples. Avoid superficial or automated contribution spam; quality matters more than quantity.

Contributions are licensed under the project's MIT license.
