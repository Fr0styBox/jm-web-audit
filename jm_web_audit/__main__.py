import argparse
import json
import sys
from pathlib import Path
from .core import audit
from .report import render_html
from . import __version__

def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only website checks with JSON and HTML reports.")
    parser.add_argument("url", help="HTTP or HTTPS website URL")
    parser.add_argument("--html", type=Path, help="Save an offline HTML report")
    parser.add_argument("--json", type=Path, help="Save a structured JSON report")
    parser.add_argument("--timeout", type=float, default=8, help="Per-request socket timeout (default 8s)")
    parser.add_argument("--max-links", type=int, default=12, help="Maximum same-origin links (0–30; 0 disables)")
    parser.add_argument("--no-tls-check", action="store_true", help="Skip separate certificate expiry lookup")
    parser.add_argument("--min-score", type=int, help="Return exit code 1 if the heuristic score is below this threshold (0–100) or unavailable")
    parser.add_argument("--version", action="version", version=__version__)
    opt = parser.parse_args(argv)
    if not 0 < opt.timeout <= 30 or not 0 <= opt.max_links <= 30:
        parser.error("Timeout must be >0 and <=30; max-links must be 0–30.")
    if opt.min_score is not None and not 0 <= opt.min_score <= 100:
        parser.error("Minimum score must be 0–100.")
    if opt.json and opt.html and opt.json.resolve() == opt.html.resolve():
        parser.error("JSON and HTML require different output paths.")
    try:
        result = audit(opt.url, timeout=opt.timeout, max_links=opt.max_links, check_certificate=not opt.no_tls_check)
        print(f"JM Web Audit | {result.target}")
        print(f"Score: {result.score if result.score is not None else 'N/A'}/100 (heuristic)")
        for check in result.checks:
            print(f"[{check.status.upper():4}] {check.title}: {check.detail}")
        for path, content in [(opt.json, json.dumps(result.to_dict(), ensure_ascii=False, indent=2) + "\n"), (opt.html, render_html(result))]:
            if path is not None:
                path.write_text(content, encoding="utf-8")
                print(f"Saved: {path}")
    except (ValueError, OSError) as e:
        parser.exit(2, f"Error: {e}\n")
    below_threshold = opt.min_score is not None and (result.score is None or result.score < opt.min_score)
    if below_threshold:
        score = result.score if result.score is not None else "unavailable"
        print(f"Score {score} is below or cannot satisfy minimum {opt.min_score}.", file=sys.stderr)
    return 1 if below_threshold or any(c.status == "fail" for c in result.checks) else 0

if __name__ == "__main__":
    raise SystemExit(main())
