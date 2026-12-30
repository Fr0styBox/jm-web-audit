"""Loopback-only web interface for authorized, read-only website audits.

This is a personal developer tool, not a multi-user or internet-facing service.
"""
from __future__ import annotations

import argparse
import hmac
import json
import re
import secrets
import threading
import webbrowser
from collections import OrderedDict
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from . import __version__
from .core import Audit, audit, normalize_url
from .report import render_html

MAX_FORM_BYTES = 8192
MAX_REPORTS = 8
STATUSES = ("pass", "warn", "fail", "info", "skip")
CSS = """
:root{color-scheme:light;--bg:#f3f6f6;--ink:#172d2c;--muted:#536963;--line:#d8e3e1;--accent:#0b6d59;--brand:#153c35;--panel:#fff}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,sans-serif}
a{color:var(--accent);text-underline-offset:3px}a:focus-visible,button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #169a81;outline-offset:3px}
.shell{max-width:1180px;margin:auto;padding:0 28px 48px}.top{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:24px 0;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:12px;color:var(--ink);text-decoration:none;font-weight:800;letter-spacing:-.025em}.mark{display:grid;place-items:center;background:var(--brand);color:#fff;width:42px;height:42px;border-radius:12px;font-weight:800;font-size:15px}.brand small{display:block;color:var(--muted);font-size:11px;font-weight:600;letter-spacing:0}.top nav{display:flex;align-items:center;gap:18px}.top nav a{font-size:13px;font-weight:650}.local{font-size:12px;color:#205c4e;display:flex;gap:7px;align-items:center;white-space:nowrap}.dot{height:8px;width:8px;background:#258b69;border-radius:100%}
.hero{padding:46px 0 25px;max-width:820px}.hero h1{font-size:clamp(33px,5vw,55px);line-height:1.07;letter-spacing:-.05em;margin:0 0 12px}.hero p{margin:0;color:var(--muted);font-size:17px;max-width:650px}
.layout{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(260px,1fr);gap:20px;align-items:start}.panel{background:var(--panel);border:1px solid var(--line);border-radius:19px;padding:24px;min-width:0}.panel h2{margin:0 0 4px;font-size:21px;letter-spacing:-.02em}.panel p{margin:6px 0 18px;color:var(--muted)}.field{display:block;font-weight:680;margin-bottom:7px}.input,select{display:block;width:100%;min-height:48px;border:1px solid #b9ceca;border-radius:9px;background:white;color:var(--ink);font:inherit;padding:12px 14px}.input::placeholder{color:#7b918d}.fieldgroup{margin:19px 0}.choicegrid{display:grid;grid-template-columns:1fr 1fr;gap:14px}.hint{font-size:12px;color:var(--muted);margin-top:6px;display:block}.check{display:flex;align-items:flex-start;gap:10px;font-size:14px;margin:18px 0}.check input{width:19px;height:19px;flex:none;margin:2px 0 0;accent-color:var(--accent)}
.button{display:inline-flex;align-items:center;justify-content:center;min-height:45px;border:0;border-radius:9px;background:var(--accent);color:#fff;padding:10px 18px;font:inherit;font-weight:720;text-decoration:none;cursor:pointer}.button:hover{background:#075747}.button.secondary{color:var(--accent);background:#eaf4f1;border:1px solid #bcd8d0}.button.secondary:hover{background:#d8ede7}.button:disabled{opacity:.7;cursor:wait}.full{width:100%;min-height:50px}.busy{color:var(--muted);font-size:13px;margin-top:10px}.busy[hidden]{display:none}
.side{background:#e6efec;padding:25px;border-radius:19px}.side h2{font-size:20px;margin:0 0 18px;letter-spacing:-.02em}.side dl{margin:0}.side dt{font-weight:730;margin-top:18px}.side dd{color:#536963;margin:4px 0 0;font-size:13px}.side dt:first-child{margin-top:0}.note{border-top:1px solid #c7dad4;margin-top:20px;padding-top:15px;color:#4f655f;font-size:12px}
.error{background:#ffe7e4;color:#872c24;border:1px solid #e8bbb4;border-radius:10px;padding:12px;margin-bottom:16px}
.resulthead{display:flex;align-items:flex-end;justify-content:space-between;gap:18px;flex-wrap:wrap;margin:33px 0 20px}.resulthead h1{font-size:clamp(26px,4vw,38px);line-height:1.15;letter-spacing:-.035em;margin:0;overflow-wrap:anywhere}.resulthead p{margin:6px 0 0;color:var(--muted);overflow-wrap:anywhere}.actions{display:flex;gap:8px;flex-wrap:wrap}
.summary{display:grid;grid-template-columns:1.3fr repeat(5,1fr);gap:10px;margin-bottom:22px}.metric{background:white;border:1px solid var(--line);padding:15px;border-radius:12px;display:flex;flex-direction:column;justify-content:center;min-height:92px}.metric b{font-size:26px;line-height:1.1;letter-spacing:-.04em}.metric span{font-size:12px;color:var(--muted);margin-top:5px}.metric.score{background:var(--brand);color:white;border-color:var(--brand)}.metric.score span{color:#b7d8cd}.metric .accent{color:var(--accent)}.metric .bad{color:#ad3c35}.metric .warning{color:#945f08}
.section{margin-top:18px}.sectionheader{display:flex;justify-content:space-between;gap:12px;align-items:center;flex-wrap:wrap;margin-bottom:14px}.sectionheader h2{margin:0}.filters{display:flex;gap:5px;flex-wrap:wrap}.filter{border-radius:7px;border:1px solid var(--line);padding:7px 10px;font-size:12px;text-decoration:none;color:var(--muted);font-weight:680}.filter[aria-current=page]{background:var(--brand);color:#fff;border-color:var(--brand)}.finding{display:grid;grid-template-columns:76px minmax(0,1fr) minmax(0,1fr);gap:15px;padding:17px 0;border-top:1px solid var(--line);align-items:start}.finding strong{display:block;font-size:15px}.finding p{margin:6px 0 0;font-size:13px;color:var(--muted);overflow-wrap:anywhere}.status{display:inline-block;font-size:10px;line-height:1;letter-spacing:.055em;font-weight:800;padding:7px 8px;border-radius:5px;background:#e9eeed;color:#50625d;text-transform:uppercase}.status.pass{background:#dcf3e5;color:#145a39}.status.warn{background:#fff0d2;color:#815402}.status.fail{background:#ffe3df;color:#922c24}
.tablewrap{overflow-x:auto}table{border-collapse:collapse;width:100%;text-align:left}th,td{font-size:13px;padding:12px 7px;border-bottom:1px solid var(--line);overflow-wrap:anywhere;vertical-align:top}th{font-size:11px;color:var(--muted);text-transform:uppercase}tbody tr:last-child td{border:0}td:first-child{max-width:520px}.empty{color:var(--muted);font-size:14px;padding:16px 0}
footer{border-top:1px solid var(--line);margin-top:36px;padding-top:16px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;color:var(--muted);font-size:12px}
@media(max-width:800px){.layout{grid-template-columns:1fr}.summary{grid-template-columns:repeat(3,minmax(0,1fr))}.hero{padding-top:30px}.shell{padding:0 18px 32px}}
@media(max-width:520px){.shell{padding:0 14px 25px}.top nav{gap:8px}.local{font-size:11px}.top nav a{display:none}.panel,.side{padding:18px}.choicegrid{grid-template-columns:1fr}.hero h1{font-size:34px}.hero p{font-size:15px}.summary{gap:7px}.metric{padding:11px;min-height:76px}.metric b{font-size:22px}.finding{grid-template-columns:64px minmax(0,1fr);gap:10px}.finding .recommendation{grid-column:2}.actions{width:100%}.actions .button{flex:1}.tablewrap{max-width:100%}td:first-child{min-width:160px}.resulthead{margin-top:22px}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
"""
LABELS = {"pass": "Passed", "warn": "Warnings", "fail": "Failed", "info": "Informational", "skip": "Skipped"}

def html_page(content, title, nonce):
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)} · JM Web Audit</title><style>{CSS}</style></head><body>
<div class="shell"><header class="top"><a class="brand" href="/"><span class="mark" aria-hidden="true">JM</span><span>JM Web Audit<small>v{__version__} · Open source</small></span></a><nav><span class="local"><span class="dot" aria-hidden="true"></span>Local session</span><a href="https://github.com/jafarweb/jm-web-audit" rel="noreferrer" target="_blank">GitHub</a></nav></header>
<main>{content}</main><footer><span>MIT licensed · Jafar Mohsen</span><span>Read-only HTTP and HTML analysis · Not a security certification</span></footer></div>
<script nonce="{nonce}">const form=document.getElementById('audit-form');if(form){{form.addEventListener('submit',()=>{{const b=document.getElementById('run');b.disabled=true;b.textContent='Auditing…';document.getElementById('busy').hidden=false;}});window.addEventListener('pageshow',()=>{{const b=document.getElementById('run');b.disabled=false;b.textContent='Run audit';document.getElementById('busy').hidden=true;}});}}</script></body></html>'''

def form_page(token, nonce, url="", error=""):
    error_html = f'<div class="error" role="alert">{escape(error)}</div>' if error else ""
    content = f'''<section class="hero"><h1>Audit your website.<br>Know what to fix.</h1><p>Review HTTP, search metadata, accessibility signals and internal links in one reproducible report.</p></section>
<div class="layout"><section class="panel"><h2>New audit</h2><p>Enter a page you own or are authorized to inspect.</p>{error_html}
<form id="audit-form" method="post" action="/audit"><input type="hidden" name="token" value="{escape(token)}">
<div class="fieldgroup"><label class="field" for="url">Website URL</label><input class="input" id="url" name="url" type="text" inputmode="url" autocomplete="url" maxlength="2048" placeholder="https://example.com" value="{escape(url)}" required><span class="hint">HTTPS is assumed when the scheme is omitted. Do not enter confidential URLs or tokens.</span></div>
<div class="choicegrid"><div><label class="field" for="links">Internal link sample</label><select id="links" name="links"><option value="0">Page only</option><option value="4">4 links</option><option value="8" selected>8 links</option><option value="12">12 links</option></select></div><div><label class="field" for="timeout">Socket timeout per request</label><select id="timeout" name="timeout"><option value="3">3 seconds</option><option value="5" selected>5 seconds</option><option value="8">8 seconds</option></select></div></div>
<label class="check"><input type="checkbox" name="tls" value="yes" checked><span>Inspect HTTPS certificate expiration</span></label>
<label class="check"><input type="checkbox" name="authorized" value="yes" required><span>I own this website or have permission to audit it.</span></label>
<button class="button full" id="run" type="submit">Run audit</button><div id="busy" class="busy" role="status" hidden>Scanning sequentially. Keep this tab open; slow sites may take a while.</div></form></section>
<aside class="side"><h2>What is included</h2><dl><dt>Transport &amp; headers</dt><dd>HTTPS, TLS expiry, response status, selected security headers and caching signals.</dd><dt>Discoverability</dt><dd>Page title, description, canonical, indexing directives and social preview metadata.</dd><dt>Accessibility signals</dt><dd>Language, viewport, heading hierarchy, alt attributes and form control naming.</dd><dt>Internal links</dt><dd>A bounded, same-origin sample of links and observed status codes.</dd></dl><div class="note">Reports remain in local memory until the server exits or older results are evicted. No third-party analytics or hosted scanning service.</div></aside></div>'''
    return html_page(content, "New audit", nonce)

def results_page(a: Audit, report_id: str, status: str, nonce: str):
    data = a.to_dict()
    score = "—" if a.score is None else str(a.score)
    shown = [c for c in a.checks if status == "all" or c.status == status]
    metrics = '<div class="metric score"><b>'+score+'<small>/100</small></b><span>Heuristic score</span></div>'
    for key in STATUSES:
        extra = {"pass":"accent", "warn":"warning", "fail":"bad"}.get(key,"")
        metrics += f'<div class="metric"><b class="{extra}">{data["summary"][key]}</b><span>{LABELS[key]}</span></div>'
    filters = "".join(f'<a class="filter" href="/results/{report_id}?status={key}"'+(' aria-current="page"' if key == status else '')+f'>{label}</a>' for key,label in [("all", "All"), *[(s,LABELS[s]) for s in STATUSES]])
    rows = "".join(f'<article class="finding"><div><span class="status {escape(c.status)}">{escape(c.status)}</span></div><div><strong>{escape(c.title)}</strong><p>{escape(c.detail)}</p></div><div class="recommendation"><p>{escape(c.recommendation or "—")}</p></div></article>' for c in shown)
    link_rows = "".join(f'<tr><td>{escape(x["url"])}</td><td>{escape(str(x["status"] or "—"))}</td><td>{escape(x["result"])}</td></tr>' for x in a.links)
    content = f'''<section class="resulthead"><div><h1>Audit results</h1><p>{escape(a.target)}</p><p>Final URL: {escape(a.final_url or "Not reached")}</p></div><div class="actions"><a class="button secondary" href="/">New audit</a><a class="button secondary" href="/download/{report_id}/report.json">JSON</a><a class="button" href="/download/{report_id}/report.html">HTML report</a></div></section>
<div class="summary">{metrics}</div><section class="panel"><div class="sectionheader"><h2>Findings</h2><nav class="filters" aria-label="Filter findings">{filters}</nav></div><div>{rows or '<p class="empty">No findings match this filter.</p>'}</div></section>
<section class="panel section"><h2>Internal link sample</h2><div class="tablewrap"><table><thead><tr><th>URL</th><th>HTTP</th><th>Result</th></tr></thead><tbody>{link_rows or '<tr><td colspan="3">No links were checked.</td></tr>'}</tbody></table></div></section>
<section class="panel section"><h2>About this result</h2><p>Snapshot taken {escape(a.checked_at)} (UTC). The score weights each scored check equally; a warning is half a pass. The tool does not run JavaScript or perform penetration testing, real-device testing, or accessibility certification.</p></section>'''
    return html_page(content, "Audit results", nonce)

class AuditServer(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, port=8765):
        self.token = secrets.token_urlsafe(32)
        self.reports = OrderedDict()
        self.guard = threading.RLock()
        self.scanning = threading.BoundedSemaphore(1)
        super().__init__(("127.0.0.1", port), Handler)
    @property
    def hosts(self):
        port = self.server_address[1]
        return {f"127.0.0.1:{port}", f"localhost:{port}"}
    def put(self, result):
        with self.guard:
            report_id = secrets.token_urlsafe(24)
            self.reports[report_id] = result
            while len(self.reports) > MAX_REPORTS:
                self.reports.popitem(last=False)
            return report_id
    def get(self, report_id):
        with self.guard:
            return self.reports.get(report_id)

class Handler(BaseHTTPRequestHandler):
    server_version = "JMWebAudit"
    sys_version = ""
    def log_message(self, format, *args):
        # Do not log target URLs or report identifiers.
        pass
    def setup(self):
        super().setup()
        self.connection.settimeout(15)
    def valid_host(self):
        return self.headers.get("Host", "").lower() in self.server.hosts
    def respond(self, status, body=b"", content_type="text/html; charset=utf-8", nonce="", extra=()):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                         + (f"script-src 'nonce-{nonce}'; " if nonce else "")
                         + "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        for k,v in extra:
            self.send_header(k,v)
        self.end_headers()
        if body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
    def deny(self, status=403, message="Forbidden"):
        self.respond(status, message, "text/plain; charset=utf-8")
    def display_form(self, status=200, url="", error=""):
        nonce = secrets.token_urlsafe(18)
        self.respond(status, form_page(self.server.token, nonce, url, error), nonce=nonce)
    def do_GET(self):
        if not self.valid_host():
            return self.deny()
        try:
            route = urlsplit(self.path)
        except ValueError:
            return self.deny(400, "Invalid path")
        if route.path == "/":
            return self.display_form()
        result_match = re.fullmatch(r"/results/([A-Za-z0-9_-]+)", route.path)
        download_match = re.fullmatch(r"/download/([A-Za-z0-9_-]+)/(report\.json|report\.html)", route.path)
        if result_match:
            report_id = result_match.group(1)
            result = self.server.get(report_id)
            if result is None:
                return self.display_form(404, error="This report expired or does not exist. Run a new audit.")
            try:
                status = parse_qs(route.query, max_num_fields=4).get("status", ["all"])[0]
            except ValueError:
                return self.deny(400, "Invalid filter")
            if status not in ("all", *STATUSES):
                return self.deny(400, "Invalid filter")
            nonce = secrets.token_urlsafe(18)
            return self.respond(200, results_page(result, report_id, status, nonce), nonce=nonce)
        if download_match:
            result = self.server.get(download_match.group(1))
            if result is None:
                return self.deny(404, "Report expired")
            name = download_match.group(2)
            content = render_html(result) if name.endswith("html") else json.dumps(result.to_dict(), ensure_ascii=False, indent=2)+"\n"
            mime = "text/html; charset=utf-8" if name.endswith("html") else "application/json; charset=utf-8"
            return self.respond(200, content, mime, extra=(("Content-Disposition",f'attachment; filename="jm-web-audit-{name}"'),))
        return self.deny(404, "Not found")
    def do_POST(self):
        if not self.valid_host():
            return self.deny()
        if self.path != "/audit":
            return self.deny(404, "Not found")
        origin = self.headers.get("Origin")
        if origin and origin != "http://" + self.headers["Host"]:
            return self.deny()
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            return self.deny()
        if self.headers.get("Content-Type","").split(";",1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return self.deny(415, "Unsupported form encoding")
        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            return self.deny(400, "Invalid form length")
        if not 0 < length <= MAX_FORM_BYTES:
            return self.deny(413, "Form too large or empty")
        try:
            raw = self.rfile.read(length)
            if len(raw) != length:
                return self.deny(400, "Incomplete form")
            fields = parse_qs(raw.decode("utf-8"), max_num_fields=8, strict_parsing=True)
        except (ValueError, UnicodeError, OSError):
            return self.deny(400, "Invalid form")
        def field(key, default=""):
            return fields.get(key, [default])[0]
        if not hmac.compare_digest(field("token").encode(), self.server.token.encode()):
            return self.deny()
        url = field("url")
        if field("authorized") != "yes":
            return self.display_form(400, url=url[:2048], error="Confirm you are authorized to audit this website.")
        try:
            if len(url)>2048:
                raise ValueError("Website URL is too long.")
            target = normalize_url(url)
            links = int(field("links"))
            timeout = int(field("timeout"))
            if links not in (0,4,8,12) or timeout not in (3,5,8):
                raise ValueError("Choose a supported link count and timeout.")
        except (ValueError, UnicodeError) as e:
            return self.display_form(400, url=url[:2048], error=str(e))
        if not self.server.scanning.acquire(blocking=False):
            return self.display_form(429, url=url, error="Another audit is running. Wait for it to finish.")
        try:
            result = audit(target, timeout=timeout, max_links=links, check_certificate=field("tls")=="yes")
            report_id = self.server.put(result)
        except (ValueError, OSError) as e:
            return self.display_form(400, url=url, error=f"Could not finish audit: {type(e).__name__}")
        finally:
            self.server.scanning.release()
        return self.respond(303, extra=(("Location",f"/results/{report_id}"),))

def main(argv=None):
    parser = argparse.ArgumentParser(description="Open the local JM Web Audit web interface.")
    parser.add_argument("--port", type=int, default=8765, help="Local listening port (default 8765)")
    parser.add_argument("--open", action="store_true", help="Open the interface in your browser")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("Port must be 1–65535.")
    try:
        server = AuditServer(args.port)
    except OSError as e:
        parser.exit(2, f"Could not bind local server: {e}\n")
    url = f"http://127.0.0.1:{args.port}"
    print(f"JM Web Audit {__version__} · {url} (local only)", flush=True)
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
