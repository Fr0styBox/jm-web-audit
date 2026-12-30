import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from jm_web_audit.core import Audit, Page, audit, normalize_url, fetch, resolve_http
from jm_web_audit.report import render_html

PAGE = b"""<!DOCTYPE html><html lang="en"><head>
<title>Example site &amp; tools</title><meta name="description" content="Sample">
<meta name="viewport" content="width=device-width, initial-scale=1">
</head><body><h1>Example</h1><img src="/photo" alt="Example photo">
<a href="/ok">OK</a><a href="/missing">Broken</a><a href="/missing#top">Duplicate</a>
<a href="/unknown">Unverified</a><a href="/logout">Skip logout</a>
<a href="/action?delete=1">Skip query</a><a href="https://example.invalid/">External</a>
<a href="/external-redirect">External redirect</a></body></html>"""

class Fixture(BaseHTTPRequestHandler):
    requests = []
    def log_message(self, *args):
        pass
    def do_GET(self):
        type(self).requests.append(self.path)
        status = {"/missing": 404, "/unknown": 403, "/bad": 500}.get(self.path, 200)
        if self.path in ("/redirect", "/external-redirect"):
            self.send_response(302)
            self.send_header("Location", "/" if self.path == "/redirect" else "https://example.invalid/")
            self.end_headers()
            return
        self.send_response(status)
        self.send_header("Content-Type", "application/json" if self.path == "/json" else "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if self.path == "/":
            self.wfile.write(PAGE)
        elif self.path == "/huge":
            self.wfile.write(b"x" * 4096)
        elif self.path == "/json":
            self.wfile.write(b"{}")
        elif self.path == "/metadata":
            self.wfile.write(b"""<html lang="en"><head><title>Form</title><link rel="canonical" href="/metadata"><meta name="robots" content="noindex"><meta property="og:title" content="Form"><link rel="canonical" href="javascript:alert(1)"></head><body><h1>Form</h1><h3>Details</h3><label for="email">Email</label><input id="email"><label>Search<input></label><input aria-label="Named"><input placeholder="Not a label"><input type="hidden"><a href="mailto:dev@example.com">Email</a><a href="http://[">Malformed</a></body></html>""")
        elif self.path == "/bad-html":
            self.wfile.write(b'<html><head><title>&lt;script&gt;bad&lt;/script&gt;</title></head><img src="x">')
        else:
            self.wfile.write(b"<html><title>Subpage</title></html>")

class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)
    def setUp(self):
        Fixture.requests.clear()
    def test_normalization(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com/")
        self.assertEqual(normalize_url("https://EXAMPLE.com/path#x"), "https://example.com/path")
        for value in ("ftp://example.com", "http://user:pass@example.com", "https://", "http://x:99999", "http://ex ample.com"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_url(value)
    def test_page_metadata_and_headers(self):
        result = audit(self.url, max_links=0)
        by_id = {c.id:c for c in result.checks}
        for key in ("title", "description", "viewport", "language", "heading", "alt", "csp", "nosniff", "framing", "referrer"):
            self.assertEqual(by_id[key].status, "pass")
        self.assertEqual(by_id["https"].status,"warn")
        self.assertEqual(by_id["tls_expiry"].status,"skip")
        self.assertEqual(by_id["links"].status,"skip")
        self.assertEqual(Fixture.requests, ["/"])
    def test_link_sampling(self):
        result = audit(self.url, max_links=12)
        by_path = {x["url"].removeprefix(self.url):x["result"] for x in result.links}
        self.assertEqual(by_path, {"/ok":"reachable","/missing":"broken","/unknown":"unverified","/external-redirect":"unverified"})
        self.assertEqual(Fixture.requests.count("/missing"), 1)
        self.assertNotIn("/logout", Fixture.requests)
        self.assertNotIn("/action?delete=1", Fixture.requests)
    def test_limit(self):
        result = audit(self.url, max_links=1)
        self.assertEqual(len(result.links), 1)
        self.assertEqual(Fixture.requests, ["/", "/ok"])
    def test_redirect(self):
        result = audit(self.url+"/redirect", max_links=0)
        self.assertEqual(result.final_url, self.url+"/")
    def test_404(self):
        result = audit(self.url+"/missing", max_links=0)
        self.assertEqual(result.checks[0].status, "fail")
        self.assertEqual(result.checks[-1].status, "skip")
    def test_non_html(self):
        result = audit(self.url+"/json")
        self.assertEqual(result.checks[-1].id, "html")
        self.assertEqual(result.checks[-1].status, "skip")
    def test_body_cap(self):
        result = fetch(self.url+"/huge", body_limit=64)
        self.assertTrue(result.truncated)
        self.assertEqual(len(result.body), 64)
    def test_html_escapes_untrusted_title(self):
        report = render_html(audit(self.url+"/bad-html", max_links=0))
        self.assertIn("&lt;script&gt;bad&lt;/script&gt;", report)
        self.assertNotIn("<script>bad</script>", report)
        self.assertIn("Image alternative text",report)
    def test_additional_metadata(self):
        result = audit(self.url+"/metadata", max_links=12)
        by_id = {c.id:c for c in result.checks}
        self.assertEqual(by_id["heading_order"].status,"warn")
        self.assertIn("1 downward",by_id["heading_order"].detail)
        self.assertEqual(by_id["form_labels"].status,"warn")
        self.assertIn("1 of 4",by_id["form_labels"].detail)
        self.assertEqual(by_id["canonical"].status,"warn")
        self.assertIn("noindex",by_id["robots"].detail)
        self.assertIn("1/3",by_id["social_preview"].detail)
        self.assertEqual(result.links,[])
    def test_reference_resolution(self):
        self.assertEqual(resolve_http("https://example.com/a", "/b"),"https://example.com/b")
        self.assertIsNone(resolve_http("https://example.com", "javascript:alert(1)"))
        self.assertIsNone(resolve_http("https://example.com", "http://["))
    def test_form_names(self):
        page = Page()
        page.feed('<input id="field"><label for="field">Name</label><label><textarea></textarea></label><select aria-labelledby="x"></select><input placeholder="Name"><input type="submit"><input type="hidden"><input type="image" alt="Submit">')
        self.assertEqual(len(page.controls),5)
        self.assertEqual(page.unnamed_controls,1)
    def test_score(self):
        result = Audit("https://example.com")
        self.assertIsNone(result.score)
        result.add("x", "pass", "x", "x")
        result.add("y", "warn", "y", "y")
        result.add("z", "fail", "z", "z")
        result.add("n", "info", "n", "n")
        self.assertEqual(result.score, 50)
        self.assertEqual(result.to_dict()["summary"]["info"], 1)
    def test_cli_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            html = Path(tmp)/"audit.html"
            js = Path(tmp)/"audit.json"
            proc = subprocess.run([sys.executable,"-m","jm_web_audit",self.url,"--html",str(html),"--json",str(js),"--max-links","0"],capture_output=True,text=True)
            self.assertEqual(proc.returncode,0,proc.stderr)
            self.assertEqual(json.loads(js.read_text())["target"],self.url+"/")
            self.assertIn("JM Web Audit",html.read_text())
    def test_cli_min_score(self):
        score = audit(self.url, max_links=0).score
        self.assertIsNotNone(score)
        self.assertLess(score, 100)
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)/"report.json"
            args = [sys.executable, "-m", "jm_web_audit", self.url, "--max-links", "0", "--json", str(output), "--min-score"]
            equal = subprocess.run(args+[str(score)], capture_output=True, text=True)
            self.assertEqual(equal.returncode, 0, equal.stderr)
            below = subprocess.run(args+["100"], capture_output=True, text=True)
            self.assertEqual(below.returncode, 1)
            self.assertIn("minimum 100", below.stderr)
            self.assertEqual(json.loads(output.read_text())["score"], score)
    def test_cli_min_score_invalid(self):
        proc = subprocess.run([sys.executable, "-m", "jm_web_audit", self.url, "--min-score", "101"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Minimum score", proc.stderr)
        self.assertEqual(Fixture.requests, [])
    def test_cli_error(self):
        proc = subprocess.run([sys.executable,"-m","jm_web_audit",self.url+"/bad"],capture_output=True,text=True)
        self.assertEqual(proc.returncode,1)
        self.assertIn("HTTP 500",proc.stdout)
if __name__ == "__main__":
    unittest.main()
