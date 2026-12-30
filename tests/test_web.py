import http.client
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode
from unittest.mock import patch
from jm_web_audit.core import Audit
from jm_web_audit.web import AuditServer, MAX_REPORTS

class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = AuditServer(0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)
    def request(self, method, path, fields=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        data = urlencode(fields) if fields is not None else None
        h = {"Content-Type":"application/x-www-form-urlencoded"} if fields is not None else {}
        h.update(headers or {})
        try:
            conn.request(method, path, body=data, headers=h)
            res=conn.getresponse()
            return res.status,dict(res.getheaders()),res.read().decode("utf-8")
        finally:
            conn.close()
    def form(self, **updates):
        return {"url":"https://example.com","token":self.server.token,"links":"0","timeout":"3","authorized":"yes","tls":"yes",**updates}
    def fixture(self):
        result=Audit("https://example.com/<script>")
        result.final_url="https://example.com/"
        result.add("http","pass","HTTP response","HTTP 200")
        result.add("form","warn","Field & test","<img src=x onerror='alert(1)'>","Add label")
        return result
    def test_home(self):
        status,headers,body=self.request("GET","/")
        self.assertEqual(status,200)
        self.assertIn("New audit",body)
        self.assertIn(self.server.token,body)
        self.assertIn("frame-ancestors 'none'",headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"],"no-store")
    def test_host_restriction(self):
        self.assertEqual(self.request("GET","/",headers={"Host":"untrusted.test"})[0],403)
    def test_csrf(self):
        with patch("jm_web_audit.web.audit") as audit_mock:
            self.assertEqual(self.request("POST","/audit",self.form(token="wrong"))[0],403)
            self.assertEqual(self.request("POST","/audit",self.form(),{"Origin":"https://other.test"})[0],403)
            self.assertEqual(self.request("POST","/audit",self.form(),{"Sec-Fetch-Site":"cross-site"})[0],403)
            audit_mock.assert_not_called()
    def test_requires_authorization(self):
        with patch("jm_web_audit.web.audit") as audit_mock:
            self.assertEqual(self.request("POST","/audit",self.form(authorized="no"))[0],400)
            audit_mock.assert_not_called()
    def test_invalid_options(self):
        with patch("jm_web_audit.web.audit") as audit_mock:
            self.assertEqual(self.request("POST","/audit",self.form(links="9999"))[0],400)
            self.assertEqual(self.request("POST","/audit",self.form(url="ftp://example.com"))[0],400)
            audit_mock.assert_not_called()
    def test_pipeline_and_downloads(self):
        result=self.fixture()
        with patch("jm_web_audit.web.audit",return_value=result) as audit_mock:
            status, headers, _=self.request("POST","/audit",self.form())
            self.assertEqual(status,303)
            audit_mock.assert_called_once_with("https://example.com/",timeout=3,max_links=0,check_certificate=True)
        loc=headers["Location"]
        status, _, body=self.request("GET",loc)
        self.assertEqual(status,200)
        self.assertIn("Audit results",body)
        self.assertIn("Field &amp; test", body)
        self.assertNotIn("<img src=x onerror",body)
        self.assertIn("&lt;img src=x",body)
        _,_,filtered=self.request("GET",loc+"?status=warn")
        self.assertIn("Field &amp; test",filtered)
        self.assertNotIn("<strong>HTTP response</strong>",filtered)
        self.assertEqual(self.request("GET",loc+"?status=invalid")[0],400)
        ident=loc.split("/")[-1]
        status,headers,body=self.request("GET",f"/download/{ident}/report.json")
        self.assertEqual(status,200)
        self.assertEqual(json.loads(body),result.to_dict())
        self.assertIn("attachment",headers["Content-Disposition"])
        status,headers,body=self.request("GET",f"/download/{ident}/report.html")
        self.assertEqual(status,200)
        self.assertIn("JM Web Audit",body)
        self.assertNotIn("<img src=x onerror",body)
    def test_real_local_audit(self):
        class Fixture(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type","text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(b'<html lang="en"><title>Local fixture</title><h1>Hello</h1><label>Name<input></label></html>')
        target=ThreadingHTTPServer(("127.0.0.1",0),Fixture)
        thread=threading.Thread(target=target.serve_forever,daemon=True)
        thread.start()
        try:
            url=f"http://127.0.0.1:{target.server_port}"
            status,headers,_=self.request("POST","/audit",self.form(url=url,tls="no"))
            self.assertEqual(status,303)
            path=headers["Location"]
            status,_,body=self.request("GET",path)
            self.assertEqual(status,200)
            self.assertIn("Local fixture",body)
            report_id=path.split("/")[-1]
            status,_,json_body=self.request("GET",f"/download/{report_id}/report.json")
            self.assertEqual(status,200)
            val=json.loads(json_body)
            self.assertEqual(val["final_url"],url+"/")
            self.assertEqual(next(c["status"] for c in val["checks"] if c["id"]=="form_labels"),"pass")
        finally:
            target.shutdown();target.server_close();thread.join(timeout=2)
    def test_busy(self):
        self.assertTrue(self.server.scanning.acquire(blocking=False))
        try:
            with patch("jm_web_audit.web.audit") as audit_mock:
                self.assertEqual(self.request("POST","/audit",self.form())[0],429)
                audit_mock.assert_not_called()
        finally:
            self.server.scanning.release()
    def test_retention(self):
        first=self.server.put(self.fixture())
        for _ in range(MAX_REPORTS):
            self.server.put(self.fixture())
        self.assertIsNone(self.server.get(first))
        self.assertLessEqual(len(self.server.reports),MAX_REPORTS)
        self.assertEqual(self.request("GET",f"/results/{first}")[0],404)

if __name__=="__main__":
    unittest.main()
