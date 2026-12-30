"""Read-only HTTP and HTML checks. No JavaScript execution or exploit attempts."""
from __future__ import annotations

import re
import time
import ssl
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit, urljoin
from urllib.request import Request, build_opener, HTTPRedirectHandler
import socket

USER_AGENT = "JM-Web-Audit/0.1 (+read-only website checks)"
MAX_BODY = 2_000_000

@dataclass
class Check:
    id: str
    status: str
    title: str
    detail: str
    recommendation: str = ""

@dataclass
class Fetch:
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    elapsed_ms: int
    truncated: bool = False

@dataclass
class Audit:
    target: str
    final_url: str = ""
    checked_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    checks: list[Check] = field(default_factory=list)
    links: list[dict] = field(default_factory=list)
    def add(self, id, status, title, detail, recommendation=""):
        self.checks.append(Check(id, status, title, detail, recommendation))
    @property
    def score(self):
        relevant = [c for c in self.checks if c.status in ("pass", "warn", "fail")]
        if not relevant:
            return None
        return round(100 * sum({"pass": 1, "warn": .5, "fail": 0}[c.status] for c in relevant) / len(relevant))
    def to_dict(self):
        result = asdict(self)
        result["score"] = self.score
        result["summary"] = {status: sum(c.status == status for c in self.checks) for status in ("pass", "warn", "fail", "info", "skip")}
        return result

def normalize_url(value: str) -> str:
    value = value.strip()
    if "://" not in value:
        value = "https://" + value
    if any(ord(c) < 32 or c.isspace() for c in value):
        raise ValueError("URL cannot contain whitespace or control characters.")
    p = urlsplit(value)
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        raise ValueError("Use a valid HTTP(S) URL without embedded credentials.")
    # Validate the port and normalize international domain names.
    port = p.port
    host = p.hostname.encode("idna").decode("ascii")
    if ":" in host:
        host = "[" + host + "]"
    netloc = host + (f":{port}" if port is not None else "")
    return urlunsplit((p.scheme, netloc, p.path or "/", p.query, ""))

def origin(url):
    p = urlsplit(url)
    return p.scheme.lower(), p.hostname, p.port or (443 if p.scheme == "https" else 80)

class SafeRedirect(HTTPRedirectHandler):
    def __init__(self, same_origin=None):
        self.same_origin = same_origin
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        normalized = normalize_url(urljoin(req.full_url, newurl))
        if self.same_origin is not None and origin(normalized) != self.same_origin:
            raise HTTPError(req.full_url, code, "External redirect not followed", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, normalized)

def fetch(url, timeout=8, body_limit=MAX_BODY, method="GET", same_origin=None):
    req = Request(url, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}, method=method)
    opener = build_opener(SafeRedirect(same_origin=same_origin))
    start = time.monotonic()
    try:
        response = opener.open(req, timeout=timeout)
    except HTTPError as e:
        response = e
    with response:
        body = response.read(body_limit + 1) if method != "HEAD" else b""
        headers = {}
        for key, val in response.headers.items():
            low = key.lower()
            headers[low] = headers.get(low, "") + (", " if low in headers else "") + val
        return Fetch(response.geturl(), response.code, headers, body[:body_limit],
                     round((time.monotonic()-start)*1000), len(body)>body_limit)

class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title_parts = []
        self.active_title = False
        self.description = ""
        self.viewport = ""
        self.lang = ""
        self.h1 = 0
        self.images = 0
        self.missing_alt = 0
        self.links = []
        self.resources = []
        self.base = ""
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self.active_title = True
        if tag == "html":
            self.lang = a.get("lang") or ""
        if tag == "h1":
            self.h1 += 1
        if tag == "meta":
            name = (a.get("name") or "").lower()
            if name == "description": self.description = a.get("content") or ""
            if name == "viewport": self.viewport = a.get("content") or ""
        if tag == "img":
            self.images += 1
            if a.get("alt") is None: self.missing_alt += 1
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        if tag == "base" and a.get("href") and not self.base:
            self.base = a["href"]
        if tag in ("img", "script", "iframe", "audio", "video", "source"):
            if a.get("src"): self.resources.append(a["src"])
        if tag == "link" and "stylesheet" in (a.get("rel") or "").lower().split():
            if a.get("href"): self.resources.append(a["href"])
    def handle_endtag(self, tag):
        if tag == "title":
            self.active_title = False
    def handle_data(self, data):
        if self.active_title: self.title_parts.append(data)

def decode_html(f):
    match = re.search(r"charset\s*=\s*['\"]?([\w.-]+)", f.headers.get("content-type", ""), re.I)
    try: return f.body.decode(match.group(1) if match else "utf-8", "replace")
    except LookupError: return f.body.decode("utf-8", "replace")

def check_tls(a, url, timeout):
    p = urlsplit(url)
    if p.scheme != "https":
        a.add("tls_expiry", "skip", "TLS certificate expiration", "Final URL is not HTTPS.")
        return
    try:
        with socket.create_connection((p.hostname, p.port or 443), timeout=timeout) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=p.hostname) as secure:
                expiry = secure.getpeercert().get("notAfter")
        if not expiry:
            raise ValueError("No expiry returned")
        days = (ssl.cert_time_to_seconds(expiry) - time.time()) / 86400
        a.add("tls_expiry", "pass" if days >= 30 else "warn", "TLS certificate expiration",
              f"Certificate expires in approximately {int(days)} days.", "Renew before expiry." if days < 30 else "")
    except (OSError, ValueError) as e:
        a.add("tls_expiry", "info", "TLS certificate expiration", f"Could not independently inspect certificate: {type(e).__name__}.")

def audit(url, timeout=8, max_links=12, check_certificate=True):
    url = normalize_url(url)
    a = Audit(url)
    try:
        f = fetch(url, timeout=timeout)
    except (OSError, URLError, ValueError) as e:
        a.add("http", "fail", "HTTP response", f"Request failed: {e}", "Verify DNS, TLS, and website availability.")
        return a
    a.final_url = f.url
    ok = 200 <= f.status < 300
    a.add("http", "pass" if ok else "fail", "HTTP response", f"HTTP {f.status} from final URL.",
          "Check server, access rules, and routing." if not ok else "")
    secure = urlsplit(f.url).scheme == "https"
    a.add("https", "pass" if secure else "warn", "HTTPS transport", "Final URL uses HTTPS." if secure else "Final URL uses HTTP.",
          "Enable HTTPS and redirect HTTP to HTTPS." if not secure else "")
    a.add("response_time", "info", "HTTP fetch time", f"{f.elapsed_ms} ms for the sampled response. This is not a browser performance metric.")
    a.add("response_size", "info", "HTML/body bytes sampled", f"{len(f.body):,} bytes" + (" (cap reached)" if f.truncated else ""))
    if check_certificate:
        check_tls(a, f.url, timeout)
    if not ok:
        a.add("html", "skip", "Page analysis", "Skipping page checks on a non-success response.")
        return a
    h = f.headers
    checks = [
        ("csp", "Content-Security-Policy", bool(h.get("content-security-policy")), "Consider a tested CSP to reduce script injection impact."),
        ("nosniff", "X-Content-Type-Options", h.get("x-content-type-options", "").strip().lower() == "nosniff", "Set X-Content-Type-Options: nosniff."),
        ("referrer", "Referrer-Policy", bool(h.get("referrer-policy")), "Choose a referrer policy appropriate to your application."),
        ("framing", "Framing protection", bool(re.search(r"(?:^|;)\s*frame-ancestors\s+[^;]+", h.get("content-security-policy", ""), re.I)) or h.get("x-frame-options", "").strip().upper() in ("DENY", "SAMEORIGIN"), "Consider CSP frame-ancestors or X-Frame-Options."),
    ]
    if secure:
        checks.append(("hsts", "Strict-Transport-Security", bool(re.search(r"\bmax-age\s*=\s*[1-9][0-9]*", h.get("strict-transport-security", ""), re.I)), "Enable HSTS after verifying HTTPS coverage."))
    for key, title, present, suggestion in checks:
        a.add(key, "pass" if present else "warn", title, "Expected signal present; effectiveness was not validated." if present else "Expected signal missing or not recognized.", "" if present else suggestion)
    if "html" not in h.get("content-type", "").lower():
        a.add("html", "skip", "Page analysis", "Response is not identified as HTML.")
        return a
    page = Page()
    page.feed(decode_html(f))
    title = " ".join(" ".join(page.title_parts).split())
    for key, label, good, detail, suggestion in [
        ("title", "Document title", bool(title), title[:200] or "Title not found.", "Provide a descriptive document title."),
        ("description", "Meta description", bool(page.description.strip()), "Meta description found." if page.description.strip() else "Meta description not found.", "Add a concise, accurate description."),
        ("viewport", "Mobile viewport", bool(re.search(r"width\s*=\s*device-width", page.viewport, re.I)), page.viewport or "Viewport declaration not found.", "Use a responsive viewport and test the site on real devices."),
        ("language", "Document language", bool(page.lang.strip()), page.lang or "HTML lang not found.", "Declare the primary page language."),
        ("heading", "Primary heading", page.h1 == 1, f"{page.h1} H1 element(s) in the sampled HTML.", "Review the heading hierarchy for clarity."),
        ("alt", "Image alternative text", page.missing_alt == 0, f"{page.missing_alt} of {page.images} images missing the alt attribute.", "Add suitable alternatives; use empty alt for decorative images."),
    ]:
        a.add(key, ("info" if f.truncated else ("pass" if good else "warn")), label, detail + (" (partial HTML)" if f.truncated else ""), "" if good else suggestion)
    base = urljoin(f.url, page.base) if page.base else f.url
    mixed = [x for x in page.resources if urlsplit(urljoin(base, x)).scheme == "http"] if secure else []
    if secure:
        a.add("mixed", "info" if f.truncated else ("warn" if mixed else "pass"), "Mixed-content references", f"{len(mixed)} explicit HTTP resource reference(s) in sampled HTML.", "Review and serve resources over HTTPS." if mixed else "")
    if max_links <= 0:
        a.add("links", "skip", "Internal link sample", "Link requests disabled.")
        return a
    seen = set()
    for raw in page.links:
        if raw.startswith("#"):
            continue
        try:
            link = normalize_url(urljoin(base, raw))
            if origin(link) != origin(f.url) or link in seen or link == f.url:
                continue
        except (ValueError, UnicodeError):
            continue
        # Avoid common state-changing/logout endpoints and query-string links.
        p = urlsplit(link)
        if p.query or re.search(r"/(?:logout|signout|sign-out|delete|remove|unsubscribe)(?:/|$)", p.path, re.I):
            continue
        seen.add(link)
        if len(seen) > max_links:
            break
        try:
            item = fetch(link, timeout=timeout, body_limit=0, same_origin=origin(f.url))
            state = "reachable" if 200 <= item.status < 300 else ("broken" if item.status in (404, 410) else "unverified")
            a.links.append({"url":link, "status": item.status, "result":state})
        except (OSError, URLError, ValueError):
            a.links.append({"url":link, "status":None, "result":"unverified"})
    broken = sum(x["result"] == "broken" for x in a.links)
    uncertain = sum(x["result"] == "unverified" for x in a.links)
    status = "warn" if broken else ("info" if uncertain or not a.links else "pass")
    a.add("links", status, "Internal link sample", f"{len(a.links)} checked; {broken} returned 404/410; {uncertain} unverified.", "Review sampled broken links and inaccessible responses." if broken or uncertain else "")
    return a
