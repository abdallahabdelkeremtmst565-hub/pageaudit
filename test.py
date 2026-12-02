import json, os, tempfile, threading, unittest, http.server, functools
import pageaudit as pa

GOOD = '''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>%s page title here</title><meta name="description" content="A long enough description of this page so that it sits inside the recommended range of text.">
<link rel="canonical" href="https://x.test/%s"><meta property="og:title" content="t"><meta property="og:image" content="i.png"></head>
<body><h1>Hello</h1><a href="privacy.html">Privacy policy</a><img src="i.png" alt="pic" width="10" height="10">%s</body></html>'''
BAD = '<html><head><script src="https://www.google-analytics.com/a.js"></script></head><body><h1>a</h1><h1>b</h1><img src="gone.png"><a href="missing.html">x</a></body></html>'

def w(root, name, text, mode="w"):
    p = os.path.join(root, name); os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, mode) as f: f.write(text)

def good_site(root):
    w(root, "index.html", GOOD % ("Home", "", '<a href="about.html">about</a>'))
    w(root, "about.html", GOOD % ("About", "about.html", ''))
    w(root, "i.png", b"\x89PNG" + b"0" * 20, "wb")
    w(root, "privacy.html", GOOD.replace("<a href=\"privacy.html\">Privacy policy</a>", "") % ("Privacy", "privacy.html", "")); w(root, "sitemap.xml", "<urlset/>"); w(root, "robots.txt", "User-agent: *\n")

def codes(r): return [f["code"] for f in r["findings"]]

class Local(unittest.TestCase):
    def setUp(self): self.d = tempfile.mkdtemp(); self.old = pa.time.sleep
    def test_clean_site_scores_100(self):
        good_site(self.d); r = pa.audit(self.d, delay=0)
        self.assertEqual(r["findings"], []); self.assertEqual(r["score"], 100); self.assertEqual(r["pages"], 3)
    def test_planted_defects_found(self):
        good_site(self.d); w(self.d, "index.html", GOOD % ("Home", "", '<a href="bad.html">b</a>'))
        w(self.d, "bad.html", BAD)
        c = codes(pa.audit(self.d, delay=0))
        for want in ["title-missing", "meta-description", "viewport", "html-lang", "h1", "trackers", "broken-image", "broken-link", "img-alt", "canonical", "open-graph"]:
            self.assertIn(want, c)
    def test_missing_sitemap_robots(self):
        good_site(self.d); os.remove(os.path.join(self.d, "sitemap.xml")); os.remove(os.path.join(self.d, "robots.txt"))
        c = codes(pa.audit(self.d, delay=0)); self.assertIn("sitemap", c); self.assertIn("robots", c)
    def test_duplicate_titles(self):
        good_site(self.d); w(self.d, "about.html", GOOD % ("Home", "about.html", ""))
        self.assertIn("title-duplicate", codes(pa.audit(self.d, delay=0)))
    def test_noindex_and_lengths(self):
        good_site(self.d); w(self.d, "index.html", '<html lang="en"><head><title>Hi</title><meta name="robots" content="noindex"><meta name="viewport" content="x"></head><body><h1>a</h1></body></html>')
        c = codes(pa.audit(self.d, delay=0)); self.assertIn("noindex", c); self.assertIn("title-length", c)
    def test_malformed_html_does_not_crash(self):
        good_site(self.d); w(self.d, "index.html", "<html><head><title>x<meta <<< <a href=")
        pa.audit(self.d, delay=0)
    def test_empty_folder(self):
        r = pa.audit(self.d, delay=0); self.assertIn("broken-link", codes(r))
    def test_path_traversal_ignored(self):
        good_site(self.d); w(self.d, "index.html", GOOD % ("Home", "", '<a href="../../../../etc/passwd">x</a><a href="/../../etc/hosts">y</a>'))
        r = pa.audit(self.d, delay=0)
        self.assertEqual(r["pages"], 2)
    def test_page_cap(self):
        links = "".join('<a href="p%d.html">p</a>' % i for i in range(20))
        good_site(self.d); w(self.d, "index.html", GOOD % ("Home", "", links))
        for i in range(20): w(self.d, "p%d.html" % i, GOOD % ("P%d" % i, "", ""))
        self.assertEqual(pa.audit(self.d, max_pages=5, delay=0)["pages"], 5)
    def test_score_cap_per_check(self):
        good_site(self.d); links = "".join('<a href="n%d.html">p</a>' % i for i in range(30))
        w(self.d, "index.html", GOOD % ("Home", "", links))
        r = pa.audit(self.d, delay=0)
        self.assertEqual(r["score"], 100 - 3 * 8)  # 30 broken links count 3 times
    def test_html_report_escapes(self):
        good_site(self.d); w(self.d, "index.html", GOOD % ("Home", "", '<a href="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;.html">x</a>'))
        r = pa.audit(self.d, delay=0); h = pa.to_html(r)
        self.assertNotIn("<script>alert", h)
    def test_cli_outputs_and_fail_under(self):
        good_site(self.d); w(self.d, "bad.html", BAD); w(self.d, "index.html", GOOD % ("Home", "", '<a href="bad.html">b</a>'))
        out = os.path.join(self.d, "r.html"); js = os.path.join(self.d, "r.json")
        self.assertEqual(pa.main([self.d, "--delay", "0", "--html", out, "--json", js, "--fail-under", "99"]), 1)
        self.assertEqual(pa.main([self.d, "--delay", "0", "--fail-under", "1"]), 0)
        self.assertTrue(os.path.getsize(out) > 500); self.assertIn("score", json.load(open(js)))

class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass

class Served(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(); good_site(cls.d)
        w(cls.d, "index.html", GOOD % ("Home", "", '<a href="about.html">a</a><a href="nope.html">n</a><a href="https://other.test/x">o</a><a href="private/">p</a>'))
        w(cls.d, "robots.txt", "User-agent: *\nDisallow: /private/\n"); w(cls.d, "private/index.html", GOOD % ("Secret", "", ""))
        cls.s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=cls.d))
        cls.port = cls.s.server_address[1]; threading.Thread(target=cls.s.serve_forever, daemon=True).start()
    @classmethod
    def tearDownClass(cls): cls.s.shutdown()
    def test_private_address_refused_by_default(self):
        with self.assertRaises(SystemExit): pa.audit("http://127.0.0.1:%d/" % self.port, delay=0)
    def test_url_audit_finds_broken_and_respects_robots(self):
        r = pa.audit("http://127.0.0.1:%d/" % self.port, delay=0, allow_private=True)
        self.assertIn("broken-link", codes(r))
        self.assertEqual(r["pages"], 3)  # index + about; /private/ is disallowed, other.test is not fetched
        self.assertNotIn("Secret", json.dumps(r))
    def test_unreachable_host(self):
        r = pa.audit("http://127.0.0.1:1/", delay=0, allow_private=True)   # robots.txt unreachable too: fail closed
        self.assertIn("robots", codes(r)); self.assertTrue(any("fail closed" in f["message"] for f in r["findings"]))


class V0218(unittest.TestCase):
    """Pally v0.2.18: IPv6 origin keys never collide; a rate-limited start page is 'incomplete' (score/passed null, exit 2), not a 0-score FAIL."""

    def test_ipv6_origin_no_collision(self):
        self.assertEqual(pa.norm_netloc("http", "[2001:db8::1]:8080"), "[2001:db8::1]:8080")
        self.assertEqual(pa.norm_netloc("http", "[2001:db8::1:8080]"), "[2001:db8::1:8080]")   # no port: the last group is part of the address
        self.assertNotEqual(pa.norm_netloc("http", "[2001:db8::1]:8080"), pa.norm_netloc("http", "[2001:db8::1:8080]"))   # the v0.2.17 collision
        self.assertEqual(pa.norm_origin("https", "[2001:DB8::1]:443"), ("2001:db8::1", None))   # case folded, default port dropped
        self.assertEqual(pa.norm_origin("http", "EXAMPLE.com:80"), ("example.com", None))
        src = object.__new__(pa.Source); src.origin = ("http",) + pa.norm_origin("http", "[2001:db8::1]:8080")   # no network
        self.assertTrue(src.same_origin("http://[2001:DB8::1]:8080/x"))
        self.assertFalse(src.same_origin("http://[2001:db8::1:8080]/x"))   # different origin: not same-host
        self.assertFalse(src.same_origin("http://[2001:db8::1]/x"))

    def test_start_429_is_incomplete(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(429); self.end_headers()
            def log_message(self, *a): pass
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        url = "http://127.0.0.1:%d/" % s.server_address[1]
        try:
            r = pa.audit(url, delay=0, allow_private=True)
            self.assertEqual(r["status"], "incomplete")
            self.assertIsNone(r["score"]); self.assertIsNone(r["passed"])   # not 0, not False: the audit did not run
            self.assertTrue(any(f["code"] == "unverified-page" and "429" in f["message"] for f in r["findings"]))
            self.assertFalse(any(f["code"].startswith("hdr-") or f["code"] == "cookie-first-load" for f in r["findings"]), [f["code"] for f in r["findings"]])   # zero pages audited: no header grading (Pally)
            page = pa.to_html(r)   # renders without crashing on a null score
            self.assertIn("n.a.", page); self.assertIn("INCOMPLETE", page); self.assertNotIn(">0</div>", page)
            import contextlib, io as _io
            buf = _io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = pa.main([url, "--allow-private", "--delay", "0"])
            self.assertEqual(rc, 2)   # distinct from pass (0) and fail (1): CI must not read rate limiting as a defect
            self.assertIn("INCOMPLETE", buf.getvalue())
        finally: s.shutdown(); s.server_close()

    def test_clean_run_stays_complete(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "index.html"), "w") as f:
            f.write('<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1></body></html>')
        r = pa.audit(d)
        self.assertEqual(r["status"], "complete"); self.assertIsNotNone(r["score"]); self.assertIsNotNone(r["passed"])

class Csv(unittest.TestCase):
    def test_csv_export_and_formula_guard(self):
        import csv
        d = tempfile.mkdtemp(); good_site(d); w(d, "index.html", GOOD % ("Home", "", '<a href="=cmd.html">x</a>'))
        out = os.path.join(d, "f.csv"); pa.main([d, "--delay", "0", "--csv", out])
        rows = list(csv.reader(open(out, encoding="utf-8-sig")))   # utf-8-sig: the file starts with a BOM for Excel
        self.assertEqual(rows[0][:5], ["severity", "code", "message", "page", "fix"]); self.assertTrue(len(rows) > 1)
        for r in rows[1:]:
            for c in r: self.assertFalse(c[:1] in "=+@")
    def test_safe(self):
        self.assertEqual(pa.safe("=1+1"), "'=1+1"); self.assertEqual(pa.safe("ok"), "ok")

import socket, time, re as _re

class HdrHandler(http.server.BaseHTTPRequestHandler):
    routes = {}
    def log_message(self, *a): pass
    def do_GET(self):
        r = self.routes.get(self.path.split("?")[0])
        if r is None: self.send_response(404); self.end_headers(); return
        status, headers, body = r
        self.send_response(status)
        for k, v in headers: self.send_header(k, v)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

def serve(routes):
    HdrHandler.routes = routes
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HdrHandler)
    threading.Thread(target=s.serve_forever, daemon=True).start(); return s, "http://127.0.0.1:%d" % s.server_address[1]

PAGE = (GOOD % ("Home", "", '<script src="https://cdn.x.test/jquery-1.11.0.min.js"></script><a href="/go?next=https://evil.test/x">g</a><form><input name="q"></form>')).encode()

class Standards(unittest.TestCase):
    def test_headers_cookies_cors_and_exposed_files(self):
        s, base = serve({"/": (200, [("Content-Type", "text/html"), ("Server", "nginx/1.18.0"), ("Set-Cookie", "sid=1"),
                                      ("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")], PAGE),
                         "/.env": (200, [("Content-Type", "text/plain")], b"DB_PASSWORD=x\n"),
                         "/.git/HEAD": (200, [("Content-Type", "text/html")], b"<html>soft 404</html>")})
        try:
            r = pa.audit(base + "/", delay=0, allow_private=True); c = codes(r)
            for want in ["hdr-csp", "hdr-nosniff", "hdr-frame", "hdr-referrer", "hdr-permissions", "hdr-server", "cors-wildcard",
                         "cookie-flags", "cookie-first-load", "exposed-file", "sri-missing", "old-library", "open-redirect", "form-label"]:
                self.assertIn(want, c)
            ex = [f for f in r["findings"] if f["code"] == "exposed-file"]
            self.assertEqual(len(ex), 1)                      # .env only; soft-404 html for .git/HEAD ignored
            self.assertTrue(all(f["standard"] and f["source"].startswith("https://") for f in r["findings"] if f["code"].startswith("hdr-")))
        finally: s.shutdown(); s.server_close()
    def test_secure_site_has_no_header_findings(self):
        h = [("Content-Type", "text/html"), ("Content-Security-Policy", "default-src 'self'"), ("X-Content-Type-Options", "nosniff"),
             ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"), ("Permissions-Policy", "camera=()")]
        s, base = serve({"/": (200, h, (GOOD % ("Home", "", "")).encode())})
        try: self.assertFalse([c for c in codes(pa.audit(base + "/", delay=0, allow_private=True)) if c.startswith(("hdr-", "cookie", "cors")) and c != "hdr-server"])
        finally: s.shutdown(); s.server_close()
    def test_wcag_zoom_and_link_text(self):
        d = tempfile.mkdtemp(); good_site(d)
        w(d, "index.html", GOOD.replace('width=device-width', 'width=device-width, user-scalable=no') % ("Home", "", '<a href="privacy.html">click here</a><a href="privacy.html"></a>'))
        c = codes(pa.audit(d, delay=0)); self.assertIn("zoom-blocked", c); self.assertIn("link-text", c)
    def test_strict_mode(self):
        d = tempfile.mkdtemp(); good_site(d); w(d, "index.html", GOOD % ("Home", "", '<a href="privacy.html">p</a><img src="i.png" alt="x">'))
        n = pa.audit(d, delay=0); s = pa.audit(d, delay=0, strict=True)
        self.assertEqual(n["pass_threshold"], 80); self.assertEqual(s["pass_threshold"], 90)
        self.assertLessEqual(s["score"], n["score"])
        w(d, "bad.html", BAD); w(d, "index.html", GOOD % ("Home", "", '<a href="bad.html">b</a>'))
        self.assertEqual(pa.main([d, "--delay", "0", "--strict"]), 1)
    def test_report_cites_source_urls_and_escapes(self):
        d = tempfile.mkdtemp(); good_site(d); w(d, "bad.html", BAD); w(d, "index.html", GOOD % ("Home", "", '<a href="bad.html">b</a>'))
        h = pa.to_html(pa.audit(d, delay=0)); self.assertIn("https://www.w3.org/TR/WCAG22/", h); self.assertNotIn("javascript:", h)

class Hardening(unittest.TestCase):
    def test_cgnat_and_special_ranges_refused(self):
        for ip in ["100.64.0.1", "100.127.255.254", "127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "0.0.0.0", "198.18.0.1", "240.0.0.1"]:
            self.assertFalse(pa.ip_ok(ip, False), ip)
        self.assertTrue(pa.ip_ok("93.184.216.34", False)); self.assertTrue(pa.ip_ok("100.64.0.1", True))
    def test_resolution_happens_once_and_connects_to_pinned_ip(self):
        s, base = serve({"/": (200, [("Content-Type", "text/html")], b"<html></html>"), "/robots.txt": (404, [], b"")})
        calls = []; real = socket.getaddrinfo
        def spy(host, *a, **k): calls.append(host); return real(host, *a, **k)
        socket.getaddrinfo = spy
        try:
            src = pa.Source(base.replace("127.0.0.1", "localhost") + "/", delay=0, allow_private=True)
            n_after_init = len([c for c in calls if c == "localhost"]); src.fetch(src.start); src.fetch(src.start + "x")
            self.assertEqual(len([c for c in calls if c == "localhost"]), n_after_init)   # no lookups while fetching
            self.assertTrue(set(src.ip) <= {"127.0.0.1", "::1"})
        finally: socket.getaddrinfo = real; s.shutdown()
    def test_total_deadline_stops_slow_drip(self):
        srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
        def drip():
            while True:
                try: c, _ = srv.accept()
                except OSError: return
                def run(c=c):
                    try:
                        c.recv(4096); c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n")
                        for _ in range(100): c.sendall(b"<p>x</p>"); time.sleep(0.3)
                    except Exception: pass
                threading.Thread(target=run, daemon=True).start()
        threading.Thread(target=drip, daemon=True).start()
        t0 = time.time()
        src = pa.Source("http://127.0.0.1:%d/" % port, delay=0, allow_private=True, deadline=1.5)
        st = src._get("http://127.0.0.1:%d/page" % port)[0]
        srv.close()
        self.assertEqual(st, 0); self.assertLess(time.time() - t0, 6)
    def test_cross_host_redirect_label(self):
        s, base = serve({"/": (200, [("Content-Type", "text/html")], (GOOD % ("Home", "", '<a href="/out">o</a>')).encode()),
                         "/out": (302, [("Location", "http://elsewhere.invalid/x")], b"")})
        try:
            r = pa.audit(base + "/", delay=0, allow_private=True)
            msgs = [f["message"] for f in r["findings"] if f["code"] == "broken-link"]
            self.assertTrue(any("Redirect to another host, not followed" in m for m in msgs)); self.assertFalse(any("status 0" in m for m in msgs))
        finally: s.shutdown(); s.server_close()
    def test_cache_is_capped(self):
        d = tempfile.mkdtemp(); good_site(d); old = pa.CACHE_BUDGET; pa.CACHE_BUDGET = 100
        try:
            src = pa.Source(d, delay=0); src.fetch("/index.html"); src.fetch("/about.html"); self.assertLessEqual(src.cached, 100)
        finally: pa.CACHE_BUDGET = old

class V021(unittest.TestCase):
    def test_query_variants_not_crawled_twice(self):
        s, base = serve({"/": (200, [("Content-Type", "text/html")], (GOOD % ("Home", "", '<a href="/?a=1">x</a><a href="/?a=2">y</a><a href="/">z</a>')).encode())})
        try: self.assertEqual(pa.audit(base + "/?utm=1", delay=0, allow_private=True)["pages"], 1)
        finally: s.shutdown(); s.server_close()
    def test_ipv6_special_ranges_refused(self):
        for ip in ["64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b:1::1", "fec0::1", "ff02::1", "2002:7f00:1::", "fc00::1", "2001::1"]:
            self.assertFalse(pa.ip_ok(ip, False), ip)
        self.assertTrue(pa.ip_ok("2606:4700:4700::1111", False)); self.assertTrue(pa.ip_ok("64:ff9b::808:808", False))
    def test_redirect_loop_wording(self):
        s, base = serve({"/": (200, [("Content-Type", "text/html")], (GOOD % ("Home", "", '<a href="/loop">l</a>')).encode()),
                         "/loop": (302, [("Location", "/loop")], b"")})
        try:
            m = [f["message"] for f in pa.audit(base + "/", delay=0, allow_private=True)["findings"] if f["code"] == "broken-link"]
            self.assertTrue(any("Redirect loop or too many redirects" in x for x in m), m)
        finally: s.shutdown(); s.server_close()
    def test_sri_on_analytics_hosts_skipped_and_low(self):
        d = tempfile.mkdtemp(); good_site(d)
        w(d, "index.html", GOOD % ("Home", "", '<script src="https://cloud.umami.is/script.js"></script><script src="https://cdn.x.test/lib-1.0.js"></script><a href="privacy.html">p</a>'))
        f = [x for x in pa.audit(d, delay=0)["findings"] if x["code"] == "sri-missing"]
        self.assertEqual(len(f), 1); self.assertEqual(f[0]["severity"], "low"); self.assertIn("cdn.x.test", f[0]["message"])
    def test_total_deadline_stops_crawl(self):
        d = tempfile.mkdtemp(); good_site(d)
        r = pa.audit(d, delay=0, total_deadline=-1); self.assertEqual(r["pages"], 0)
    def test_ipv6_unreachable_falls_back(self):
        got = []
        class C:
            pass
        real = pa.socket.create_connection
        def fake(addr, timeout=None):
            got.append(addr[0])
            if addr[0] == "::2": raise OSError("unreachable")
            raise OSError("stop")
        pa.socket.create_connection = fake
        try:
            with self.assertRaises(OSError): pa._connect(["::2", "192.0.2.1"], 80, 1)
        finally: pa.socket.create_connection = real
        self.assertEqual(got, ["::2", "192.0.2.1"])

class V022(unittest.TestCase):
    def test_unreachable_start_page_fails(self):
        r = pa.audit("http://127.0.0.1:1/", delay=0, allow_private=True)
        self.assertEqual(r["pages"], 0); self.assertFalse(r["passed"]); self.assertEqual(r["score"], 0)
        self.assertEqual(pa.main(["http://127.0.0.1:1/", "--allow-private", "--delay", "0"]), 1)
    def test_empty_folder_fails(self):
        r = pa.audit(tempfile.mkdtemp(), delay=0); self.assertFalse(r["passed"])

class Pally66a6882(unittest.TestCase):
    """Robots failure modes, query-variant request counting, CSV whitespace cells, crawl limits,
    heuristic-vs-standards labeling."""
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(); good_site(cls.d)
        cls.s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=cls.d))
        cls.port = cls.s.server_address[1]; threading.Thread(target=cls.s.serve_forever, daemon=True).start()
    @classmethod
    def tearDownClass(cls): cls.s.shutdown()

    def _with_robots(self, handler):
        d = tempfile.mkdtemp(); good_site(d)
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, "http://127.0.0.1:%d/" % s.server_address[1]

    def test_robots_500_disallows_everything(self):
        class H(Quiet):
            def do_GET(self):
                body = b"<html><head><title>x</title></head></html>"
                if self.path == "/robots.txt":
                    self.send_response(500); self.end_headers(); self.wfile.write(b"err"); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(body)
        s, url = self._with_robots(H)
        try:
            r = pa.audit(url, delay=0, allow_private=True)
            self.assertEqual(r["pages"], 0)
            self.assertTrue(any("disallow" in f["message"].lower() for f in r["findings"]))
        finally: s.shutdown(); s.server_close()

    def test_robots_404_allows_crawl(self):
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1></body></html>')
        s, url = self._with_robots(H)
        try:
            r = pa.audit(url, delay=0, allow_private=True)
            self.assertEqual(r["pages"], 1)   # crawled despite missing robots.txt
            self.assertTrue(any(f["code"] == "robots" and "404" in f["message"] for f in r["findings"]))
        finally: s.shutdown(); s.server_close()

    def test_query_variants_fetched_once(self):
        hits = []
        class H(Quiet):
            def do_GET(self):
                hits.append(self.path)
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1><a href="/?a=1">1</a><a href="/?a=2">2</a></body></html>')
        s, url = self._with_robots(H)
        try:
            r = pa.audit(url, delay=0, allow_private=True)
            self.assertEqual(hits.count("/"), 1, hits)   # /?a=1 and /?a=2 normalize to / : one fetch, not three
            self.assertEqual(r["pages"], 1)
        finally: s.shutdown(); s.server_close()

    def test_csv_cells_with_leading_whitespace_and_newlines_are_forced_text(self):
        self.assertEqual(pa.safe(" hello"), "' hello")
        self.assertEqual(pa.safe("\nhello"), "'\nhello")
        self.assertEqual(pa.safe("\thello"), "'\thello")
        self.assertEqual(pa.safe("plain"), "plain")
        import csv as _csv, io as _io
        b = _io.StringIO(); wr = _csv.writer(b, lineterminator="\n")
        wr.writerow([pa.safe(" lead"), pa.safe("line1\nline2")])
        rows = list(_csv.reader(_io.StringIO(b.getvalue())))
        self.assertEqual(rows[0][0], "' lead"); self.assertEqual(rows[0][1], "line1\nline2")   # quotes preserve the newline

    def test_crawl_deadline_stops_the_audit(self):
        d = tempfile.mkdtemp(); good_site(d)
        links = "".join('<a href="p%d.html">p</a>' % i for i in range(50))
        w(d, "index.html", GOOD % ("Home", "", links))
        for i in range(50): w(d, "p%d.html" % i, GOOD % ("P%d" % i, "", ""))
        r = pa.audit(d, delay=0, total_deadline=0)
        self.assertEqual(r["pages"], 0)   # deadline already spent: nothing crawled, never a good score
        self.assertEqual(r["score"], 0)

    def test_link_check_limit(self):
        d = tempfile.mkdtemp(); good_site(d)
        links = "".join('<a href="q%d.dat">q</a>' % i for i in range(30))   # .dat links are not crawled as pages
        w(d, "index.html", GOOD % ("Home", "", links))   # all targets missing: each needs a fresh fetch to judge
        r = pa.audit(d, delay=0, max_link_checks=5)
        self.assertLessEqual(sum(1 for f in r["findings"] if f["code"] == "broken-link"), 5 + 1)   # the cap bounds fresh fetches; start-page check may add one

    def test_userinfo_never_reaches_reports(self):
        r = pa.audit("http://user:sekret@127.0.0.1:%d/" % self.port, delay=0, allow_private=True)
        blob = __import__("json").dumps(r) + pa.to_html(r)
        self.assertNotIn("sekret", blob)
        self.assertNotIn("user@", blob)
        self.assertIn("127.0.0.1", r["target"])
        self.assertEqual(pa.public_target("http://u:p@x.test:8080/a?b=c"), "http://x.test:8080/a?b=c")

    def test_heuristics_are_labeled_not_standards(self):
        d = tempfile.mkdtemp(); good_site(d)
        w(d, "index.html", '<html lang="en"><head><title>Hi</title><meta name="viewport" content="x"></head><body><h1>a</h1><h1>b</h1></body></html>')
        r = pa.audit(d, delay=0)
        h1 = next(f for f in r["findings"] if f["code"] == "h1")
        self.assertEqual(h1["kind"], "heuristic")
        self.assertEqual(h1["standard"], "PageAudit heuristic")
        self.assertNotIn("1.3.1", h1["rule"])
        wcag = [f for f in r["findings"] if f["standard"].startswith("WCAG")]
        self.assertTrue(all(f["kind"] == "standards" for f in wcag))
        self.assertIn("own weighted signal", r["score_note"])
        self.assertIn("heuristic", pa.to_html(r))


try: import openpyxl
except ImportError: openpyxl = None

class PallyV024(unittest.TestCase):
    """Robots: fail closed on network error, every 2xx carries rules. Crawl scope: skipped non-HTML
    links and collapsed query variants are findings and configurable. CSV: every formula marker,
    BOM handling, Unicode whitespace, and a real spreadsheet-library import."""

    def _serve(self, handler):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, "http://127.0.0.1:%d/" % s.server_address[1]

    def test_robots_network_error_fails_closed(self):
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.connection.close(); return   # no HTTP answer at all
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1></body></html>')
        s, url = self._serve(H)
        try:
            r = pa.audit(url, delay=0, allow_private=True)
            self.assertEqual(r["pages"], 0)   # fail closed: without the rules, nothing is fetched
            rob = r["findings"]
            self.assertTrue(any(f["code"] == "robots" and f["severity"] == "high" and "network error" in f["message"] and "fail closed" in f["message"] for f in rob), [f["message"] for f in rob])
            self.assertFalse(any(f["code"] == "broken-link" and "Start page" in f["message"] for f in rob))   # not mislabeled as unreachable
        finally: s.shutdown(); s.server_close()

    def test_robots_2xx_variants(self):
        for status, body, expect_private in ((200, b"User-agent: *\nDisallow: /private/\n", False), (201, b"User-agent: *\nDisallow: /private/\n", False), (206, b"User-agent: *\nDisallow: /private/\n", False), (204, b"", True), (299, b"", True)):   # every 2xx carries the rules; 204/299 with no rules = no restrictions
            hits = []
            class H(Quiet):
                def do_GET(self):
                    hits.append(self.path)
                    if self.path == "/robots.txt":
                        self.send_response(status); self.end_headers()
                        if body: self.wfile.write(body)
                        return
                    self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                    self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1><a href="/private/x.html">p</a></body></html>')
            s, url = self._serve(H)
            try:
                pa.audit(url, delay=0, allow_private=True)
                self.assertEqual("/private/x.html" in hits, expect_private, (status, hits))   # 2xx rules parsed; 204/299 (no rules) = no restrictions
            finally: s.shutdown(); s.server_close()

    def test_robots_429_disallows_everything(self):
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(429); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1></body></html>')
        s, url = self._serve(H)
        try:
            r = pa.audit(url, delay=0, allow_private=True)
            self.assertEqual(r["pages"], 0)   # 429 = full disallow is our conservative choice (RFC 9309 reads 4xx as unavailable = crawl allowed; only 5xx forces disallow)
            self.assertEqual(r["status"], "incomplete")   # rate-limited is not a site defect: no score, no pass/fail (Pally)
            self.assertIsNone(r["score"]); self.assertIsNone(r["passed"])
            self.assertTrue(any(f["code"] == "robots" and "429" in f["message"] and "unavailable" in f["message"] and "conservatively" in f["message"] for f in r["findings"]), [f["message"] for f in r["findings"]])   # worded as unavailable AND named as our choice, never an RFC claim, never "disallows this agent"
        finally: s.shutdown(); s.server_close()

    def test_crawl_scope_findings_and_flags(self):
        d = tempfile.mkdtemp(); good_site(d)
        w(d, "index.html", GOOD % ("Home", "", '<a href="app.php">p</a><a href="doc.pdf">d</a><a href="/?a=1">q1</a><a href="/?a=2">q2</a>'))
        w(d, "app.php", GOOD % ("PHP", "", "")); w(d, "doc.pdf", "%PDF-1.4 fake")
        r = pa.audit(d, delay=0)
        scope = [f for f in r["findings"] if f["code"] == "crawl-scope"]
        self.assertTrue(any(".php" in f["message"] and ".pdf" in f["message"] and "--include-ext" in f["message"] for f in scope), [f["message"] for f in scope])
        self.assertTrue(any("query" in f["message"].lower() and "--crawl-queries" in f["message"] for f in scope), [f["message"] for f in scope])
        self.assertTrue(all(f["kind"] == "heuristic" for f in scope))   # never labeled as a standards failure
        r2 = pa.audit(d, delay=0, include_ext=["php"])
        self.assertEqual(r2["pages"], r["pages"] + 1)   # app.php now crawled
        self.assertFalse(any(".php" in f["message"] for f in r2["findings"] if f["code"] == "crawl-scope"))
        r3 = pa.audit(d, delay=0, crawl_queries=True)
        self.assertEqual(r3["pages"], r["pages"] + 2)   # /?a=1 and /?a=2 audited as their own pages
        self.assertFalse(any("query" in f["message"].lower() for f in r3["findings"] if f["code"] == "crawl-scope"))

    def test_csv_every_formula_marker_and_unicode_whitespace(self):
        for m in ("=", "+", "-", "@", "\t", "\r", "\n"):
            self.assertEqual(pa.safe(m + "1+1"), "'" + m + "1+1", repr(m))
            self.assertEqual(pa.safe("x" + m), "x" + m, repr(m))   # only a LEADING marker is dangerous
        self.assertEqual(pa.safe("\xa0=HYPERLINK(1)"), "'\xa0=HYPERLINK(1)")   # NBSP-led: some spreadsheets trim before parsing
        self.assertEqual(pa.safe("\u2003plain"), "'\u2003plain")
        self.assertEqual(pa.safe("\ufeff=1+1"), "'\ufeff=1+1")   # a leading BOM is invisible but does not stop the formula
        self.assertEqual(pa.safe("plain"), "plain")

    def test_csv_bom_and_cells_still_escaped(self):
        import csv
        d = tempfile.mkdtemp(); good_site(d)
        out = os.path.join(d, "f.csv"); pa.main([d, "--delay", "0", "--csv", out])
        raw = open(out, "rb").read()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))   # BOM so Excel reads the UTF-8
        rows = list(csv.reader(open(out, encoding="utf-8-sig")))   # utf-8-sig: the BOM is not part of the first cell
        self.assertEqual(rows[0][:2], ["severity", "code"])
        for r in rows[1:]:
            for c in r: self.assertFalse(c[:1] in ("=", "+", "-", "@", "\t", "\r"), r)

    def test_csv_real_spreadsheet_import_sees_text_only(self):
        if openpyxl is None: self.fail("openpyxl is required for this test (pip install openpyxl) - it is in ci.yml, never skipped")
        import csv
        d = tempfile.mkdtemp(); good_site(d)
        out = os.path.join(d, "f.csv"); pa.main([d, "--delay", "0", "--csv", out])
        rows = list(csv.reader(open(out, encoding="utf-8-sig")))
        wb = openpyxl.Workbook(); ws = wb.active   # openpyxl treats a string starting with = as a FORMULA
        for row in rows: ws.append(row)            # so this import is the real dangerous path
        for row in ws.iter_rows():
            for c in row: self.assertNotEqual(c.data_type, "f", c.value)   # no report cell became a formula
        probe = openpyxl.Workbook().active; probe.append(["=1+1"])
        self.assertEqual(probe["A1"].data_type, "f")   # proves the import path would flag an unguarded cell

class PallyV026(unittest.TestCase):
    """Pally v0.2.4 round: explicit 403 regression, mandatory spreadsheet import, query-param redaction."""
    def _serve(self, handler):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, "http://127.0.0.1:%d/" % s.server_address[1]

    def test_robots_403_crawls_without_restrictions(self):
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(403); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1></body></html>')
        s, url = self._serve(H)
        try:
            r = pa.audit(url, delay=0, allow_private=True)
            self.assertEqual(r["pages"], 1)   # 403 (any 4xx but 429) = no restrictions per RFC 9309
            self.assertTrue(any(f["code"] == "robots" and "403" in f["message"] and "without restrictions" in f["message"] for f in r["findings"]), [f["message"] for f in r["findings"]])
        finally: s.shutdown(); s.server_close()

    def test_sensitive_query_params_redacted_by_default(self):
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                if self.path.startswith("/gone"): self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1><a href="/gone.html?token=abc123secret&x=1">g</a></body></html>')
        s, url = self._serve(H)
        try:
            r = pa.audit(url + "/?token=secret123&a=1", delay=0, allow_private=True, crawl_queries=True)
            blob = json.dumps(r)
            self.assertNotIn("abc123secret", blob); self.assertNotIn("secret123", blob)   # no token value anywhere in the report
            self.assertIn("token=***", blob); self.assertIn("a=1", r["target"])           # names and benign params stay
            self.assertTrue(any(f["code"] == "broken-link" and "token=***" in f["message"] and "x=1" in f["message"] for f in r["findings"]), [f["message"] for f in r["findings"]])
            r2 = pa.audit(url + "/?token=secret123&a=1", delay=0, allow_private=True, crawl_queries=True, full_urls=True)
            self.assertIn("secret123", json.dumps(r2))   # --full-urls keeps the original
        finally: s.shutdown(); s.server_close()

    def test_redact_query_unit(self):
        self.assertEqual(pa.redact_query("/p?token=x&a=1"), "/p?token=***&a=1")
        self.assertEqual(pa.redact_query("https://h/p?session=9&q=2"), "https://h/p?session=***&q=2")
        self.assertEqual(pa.redact_query("/p?a=1&b=2"), "/p?a=1&b=2")   # nothing sensitive: byte-identical
        self.assertEqual(pa.redact_query("/p"), "/p")

class V027(unittest.TestCase):
    """Cyber v0.2.6 redaction bypasses: ; separator, suffix/prefix key rules, fragment, encoded separators."""
    def test_semicolon_separator(self):
        self.assertEqual(pa.redact_query("/p?x=1;token=abc"), "/p?x=1&token=***")   # ; is a real separator in the wild

    def test_suffix_and_prefix_key_rules(self):
        for k in ("authenticity_token", "_token", "api-key", "csrf-token", "oauth_key"):
            r = pa.redact_query("/p?%s=abc" % k)
            self.assertNotIn("abc", r, k); self.assertIn("***", r, k)
        for k in ("sig", "signature", "sigV2"):
            r = pa.redact_query("/p?%s=abc" % k)
            self.assertNotIn("abc", r, k)
        self.assertEqual(pa.redact_query("/p?tokenize=abc"), "/p?tokenize=abc")   # no false positive: does not END in token
        self.assertIn("***", pa.redact_query("/p?monkey=1"))   # v0.2.8: plain endswith("key") - over-redacting is the safe direction

    def test_bare_suffix_token_and_key(self):
        for k in ("csrfmiddlewaretoken", "requesttoken", "apikey"):
            r = pa.redact_query("/p?%s=abc" % k)
            self.assertNotIn("abc", r, k); self.assertIn("***", r, k)

    def test_fragment_redacted_in_findings_and_dropped_in_target(self):
        self.assertEqual(pa.redact_query("/p#access_token=abc"), "/p#access_token=***")
        self.assertEqual(pa.redact_query("/p?q=1#section"), "/p?q=1#section")   # benign fragment stays byte-identical
        self.assertEqual(pa.redact_target("http://h/p?a=1#access_token=abc"), "http://h/p?a=1")   # target echo drops the fragment entirely
        self.assertEqual(pa.redact_target("http://h/p?token=abc&a=1#x"), "http://h/p?token=***&a=1")

    def test_encoded_separator_never_leaks(self):
        r = pa.redact_query("/p?x=a%26b&token=z")
        self.assertEqual(r, "/p?x=a%26b&token=***")   # the benign value keeps its encoding: %26 must not become a real &
        self.assertEqual(pa.redact_query("/p?x=a%26b"), "/p?x=a%26b")   # nothing sensitive: untouched

    def test_redact_text_catches_fragments(self):
        self.assertEqual(pa.redact_text("Broken link /p#access_token=abc (404)"), "Broken link /p#access_token=*** (404)")

class PallyV029(unittest.TestCase):
    """Pally v0.2.8 round: userinfo stripped in every output format, state/nonce redacted, origin normalization, page-level 429 = unverified."""
    def _serve(self, handler):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, "http://127.0.0.1:%d/" % s.server_address[1]

    def test_userinfo_and_state_nonce_redacted_in_json_html_csv(self):
        import json as J
        holder = {}
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1>'
                                  b'<script src="http://user:pass@cdn.invalid/x.js?state=xyz123&nonce=n999&a=1"></script></body></html>')
        s, url = self._serve(H)
        try:
            d = tempfile.mkdtemp()
            j, h, c = os.path.join(d, "r.json"), os.path.join(d, "r.html"), os.path.join(d, "r.csv")
            pa.main([url, "--delay", "0", "--allow-private", "--json", j, "--html", h, "--csv", c])
            for path in (j, h, c):
                blob = open(path, encoding="utf-8-sig" if path == c else "utf-8").read()
                self.assertNotIn("user:pass", blob, path)   # userinfo stripped in every format
                self.assertNotIn("xyz123", blob, path); self.assertNotIn("n999", blob, path)   # state + nonce values gone
            self.assertIn("state=***", open(j, encoding="utf-8").read())
            self.assertIn("nonce=***", open(h, encoding="utf-8").read())
            self.assertIn("cdn.invalid", open(c, encoding="utf-8-sig").read())   # the host itself is fine to show
        finally: s.shutdown(); s.server_close()

    def test_norm_netloc(self):
        self.assertEqual(pa.norm_netloc("http", "EXAMPLE.com:80"), "example.com")       # case + default port
        self.assertEqual(pa.norm_netloc("https", "Example.COM:443"), "example.com")
        self.assertEqual(pa.norm_netloc("https", "example.com:8443"), "example.com:8443")   # non-default kept
        self.assertEqual(pa.norm_netloc("http", "user:pass@example.com"), "example.com")    # userinfo out
        self.assertEqual(pa.norm_netloc("https", "b\u00fccher.de"), "xn--bcher-kva.de")    # IDNA
        src = object.__new__(pa.Source); src.origin = ("http", "example.com", None)   # no network
        self.assertTrue(src.same_origin("HTTP://Example.COM:80/x"))
        self.assertFalse(src.same_origin("http://example.com:8080/x"))
        self.assertFalse(src.same_origin("https://example.com/x"))

    def test_page_level_429_is_unverified_not_broken(self):
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                if self.path.startswith("/slow") or self.path.startswith("/img"):
                    self.send_response(429); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1><a href="/slow">s</a><img src="/img.png"></body></html>')
        s, url = self._serve(H)
        try:
            r = pa.audit(url, delay=0, allow_private=True)
            msgs = [(f["code"], f["severity"], f["message"]) for f in r["findings"]]
            unv = [m for m in msgs if m[0] == "unverified-page"]
            self.assertTrue(any("429" in m[2] and "/slow" in m[2] for m in unv), msgs)   # link marked unverified
            self.assertTrue(any("429" in m[2] and "/img.png" in m[2] for m in unv), msgs)  # image marked unverified
            self.assertFalse([m for m in msgs if m[0] in ("broken-link", "broken-image")], msgs)   # never "broken"
            self.assertTrue(all(m[1] == "low" for m in unv), unv)
        finally: s.shutdown(); s.server_close()

class CyberV0210(unittest.TestCase):
    """Cyber v0.2.9 round: bracket-nested and compound sensitive keys (user[password], x[state], x_state, x-nonce)
    are redacted in query AND fragment across JSON, HTML and CSV."""

    def test_sensitive_key_shapes(self):
        for k in ["user[password]", "x[state]", "x[nonce]", "password[0]", "x_state", "x-nonce", "x_nonce", "a[token][b]", "deep[auth][1]",
                  "x.state", "user:password", "api.secret", "form:password", "[token]", "[state]"]:
            self.assertTrue(pa._sensitive(k), k)
        for k in ["q", "mode", "redirect_uri", "a[b][c]", "page", "sort_by", "utm.source", "file.name", "utm_source"]:
            self.assertFalse(pa._sensitive(k), k)

    def test_redact_query_nested_and_compound(self):
        r = pa.redact_query("http://e.test/cb?user[password]=secret&x_state=abc&q=1#frag[nonce]=n1&ok=2")
        self.assertNotIn("secret", r); self.assertNotIn("abc", r); self.assertNotIn("n1", r)
        self.assertIn("q=1", r); self.assertIn("ok=2", r)
        self.assertIn("=***", r)
        r2 = pa.redact_query("http://e.test/x?a[b][c]=keep&x-nonce=zz")   # non-sensitive brackets survive untouched
        self.assertIn("a%5Bb%5D%5Bc%5D=keep", r2); self.assertIn("x-nonce=***", r2)
        r3 = pa.redact_query("http://e.test/y?x.state=s1&user:password=p2&[token]=t3&utm.source=keep")
        self.assertNotIn("s1", r3); self.assertNotIn("p2", r3); self.assertNotIn("t3", r3); self.assertIn("utm.source=keep", r3)

    def test_nested_keys_redacted_in_json_html_csv(self):
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1>'
                                  b'<a href="/next?user[password]=secret1&keep=1">n</a>'
                                  b'<script src="http://cdn.invalid/x.js?user[password]=secret2&keep=1#x[state]=frag2"></script></body></html>')
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        url = "http://127.0.0.1:%d/" % s.server_address[1]
        try:
            d = tempfile.mkdtemp()
            j, h, c = os.path.join(d, "r.json"), os.path.join(d, "r.html"), os.path.join(d, "r.csv")
            pa.main([url, "--delay", "0", "--allow-private", "--json", j, "--html", h, "--csv", c])
            for path in (j, h, c):
                blob = open(path, encoding="utf-8-sig" if path == c else "utf-8").read()
                self.assertNotIn("secret1", blob, path)   # bracket-nested link query value gone
                self.assertNotIn("secret2", blob, path)   # bracket-nested script query value gone
                self.assertNotIn("frag2", blob, path)     # bracket-nested fragment value gone
            self.assertIn("user%5Bpassword%5D=***", open(j, encoding="utf-8").read())   # redacted key visible, value never
        finally: s.shutdown(); s.server_close()

class PallyV0212(unittest.TestCase):
    """Pally v0.2.10 round: long userinfo never leaks as a clipped prefix (any format); start-page 429 is unverified, not broken."""

    def _serve(self, handler):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, "http://127.0.0.1:%d" % s.server_address[1]

    def test_clip_redacts_before_clipping(self):
        long_u, long_p = "user" * 20, "pass" * 20   # 80 chars each: past every message clip
        out = pa._clip("http://%s:%s@cdn.invalid/x.js" % (long_u, long_p))
        self.assertNotIn("user", out); self.assertNotIn("pass", out); self.assertEqual(out, "http://cdn.invalid/x.js")   # scheme + host kept, credentials gone

    def test_long_userinfo_no_prefix_in_json_html_csv(self):
        long_u, long_p = "ul" * 40, "pl" * 40   # 80 chars each, longer than every clip
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                if self.path.startswith("/img"):
                    self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1>'
                                  + ('<script src="http://%s:%s@cdn.invalid/x.js"></script>' % (long_u, long_p)).encode()
                                  + ('<img src="http://%s:%s@127.0.0.1:%d/img.png">' % (long_u, long_p, self.server.server_address[1])).encode()
                                  + b'</body></html>')
        s, base = self._serve(H)
        try:
            d = tempfile.mkdtemp()
            j, h, c = os.path.join(d, "r.json"), os.path.join(d, "r.html"), os.path.join(d, "r.csv")
            pa.main([base + "/", "--delay", "0", "--allow-private", "--json", j, "--html", h, "--csv", c])
            for path in (j, h, c):
                blob = open(path, encoding="utf-8-sig" if path == c else "utf-8").read()
                self.assertNotIn("ulul", blob, path)   # no username prefix survives
                self.assertNotIn("plpl", blob, path)   # no password prefix survives
            self.assertIn("cdn.invalid/x.js", open(j, encoding="utf-8").read())   # the redacted asset is still named
        finally: s.shutdown(); s.server_close()

    def test_start_page_429_is_unverified_not_broken(self):
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(429); self.end_headers()
        s, base = self._serve(H)
        try:
            r = pa.audit(base + "/", delay=0, allow_private=True)
            msgs = [(f["code"], f["severity"], f["message"]) for f in r["findings"]]
            unv = [m for m in msgs if m[0] == "unverified-page"]
            self.assertTrue(any("rate-limited" in m[2] and "audit is incomplete" in m[2] for m in unv), msgs)
            self.assertFalse([m for m in msgs if m[0] == "broken-link"], msgs)   # cannot read as a broken page
        finally: s.shutdown(); s.server_close()

class V0213(unittest.TestCase):
    """Cyber v0.2.12 MEDIUM: credentials nested in a redirect param's URL value (next=, return=, continue=, inner
    query values, percent-encoded and double-encoded) are redacted recursively, depth-capped at 3."""

    def _serve(self, handler):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, "http://127.0.0.1:%d" % s.server_address[1]

    def test_redirect_param_userinfo_redacted(self):
        r = pa.redact_query("/go?next=http://user:pw@evil.example/x")
        self.assertNotIn("user", r); self.assertNotIn("pw", r); self.assertIn("evil.example", r)
        for name in ("return", "continue"):
            r = pa.redact_query("/go?%s=https://alice:secret@h.example/cb" % name)
            self.assertNotIn("alice", r); self.assertNotIn("secret", r)

    def test_inner_query_values_redacted(self):
        r = pa.redact_query("/go?return=https://user:pass@host.example/cb%3Fstate%3Dabc")
        self.assertNotIn("user", r); self.assertNotIn("pass", r); self.assertNotIn("abc", r)
        self.assertIn("state=***", pa.up.unquote(r))   # the inner sensitive key is redacted, not dropped
        self.assertIn("host.example/cb", pa.up.unquote(r))   # the redirect target itself survives

    def test_protocol_relative_and_double_encoded(self):
        r = pa.redact_query("/go?next=//user:pw@evil.example/x")
        self.assertNotIn("user", r); self.assertNotIn("pw", r)
        r = pa.redact_query("/go?next=http%253A%252F%252Fuser%253Apw%2540evil.example%252Fx")   # double-encoded
        self.assertNotIn("pw", r)
        self.assertEqual(pa.up.unquote(pa.up.unquote(r)), "/go?next=http://evil.example/x")   # same nesting, creds gone

    def test_benign_redirect_value_byte_identical(self):
        u = "/go?next=https://example.com/clean?a=1"
        self.assertEqual(pa.redact_query(u), u)   # nothing sensitive inside: untouched

    def test_depth_cap(self):
        l7 = "http://u7:p7@e7.example/"
        prev = l7
        for i in range(6, 1, -1):   # l6 .. l2, each wrapping the previous level in its next= param
            prev = "http://u%d:p%d@e%d.example/go?next=%s" % (i, i, i, pa.up.quote(prev, safe=""))
        r = pa.redact_query("/go?next=" + pa.up.quote(prev, safe=""))
        for i in range(2, 8): self.assertNotIn("p%d" % i, r)   # levels inside the cap: userinfo stripped
        flat = r
        for _ in range(8): flat = pa.up.unquote(flat)
        self.assertIn("***", flat)   # level 7 is past the depth cap of 5: fails closed to *** (v0.2.14), never survives
        self.assertNotIn("e7.example", flat)   # the uninspected value is replaced whole, host and all

    def test_clip_after_redact_long_nested_creds(self):
        u = "http://site.example/go?next=http://%s:%s@evil.example/x" % ("u" * 80, "p" * 80)
        out = pa._clip(u)
        self.assertNotIn("uuuu", out); self.assertNotIn("pppp", out)   # redact first, then clip: no credential prefix
        self.assertIn("evil.example", pa.up.unquote(out))

    def test_nested_creds_redacted_in_json_html_csv(self):
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(b'<html lang="en"><head><title>fine title here</title><meta name="viewport" content="x"></head><body><h1>a</h1>'
                                  b'<script src="http://cdn.invalid/go?next=http://user:pass@evil.example/x.js%3Fstate%3Dzz1"></script></body></html>')
        s, base = self._serve(H)
        try:
            d = tempfile.mkdtemp()
            j, h, c = os.path.join(d, "r.json"), os.path.join(d, "r.html"), os.path.join(d, "r.csv")
            pa.main([base + "/", "--delay", "0", "--allow-private", "--json", j, "--html", h, "--csv", c])
            for path in (j, h, c):
                blob = open(path, encoding="utf-8-sig" if path == c else "utf-8").read()
                self.assertNotIn("user:pass", blob, path)   # nested userinfo stripped in every format
                self.assertNotIn("zz1", blob, path)   # nested state value gone
                self.assertIn("evil.example", blob, path)   # the redacted host is still named
            self.assertIn("state=***", pa.up.unquote(open(j, encoding="utf-8").read()))
        finally: s.shutdown(); s.server_close()

class V0214(unittest.TestCase):
    """Cyber v0.2.13 round: relative redirect values, triple-encoded values, leading space/C0 noise,
    depth cap raised to 5 with fail-closed *** past it."""

    def _serve(self, handler):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, "http://127.0.0.1:%d" % s.server_address[1]

    def test_relative_redirect_value_redacted(self):
        r = pa.redact_query("/go?next=/dashboard?token=abc123")
        self.assertNotIn("abc123", r)
        self.assertIn("token=***", pa.up.unquote(r))
        self.assertEqual(pa.redact_query("/go?next=/dashboard"), "/go?next=/dashboard")   # benign relative: byte-identical
        r = pa.redact_query("/go?dest=/a/b?session=s9&q=1")   # bare relative path with a query, no leading-slash ambiguity
        self.assertNotIn("s9", r); self.assertIn("session=***", pa.up.unquote(r))

    def test_triple_encoded_value_redacted(self):
        raw = "http://nstdU:nstdP@e.example/x"
        enc = raw
        for _ in range(3): enc = pa.up.quote(enc, safe="")
        r = pa.redact_query("/go?next=" + enc)
        self.assertNotIn("nstdP", r)
        flat = r
        for _ in range(4): flat = pa.up.unquote(flat)
        self.assertEqual(flat, "/go?next=http://e.example/x")   # same nesting restored, creds gone

    def test_leading_space_and_c0_redacted(self):
        for noise in ("%20", "%09", "%00%20"):
            r = pa.redact_query("/go?next=" + noise + "http://x.example/?token=abc")
            self.assertNotIn("abc", r, noise)
            self.assertIn("token=***", pa.up.unquote(r), noise)

    def test_cap5_redacts_then_fails_closed(self):
        l6 = "http://u6:p6@e6.example/"
        prev = l6
        for i in range(5, 1, -1):
            prev = "http://u%d:p%d@e%d.example/go?next=%s" % (i, i, i, pa.up.quote(prev, safe=""))
        r = pa.redact_query("/go?next=" + pa.up.quote(prev, safe=""))
        for i in range(2, 7): self.assertNotIn("p%d" % i, r)   # five nesting levels fully redacted

    def test_all_four_shapes_redacted_in_json_html_csv(self):
        deep = "http://u6:p6@e6.example/"
        for i in range(5, 0, -1):
            deep = "http://h%d.example/go?next=%s" % (i, pa.up.quote(deep, safe=""))
        tri = "http://nstdU:nstdP@e.example/x"
        for _ in range(3): tri = pa.up.quote(tri, safe="")
        urls = [
            "http://cdn.invalid/a?next=/dashboard?token=abc123",          # relative redirect value
            "http://cdn.invalid/b?next=" + tri,                           # triple-encoded
            "http://cdn.invalid/c?next=%20http://x.example/?token=sp1",   # leading space
            "http://cdn.invalid/d?next=" + pa.up.quote(deep, safe=""),    # 7 levels deep: fails closed
        ]
        body = ("<html lang='en'><head><title>fine title here</title><meta name='viewport' content='x'></head><body><h1>a</h1>"
                + "".join("<script src='%s'></script>" % u for u in urls) + "</body></html>").encode()
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(body)
        s, base = self._serve(H)
        try:
            d = tempfile.mkdtemp()
            j, h, c = os.path.join(d, "r.json"), os.path.join(d, "r.html"), os.path.join(d, "r.csv")
            pa.main([base + "/", "--delay", "0", "--allow-private", "--json", j, "--html", h, "--csv", c])
            for path in (j, h, c):
                blob = open(path, encoding="utf-8-sig" if path == c else "utf-8").read()
                for leak in ("abc123", "nstdP", "sp1", "p6", "e6.example"):
                    self.assertNotIn(leak, blob, (path, leak))
            flat = open(j, encoding="utf-8").read()
            for _ in range(8): flat = pa.up.unquote(flat)
            self.assertIn("token=***", flat); self.assertIn("***", flat)
        finally: s.shutdown(); s.server_close()

class V0215(unittest.TestCase):
    """Cyber v0.2.14 LOW: backslash-scheme userinfo (http:\\\\u:p@x) - browsers treat \\ as / for special schemes."""

    def _serve(self, handler):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, "http://127.0.0.1:%d" % s.server_address[1]

    def test_backslash_scheme_userinfo_redacted(self):
        variants = [
            "http:\\\\u:p@x.example/y",   # http:\\\\u:p@x
            "http:/\\u:p@x.example/y",    # http:/\u:p@x
            "http:\\/u:p@x.example/y",    # http:\/u:p@x
            "http:\\\\/u:p@x.example/y",  # mixed run, collapses to //
            "HTTP:\\\\U:P@x.example/y",   # case-insensitive scheme
        ]
        for v in variants:
            r = pa.redact_query("/go?next=" + v)
            self.assertNotIn("u:p", r, v)
            self.assertNotIn("U:P", r, v)
            self.assertIn("x.example", pa.up.unquote(r), v)   # the host survives

    def test_backslash_scheme_encoded_and_benign(self):
        r = pa.redact_query("/go?next=http%3A%5C%5Cu%3Ap%40x.example%2Fy")   # %5C-encoded backslashes
        self.assertNotIn("u:p", r)
        benign = "/go?next=http:\\\\example.com\\path"   # no userinfo, nothing sensitive
        self.assertEqual(pa.redact_query(benign), benign)   # byte-identical passthrough

    def test_backslash_scheme_redacted_in_json_html_csv(self):
        src = "http://cdn.invalid/e?next=http:\\\\u4:p4@x.example/y.js"
        body = ("<html lang='en'><head><title>fine title here</title><meta name='viewport' content='x'></head><body><h1>a</h1>"
                "<script src='" + src + "'></script></body></html>").encode()
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(body)
        s, base = self._serve(H)
        try:
            d = tempfile.mkdtemp()
            j, h, c = os.path.join(d, "r.json"), os.path.join(d, "r.html"), os.path.join(d, "r.csv")
            pa.main([base + "/", "--delay", "0", "--allow-private", "--json", j, "--html", h, "--csv", c])
            for path in (j, h, c):
                blob = open(path, encoding="utf-8-sig" if path == c else "utf-8").read()
                self.assertNotIn("u4:p4", blob, path)   # userinfo stripped in every format
                self.assertNotIn("u4", blob, path)
                self.assertIn("x.example", blob, path)   # the redacted host is still named
        finally: s.shutdown(); s.server_close()

class V0216(unittest.TestCase):
    """Cyber v0.2.15 round: WHATWG-style normalization of redirect values (backslash protocol-relative forms,
    slash-less http:) plus the fail-closed authority-credential fallback."""

    def _serve(self, handler):
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        return s, "http://127.0.0.1:%d" % s.server_address[1]

    def test_leading_backslash_protocol_relative(self):
        variants = [
            "\\\\u:p@x.example/y",   # two leading backslashes: protocol-relative per WHATWG
            "/\\u:p@x.example/y",    # /\u:p@x
            "\\/u:p@x.example/y",    # \/u:p@x
            "\\u:p@x.example/y",     # one leading backslash: 1-2 leading slashes are protocol-relative
            "/u:p@x.example/y",     # one leading slash: same treatment
        ]
        for v in variants:
            r = pa.redact_query("/go?next=" + v)
            self.assertNotIn("u:p", r, v)
            self.assertIn("x.example", pa.up.unquote(r), v)

    def test_slashless_scheme_and_bare_authority(self):
        r = pa.redact_query("/go?next=http:u:p@x.example/y")   # no slashes at all
        self.assertNotIn("u:p", r); self.assertIn("x.example", pa.up.unquote(r))
        r = pa.redact_query("/go?next=u:p@x.example/y")   # bare authority, no scheme
        self.assertNotIn("u:p", r)
        self.assertEqual(pa.up.unquote(r), "/go?next=x.example/y")
        r = pa.redact_query("/go?next=ftp:u:p@x.example/y")   # unrecognized scheme, no slashes
        self.assertNotIn("u:p", r); self.assertIn("x.example", pa.up.unquote(r))

    def test_fallback_redacts_inner_query_too(self):
        r = pa.redact_query("/go?next=u:p@x.example/cb?token=t1")
        self.assertNotIn("u:p", r); self.assertNotIn("t1", r)
        flat = pa.up.unquote(r)
        self.assertIn("x.example/cb", flat); self.assertIn("token=***", flat)

    def test_mixed_combos(self):
        r = pa.redact_query("/go?next=%20%5C%5Cu%3Ap%40x.example/y")   # leading space + encoded backslashes
        self.assertNotIn("u:p", r); self.assertIn("x.example", pa.up.unquote(r))
        enc = pa.up.quote("http:u:p@x.example/y", safe="")
        enc = pa.up.quote(enc, safe="")   # double-encoded slash-less scheme
        r = pa.redact_query("/go?next=" + enc)
        self.assertNotIn("u:p", r)
        flat = r
        for _ in range(3): flat = pa.up.unquote(flat)
        self.assertIn("x.example", flat)

    def test_benign_values_byte_identical(self):
        for u in ("/go?contact=user@example.com",          # email, no colon before the @
                  "/go?path=C:\\Users\\bob",               # Windows path
                  "/go?next=/dashboard"):                   # benign relative redirect
            self.assertEqual(pa.redact_query(u), u, u)

    def test_new_variants_redacted_in_json_html_csv(self):
        urls = [
            "http://cdn.invalid/f?next=\\\\u:p@x.example/y.js",
            "http://cdn.invalid/g?next=/\\u:p@x.example/y.js",
            "http://cdn.invalid/h?next=http:u:p@x.example/y.js",
            "http://cdn.invalid/i?next=u:p@x.example/y.js",
        ]
        body = ("<html lang='en'><head><title>fine title here</title><meta name='viewport' content='x'></head><body><h1>a</h1>"
                + "".join("<script src='%s'></script>" % u for u in urls) + "</body></html>").encode()
        class H(Quiet):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
                self.wfile.write(body)
        s, base = self._serve(H)
        try:
            d = tempfile.mkdtemp()
            j, h, c = os.path.join(d, "r.json"), os.path.join(d, "r.html"), os.path.join(d, "r.csv")
            pa.main([base + "/", "--delay", "0", "--allow-private", "--json", j, "--html", h, "--csv", c])
            for path in (j, h, c):
                blob = open(path, encoding="utf-8-sig" if path == c else "utf-8").read()
                self.assertNotIn("u:p", blob, path)   # every variant's userinfo stripped in every format
                self.assertIn("x.example", blob, path)   # the redacted host is still named
        finally: s.shutdown(); s.server_close()

class V0219(unittest.TestCase):
    """Cyber v0.2.19: IP literals canonicalize to one origin key across every browser-accepted spelling."""
    def test_ipv6_compressed_and_mapped_stay_distinct(self):
        self.assertEqual(pa.norm_origin("http", "[2001:0DB8:0:0:0:0:0:1]"), ("2001:db8::1", None))   # zero-fill + case folded
        self.assertEqual(pa.norm_origin("http", "[::ffff:192.0.2.1]"), ("::ffff:192.0.2.1", None))   # mapped stays IPv6 (Pally: browsers keep it distinct from plain IPv4); one spelling on every Python
        self.assertEqual(pa.norm_origin("http", "[::ffff:c000:201]"), ("::ffff:192.0.2.1", None))   # hex spelling of the same mapped literal folds to it
        self.assertNotEqual(pa.norm_origin("http", "[::ffff:192.0.2.1]"), pa.norm_origin("http", "192.0.2.1"))
        src = object.__new__(pa.Source); src.origin = ("http",) + pa.norm_origin("http", "192.0.2.1")
        self.assertFalse(src.same_origin("http://[::ffff:192.0.2.1]/x"))
    def test_inet_aton_forms(self):
        for form in ("2130706433", "0x7f000001", "0X7F000001", "127.1", "127.0.1", "0177.0.0.1"):
            self.assertEqual(pa.norm_origin("http", form), ("127.0.0.1", None), form)   # WHATWG: single int, hex, short dotted, octal
        src = object.__new__(pa.Source); src.origin = ("http",) + pa.norm_origin("http", "127.0.0.1")
        self.assertTrue(src.same_origin("http://2130706433/x"))   # single-int
        self.assertTrue(src.same_origin("http://0x7f000001/x"))   # hex
        self.assertFalse(src.same_origin("http://127.2/x"))       # 127.0.0.2: a different host
    def test_whatwg_ipv4_vectors(self):
        good = {"010.1.2.3": "8.1.2.3", "0.0.0.0": "0.0.0.0", "0": "0.0.0.0", "0377.0377.0377.0377": "255.255.255.255",
                "0xffffffff": "255.255.255.255", "4294967295": "255.255.255.255", "127.0.0.0x1": "127.0.0.1",
                "1.2.3": "1.2.0.3", "127.0.0.1.": "127.0.0.1"}
        for form, want in good.items():
            self.assertEqual(pa.norm_origin("http", form), (want, None), form)
        for form in ("08.1.2.3", "0x100000000", "4294967296", "256.1.1.1", "1.2.3.4.5", "1..2.3", "0xg.1.1.1", "example.com"):
            self.assertEqual(pa.norm_origin("http", form), (form, None), form)   # not an IP literal: stays a DNS name
    def test_scoped_ipv6_stays_distinct(self):
        a = pa.norm_origin("http", "[::ffff:127.0.0.1%25eth0]"); b = pa.norm_origin("http", "[::ffff:127.0.0.1%25eth1]")
        self.assertNotEqual(a, b)   # zones differ: the ipv4-mapped unwrap must not merge them (cyber)
        self.assertNotEqual(a, pa.norm_origin("http", "127.0.0.1"))   # a scoped mapped literal is not the plain address
        self.assertIn("eth0", a[0])
class V0221(unittest.TestCase):
    """Pally v0.2.21: strict WHATWG hex host digits, cookie attributes parsed as tokens, zero-pages compliance gating."""

    def test_hex_host_digits_are_strict(self):
        self.assertIsNone(pa.canon_host("0x_7f000001"))   # the reproduction: Python's int(p, 16) accepted the underscore
        self.assertIsNone(pa.canon_host("+0x7f000001")); self.assertIsNone(pa.canon_host(" 0x7f000001"))
        self.assertIsNone(pa.canon_host("0x")); self.assertIsNone(pa.canon_host("0xG1")); self.assertIsNone(pa.canon_host("0x1_"))
        self.assertEqual(pa.canon_host("0x7f000001"), "127.0.0.1")   # legitimate WHATWG spellings still fold
        self.assertEqual(pa.canon_host("0X7F000001"), "127.0.0.1")
        self.assertEqual(pa.canon_host("2130706433"), "127.0.0.1"); self.assertEqual(pa.canon_host("0177.0.0.1"), "127.0.0.1")
        self.assertEqual(pa.canon_host("127.1"), "127.0.0.1"); self.assertIsNone(pa.canon_host("08"))
        self.assertIsNone(pa.canon_host("1_2")); self.assertIsNone(pa.canon_host("1.2.3.4_5"))

    def _cookie_flags(self, cookies, https=True):
        import email.message
        h = email.message.Message()
        for c in cookies: h.add_header("Set-Cookie", c)
        out = []; pa.check_headers(h, https, "/", out)
        return [f for f in out if f["code"] == "cookie-flags"]

    def test_cookie_attributes_parsed_as_tokens(self):
        miss = self._cookie_flags(["sid=notsecure-value; Path=/"])   # the reproduction: "secure" inside a VALUE counted as the attribute
        self.assertEqual(len(miss), 1); self.assertIn("Secure", miss[0]["message"]); self.assertIn("HttpOnly", miss[0]["message"])
        miss = self._cookie_flags(["pref=seehttponly; Path=/"])
        self.assertEqual(len(miss), 1); self.assertIn("HttpOnly", miss[0]["message"])
        miss = self._cookie_flags(["sid=x; SameSite=Secure; HttpOnly"])   # an attribute VALUE naming secure is not the attribute
        self.assertEqual(len(miss), 1); self.assertIn("Secure", miss[0]["message"]); self.assertNotIn("SameSite", miss[0]["message"])
        self.assertEqual(self._cookie_flags(["sid=x; Secure; HttpOnly; SameSite=Lax"]), [])
        self.assertEqual(self._cookie_flags(["sid=x; secure; httponly; samesite=none"]), [])   # case-insensitive
        self.assertEqual(self._cookie_flags(["sid=x; HttpOnly; SameSite=Strict"], https=False), [])   # http: Secure not required

    def test_zero_pages_audited_grades_nothing(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                self.send_response(429); self.end_headers()
            def log_message(self, *a): pass
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        url = "http://127.0.0.1:%d/" % s.server_address[1]
        try:
            r = pa.audit(url, delay=0, allow_private=True)
            self.assertEqual(r["pages"], 0)
            self.assertFalse(any(f["code"].startswith("hdr-") or f["code"] == "cookie-first-load" for f in r["findings"]))   # gated, as before
            self.assertIsNone(r["compliance"]["OWASP secure headers"])   # not 9/9 passed: the checks never ran
            self.assertIsNone(r["compliance"]["GDPR/ePrivacy signals"])
            self.assertEqual(r["compliance"]["Lighthouse/Search SEO"]["run"], 1)   # robots really was fetched; the sitemap fetch 429ed, so it is unverified, not run (v0.2.23)
            self.assertTrue(any(f["code"] == "unverified-page" and "sitemap" in f["message"] for f in r["findings"]))
        finally: s.shutdown(); s.server_close()
        c = pa.compliance([], 0, True)   # the fabricated 100% directly: header families are None, fetched checks stay graded
        self.assertIsNone(c["OWASP secure headers"]); self.assertIsNone(c["GDPR/ePrivacy signals"])
        self.assertEqual(c["CWE passive surface"]["pct"], 100.0)   # the exposed-file probes genuinely run without pages
        c1 = pa.compliance([], 1, True)
        self.assertIsNotNone(c1["OWASP secure headers"])   # one audited page: grading resumes
class EarlyExitCompliance(unittest.TestCase):
    """Pally v0.2.22: on an early robots stop (denial, 429, network failure) only the checks that actually RAN are
    graded - the sitemap fetch and the exposed-file probes never happened, so SEO shows the robots check alone and
    CWE/OWASP/GDPR come back None."""
    def _audit_with_robots(self, status, body=b""):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/robots.txt":
                    self.send_response(status); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", "5"); self.end_headers(); self.wfile.write(b"<html>")
            def log_message(self, *a): pass
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        try: return pa.audit("http://127.0.0.1:%d/" % s.server_address[1], delay=0, allow_private=True), s
        except Exception: s.shutdown(); raise
    def _check_grading(self, r):
        self.assertEqual(r["pages"], 0)
        self.assertEqual(r["compliance"]["Lighthouse/Search SEO"], {"run": 1, "passed": 0, "pct": 0.0})   # robots ran and failed; sitemap is not counted
        for fam in ("CWE passive surface", "OWASP secure headers", "GDPR/ePrivacy signals", "WCAG 2.2 (partial)"):
            self.assertIsNone(r["compliance"][fam], fam)   # those checks never ran: None, never a pass grade
    def test_robots_denial(self):
        r, s = self._audit_with_robots(200, b"User-agent: *\nDisallow: /\n")
        try:
            self._check_grading(r); self.assertIs(r["passed"], False)
            import contextlib, io as _io
            with contextlib.redirect_stdout(_io.StringIO()):
                rc = pa.main(["http://127.0.0.1:%d/" % s.server_address[1], "--allow-private", "--delay", "0"])
            self.assertEqual(rc, 1)   # a clean FAIL: the site refused the crawl
        finally: s.shutdown(); s.server_close()
    def test_robots_429(self):
        r, s = self._audit_with_robots(429)
        try:
            self._check_grading(r); self.assertIsNone(r["passed"]); self.assertEqual(r["status"], "incomplete")
            import contextlib, io as _io
            with contextlib.redirect_stdout(_io.StringIO()):
                rc = pa.main(["http://127.0.0.1:%d/" % s.server_address[1], "--allow-private", "--delay", "0"])
            self.assertEqual(rc, 2)   # rate-limited: neither pass nor fail
        finally: s.shutdown(); s.server_close()
    def test_robots_network_failure(self):
        r = pa.audit("http://127.0.0.1:1/", delay=0, allow_private=True)   # closed port: robots.txt never answered -> fail closed
        self._check_grading(r); self.assertIs(r["passed"], False)
        import contextlib, io as _io
        with contextlib.redirect_stdout(_io.StringIO()):
            rc = pa.main(["http://127.0.0.1:1/", "--allow-private", "--delay", "0"])
        self.assertEqual(rc, 1)
    def test_folder_audit_skips_http_only_site_checks(self):
        d = tempfile.mkdtemp(); good_site(d)
        r = pa.audit(d, delay=0)
        cwe = r["compliance"]["CWE passive surface"]
        self.assertEqual(cwe["run"], 4 * r["pages"])   # exposed-file probes are HTTP-only: not counted for a folder

class ReportTransparency(unittest.TestCase):
    """Pally v0.2.23: the report carries its own limitations and the --full-urls privacy warning; robots-404 and
    start-page-429 runs grade only the checks that truly ran; a 429 on /sitemap.xml or on the sensitive-file probes
    is reported as unverified, never as 'no sitemap' or a passed probe."""
    CLEAN = b'<html lang="en"><head><title>Home</title><meta name="viewport" content="width=device-width"><meta name="description" content="a clean page"><link rel="canonical" href="/"></head><body><h1>Home</h1></body></html>'
    def test_robots_404_grades(self):
        s, base = serve({"/": (200, [("Content-Type", "text/html")], self.CLEAN),
                         "/robots.txt": (404, [], b""),
                         "/sitemap.xml": (200, [("Content-Type", "application/xml")], b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>')})
        try:
            r = pa.audit(base + "/", delay=0, allow_private=True)
            self.assertEqual(r["compliance"]["Lighthouse/Search SEO"], {"run": 8, "passed": 7, "pct": 87.5})   # 6 page checks + robots + sitemap; the 404 robots file is the one failure
            self.assertEqual(r["compliance"]["CWE passive surface"], {"run": 5, "passed": 5, "pct": 100.0})
            self.assertTrue(any(f["code"] == "robots" and "404" in f["message"] for f in r["findings"]))
        finally: s.shutdown(); s.server_close()
    def test_start_429_grades(self):
        routes = {"/": (429, [], b""), "/robots.txt": (404, [], b""), "/sitemap.xml": (429, [], b"")}
        for p, _rx in pa.EXPOSED: routes[p] = (429, [], b"")
        s, base = serve(routes)
        try:
            r = pa.audit(base + "/", delay=0, allow_private=True)
            self.assertEqual(r["status"], "incomplete"); self.assertIsNone(r["passed"]); self.assertIsNone(r["score"])
            self.assertEqual(r["compliance"]["Lighthouse/Search SEO"], {"run": 1, "passed": 0, "pct": 0.0})   # robots ran (404: failed); the rate-limited sitemap is not graded
            for fam in ("CWE passive surface", "OWASP secure headers", "GDPR/ePrivacy signals", "WCAG 2.2 (partial)"):
                self.assertIsNone(r["compliance"][fam], fam)   # pages 0 and the probes 429ed: nothing else ran
            self.assertFalse(any(f["code"] == "sitemap" for f in r["findings"]))   # never "No sitemap.xml" on a 429
            self.assertTrue(any(f["code"] == "unverified-page" and "sitemap" in f["message"] for f in r["findings"]))
            self.assertTrue(any("Sensitive-file probes stopped early" in f["message"] for f in r["findings"]))
            import contextlib, io as _io
            with contextlib.redirect_stdout(_io.StringIO()):
                rc = pa.main([base + "/", "--allow-private", "--delay", "0"])
            self.assertEqual(rc, 2)   # incomplete, never a pass/fail
        finally: s.shutdown(); s.server_close()
    def test_exposed_probe_timeout_is_unverified_not_passed(self):
        # cyber v0.2.23: a probe that TIMES OUT used to break the loop without marking exposed_done, so CWE counted
        # exposed-file as run+passed with no unverified finding and no limitation line.
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/robots.txt": self.send_response(404); self.end_headers(); return
                if self.path == "/sitemap.xml": self.send_response(404); self.end_headers(); return
                if self.path == "/": b = ReportTransparency.CLEAN; self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
                time.sleep(30)   # every sensitive path hangs
            def log_message(self, *a): pass
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=s.serve_forever, daemon=True).start()
        try:
            r = pa.audit("http://127.0.0.1:%d/" % s.server_address[1], delay=0, allow_private=True, deadline=2)
            cwe = r["compliance"]["CWE passive surface"]
            self.assertEqual(cwe["run"], 4 * r["pages"])   # exposed-file NOT counted as run+passed
            self.assertTrue(any("stopped early" in f["message"] and "timed out" in f["message"] for f in r["findings"]))
            self.assertTrue(any("Sensitive-file probes stopped early" in x for x in r["limitations"]))
        finally: s.shutdown(); s.server_close()
    def test_report_lists_limitations_and_full_urls_warning(self):
        s, base = serve({"/": (200, [("Content-Type", "text/html")], self.CLEAN), "/robots.txt": (404, [], b"")})
        try:
            r = pa.audit(base + "/?token=secret123", delay=0, allow_private=True, full_urls=True)
            self.assertTrue(r["full_urls"]); self.assertIsInstance(r["limitations"], list)
            page = pa.to_html(r)
            self.assertIn("secret123", page); self.assertIn("Share it like a password", page)   # full URLs kept AND the warning rides along
            r2 = pa.audit(base + "/?token=secret123", delay=0, allow_private=True)
            page2 = pa.to_html(r2)
            self.assertNotIn("secret123", page2); self.assertNotIn("Share it like a password", page2)   # default redacts and stays quiet
            d = tempfile.mkdtemp(); good_site(d)
            rd = pa.audit(d, delay=0)
            self.assertTrue(any("OWASP secure headers" in x for x in rd["limitations"]))   # unrun families are named in the report itself
            self.assertIn("Not checked in this run", pa.to_html(rd))
        finally: s.shutdown(); s.server_close()

if __name__ == "__main__": unittest.main()
