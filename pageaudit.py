#!/usr/bin/env python3
"""PageAudit 0.2.3 - local, privacy-first, passive site audit. Stdlib only. MIT.

Audits a static folder or a URL against published standards (WCAG 2.2, Lighthouse SEO
audits, OWASP Secure Headers, CWE, GDPR/ePrivacy signals). Passive and read-only:
same-origin GET requests only, robots.txt obeyed, no payloads. Nothing leaves your machine
except those requests to the site you point it at.
"""
import argparse, csv, html, http.client, ipaddress, json, os, re, socket, ssl, sys, tempfile, time
import urllib.parse as up, urllib.request as ur, urllib.error as ue
import urllib.robotparser as rp
from html.parser import HTMLParser

__version__ = "0.2.24"
UA = "PageAudit/%s (+passive site audit; polite)" % __version__
MAX_BYTES = 5_000_000
FETCH_DEADLINE = 15.0          # total seconds per fetch, not per socket read
CACHE_BUDGET = 40_000_000      # bytes of fetched bodies kept in memory
NORMAL = {"high": 8, "medium": 3, "low": 1}; STRICT = {"high": 10, "medium": 4, "low": 2}
PASS_NORMAL, PASS_STRICT = 80, 90
TRACKERS = ("google-analytics.com", "googletagmanager.com", "doubleclick.net", "facebook.net",
            "connect.facebook.com", "hotjar.com", "clarity.ms", "mixpanel.com", "segment.com",
            "fullstory.com", "googlesyndication.com", "ads-twitter.com", "snap.licdn.com")
WCAG = "https://www.w3.org/TR/WCAG22/"
LH = "https://developer.chrome.com/docs/lighthouse/seo/"
OWASP = "https://owasp.org/www-project-secure-headers/"
CWE = "https://cwe.mitre.org/data/definitions/%s.html"
# code -> (standard, rule id, source URL)
RULES = {
 "img-alt": ("WCAG 2.2 A", "1.1.1 Non-text Content", WCAG + "#non-text-content"),
 "html-lang": ("WCAG 2.2 A", "3.1.1 Language of Page", WCAG + "#language-of-page"),
 "title-missing": ("WCAG 2.2 A", "2.4.2 Page Titled", WCAG + "#page-titled"),
 "zoom-blocked": ("WCAG 2.2 AA", "1.4.4 Resize Text", WCAG + "#resize-text"),
 "form-label": ("WCAG 2.2 A", "3.3.2 Labels or Instructions / 4.1.2", WCAG + "#labels-or-instructions"),
 "link-text": ("WCAG 2.2 A", "2.4.4 Link Purpose", WCAG + "#link-purpose-in-context"),
 # heuristics: this tool's own rules of thumb, NOT standards failures. A missing/duplicated H1 is not
 # a WCAG 1.3.1 violation, and no standard fixes title/description lengths; keep them out of the WCAG/Lighthouse claims.
 "h1": ("PageAudit heuristic", "one main heading per page", ""),
 "crawl-scope": ("PageAudit heuristic", "what the crawl left out (non-HTML links, query variants)", ""),
 "title-length": ("PageAudit heuristic", "title length 10-70 characters", ""),
 "meta-description-length": ("PageAudit heuristic", "meta description length 50-160 characters", ""),
 "meta-description": ("Lighthouse SEO", "meta-description", LH + "meta-description/"),
 "canonical": ("Lighthouse SEO", "canonical", LH + "canonical/"),
 "viewport": ("Lighthouse", "viewport", "https://developer.chrome.com/docs/lighthouse/pwa/viewport/"),
 "noindex": ("Lighthouse SEO", "is-crawlable", LH + "is-crawlable/"),
 "broken-link": ("Lighthouse SEO", "http-status-code / crawlable links", LH + "http-status-code/"),
 "broken-image": ("Lighthouse", "image 404", "https://developer.chrome.com/docs/lighthouse/"),
 "robots": ("Google Search Essentials", "robots.txt", "https://developers.google.com/search/docs/essentials"),
 "sitemap": ("Google Search Essentials", "sitemap", "https://developers.google.com/search/docs/essentials"),
 "title-duplicate": ("Google Search Essentials", "unique, descriptive titles", "https://developers.google.com/search/docs/essentials"),
 "open-graph": ("Open Graph protocol", "og:title, og:image", "https://ogp.me/"),
 "img-size": ("Core Web Vitals", "CLS <= 0.1 (reserve image space)", "https://web.dev/articles/cls"),
 "render-blocking": ("Core Web Vitals", "LCP <= 2.5 s (render-blocking script)", "https://web.dev/articles/lcp"),
 "page-weight": ("Core Web Vitals", "LCP <= 2.5 s (page size)", "https://web.dev/articles/lcp"),
 "image-weight": ("Core Web Vitals", "LCP <= 2.5 s (image size)", "https://web.dev/articles/lcp"),
 "hdr-hsts": ("OWASP Secure Headers", "Strict-Transport-Security", OWASP + "#strict-transport-security"),
 "hdr-csp": ("OWASP Secure Headers", "Content-Security-Policy (XSS, CWE-693)", OWASP + "#content-security-policy"),
 "hdr-nosniff": ("OWASP Secure Headers", "X-Content-Type-Options (MIME sniffing)", OWASP + "#x-content-type-options"),
 "hdr-frame": ("OWASP Secure Headers", "X-Frame-Options / frame-ancestors (clickjacking, CWE-1021)", OWASP + "#x-frame-options"),
 "hdr-referrer": ("OWASP Secure Headers", "Referrer-Policy", OWASP + "#referrer-policy"),
 "hdr-permissions": ("OWASP Secure Headers", "Permissions-Policy", OWASP + "#permissions-policy"),
 "hdr-server": ("OWASP / CWE-200", "server version disclosure", CWE % 200),
 "cors-wildcard": ("OWASP A05 / CWE-942", "permissive CORS with credentials", CWE % 942),
 "cookie-flags": ("OWASP / CWE-614, CWE-1004, CWE-1275", "cookie Secure, HttpOnly, SameSite", CWE % 614),
 "mixed-content": ("OWASP A02 / CWE-319", "cleartext resource on https page", CWE % 319),
 "sri-missing": ("OWASP A08 / CWE-353", "Subresource Integrity", CWE % 353),
 "exposed-file": ("OWASP A05 / CWE-538", "sensitive file exposed", CWE % 538),
 "open-redirect": ("OWASP / CWE-601", "open redirect pattern in link", CWE % 601),
 "old-library": ("OWASP A06 / CWE-1104", "known vulnerable JS library version", CWE % 1104),
 "trackers": ("GDPR / ePrivacy Art. 5(3)", "tracker loaded before consent signal", "https://eur-lex.europa.eu/eli/dir/2002/58/oj"),
 "cookie-first-load": ("GDPR / ePrivacy Art. 5(3)", "cookie set on first load", "https://eur-lex.europa.eu/eli/dir/2002/58/oj"),
 "privacy-link": ("GDPR Art. 13", "privacy notice link", "https://eur-lex.europa.eu/eli/reg/2016/679/oj"),
 "third-party": ("GDPR Art. 5 / 44", "data sent to other hosts", "https://eur-lex.europa.eu/eli/reg/2016/679/oj"),
}
NO_SRI_HOSTS = ("umami.is", "plausible.io", "goatcounter.com", "cloudflareinsights.com", "simpleanalyticscdn.com", "usefathom.com", "pirsch.io")  # vendor-updated scripts cannot carry SRI
OLD_LIBS = [  # (regex on script url, name, first safe version, advisory)
 (re.compile(r"jquery[-.@/](\d+\.\d+(?:\.\d+)?)", re.I), "jQuery", (3, 5, 0), "CVE-2020-11022"),
 (re.compile(r"bootstrap[-.@/](\d+\.\d+(?:\.\d+)?)", re.I), "Bootstrap", (4, 3, 1), "CVE-2019-8331"),
 (re.compile(r"lodash[-.@/](\d+\.\d+(?:\.\d+)?)", re.I), "lodash", (4, 17, 21), "CVE-2021-23337"),
 (re.compile(r"moment[-.@/](\d+\.\d+(?:\.\d+)?)", re.I), "Moment.js", (2, 29, 4), "CVE-2022-31129"),
 (re.compile(r"angular(?:js)?[-.@/](1\.\d+(?:\.\d+)?)", re.I), "AngularJS", (99, 0, 0), "end of life"),
]
EXPOSED = [("/.git/HEAD", re.compile(rb"^ref: refs/")), ("/.env", re.compile(rb"^[A-Z0-9_]+=", re.M)),
           ("/.git/config", re.compile(rb"\[core\]")), ("/.DS_Store", re.compile(rb"^\x00\x00\x00\x01Bud1"))]
REDIR_PARAMS = re.compile(r"[?&](?:redirect|redirect_uri|redirect_url|return|returnurl|return_to|next|url|goto|dest|continue)=(?:https?(?::|%3a)|//|%2f%2f)", re.I)


V6_REFUSE = [ipaddress.ip_network(n) for n in ("64:ff9b:1::/48", "fec0::/10", "2001::/32", "100::/64", "fc00::/7", "ff00::/8")]

def ip_ok(ip, allow_private):
    """Public unicast addresses only. NAT64, 6to4 and v4-mapped forms are unwrapped and re-checked."""
    a = ipaddress.ip_address(ip)
    if allow_private: return True
    if a.version == 6:
        if getattr(a, "ipv4_mapped", None): return ip_ok(str(a.ipv4_mapped), False)
        if a in ipaddress.ip_network("64:ff9b::/96"): return ip_ok(str(ipaddress.ip_address(a.packed[-4:])), False)
        if a in ipaddress.ip_network("2002::/16"): return ip_ok(str(ipaddress.ip_address(a.packed[2:6])), False)
        if any(a in n for n in V6_REFUSE) or a.is_multicast: return False
    return a.is_global and not a.is_multicast


class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = None; self._t = False; self.meta = {}; self.canonical = None; self.lang = None
        self.h1 = 0; self.imgs = []; self.links = []; self.res = []; self.noindex = False
        self.scripts = []; self.styles = []; self.inputs = []; self.labels_for = set(); self._lab = 0
        self.anchors = []; self._a = None; self.in_head = False; self.labelled_by_wrap = 0
    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "html": self.lang = a.get("lang")
        elif tag == "head": self.in_head = True
        elif tag == "body": self.in_head = False
        elif tag == "title": self._t = True; self.title = ""
        elif tag == "meta":
            k = (a.get("name") or a.get("property") or "").lower()
            if k: self.meta[k] = a.get("content", "")
            if k == "robots" and "noindex" in a.get("content", "").lower(): self.noindex = True
        elif tag == "link":
            rel = a.get("rel", "").lower().split()
            if "canonical" in rel: self.canonical = a.get("href", "")
            if "stylesheet" in rel and a.get("href"): self.res.append(a["href"]); self.styles.append(a)
        elif tag == "h1": self.h1 += 1
        elif tag == "img":
            self.imgs.append(a)
            if a.get("src"): self.res.append(a["src"])
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"]); self._a = [a, ""]
        elif tag == "script":
            a["_head"] = self.in_head; self.scripts.append(a)
            if a.get("src"): self.res.append(a["src"])
        elif tag in ("iframe", "source", "video", "audio") and a.get("src"): self.res.append(a["src"])
        elif tag == "label":
            self._lab += 1
            if a.get("for"): self.labels_for.add(a["for"])
        elif tag in ("input", "select", "textarea"):
            if a.get("type", "text").lower() not in ("hidden", "submit", "button", "image", "reset"):
                a["_wrapped"] = self._lab > 0; self.inputs.append(a)
    def handle_endtag(self, tag):
        if tag == "title": self._t = False
        elif tag == "label" and self._lab: self._lab -= 1
        elif tag == "a" and self._a: self.anchors.append(self._a); self._a = None
    def handle_data(self, d):
        if self._t and self.title is not None: self.title += d
        if self._a is not None: self._a[1] += d


def parse(text):
    p = Page()
    try: p.feed(text); p.close()
    except Exception: pass
    return p


def _connect(ips, port, timeout):
    """Try each validated address in order (an unreachable IPv6 must not block an IPv4 host)."""
    err = None
    for ip in ips:
        try: return socket.create_connection((ip, port), timeout)
        except OSError as e: err = e
    raise err or OSError("no address")


class PinHTTP(http.client.HTTPConnection):
    """Connects to a pre-validated IP; the Host header still carries the hostname."""
    def __init__(self, *a, ip=None, **k): super().__init__(*a, **k); self._ip = ip
    def connect(self): self.sock = _connect(self._ip, self.port, self.timeout)

class PinHTTPS(http.client.HTTPSConnection):
    def __init__(self, *a, ip=None, **k): super().__init__(*a, **k); self._ip = ip
    def connect(self):
        s = _connect(self._ip, self.port, self.timeout)
        self.sock = self._context.wrap_socket(s, server_hostname=self.host)


class Source:
    def __init__(self, target, delay=0.5, allow_private=False, timeout=5, deadline=FETCH_DEADLINE):
        self.delay = delay; self.timeout = timeout; self.deadline = deadline; self.last = 0
        self.allow_private = allow_private; self.cache = {}; self.cached = 0; self.hdr = {}
        if target.startswith(("http://", "https://")):
            self.kind = "url"; self.root = target
            u = up.urlsplit(target); self.origin = (u.scheme,) + norm_origin(u.scheme, u.netloc); self.netloc = norm_netloc(u.scheme, u.netloc)
            self.start = up.urlunsplit((u.scheme, u.netloc, u.path or "/", u.query, ""))
            self.ip = self.resolve_once(u.hostname, u.port or (443 if u.scheme == "https" else 80))
            self.robots = rp.RobotFileParser(); self.robots_status = None
            # RFC 9309: every 2xx carries the rules (not only 200); 4xx = no restrictions; 5xx = full disallow.
            # A network error (status 0) is no answer at all: FAIL CLOSED (block the crawl) - without
            # the rules, fetching could hit pages the owner excluded. The findings say which case ran.
            try:
                st, body, _ = self._get(up.urlunsplit((u.scheme, u.netloc, "/robots.txt", "", "")))
                self.robots_status = st
                if 200 <= st < 300: self.robots.parse(body.decode("utf-8", "replace").splitlines())   # every 2xx carries the rules (204/empty body = no rules)
                elif st == 429 or 500 <= st < 600: self.robots.parse(["User-agent: *", "Disallow: /"])   # 5xx = unreachable: RFC 9309 REQUIRES full disallow. 429 is a 4xx (RFC: unavailable = crawling is allowed); treating it as full disallow is a conservative choice, not the RFC
                elif st <= 0: self.robots.parse(["User-agent: *", "Disallow: /"])   # fail closed
                else: self.robots.parse([])   # 404 and other 4xx: no restrictions (RFC 9309)
            except Exception:
                self.robots_status = 0
                self.robots.parse(["User-agent: *", "Disallow: /"])   # fail closed
        else:
            self.kind = "dir"; self.root = os.path.realpath(target)
            if not os.path.isdir(self.root): raise SystemExit("not a folder or URL: " + target)
            self.start = "/index.html"
    def resolve_once(self, host, port):
        """Resolve one time, validate every answer, then connect only to that IP (no DNS re-lookup)."""
        try: infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror: raise SystemExit("cannot resolve " + str(host))
        for i in infos:
            if not ip_ok(i[4][0], self.allow_private):
                raise SystemExit("refusing non-public address %s (use --allow-private for your own local preview)" % i[4][0])
        return list(dict.fromkeys(i[4][0] for i in infos))
    def opener(self):
        src = self
        class H(ur.HTTPHandler):
            def http_open(h, req): return h.do_open(PinHTTP, req, ip=src.ip)
        class S(ur.HTTPSHandler):
            def https_open(h, req): return h.do_open(PinHTTPS, req, ip=src.ip, context=ssl.create_default_context())
        class R(ur.HTTPRedirectHandler):
            def redirect_request(h, req, fp, code, msg, headers, newurl):
                return super().redirect_request(req, fp, code, msg, headers, newurl) if src.same_origin(newurl) else None
        return ur.build_opener(H, S, R, ur.HTTPErrorProcessor)
    def _get(self, url):
        wait = self.delay - (time.time() - self.last)
        if wait > 0: time.sleep(wait)
        self.last = time.time(); end = time.monotonic() + self.deadline
        try:
            with self.opener().open(ur.Request(url, headers={"User-Agent": UA}), timeout=self.timeout) as r:
                buf = bytearray()
                while len(buf) <= MAX_BYTES:
                    if time.monotonic() > end: return 0, b"", ""        # total deadline hit
                    c = r.read1(8192)
                    if not c: break
                    buf += c
                self.hdr[url] = r.headers
                return r.status, bytes(buf[:MAX_BYTES]), r.headers.get("Content-Type", "")
        except ue.HTTPError as e:
            self.hdr[url] = e.headers
            if "infinite loop" in str(getattr(e, "msg", "")) or "redirect" in str(getattr(e, "msg", "")).lower() and e.code in (300, 310): return -4, b"", ""
            return (-3 if e.code in (301, 302, 303, 307, 308) else e.code), b"", ""
        except Exception:
            return 0, b"", ""
    def same_origin(self, url):
        u = up.urlsplit(url); return (u.scheme,) + norm_origin(u.scheme, u.netloc) == self.origin
    def fetch(self, p):
        if p in self.cache: return self.cache[p]
        if self.kind == "url":
            if not self.same_origin(p): res = (-1, b"", "")
            elif not self.robots.can_fetch(UA, p): res = (-2, b"", "")
            else: res = self._get(p)
        else: res = self._read_local(p)
        if self.cached + len(res[1]) <= CACHE_BUDGET:
            self.cache[p] = res; self.cached += len(res[1])
        return res
    def _read_local(self, rel):
        rel = up.unquote(rel.split("#")[0].split("?")[0]).lstrip("/")
        full = os.path.realpath(os.path.join(self.root, rel))
        if full != self.root and not full.startswith(self.root + os.sep): return (-1, b"", "")
        if os.path.isdir(full): full = os.path.join(full, "index.html")
        if not os.path.isfile(full): return (404, b"", "")
        with open(full, "rb") as f: data = f.read(MAX_BYTES)
        return (200, data, "text/html" if full.lower().endswith((".html", ".htm")) else "application/octet-stream")
    def resolve(self, base, href):
        href = href.strip()
        if not href or href.startswith(("mailto:", "tel:", "javascript:", "data:", "#")): return None
        if self.kind == "dir" and href.startswith(("http://", "https://", "//")): return href
        return up.urljoin(base, href).split("#")[0]


def norm(u, keep_query=False):
    p = up.urlsplit(u); return up.urlunsplit((p.scheme, p.netloc, p.path or "/", p.query if keep_query else "", ""))

SENSITIVE_PARAMS = {"token", "key", "api_key", "apikey", "api-key", "secret", "client_secret", "password", "passwd", "pwd",
                    "auth", "authenticity_token", "session", "sessionid", "sid", "code", "state", "nonce", "access_token",
                    "refresh_token", "id_token", "signature", "sig", "jwt", "credential", "private_key", "assertion", "otp", "pin"}
def _sensitive(k):
    """Sensitivity rules applied to the full decoded key, the base name before any "[", every bracket segment
    (user[password], a[b][c], a bare "[token]") and every underscore/dash/dot/colon compound segment
    (x_state, x-nonce, x.state, user:password)."""
    k = k.lower()
    def hit(s):
        return (s in SENSITIVE_PARAMS or s.startswith(("sig", "signature"))
                or s.endswith(("token", "key")))   # plain suffix: csrfmiddlewaretoken/requesttoken carry no separator; over-redacting is the safe direction
    if hit(k): return True
    parts = [s for s in re.split(r"[\[\]_.\-:]+", k) if s]
    return len(parts) > 1 and any(hit(s) for s in parts) or (len(parts) == 1 and parts[0] != k and hit(parts[0]))
_URL_NOISE = "".join(map(chr, range(0x21)))   # space and C0 controls: browsers ignore them before a URL, so do we
_REDIRECT_DEPTH_CAP = 5   # sso -> gateway -> app -> target is not exotic; anything deeper fails closed to ***
_UNQUOTE_CAP = 4          # triple-encoded redirect values exist in the wild

def _norm_redirect(s):
    """WHATWG-style normalization of a redirect value, so the redactor sees the same URL the browser would navigate
    to: leading space/C0 noise stripped, backslashes mapped to slashes, an http(s): scheme always given its //
    (http:u:p@x -> http://u:p@x), and a leading run of 1-2 slashes (any mix of / and \\) read as protocol-relative."""
    s = s.lstrip(_URL_NOISE).replace("\\", "/")
    s = re.sub(r"(?i)^(https?:)/*", r"\1//", s)
    if s.startswith("/") and not s.startswith("//"): s = "/" + s   # one leading slash reads as protocol-relative here
    return s

def _authority_creds_stripped(s):
    """Fail closed on userinfo shapes the URL splitter cannot see: \\\\u:p@x after backslash mapping, a bare u:p@x,
    ftp:u:p@x without slashes. If the first authority-like segment (before the first / ? #) holds an @ with a :
    before it, everything up to and including the last @ in that segment is userinfo. Values with a real
    scheme:// or // netloc return None: redact_query already strips those. A bare user@host with no colon is an
    email far more often than a credential, so it is left alone."""
    if s.startswith("//") or re.match(r"(?i)^[a-z][a-z0-9+.-]*://", s): return None
    seg = re.split(r"[/?#]", s, 1)[0]
    at = seg.rfind("@")
    if at == -1 or ":" not in seg[:at]: return None
    return s[at + 1:]

def _url_shaped(s):
    """The shapes a redirect param's value takes: an absolute http(s) URL, a protocol-relative one (//host/...),
    a root-relative path (/dashboard?...), or anything urlsplit parses a query out of."""
    if re.match(r"(?i)^(https?://|/)", s): return True
    try: return bool(up.urlsplit(s).query)
    except Exception: return False

def _redact_nested_value(v, depth):
    """Redirect params (next=, return=, continue=, ...) carry a whole URL as their value, and that URL can itself hold
    userinfo or sensitive query keys. The value goes through _norm_redirect (the URL a browser would navigate to),
    percent-encoded layers are unwrapped one at a time (up to _UNQUOTE_CAP) until the URL shows, and
    _authority_creds_stripped fails closed on userinfo the splitter cannot see. Redacted output is re-encoded the
    same number of times so the caller's single re-quote restores the original nesting. Past the depth cap the
    value fails closed to *** rather than passing uninspected. None when nothing changed."""
    inner, extra = _norm_redirect(v), 0
    while not _url_shaped(inner) and extra < _UNQUOTE_CAP:
        nxt = _norm_redirect(up.unquote(inner))
        if nxt == inner: break
        inner, extra = nxt, extra + 1
    stripped = _authority_creds_stripped(inner)
    if stripped is not None: inner = stripped
    if not _url_shaped(inner) and stripped is None: return None
    if depth >= _REDIRECT_DEPTH_CAP: return "***"   # fail closed: a deeper nest we will not inspect never survives
    red = redact_query(inner, _depth=depth + 1)
    if red == inner and stripped is None: return None   # nothing redacted inside: keep the original value byte-identical
    for _ in range(extra): red = up.quote(red, safe="")
    return red
def _redact_pairs(text, _depth=0):
    """Redact sensitive values in a query or fragment string. Splits on & AND ; (both are separators in the wild;
    parse_qsl alone misses ;). Values that are themselves URLs (redirect params) are redacted recursively up to
    _REDIRECT_DEPTH_CAP levels; a still-nested value past the cap fails closed to ***.
    Byte-identical when nothing is redacted; on a rebuild every name/value is re-quoted
    so an encoded separator (%26) inside a benign value can never leak out as a real one."""
    pieces = []
    for pc in re.split("[&;]", text):
        k, eq, v = pc.partition("=")
        pieces.append((up.unquote_plus(k), eq, up.unquote_plus(v)))   # decode once, re-quote once: a%26b round-trips as a%26b, never as a real &
    nested = False
    for i, (k, eq, v) in enumerate(pieces):
        if not eq: continue
        nv = _redact_nested_value(v, _depth)
        if nv is not None: pieces[i] = (k, eq, nv); nested = True
    if not nested and not any(eq and _sensitive(k) for k, eq, _v in pieces): return text   # detection on the DECODED key: tok%65n cannot dodge it
    out = []
    for k, eq, v in pieces:
        if eq and _sensitive(k): out.append(up.quote(k, safe="") + "=***")
        elif eq: out.append(up.quote(k, safe="") + "=" + up.quote(v, safe=""))
        else: out.append(up.quote(k, safe=""))
    return "&".join(out)
def _bare_netloc(p):
    """scheme://host[:port] with any userinfo removed; tolerant of malformed ports."""
    try: host = p.hostname or ""
    except ValueError: host = p.netloc.split("@")[-1].split(":")[0]
    try:
        if p.port: host += ":%d" % p.port
    except ValueError: pass
    return host
def _ipv4_number(part):
    """One WHATWG IPv4 number: 0x/0X hex; a leading 0 is OCTAL (010 = 8); a part that is neither (empty, non-digits, or invalid octal like 08) means the host is not an IPv4 address at all (browsers then resolve it as a DNS name)."""
    try:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", part): return int(part[2:], 16)   # strict WHATWG hex: int(p, 16) would also accept 0x_7f000001, +0x... and padded whitespace (Pally v0.2.21)
        if not part or not part.isascii() or not part.isdigit(): return None
        if len(part) > 1 and part.startswith("0"):
            return int(part, 8) if all(c in "01234567" for c in part) else None   # WHATWG: leading 0 = octal
        return int(part)
    except ValueError: return None

def canon_host(host):
    """Canonical IP literal for origin keys (Pally/cyber): IPv6 compressed exactly as written - a mapped literal stays IPv6 ([::ffff:192.0.2.1] is NOT 192.0.2.1: browsers keep them distinct) and a scoped literal keeps its zone (%eth0 vs %eth1 never merge). WHATWG IPv4 spellings fold to dotted-quad: 2130706433 = 0x7f000001 = 0177.0.0.1 = 127.1 = 127.0.0.1. None when not an IP literal."""
    try:
        cand = host.replace("%25", "%") if ":" in host else host   # URLs percent-encode the zone separator
        ip = ipaddress.ip_address(cand)
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            out = "::ffff:" + str(mapped)   # pinned across Python versions: 3.13 prints mapped addresses dotted, older ones hex
            scope = getattr(ip, "scope_id", None)
            return out + ("%" + scope if scope else "")   # mapped stays IPv6 (distinct from plain IPv4, like browsers); zones never merge
        return ip.compressed
    except ValueError: pass
    parts = host.split(".")
    if len(parts) > 1 and parts[-1] == "": parts.pop()   # WHATWG drops one trailing empty part ("127.0.0.1." is still the address)
    if not (1 <= len(parts) <= 4): return None
    nums = [_ipv4_number(p) for p in parts]
    if any(n is None for n in nums): return None
    if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)): return None   # WHATWG range rules
    val = nums[-1]
    for i, n in enumerate(nums[:-1]): val += n << (8 * (3 - i))
    return str(ipaddress.IPv4Address(val))

def norm_origin(scheme, netloc):
    """Structured origin key (host, port): host lowercased and IDNA-encoded, userinfo removed, a default port is None. Compared as a tuple so [2001:db8::1]:8080 and [2001:db8::1:8080] can never collide (Pally)."""
    try:
        sp = up.urlsplit("//" + netloc)
        host = (sp.hostname or "").lower()
        canon = canon_host(host)
        if canon: host = canon
        else:
            try: host = host.encode("idna").decode("ascii")
            except (UnicodeError, ValueError): pass
        port = sp.port
    except ValueError: return (netloc.split("@")[-1].lower(), None)
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443): port = None
    return (host, port)

def norm_netloc(scheme, netloc):
    """Canonical authority string: IDNA host, userinfo removed, default ports dropped, IPv6 bracketed. HTTP://EXAMPLE.com:80 and http://example.com are one origin."""
    host, port = norm_origin(scheme, netloc)
    if ":" in host and not host.startswith("["): host = "[%s]" % host
    if port is not None: host += ":%d" % port
    return host

def redact_query(u, _depth=0):
    """Sensitive query AND fragment values (token=, state=, nonce=, *_key, api-key, #access_token=, ...) become *** and any
    userinfo (user:pass@) is stripped: a report gets shared, so it must not carry credentials the crawl happened to see.
    URLs with nothing sensitive and no userinfo pass through byte-identical."""
    try:
        p = up.urlsplit(u)
        creds = "@" in p.netloc
        q = _redact_pairs(p.query, _depth) if p.query else p.query
        frag = _redact_pairs(p.fragment, _depth) if p.fragment else p.fragment
        if not creds and q == p.query and frag == p.fragment: return u
        return up.urlunsplit((p.scheme, _bare_netloc(p) if creds else p.netloc, p.path, q, frag))
    except Exception: return u
def _clip(u, n=70):
    """A URL for a finding message: redacted FIRST (userinfo, sensitive values), then clipped - a credential
    longer than the clip must never survive as the prefix of a clipped URL."""
    return redact_query(u)[:n]

def redact_target(t):
    """The target as reports may show it: no userinfo (public_target), no fragment at all, sensitive query values ***."""
    try:
        p = up.urlsplit(public_target(t))
        return up.urlunsplit((p.scheme, p.netloc, p.path, _redact_pairs(p.query) if p.query else "", ""))
    except Exception: return public_target(t)
def redact_text(t):
    """Redact sensitive query/fragment values and strip userinfo inside every URL or path token of a free-text finding message."""
    return " ".join(redact_query(tok) if ("?" in tok or "#" in tok or "@" in tok) else tok for tok in t.split(" "))
def redact_findings(findings):
    for f in findings:
        f["message"] = redact_text(f["message"])
        if f["page"]: f["page"] = redact_query(f["page"])
    return findings


def public_target(t):
    """The target as reports may show it: userinfo (http://user:pass@host/) is never echoed anywhere."""
    if t.startswith(("http://", "https://")):
        u = up.urlsplit(t)
        if "@" in u.netloc:
            host = u.hostname or ""
            try:
                if u.port: host += ":%d" % u.port
            except ValueError: pass
            return up.urlunsplit((u.scheme, host, u.path, u.query, ""))
    return t


def F(sev, code, msg, page=None, fix=""):
    std, rid, src = RULES.get(code, ("", "", ""))
    return {"severity": sev, "code": code, "message": msg, "page": page, "fix": fix,
            "standard": std, "rule": rid, "source": src, "kind": "heuristic" if std == "PageAudit heuristic" else "standards"}


SCORE_NOTE = "The score is PageAudit's own weighted signal over the checks it ran, not a standards-conformance score."


def ver(s): return tuple(int(x) for x in (s.split(".") + ["0", "0"])[:3])


def check_headers(h, https, lab, out):
    g = lambda k: (h.get(k) or "")
    if https and not g("Strict-Transport-Security"): out.append(F("high", "hdr-hsts", "No Strict-Transport-Security header", lab, "Send max-age=31536000; includeSubDomains"))
    if not g("Content-Security-Policy"): out.append(F("medium", "hdr-csp", "No Content-Security-Policy header (XSS defence in depth)", lab, "Add a CSP, start with default-src 'self'"))
    if g("X-Content-Type-Options").lower() != "nosniff": out.append(F("medium", "hdr-nosniff", "X-Content-Type-Options: nosniff missing", lab, "Send X-Content-Type-Options: nosniff"))
    if not g("X-Frame-Options") and "frame-ancestors" not in g("Content-Security-Policy").lower(): out.append(F("medium", "hdr-frame", "No clickjacking protection (X-Frame-Options or CSP frame-ancestors)", lab, "Send X-Frame-Options: DENY or frame-ancestors 'self'"))
    if not g("Referrer-Policy"): out.append(F("low", "hdr-referrer", "No Referrer-Policy header", lab, "Send Referrer-Policy: strict-origin-when-cross-origin"))
    if not g("Permissions-Policy"): out.append(F("low", "hdr-permissions", "No Permissions-Policy header", lab, "Restrict camera, microphone, geolocation"))
    for k in ("Server", "X-Powered-By"):
        if re.search(r"\d+\.\d+", g(k)): out.append(F("low", "hdr-server", "%s header discloses a version: %s" % (k, g(k)[:40]), lab, "Hide version numbers"))
    if g("Access-Control-Allow-Origin") == "*" and g("Access-Control-Allow-Credentials").lower() == "true":
        out.append(F("high", "cors-wildcard", "CORS allows any origin with credentials", lab, "Name the allowed origins"))
    for c in (h.get_all("Set-Cookie") or []):
        name = c.split("=", 1)[0].strip(); miss = []
        attrs = {a.split("=", 1)[0].strip().lower() for a in c.split(";")[1:]}   # attribute NAMES as ;-separated tokens: a value like "notsecure" must not count as the Secure attribute (Pally v0.2.21)
        if https and "secure" not in attrs: miss.append("Secure")
        if "httponly" not in attrs: miss.append("HttpOnly")
        if "samesite" not in attrs: miss.append("SameSite")
        if miss: out.append(F("medium", "cookie-flags", "Cookie %s lacks %s" % (name[:30], ", ".join(miss)), lab, "Set the missing flags"))


# standard family -> (per-page check codes, site-wide check codes). "Checks run" = pages x per-page codes + site-wide codes.
FAMILIES = {
 "WCAG 2.2 (partial)": (["img-alt", "html-lang", "title-missing", "zoom-blocked", "form-label", "link-text"], []),
 "Lighthouse/Search SEO": (["meta-description", "canonical", "viewport", "noindex", "broken-link", "title-duplicate"], ["robots", "sitemap"]),
 "PageAudit heuristics (not standards)": (["h1", "title-length", "meta-description-length"], []),
 "OWASP secure headers": ([], ["hdr-hsts", "hdr-csp", "hdr-nosniff", "hdr-frame", "hdr-referrer", "hdr-permissions", "hdr-server", "cors-wildcard", "cookie-flags"]),
 "GDPR/ePrivacy signals": (["trackers", "third-party"], ["cookie-first-load", "privacy-link"]),
 "CWE passive surface": (["mixed-content", "sri-missing", "open-redirect", "old-library"], ["exposed-file"]),
 "Core Web Vitals causes": (["img-size", "render-blocking", "page-weight", "image-weight"], []),
}

def compliance(findings, pages, is_url, ran_site=None):
    """ran_site: the site-wide check codes that actually RAN (None = all of them). A family whose checks never ran is
    None, never a graded 0/0 - and a check that never ran is never counted as passed (Pally v0.2.22: an early robots
    stop used to show SEO 1/2 and CWE 1/1 although the sitemap fetch and the exposed-file probes never happened)."""
    out = {}
    for fam, (pp, site) in FAMILIES.items():
        if fam == "OWASP secure headers" and (not is_url or pages == 0): out[fam] = None; continue   # headers need a live server AND at least one audited page: zero pages means they were gated off, not passed (Pally v0.2.21)
        if fam == "GDPR/ePrivacy signals" and pages == 0: out[fam] = None; continue   # its site checks (first-load cookie, privacy link) need an audited page too
        site_ran = site if ran_site is None else [c for c in site if c in ran_site]
        run = pages * len(pp) + len(site_ran)
        if run == 0: out[fam] = None; continue   # nothing in this family ran (early exit or wrong mode): None, not a grade
        bad = len({(f["code"], f["page"] if f["code"] in pp else None) for f in findings if f["code"] in pp or f["code"] in site_ran})
        out[fam] = {"run": run, "passed": max(0, run - bad), "pct": round(100 * max(0, run - bad) / run, 1)}
    return out


def audit(target, max_pages=50, delay=0.5, allow_private=False, strict=False, deadline=FETCH_DEADLINE, total_deadline=300, max_link_checks=60, crawl_queries=False, include_ext=(), full_urls=False):
    src = Source(target, delay, allow_private, deadline=deadline)
    W = STRICT if strict else NORMAL
    findings, pages = [], {}
    if src.kind == "url" and not src.robots.can_fetch(UA, src.start):
        if (src.robots_status or 0) <= 0: why = "robots.txt could not be fetched (network error or timeout), so the crawl stopped: without the rules, fetching could hit pages the owner excluded (fail closed)"
        elif src.robots_status == 429: why = "robots.txt answered 429 Too Many Requests; RFC 9309 reads a 4xx as unavailable (which permits crawling), but this audit conservatively treats 429 as unavailable = a full disallow"
        elif 500 <= src.robots_status < 600: why = "robots.txt was unavailable (status %s), which RFC 9309 reads as a full disallow" % src.robots_status
        else: why = "robots.txt disallows this agent"
        findings.append(F("high", "robots", "Nothing crawled: " + why, "/", "Fix /robots.txt or allow the audit agent"))
        findings.sort(key=lambda f: f["severity"])
        comp = compliance(findings, 0, True, ran_site={"robots"})   # the crawl stopped at robots: only the robots check itself ran - sitemap, headers, cookies and the exposed-file probes never did (Pally v0.2.22)
        lims = []
        if src.robots_status == 429: lims.append("Incomplete run: robots.txt answered 429 Too Many Requests; retry later.")
        lims.append("The crawl stopped at robots.txt: only the robots check ran; sitemap, security headers, cookies and sensitive-file probes were not checked.")
        lims += ["Not checked in this run: %s." % fam for fam, v in comp.items() if v is None]
        if not full_urls: redact_findings(findings)
        return {"tool": "PageAudit " + __version__, "target": public_target(target) if full_urls else redact_target(target), "mode": "strict" if strict else "normal",
                "pass_threshold": PASS_STRICT if strict else PASS_NORMAL, "passed": None if src.robots_status == 429 else False, "pages": 0,
                "score": None if src.robots_status == 429 else 0, "status": "incomplete" if src.robots_status == 429 else "complete", "findings": findings,
                "counts": {k: sum(1 for f in findings if f["severity"] == k) for k in W},
                "compliance": comp,
                "compliance_note": "Share of checks run that passed (pages x checks). Covers only the rules this tool checks, not a certification.",
                "limitations": lims, "full_urls": full_urls,
                "score_note": SCORE_NOTE}
    extra_ext = tuple("." + e.lower().lstrip(".") for e in include_ext)
    queue, seen = [src.start], {norm(src.start, crawl_queries)}
    if up.urlsplit(src.start).path.endswith("/index.html"):
        seen.add(norm(src.start[:-len("index.html")], crawl_queries))   # "/" and "/index.html" are the same page: never audit it twice
    skipped_ext, skipped_ct, collapsed = {}, 0, set()   # nothing the crawl leaves out is silent (distinct paths)
    rate_limited = False
    t_end = time.monotonic() + total_deadline; checked = 0
    while queue and len(pages) < max_pages and time.monotonic() < t_end:
        url = queue.pop(0); st, body, ct = src.fetch(url)
        label = url if src.kind == "dir" else (up.urlsplit(url).path or "/")
        if st != 200:
            if url == src.start and st != -2:   # -2 (robots-blocked) gets its own finding above
                if st == 429:
                    findings.append(F("high", "unverified-page", "Start page could not be verified: the server rate-limited the check (429 Too Many Requests); the audit is incomplete. This does not mean the page is broken.", label, "Retry the audit later or check the site's rate limiting"))
                    rate_limited = True
                else: findings.append(F("high", "broken-link", "Start page not reachable (status %s)" % st, label, "Check the address or folder has index.html"))
            continue
        if src.kind == "url" and "html" not in ct.lower(): skipped_ct += 1; continue
        p = parse(body.decode("utf-8", "replace")); pages[url] = {"label": label, "bytes": len(body), "p": p}
        for h in p.links:
            n = src.resolve(url, h)
            if not n: continue
            had_query = bool(up.urlsplit(n).query)
            raw = n
            n = norm(n, crawl_queries)
            if n in seen:
                if had_query and not crawl_queries: collapsed.add(raw)
                continue
            if src.kind == "url" and not src.same_origin(n): continue
            if src.kind == "dir" and n.startswith(("http://", "https://", "//")): continue
            last = n.split("?")[0].rsplit("/", 1)[-1]
            if "." in last and not last.lower().endswith((".html", ".htm") + extra_ext):
                skipped_ext.setdefault(last.rsplit(".", 1)[-1].lower(), set()).add(n); continue
            if had_query and not crawl_queries: collapsed.add(raw)   # folded into the bare path
            seen.add(n); queue.append(n)
    if skipped_ext or skipped_ct:
        kinds = ", ".join(".%s x%d" % (e, len(skipped_ext[e])) for e in sorted(skipped_ext))
        n_skipped = sum(len(v) for v in skipped_ext.values())
        msg = "Skipped %d link(s) to non-HTML resources (%s): PageAudit audits HTML pages. Pass --include-ext to audit dynamic pages (e.g. --include-ext php)." % (n_skipped, kinds) if skipped_ext else ""
        if skipped_ct: msg = (msg + " " if msg else "") + "%d fetched page(s) answered with a non-HTML content type and were not audited." % skipped_ct
        findings.append(F("low", "crawl-scope", msg, None, "Audit these by hand or widen the crawl"))
    if collapsed:
        findings.append(F("low", "crawl-scope", "%d link(s) differed only by query string (?sort=, ?page=...); each path was audited once. Pass --crawl-queries to audit every variant." % len(collapsed), None, "Check the query variants render the same content"))
    titles, broken_seen, https = {}, set(), src.kind == "url" and src.origin[0] == "https"
    for url, d in pages.items():
        p, lab = d["p"], d["label"]
        t = (p.title or "").strip()
        if not t: findings.append(F("high", "title-missing", "No <title>", lab, "Add a unique title of 10-70 characters"))
        else:
            titles.setdefault(t, []).append(lab)
            if not 10 <= len(t) <= 70: findings.append(F("low", "title-length", "Title is %d characters (aim for 10-70)" % len(t), lab, "Rewrite the title"))
        md = p.meta.get("description", "").strip()
        if not md: findings.append(F("medium", "meta-description", "No meta description", lab, "Add a 50-160 character summary"))
        elif not 50 <= len(md) <= 160: findings.append(F("low", "meta-description-length", "Meta description is %d characters (aim for 50-160)" % len(md), lab, "Adjust the length"))
        if not p.canonical: findings.append(F("low", "canonical", "No canonical link", lab, 'Add <link rel="canonical">'))
        vp = p.meta.get("viewport")
        if vp is None: findings.append(F("high", "viewport", "No viewport meta tag (mobile layout breaks)", lab, 'Add <meta name="viewport" content="width=device-width, initial-scale=1">'))
        elif re.search(r"user-scalable\s*=\s*(no|0)|maximum-scale\s*=\s*1(\.0)?\b", vp, re.I): findings.append(F("high", "zoom-blocked", "Viewport blocks pinch zoom", lab, "Remove user-scalable=no and maximum-scale=1"))
        if not p.lang: findings.append(F("medium", "html-lang", "<html> has no lang attribute", lab, 'Add lang="en" (or your language)'))
        if p.h1 != 1: findings.append(F("medium", "h1", "Page has %d <h1> elements (want exactly 1)" % p.h1, lab, "Use one main heading"))
        if "og:title" not in p.meta or "og:image" not in p.meta: findings.append(F("low", "open-graph", "Missing og:title or og:image (weak link previews)", lab, "Add Open Graph tags"))
        if p.noindex: findings.append(F("medium", "noindex", "Page is set to noindex", lab, "Remove if you want it in search"))
        n_alt = [i for i in p.imgs if "alt" not in i]
        if n_alt: findings.append(F("medium", "img-alt", "%d image(s) without alt text" % len(n_alt), lab, 'Add alt text (alt="" for decoration)'))
        n_dim = [i for i in p.imgs if not (i.get("width") and i.get("height"))]
        if n_dim: findings.append(F("low", "img-size", "%d image(s) without width/height (layout shift)" % len(n_dim), lab, "Set width and height"))
        unl = [i for i in p.inputs if not (i.get("id") in p.labels_for or i["_wrapped"] or i.get("aria-label") or i.get("aria-labelledby") or i.get("title"))]
        if unl: findings.append(F("medium", "form-label", "%d form field(s) without a label" % len(unl), lab, "Add <label for> or aria-label"))
        bad = [a for a, txt in p.anchors if not (txt.strip() or a.get("aria-label")) or txt.strip().lower() in ("click here", "here", "read more", "more")]
        if bad: findings.append(F("low", "link-text", "%d link(s) with empty or generic text" % len(bad), lab, "Describe where the link goes"))
        blocking = [s for s in p.scripts if s.get("src") and s["_head"] and "async" not in s and "defer" not in s and s.get("type") != "module"]
        if blocking: findings.append(F("low", "render-blocking", "%d render-blocking script(s) in <head>" % len(blocking), lab, "Add defer or async"))
        if d["bytes"] > 500_000: findings.append(F("medium", "page-weight", "HTML is %d KB" % (d["bytes"] // 1024), lab, "Trim inline data"))
        third = set()
        for r in p.res:
            n = src.resolve(url, r)
            if not n: continue
            if n.startswith("//"): n = "https:" + n
            u = up.urlsplit(n)
            if u.scheme in ("http", "https") and u.netloc:
                if not (src.kind == "url" and (u.scheme,) + norm_origin(u.scheme, u.netloc) == src.origin): third.add(norm_netloc(u.scheme, u.netloc))   # normalized: no userinfo, no case/port noise, ever
                if https and u.scheme == "http": findings.append(F("high", "mixed-content", "Insecure http:// resource on an https page: " + _clip(n, 80), lab, "Use https"))
        trk = sorted(h for h in third if any(t in h for t in TRACKERS)); raw = sorted(h for h in third if h not in trk)
        if trk: findings.append(F("high", "trackers", "Known tracker(s): " + ", ".join(trk), lab, "Remove, or use a cookieless analytics tool"))
        if raw: findings.append(F("low", "third-party", "Loads from %d other host(s): %s" % (len(raw), ", ".join(raw[:5])), lab, "Self-host or drop what you can"))
        for s in p.scripts + p.styles:
            ref = s.get("src") or s.get("href")
            if not ref: continue
            n = src.resolve(url, ref)
            if n and n.startswith("//"): n = "https:" + n
            host = norm_netloc(up.urlsplit(n).scheme, up.urlsplit(n).netloc) if n else ""
            if n and n.startswith(("http://", "https://")) and not (src.kind == "url" and src.same_origin(n)) and not s.get("integrity") \
                    and not any(t in host for t in TRACKERS + NO_SRI_HOSTS):
                findings.append(F("low", "sri-missing", "Third-party asset without integrity attribute: " + _clip(n), lab, "SRI suits version-pinned CDN files only; pin the version and add integrity + crossorigin"))
            for rx, name, safe, adv in OLD_LIBS:
                m = rx.search(ref or "")
                if m and ver(m.group(1)) < safe: findings.append(F("high", "old-library", "%s %s is outdated (%s)" % (name, m.group(1), adv), lab, "Upgrade %s" % name))
        for h in p.links:
            if REDIR_PARAMS.search(h): findings.append(F("medium", "open-redirect", "Link carries an external redirect parameter: " + _clip(h), lab, "Allow-list redirect targets"))
        if not any("privacy" in (a.get("href", "") + t).lower() for a, t in p.anchors) and url == src.start:
            findings.append(F("medium", "privacy-link", "No privacy notice link found on the start page", lab, "Link a privacy policy from every page"))
        for h in p.links:
            n = src.resolve(url, h)
            if not n or n in broken_seen: continue
            internal = (src.kind == "dir" and not n.startswith(("http://", "https://", "//"))) or (src.kind == "url" and src.same_origin(n))
            if not internal: continue
            if n not in src.cache:
                if checked >= max_link_checks or time.monotonic() > t_end: continue
                checked += 1
            s2, _, _ = src.fetch(n)
            if s2 == -4:
                broken_seen.add(n); findings.append(F("medium", "broken-link", "Redirect loop or too many redirects: %s" % _clip(h), lab, "Fix the redirect"))
            elif s2 == -3:
                broken_seen.add(n); findings.append(F("low", "broken-link", "Redirect to another host, not followed: %s" % _clip(h), lab, "Check the redirect target"))
            elif s2 == 429:
                broken_seen.add(n); findings.append(F("low", "unverified-page", "Link could not be verified: the server rate-limited the check (429 Too Many Requests): %s" % _clip(h), lab, "Not necessarily broken: retry the audit later or check the rate limiting"))
            elif s2 in (404, 0) or s2 >= 400:
                broken_seen.add(n); findings.append(F("high", "broken-link", "Broken link %s (status %s)" % (_clip(h, 80), s2), lab, "Fix or remove the link"))
        for i in p.imgs:
            s = i.get("src", ""); n = src.resolve(url, s) if s else None
            if n and not n.startswith("//") and ((src.kind == "dir" and not n.startswith("http")) or (src.kind == "url" and src.same_origin(n))):
                s2, b2, _ = src.fetch(n)
                if s2 == 429: findings.append(F("low", "unverified-page", "Image could not be verified: the server rate-limited the check (429 Too Many Requests): %s" % _clip(s), lab, "Not necessarily missing: retry the audit later or check the rate limiting"))
                elif s2 in (404, 0) or s2 >= 400: findings.append(F("high", "broken-image", "Image not found: %s" % _clip(s, 80), lab, "Fix the path"))
                elif len(b2) > 300_000: findings.append(F("medium", "image-weight", "Image %s is %d KB" % (_clip(s, 60), len(b2) // 1024), lab, "Compress or resize"))
    for t, labs in titles.items():
        if len(labs) > 1: findings.append(F("medium", "title-duplicate", "Same title on %d pages: %s" % (len(labs), t[:50]), ", ".join(labs[:3]), "Give each page its own title"))
    if src.kind == "url":
        base = up.urlunsplit((src.origin[0], src.netloc, "", "", ""))
        s = src.fetch(base + "/sitemap.xml")[0]; r = src.fetch(base + "/robots.txt")[0]
        h0 = src.hdr.get(src.start)
        if pages and h0 is not None: check_headers(h0, https, "/", findings)   # zero pages audited (e.g. a 429): the audit is incomplete, and grading headers it never really saw is noise (Pally)
        cookies_first = [c.split("=", 1)[0] for c in (h0.get_all("Set-Cookie") or [])] if pages and h0 is not None else []
        if cookies_first: findings.append(F("medium", "cookie-first-load", "Cookie(s) set on first load, before any consent: " + ", ".join(cookies_first[:4]), "/", "Set only strictly necessary cookies before consent"))
        exposed_done = True
        for path, rx in EXPOSED:      # one polite GET each, public paths only
            u = base + path
            if not src.robots.can_fetch(UA, u): continue
            st2, b2, ct2 = src._get(u)
            if st2 == 0:
                exposed_done = False
                findings.append(F("low", "unverified-page", "Sensitive-file probes stopped early: the server stopped answering (timed out), so the remaining paths were not verified - this means neither exposed nor clean.", None, "Retry the audit later or check why the server hangs"))   # a timeout is not a pass, same as the 429 branch (cyber v0.2.23)
                break
            if st2 == 429:
                exposed_done = False
                findings.append(F("low", "unverified-page", "Sensitive-file probes stopped early: the server rate-limited the check (429 Too Many Requests), so the remaining paths were not verified - this means neither exposed nor clean.", None, "Retry the audit later or check the site's rate limiting"))   # a 429 is not a pass (cyber v0.2.22)
                break
            if st2 == 200 and "html" not in ct2.lower() and rx.search(b2[:2000]):
                findings.append(F("high", "exposed-file", "Sensitive file is publicly readable: " + path, path, "Remove it from the web root"))
    else:
        s = src.fetch("/sitemap.xml")[0]; r = src.fetch("/robots.txt")[0]
        exposed_done = True
    sitemap_unverified = None
    if s == 429: sitemap_unverified = "the server rate-limited the check (429 Too Many Requests)"
    elif s == -2: sitemap_unverified = "robots.txt disallows fetching it"
    elif s is None or s <= 0: sitemap_unverified = "the fetch failed (network error or timeout)"
    if sitemap_unverified: findings.append(F("low", "unverified-page", "sitemap.xml could not be verified: %s; this does not mean there is no sitemap." % sitemap_unverified, None, "Retry later or check /sitemap.xml by hand"))   # a failed fetch is not a missing sitemap (cyber v0.2.22)
    elif s != 200: findings.append(F("medium", "sitemap", "No sitemap.xml", None, "Publish /sitemap.xml"))
    if src.kind == "url": r = src.robots_status   # the crawl's own fetch may be robots-blocked; use the real status
    if r == 404: findings.append(F("low", "robots", "No robots.txt (404): the site places no crawl restrictions", None, "Publish /robots.txt"))
    elif 500 <= (r or 0) < 600: findings.append(F("medium", "robots", "robots.txt unavailable (status %s): treated as disallow-all for this crawl (RFC 9309)" % r, None, "Check the server error on /robots.txt"))
    elif (r or 0) <= 0: findings.append(F("medium", "robots", "robots.txt could not be fetched (network error or timeout): treated as disallow-all for this crawl (fail closed)", None, "Check /robots.txt answers with a 2xx or 404"))
    elif not (200 <= r < 300): findings.append(F("low", "robots", "robots.txt answered with status %s: crawled without restrictions" % r, None, "Check /robots.txt answers with a 2xx or 404"))
    per, penalty = {}, 0                      # each check counts at most 3 times
    for f in findings:
        n = per.get(f["code"], 0)
        if n < 3: penalty += W[f["severity"]]
        per[f["code"]] = n + 1
    score = max(0, 100 - penalty)
    if not pages: score = 0                    # nothing was audited: never a good score
    if rate_limited: score = None              # a rate-limited start page is not a 0: the audit is incomplete (Pally)
    findings.sort(key=lambda f: ({"high": 0, "medium": 1, "low": 2}[f["severity"]], f["code"], f["page"] or ""))
    need = PASS_STRICT if strict else PASS_NORMAL
    if src.kind == "url":
        site_ran = {"robots"}   # robots is consulted for every URL audit; everything else only counts when it truly ran (Pally v0.2.23)
        if sitemap_unverified is None: site_ran.add("sitemap")
        if exposed_done: site_ran.add("exposed-file")
        if pages: site_ran.add("privacy-link")
        if pages and h0 is not None: site_ran.update({"hdr-hsts", "hdr-csp", "hdr-nosniff", "hdr-frame", "hdr-referrer", "hdr-permissions", "hdr-server", "cors-wildcard", "cookie-flags", "cookie-first-load"})
    else:
        site_ran = {"robots", "sitemap", "privacy-link"}   # a folder audit runs no HTTP probes (Pally v0.2.22)
    comp = compliance(findings, len(pages), src.kind == "url", ran_site=site_ran)
    lims = []
    if rate_limited: lims.append("Incomplete run: the server rate-limited the audit (429 Too Many Requests); pages and checks it never reached are absent from this report, not passed.")
    if sitemap_unverified: lims.append("sitemap.xml was not verified (%s); 'no sitemap' was not concluded." % sitemap_unverified)
    if not exposed_done: lims.append("Sensitive-file probes stopped early (rate limiting or timeout); the remaining paths were not verified.")
    lims += ["Not checked in this run: %s." % fam for fam, v in comp.items() if v is None]
    if not full_urls: redact_findings(findings)
    return {"tool": "PageAudit " + __version__, "target": public_target(target) if full_urls else redact_target(target), "mode": "strict" if strict else "normal",
            "pass_threshold": need, "passed": (None if rate_limited else score >= need and len(pages) > 0), "pages": len(pages), "score": score,
            "status": "incomplete" if rate_limited else "complete", "findings": findings,
            "counts": {k: sum(1 for f in findings if f["severity"] == k) for k in W},
            "compliance": comp,
            "compliance_note": "Share of checks run that passed (pages x checks). Covers only the rules this tool checks, not a certification.",
            "limitations": lims, "full_urls": full_urls,
            "score_note": SCORE_NOTE}


def to_html(r):
    e = html.escape
    rows = "".join('<tr><td><span class="sv %s">%s</span></td><td>%s</td><td class="pg">%s</td><td class="pg">%s</td><td>%s</td></tr>' % (
        f["severity"], f["severity"], e(f["message"]), e(f["page"] or "site"),
        ('<a href="%s" rel="noopener noreferrer">%s</a>' % (e(f["source"], True), e(f["standard"] + ": " + f["rule"])) if f["source"].startswith("https://") else e(f["standard"])),
        e(f["fix"])) for f in r["findings"])
    c = r["counts"]; col = "#607d8b" if r["status"] == "incomplete" else ("#1a7f37" if r["passed"] else "#c62828")
    verdict = "INCOMPLETE" if r["status"] == "incomplete" else ("PASS" if r["passed"] else "FAIL"); score_txt = "n.a." if r["score"] is None else str(r["score"])
    return """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PageAudit report</title>
<style>body{font:15px/1.5 system-ui,sans-serif;margin:0;background:#f7f7f9;color:#1c1c1e}main{max-width:1100px;margin:0 auto;padding:22px 16px}
h1{font-size:24px}.top{display:flex;gap:18px;align-items:center;flex-wrap:wrap}.score{font-size:56px;font-weight:700;color:%s}
.k{background:#fff;border:1px solid #e3e3e8;border-radius:10px;padding:10px 16px}table{width:100%%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;margin-top:16px}
td,th{padding:8px 10px;border-bottom:1px solid #eee;text-align:left;vertical-align:top;font-size:13px}.pg{color:#555;word-break:break-word}
.sv{font-size:12px;padding:1px 8px;border-radius:99px;color:#fff}.high{background:#c62828}.medium{background:#b26a00}.low{background:#607d8b}
.mut{color:#666;font-size:13px}.warn{color:#c62828;border:1px solid #c62828;border-radius:10px;padding:8px 12px;background:#fff}</style></head><body><main><h1>PageAudit report</h1><div class="mut">%s &middot; %d page(s) &middot; %s mode &middot; %s</div>
<div class="top"><div class="score" title="PageAudit's own weighted signal, not a standards-conformance score">%s</div><div class="k"><b>%s</b> (pass at %d)</div><div class="k"><b>%d</b> high</div><div class="k"><b>%d</b> medium</div><div class="k"><b>%d</b> low</div></div>
<table><tr><th>Severity</th><th>Finding</th><th>Page</th><th>Standard / rule</th><th>Fix</th></tr>%s</table>
%s%s
<p class="mut">Passive checks only: simple rules mapped to public standards, read them as prompts, not as a certification. The score is PageAudit's own weighted signal, not a standards-conformance score. Findings labeled \"PageAudit heuristic\" are this tool's own rules of thumb, not failures of any published standard. Core Web Vitals (LCP, INP, CLS) cannot be measured offline; only their known causes are checked. Everything ran on this machine.</p></main></body></html>""" % (
        col, e(r["target"]), r["pages"], r["mode"], e(r["tool"]), score_txt, verdict, r["pass_threshold"], c["high"], c["medium"], c["low"], rows,
        ('<p class="warn"><b>Privacy:</b> this report keeps full URLs (--full-urls): query strings in it may contain tokens or other secrets. Share it like a password.</p>' if r.get("full_urls") else ""),
        ("" if not r.get("limitations") else '<ul class="mut"><li><b>Limitations of this run:</b></li>' + "".join("<li>%s</li>" % e(x) for x in r["limitations"]) + "</ul>"))


def safe(v):
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r", "\n", "\ufeff") or (v[:1] and v[0].isspace()) else v   # formula markers, a leading BOM, and any leading whitespace (incl. Unicode: some spreadsheets trim it) force text


def main(argv=None):
    ap = argparse.ArgumentParser(description="Local, passive, privacy-first site audit.")
    ap.add_argument("target", help="folder of static files, or an http(s) URL")
    ap.add_argument("--max-pages", type=int, default=50); ap.add_argument("--delay", type=float, default=0.5)
    ap.add_argument("--html"); ap.add_argument("--json"); ap.add_argument("--csv")
    ap.add_argument("--deadline", type=int, default=300, help="stop crawling after this many seconds (default 300)")
    ap.add_argument("--strict", action="store_true", help="heavier weights, pass at 90 instead of 80")
    ap.add_argument("--fail-under", type=int, help="exit 1 if score is below this (default: the mode's pass mark)")
    ap.add_argument("--allow-private", action="store_true", help="allow localhost/LAN URLs (your own preview)")
    ap.add_argument("--crawl-queries", action="store_true", help="audit every query-string variant instead of one fetch per path")
    ap.add_argument("--full-urls", action="store_true", help="keep full query strings in reports (default: sensitive query params like token= or key= are redacted to ***)")
    ap.add_argument("--include-ext", default="", help="also audit dynamic page extensions, comma-separated (e.g. php,asp)")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    a.max_pages = max(1, min(a.max_pages, 500)); a.delay = max(0.0, a.delay)
    r = audit(a.target, a.max_pages, a.delay, a.allow_private, a.strict, total_deadline=a.deadline,
              crawl_queries=a.crawl_queries, include_ext=[e for e in a.include_ext.split(",") if e], full_urls=a.full_urls)
    def atomic_write(path, text, enc="utf-8"):
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".pageaudit-", suffix=".tmp")   # exclusive, random: no predictable path, and a crash never leaves a half-written report
        try:
            with os.fdopen(fd, "w", encoding=enc, newline="") as f: f.write(text)
            os.replace(tmp, path)
        except BaseException:
            try: os.unlink(tmp)
            except OSError: pass
            raise
    if a.html: atomic_write(a.html, to_html(r))
    if a.json: atomic_write(a.json, json.dumps(r, indent=1))
    if a.csv:
        import io as _io
        buf = _io.StringIO()   # BOM so Excel reads UTF-8; escaping happens per cell below, before any byte is written
        wr = csv.writer(buf); wr.writerow(["severity", "code", "message", "page", "fix", "standard", "rule"])
        for x in r["findings"]: wr.writerow([safe(x[k] or "") for k in ("severity", "code", "message", "page", "fix", "standard", "rule")])
        atomic_write(a.csv, buf.getvalue(), enc="utf-8-sig")
    if r["status"] == "incomplete":
        print("%s: score n.a. (INCOMPLETE, %s mode), %d page(s), %d high / %d medium / %d low" % (r["target"], r["mode"], r["pages"], r["counts"]["high"], r["counts"]["medium"], r["counts"]["low"]))
    else:
        print("%s: score %d/100 (%s, %s mode), %d page(s), %d high / %d medium / %d low" % (r["target"], r["score"], "PASS" if r["passed"] else "FAIL", r["mode"], r["pages"], r["counts"]["high"], r["counts"]["medium"], r["counts"]["low"]))
    for f in r["findings"][:15]: print(" [%s] %s (%s) [%s]" % (f["severity"], f["message"], f["page"] or "site", f["rule"] or f["code"]))
    if r["status"] == "incomplete": return 2   # rate-limited: neither pass nor fail, CI must not read it as a site defect
    limit = a.fail_under if a.fail_under is not None else r["pass_threshold"]
    return 1 if r["score"] < limit or r["pages"] == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
