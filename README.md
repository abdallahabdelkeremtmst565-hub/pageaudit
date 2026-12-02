# PageAudit 0.2.24

Local, passive, privacy-first site audit. One Python file, standard library only, no account, no upload.

    python pageaudit.py ./my-site                     # a folder of static files
    python pageaudit.py https://example.com --html report.html --csv findings.csv
    python pageaudit.py https://example.com --strict  # heavier weights, pass mark 90 (normal: 80)

Exit code is 1 when the score is under the pass mark (or under --fail-under), so it works in CI. Exit code 2 means the audit was incomplete: the start page (or robots.txt) was rate-limited (HTTP 429), so the JSON score and passed are null and the score prints as n.a. - retry the audit later instead of reading it as a failure.

The crawl audits HTML pages only: links to other extensions (.pdf, .php, ...) are skipped and reported, and links that differ only by query string are folded into one page and reported. Pass --include-ext php to audit dynamic pages, --crawl-queries to audit every query variant. Reports redact the values of sensitive query parameters (token=, key=, secret=, password=, auth=, session=, code=, state=, nonce= and friends) to *** and strip any URL userinfo (user:pass@host) by default, recursively inside nested redirect parameters (next=, return=, ...) up to five levels with anything deeper replaced by ***, so a shared report cannot leak credentials the crawl happened to see; pass --full-urls to keep the original URLs. Origin comparison canonicalizes IP literals: IPv6 is compressed as written (a mapped literal stays IPv6 - [::ffff:192.0.2.1] is NOT 192.0.2.1, as browsers keep them distinct - and a scoped literal keeps its zone), and WHATWG IPv4 spellings fold to dotted-quad (single int, hex, octal like 0177.0.0.1, and short forms like 127.1 all mean 127.0.0.1). Two redaction limits, stated plainly: nested non-http(s) schemes (an ftp:// URL with userinfo carried inside a redirect parameter) are not recursed one level further down, since a browser cannot navigate to them from a page anyway; and the fail-closed authority rule can display a word:word@host value as the host only, treating the word:word part as userinfo even in the rare case it was not.

## What it checks, and against which standard
Every finding in the report carries its standard, rule and a link to the public source.

| Area | Checks | Source |
|---|---|---|
| Accessibility (WCAG 2.2) | 1.1.1 image alt, 3.1.1 page language, 2.4.2 page title, 1.4.4 zoom not blocked, 3.3.2/4.1.2 form labels, 2.4.4 link text | https://www.w3.org/TR/WCAG22/ |
| PageAudit heuristics (this tool's own rules, NOT standards failures) | one h1 per page, title length 10-70, meta description length 50-160 | findings carry kind: heuristic |
| SEO (Lighthouse audits, Google Search Essentials) | document-title, meta-description, canonical, viewport, is-crawlable, http-status-code, robots.txt, sitemap, unique titles | https://developer.chrome.com/docs/lighthouse/seo/ and https://developers.google.com/search/docs/essentials |
| Link previews | og:title, og:image | https://ogp.me/ |
| Secure headers (OWASP) | HSTS, CSP, X-Content-Type-Options, X-Frame-Options / frame-ancestors, Referrer-Policy, Permissions-Policy, version disclosure | https://owasp.org/www-project-secure-headers/ |
| Passive attack surface (CWE) | mixed content CWE-319, missing SRI CWE-353, exposed .git/.env CWE-538 (one polite GET each, content-checked), cookie flags CWE-614/1004/1275, CORS wildcard with credentials CWE-942, open-redirect link pattern CWE-601, outdated JS libraries CWE-1104 (jQuery, Bootstrap, lodash, Moment.js, AngularJS), clickjacking CWE-1021 | https://cwe.mitre.org/ |
| Privacy signals (GDPR / ePrivacy) | known trackers, cookies set on first load, privacy notice link, third-party hosts | https://eur-lex.europa.eu/eli/dir/2002/58/oj (Art. 5(3)) and https://eur-lex.europa.eu/eli/reg/2016/679/oj |
| Core Web Vitals causes | image width/height (CLS), render-blocking scripts, page and image weight (LCP) | https://web.dev/articles/cls and https://web.dev/articles/lcp |

Core Web Vitals themselves (LCP, INP, CLS) cannot be measured offline, so only their known causes are checked. These are simple rules mapped to public standards, not a certification or a penetration test. Findings labeled "PageAudit heuristic" are this tool's own rules of thumb; a missing single h1 is not a WCAG failure.

## Folder mode and URL mode
Pointed at a folder, PageAudit reads only inside it (realpath-checked) and audits the static files: per-page checks all run; checks that need a live server (secure headers, cookies, CORS, exposed files) are skipped and shown as not run. robots.txt and sitemap.xml are read from the folder when present, but folder mode does not apply robots.txt rules: every file in the folder is audited, because it audits what is on disk, not a live crawl. URL mode obeys robots.txt rules as RFC 9309 requires. Pointed at a URL it crawls same-origin pages only, obeys robots.txt (RFC 9309: any 2xx carries the rules, 4xx means no restrictions, 5xx means full disallow; a network error fails closed - the crawl stops with a finding rather than fetch blind. One deliberate deviation: a 429 (rate limiting) stops the crawl and the audit reports incomplete - score and passed are null, exit code 2 - as a conservative choice, not an RFC requirement), checks response headers and probes a short list of sensitive paths with one polite GET each. Credentials in a URL (http://user:pass@host/) are used for the connection but never echoed in reports.

## Safety and politeness
- At most 60 extra link checks per run (links to pages beyond the crawl cap), and a 300 s total deadline (--deadline).
- Passive only: GET requests to the site you name, never payloads or probes. Same origin only; cross-host redirects are reported, not followed. robots.txt is obeyed, including for the exposed-file checks.
- Default 0.5 s between requests (use --delay 1 on sites you do not own), 50 pages by default, 500 hard cap, 15 s total deadline per fetch, 5 MB per body, 40 MB cache budget.
- SSRF guard: the host is resolved once, every answer must be a public (is_global) address, and the connection goes to that validated IP, so DNS rebinding cannot swap it. localhost/LAN needs --allow-private (your own preview).
- Folder mode cannot read outside the folder. The HTML report escapes page text. CSV export neutralises formula cells.
- robots.txt handling, by status: every 2xx carries the rules (204 or an empty body = no rules); 404 and other 4xx mean no restrictions (RFC 9309); 5xx means full disallow (RFC 9309 requires it, §2.3.1.4); a network error or timeout is no answer at all, so the crawl stops (fail closed) rather than guessing; 429 is the one 4xx that stops the crawl with an incomplete outcome (score and passed null, exit code 2) - a conservative choice, not an RFC 9309 requirement (the RFC reads 4xx as unavailable, which permits crawling, §2.3.1.3).
- Only audit sites you own or have permission to test. Passive does not mean unwatched: the site owner will see the requests.

Notes: pages are identified by scheme, host and path, so query-only variants (?a=1, ?a=2) are fetched once, without their query. If the start page cannot be fetched, nothing was audited: the score is 0 and the run fails.

## Score
100 minus 8 per high, 3 per medium, 1 per low finding; each check counts at most 3 times. `--strict`: 10 / 4 / 2 and a pass mark of 90. The score is PageAudit's own weighted signal over the checks it ran, not a standards-conformance score.

## Tests
`python test.py` (107 tests: planted defects, clean site = 100, headers/cookies/CORS/exposed files on a local server, WCAG cases, strict mode, SSRF address ranges including CGNAT, one-time DNS resolution, slow-drip deadline, redirect labelling, cache cap, CSV and XSS). MIT license.
