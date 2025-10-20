#!/usr/bin/env python3
"""
scanner.py - simple web vulnerability scanner (beginner-friendly)
Usage:
  python3 scanner.py http://localhost:8080 --depth 2 --out results.json
"""
import argparse, json, csv, re, sys, time
from urllib.parse import urljoin, urlparse, urlencode, parse_qs, urlunparse
import requests
from bs4 import BeautifulSoup
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import deque
from tqdm import tqdm

# ---------- Config ----------
USER_AGENT = "NetScanner/1.0 (+https://example.local)"
TIMEOUT = 10
MAX_WORKERS = 6
SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
]
XSS_TEST_PAYLOAD = "<netsec-xss-test-12345>"
# ----------------------------

session = requests.Session()
session.headers.update({"User-Agent": USER_AGENT})

def same_domain(base, url):
    a = urlparse(base).netloc.lower()
    b = urlparse(url).netloc.lower()
    return (b == "" or a == b)  # relative or same host

def norm_url(base, href):
    return urljoin(base, href)

def fetch(url):
    try:
        r = session.get(url, timeout=TIMEOUT, allow_redirects=True)
        return r
    except Exception as e:
        return e

def extract_links(base_url, html):
    links = set()
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup.find_all(["a","form","link","script"]):
        href = tag.get("href") or tag.get("action")
        if not href:
            continue
        full = norm_url(base_url, href)
        # strip fragment
        p = urlparse(full)
        full = urlunparse((p.scheme, p.netloc, p.path, p.params, p.query, ""))
        links.add(full)
    return links

def security_header_checks(headers):
    missing = []
    lower = {k.lower(): v for k, v in headers.items()}
    for h in SECURITY_HEADERS:
        if h not in lower:
            missing.append(h)
    return missing

def test_reflected_xss(url):
    # Insert a unique payload into each query param (if any)
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    if not qs:
        return {"tested": False, "vulnerable": False, "note": "no query params"}
    # construct a new query with payloads
    new_qs = {}
    for k in qs.keys():
        new_qs[k] = XSS_TEST_PAYLOAD
    new_q = urlencode(new_qs, doseq=True)
    test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_q, ""))
    try:
        r = session.get(test_url, timeout=TIMEOUT)
        body = r.text
        return {"tested": True, "vulnerable": (XSS_TEST_PAYLOAD in body), "tested_url": test_url, "status_code": r.status_code}
    except Exception as e:
        return {"tested": True, "vulnerable": False, "error": str(e)}

def find_redirect_params(url):
    # naive pattern: look in query params for common redirect param names
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    redirect_keys = [k for k in qs.keys() if any(x in k.lower() for x in ["redirect","url","next","dest","callback","continue"])]
    return redirect_keys

def test_open_redirect(url):
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    keys = find_redirect_params(url)
    results = []
    if not keys:
        return {"tested": False, "vulnerable": False, "note": "no redirect-like params"}
    for k in keys:
        # build a URL that points to an external domain (using example.com)
        qs_copy = {**qs}
        qs_copy[k] = "http://example.com/"
        new_q = urlencode(qs_copy, doseq=True)
        test_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_q, ""))
        try:
            r = session.get(test_url, timeout=TIMEOUT, allow_redirects=False)
            # if location header points to external domain or status is redirect to location
            loc = r.headers.get("Location", "")
            vuln = False
            if loc and "example.com" in loc:
                vuln = True
            # also consider 3xx redirect with Location to example.com
            results.append({"param": k, "tested_url": test_url, "status": r.status_code, "location": loc, "vulnerable": vuln})
        except Exception as e:
            results.append({"param": k, "error": str(e), "vulnerable": False})
    any_vuln = any(r.get("vulnerable") for r in results)
    return {"tested": True, "vulnerable": any_vuln, "details": results}

def analyze_url(url):
    out = {"url": url, "timestamp": time.time()}
    r = fetch(url)
    if isinstance(r, Exception):
        out.update({"error": str(r)})
        return out
    out.update({
        "status_code": r.status_code,
        "headers": dict(r.headers),
        "server": r.headers.get("Server"),
        "content_type": r.headers.get("Content-Type"),
        "content_length": r.headers.get("Content-Length"),
        "missing_security_headers": security_header_checks(r.headers)
    })
    # XSS test
    out["xss_test"] = test_reflected_xss(r.url)
    # open redirect test
    out["open_redirect_test"] = test_open_redirect(r.url)
    return out

def crawl(start_url, max_depth=2, max_pages=200):
    seen = set()
    q = deque()
    q.append((start_url, 0))
    results = []
    parsed_start = urlparse(start_url)
    while q and len(results) < max_pages:
        url, depth = q.popleft()
        if url in seen:
            continue
        seen.add(url)
        try:
            r = session.get(url, timeout=TIMEOUT)
        except Exception as e:
            results.append({"url": url, "error": str(e)})
            continue
        info = {
            "url": url,
            "final_url": r.url,
            "status_code": r.status_code,
            "headers": dict(r.headers),
            "missing_security_headers": security_header_checks(r.headers)
        }
        results.append(info)
        if depth < max_depth and "text/html" in (r.headers.get("Content-Type","")):
            links = extract_links(r.url, r.text)
            for l in links:
                if same_domain(start_url, l):
                    q.append((l, depth+1))
    return results

def main():
    parser = argparse.ArgumentParser(description="Simple Web Vulnerability Scanner (run on targets you own)")
    parser.add_argument("target", help="Starting URL (include http:// or https://)")
    parser.add_argument("--depth", type=int, default=2, help="crawl depth")
    parser.add_argument("--out", default="scan_results.json", help="output JSON file")
    parser.add_argument("--csv", default=None, help="also output CSV summary")
    args = parser.parse_args()

    target = args.target
    if not (target.startswith("http://") or target.startswith("https://")):
        print("Please include scheme (http:// or https://)")
        sys.exit(1)

    print(f"[+] Crawling {target} (depth={args.depth}) ...")
    crawl_results = crawl(target, max_depth=args.depth)

    # Now deep analyze each unique final_url concurrently
    to_analyze = [r.get("final_url", r.get("url")) for r in crawl_results]
    to_analyze = list(dict.fromkeys(to_analyze))  # dedupe, preserve order

    analyses = []
    print(f"[+] Analyzing {len(to_analyze)} pages ...")
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futures = {ex.submit(analyze_url, url): url for url in to_analyze}
        for fut in tqdm(as_completed(futures), total=len(futures)):
            try:
                analyses.append(fut.result())
            except Exception as e:
                analyses.append({"url": futures[fut], "error": str(e)})

    output = {"scanned_from": target, "crawl_count": len(crawl_results), "analyzed_count": len(analyses), "crawl": crawl_results, "analysis": analyses, "timestamp": time.time()}
    with open(args.out, "w") as fh:
        json.dump(output, fh, indent=2)
    print("[+] Wrote", args.out)

    if args.csv:
        rows = []
        for a in analyses:
            rows.append({
                "url": a.get("url"),
                "status": a.get("status_code"),
                "server": a.get("server"),
                "content_type": a.get("content_type"),
                "missing_headers": ";".join(a.get("missing_security_headers", [])),
                "xss_vulnerable": a.get("xss_test", {}).get("vulnerable") if isinstance(a.get("xss_test"), dict) else "",
                "open_redirect": a.get("open_redirect_test", {}).get("vulnerable") if isinstance(a.get("open_redirect_test"), dict) else ""
            })
        with open(args.csv, "w", newline="") as ch:
            w = csv.DictWriter(ch, fieldnames=rows[0].keys() if rows else ["url","status"])
            w.writeheader()
            w.writerows(rows)
        print("[+] Wrote CSV", args.csv)

if __name__ == "__main__":
    main()
