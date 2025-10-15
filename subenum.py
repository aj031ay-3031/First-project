#!/usr/bin/env python3
"""
subenum.py - Polite subdomain enumeration tool (DNS + optional HTTP check)

USAGE (interactive):
    python subenum.py

OR with arguments:
    python subenum.py --domain example.com --wordlist subs.txt --workers 30 --check-http --delay 0.1

WARNING:
    Only run this against domains you own or have explicit written permission to test.
"""

import socket
import time
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin
import sys
import os

# Optional import for HTTP checks
try:
    import requests
except Exception:
    requests = None

DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "test", "dev", "staging", "beta", "api", "admin", "shop", "m", "portal"
]


def load_wordlist(path):
    if not path:
        return DEFAULT_WORDLIST[:]
    if not os.path.exists(path):
        raise FileNotFoundError(f"Wordlist not found: {path}")
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()
    # Split on commas or newlines, strip whitespace
    parts = [p.strip() for p in content.replace(",", "\n").splitlines() if p.strip()]
    return parts


def resolve_subdomain(subdomain_full):
    """
    Try to resolve a subdomain to an IP address using socket.gethostbyname.
    Returns tuple: (subdomain, resolved_ip_or_None, error_or_None)
    """
    try:
        ip = socket.gethostbyname(subdomain_full)
        return (subdomain_full, ip, None)
    except socket.gaierror as e:
        return (subdomain_full, None, str(e))
    except Exception as e:
        return (subdomain_full, None, str(e))


def http_check(url, timeout=6):
    """
    Try a GET request to the URL (http:// and https://) and return status_code or error string.
    Requires 'requests' library.
    """
    if requests is None:
        return "requests_not_installed"
    try:
        # try HTTPS first
        try:
            r = requests.get("https://" + url, timeout=timeout, allow_redirects=True)
            return f"https {r.status_code}"
        except requests.RequestException:
            # try HTTP
            r = requests.get("http://" + url, timeout=timeout, allow_redirects=True)
            return f"http {r.status_code}"
    except Exception as e:
        return f"error {e}"


def worker(sub_label, domain, check_http, delay):
    """
    Worker: build full subdomain, resolve, optionally http check, and respect delay.
    Returns a dict with result data.
    """
    full = f"{sub_label}.{domain}"
    resolved = resolve_subdomain(full)
    result = {"subdomain": full, "ip": resolved[1], "error": resolved[2], "http": None}
    if result["ip"] and check_http:
        result["http"] = http_check(full)
    if delay:
        time.sleep(delay)
    return result


def main():
    parser = argparse.ArgumentParser(description="Polite Subdomain Enumeration Tool")
    parser.add_argument("--domain", "-d", help="Target domain (e.g. example.com). If omitted you will be prompted.", default=None)
    parser.add_argument("--wordlist", "-w", help="Path to subdomain wordlist (one per line or comma-separated). If omitted uses a small default list.", default=None)
    parser.add_argument("--workers", "-t", help="Number of threads (default 20). Keep modest to be polite.", type=int, default=20)
    parser.add_argument("--delay", help="Delay (seconds) between requests per worker (politeness). Default 0.0", type=float, default=0.0)
    parser.add_argument("--check-http", help="Also try HTTP/HTTPS connection to discovered subdomains (requires 'requests').", action="store_true")
    parser.add_argument("--output", "-o", help="Output filename (default: subdomains_found.txt)", default="subdomains_found.txt")
    args = parser.parse_args()

    # Interactive prompt for domain if not given
    domain = args.domain
    if not domain:
        domain = input("Enter target domain (example.com): ").strip()
    if not domain:
        print("No domain specified. Exiting.")
        sys.exit(1)

    try:
        wordlist = load_wordlist(args.wordlist)
    except Exception as e:
        print(f"Failed to load wordlist: {e}")
        sys.exit(1)

    print(f"Target domain: {domain}")
    print(f"Subdomain candidates: {len(wordlist)}")
    print(f"Threads: {args.workers}, delay per worker: {args.delay} sec, HTTP check: {args.check_http}")
    print("Starting enumeration (ONLY scan domains you own or have permission to test)...\n")

    found = []
    start = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = [ex.submit(worker, label, domain, args.check_http, args.delay) for label in wordlist]
        for fut in as_completed(futures):
            res = fut.result()
            if res["ip"]:
                print(f"[FOUND] {res['subdomain']} -> {res['ip']}" + (f" | HTTP: {res['http']}" if res["http"] else ""))
                found.append(res)
            # optional: print progress dots for failures or store them silently

    elapsed = time.time() - start
    # save results
    if found:
        with open(args.output, "w", encoding="utf-8") as out:
            out.write("subdomain,ip,http\n")
            for r in found:
                out.write(f"{r['subdomain']},{r['ip']},{r['http']}\n")
        print(f"\nDone. {len(found)} subdomains resolved. Results saved to {args.output}")
    else:
        print("\nDone. No subdomains resolved from provided list.")
    print(f"Elapsed time: {elapsed:.2f} seconds")

if __name__ == "__main__":
    main()
