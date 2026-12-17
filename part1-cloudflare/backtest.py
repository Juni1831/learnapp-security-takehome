#!/usr/bin/env python3
"""Replay http-requests.jsonl against the proposed custom WAF rules.

Usage: python3 backtest.py /path/to/http-requests.jsonl [--no-ioc]

--no-ioc drops the IP blocklist rule, to show what still stops each pattern
after the attacker changes IP address.

The log file is provided data and is not committed. This script is a
simplified model of the expressions in zone.tf (same order, first terminating
action wins). It answers two questions for every rule change:
  1. how many attack requests in the 7-day sample would now be stopped, and
  2. how many legitimate requests would be blocked (must be 0).
The managed ruleset is modelled only for /api/v1/search, where the log shows
what the requests contained.
"""
import collections
import ipaddress
import json
import sys

OFFICE = ipaddress.ip_network("192.0.2.0/28")
IOC = {
    "198.18.0.10", "198.18.0.11", "198.18.0.12", "198.18.1.20", "198.18.1.21",
    "198.18.2.30", "198.51.100.210", "198.51.100.211", "203.0.113.200",
    "203.0.113.45", "203.0.113.46", "198.51.100.77",
}
SANCTIONED = {"KP", "IR", "SY", "CU"}
WEBDAV = {"PROPFIND", "MKCOL", "COPY", "MOVE"}
USE_IOC = "--no-ioc" not in sys.argv
SQLI_MARKERS = ("union%20select", "%27%20or%20", "..%2f", "${jndi:")


def office(r):
    return ipaddress.ip_address(r["clientIP"]) in OFFICE


def new_config(r):
    """Return (action, rule) for the proposed zone.tf."""
    p, ua, m = r["path"], r["userAgent"], r["method"]
    if p.startswith("/blog/wp-admin") and office(r):
        return "skip", "01 office to wp-admin"
    if ".php" in p and (not p.startswith("/blog/") or "/wp-content/uploads/" in p):
        return "block", "02 PHP outside WordPress or in uploads"
    if "/.env" in p or "/.git" in p or "wp-config" in p:
        return "block", "03 sensitive file probes"
    if USE_IOC and r["clientIP"] in IOC:
        return "block", "04 IOC list"
    if r["clientCountry"] in SANCTIONED:
        return "block", "05 sanctioned countries"
    if "/xmlrpc.php" in p and not office(r):
        return "block", "06 xmlrpc"
    plain_okhttp_download = (
        ua.startswith("okhttp/") and m == "GET" and p == "/api/v1/media/download"
    )
    if ("curl/" in ua or "Go-http-client" in ua or "python-" in ua
            or "zgrab" in ua or (ua.startswith("okhttp/") and not plain_okhttp_download)):
        return "block", "07 scripted clients"
    if p.startswith("/api/v1/auth/") and r["clientASN"] == 64501:
        return "block", "08 credential stuffing ASN"
    if "/wp-login.php" in p and not office(r):
        return "managed_challenge", "09 wp-login challenge"
    if m in WEBDAV:
        return "block", "10 WebDAV"
    if p.startswith("/api/v0/"):
        return "block", "11 legacy API v0"
    if ua == "":
        return "block", "12 empty user agent"
    # rule 13 (skip Super Bot Fight Mode on /api/) does not terminate;
    # the managed ruleset now runs on /api/ as well.
    blob = (r["query"] + " " + ua).lower()
    if any(s in blob for s in SQLI_MARKERS):
        return "block", "managed ruleset (no longer skipped on /api/)"
    return "allow", ""


def label(r):
    """Ground truth used for the back-test, from the findings in FINDINGS.md."""
    p = r["path"]
    if "cache.php" in p:
        return "A1 webshell"
    if r["clientIP"] == "203.0.113.200":
        return "A2 SQLi / Log4Shell probe"
    if r["clientASN"] == 64501:
        return "A3 credential stuffing"
    if r["clientIP"] == "198.51.100.77":
        return "A4 voucher enumeration"
    if r["clientASN"] == 64500:
        return "A5 WordPress brute force"
    if "zgrab" in r["userAgent"]:
        return "A6 scanner noise"
    return "legitimate"


def main(path):
    rows = [json.loads(line) for line in open(path)]
    old_stop = collections.Counter()
    new_stop = collections.Counter()
    total = collections.Counter()
    new_rules = collections.defaultdict(collections.Counter)
    for r in rows:
        lab = label(r)
        total[lab] += 1
        if r["securityAction"] in ("block", "managed_challenge", "rate_limit"):
            old_stop[lab] += 1
        action, rule = new_config(r)
        if action in ("block", "managed_challenge"):
            new_stop[lab] += 1
            new_rules[lab][rule] += 1
    print(f"{'pattern':28} {'requests':>8} {'stopped today':>14} {'stopped new':>12}  rules")
    for lab in sorted(total):
        rules = ", ".join(f"{k} ({v})" for k, v in new_rules[lab].most_common())
        print(f"{lab:28} {total[lab]:8} {old_stop[lab]:14} {new_stop[lab]:12}  {rules}")
    # login rate limit: worst legitimate burst per IP per minute
    burst = collections.Counter(
        (r["clientIP"], r["ts"][:16]) for r in rows
        if label(r) == "legitimate" and r["path"].startswith("/api/v1/auth/"))
    print("largest legitimate login burst per IP per minute:", burst.most_common(1))
    stuffing = collections.Counter(
        (r["clientIP"], r["ts"][:16]) for r in rows if label(r) == "A3 credential stuffing")
    print("largest credential-stuffing burst per IP per minute:", max(stuffing.values()))
    voucher = collections.Counter(
        r["ts"][:16] for r in rows if label(r) == "A4 voucher enumeration")
    print("largest voucher burst per minute:", max(voucher.values()))


if __name__ == "__main__":
    main(sys.argv[1])
