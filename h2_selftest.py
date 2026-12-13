#!/usr/bin/env python3
"""Validate the h2 client + multipart parser against real public h2 servers."""
import sys
sys.path.insert(0, ".")
from iis2bleed_poc import Target, analyse_response

CASES = [
    ("https://en.wikipedia.org", "/static/images/icons/wikipedia.png",
     "bytes=0-1023,2048-3071"),
    ("https://www.cloudflare.com", "/favicon.ico", "bytes=0-1023,2048-3071"),
    ("https://www.google.com", "/favicon.ico", "bytes=0-1023,2048-3071"),
]

for base, path, rng in CASES:
    t = Target(base, timeout=15)
    try:
        res = t.h2(path, extra_headers=[("range", rng)], max_bytes=512 * 1024)
    except Exception as exc:
        print("%-30s %-30s EXC %s" % (base, path, exc))
        continue
    info = analyse_response(res)
    print("%-30s %-30s alpn=%s status=%d body=%d reset=%s"
          % (base, path, res["alpn"], res["status"], len(res["body"]),
             res["reset"]))
    print("  ctype: %s" % info.get("ctype"))
    for i, part in enumerate(info["parts"], 1):
        print("  part %d: %s  len=%d" % (i, part["content_range"], part["length"]))
    if not info["parts"]:
        print("  note: %s" % info["note"])
    print("  signature=%s" % info["signature"])
    print()
