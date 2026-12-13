#!/usr/bin/env python3
"""Find a TLS+ALPN h2 listener on the lab hosts, common alt ports."""
import socket, ssl

HOSTS = [
    ("N2", "58.27.215.66"),
    ("T4", "103.178.113.58"),
    ("T1", "14.195.180.45"),
    ("L1", "182.187.140.205"),
    ("W1", "14.194.123.215"),
]
PORTS = [443, 4443, 8443, 9443, 10443]

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["h2", "http/1.1"])

for tag, host in HOSTS:
    for port in PORTS:
        try:
            raw = socket.create_connection((host, port), timeout=4)
            s = ctx.wrap_socket(raw, server_hostname=host)
            alpn = s.selected_alpn_protocol()
            ver = s.version()
            s.close()
            print("%-3s %-16s :%-5d TLS ok  %-9s ALPN=%s" %
                  (tag, host, port, ver, alpn or "none"), flush=True)
        except (OSError, ValueError) as exc:
            print("%-3s %-16s :%-5d %s" %
                  (tag, host, port, str(exc)[:60]), flush=True)
    print(flush=True)
