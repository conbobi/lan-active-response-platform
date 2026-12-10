#!/usr/bin/env python3
"""Decoy TCP listener — extra open port for lab/scan-detection demos.

The Detection Engine's "Observed Inbound Service Scanning" rule only fires
when a single source touches at least 8 distinct *reachable* local TCP ports
within 60 seconds (manager/app/services/detection/risk_rules/network_scan_rule.py,
PORT_THRESHOLD = 8). A victim host with fewer than 8 ports actually bound and
reachable from outside (behind a firewall allow-list, for example) can never
cross that threshold, however thorough the nmap scan is.

This is not a vulnerable service: it accepts a connection and closes it
immediately, with no banner and no protocol handling. Its only job is to give
a lab host one more real, bindable TCP port so a port-scan demo has a chance
to reach the detection threshold. It changes nothing about the Detection
Engine and does not touch firewall rules — if the port must be reachable from
outside the host (another VM, a cloud Security Group), that still has to be
opened separately; see vps_up.sh's LARP_SKIP_DECOY / LARP_DECOY_PORT options.
"""
import os
import socket
import sys

HOST = os.environ.get("DECOY_HOST", "0.0.0.0")
PORT = int(os.environ.get("DECOY_PORT", "8181"))


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind((HOST, PORT))
        except OSError as exc:
            print(f"[decoy] Could not bind {HOST}:{PORT}: {exc}", flush=True)
            sys.exit(1)
        server.listen(50)
        print(f"[decoy] Listening on {HOST}:{PORT} (accept-and-close only)", flush=True)
        while True:
            try:
                conn, _addr = server.accept()
            except OSError:
                continue
            try:
                conn.close()
            except OSError:
                pass


if __name__ == "__main__":
    main()
