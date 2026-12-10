#!/usr/bin/env python3
"""Decoy TCP listener — extra open port for lab/scan-detection demos.

The Detection Engine's "Observed Inbound Service Scanning" rule only fires
when a single source touches at least 8 distinct *reachable* local TCP ports
within 60 seconds (manager/app/services/detection/risk_rules/network_scan_rule.py,
PORT_THRESHOLD = 8). A victim host with fewer than 8 ports actually bound and
reachable from outside (behind a firewall allow-list, for example) can never
cross that threshold, however thorough the nmap scan is.

This is not a vulnerable service: it accepts a connection, holds it open for
a few seconds and then closes it, with no banner and no protocol handling.

The hold matters: the Agent only samples the socket table periodically
(agent/agent.py send_risk_telemetry, every 15s), so a connection that closes
in microseconds — as a plain `nmap -sT` connect does — is essentially
invisible to it no matter how many ports are open. Holding each accepted
connection open for HOLD_SECONDS (default 15s, >= the Agent's poll interval)
gives at least one snapshot a real chance to observe it as ESTABLISHED. This
changes nothing about the Detection Engine and does not touch firewall rules
— if the port must be reachable from outside the host (another VM, a cloud
Security Group), that still has to be opened separately; see vps_up.sh's
LARP_SKIP_DECOY / LARP_DECOY_PORT options.
"""
import os
import socket
import sys
import threading

HOST = os.environ.get("DECOY_HOST", "0.0.0.0")
PORT = int(os.environ.get("DECOY_PORT", "8181"))
HOLD_SECONDS = float(os.environ.get("DECOY_HOLD_SECONDS", "15"))


def _serve(conn: socket.socket) -> None:
    try:
        conn.settimeout(HOLD_SECONDS)
        try:
            conn.recv(1)  # give an interactive client (e.g. nc) something to wait on
        except OSError:
            pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            server.bind((HOST, PORT))
        except OSError as exc:
            print(f"[decoy] Could not bind {HOST}:{PORT}: {exc}", flush=True)
            sys.exit(1)
        server.listen(50)
        print(f"[decoy] Listening on {HOST}:{PORT} (holds each connection "
              f"{HOLD_SECONDS}s, no banner)", flush=True)
        while True:
            try:
                conn, _addr = server.accept()
            except OSError:
                continue
            threading.Thread(target=_serve, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
