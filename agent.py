#!/usr/bin/env python3
"""
eTraffic Collector Agent
Runs on any monitored server. Captures live network traffic metadata
and forwards it to the central Django monitoring platform.

Usage:
    python agent.py --server http://monitor.example.com --key <API_KEY> [--iface eth0] [--batch 20]

Requirements:
    pip install pyshark requests
    Must run as root (or with CAP_NET_RAW) for packet capture.
"""

import argparse
import json
import logging
import socket
import time
from collections import deque

import pyshark
import requests

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("agent")

TLS_VERSION_MAP = {
    "769": "TLS1.0",
    "770": "TLS1.1",
    "771": "TLS1.2",
    "772": "TLS1.3",
}


def parse_packet(pkt) -> dict | None:
    """Extract traffic metadata from a captured packet."""
    try:
        entry = {
            "protocol": "UNKNOWN",
            "tls_version": "UNKNOWN",
            "domain": "",
            "source_ip": None,
            "destination_ip": None,
            "destination_port": None,
            "raw_metadata": {},
        }

        if hasattr(pkt, "ip"):
            entry["source_ip"] = pkt.ip.src
            entry["destination_ip"] = pkt.ip.dst

        if hasattr(pkt, "tcp"):
            entry["destination_port"] = int(pkt.tcp.dstport)

        # HTTPS / TLS traffic
        if hasattr(pkt, "tls"):
            entry["protocol"] = "HTTPS"
            # Extract SNI (Server Name Indication) — works for any website globally
            if hasattr(pkt.tls, "handshake_extensions_server_name"):
                entry["domain"] = pkt.tls.handshake_extensions_server_name
            # Extract TLS version
            if hasattr(pkt.tls, "record_version"):
                ver_hex = str(pkt.tls.record_version).replace("0x", "")
                entry["tls_version"] = TLS_VERSION_MAP.get(str(int(ver_hex, 16)), "UNKNOWN")
            elif hasattr(pkt.tls, "handshake_version"):
                ver_hex = str(pkt.tls.handshake_version).replace("0x", "")
                entry["tls_version"] = TLS_VERSION_MAP.get(str(int(ver_hex, 16)), "UNKNOWN")

        # Plain HTTP traffic
        elif hasattr(pkt, "http"):
            entry["protocol"] = "HTTP"
            entry["tls_version"] = "NONE"
            if hasattr(pkt.http, "host"):
                entry["domain"] = pkt.http.host
            elif hasattr(pkt.http, "request_uri"):
                entry["domain"] = pkt.http.request_uri

        else:
            return None  # Skip non-HTTP/HTTPS packets

        # Fallback: reverse DNS for domain if SNI not available
        if not entry["domain"] and entry["destination_ip"]:
            try:
                entry["domain"] = socket.gethostbyaddr(entry["destination_ip"])[0]
            except socket.herror:
                entry["domain"] = entry["destination_ip"]

        if not entry["domain"]:
            return None

        return entry

    except Exception as e:
        log.debug(f"Packet parse error: {e}")
        return None


def send_batch(server_url: str, api_key: str, batch: list) -> bool:
    """Send a batch of traffic entries to the central monitoring server."""
    try:
        resp = requests.post(
            f"{server_url.rstrip('/')}/api/ingest/",
            json=batch,
            headers={"X-API-KEY": api_key, "Content-Type": "application/json"},
            timeout=10,
        )
        if resp.status_code == 201:
            data = resp.json()
            log.info(f"Sent {data['created']} logs | Errors: {len(data.get('errors', []))}")
            return True
        else:
            log.warning(f"Server returned {resp.status_code}: {resp.text[:200]}")
            return False
    except requests.RequestException as e:
        log.error(f"Failed to send batch: {e}")
        return False


def run(server_url: str, api_key: str, iface: str, batch_size: int, bpf_filter: str):
    log.info(f"Starting capture on interface '{iface}' → {server_url}")
    log.info(f"BPF filter: '{bpf_filter}' | Batch size: {batch_size}")

    buffer = deque()
    retry_queue = deque(maxlen=500)  # Keep up to 500 failed entries for retry

    capture = pyshark.LiveCapture(interface=iface, bpf_filter=bpf_filter)

    for pkt in capture.sniff_continuously():
        entry = parse_packet(pkt)
        if not entry:
            continue

        buffer.append(entry)

        if len(buffer) >= batch_size:
            batch = [buffer.popleft() for _ in range(batch_size)]

            # Retry previously failed entries first
            if retry_queue:
                retry_batch = [retry_queue.popleft() for _ in range(min(10, len(retry_queue)))]
                send_batch(server_url, api_key, retry_batch)

            if not send_batch(server_url, api_key, batch):
                retry_queue.extend(batch)
                log.warning(f"Queued {len(batch)} entries for retry. Queue size: {len(retry_queue)}")


def main():
    parser = argparse.ArgumentParser(description="eTraffic Collector Agent")
    parser.add_argument("--server", required=True, help="Central monitoring server URL")
    parser.add_argument("--key", required=True, help="Server API key")
    parser.add_argument("--iface", default="eth0", help="Network interface to capture (default: eth0)")
    parser.add_argument("--batch", type=int, default=20, help="Batch size before sending (default: 20)")
    parser.add_argument(
        "--filter",
        default="tcp port 80 or tcp port 443",
        help="BPF capture filter (default: HTTP + HTTPS)",
    )
    args = parser.parse_args()

    while True:
        try:
            run(args.server, args.key, args.iface, args.batch, args.filter)
        except KeyboardInterrupt:
            log.info("Agent stopped.")
            break
        except Exception as e:
            log.error(f"Agent crashed: {e}. Restarting in 5s...")
            time.sleep(5)


if __name__ == "__main__":
    main()
