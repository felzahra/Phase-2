#!/usr/bin/env python3
"""
NetWatch-Lite: Automated Endpoint, Port, and SSL Certificate Auditor.
"""

import argparse
import concurrent.futures
import datetime
import json
import logging
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)


def check_tcp_port(host: str, port: int, timeout: int) -> Dict[str, Any]:
    """Checks if a TCP port is open and measures connection latency."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return {"status": "OPEN", "latency_ms": latency_ms, "error": None}
    except Exception as exc:
        return {"status": "CLOSED/FILTERED", "latency_ms": None, "error": str(exc)}


def check_ssl_expiry(host: str, port: int, timeout: int, warn_days: int) -> Dict[str, Any]:
    """Retrieves SSL certificate expiration date and calculates remaining days."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                expiry_str = cert.get("notAfter")
                expiry_date = datetime.datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                expiry_date = expiry_date.replace(tzinfo=datetime.timezone.utc)
                now = datetime.datetime.now(datetime.timezone.utc)
                days_left = (expiry_date - now).days
                state = "WARNING" if days_left <= warn_days else "VALID"
                return {
                    "ssl_status": state,
                    "days_remaining": days_left,
                    "expires_on": expiry_date.strftime("%Y-%m-%d"),
                }
    except Exception as exc:
        return {"ssl_status": "ERROR", "days_remaining": None, "error": str(exc)}


def check_http_status(url: str, timeout: int) -> Dict[str, Any]:
    """Performs an HTTP GET request and returns status code."""
    req = urllib.request.Request(url, headers={"User-Agent": "NetWatch-Lite/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {"http_code": resp.getcode(), "http_status": "UP"}
    except urllib.error.HTTPError as exc:
        return {"http_code": exc.code, "http_status": "HTTP_ERROR"}
    except Exception as exc:
        return {"http_code": None, "http_status": "DOWN", "error": str(exc)}


def audit_target(target: Dict[str, Any], timeout: int, warn_days: int) -> Dict[str, Any]:
    """Runs all configured checks against a single target."""
    name = target.get("name", target["host"])
    host = target["host"]
    port = int(target.get("port", 443))

    result: Dict[str, Any] = {
        "name": name,
        "host": host,
        "port": port,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }

    result["tcp"] = check_tcp_port(host, port, timeout)

    if port == 443 and result["tcp"]["status"] == "OPEN":
        result["ssl"] = check_ssl_expiry(host, port, timeout, warn_days)

    if target.get("check_http") and target.get("url"):
        result["http"] = check_http_status(target["url"], timeout)

    return result


def load_config(config_path: Path) -> Dict[str, Any]:
    """Loads and validates the JSON configuration file."""
    if not config_path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    with config_path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if "targets" not in data or not isinstance(data["targets"], list):
        raise ValueError("Invalid config: 'targets' list is required.")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(
        description="NetWatch-Lite: Automated Network, Port & SSL Health Auditor"
    )
    parser.add_argument(
        "-c", "--config", default="targets.json", help="Path to targets JSON file"
    )
    parser.add_argument(
        "-o", "--output", default="audit_report.json", help="Path to save JSON report"
    )
    parser.add_argument(
        "-w", "--workers", type=int, default=5, help="Max concurrent threads"
    )
    args = parser.parse_args()

    try:
        config = load_config(Path(args.config))
    except Exception as exc:
        logging.error("Failed to load config: %s", exc)
        return 1

    timeout = int(config.get("timeout_seconds", 5))
    warn_days = int(config.get("ssl_warning_days", 30))
    targets = config["targets"]

    logging.info("Starting audit for %d target(s)...", len(targets))
    results: List[Dict[str, Any]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = [
            executor.submit(audit_target, target, timeout, warn_days)
            for target in targets
        ]
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            results.append(res)
            tcp_state = res["tcp"]["status"]
            ssl_info = res.get("ssl", {}).get("days_remaining", "N/A")
            logging.info(
                "Target: %-15s | Port %d: %-15s | SSL Days Left: %s",
                res["name"],
                res["port"],
                tcp_state,
                ssl_info,
            )

    output_path = Path(args.output)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    logging.info("Audit complete. Report saved to %s", output_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
