# NetWatch-Lite 🛡️

A lightweight, multi-threaded CLI tool built in Python to automate infrastructure health checks, TCP port availability, HTTP status verification, and SSL/TLS certificate expiration monitoring.

## Problem Statement
Manually checking service uptime, port availability, and upcoming SSL certificate expirations across multiple servers is repetitive and prone to human error. **NetWatch-Lite** automates these checks concurrently using Python's standard library—requiring zero third-party dependencies—and generates structured JSON reports ready for CI/CD pipelines or cron jobs.

## Features
- **Concurrent Auditing:** Uses `ThreadPoolExecutor` to scan multiple endpoints simultaneously.
- **TCP Port & Latency Checks:** Measures socket response time in milliseconds.
- **SSL/TLS Expiry Alerts:** Flags certificates nearing expiration based on configurable thresholds.
- **HTTP Health Verification:** Validates endpoint HTTP response codes.
- **Zero External Dependencies:** Built purely with Python 3.8+ standard libraries.

## Installation & Usage

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/YOUR_USERNAME/netwatch-lite.git](https://github.com/YOUR_USERNAME/netwatch-lite.git)
   cd netwatch-lite
