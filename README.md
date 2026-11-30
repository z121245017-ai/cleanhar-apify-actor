# CleanHAR — HAR, cURL & HTTP Secret Scrubber & Forensic Auditor

Deterministic, zero-external-dependency Apify Actor that scrubs browser **HAR 1.2** archives, DevTools **Copy-as-cURL** commands, and raw HTTP traces with **HMAC-SHA256 correlation-preserving tags** (`[JWT#1_9f4c · EXPIRED]` vs `[JWT#2_3a81 · exp:+15m]`) while diagnosing 4xx/5xx/CORS/latency failures.

## What It Detects & Scrubs
- **Correlation-Preserving Token Redaction**: Keeps auth race conditions debuggable without exposing raw Bearer JWTs, session cookies, API keys, emails, phone numbers, or IPv4 addresses.
- **Expired JWT Detection**: Inspects JWT `alg`/`iss`/`exp`/`nbf` metadata safely without emitting signatures or PII claims.
- **Waterfall & Failure Forensics**: Computes P50/P95/max latencies, status buckets, failing requests, and exports a clean GitHub/Jira Markdown incident report to Key-Value Store.

## Pay-Per-Event Pricing
- `capture-scrubbed`: Charged once per sanitized HAR / cURL / HTTP capture.
- `forensic-report-generated`: Charged once when generating a Markdown incident summary.

## License
MIT
