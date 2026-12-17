# Vulnerability Scanner (Mini Project)

A lightweight, zero-dependency Python vulnerability scanner built in three clear phases to detect common web application and network vulnerabilities.

## Phases & Features

1. **Phase 1 — Open Ports & Weak Configurations (`scanner/port_config_scanner.py`)**
   - Concurrent TCP port scanning across common or custom port ranges.
   - Flags risky exposed services (e.g., Telnet, FTP, SMB, RDP, Redis, MongoDB).
   - Audits HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), permissive CORS (`*`), and insecure cookie flags (`HttpOnly`, `Secure`).
   - Checks SSL/TLS certificates for expiration, trust errors, and deprecated TLS versions.

2. **Phase 2 — Outdated Software Version Detection (`scanner/version_scanner.py`)**
   - Fingerprints software versions from TCP service banners, HTTP headers (`Server`, `X-Powered-By`), and HTML snippets.
   - Compares detected versions against known safe baselines (Apache, nginx, OpenSSH, PHP, OpenSSL, IIS, vsFTPd, jQuery, WordPress) and flags outdated releases with CVE references.

3. **Phase 3 — Vulnerability Report Generator (`scanner/report_generator.py`)**
   - Outputs structured reports in Console, Markdown (`.md`), HTML (`.html`), and JSON (`.json`) formats with severity summaries and remediation guidance.

## Usage

> **Note:** Only scan systems and applications you own or have explicit authorization to test.

```powershell
# Scan a web application or host (console output)
python vuln_scanner.py http://localhost:8000

# Scan specific ports and save an HTML report
python vuln_scanner.py example.com -p 21,22,80,443,8080 -f html -o reports/scan.html

# Save a Markdown or JSON report
python vuln_scanner.py https://example.com -f md -o reports/scan.md
python vuln_scanner.py https://example.com -f json -o reports/scan.json
```

## Running Tests

```powershell
python -m unittest discover -s tests -v
```
