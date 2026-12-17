"""Vulnerability Scanner (Mini Project) - Phased CLI Entry Point.

Phases:
  1. Scan for open ports & weak configurations (HTTP headers, cookies, CORS, SSL/TLS)
  2. Identify outdated software versions (banners, HTTP headers, HTML fingerprinting)
  3. Generate a structured vulnerability report (console, Markdown, HTML, JSON)
"""

import argparse
from datetime import datetime, timezone
from typing import List, Optional

from scanner import (
    ScanReport,
    check_http_configuration,
    check_ssl_configuration,
    detect_outdated_software,
    render_console_report,
    resolve_host,
    save_report,
    scan_ports,
)


def parse_ports_arg(ports_str: Optional[str]) -> Optional[List[int]]:
    """Parse a comma-separated port list or range (e.g. '22,80,443' or '8000-8010')."""
    if not ports_str:
        return None
    ports: List[int] = []
    for part in ports_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end or start < 1 or end > 65535:
                raise ValueError(f"Invalid port range: {part}")
            ports.extend(range(start, end + 1))
        else:
            p = int(part)
            if p < 1 or p > 65535:
                raise ValueError(f"Invalid port number: {p}")
            ports.append(p)
    return sorted(set(ports))


def run_scan(
    target: str,
    ports: Optional[List[int]] = None,
    timeout: float = 1.0,
    enable_ports: bool = True,
    enable_web: bool = True,
    inspect_html: bool = True,
) -> ScanReport:
    """Execute all vulnerability scanning phases against the target."""
    hostname, resolved_ip = resolve_host(target)
    scan_modes = []
    if enable_ports:
        scan_modes.append("Network Ports")
    if enable_web:
        scan_modes.append("Web Configuration")
    scan_modes.append("Software Version Check")

    report = ScanReport(
        target=target,
        resolved_ip=resolved_ip,
        scan_type=" + ".join(scan_modes),
    )

    # Phase 1A: Open Port Scan
    if enable_ports and resolved_ip != "Unresolved":
        open_ports, port_findings = scan_ports(hostname, ports=ports, timeout=timeout)
        report.open_ports = open_ports
        report.findings.extend(port_findings)

    # Phase 1B: Weak Configuration Scan (HTTP & SSL/TLS)
    http_headers = {}
    if enable_web:
        http_headers, http_findings = check_http_configuration(target, timeout=max(timeout, 3.0))
        report.findings.extend(http_findings)

        if target.startswith("https://") or any(p.port == 443 for p in report.open_ports):
            ssl_findings = check_ssl_configuration(hostname, port=443, timeout=max(timeout, 3.0))
            report.findings.extend(ssl_findings)

    # Phase 2: Outdated Software Version Identification
    detected_sw, version_findings = detect_outdated_software(
        target=target,
        open_ports=report.open_ports,
        http_headers=http_headers,
        inspect_html=enable_web and inspect_html,
    )
    report.detected_software = detected_sw
    report.findings.extend(version_findings)

    report.finished_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Mini Vulnerability Scanner: detect open ports, weak configs, and outdated software."
    )
    parser.add_argument("target", help="Target hostname, IP, or URL (e.g. http://localhost:8000)")
    parser.add_argument(
        "-p", "--ports", help="Custom ports or ranges (e.g. 22,80,443,8000-8010). Defaults to common ports."
    )
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("--no-ports", action="store_true", help="Skip TCP port scanning")
    parser.add_argument("--no-web", action="store_true", help="Skip HTTP/TLS configuration checks")
    parser.add_argument("--no-html-inspect", action="store_true", help="Skip HTML body fingerprinting")
    parser.add_argument(
        "-f",
        "--format",
        choices=["md", "html", "json", "txt"],
        default="md",
        help="Output file format when --output is specified (default: md)",
    )
    parser.add_argument("-o", "--output", help="Path to save the generated vulnerability report")

    args = parser.parse_args()
    custom_ports = parse_ports_arg(args.ports)

    report = run_scan(
        target=args.target,
        ports=custom_ports,
        timeout=args.timeout,
        enable_ports=not args.no_ports,
        enable_web=not args.no_web,
        inspect_html=not args.no_html_inspect,
    )

    print(render_console_report(report))

    if args.output:
        saved_path = save_report(report, args.output, fmt=args.format)
        print(f"\n[+] Report saved to: {saved_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
