"""Phase 1: Network port scanner & weak configuration detector."""

import socket
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .models import Finding, PortResult

# Common ports mapped to service names and risk notes if exposed
COMMON_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS-SSN",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle-DB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}

INSECURE_PORT_RISKS: Dict[int, Tuple[str, str, str]] = {
    21: (
        "MEDIUM",
        "FTP transmits credentials and data in cleartext.",
        "Disable FTP or replace with SFTP/FTPS.",
    ),
    23: (
        "HIGH",
        "Telnet transmits all traffic including passwords in cleartext.",
        "Disable Telnet immediately and use SSH instead.",
    ),
    135: (
        "MEDIUM",
        "Microsoft RPC exposed to network can aid enumeration and lateral movement.",
        "Restrict port 135 via firewall to trusted internal hosts.",
    ),
    139: (
        "MEDIUM",
        "NetBIOS Session Service exposed; legacy protocol prone to enumeration.",
        "Disable NetBIOS over TCP/IP or block port 139 at the perimeter.",
    ),
    445: (
        "HIGH",
        "SMB exposed to network; frequent target for ransomware and worm exploits.",
        "Block port 445 externally and enforce SMBv3 with signing.",
    ),
    3306: (
        "MEDIUM",
        "MySQL database port is directly reachable.",
        "Bind MySQL to localhost or restrict access via firewall/VPN.",
    ),
    3389: (
        "HIGH",
        "RDP exposed to network; high risk of brute-force and BlueKeep-style attacks.",
        "Place RDP behind a VPN, enable NLA, and enforce MFA.",
    ),
    5432: (
        "MEDIUM",
        "PostgreSQL database port is directly reachable.",
        "Restrict PostgreSQL access to application servers only.",
    ),
    5900: (
        "HIGH",
        "VNC remote desktop exposed; often uses weak authentication and unencrypted traffic.",
        "Tunnel VNC over SSH or VPN and enforce strong authentication.",
    ),
    6379: (
        "HIGH",
        "Redis exposed; often lacks authentication by default, allowing RCE or data theft.",
        "Bind Redis to 127.0.0.1, require AUTH, and firewall port 6379.",
    ),
    27017: (
        "HIGH",
        "MongoDB exposed; misconfigured instances can leak entire databases.",
        "Enable authentication, bind to localhost, and restrict network access.",
    ),
}

REQUIRED_SECURITY_HEADERS: Dict[str, Tuple[str, str, str]] = {
    "Strict-Transport-Security": (
        "MEDIUM",
        "Missing HSTS header allows downgrade attacks and cookie hijacking over HTTP.",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
    ),
    "Content-Security-Policy": (
        "MEDIUM",
        "Missing Content-Security-Policy (CSP) increases risk of XSS and data injection.",
        "Define a strict Content-Security-Policy header restricting script/style sources.",
    ),
    "X-Frame-Options": (
        "LOW",
        "Missing X-Frame-Options header may allow clickjacking attacks via iframes.",
        "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' (or CSP frame-ancestors).",
    ),
    "X-Content-Type-Options": (
        "LOW",
        "Missing X-Content-Type-Options allows browsers to MIME-sniff responses.",
        "Set 'X-Content-Type-Options: nosniff'.",
    ),
    "Referrer-Policy": (
        "INFO",
        "Missing Referrer-Policy may leak sensitive URL paths to third-party sites.",
        "Set 'Referrer-Policy: strict-origin-when-cross-origin'.",
    ),
}


def resolve_host(target: str) -> Tuple[str, str]:
    """Extract hostname from URL or host string and resolve its IPv4 address."""
    parsed = urlparse(target if "://" in target else f"//{target}")
    hostname = parsed.hostname or target
    try:
        ip = socket.gethostbyname(hostname)
    except socket.gaierror:
        ip = "Unresolved"
    return hostname, ip


def _grab_banner(sock: socket.socket, host: str, port: int) -> str:
    """Attempt to read a service banner from an open TCP socket."""
    try:
        sock.settimeout(1.5)
        if port in (80, 8080, 8000):
            req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            sock.sendall(req.encode("ascii", errors="ignore"))
        data = sock.recv(1024)
        return data.decode("utf-8", errors="replace").strip()
    except Exception:
        return ""


def _scan_single_port(host: str, port: int, timeout: float) -> Optional[PortResult]:
    """Scan a single TCP port and return PortResult if open."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((host, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            banner = _grab_banner(sock, host, port)
            return PortResult(port=port, service=service, state="open", banner=banner)
    except OSError:
        return None
    finally:
        sock.close()
    return None


def scan_ports(
    host: str,
    ports: Optional[List[int]] = None,
    timeout: float = 1.0,
    max_workers: int = 32,
) -> Tuple[List[PortResult], List[Finding]]:
    """Scan TCP ports concurrently and flag risky open ports."""
    target_ports = ports if ports is not None else sorted(COMMON_PORTS.keys())
    open_ports: List[PortResult] = []
    findings: List[Finding] = []

    with ThreadPoolExecutor(max_workers=min(max_workers, len(target_ports) or 1)) as executor:
        futures = {
            executor.submit(_scan_single_port, host, port, timeout): port
            for port in target_ports
        }
        for future in as_completed(futures):
            res = future.result()
            if res is not None:
                open_ports.append(res)

    open_ports.sort(key=lambda p: p.port)

    for p in open_ports:
        if p.port in INSECURE_PORT_RISKS:
            sev, desc, rem = INSECURE_PORT_RISKS[p.port]
            findings.append(
                Finding(
                    title=f"Risky Open Port {p.port} ({p.service})",
                    category="Open Port",
                    severity=sev,
                    description=desc,
                    evidence=f"TCP port {p.port}/{p.service} is open on {host}.",
                    remediation=rem,
                    target=host,
                    port=p.port,
                )
            )
        else:
            findings.append(
                Finding(
                    title=f"Open Port {p.port} ({p.service})",
                    category="Open Port",
                    severity="INFO",
                    description=f"Port {p.port} ({p.service}) is accepting TCP connections.",
                    evidence=f"TCP port {p.port} responded to SYN/connect on {host}.",
                    remediation="Verify this service is intentionally exposed and properly hardened.",
                    target=host,
                    port=p.port,
                )
            )

    return open_ports, findings


def check_http_configuration(url: str, timeout: float = 5.0) -> Tuple[Dict[str, str], List[Finding]]:
    """Inspect HTTP response headers, cookies, CORS, and transport for weak configurations."""
    findings: List[Finding] = []
    headers_dict: Dict[str, str] = {}

    if "://" not in url:
        url = f"http://{url}"

    parsed = urlparse(url)
    if parsed.scheme == "http":
        findings.append(
            Finding(
                title="Unencrypted HTTP Endpoint",
                category="Weak Configuration",
                severity="MEDIUM",
                description="Target was scanned over plain HTTP without TLS encryption.",
                evidence=f"URL scheme is 'http' ({url}).",
                remediation="Enforce HTTPS across all endpoints and redirect HTTP to HTTPS.",
                target=url,
            )
        )

    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "MiniVulnScanner/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_headers = resp.headers
            for k, v in raw_headers.items():
                headers_dict[k] = v
            final_url = resp.geturl()
            set_cookies = raw_headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as e:
        for k, v in e.headers.items():
            headers_dict[k] = v
        final_url = url
        set_cookies = e.headers.get_all("Set-Cookie") or []
    except Exception as exc:
        findings.append(
            Finding(
                title="HTTP Configuration Check Failed",
                category="Weak Configuration",
                severity="INFO",
                description="Could not complete HTTP request to inspect security headers.",
                evidence=str(exc),
                remediation="Verify the web service is reachable at the specified URL.",
                target=url,
            )
        )
        return headers_dict, findings

    lower_headers = {k.lower(): v for k, v in headers_dict.items()}

    # Missing security headers
    for header, (sev, desc, rem) in REQUIRED_SECURITY_HEADERS.items():
        if header.lower() not in lower_headers:
            # HSTS is only meaningful over HTTPS
            if header == "Strict-Transport-Security" and not final_url.startswith("https://"):
                continue
            findings.append(
                Finding(
                    title=f"Missing Security Header: {header}",
                    category="Weak Configuration",
                    severity=sev,
                    description=desc,
                    evidence=f"Response from {final_url} did not include '{header}'.",
                    remediation=rem,
                    target=final_url,
                )
            )

    # Permissive CORS check
    acao = lower_headers.get("access-control-allow-origin", "")
    if acao.strip() == "*":
        findings.append(
            Finding(
                title="Overly Permissive CORS Policy",
                category="Weak Configuration",
                severity="MEDIUM",
                description="Access-Control-Allow-Origin is set to wildcard '*'.",
                evidence=f"Access-Control-Allow-Origin: {acao}",
                remediation="Restrict CORS origins to explicitly trusted domains.",
                target=final_url,
            )
        )

    # Insecure cookie flags
    for cookie in set_cookies:
        cookie_lower = cookie.lower()
        cookie_name = cookie.split("=", 1)[0].strip()
        if "httponly" not in cookie_lower:
            findings.append(
                Finding(
                    title=f"Cookie Missing HttpOnly Flag ({cookie_name})",
                    category="Weak Configuration",
                    severity="LOW",
                    description="Cookies without HttpOnly can be accessed by client-side JavaScript.",
                    evidence=f"Set-Cookie: {cookie}",
                    remediation="Add the 'HttpOnly' attribute to sensitive cookies.",
                    target=final_url,
                )
            )
        if final_url.startswith("https://") and "secure" not in cookie_lower:
            findings.append(
                Finding(
                    title=f"Cookie Missing Secure Flag ({cookie_name})",
                    category="Weak Configuration",
                    severity="MEDIUM",
                    description="Cookies without the Secure flag may be sent over unencrypted HTTP.",
                    evidence=f"Set-Cookie: {cookie}",
                    remediation="Add the 'Secure' attribute to all cookies served over HTTPS.",
                    target=final_url,
                )
            )

    return headers_dict, findings


def check_ssl_configuration(host: str, port: int = 443, timeout: float = 4.0) -> List[Finding]:
    """Check SSL/TLS certificate validity and protocol version."""
    findings: List[Finding] = []
    ctx = ssl.create_default_context()

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version() or "Unknown"

                if tls_version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append(
                        Finding(
                            title=f"Deprecated TLS Protocol ({tls_version})",
                            category="Weak Configuration",
                            severity="HIGH",
                            description=f"Server negotiated deprecated protocol {tls_version}.",
                            evidence=f"TLS handshake on {host}:{port} negotiated {tls_version}.",
                            remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                            target=host,
                            port=port,
                        )
                    )

                not_after = cert.get("notAfter") if cert else None
                if not_after:
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    days_left = (expiry - datetime.now(timezone.utc)).days
                    if days_left < 0:
                        findings.append(
                            Finding(
                                title="Expired SSL/TLS Certificate",
                                category="Weak Configuration",
                                severity="HIGH",
                                description="The server's TLS certificate has expired.",
                                evidence=f"Certificate expired on {not_after}.",
                                remediation="Renew and deploy a valid TLS certificate immediately.",
                                target=host,
                                port=port,
                            )
                        )
                    elif days_left < 30:
                        findings.append(
                            Finding(
                                title="SSL/TLS Certificate Expiring Soon",
                                category="Weak Configuration",
                                severity="LOW",
                                description=f"TLS certificate expires in {days_left} days.",
                                evidence=f"Certificate notAfter: {not_after}.",
                                remediation="Renew the TLS certificate before expiration.",
                                target=host,
                                port=port,
                            )
                        )
    except ssl.SSLCertVerificationError as exc:
        findings.append(
            Finding(
                title="Untrusted or Invalid SSL/TLS Certificate",
                category="Weak Configuration",
                severity="HIGH",
                description="TLS certificate failed verification (self-signed, expired, or hostname mismatch).",
                evidence=str(exc),
                remediation="Install a valid certificate issued by a trusted CA matching the hostname.",
                target=host,
                port=port,
            )
        )
    except Exception:
        # Port 443 may simply not be open or not TLS
        pass

    return findings
