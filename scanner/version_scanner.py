"""Phase 2: Software version fingerprinting & outdated software detection."""

import re
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

from .models import Finding, PortResult

# Minimum recommended safe versions and known vulnerability advisories
KNOWN_SOFTWARE_ADVISORIES: Dict[str, dict] = {
    "apache": {
        "display": "Apache HTTP Server",
        "min_safe": (2, 4, 58),
        "severity": "HIGH",
        "cve": "CVE-2023-43622 / CVE-2023-45802",
        "description": "Outdated Apache HTTP Server versions are affected by HTTP/2 DoS and path traversal/request smuggling issues.",
        "remediation": "Upgrade Apache HTTP Server to 2.4.58 or later.",
    },
    "nginx": {
        "display": "nginx",
        "min_safe": (1, 25, 3),
        "severity": "MEDIUM",
        "cve": "CVE-2023-44487",
        "description": "Outdated nginx versions may be vulnerable to HTTP/2 Rapid Reset DoS and memory disclosure bugs.",
        "remediation": "Upgrade nginx to 1.25.3 (mainline) or 1.24.0+ with security patches.",
    },
    "openssh": {
        "display": "OpenSSH",
        "min_safe": (9, 6, 0),
        "severity": "HIGH",
        "cve": "CVE-2024-6387 (regreSSHion) / CVE-2023-38408",
        "description": "Older OpenSSH releases contain remote code execution and ssh-agent forwarding vulnerabilities.",
        "remediation": "Upgrade OpenSSH to 9.8p1 or apply vendor-backported security patches.",
    },
    "php": {
        "display": "PHP",
        "min_safe": (8, 2, 0),
        "severity": "HIGH",
        "cve": "EOL / Multiple CVEs",
        "description": "PHP versions below 8.2 are end-of-life or missing active security support.",
        "remediation": "Upgrade PHP to a currently supported release (8.2+ or 8.3+).",
    },
    "openssl": {
        "display": "OpenSSL",
        "min_safe": (3, 0, 13),
        "severity": "HIGH",
        "cve": "CVE-2023-5678 / CVE-2022-3602",
        "description": "Outdated OpenSSL versions have known memory corruption and DoS vulnerabilities.",
        "remediation": "Upgrade OpenSSL to 3.0.13+ or 3.2+.",
    },
    "iis": {
        "display": "Microsoft IIS",
        "min_safe": (10, 0, 0),
        "severity": "MEDIUM",
        "cve": "Multiple Legacy IIS CVEs",
        "description": "Legacy Microsoft IIS versions (< 10.0) run on unsupported Windows Server releases.",
        "remediation": "Migrate to Windows Server 2019/2022 with IIS 10.0+.",
    },
    "vsftpd": {
        "display": "vsFTPd",
        "min_safe": (3, 0, 5),
        "severity": "CRITICAL",
        "cve": "CVE-2011-2523 (if 2.3.4) / Legacy CVEs",
        "description": "Outdated vsFTPd version detected (2.3.4 famously contained a backdoor).",
        "remediation": "Upgrade vsFTPd to 3.0.5+ or switch to SFTP.",
    },
    "jquery": {
        "display": "jQuery",
        "min_safe": (3, 5, 0),
        "severity": "MEDIUM",
        "cve": "CVE-2020-11022 / CVE-2020-11023",
        "description": "jQuery versions prior to 3.5.0 are vulnerable to DOM-based Cross-Site Scripting (XSS).",
        "remediation": "Upgrade jQuery to 3.5.0 or newer (3.7.x recommended).",
    },
    "wordpress": {
        "display": "WordPress",
        "min_safe": (6, 4, 0),
        "severity": "HIGH",
        "cve": "Multiple Core CVEs",
        "description": "Outdated WordPress core exposes known authentication, XSS, and SQLi flaws.",
        "remediation": "Update WordPress core, themes, and plugins to the latest supported release.",
    },
}

VERSION_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("apache", re.compile(r"Apache[/\s]+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("nginx", re.compile(r"nginx[/\s]+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("openssh", re.compile(r"OpenSSH[_\s]+(\d+\.\d+(?:p\d+)?)", re.IGNORECASE)),
    ("php", re.compile(r"PHP[/\s]+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("openssl", re.compile(r"OpenSSL[/\s]+(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("iis", re.compile(r"Microsoft-IIS[/\s]+(\d+\.\d+)", re.IGNORECASE)),
    ("vsftpd", re.compile(r"vsFTPd\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("jquery", re.compile(r"jquery[-/.]v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("wordpress", re.compile(r"WordPress\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
]


def parse_version(version_str: str) -> Tuple[int, ...]:
    """Parse a version string like '2.4.49' or '8.2p1' into a comparable integer tuple."""
    nums = [int(n) for n in re.findall(r"\d+", version_str)]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums[:3])


def _extract_from_text(text: str, source: str) -> List[dict]:
    """Run regex patterns against banner/header/HTML text to identify software and versions."""
    found: List[dict] = []
    if not text:
        return found

    for key, pattern in VERSION_PATTERNS:
        for match in pattern.finditer(text):
            found.append(
                {
                    "software_key": key,
                    "name": KNOWN_SOFTWARE_ADVISORIES[key]["display"],
                    "version": match.group(1),
                    "source": source,
                }
            )
    return found


def _fetch_html_snippet(url: str, timeout: float = 4.0) -> str:
    """Fetch up to 64 KB of HTML body for client-side/CMS version fingerprinting."""
    if "://" not in url:
        url = f"http://{url}"
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "MiniVulnScanner/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            content_type = resp.headers.get("Content-Type", "")
            if "text/html" in content_type or not content_type:
                return resp.read(65536).decode("utf-8", errors="replace")
    except Exception:
        pass
    return ""


def detect_outdated_software(
    target: str,
    open_ports: Optional[List[PortResult]] = None,
    http_headers: Optional[Dict[str, str]] = None,
    inspect_html: bool = True,
) -> Tuple[List[dict], List[Finding]]:
    """Identify software versions from banners, HTTP headers, and HTML, and flag outdated ones."""
    detected: List[dict] = []
    findings: List[Finding] = []
    seen = set()

    # 1. Inspect TCP port banners
    for port_res in open_ports or []:
        if port_res.banner:
            for item in _extract_from_text(port_res.banner, f"Port {port_res.port} banner"):
                sig = (item["software_key"], item["version"])
                if sig not in seen:
                    seen.add(sig)
                    item["port"] = port_res.port
                    detected.append(item)

    # 2. Inspect HTTP response headers
    if http_headers:
        for header_name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
            for k, v in http_headers.items():
                if k.lower() == header_name.lower():
                    for item in _extract_from_text(v, f"HTTP {k} header"):
                        sig = (item["software_key"], item["version"])
                        if sig not in seen:
                            seen.add(sig)
                            detected.append(item)

                    # Flag verbose version disclosure in headers even if up-to-date
                    if re.search(r"\d+\.\d+", v):
                        findings.append(
                            Finding(
                                title=f"Server Version Disclosure in '{k}' Header",
                                category="Weak Configuration",
                                severity="LOW",
                                description=f"The '{k}' HTTP header reveals exact software version details.",
                                evidence=f"{k}: {v}",
                                remediation=f"Configure the server to suppress or mask the '{k}' header.",
                                target=target,
                            )
                        )

    # 3. Inspect HTML body (meta generator / script tags)
    if inspect_html:
        html_body = _fetch_html_snippet(target)
        for item in _extract_from_text(html_body, "HTML body"):
            sig = (item["software_key"], item["version"])
            if sig not in seen:
                seen.add(sig)
                detected.append(item)

    # 4. Evaluate detected versions against known safe baselines
    for item in detected:
        adv = KNOWN_SOFTWARE_ADVISORIES.get(item["software_key"])
        if not adv:
            continue
        parsed_ver = parse_version(item["version"])
        min_safe = adv["min_safe"]
        min_safe_str = ".".join(str(x) for x in min_safe)

        if parsed_ver < min_safe:
            item["status"] = "OUTDATED"
            findings.append(
                Finding(
                    title=f"Outdated Software: {adv['display']} {item['version']}",
                    category="Outdated Software",
                    severity=adv["severity"],
                    description=adv["description"],
                    evidence=(
                        f"Detected {adv['display']} version {item['version']} via {item['source']} "
                        f"(minimum recommended: {min_safe_str})."
                    ),
                    remediation=adv["remediation"],
                    target=target,
                    port=item.get("port"),
                    cve=adv["cve"],
                )
            )
        else:
            item["status"] = "UP-TO-DATE"

    return detected, findings
