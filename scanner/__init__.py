"""Mini Vulnerability Scanner package."""

from .models import Finding, PortResult, ScanReport
from .port_config_scanner import (
    COMMON_PORTS,
    check_http_configuration,
    check_ssl_configuration,
    resolve_host,
    scan_ports,
)
from .version_scanner import detect_outdated_software, parse_version
from .report_generator import (
    render_console_report,
    render_html_report,
    render_markdown_report,
    save_report,
)

__all__ = [
    "COMMON_PORTS",
    "Finding",
    "PortResult",
    "ScanReport",
    "check_http_configuration",
    "check_ssl_configuration",
    "detect_outdated_software",
    "parse_version",
    "render_console_report",
    "render_html_report",
    "render_markdown_report",
    "resolve_host",
    "save_report",
    "scan_ports",
]
