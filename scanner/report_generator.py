"""Phase 3: Vulnerability report generator (Console, Markdown, HTML, JSON)."""

import html
import json
from pathlib import Path

from .models import ScanReport

SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#d97706",
    "LOW": "#2563eb",
    "INFO": "#64748b",
}


def render_console_report(report: ScanReport) -> str:
    """Format a human-readable vulnerability report for terminal output."""
    counts = report.summary_counts()
    lines = [
        "=" * 70,
        "VULNERABILITY SCAN REPORT",
        "=" * 70,
        f"Target      : {report.target} ({report.resolved_ip})",
        f"Scan Type   : {report.scan_type}",
        f"Started     : {report.started_at}",
        f"Finished    : {report.finished_at}",
        "-" * 70,
        "SEVERITY SUMMARY:",
        (
            f"  CRITICAL: {counts['CRITICAL']} | HIGH: {counts['HIGH']} | "
            f"MEDIUM: {counts['MEDIUM']} | LOW: {counts['LOW']} | INFO: {counts['INFO']}"
        ),
        "-" * 70,
    ]

    if report.open_ports:
        lines.append("OPEN PORTS:")
        for p in report.open_ports:
            banner_preview = f" | Banner: {p.banner.splitlines()[0][:60]}" if p.banner else ""
            lines.append(f"  - {p.port}/tcp ({p.service}){banner_preview}")
        lines.append("-" * 70)

    if report.detected_software:
        lines.append("DETECTED SOFTWARE VERSIONS:")
        for sw in report.detected_software:
            lines.append(
                f"  - {sw['name']} {sw['version']} [{sw.get('status', 'UNKNOWN')}] "
                f"(via {sw['source']})"
            )
        lines.append("-" * 70)

    findings = report.sorted_findings()
    lines.append(f"FINDINGS ({len(findings)} total):")
    if not findings:
        lines.append("  No vulnerabilities or misconfigurations detected.")
    else:
        for idx, f in enumerate(findings, 1):
            cve_str = f" | {f.cve}" if f.cve else ""
            lines.append(f"\n[{idx}] [{f.severity}] {f.title} ({f.category}{cve_str})")
            lines.append(f"    Description : {f.description}")
            lines.append(f"    Evidence    : {f.evidence}")
            lines.append(f"    Remediation : {f.remediation}")

    lines.append("=" * 70)
    return "\n".join(lines)


def render_markdown_report(report: ScanReport) -> str:
    """Generate a Markdown vulnerability report."""
    counts = report.summary_counts()
    md = [
        "# Vulnerability Scan Report",
        "",
        f"- **Target:** `{report.target}` (`{report.resolved_ip}`)",
        f"- **Scan Type:** {report.scan_type}",
        f"- **Started:** {report.started_at}",
        f"- **Finished:** {report.finished_at}",
        "",
        "## Summary",
        "",
        "| Critical | High | Medium | Low | Info |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {counts['INFO']} |",
        "",
    ]

    if report.open_ports:
        md.extend(["## Open Ports", "", "| Port | Service | State | Banner |", "| --- | --- | --- | --- |"])
        for p in report.open_ports:
            banner = p.banner.splitlines()[0][:60].replace("|", "\\|") if p.banner else "-"
            md.append(f"| {p.port}/tcp | {p.service} | {p.state} | `{banner}` |")
        md.append("")

    if report.detected_software:
        md.extend(["## Detected Software", "", "| Software | Version | Status | Source |", "| --- | --- | --- | --- |"])
        for sw in report.detected_software:
            md.append(f"| {sw['name']} | `{sw['version']}` | **{sw.get('status', 'UNKNOWN')}** | {sw['source']} |")
        md.append("")

    md.extend(["## Detailed Findings", ""])
    findings = report.sorted_findings()
    if not findings:
        md.append("_No vulnerabilities or misconfigurations detected._\n")
    else:
        for idx, f in enumerate(findings, 1):
            md.append(f"### {idx}. [{f.severity}] {f.title}")
            md.append(f"- **Category:** {f.category}")
            if f.cve:
                md.append(f"- **Reference:** {f.cve}")
            md.append(f"- **Description:** {f.description}")
            md.append(f"- **Evidence:** `{f.evidence}`")
            md.append(f"- **Remediation:** {f.remediation}")
            md.append("")

    return "\n".join(md)


def render_html_report(report: ScanReport) -> str:
    """Generate a standalone, styled HTML vulnerability report."""
    counts = report.summary_counts()
    esc = html.escape

    summary_cards = "".join(
        f'<div class="card"><span class="badge" style="background:{SEVERITY_COLORS[sev]}">{sev}</span>'
        f'<div class="count">{counts[sev]}</div></div>'
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )

    ports_rows = "".join(
        f"<tr><td>{p.port}/tcp</td><td>{esc(p.service)}</td><td>{esc(p.state)}</td>"
        f"<td><code>{esc(p.banner.splitlines()[0][:80]) if p.banner else '-'}</code></td></tr>"
        for p in report.open_ports
    ) or '<tr><td colspan="4">No open ports detected.</td></tr>'

    sw_rows = "".join(
        f"<tr><td>{esc(sw['name'])}</td><td><code>{esc(sw['version'])}</code></td>"
        f"<td><strong>{esc(sw.get('status', 'UNKNOWN'))}</strong></td><td>{esc(sw['source'])}</td></tr>"
        for sw in report.detected_software
    ) or '<tr><td colspan="4">No software versions fingerprinted.</td></tr>'

    finding_blocks = ""
    for f in report.sorted_findings():
        color = SEVERITY_COLORS.get(f.severity.upper(), "#64748b")
        cve_html = f"<p><strong>Reference:</strong> {esc(f.cve)}</p>" if f.cve else ""
        finding_blocks += f"""
        <div class="finding">
          <div class="finding-header">
            <span class="badge" style="background:{color}">{esc(f.severity)}</span>
            <strong>{esc(f.title)}</strong>
            <span class="cat">{esc(f.category)}</span>
          </div>
          <p>{esc(f.description)}</p>
          {cve_html}
          <p><strong>Evidence:</strong> <code>{esc(f.evidence)}</code></p>
          <p><strong>Remediation:</strong> {esc(f.remediation)}</p>
        </div>"""

    if not finding_blocks:
        finding_blocks = "<p>No vulnerabilities or misconfigurations detected.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Vulnerability Scan Report - {esc(report.target)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem auto; max-width: 960px; color: #1e293b; background: #f8fafc; padding: 0 1rem; }}
  h1, h2 {{ color: #0f172a; }}
  .meta {{ background: #fff; padding: 1rem 1.25rem; border-radius: 8px; border: 1px solid #e2e8f0; margin-bottom: 1.5rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 0.75rem; margin-bottom: 1.5rem; }}
  .card {{ background: #fff; padding: 1rem; border-radius: 8px; border: 1px solid #e2e8f0; text-align: center; }}
  .count {{ font-size: 1.75rem; font-weight: 700; margin-top: 0.5rem; }}
  .badge {{ color: #fff; padding: 0.2rem 0.55rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; display: inline-block; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 8px; overflow: hidden; margin-bottom: 1.5rem; border: 1px solid #e2e8f0; }}
  th, td {{ text-align: left; padding: 0.65rem 0.9rem; border-bottom: 1px solid #e2e8f0; font-size: 0.9rem; }}
  th {{ background: #f1f5f9; }}
  .finding {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }}
  .finding-header {{ display: flex; align-items: center; gap: 0.6rem; margin-bottom: 0.5rem; }}
  .cat {{ margin-left: auto; font-size: 0.8rem; color: #64748b; }}
  code {{ background: #f1f5f9; padding: 0.15rem 0.35rem; border-radius: 4px; font-size: 0.85rem; }}
</style>
</head>
<body>
  <h1>Vulnerability Scan Report</h1>
  <div class="meta">
    <div><strong>Target:</strong> {esc(report.target)} ({esc(report.resolved_ip)})</div>
    <div><strong>Scan Type:</strong> {esc(report.scan_type)}</div>
    <div><strong>Window:</strong> {esc(report.started_at)} &rarr; {esc(report.finished_at)}</div>
  </div>
  <h2>Severity Summary</h2>
  <div class="grid">{summary_cards}</div>
  <h2>Open Ports</h2>
  <table><thead><tr><th>Port</th><th>Service</th><th>State</th><th>Banner</th></tr></thead><tbody>{ports_rows}</tbody></table>
  <h2>Detected Software</h2>
  <table><thead><tr><th>Software</th><th>Version</th><th>Status</th><th>Source</th></tr></thead><tbody>{sw_rows}</tbody></table>
  <h2>Detailed Findings</h2>
  {finding_blocks}
</body>
</html>"""


def save_report(report: ScanReport, output_path: str, fmt: str = "md") -> Path:
    """Write the scan report to disk in the requested format (md, html, json, txt)."""
    fmt = fmt.lower()
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    if fmt == "json":
        content = json.dumps(report.to_dict(), indent=2)
    elif fmt == "html":
        content = render_html_report(report)
    elif fmt in ("md", "markdown"):
        content = render_markdown_report(report)
    else:
        content = render_console_report(report)

    path.write_text(content, encoding="utf-8")
    return path
