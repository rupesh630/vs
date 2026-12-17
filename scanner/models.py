"""Data models for vulnerability scan findings and reports."""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import List, Optional


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


@dataclass
class Finding:
    """Represents a single security finding discovered during a scan."""

    title: str
    category: str  # e.g. "Open Port", "Weak Configuration", "Outdated Software"
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    description: str
    evidence: str
    remediation: str
    target: str
    port: Optional[int] = None
    cve: Optional[str] = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PortResult:
    """Represents the result of scanning a single TCP port."""

    port: int
    service: str
    state: str  # "open", "closed", "filtered"
    banner: str = ""


@dataclass
class ScanReport:
    """Aggregated results from a vulnerability scan."""

    target: str
    resolved_ip: str
    scan_type: str
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    )
    finished_at: str = ""
    open_ports: List[PortResult] = field(default_factory=list)
    detected_software: List[dict] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: SEVERITY_ORDER.get(f.severity.upper(), 99),
        )

    def summary_counts(self) -> dict:
        counts = {sev: 0 for sev in SEVERITY_ORDER}
        for f in self.findings:
            sev = f.severity.upper()
            if sev in counts:
                counts[sev] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "scan_type": self.scan_type,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "summary": self.summary_counts(),
            "open_ports": [asdict(p) for p in self.open_ports],
            "detected_software": self.detected_software,
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
