"""Data models for devices, services, and security findings."""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingType(str, Enum):
    CONFIGURATION = "configuration"
    CVE = "cve"
    EXPOSURE = "exposure"
    PERFORMANCE = "performance"


@dataclass
class Service:
    port: int
    name: str
    version: str | None = None
    protocol: str = "tcp"
    state: str = "open"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ConfigFile:
    path: str
    content: str
    device_type: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Device:
    ip: str
    hostname: str | None = None
    os: str | None = None
    device_type: str = "linux"
    services: list[Service] = field(default_factory=list)
    configs: list[ConfigFile] = field(default_factory=list)
    last_seen: datetime = field(default_factory=datetime.now)
    is_online: bool = True

    def add_service(
        self,
        port: int,
        name: str,
        version: str | None = None,
        protocol: str = "tcp",
        state: str = "open",
    ):
        self.services.append(
            Service(port=port, name=name, version=version, protocol=protocol, state=state)
        )

    def add_config(self, path: str, content: str, device_type: str):
        self.configs.append(ConfigFile(path=path, content=content, device_type=device_type))

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "os": self.os,
            "device_type": self.device_type,
            "services": [s.to_dict() for s in self.services],
            "configs": [c.to_dict() for c in self.configs],
            "last_seen": self.last_seen.isoformat(),
            "is_online": self.is_online,
        }


@dataclass
class SecurityFinding:
    device: str
    finding_type: FindingType
    severity: Severity
    title: str
    description: str
    evidence: str
    recommendation: str
    business_impact: str
    cve_id: str | None = None
    cvss_score: float | None = None
    exploit_available: bool = False
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["finding_type"] = self.finding_type.value
        data["severity"] = self.severity.value
        data["timestamp"] = self.timestamp.isoformat()
        return data


@dataclass
class ScanResult:
    devices: list[Device] = field(default_factory=list)
    findings: list[SecurityFinding] = field(default_factory=list)
    scan_time: datetime = field(default_factory=datetime.now)
    scan_duration_seconds: float = 0.0
    # Checks that could not run, e.g. {"check": "cve", "target": "ssh:8.2",
    # "reason": "NVD lookup failed: ..."}. Reports must show them.
    coverage_gaps: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "devices": [d.to_dict() for d in self.devices],
            "findings": [f.to_dict() for f in self.findings],
            "coverage_gaps": list(self.coverage_gaps),
            "scan_time": self.scan_time.isoformat(),
            "scan_duration_seconds": self.scan_duration_seconds,
            "topology": self.topology().to_dict(),
        }

    def topology(self):
        """Build a NetworkTopology graph (nodes/edges/subnets) from the
        devices in this scan. See pynetworkintel.topology for details."""
        # Imported lazily to avoid a models<->topology circular import.
        from pynetworkintel.topology import TopologyMapper

        return TopologyMapper().build(self.devices)

    def summary(self) -> dict[str, Any]:
        return {
            "total_devices": len(self.devices),
            "online_devices": sum(1 for d in self.devices if d.is_online),
            "total_findings": len(self.findings),
            "subnets_detected": len(self.topology().subnets),
            "critical_findings": sum(1 for f in self.findings if f.severity == Severity.CRITICAL),
            "high_findings": sum(1 for f in self.findings if f.severity == Severity.HIGH),
        }
