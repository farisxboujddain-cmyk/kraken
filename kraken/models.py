"""Core data models for Kraken Cyber Defense Platform."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}


class SourceType(str, Enum):
    SOURCE_CODE = "source_code"
    DOCKER = "docker"
    BINARY = "binary"
    NETWORK = "network"


class EngineType(str, Enum):
    SAST = "sast"
    DAST = "dast"
    SCA = "sca"
    API = "api"
    ML = "ml"


@dataclass
class Finding:
    rule_id: str
    severity: str
    name: str
    message: str
    example_fix: str
    file: str
    line: int
    code: str
    engine: str = EngineType.SAST.value
    language: str = ""
    cvss_score: float = 0.0
    priority_score: float = 0.0
    cve_refs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanTarget:
    path: str
    source_type: SourceType = SourceType.SOURCE_CODE
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanReport:
    target: str
    source_type: str
    findings: list[Finding] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)
    recommendations: list[str] = field(default_factory=list)
    integrations: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "source_type": self.source_type,
            "findings": [f.to_dict() for f in self.findings],
            "stats": self.stats,
            "recommendations": self.recommendations,
            "integrations": self.integrations,
        }
