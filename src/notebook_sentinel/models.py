from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class NotebookCell:
    index: int
    cell_type: str
    source: str
    outputs_text: str = ""


@dataclass
class Finding:
    file: Path
    cell_index: int
    rule_id: str
    title: str
    severity: Severity
    score: int
    finding: str
    evidence: str
    recommendation: str
    location: str = "source"
    tags: list[str] = field(default_factory=list)
    fingerprint: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    file: Path
    risk_score: int
    risk_level: Severity
    findings: list[Finding]
    cell_count: int


@dataclass(frozen=True)
class RuleContext:
    file: Path
    cell: NotebookCell
    config: dict[str, Any]
