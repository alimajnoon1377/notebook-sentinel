from __future__ import annotations

import json

from notebook_sentinel.models import Finding, ScanResult


def render_json(results: list[ScanResult]) -> str:
    return json.dumps([result_to_dict(result) for result in results], indent=2, ensure_ascii=False)


def result_to_dict(result: ScanResult) -> dict:
    return {
        "file": result.file.as_posix(),
        "risk_score": result.risk_score,
        "risk_level": result.risk_level.value,
        "cell_count": result.cell_count,
        "findings": [finding_to_dict(finding) for finding in result.findings],
    }


def finding_to_dict(finding: Finding) -> dict:
    return {
        "cell_index": finding.cell_index,
        "severity": finding.severity.value,
        "score": finding.score,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "finding": finding.finding,
        "evidence": finding.evidence,
        "recommendation": finding.recommendation,
        "location": finding.location,
        "tags": finding.tags,
        "fingerprint": finding.fingerprint,
    }
