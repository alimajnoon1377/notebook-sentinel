from __future__ import annotations

import json

from notebook_sentinel.models import Finding, ScanResult, Severity


def render_sarif(results: list[ScanResult]) -> str:
    findings = [finding for result in results for finding in result.findings]
    rules = build_rules(findings)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Notebook Sentinel",
                        "informationUri": "https://github.com/your-org/notebook-sentinel",
                        "rules": list(rules.values()),
                    }
                },
                "results": [finding_to_sarif(finding) for finding in findings],
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def build_rules(findings: list[Finding]) -> dict[str, dict]:
    rules = {}
    for finding in findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.finding},
                "help": {"text": finding.recommendation},
                "properties": {
                    "tags": finding.tags,
                    "precision": "medium",
                    "security-severity": str(security_severity(finding.severity, finding.score)),
                },
            },
        )
    return rules


def finding_to_sarif(finding: Finding) -> dict:
    return {
        "ruleId": finding.rule_id,
        "level": sarif_level(finding.severity),
        "message": {
            "text": f"Cell {finding.cell_index}: {finding.finding} Evidence: {finding.evidence}"
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file.as_posix()},
                    "region": {"startLine": max(1, finding.cell_index), "snippet": {"text": finding.evidence}},
                },
                "logicalLocations": [
                    {
                        "name": f"cell[{finding.cell_index}]",
                        "kind": finding.location,
                    }
                ],
            }
        ],
        "partialFingerprints": {
            "notebookSentinelFingerprint": finding.fingerprint,
        },
        "properties": {
            "cellIndex": finding.cell_index,
            "location": finding.location,
            "score": finding.score,
        },
    }


def sarif_level(severity: Severity) -> str:
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def security_severity(severity: Severity, score: int) -> float:
    if severity == Severity.CRITICAL:
        return 9.0 + min(1.0, (score - 90) / 10)
    if severity == Severity.HIGH:
        return 7.0 + min(1.9, max(0, score - 70) / 10)
    if severity == Severity.MEDIUM:
        return 4.0 + min(2.9, max(0, score - 35) / 12)
    return max(0.1, min(3.9, score / 10))
