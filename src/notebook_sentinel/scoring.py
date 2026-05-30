from __future__ import annotations

from notebook_sentinel.models import Finding, Severity


def risk_level(score: int) -> Severity:
    if score >= 90:
        return Severity.CRITICAL
    if score >= 70:
        return Severity.HIGH
    if score >= 35:
        return Severity.MEDIUM
    return Severity.LOW


def aggregate_score(findings: list[Finding]) -> int:
    if not findings:
        return 0
    highest = max(f.score for f in findings)
    diversity_bonus = min(20, max(0, len({f.rule_id for f in findings}) - 1) * 4)
    repeat_bonus = min(15, max(0, len(findings) - 3) * 2)
    return min(100, highest + diversity_bonus + repeat_bonus)
