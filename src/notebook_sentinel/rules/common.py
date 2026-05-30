from __future__ import annotations

import hashlib
import re
from pathlib import Path

from notebook_sentinel.models import Finding, RuleContext, Severity


def make_finding(
    ctx: RuleContext,
    rule_id: str,
    title: str,
    severity: Severity,
    score: int,
    finding: str,
    evidence: str,
    recommendation: str,
    location: str = "source",
    tags: list[str] | None = None,
) -> Finding:
    clean_evidence = compact(evidence)
    fingerprint = stable_fingerprint(ctx.file, ctx.cell.index, rule_id, clean_evidence)
    return Finding(
        file=ctx.file,
        cell_index=ctx.cell.index,
        rule_id=rule_id,
        title=title,
        severity=severity,
        score=max(0, min(100, score)),
        finding=finding,
        evidence=clean_evidence,
        recommendation=recommendation,
        location=location,
        tags=tags or [],
        fingerprint=fingerprint,
    )


def stable_fingerprint(file: Path, cell_index: int, rule_id: str, evidence: str) -> str:
    seed = f"{file.as_posix()}:{cell_index}:{rule_id}:{evidence[:200]}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def compact(value: str, limit: int = 220) -> str:
    text = re.sub(r"\s+", " ", value).strip()
    return text if len(text) <= limit else text[: limit - 3] + "..."


def iter_lines(source: str):
    for line in source.splitlines():
        stripped = line.strip()
        if stripped:
            yield stripped


def domain_is_allowed(domain: str, config: dict) -> bool:
    allowed = set(config.get("allowlist", {}).get("domains", []))
    return domain in allowed or any(domain.endswith("." + item) for item in allowed)
