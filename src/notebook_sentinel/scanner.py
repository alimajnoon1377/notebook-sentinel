from __future__ import annotations

from pathlib import Path

from notebook_sentinel.config import is_rule_enabled, load_config
from notebook_sentinel.models import RuleContext, ScanResult
from notebook_sentinel.notebook_loader import discover_notebooks, load_cells
from notebook_sentinel.rules import RULES
from notebook_sentinel.scoring import aggregate_score, risk_level


def scan_path(path: str | Path, config_path: str | Path | None = None) -> list[ScanResult]:
    config = load_config(config_path)
    results = []
    for notebook in discover_notebooks(path):
        results.append(scan_notebook(notebook, config))
    return results


def scan_notebook(path: str | Path, config: dict) -> ScanResult:
    notebook_path = Path(path)
    cells = load_cells(notebook_path)
    findings = []
    for cell in cells:
        ctx = RuleContext(file=notebook_path, cell=cell, config=config)
        for rule_key, rule_func in RULES:
            if is_rule_enabled(config, rule_key):
                findings.extend(rule_func(ctx))
    score = aggregate_score(findings)
    return ScanResult(
        file=notebook_path,
        risk_score=score,
        risk_level=risk_level(score),
        findings=findings,
        cell_count=len(cells),
    )
