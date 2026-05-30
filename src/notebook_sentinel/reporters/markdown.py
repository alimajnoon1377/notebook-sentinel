from __future__ import annotations

from collections import Counter

from notebook_sentinel.models import ScanResult


def render_markdown(results: list[ScanResult]) -> str:
    if not results:
        return "# Notebook Sentinel Report\n\nNo notebooks found.\n"

    lines = ["# Notebook Sentinel Report", ""]
    for result in results:
        lines.extend(render_result(result))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_result(result: ScanResult) -> list[str]:
    counts = Counter(f.severity.value for f in result.findings)
    lines = [
        f"## `{result.file.as_posix()}`",
        "",
        f"Risk: **{result.risk_level.value.title()}** — **{result.risk_score}/100**",
        "",
        "### Summary",
        "",
        f"- Cells scanned: {result.cell_count}",
        f"- Findings: {len(result.findings)}",
        f"- Critical: {counts.get('critical', 0)}",
        f"- High: {counts.get('high', 0)}",
        f"- Medium: {counts.get('medium', 0)}",
        f"- Low: {counts.get('low', 0)}",
        "",
    ]
    if not result.findings:
        lines.extend(["No findings.", ""])
        return lines

    lines.extend(["### Findings", ""])
    for finding in sorted(result.findings, key=lambda item: (-item.score, item.cell_index, item.rule_id)):
        lines.extend(
            [
                f"#### Cell {finding.cell_index} — {finding.severity.value.title()} — {finding.title}",
                "",
                f"- Rule: `{finding.rule_id}`",
                f"- Location: `{finding.location}`",
                f"- Score: `{finding.score}`",
                f"- Finding: {finding.finding}",
                f"- Evidence: `{finding.evidence}`",
                f"- Recommendation: {finding.recommendation}",
                "",
            ]
        )
    return lines
