from __future__ import annotations

import re

from notebook_sentinel.models import RuleContext, Severity
from notebook_sentinel.rules.common import make_finding


READ_CALL_RE = re.compile(r"\b(?:open|Path)\s*\(\s*['\"]([^'\"]+)['\"]|read_(?:csv|json|excel|parquet)\s*\(\s*['\"]([^'\"]+)['\"]", re.I)


def check_filesystem(ctx: RuleContext):
    findings = []
    if ctx.cell.cell_type != "code":
        return findings

    sensitive_paths = ctx.config.get("sensitive_paths", [])
    for match in READ_CALL_RE.finditer(ctx.cell.source):
        path = next((group for group in match.groups() if group), "")
        if not path:
            continue
        normalized = path.replace("\\", "/")
        if normalized.endswith(".env.example"):
            continue
        for sensitive in sensitive_paths:
            sensitive_norm = str(sensitive).replace("\\", "/")
            if sensitive_norm in normalized or normalized.endswith(sensitive_norm):
                findings.append(
                    make_finding(
                        ctx,
                        "sensitive-file-read",
                        "Sensitive file access",
                        Severity.HIGH,
                        75,
                        "Reads a path commonly used for credentials or sensitive system data.",
                        path,
                        "Avoid reading credential files from notebooks; use least-privilege secret access patterns.",
                        tags=["filesystem", "secret"],
                    )
                )
                break
    return findings
