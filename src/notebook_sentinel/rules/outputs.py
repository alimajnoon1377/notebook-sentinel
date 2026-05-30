from __future__ import annotations

import re

from notebook_sentinel.models import RuleContext, Severity
from notebook_sentinel.rules.common import make_finding


SCRIPT_RE = re.compile(r"<\s*(script|iframe)\b", re.I)
EXTERNAL_ASSET_RE = re.compile(r"<(?:script|img|iframe)[^>]+(?:src|href)=['\"]https?://", re.I)
BASE64_HTML_RE = re.compile(r"data:text/html;base64,", re.I)


def check_outputs(ctx: RuleContext):
    findings = []
    text = ctx.cell.outputs_text
    if not text:
        return findings

    if SCRIPT_RE.search(text):
        findings.append(
            make_finding(
                ctx,
                "html-script-output",
                "Executable HTML output",
                Severity.HIGH,
                75,
                "Notebook output contains script or iframe HTML.",
                SCRIPT_RE.search(text).group(0),
                "Clear outputs before sharing and review rich HTML content from untrusted notebooks.",
                location="output",
                tags=["output", "html"],
            )
        )

    if EXTERNAL_ASSET_RE.search(text) or BASE64_HTML_RE.search(text):
        findings.append(
            make_finding(
                ctx,
                "external-html-output",
                "External or encoded HTML output",
                Severity.MEDIUM,
                55,
                "Notebook output references external rich media or encoded HTML.",
                (EXTERNAL_ASSET_RE.search(text) or BASE64_HTML_RE.search(text)).group(0),
                "Clear outputs or verify embedded content before publishing this notebook.",
                location="output",
                tags=["output", "html", "network"],
            )
        )

    if len(text) > 250_000:
        findings.append(
            make_finding(
                ctx,
                "hidden-large-output",
                "Large stored output",
                Severity.MEDIUM,
                45,
                "Notebook stores a very large output payload.",
                f"{len(text)} output characters",
                "Clear bulky outputs before commit and store artifacts outside the notebook.",
                location="output",
                tags=["output"],
            )
        )
    return findings
