from __future__ import annotations

import re

from notebook_sentinel.models import RuleContext, Severity
from notebook_sentinel.rules.common import make_finding


SECRET_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |)PRIVATE KEY-----"), "Private key block detected."),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id detected."),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"), "GitHub token-like value detected."),
    ("openai-api-key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "OpenAI API key-like value detected."),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key-like value detected."),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JWT-like token detected."),
    ("bearer-token", re.compile(r"Bearer\s+[A-Za-z0-9._~+/=\-]{20,}", re.I), "Bearer token detected."),
    ("database-url", re.compile(r"\b(?:postgres|postgresql|mysql|mongodb|redis)://[^\s'\"<>]+", re.I), "Database connection URL detected."),
    ("slack-webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+"), "Slack webhook URL detected."),
    ("telegram-token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b"), "Telegram bot token-like value detected."),
]


def check_secrets(ctx: RuleContext):
    findings = []
    targets = [("source", ctx.cell.source)]
    if ctx.cell.outputs_text:
        targets.append(("output", ctx.cell.outputs_text))

    for location, text in targets:
        for rule_id, pattern, message in SECRET_PATTERNS:
            match = pattern.search(text)
            if not match:
                continue
            severity = Severity.CRITICAL
            score = 100 if rule_id == "private-key" else 80
            if location == "output":
                rule_id = "secret-in-output" if rule_id != "private-key" else "private-key"
                score = min(100, score + 10)
                recommendation = "Clear notebook outputs, rotate the exposed secret, and avoid printing credentials."
            else:
                rule_id = "secret-in-source" if rule_id != "private-key" else "private-key"
                recommendation = "Move secrets to environment variables or a secret manager and rotate exposed credentials."
            findings.append(
                make_finding(
                    ctx,
                    rule_id,
                    "Secret exposure",
                    severity,
                    score,
                    message,
                    match.group(0),
                    recommendation,
                    location=location,
                    tags=["secret"],
                )
            )
    return findings
