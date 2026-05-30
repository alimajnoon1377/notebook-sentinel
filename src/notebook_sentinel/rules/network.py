from __future__ import annotations

import re
from urllib.parse import urlparse

from notebook_sentinel.models import RuleContext, Severity
from notebook_sentinel.rules.common import domain_is_allowed, make_finding


URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
DIRECT_IP_RE = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", re.I)
REQUEST_RE = re.compile(r"\b(?:requests|httpx)\.(get|post|put|patch|delete)\s*\(", re.I)
URLLIB_RE = re.compile(r"\burllib\.request\.(?:urlopen|Request)\s*\(", re.I)
UPLOAD_RE = re.compile(r"\b(?:requests|httpx)\.(?:post|put|patch)\s*\([^)]*(?:files\s*=|data\s*=|json\s*=)", re.I | re.S)
SDK_RE = re.compile(r"\b(?:boto3|google\.cloud\.storage|paramiko|scp|ftplib|smtplib|socket)\b")
TOKEN_IN_URL_RE = re.compile(r"[?&](?:token|api_key|apikey|access_token|secret|password)=", re.I)


def check_network(ctx: RuleContext):
    findings = []
    if ctx.cell.cell_type != "code":
        return findings
    source = ctx.cell.source

    if UPLOAD_RE.search(source):
        findings.append(
            make_finding(
                ctx,
                "network-upload",
                "Network upload",
                Severity.HIGH,
                75,
                "Sends data or files to a remote endpoint.",
                UPLOAD_RE.search(source).group(0),
                "Confirm the destination is trusted and avoid uploading sensitive local data from notebooks.",
                tags=["network", "exfiltration"],
            )
        )

    if REQUEST_RE.search(source) or URLLIB_RE.search(source):
        score = 45
        severity = Severity.MEDIUM
        evidence = REQUEST_RE.search(source).group(0) if REQUEST_RE.search(source) else URLLIB_RE.search(source).group(0)
        findings.append(
            make_finding(
                ctx,
                "network-request",
                "Network request",
                severity,
                score,
                "Performs an HTTP request during notebook execution.",
                evidence,
                "Review the endpoint and prefer documented, allowlisted data sources.",
                tags=["network"],
            )
        )

    if SDK_RE.search(source):
        findings.append(
            make_finding(
                ctx,
                "network-sdk",
                "Network-capable SDK",
                Severity.MEDIUM,
                40,
                "Uses a library commonly used for cloud, socket, SSH, FTP, or email network access.",
                SDK_RE.search(source).group(0),
                "Review SDK usage and credentials before running this notebook.",
                tags=["network", "cloud"],
            )
        )

    for match in URL_RE.finditer(source):
        url = match.group(0).rstrip(").,]")
        parsed = urlparse(url)
        domain = parsed.hostname or ""
        if DIRECT_IP_RE.search(url):
            findings.append(
                make_finding(
                    ctx,
                    "external-ip",
                    "Direct IP endpoint",
                    Severity.HIGH,
                    70,
                    "Connects to a URL using a direct IP address.",
                    url,
                    "Use named, trusted endpoints and document why direct IP access is required.",
                    tags=["network"],
                )
            )
        elif domain and not domain_is_allowed(domain, ctx.config):
            findings.append(
                make_finding(
                    ctx,
                    "unknown-external-domain",
                    "External domain",
                    Severity.MEDIUM,
                    45,
                    "References a domain that is not in the allowlist.",
                    url,
                    "Add trusted domains to config or review this endpoint before execution.",
                    tags=["network"],
                )
            )

        if TOKEN_IN_URL_RE.search(url):
            findings.append(
                make_finding(
                    ctx,
                    "token-in-url",
                    "Token in URL",
                    Severity.HIGH,
                    80,
                    "A URL appears to include a token, API key, password, or secret parameter.",
                    url,
                    "Do not put credentials in URLs; use headers, environment variables, or a secret manager.",
                    tags=["network", "secret"],
                )
            )
    return findings
