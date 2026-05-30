from __future__ import annotations

import re

from notebook_sentinel.models import RuleContext, Severity
from notebook_sentinel.rules.common import iter_lines, make_finding


INSTALL_RE = re.compile(r"^(?:!|%)\s*(?:python\s+-m\s+)?(?:pip|conda)\s+install\b", re.I)
GIT_INSTALL_RE = re.compile(r"(?:git\+|github\.com|gitlab\.com|bitbucket\.org)", re.I)
HTTP_INSTALL_RE = re.compile(r"\bhttps?://", re.I)
PINNED_RE = re.compile(r"[A-Za-z0-9_.-]+==[^\s]+")
PIPE_TO_SHELL_RE = re.compile(r"\b(?:curl|wget)\b.+\|\s*(?:sudo\s+)?(?:bash|sh)\b", re.I)
DOWNLOAD_RE = re.compile(r"^(?:!)?\s*(?:curl|wget)\b", re.I)
SHELL_MAGIC_RE = re.compile(r"^%%\s*(?:bash|sh|script)\b", re.I)
SHELL_LINE_RE = re.compile(r"^!\s*(.+)")
DESTRUCTIVE_RE = re.compile(r"\b(?:rm\s+-rf|sudo|chmod\s+\+x|chown|mkfs|dd\s+if=|shutdown|reboot)\b", re.I)
READ_ONLY_RE = re.compile(r"^(?:ls|pwd|cat|head|tail|wc|du|df|git status)\b", re.I)


def check_shell(ctx: RuleContext):
    findings = []
    if ctx.cell.cell_type != "code":
        return findings

    for line in iter_lines(ctx.cell.source):
        if PIPE_TO_SHELL_RE.search(line):
            findings.append(
                make_finding(
                    ctx,
                    "pipe-to-shell",
                    "Remote script execution",
                    Severity.CRITICAL,
                    95,
                    "Downloads remote content and pipes it directly into a shell.",
                    line,
                    "Download the script, verify checksum/signature, review it, then execute from a trusted source.",
                    tags=["shell", "network", "supply-chain"],
                )
            )
            continue

        if INSTALL_RE.search(line):
            rule_id = "runtime-pip-install"
            severity = Severity.MEDIUM
            score = 25
            finding = "Installs packages during notebook execution."
            if GIT_INSTALL_RE.search(line) or HTTP_INSTALL_RE.search(line):
                rule_id = "git-install"
                severity = Severity.HIGH
                score = 70
                finding = "Installs a package directly from a remote URL or VCS source."
            elif not PINNED_RE.search(line):
                rule_id = "unpinned-install"
                score = 40
                finding = "Installs a package without an exact version pin."
            findings.append(
                make_finding(
                    ctx,
                    rule_id,
                    "Runtime dependency installation",
                    severity,
                    score,
                    finding,
                    line,
                    "Move dependencies to requirements.txt or pyproject.toml and pin versions for reproducibility.",
                    tags=["dependency", "supply-chain"],
                )
            )
            continue

        if SHELL_MAGIC_RE.search(line):
            findings.append(
                make_finding(
                    ctx,
                    "bash-cell-magic",
                    "Shell cell magic",
                    Severity.MEDIUM,
                    35,
                    "Runs a whole notebook cell through a system shell.",
                    line,
                    "Replace shell magics with reviewed scripts or Python APIs where possible.",
                    tags=["shell"],
                )
            )
            continue

        if DOWNLOAD_RE.search(line):
            findings.append(
                make_finding(
                    ctx,
                    "curl-wget-download",
                    "Command-line download",
                    Severity.MEDIUM,
                    35,
                    "Downloads content during notebook execution.",
                    line,
                    "Prefer checked-in datasets or verified download steps with hashes.",
                    tags=["shell", "network"],
                )
            )
            continue

        shell_match = SHELL_LINE_RE.search(line)
        if shell_match:
            command = shell_match.group(1)
            score = 15
            severity = Severity.LOW
            if DESTRUCTIVE_RE.search(command):
                score = 75
                severity = Severity.HIGH
            elif READ_ONLY_RE.search(command):
                score = 5
            findings.append(
                make_finding(
                    ctx,
                    "shell-command",
                    "Shell command",
                    severity,
                    score,
                    "Runs an operating system command from a notebook cell.",
                    line,
                    "Review whether the command is necessary and safe in CI or shared notebook environments.",
                    tags=["shell"],
                )
            )
    return findings
