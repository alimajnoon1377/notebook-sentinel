from __future__ import annotations

import ast

from notebook_sentinel.models import RuleContext, Severity
from notebook_sentinel.rules.common import make_finding


SUSPICIOUS_CALLS = {
    "os.system": ("os-system", "OS command execution", Severity.HIGH, 70, "Executes a shell command through os.system."),
    "os.popen": ("os-system", "OS command execution", Severity.HIGH, 65, "Executes a shell command through os.popen."),
    "subprocess.run": ("subprocess-exec", "Subprocess execution", Severity.MEDIUM, 45, "Starts a subprocess from notebook code."),
    "subprocess.Popen": ("subprocess-exec", "Subprocess execution", Severity.MEDIUM, 55, "Starts a subprocess from notebook code."),
    "eval": ("eval-exec", "Dynamic code execution", Severity.HIGH, 70, "Evaluates dynamic Python code."),
    "exec": ("eval-exec", "Dynamic code execution", Severity.HIGH, 75, "Executes dynamic Python code."),
    "compile": ("eval-exec", "Dynamic code compilation", Severity.MEDIUM, 45, "Compiles dynamic Python code."),
    "pickle.loads": ("pickle-loads", "Unsafe deserialization", Severity.HIGH, 70, "Deserializes pickle bytes, which can execute code."),
    "pickle.load": ("pickle-loads", "Unsafe deserialization", Severity.HIGH, 65, "Loads pickle data, which can execute code."),
    "marshal.loads": ("pickle-loads", "Unsafe deserialization", Severity.HIGH, 65, "Deserializes marshal bytes."),
    "importlib.import_module": ("dynamic-import", "Dynamic import", Severity.MEDIUM, 35, "Imports a module dynamically."),
}

DANGEROUS_ARG_HINTS = ("curl", "wget", "bash", "sh", "rm -rf", "chmod +x", "scp", "ssh", "nc ")


def check_python_ast(ctx: RuleContext):
    findings = []
    if ctx.cell.cell_type != "code":
        return findings
    try:
        tree = ast.parse(strip_ipython_lines(ctx.cell.source))
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        call_name = dotted_call_name(node.func)
        if call_name not in SUSPICIOUS_CALLS:
            continue
        rule_id, title, severity, score, message = SUSPICIOUS_CALLS[call_name]
        evidence = ast.get_source_segment(strip_ipython_lines(ctx.cell.source), node) or call_name
        if rule_id == "subprocess-exec" and contains_dangerous_arg(node):
            severity = Severity.HIGH
            score += 25
            message = "Starts a subprocess with shell, download, remote access, or destructive command hints."
        findings.append(
            make_finding(
                ctx,
                rule_id,
                title,
                severity,
                score,
                message,
                evidence,
                "Review the dynamic execution path and replace it with safer, explicit Python APIs where possible.",
                tags=["python", "execution"],
            )
        )
    return findings


def strip_ipython_lines(source: str) -> str:
    lines = []
    for line in source.splitlines():
        stripped = line.lstrip()
        lines.append("# ipython command" if stripped.startswith(("!", "%")) else line)
    return "\n".join(lines)


def dotted_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def contains_dangerous_arg(node: ast.Call) -> bool:
    text = " ".join(extract_strings(node))
    lower = text.lower()
    return any(hint in lower for hint in DANGEROUS_ARG_HINTS)


def extract_strings(node: ast.AST) -> list[str]:
    values: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            values.append(child.value)
    return values
