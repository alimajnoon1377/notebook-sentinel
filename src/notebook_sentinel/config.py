from __future__ import annotations

from pathlib import Path
from typing import Any

try:
    import yaml
except ModuleNotFoundError:  # pragma: no cover - exercised in minimal environments
    yaml = None


DEFAULT_CONFIG: dict[str, Any] = {
    "risk": {
        "fail_on": "high",
        "max_score": 70,
    },
    "allowlist": {
        "domains": [
            "raw.githubusercontent.com",
            "pypi.org",
            "files.pythonhosted.org",
        ],
        "packages": [
            "numpy",
            "pandas",
            "matplotlib",
            "scikit-learn",
            "scipy",
        ],
    },
    "rules": {
        "shell-commands": True,
        "secret-detection": True,
        "network-access": True,
        "filesystem-access": True,
        "python-ast": True,
        "output-scanning": True,
    },
    "sensitive_paths": [
        ".env",
        "~/.ssh/id_rsa",
        "~/.ssh/id_dsa",
        ".aws/credentials",
        "credentials.json",
        "kubeconfig",
        ".netrc",
        "/etc/passwd",
        "/etc/shadow",
        ".pem",
        ".key",
    ],
}


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    config = dict(DEFAULT_CONFIG)
    if not path:
        return config

    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    with config_path.open("r", encoding="utf-8") as handle:
        if yaml:
            loaded = yaml.safe_load(handle) or {}
        else:
            loaded = parse_simple_yaml(handle.read())
    if not isinstance(loaded, dict):
        raise ValueError("Config file must contain a YAML mapping.")
    return deep_merge(config, loaded)


def is_rule_enabled(config: dict[str, Any], key: str) -> bool:
    return bool(config.get("rules", {}).get(key, True))


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse the small YAML subset used by Notebook Sentinel config files.

    This keeps the CLI usable in minimal environments. Full YAML support is
    available when PyYAML is installed.
    """
    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]

    lines = text.splitlines()
    for line_index, raw_line in enumerate(lines):
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        line = raw_line.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if line.startswith("- "):
            if not isinstance(parent, list):
                raise ValueError("Simple YAML parser found a list item outside a list.")
            parent.append(parse_scalar(line[2:].strip()))
            continue

        key, _, value = line.partition(":")
        if not key or not _:
            raise ValueError(f"Unsupported YAML line: {raw_line}")
        key = key.strip()
        value = value.strip()
        if value:
            parent[key] = parse_scalar(value)
            continue

        next_container: Any = [] if next_nonempty_is_list(lines, line_index, indent) else {}
        parent[key] = next_container
        stack.append((indent, next_container))

    return root


def next_nonempty_is_list(lines: list[str], index: int, current_indent: int) -> bool:
    for line in lines[index + 1 :]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        return indent > current_indent and line.strip().startswith("- ")
    return False


def parse_scalar(value: str) -> Any:
    value = value.strip().strip('"').strip("'")
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    try:
        return int(value)
    except ValueError:
        return value
