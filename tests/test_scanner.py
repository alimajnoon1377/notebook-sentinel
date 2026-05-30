from __future__ import annotations

import json
from pathlib import Path

from notebook_sentinel.reporters.json_reporter import render_json
from notebook_sentinel.reporters.sarif import render_sarif
from notebook_sentinel.scanner import scan_path


ROOT = Path(__file__).resolve().parents[1]


def test_safe_notebook_has_no_findings():
    results = scan_path(ROOT / "examples" / "safe.ipynb")

    assert len(results) == 1
    assert results[0].risk_score == 0
    assert results[0].findings == []


def test_dangerous_notebook_finds_expected_rules():
    results = scan_path(ROOT / "examples" / "dangerous.ipynb")
    findings = results[0].findings
    rule_ids = {finding.rule_id for finding in findings}

    assert results[0].risk_score >= 90
    assert "pipe-to-shell" in rule_ids
    assert "unpinned-install" in rule_ids
    assert "os-system" in rule_ids
    assert "secret-in-source" in rule_ids
    assert "secret-in-output" in rule_ids
    assert "sensitive-file-read" in rule_ids
    assert "network-upload" in rule_ids
    assert "external-ip" in rule_ids
    assert "token-in-url" in rule_ids
    assert "html-script-output" in rule_ids


def test_json_report_is_machine_readable():
    results = scan_path(ROOT / "examples" / "dangerous.ipynb")
    payload = json.loads(render_json(results))

    assert payload[0]["file"].endswith("dangerous.ipynb")
    assert payload[0]["findings"][0]["fingerprint"]


def test_sarif_report_contains_fingerprints():
    results = scan_path(ROOT / "examples" / "dangerous.ipynb")
    payload = json.loads(render_sarif(results))

    sarif_result = payload["runs"][0]["results"][0]
    assert payload["version"] == "2.1.0"
    assert sarif_result["ruleId"]
    assert sarif_result["partialFingerprints"]["notebookSentinelFingerprint"]
