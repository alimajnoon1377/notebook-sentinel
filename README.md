# Notebook Sentinel

Jupyter notebooks are executable documents.

Before you run a notebook from a colleague, a pull request, Kaggle, GitHub, or an AI-generated workflow, Notebook Sentinel shows what each cell can do.

It detects shell commands, runtime installs, network calls, secret leaks, sensitive file access, suspicious outputs, and risky execution patterns with cell-level explanations and Markdown/JSON/SARIF reports.

> Know what every notebook cell can do before it runs.

## Features

- Static `.ipynb` scanning with `nbformat`; notebooks are never executed.
- Cell-aware findings for source code and stored outputs.
- 20+ MVP detections across shell, Python AST, network, secrets, filesystem, and rich output.
- Risk scoring from 0 to 100 with severity levels.
- Markdown reports for humans, JSON for automation, SARIF for GitHub code scanning.
- YAML config for fail thresholds, allowlisted domains, enabled rules, and sensitive paths.
- GitHub Actions and pre-commit examples.

## Install

From a checkout:

```bash
pip install .
```

For development:

```bash
pip install -e ".[dev]"
```

## Usage

```bash
notebook-sentinel scan notebook.ipynb
notebook-sentinel scan ./notebooks --format markdown
notebook-sentinel scan ./notebooks --format json
notebook-sentinel scan ./notebooks --format sarif --output notebook-sentinel.sarif
notebook-sentinel scan ./notebooks --config notebook-sentinel.yml --fail-on high
```

By default, the CLI exits with code `1` when the configured risk threshold is reached.

## Example Output

```text
Risk: High — 82/100

Cell 3 — Critical — Remote script execution
Rule: pipe-to-shell
Finding: Downloads remote content and pipes it directly into a shell.
Evidence: !curl https://example.com/install.sh | bash
Recommendation: Download the script, verify checksum/signature, review it, then execute from a trusted source.
```

## Rules

Notebook Sentinel currently focuses on Python/IPython notebooks and detects:

- `shell-command`: `!command` usage.
- `bash-cell-magic`: `%%bash`, `%%sh`, or `%%script`.
- `runtime-pip-install`: package installation during notebook execution.
- `unpinned-install`: dependency installation without an exact version pin.
- `git-install`: dependency installation from Git, GitHub, GitLab, Bitbucket, or direct URL.
- `curl-wget-download`: command-line downloads.
- `pipe-to-shell`: `curl`/`wget` piped into `bash` or `sh`.
- `subprocess-exec`: `subprocess.run` or `subprocess.Popen`.
- `os-system`: `os.system` or `os.popen`.
- `eval-exec`: `eval`, `exec`, or dynamic compilation.
- `pickle-loads`: unsafe pickle or marshal deserialization.
- `network-request`: HTTP requests through `requests`, `httpx`, or `urllib`.
- `network-upload`: POST/PUT/PATCH calls with `files`, `data`, or `json`.
- `external-ip`: direct IP endpoints.
- `unknown-external-domain`: domains outside the configured allowlist.
- `token-in-url`: credentials in URL query strings.
- `secret-in-source`: token-like material in cell source.
- `secret-in-output`: token-like material in stored output.
- `private-key`: private key blocks.
- `sensitive-file-read`: reads of `.env`, SSH keys, cloud credentials, kubeconfig, and system credential paths.
- `html-script-output`: script or iframe HTML in stored outputs.
- `hidden-large-output`: unusually large stored output payloads.

## Configuration

Create `notebook-sentinel.yml`:

```yaml
risk:
  fail_on: high
  max_score: 70

allowlist:
  domains:
    - raw.githubusercontent.com
    - pypi.org
    - files.pythonhosted.org
  packages:
    - pandas
    - numpy

rules:
  secret-detection: true
  shell-commands: true
  network-access: true
  filesystem-access: true
  python-ast: true
  output-scanning: true

sensitive_paths:
  - ".env"
  - "~/.ssh/id_rsa"
  - "credentials.json"
  - ".aws/credentials"
```

## GitHub Code Scanning

```yaml
name: Notebook Sentinel

on:
  pull_request:
    paths:
      - "**/*.ipynb"

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - name: Install Notebook Sentinel
        run: pip install notebook-sentinel
      - name: Scan notebooks
        run: notebook-sentinel scan . --format sarif --output notebook-sentinel.sarif
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: notebook-sentinel.sarif
```

## Pre-commit

```yaml
repos:
  - repo: local
    hooks:
      - id: notebook-sentinel
        name: Notebook Sentinel
        entry: notebook-sentinel scan --format markdown
        language: system
        files: \.ipynb$
```

## Scope

Notebook Sentinel is a risk-reduction tool, not a sandbox and not a guarantee of safety. Static analysis cannot prove every dynamic behavior, especially when commands, URLs, and file paths are built at runtime.

Version `0.1` is intentionally Python/IPython-focused. Future versions can add richer language support, baseline mode, PR comments, dependency extraction, and dynamic JupyterLab audit hooks.
