# Examples

This folder contains tiny notebooks that demonstrate Notebook Sentinel behavior:

- `safe.ipynb`: a low-risk notebook.
- `dangerous.ipynb`: runtime install, remote script execution, sensitive file access, network upload, and suspicious output.

Try:

```bash
notebook-sentinel scan examples --format markdown
notebook-sentinel scan examples --format json
notebook-sentinel scan examples --format sarif --output notebook-sentinel.sarif
```
