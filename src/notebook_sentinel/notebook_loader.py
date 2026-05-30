from __future__ import annotations

from pathlib import Path
import json
from typing import Any

try:
    import nbformat
except ModuleNotFoundError:  # pragma: no cover - exercised in minimal environments
    nbformat = None

from notebook_sentinel.models import NotebookCell


def discover_notebooks(path: str | Path) -> list[Path]:
    target = Path(path)
    if target.is_file():
        return [target] if target.suffix == ".ipynb" else []
    return sorted(p for p in target.rglob("*.ipynb") if ".ipynb_checkpoints" not in p.parts)


def load_cells(path: str | Path) -> list[NotebookCell]:
    notebook = read_notebook(path)
    raw_cells = notebook.cells if hasattr(notebook, "cells") else notebook.get("cells", [])
    cells: list[NotebookCell] = []
    for index, cell in enumerate(raw_cells, start=1):
        outputs_text = ""
        if cell.get("cell_type") == "code":
            outputs_text = outputs_to_text(cell.get("outputs", []))
        cells.append(
            NotebookCell(
                index=index,
                cell_type=cell.get("cell_type", "unknown"),
                source=source_to_text(cell.get("source", "")),
                outputs_text=outputs_text,
            )
        )
    return cells


def read_notebook(path: str | Path) -> Any:
    notebook_path = Path(path)
    if nbformat:
        return nbformat.read(notebook_path, as_version=4)
    with notebook_path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def source_to_text(source: str | list[str]) -> str:
    if isinstance(source, list):
        return "".join(source)
    return source or ""


def outputs_to_text(outputs: list[dict[str, Any]]) -> str:
    chunks: list[str] = []
    for output in outputs:
        output_type = output.get("output_type")
        if output_type == "stream":
            chunks.append(source_to_text(output.get("text", "")))
        elif output_type in {"display_data", "execute_result"}:
            data = output.get("data", {})
            for value in data.values():
                chunks.append(source_to_text(value) if isinstance(value, (str, list)) else str(value))
        elif output_type == "error":
            chunks.append(source_to_text(output.get("traceback", [])))
            chunks.append(source_to_text(output.get("ename", "")))
            chunks.append(source_to_text(output.get("evalue", "")))
    return "\n".join(chunk for chunk in chunks if chunk)
