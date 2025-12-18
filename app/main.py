"""Entrypoint for the app package.

This file is runnable as a module or as a script. When executed as a
script (``python app/main.py``) the project root is prepended to
``sys.path`` so package imports like ``from app.frontend import run_ui``
work correctly.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Compute a robust project root (two levels up from this file: repo_root/app/main.py)
project_root = Path(__file__).resolve().parents[1]
# Ensure the project root is on sys.path so `import app` works when running
# this file directly via different invocation styles.
sys.path.insert(0, str(project_root))
# Also change CWD to project root so relative file operations (and streamlit)
# behave as expected when launched from inside the `app` package.
os.chdir(str(project_root))

try:
    from app.frontend import run_ui
except Exception as exc:  # pragma: no cover - surface a clearer error
    raise RuntimeError(f"Failed to import app.frontend (cwd={os.getcwd()}, sys.path[0]={sys.path[0]}): {exc}")


def run() -> None:
    run_ui()


if __name__ == "__main__":  # pragma: no cover
    run()
