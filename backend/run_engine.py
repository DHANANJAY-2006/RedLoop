"""Standalone entrypoint for RedLoop's bundled security & search engine."""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Ensure bundled backend modules resolve cleanly inside PyInstaller
if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    bundle_dir = Path(sys._MEIPASS)
    if str(bundle_dir) not in sys.path:
        sys.path.insert(0, str(bundle_dir))
else:
    here = Path(__file__).resolve().parent
    if str(here) not in sys.path:
        sys.path.insert(0, str(here))

import uvicorn
from main import app


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
