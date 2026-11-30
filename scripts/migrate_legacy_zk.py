#!/usr/bin/env python3
"""Thin wrapper delegating to app.migrate_legacy.main()."""
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app.migrate_legacy import main

if __name__ == "__main__":
    raise SystemExit(main())
