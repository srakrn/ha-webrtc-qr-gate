"""Run the dry-run scanner worker: ``python -m schimudtaccess.scanner``."""

from __future__ import annotations

import sys

from schimudtaccess.scanner.cli import main

if __name__ == "__main__":
    sys.exit(main())
