#!/usr/bin/env python3
"""container-hardening tools: entry point for `tools.py doctor` and `tools.py lock`. See ch_tools.py."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ch_tools  # noqa: E402

if __name__ == "__main__":
    sys.exit(ch_tools.main())
