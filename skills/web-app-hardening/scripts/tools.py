#!/usr/bin/env python3
"""web-app-hardening tools: entry point for `tools.py doctor`. See wah_tools.py."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import wah_tools  # noqa: E402

if __name__ == "__main__":
    sys.exit(wah_tools.main())
