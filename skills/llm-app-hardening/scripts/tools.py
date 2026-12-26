#!/usr/bin/env python3
"""llm-app-hardening tools: entry point for `tools.py doctor`. See lah_tools.py."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lah_tools  # noqa: E402

if __name__ == "__main__":
    sys.exit(lah_tools.main())
