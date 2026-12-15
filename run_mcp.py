"""Entrypoint runner for Roshi's TalkingParents MCP server."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from talkingparents_mcp.server import main

if __name__ == "__main__":
    raise SystemExit(main())
