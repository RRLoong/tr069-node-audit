#!/usr/bin/env python3
"""TR-069 节点巡检 CLI 向后兼容薄入口（所有业务逻辑位于 src/tr069_audit/）。"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from tr069_audit.cli import *  # noqa: E402, F401, F403
from tr069_audit.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
