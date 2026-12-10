"""TR-069 节点巡检核心包（Harness 分层架构：adapters / core）。"""

from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_ROOT.parent.parent
DATA_DIR = REPO_ROOT / "data"
RULES_DIR = REPO_ROOT / "rules"
PROFILES_DIR = REPO_ROOT / "profiles"
REPORTS_DIR = REPO_ROOT / "reports"
