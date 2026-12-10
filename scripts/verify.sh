#!/usr/bin/env bash
# Harness 确定性验证门禁：单元测试 + 内置自检 + 零默认豁免核验 + Profile 完整性校验
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/4] 运行全量单元测试 (tests/)"
python3 -m unittest discover -s tests -p "test_*.py" -v

echo "==> [2/4] 运行 CLI 内置自检 (--self-check)"
python3 scripts/audit.py --self-check

echo "==> [3/4] 校验 rules/default.json 零默认豁免约束"
python3 -c '
import json
data = json.load(open("rules/default.json", encoding="utf-8"))
rules = data.get("rules", [])
waives = [r.get("id") for r in rules if (r.get("action") or {}).get("waive")]
assert not waives, f"rules/default.json 禁止包含默认豁免：{waives}"
print(f"default.json ok: {len(rules)} rules, 0 default waivers")
'

echo "==> [4/4] 校验 profiles/*.json 格式与必填字段"
python3 -c '
import json
from pathlib import Path
files = sorted(Path("profiles").glob("*.json"))
assert files, "profiles/ 下至少应包含 default.json"
for fp in files:
    data = json.load(open(fp, encoding="utf-8"))
    assert data.get("profileId"), f"{fp} 缺少 profileId"
    assert isinstance(data.get("commands"), dict) and data["commands"], f"{fp} 缺少 commands"
print(f"profiles ok: {[f.name for f in files]}")
'

echo "==> Harness verify PASSED"
