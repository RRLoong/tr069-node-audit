# 架构与扩展参考（References）

本仓库采用 **Agent Skill + Harness Engineering** 分层目录结构：

## 1. 分层职责与依赖方向

```text
scripts/audit.py (向后兼容薄入口)
       │
       ▼
src/tr069_audit/cli.py (CLI 参数与任务编排)
       │
       ▼
src/tr069_audit/core/          <── 读取 ──  data/ (TR-181 离线索引)
  ├── spec_store.py            <── 读取 ──  rules/ (纯 JSON 业务规则库)
  ├── walker.py
  ├── rules_engine.py
  ├── classifier.py
  └── report.py
       │
       ▼ (仅通过稳定接口调用外部 I/O)
src/tr069_audit/adapters/      <── 读取 ──  profiles/ (机型只读取证 Profile)
  ├── acs_client.py            (ACS HTTP 只读会话与探活)
  └── evidence.py              (CPE 只读 SSH 取证插件)
```

依赖约束：`core/` 不直接硬编码平台命令，`adapters/` 不直接拼接 HTML 报告；CLI 参数解析集中在 `src/tr069_audit/cli.py`，`scripts/audit.py` 仅保留薄入口转发。

## 2. 扩展新固件平台的只读取证 Provider

当需要支持非 OpenWrt 固件（例如 Broadcom / Realtek 私有 CLI）时：

1. 在 `src/tr069_audit/adapters/evidence.py` 中继承 `EvidenceProvider` 实现 `collect(self, anomalies=None) -> dict`；
2. 返回结构保持包含 `context: {"wanMode": ...}`、`summary`、`cwmpLogSnippets`；
3. 调用 `register_provider("<platform_name>", YourProvider)` 注册，即可通过 `--device-platform <platform_name>` 启用；
4. 在 `tests/test_evidence.py` 中补充对应 Mock 单测并执行 `bash scripts/verify.sh`。

## 3. 规则与已知豁免管理

- 通用经验维护在 `rules/default.json`（禁止写入 `waive: true`）。
- 仅在问题经人工确认“本期不修”后，通过 `scripts/audit.py --add-waive` 或 `--waive-from-report` 写入 `rules/models/<productClass>.json`，并填写 `--reason` 与建议的 `--expires`。
- 巡检时随时可通过 `--no-waive` 忽略全部豁免，输出 100% 全量原始问题。
