# AGENTS.md

本文件为 AI Agent 提供仓库地图、不可突破的安全红线与确定性验证入口（Harness Control Layer）。

## 目录分层

- `SKILL.md`：Skill 交互契约（先回显空白模板、凭据走环境变量、失败即停）。
- `scripts/audit.py`：向后兼容的 CLI 薄入口，不放业务逻辑。
- `scripts/verify.sh`：一键确定性验证门禁（每次代码或配置改动后必须运行）。
- `src/tr069_audit/cli.py`：CLI 参数解析与任务编排入口（亦支持 `python3 -m tr069_audit`）。
- `src/tr069_audit/adapters/`：外部 I/O 适配器（`acs_client.py`、`evidence.py`）。
- `src/tr069_audit/core/`：纯核心引擎（`spec_store.py`、`walker.py`、`rules_engine.py`、`classifier.py`、`report.py`）。
- `rules/`：纯 JSON 业务规则与经确认豁免库（`default.json` 通用规则；`models/<productClass>.json` 为人工确认后的机型规则）。
- `profiles/`：已实测验证的机型只读 SSH 取证 Profile（`default.json` 通用模板；`<productClass>.json` 为机型专属适配）。
- `reports/`：巡检结果默认归档目录（`{SN}-问题节点.html` 与 `{SN}-问题节点.json`，已配置 `.gitignore` 忽略产出报告）。
- `data/`：离线静态资产（`tr-181-2-11-0.json` 预解析规范索引）。
- `references/`：按需阅读的架构与扩展文档（`architecture.md`、`device-adaptation.md`，不放进主提示词）。
- `tests/`：按模块语义命名的零外部依赖自动化测试（`test_spec_and_walker.py`、`test_rules_engine.py`、`test_evidence.py`）。

## 安全红线（必须遵守）

1. **严格只读**：禁止调用 `/mtree/setValues`、重启、恢复出厂或任何修改 CPE 配置的 SSH 命令。
2. **凭据隔离**：ACS 与 CPE 密码只通过 `TR069_ACS_PASSWORD` / `TR069_DEVICE_PASSWORD` 传入，绝不写入命令行参数、报告、JSON、断点文件或对话回复。
3. **未经确认禁止豁免**：`rules/default.json` 严禁包含 `waive: true` 规则；仅在收到人工明确确认并提供原因后，才允许写入 `rules/models/<productClass>.json`。
4. **零第三方依赖**：保持纯 Python 3 标准库实现，避免引入额外 `pip` 依赖。

## 变更验证门禁

每次修改代码或规则后，执行：

```bash
bash scripts/verify.sh
```
