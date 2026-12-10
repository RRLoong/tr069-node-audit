---
name: tr069-node-audit
description: >-
  Read-only TR-069 parameter walk against a lab ACS and an HTML issue report
  that pastes into Feishu. Use when the user invokes tr069-node-audit, asks to
  轮询 TR069 节点, TR069 节点巡检, or wants the 问题节点 HTML report.
disable-model-invocation: true
---

# TR069 节点巡检

只读遍历 ACS 上某台 CPE 的 `Device.` 叶子参数，生成与桌面报告相同版式的 HTML（三块：无响应、报错、类型不允许的空值），供飞书文档粘贴。

脚本在本 skill 目录的 `scripts/audit.py`。分类和严重程度以脚本为准，不要在对话里重写遍历或改分类。

## 先回显空白模板，再等用户填写

分两步，不能并成一步。

**第一步。** 用户用 `/tr069-node-audit` 引用本 skill，这一条消息里没有同时写上填好的四项时：整条回复只能是下面的空白模板，然后停止。不要登录，不要运行脚本，不要解释。不要从本对话更早的消息、记忆、画布或已有报告里取 ACS 地址、登录名、密码、设备 SN。

```
ACS地址：
登录名：
密码：
设备SN：
报告路径：（可选，默认 reports/{SN}-问题节点.html）
设备SSH地址：（可选，填写后仅在发现高/中危异常时做只读设备侧取证）
设备SSH账号：（可选，默认 root）
设备SSH密码：（可选）
```

**第二步。** 用户下一条消息按这个模板填齐「ACS地址、登录名、密码、设备SN」之后，才执行下面的「执行」一节。报告路径和设备 SSH 项都可以空着。

同一条消息里已经写齐这四项时，跳过空白模板，直接执行。报告、JSON、对话回复里都不写任何密码。

## 执行

密码只通过环境变量传入，不要写进命令行参数：

```bash
TR069_ACS_PASSWORD='（用户填写的密码）' python3 scripts/audit.py \
  --acs '（ACS地址）' \
  --username '（登录名）' \
  --sn '（设备SN）'
```

- 需要指定报告路径时加 `--output '路径.html'`。脚本在 macOS 上会自己打开 HTML。
- 用户同时填写了「设备SSH地址」时，通过环境变量 `TR069_DEVICE_PASSWORD` 传入设备密码并追加 `--device-host '设备SSH地址' --device-user '账号'`（仅当存在高/中危异常时才触发只读 SSH 探针）。

只做登录、展开节点、读取叶子值与只读设备取证。不要调用设置值、重启、恢复出厂，也不要请求 `/mtree/setValues` 或执行任何修改 CPE 配置的 SSH 命令。

对象路径（以 `.` 结尾）不要单独 GetParameterValues。这台 ACS 上会固定约 5 秒返回「设备无响应」，叶子仍然能读。

## 失败即停

脚本非 0 退出时，把原因告诉用户并停止，不要换一套读法重试整棵树：

- 登录失败
- 动态设备列表里没有这台 SN
- TR-181 2.11 报告页面下载失败

## 报告

默认归档到本项目 `reports/{SN}-问题节点.html`，旁边一份 `reports/{SN}-问题节点.json`（核对用，无密码）。任务执行完成后，必须在回复中明确提示使用者这两份结果文件的**实际绝对路径**。

三块按严重程度从高到低，每张问题表均包含「备注」（业务影响与风险评估）和「建议解决方案」（标准合规修复方案）两列：

1. 无响应。标准管理节点高于普通叶子，测试节点 `tets_dynamic_node` 最低。
2. 报错。9002 在 9005 前。IP、DHCP、PPP 的 9002 高于光口。Host 的 9005 高于进程实例。
3. 类型不允许的空值。`Device.Time.CurrentLocalTime` 高于其他空 dateTime。以太网和桥的计数器高于 IPsec、GRE、USB。

标准允许为空的参数，以及不在 TR-181 2.11 里的空参数，只出现在报告开头的提示里，不单开第四块。

## 设备侧取证后的 AI 二次精准归因（步骤 3.2）

当脚本产出 `{SN}-问题节点.json` 且其中包含 `deviceEvidence` 字段时，在汇报报告路径后，AI 读取该 JSON 并输出一段精炼的**「真 Bug vs 业务预期」归因摘要**：

1. **只针对高/中危问题节点**结合 `deviceEvidence` 中的实测 `wanMode`、`cwmpProcesses`（进程存活与 PID）及脱敏后的 `cwmpLogSnippets` 做交叉定性：
   - 例如实测 `wanMode == "bridge"` 时，`Device.PPP.Interface.*.Enable` 报 `9002` 可定性为桥接模式下预期无 PPP 进程（低业务影响，仅影响父节点批量查询）；
   - 若实测 `wanMode == "pppoe"` 仍报 `9002`，则明确标红升级为**真实高危 Bug**，并摘录对应的 `cwmpLogSnippets` 报错行供直接提单；
   - 若 `cwmpProcesses` 为空，提示设备侧 CWMP 守护进程异常退出或未运行。
2. **严禁越权改动**：不得在对话中改写脚本既有分类，不得擅自将任何未经用户明确确认的问题设为豁免；如用户明确确认某项本期不修并给出原因，才引导使用 `--add-waive` 登记。
3. **新产品取证阻塞时的协助适配**：
   - 若 `deviceEvidence.profileMatched` 为 `true`（如已适配的 `EVO1111XP`），直接进行上述归因步骤，无需重复探索命令。
   - 若 `deviceEvidence.needsAdaptation` 为 `true`（说明当前产品尚未适配或部分只读命令失败/未识别出 WAN 模式或 CWMP 进程），**必须主动向用户提示阻塞点**（列出 `productClass`、`blockedCommands` 和缺失信号），并按 `references/device-adaptation.md` 列出清晰的适配步骤，协助用户在设备后台核实进程/WAN/日志只读命令后，生成 `profiles/<productClass>.json` 并执行 `bash scripts/verify.sh` 完成沉淀。
