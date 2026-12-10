# 新产品设备侧只读取证适配指南（SOP）

当在未适配的新产品（`productClass`）上启用设备侧 SSH 取证时，若命令执行失败、输出格式不同或未识别出 WAN 模式 / CWMP 进程，脚本会在日志中打印 `ADAPTATION_NEEDED`，并在 `{SN}-问题节点.json` 中置 `deviceEvidence.needsAdaptation = true`。

此时按以下 **4 步标准化流程** 完成适配；适配完成后，以后再测同型号或同系列产品将**自动命中 Profile，无需重复适配**。

---

## 步骤 1：定位阻塞点

检查 `deviceEvidence` 中的以下字段：
- `productClass`：ACS 返回的产品型号（如 `EVO1111XP`）；
- `blockedCommands`：在目标设备上执行失败（非 0 退出码或超时）的只读命令；
- `summary.wanMode` / `summary.cwmpProcesses` / `cwmpLogSnippets`：哪些关键信号为空或为 `unknown`。

## 步骤 2：在目标设备后台做只读探测

请使用者在目标设备 SSH 后台执行（或由 AI 通过只读命令探测）以下 3 类只读信息（注意脱敏密码）：

1. **进程查看命令与 TR-069 客户端进程名**：
   - OpenWrt/BusyBox：`ps w | grep -iE 'cwmp|tr069|acs|usp'`
   - 若 `ps w` 不可用：尝试 `ps` / `ps -ef` / `ls /proc`
   - 目标：确认有效进程查询命令及真实的 TR-069 进程关键字（例如 `EVO1111XP` 是 `tr06cwmpd`）。
2. **WAN 桥接 / 路由配置查询命令**：
   - OpenWrt：`uci show network | grep -iE 'wan|proto|bridge'` 与 `ubus call network.interface dump`
   - 其他厂商固件（如 Broadcom / Realtek 私有 CLI）：确认只读查询 WAN 状态的命令及输出样例。
3. **CWMP 运行日志位置与前缀**：
   - OpenWrt：`logread | grep -iE 'cwmp|tr069|9002|9005' | tail -n 10`
   - 若日志写在独立文件：确认路径（如 `/var/log/cwmpd.log` 或 `/tmp/cwmp.log`）及日志标签（例如 `EVO1111XP` 是 `TR06CWMP:`）。

## 步骤 3：沉淀为纯 JSON 产品 Profile

在 `profiles/` 下新建 `<productClass>.json`（可复制 `profiles/EVO1111XP.json` 作为模板）：

```json
{
  "schemaVersion": 1,
  "profileId": "<产品型号>",
  "platform": "openwrt",
  "matchModels": ["<产品型号>", "<同系列前缀*>"],
  "description": "该产品已实测验证的只读取证配置",
  "commands": {
    "uciNetwork": "<实测有效的 WAN 配置只读命令>",
    "ubusInterface": "<实测有效的接口运行态只读命令>",
    "cwmpLog": "<实测有效的 CWMP 日志只读命令>",
    "release": "cat /etc/openwrt_release 2>/dev/null || uname -a",
    "uptime": "uptime",
    "processList": "<实测有效的进程只读命令>"
  },
  "procRegex": "(<实际进程名关键字>)",
  "logRegex": "(<实际日志标签>|cwmp|tr069|9002|9005|fault)"
}
```

*(若目标产品不是 OpenWrt、需要全新的输出解析器，则在 `src/tr069_audit/adapters/evidence.py` 中继承 `EvidenceProvider` 实现新平台子类并调用 `register_provider()` 注册，同时在 Profile 中填写对应 `platform`。)*

## 步骤 4：补充回归测试并验证

1. 将脱敏后的真机输出样例加入 `tests/test_evidence.py` 作为回归单测；
2. 运行一键验证门禁：
   ```bash
   bash scripts/verify.sh
   ```
3. 使用 `--evidence-only` 1 秒实机快测确认 `profileMatched: true` 且 `needsAdaptation: false`：
   ```bash
   TR069_DEVICE_PASSWORD='设备密码' python3 scripts/audit.py \
     --evidence-only --model '<产品型号>' --device-host '<设备IP>' --device-user 'root'
   ```
