# tr069-node-audit

面向 **Antigravity** 的 TR-069 只读节点巡检 Skill：遍历 ACS 上指定 CPE 的叶子参数，对照内置 Broadband Forum TR-181 2.11 离线规范索引，生成可直接粘贴到飞书的问题节点 HTML 报告，并支持可选的设备侧只读 SSH 联动取证与 AI 精准归因。

- **严格只读**：绝不调用 `/mtree/setValues`、不重启、不恢复出厂、不执行任何修改 CPE 配置的 SSH 命令。
- **零第三方依赖**：纯 Python 3 标准库实现，自带 TR-181 2.11 离线规范索引，无需 `pip install`，支持纯内网实验室环境。
- **零默认豁免**：未经人工明确确认的问题绝不豁免，默认 100% 全量展示。

---

## 一、环境要求

- **Antigravity**（已安装并可正常打开对话）
- **Python 3.10+**（系统自带即可，无需安装第三方包）
- macOS / Linux（如需开启可选的设备侧 SSH 取证，本机需有系统 `ssh` 命令）

---

## 二、安装到 Antigravity 全局配置

拿到本 Skill 压缩包或目录（`tr069-node-audit/`）后，将其注册到 Antigravity 的全局技能目录 `~/.gemini/config/skills/`（任选以下一种方式）：

### 方式 A：直接复制到全局目录（适合拿到压缩包直接使用）

```bash
mkdir -p ~/.gemini/config/skills
cp -R /path/to/tr069-node-audit ~/.gemini/config/skills/tr069-node-audit
```

### 方式 B：创建软链接（适合保留原仓库目录、方便后续更新）

```bash
mkdir -p ~/.gemini/config/skills
ln -s /path/to/tr069-node-audit ~/.gemini/config/skills/tr069-node-audit
```

### 验证安装与生效

1. 运行一键自检，确认本地环境与内置规范正常：
   ```bash
   cd ~/.gemini/config/skills/tr069-node-audit
   bash scripts/verify.sh
   ```
2. **新开一个 Antigravity 对话**（或重载窗口），在输入框输入 `/` 即可看到并触发 `/tr069-node-audit`。

---

## 三、快速上手（在 Antigravity 对话中使用）

1. 在对话中输入 `/tr069-node-audit` 并发送。
2. Antigravity 会先回显一份**空白模板**（此时不会连接任何 ACS，也不会复用历史消息里的地址、账号或 SN）：
   ```text
   ACS地址：
   登录名：
   密码：
   设备SN：
   报告路径：（可选，默认项目目录 reports/{SN}-问题节点.html）
   设备SSH地址：（可选，填写后仅在发现高/中危异常时做只读设备侧取证）
   设备SSH账号：（可选，默认 root）
   设备SSH密码：（可选）
   ```
3. 填齐前四项必填内容后发送（报告路径与设备 SSH 项均可留空；也可在第一条消息里直接写齐四项跳过空白模板）：
   ```text
   ACS地址：http://192.168.x.x:8008
   登录名：admin
   密码：你的ACS密码
   设备SN：你的设备SN
   报告路径：
   设备SSH地址：
   设备SSH账号：
   设备SSH密码：
   ```
4. 等待扫描完成后，Antigravity 会提示两份归档文件的**实际绝对路径**（密码绝不写入报告、JSON、断点文件或对话回复）：
   - `reports/{SN}-问题节点.html`：浏览器打开后点「复制全文」，直接粘贴到飞书文档。
   - `reports/{SN}-问题节点.json`：结构化明细；若填写了设备 SSH 信息，还会附带脱敏后的 `deviceEvidence`，Antigravity 会自动结合两者输出「真 Bug vs 业务预期」二次归因摘要。

---

## 四、报告内容说明

HTML 报告按严重程度从高到低分为三块，每张表均包含「备注（业务影响）」与「建议解决方案」：

1. **无响应**：读取叶子超时（会自动重试一次）或展开子节点失败。
2. **报错**：CWMP Fault，`9002`（内部错误）排在 `9005`（参数名无效）之前，按对象聚合展示。
3. **类型不允许为空**：读到空串但 TR-181 2.11 类型定义不允许为空（时间 → 顺序/速率/定长列表 → 计数器）。

标准允许为空的参数及不在 TR-181 2.11 里的空参数，只出现在报告开头提示里，不占主表。如有人工确认豁免项或开启设备侧只读 SSH 取证，报告文末还会按需附带「已确认豁免的问题节点」与「设备侧运行态取证（只读 SSH）」附表。

---

## 五、进阶用法（命令行 CLI）

所有操作均可在 Skill 目录下通过 `python3 scripts/audit.py` 直接执行：

### 1. 标准离线巡检

```bash
TR069_ACS_PASSWORD='你的ACS密码' python3 scripts/audit.py \
  --acs 'http://192.168.x.x:8008' \
  --username 'admin' \
  --sn '<设备SN>' \
  --offline
```

### 2. 设备掉线或中断后的断点续扫

遍历过程自动保存进度断点，遇到连续无响应会自动探活并在设备离线时熔断保护（防止将离线期正常节点误报为无响应）。设备恢复后加 `--resume` 续扫：

```bash
TR069_ACS_PASSWORD='你的ACS密码' python3 scripts/audit.py \
  --acs 'http://192.168.x.x:8008' \
  --username 'admin' \
  --sn '<设备SN>' \
  --resume
```

### 3. 开启设备侧只读 SSH 取证（可选）

仅在扫出**高/中危**异常时自动只读连入 CPE 采集 WAN 模式、CWMP 进程 PID 与裁剪至 20 行内的脱敏日志：

```bash
TR069_ACS_PASSWORD='你的ACS密码' TR069_DEVICE_PASSWORD='设备SSH密码' \
python3 scripts/audit.py \
  --acs 'http://192.168.x.x:8008' \
  --username 'admin' \
  --sn '<设备SN>' \
  --device-host '<设备IP>' --device-user 'root'
```

1 秒快测某台设备的只读 SSH 取证是否畅通（不遍历 ACS）：

```bash
TR069_DEVICE_PASSWORD='设备SSH密码' python3 scripts/audit.py \
  --evidence-only --model '<产品型号>' --device-host '<设备IP>' --device-user 'root'
```

> 若在新产品上遇到命令执行失败或未识别出 WAN 模式 / CWMP 进程，脚本会自动打印 `ADAPTATION_NEEDED`，Antigravity 会按 [`references/device-adaptation.md`](references/device-adaptation.md) 引导你完成适配并沉淀到 `profiles/<产品型号>.json`，之后同类产品即可自动复用。

### 4. 规则查看与人工确认豁免

```bash
# 查看当前规则与豁免清单（默认 0 豁免）
python3 scripts/audit.py --list-rules --model '<产品型号>'

# 仅在人工明确确认“本期不修”后才登记豁免（必须填写 --reason）
python3 scripts/audit.py --add-waive \
  --model '<产品型号>' --category fault --code 9002 \
  --path 'Device.PPP.Interface.*.Enable' \
  --reason '评审确认本期不修原因' --ticket 'BUG-1024' --expires '2027-01-31'

# 巡检时临时忽略所有豁免、查看 100% 全量原始问题
... --no-waive
```

---

## 六、目录结构

```text
tr069-node-audit/
├── AGENTS.md                       # Agent 仓库地图、安全红线与验证入口
├── README.md                       # 使用者上手文档
├── SKILL.md                        # Antigravity Skill 交互契约与二次归因工作流
├── data/
│   └── tr-181-2-11-0.json          # 预解析 TR-181 2.11 离线规范索引
├── profiles/                       # 已验证的机型只读 SSH 取证 Profile
├── references/
│   ├── architecture.md             # 分层架构与扩展参考
│   └── device-adaptation.md        # 新产品取证适配 SOP
├── reports/                        # 巡检结果默认归档目录（*.html / *.json）
├── rules/
│   └── default.json                # 通用诊断规则库（零默认豁免）
├── scripts/
│   ├── audit.py                    # CLI 入口
│   └── verify.sh                   # 一键确定性验证门禁
├── src/
│   └── tr069_audit/
│       ├── cli.py                  # CLI 参数解析与任务编排
│       ├── adapters/               # 外部 I/O 适配器（ACS / SSH 取证）
│       └── core/                   # 核心引擎（缓存 / 遍历 / 规则 / 分类 / 报告）
└── tests/                          # 零依赖自动化单元测试
```
