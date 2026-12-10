#!/usr/bin/env python3
"""飞书友好的问题节点 HTML 报告渲染模块。"""

from __future__ import annotations

import html

from tr069_audit.core.classifier import (
    SEVERITY_RANK,
    bucket_order,
    counter_group_meta,
    counter_rank,
    fault_group_meta,
    group_rows,
    noresp_meta,
    violation_meta,
)

STYLE = """
  body { margin: 0; background: #f4f4f5; color: #1f2329; font: 15px/1.6 -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; }
  .bar { position: sticky; top: 0; background: #1f2329; color: #fff; padding: 12px 24px; display: flex; gap: 16px; align-items: center; }
  .bar button { background: #fff; color: #1f2329; border: 0; border-radius: 6px; padding: 8px 14px; font: inherit; cursor: pointer; }
  .bar span { opacity: .85; font-size: 13px; }
  article { max-width: 1280px; margin: 24px auto 64px; background: #fff; padding: 36px 40px 48px; }
  h1 { font-size: 28px; line-height: 1.3; margin: 0 0 12px; }
  h2 { font-size: 22px; margin: 32px 0 8px; }
  h3 { font-size: 17px; margin: 22px 0 8px; }
  p { margin: 8px 0; }
  .muted { color: #646a73; }
  .small { color: #8f959e; font-size: 13px; }
  .stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin: 20px 0; }
  .stat { border: 1px solid #dee0e3; border-radius: 8px; padding: 14px 16px; }
  .stat b { display: block; font-size: 32px; line-height: 1.1; }
  .stat.danger b { color: #d83931; }
  .stat.warn b { color: #de7802; }
  .note { border-left: 4px solid #bbbfc4; background: #f5f6f7; padding: 12px 16px; margin: 16px 0 8px; }
  .note strong { display: block; margin-bottom: 4px; }
  hr { border: 0; border-top: 1px solid #dee0e3; margin: 28px 0; }
  table { width: 100%; border-collapse: collapse; margin: 8px 0 16px; font-size: 13px; }
  th, td { border: 1px solid #dee0e3; padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: #f5f6f7; white-space: nowrap; }
  td:first-child { white-space: nowrap; }
  tr.danger td:first-child { color: #d83931; font-weight: 600; }
  tr.warn td:first-child { color: #de7802; font-weight: 600; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }
"""

COPY_SCRIPT = """
function copyReport() {
  const root = document.getElementById("report");
  const range = document.createRange();
  range.selectNodeContents(root);
  const sel = window.getSelection();
  sel.removeAllRanges();
  sel.addRange(range);
  const ok = document.execCommand("copy");
  sel.removeAllRanges();
  const btn = document.querySelector(".bar button");
  btn.textContent = ok ? "已复制，去飞书文档粘贴" : "复制失败，请手动全选正文";
}
"""


def tr(severity: str, cells: list[str]) -> str:
    klass = {"高": "danger", "中": "warn"}.get(severity, "")
    attr = f' class="{klass}"' if klass else ""
    inner = "".join(f"<td>{cell}</td>" for cell in cells)
    return f"<tr{attr}>{inner}</tr>"


def code(path: str) -> str:
    return f"<code>{html.escape(path)}</code>"


def multiline(text: str) -> str:
    return html.escape(text).replace("\n", "<br>")


def stat(value: str, label: str, tone: str) -> str:
    klass = f"stat {tone}".strip()
    return f'<div class="{klass}"><b>{html.escape(value)}</b>{html.escape(label)}</div>'


def table(headers: list[str], rows: list[str]) -> str:
    head = "".join(f"<th>{html.escape(item)}</th>" for item in headers)
    body = "\n".join(rows) if rows else f'<tr><td colspan="{len(headers)}">无</td></tr>'
    return f"<table><thead><tr>{head}</tr></thead><tbody>\n{body}\n</tbody></table>"


def fault_group_rows(rows: list[dict], rule_engine=None, device_context: dict | None = None) -> list[str]:
    groups = group_rows(rows, lambda row: row["path"].rsplit(".", 1)[0])
    groups.sort(key=lambda row: (SEVERITY_RANK[row["severity"]], row["key"]))
    rendered = []
    for group in groups:
        group_items = group.get("rows") or []
        if len(group_items) == 1 and group_items[0].get("note") and group_items[0].get("solution"):
            note = group_items[0]["note"]
            solution = group_items[0]["solution"]
        else:
            note, solution = fault_group_meta(
                group["code"],
                group["key"],
                group["names"],
                engine=rule_engine,
                context=device_context,
            )
        rendered.append(
            tr(
                group["severity"],
                [
                    group["severity"],
                    code(group["key"]),
                    str(len(group["names"])),
                    html.escape("、".join(group["names"])),
                    multiline(note),
                    multiline(solution),
                ],
            )
        )
    return rendered


def _waived_category_label(cat: str) -> str:
    return {"noresp": "无响应", "fault": "报错", "violation": "类型不允许空值"}.get(cat, cat)


def _render_waived_section(waived: list[dict]) -> list[str]:
    if not waived:
        return []
    rows = []
    for item in waived:
        detail = item.get("code") or item.get("bucket") or item.get("msg") or ""
        ticket = item.get("ticket") or "-"
        expires = item.get("expiresAt") or "长期有效"
        rows.append(
            tr(
                "低",
                [
                    html.escape(_waived_category_label(item.get("category", ""))),
                    code(item.get("path", "")),
                    html.escape(str(detail)),
                    multiline(item.get("waiveReason") or ""),
                    html.escape(f"{ticket} / {expires}"),
                ],
            )
        )
    return [
        "<hr>",
        f"<h2>附：已确认豁免的问题节点（{len(waived)} 个）</h2>",
        '<p class="muted">以下节点已通过机型规则或自定义规则人工确认本期豁免，不计入上方三块告警主表；到达有效期后会自动恢复告警。</p>',
        table(["原分类", "参数", "原类型/错误码", "豁免原因", "工单 / 有效期"], rows),
    ]


def _render_evidence_section(evidence: dict | None) -> list[str]:
    if not evidence:
        return []
    summary = evidence.get("summary") or {}
    wan_mode = summary.get("wanMode") or (evidence.get("context") or {}).get("wanMode") or "unknown"
    wan_ifaces = summary.get("wanInterfaces") or []
    iface_desc = (
        "；".join(
            f"{item.get('name')}（proto={item.get('proto') or '-'}，device={item.get('device') or '-'}）"
            for item in wan_ifaces
        )
        or "未检测到 WAN 接口信息"
    )
    status_map = {"ok": "采集成功", "partial": "部分采集成功", "error": "采集失败（已降级）"}
    status_label = status_map.get(evidence.get("status", ""), evidence.get("status", ""))
    cwmp_procs = summary.get("cwmpProcesses") or []
    proc_desc = (
        "；".join(
            f"PID {p.get('pid') or '-'}: {p.get('command') or ''}" for p in cwmp_procs[:5]
        )
        if cwmp_procs
        else "未检测到 cwmpd/tr069 相关进程"
    )
    profile_id = evidence.get("profileId") or "default"
    profile_state = "已命中专属适配" if evidence.get("profileMatched") else "通用默认模板"
    meta_rows = [
        tr(
            "",
            [
                "取证状态",
                html.escape(
                    f"{status_label}（平台：{evidence.get('platform', '-')}，Profile：{profile_id} [{profile_state}]，主机：{evidence.get('host', '-')}）"
                ),
            ],
        ),
        tr("", ["实测 WAN 模式", code(str(wan_mode))]),
        tr("", ["WAN 接口摘要", html.escape(iface_desc)]),
        tr("" if cwmp_procs else "中", ["CWMP 进程状态", html.escape(proc_desc)]),
    ]
    if summary.get("uptime"):
        meta_rows.append(tr("", ["设备运行时长", html.escape(summary["uptime"])]))
    if evidence.get("errors"):
        meta_rows.append(tr("中", ["采集告警", multiline("\n".join(evidence["errors"]))]))
    if evidence.get("needsAdaptation") and evidence.get("adaptationGuide"):
        meta_rows.append(tr("中", ["新产品适配提示", multiline(evidence["adaptationGuide"])]))

    parts = [
        "<hr>",
        "<h2>附：设备侧运行态取证（只读 SSH）</h2>",
        '<p class="muted">以下信息由巡检脚本通过只读白名单命令自动采集并脱敏，用于辅助核验异常根因（如 WAN 桥接/PPPoE 模式、CWMP 进程存活与运行日志）。</p>',
        table(["取证项", "实测结果"], meta_rows),
    ]

    logs = evidence.get("cwmpLogSnippets") or []
    if logs:
        log_rows = [tr("", [code(line)]) for line in logs[-20:]]
        parts.append(f"<h3>CWMP 相关日志片段（最近 {len(log_rows)} 行，已脱敏）</h3>")
        parts.append(table(["日志内容"], log_rows))
    return parts


def render_html(report: dict, acs: str, rule_engine=None, device_context: dict | None = None) -> str:
    sn = html.escape(report["sn"])
    product = html.escape(report.get("productClass") or "")
    software = html.escape(report.get("software") or "")
    product_bit = f"（{product} / {software}）" if product or software else ""
    source = (
        f"来源：ACS {html.escape(acs)}，设备 {sn}{product_bit}。"
        "对每个叶子做 GetParameterValues。空值对照 Broadband Forum TR-181 Issue 2 Amendment 11。"
    )
    noresp_rows = []
    for row in report["noResponse"]:
        note, solution = noresp_meta(row["path"], engine=rule_engine, context=device_context)
        noresp_rows.append(
            tr(
                row["severity"],
                [
                    row["severity"],
                    code(row["path"]),
                    html.escape(row["msg"]),
                    multiline(row.get("note") or note),
                    multiline(row.get("solution") or solution),
                ],
            )
        )
    fault_9002 = [row for row in report["faults"] if row["code"] == "9002"]
    fault_9005 = [row for row in report["faults"] if row["code"] != "9002"]
    times = [row for row in report["typeViolations"] if row["bucket"] == "datetime"]
    rates = [
        row
        for row in report["typeViolations"]
        if row["bucket"] in ("order", "shaping", "fixed", "limit")
    ]
    counters = [row for row in report["typeViolations"] if row["bucket"] == "counter"]
    rates.sort(
        key=lambda row: (SEVERITY_RANK[row["severity"]], bucket_order(row["bucket"]), row["path"])
    )
    counter_groups = group_rows(counters, lambda row: row["path"].rsplit(".", 1)[0])
    counter_groups.sort(
        key=lambda row: (SEVERITY_RANK[row["severity"]], counter_rank(row["key"]), row["key"])
    )

    time_rows = []
    for row in times:
        note, solution = violation_meta(row, engine=rule_engine, context=device_context)
        time_rows.append(
            tr(
                row["severity"],
                [
                    row["severity"],
                    code(row["path"]),
                    multiline(row.get("note") or note),
                    multiline(row.get("solution") or solution),
                ],
            )
        )

    rate_rows = []
    for row in rates:
        note, solution = violation_meta(row, engine=rule_engine, context=device_context)
        rate_rows.append(
            tr(
                row["severity"],
                [
                    row["severity"],
                    code(row["path"]),
                    html.escape(row["specType"]),
                    html.escape(row["legal"]),
                    multiline(row.get("note") or note),
                    multiline(row.get("solution") or solution),
                ],
            )
        )

    counter_rows = []
    for row in counter_groups:
        note, solution = counter_group_meta(
            row["key"], row["names"], engine=rule_engine, context=device_context
        )
        counter_rows.append(
            tr(
                row["severity"],
                [
                    row["severity"],
                    code(row["key"]),
                    str(len(row["names"])),
                    html.escape("、".join(row["names"])),
                    multiline(note),
                    multiline(solution),
                ],
            )
        )

    waived = report.get("waived") or []
    expired_waive_count = int(report.get("expiredWaiveCount") or 0)
    note_extra_parts = []
    if waived:
        note_extra_parts.append(f"另有 {len(waived)} 个已人工确认本期不修的已知豁免项，已移至文末附表。")
    if expired_waive_count:
        note_extra_parts.append(
            f"注意：有 {expired_waive_count} 个历史豁免规则已过有效期，本次已重新纳入上方告警主表。"
        )
    note_extra = "".join(note_extra_parts)

    parts = [
        "<!DOCTYPE html>",
        '<html lang="zh-CN">',
        "<head>",
        '<meta charset="utf-8">',
        f"<title>{sn} 问题节点</title>",
        "<style>",
        STYLE,
        "</style>",
        "</head>",
        "<body>",
        '<div class="bar">',
        '<button type="button" onclick="copyReport()">复制全文</button>',
        "<span>复制后到飞书文档里粘贴。标题、说明和表格会保留；底色和字号会按飞书样式重排。</span>",
        "</div>",
        '<article id="report">',
        f"<h1>{sn} 问题节点</h1>",
        '<p class="muted">三块按严重程度从高到低排列。无响应是读取超时，ACS 拿不到任何结果。报错是设备返回了 CWMP Fault。类型不允许的空值是读到了空串，但 TR-181 2.11 的类型没有这个取值。</p>',
        f'<p class="small">{source}</p>',
        '<div class="stats">',
        stat(str(len(report["noResponse"])), "1. 无响应", "danger"),
        stat(str(len(report["faults"])), "2. 报错", "warn"),
        stat(str(len(report["typeViolations"])), "3. 类型不允许空值", ""),
        "</div>",
        '<div class="note">',
        "<strong>这次没收进这三块的节点</strong>",
        (
            f"标准允许为空的 {report['allowedEmptyCount']} 个参数，以及不在 TR-181 2.11 里的空参数"
            f"（含挂在 Device.Time 下的 {report['timeMisplacedCount']} 个），不属于「类型不允许空值」。"
            "对象路径以「.」结尾时 ACS 会固定返回「设备无响应」，叶子仍能读取，因此没有把对象算进无响应。"
            + note_extra
        ),
        "</div>",
        "<h2>1. 无响应节点</h2>",
        f'<p class="muted">共 {len(report["noResponse"])} 个。读取叶子超时记为无响应，并会重试一次；展开子节点失败也记在这里。标准管理节点排在测试节点前面。</p>',
        table(["严重程度", "参数", "结果", "备注", "建议解决方案"], noresp_rows),
        "<hr>",
        "<h2>2. 报错节点</h2>",
        f'<p class="muted">共 {len(report["faults"])} 个。9002 是内部错误，排在前面，因为打在 IP、DHCP、PPP 和光口这些仍在使用的对象上。9005 是参数名无效，集中在仍被名字树留着的实例。</p>',
        f"<h3>9002 内部错误，{len(fault_9002)} 个</h3>",
        table(
            ["严重程度", "对象", "个数", "参数", "备注", "建议解决方案"],
            fault_group_rows(fault_9002, rule_engine=rule_engine, device_context=device_context),
        ),
        f"<h3>9005 参数名无效，{len(fault_9005)} 个</h3>",
        table(
            ["严重程度", "对象", "个数", "参数", "备注", "建议解决方案"],
            fault_group_rows(fault_9005, rule_engine=rule_engine, device_context=device_context),
        ),
        "<hr>",
        "<h2>3. 类型不允许空值的节点</h2>",
        f'<p class="muted">共 {len(report["typeViolations"])} 个，都读到了空串。设备常把它们报成 xsd:string，标准类型是 dateTime、数值或定长列表。时间排在最前。计数器放在最后：未计数时的合法值是 0。以太网和桥的计数比 IPsec、GRE、USB 更靠前。</p>',
        f"<h3>时间，{len(times)} 个</h3>",
        '<p class="small">dateTime 的未知时间应写成 0001-01-01T00:00:00Z。</p>',
        table(["严重程度", "参数", "备注", "建议解决方案"], time_rows),
        f"<h3>顺序、速率和定长列表，{len(rates)} 个</h3>",
        table(
            ["严重程度", "参数", "TR-181 2.11 类型", "合法取值", "备注", "建议解决方案"],
            rate_rows,
        ),
        f"<h3>计数器，{len(counters)} 个</h3>",
        '<p class="small">类型是 unsignedLong。每个对象下列出的参数值都是空串，合法值是 0。</p>',
        table(["严重程度", "对象", "个数", "空的参数", "备注", "建议解决方案"], counter_rows),
        *_render_waived_section(waived),
        *_render_evidence_section(report.get("deviceEvidence")),
        "</article>",
        "<script>",
        COPY_SCRIPT,
        "</script>",
        "</body></html>",
    ]
    return "\n".join(parts)
