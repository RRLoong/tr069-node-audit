#!/usr/bin/env python3
"""只读 TR-069 叶子节点巡检 CLI 入口。

密码只通过环境变量 TR069_ACS_PASSWORD 传入，绝不打印或写入报告与断点文件。
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from tr069_audit import REPORTS_DIR
from tr069_audit.adapters.acs_client import AcsError, Session, extract_json_array, sn_in_text
from tr069_audit.adapters.evidence import (  # noqa: E402
    PROVIDER_REGISTRY,
    EvidenceProvider,
    OpenWrtSshProvider,
    SshConfig,
    create_provider,
    infer_openwrt_wan_mode,
    redact_sensitive_text,
    register_provider,
)
from tr069_audit.core.classifier import (  # noqa: E402
    NUMERIC_SOAP,
    SECRET_NAME,
    SEVERITY_RANK,
    allows_empty_text,
    bucket_order,
    build_report,
    classify_empty,
    counter_group_meta,
    counter_rank,
    empty_bucket,
    fault_group_meta,
    fault_severity,
    fixed_legal,
    fixed_len,
    group_rows,
    has_instance,
    is_empty,
    is_secret,
    is_time_misplaced,
    is_typed,
    is_vendor,
    model_path,
    noresp_meta,
    noresp_note,
    noresp_severity,
    public_report,
    range_min,
    scalar_numeric,
    soap_name,
    text_min,
    violation_meta,
)
from tr069_audit.core.report import render_html  # noqa: E402
from tr069_audit.core.rules_engine import (  # noqa: E402
    DEFAULT_RULES_PATH,
    MODELS_RULES_DIR,
    RuleEngine,
    add_waive_rule,
    list_rules_summary,
    waive_from_report,
)
from tr069_audit.core.spec_store import (  # noqa: E402
    BUNDLED_SPEC_PATH,
    TR181_CACHE,
    TR181_URL,
    USER_SPEC_CACHE,
    ModelParser,
    download_model,
    export_spec_json,
    load_model,
    load_spec,
)
from tr069_audit.core.walker import (  # noqa: E402
    WalkAborted,
    WalkConfig,
    default_checkpoint_prefix,
    walk,
)


def default_output(sn: str) -> Path:
    return REPORTS_DIR / f"{sn}-问题节点.html"


def find_high_medium_anomaly_paths(
    no_response: list[dict],
    faults: list[dict],
    values: list[dict],
    spec: dict,
) -> list[str]:
    """筛出高/中危异常节点路径，用于决定是否触发设备侧取证并精准匹配日志。"""
    paths: list[str] = []
    for row in no_response:
        if row.get("severity") in ("高", "中"):
            paths.append(row["path"])
    for row in faults:
        if row.get("severity") in ("高", "中"):
            paths.append(row["path"])
    for item in values:
        if not (is_typed(item.get("type")) and is_empty(item.get("value"))):
            continue
        found = classify_empty(item["path"], item["type"], spec)
        if found and found.get("severity") in ("高", "中"):
            paths.append(found["path"])
    return paths


def collect_device_evidence(
    args: argparse.Namespace,
    anomalies: dict | None = None,
    product_class: str = "",
) -> dict | None:
    """当显式指定 --device-host 时，按机型 Profile 通过只读 SSH 采集设备侧运行态证据。"""
    if not args.device_host:
        return None
    ssh_cfg = SshConfig(
        host=args.device_host.strip(),
        port=args.device_port,
        username=args.device_user,
        password=os.environ.get("TR069_DEVICE_PASSWORD") or "",
        identity_file=args.device_key or "",
        cwmp_log_path=args.cwmp_log or "",
    )
    resolved_model = (product_class or getattr(args, "model", "") or "").strip()
    try:
        provider = create_provider(
            args.device_platform, ssh_cfg, product_class=resolved_model
        )
        evidence = provider.collect(anomalies=anomalies)
        print(
            f"EVIDENCE platform={evidence['platform']} profile={evidence.get('profileId')} "
            f"matched={evidence.get('profileMatched')} status={evidence['status']} "
            f"wanMode={evidence['context'].get('wanMode')} logs={len(evidence.get('cwmpLogSnippets') or [])}",
            flush=True,
        )
        if evidence.get("needsAdaptation"):
            print(
                f"ADAPTATION_NEEDED model={resolved_model or 'unknown'} "
                f"blocked={evidence.get('blockedCommands') or []}",
                file=sys.stderr,
                flush=True,
            )
            if evidence.get("adaptationGuide"):
                print(evidence["adaptationGuide"], file=sys.stderr, flush=True)
        return evidence
    except Exception as exc:
        print(f"WARN 设备侧取证失败（已降级，不影响主报告）：{exc}", file=sys.stderr, flush=True)
        return {
            "enabled": True,
            "platform": args.device_platform,
            "productClass": resolved_model,
            "profileId": "none",
            "profileMatched": False,
            "host": ssh_cfg.host,
            "port": ssh_cfg.port,
            "status": "error",
            "errors": [str(exc)],
            "needsAdaptation": True,
            "blockedCommands": [],
            "adaptationGuide": f"设备侧取证异常：{exc}。请参考 references/device-adaptation.md 核查 SSH 连通与平台命令适配。",
            "context": {"wanMode": "unknown", "cwmpAlive": False},
            "summary": {"wanMode": "unknown", "wanInterfaces": [], "cwmpProcesses": []},
            "cwmpLogSnippets": [],
            "uciNetworkSnippet": [],
        }


def run(args: argparse.Namespace) -> int:
    password = os.environ.get("TR069_ACS_PASSWORD") or ""
    if not password:
        print("缺少环境变量 TR069_ACS_PASSWORD", file=sys.stderr)
        return 2
    acs = args.acs.strip().rstrip("/")
    if not acs.startswith(("http://", "https://")):
        acs = f"http://{acs}"
    output = Path(args.output) if args.output else default_output(args.sn)

    session = Session(acs, args.username, password)
    session.login()
    cpe = session.find_cpe(args.sn)
    print(
        f"CPE id={cpe['id']} root={cpe['modelRoot']} model={cpe.get('productClass') or '-'} status={cpe['status']}",
        flush=True,
    )

    spec, spec_source = load_spec(
        cache_path=args.model_cache,
        refresh=args.refresh_model,
        offline=args.offline,
    )
    print(f"model params={len(spec)} source={spec_source}", flush=True)

    rule_engine = RuleEngine.load(
        product_class=cpe.get("productClass") or "",
        extra_rules_paths=args.rules or [],
        allow_waive=not args.no_waive,
    )
    print(
        f"rules loaded={len(rule_engine.rules)} sources={len(rule_engine.loaded_sources)} allow_waive={rule_engine.allow_waive}",
        flush=True,
    )

    checkpoint_prefix = (
        Path(args.checkpoint)
        if args.checkpoint
        else default_checkpoint_prefix(cpe["sn"], cpe["id"])
    )
    walk_cfg = WalkConfig(
        interval_ms=args.interval_ms,
        consecutive_fail_limit=args.fail_limit,
        max_offline_wait=args.max_offline_wait,
        checkpoint_prefix=checkpoint_prefix,
        resume=args.resume,
        force_resume=args.force_resume,
        keep_checkpoint=args.keep_checkpoint,
    )

    started = time.time()
    try:
        leaves, values, no_response, faults = walk(session, cpe, config=walk_cfg)
    except WalkAborted as exc:
        print(f"ABORTED {exc.reason}", file=sys.stderr)
        if exc.checkpoint_prefix:
            print(
                f"进度已保存（{exc.completed}/{exc.total}）。续扫命令可添加："
                f"--resume --checkpoint '{exc.checkpoint_prefix}'",
                file=sys.stderr,
            )
        return 3

    device_evidence = None
    if args.device_host:
        hm_paths = find_high_medium_anomaly_paths(no_response, faults, values, spec)
        if hm_paths:
            device_evidence = collect_device_evidence(
                args,
                anomalies={"highMediumPaths": hm_paths},
                product_class=cpe.get("productClass") or "",
            )
        else:
            print("EVIDENCE skipped (no high/medium anomalies)", flush=True)
    device_context = (device_evidence or {}).get("context") if device_evidence else None

    report = build_report(
        cpe,
        leaves,
        values,
        no_response,
        faults,
        spec,
        time.time() - started,
        spec_source=spec_source,
        rule_engine=rule_engine,
        device_context=device_context,
        device_evidence=device_evidence,
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        render_html(report, acs, rule_engine=rule_engine, device_context=device_context),
        encoding="utf-8",
    )
    json_path = output.with_suffix(".json")
    json_path.write_text(
        json.dumps(public_report(report, acs), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    output_abs = output.resolve()
    json_abs = json_path.resolve()
    print(f"HTML {output_abs}", flush=True)
    print(f"JSON {json_abs}", flush=True)
    print(
        f"noresp={len(report['noResponse'])} fault={len(report['faults'])} "
        f"type={len(report['typeViolations'])} waived={len(report['waived'])}",
        flush=True,
    )
    print("巡检完成，结果已归档至：", flush=True)
    print(f"  HTML 报告：{output_abs}", flush=True)
    print(f"  JSON 数据：{json_abs}", flush=True)
    if sys.platform == "darwin" and not args.no_open:
        subprocess.run(["open", str(output)], check=False)
    return 0


def run_rule_management(args: argparse.Namespace) -> int | None:
    """处理 --add-waive / --waive-from-report / --list-rules 等离线规则管理子功能。"""
    if args.add_waive:
        target, rule = add_waive_rule(
            model=args.model or "",
            category=args.category or "",
            path_glob=args.path or "",
            reason=args.reason or "",
            fault_code=args.code or "",
            bucket=args.bucket or "",
            ticket=args.ticket or "",
            expires_at=args.expires or "",
            confirmed_by=args.confirmed_by or "",
        )
        print(f"已写入确认豁免规则 {rule['id']} -> {target}")
        return 0

    if args.waive_from_report:
        target, count = waive_from_report(
            report_path=args.waive_from_report,
            reason=args.reason or "",
            model=args.model or "",
            category=args.category or "",
            fault_code=args.code or "",
            bucket=args.bucket or "",
            ticket=args.ticket or "",
            expires_at=args.expires or "",
            confirmed_by=args.confirmed_by or "",
        )
        print(f"已从报告批量写入 {count} 条确认豁免规则 -> {target}")
        return 0

    if args.list_rules:
        items = list_rules_summary(
            product_class=args.model or "",
            extra_rules_paths=args.rules or [],
        )
        waive_items = [i for i in items if i["waive"]]
        print(f"已加载规则总数：{len(items)}（其中已登记豁免：{len(waive_items)}）")
        for item in waive_items:
            status = "已过期" if item["expired"] else "生效中"
            exp = item["expiresAt"] or "长期"
            ticket = item["ticket"] or "-"
            print(
                f"  [{status}] {item['id']} match={item['match']} "
                f"reason={item['waiveReason']} ticket={ticket} expires={exp}"
            )
        return 0

    return None


def self_check() -> int:
    spec = {
        "Device.Time.CurrentLocalTime": {
            "type": "dateTime",
            "description": "The current date and time in the CPE's local time zone.",
        },
        "Device.GatewayInfo.SerialNumber": {
            "type": "string(:64)",
            "description": "An empty string indicates that there is no associated Internet Gateway Device.",
        },
        "Device.Ethernet.Link.Stats.BytesReceived": {
            "type": "unsignedLong",
            "description": "The total number of bytes received.",
        },
        "Device.WiFi.AccessPoint.Security.KeyPassphrase": {
            "type": "string(:63)",
            "description": "When read, this parameter returns an empty string.",
        },
        "Device.Bridging.Filter.Order": {
            "type": "unsignedInt(1:)",
            "description": "Position of the Filter entry.",
        },
        "Device.QoS.Queue.ShapingRate": {
            "type": "int(-1:)",
            "description": "A value of -1 indicates no shaping.",
        },
        "Device.Bridging.Bridge.Port.PriorityRegeneration": {
            "type": "unsignedInt(0:7)[8:8]",
            "description": "Comma-separated list (8 items).",
        },
        "Device.IPsec.Filter.DestMACFromClientIDFilter": {
            "type": "hexBinary(:65535)",
            "description": "Filter value.",
        },
        "Device.IPsec.Profile.ChildSATrafficLimit": {
            "type": "unsignedLong",
            "description": "Traffic limit.",
        },
    }
    current = classify_empty("Device.Time.CurrentLocalTime", "xsd:dateTime", spec)
    assert current and current["severity"] == "高" and current["bucket"] == "datetime"
    assert classify_empty("Device.GatewayInfo.SerialNumber", "xsd:string", spec) is None
    assert empty_bucket("Device.GatewayInfo.SerialNumber", "xsd:string", spec) == "allowed"
    assert classify_empty("Device.WiFi.AccessPoint.1.Security.KeyPassphrase", "xsd:string", spec) is None
    counter = classify_empty("Device.Ethernet.Link.1.Stats.BytesReceived", "xsd:unsignedLong", spec)
    assert counter and counter["bucket"] == "counter" and counter["severity"] == "中"
    order = classify_empty("Device.Bridging.Filter.Order", "xsd:string", spec)
    assert order and order["severity"] == "高" and "实例号" in order["legal"]
    shaping = classify_empty("Device.QoS.Queue.1.ShapingRate", "xsd:string", spec)
    assert shaping and shaping["legal"] == "不整形时是 -1"
    fixed = classify_empty("Device.Bridging.Bridge.Port.1.PriorityRegeneration", "xsd:string", spec)
    assert fixed and fixed["bucket"] == "fixed" and fixed["legal"].startswith("8 个整数")
    assert classify_empty("Device.IPsec.Filter.DestMACFromClientIDFilter", "xsd:string", spec) is None
    limit = classify_empty("Device.IPsec.Profile.1.ChildSATrafficLimit", "xsd:unsignedLong", spec)
    assert limit and limit["bucket"] == "limit" and limit["severity"] == "低"
    assert empty_bucket("Device.DeviceInfo.MACAddress", "xsd:string", spec) == "not_in_model"
    assert is_time_misplaced("Device.Time.Interface.1.Name")

    # 验证默认规则库不含任何未经确认的豁免
    default_eng = RuleEngine.load()
    assert not any((r.get("action") or {}).get("waive") for r in default_eng.rules)

    ppp_note, ppp_sol = fault_group_meta("9002", "Device.PPP.Interface.1", ["Enable"])
    assert "桥接模式" in ppp_note and "方式 A" in ppp_sol and "方式 B" in ppp_sol
    bridge_note, _ = fault_group_meta(
        "9002", "Device.PPP.Interface.1", ["Enable"], context={"wanMode": "bridge"}
    )
    assert "已核验设备当前处于桥接模式" in bridge_note

    v_note, v_sol = violation_meta(current)
    assert v_note and "0001-01-01T00:00:00Z" in v_sol
    print("self-check ok")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="只读巡检 ACS 上某台 CPE 的 TR-069 叶子参数")
    parser.add_argument("--self-check", action="store_true", help="运行内置分类与规则自检")
    parser.add_argument("--acs", help="ACS 地址（如 http://192.168.0.189）")
    parser.add_argument("--username", help="ACS 登录名")
    parser.add_argument("--sn", help="目标 CPE 设备 SN")
    parser.add_argument("--output", help="HTML 报告输出路径（默认 reports/{SN}-问题节点.html）")
    parser.add_argument("--no-open", action="store_true", help="生成报告后不自动打开浏览器")

    # 规范缓存与离线能力
    parser.add_argument("--model-cache", help="显式指定本地 TR-181 2.11 缓存文件（.json 或 .html）")
    parser.add_argument("--refresh-model", action="store_true", help="强制联网刷新 TR-181 2.11 规范缓存")
    parser.add_argument("--offline", action="store_true", help="离线模式：严格禁止联网下载规范")

    # 断点续扫与限流保护
    parser.add_argument("--checkpoint", help="自定义断点文件前缀路径")
    parser.add_argument("--resume", action="store_true", help="从已有断点继续扫描")
    parser.add_argument("--force-resume", action="store_true", help="固件版本变化时仍强制复用断点")
    parser.add_argument("--keep-checkpoint", action="store_true", help="扫描完成后保留断点文件")
    parser.add_argument("--interval-ms", type=int, default=50, help="请求节流间隔毫秒数（默认 50）")
    parser.add_argument("--fail-limit", type=int, default=5, help="连续无响应触发探活/熔断阈值（默认 5，0 禁用）")
    parser.add_argument(
        "--max-offline-wait",
        type=int,
        default=60,
        help="设备离线时最长等待恢复秒数（默认 60，0 立即熔断）",
    )

    # 规则与已确认豁免（棘轮）
    parser.add_argument("--rules", action="append", help="额外加载的自定义 JSON 规则文件（可多次指定）")
    parser.add_argument("--no-waive", action="store_true", help="忽略所有豁免规则，输出全量原始问题")
    parser.add_argument("--add-waive", action="store_true", help="登记一条经人工确认的已知豁免规则")
    parser.add_argument("--waive-from-report", help="从指定报告 JSON 批量登记经人工确认的豁免规则")
    parser.add_argument("--list-rules", action="store_true", help="查看当前生效的规则与已登记豁免清单")
    parser.add_argument("--model", help="目标机型名称（productClass，如 EVO1111XP）")
    parser.add_argument("--category", choices=["noresp", "fault", "violation"], help="规则分类")
    parser.add_argument("--path", help="节点路径或通配符（如 Device.PPP.Interface.*.Enable）")
    parser.add_argument("--code", help="CWMP Fault 错误码（如 9002 / 9005）")
    parser.add_argument("--bucket", help="空值违规分桶（datetime/order/shaping/fixed/limit/counter）")
    parser.add_argument("--reason", help="豁免原因（登记豁免时必填）")
    parser.add_argument("--ticket", help="关联工单/缺陷号（可选）")
    parser.add_argument("--expires", help="豁免有效期 YYYY-MM-DD（可选，过期后自动恢复告警）")
    parser.add_argument("--confirmed-by", help="豁免确认人（可选）")

    # 设备侧只读 SSH 自动取证扩展口（默认关闭，需显式传入 --device-host）
    parser.add_argument("--device-host", help="CPE 设备 SSH IP/主机名（不传则不连设备）")
    parser.add_argument("--device-port", type=int, default=22, help="CPE SSH 端口（默认 22）")
    parser.add_argument("--device-user", default="root", help="CPE SSH 登录名（默认 root）")
    parser.add_argument("--device-key", help="CPE SSH 私钥路径（密码请通过环境变量 TR069_DEVICE_PASSWORD 传入）")
    parser.add_argument(
        "--device-platform",
        default="openwrt",
        help="设备固件取证平台（默认 openwrt，可扩展注册其他平台）",
    )
    parser.add_argument("--cwmp-log", help="可选：自定义设备侧 CWMP 日志文件路径（默认读 logread）")
    parser.add_argument(
        "--evidence-only",
        action="store_true",
        help="仅执行一次只读 SSH 取证并打印 JSON 摘要（用于快速验证设备连通与解析）",
    )
    return parser


def main() -> int:
    parser = build_arg_parser()
    args = parser.parse_args()
    if args.self_check:
        return self_check()
    try:
        mgmt_code = run_rule_management(args)
        if mgmt_code is not None:
            return mgmt_code
        if args.evidence_only:
            if not args.device_host:
                print("--evidence-only 需要配合 --device-host 使用", file=sys.stderr)
                return 2
            ev = collect_device_evidence(args)
            print(json.dumps(ev, ensure_ascii=False, indent=2))
            return 0 if ev and ev.get("status") != "error" else 1
        if not args.acs or not args.username or not args.sn:
            print("需要 --acs --username --sn", file=sys.stderr)
            return 2
        return run(args)
    except AcsError as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
