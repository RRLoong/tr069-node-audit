#!/usr/bin/env python3
"""TR-181 类型校验、严重程度分类、规则驱动文案与结构化报告构建。"""

from __future__ import annotations

import datetime
import re

from tr069_audit.core.rules_engine import RuleEngine

NUMERIC_SOAP = {"unsignedInt", "unsignedLong", "int", "long", "integer", "boolean"}
SECRET_NAME = re.compile(
    r"(Password|Passphrase|Secret|PreSharedKey|KeyPassphrase|WEPKey|PIN)$",
    re.I,
)
SEVERITY_RANK = {"高": 0, "中": 1, "低": 2}
REPORT_SCHEMA_VERSION = 1

_DEFAULT_ENGINE: RuleEngine | None = None


def _get_default_engine() -> RuleEngine:
    global _DEFAULT_ENGINE
    if _DEFAULT_ENGINE is None:
        _DEFAULT_ENGINE = RuleEngine.load(allow_waive=False)
    return _DEFAULT_ENGINE


def model_path(path: str) -> str:
    return ".".join(part for part in path.split(".") if part and not part.isdigit())


def is_typed(value_type) -> bool:
    return value_type is not None and str(value_type).strip() not in ("", "null", "None")


def is_empty(value) -> bool:
    return value is None or str(value).strip() == ""


def soap_name(value_type) -> str:
    return str(value_type or "").replace("xsd:", "")


def allows_empty_text(description: str) -> bool:
    text = description.lower()
    keys = ("empty string", "an empty string", "be empty", "is empty", "<empty>")
    return any(key in text for key in keys)


def is_secret(path: str, description: str) -> bool:
    name = path.split(".")[-1]
    lowered = description.lower()
    return bool(SECRET_NAME.search(name)) or "returns an empty string" in lowered


def is_vendor(path: str) -> bool:
    return ".X_" in path or "tets_dynamic_node" in path


def is_time_misplaced(path: str) -> bool:
    return (
        path.startswith("Device.Time.Interface")
        or path.startswith("Device.Time.Port")
        or path.startswith("Device.Time.USBHosts")
    )


def fixed_len(spec_type: str) -> int:
    match = re.search(r"\[(\d+):(\d+)\]\s*$", spec_type.replace(" ", ""))
    if match and match.group(1) == match.group(2) and int(match.group(1)) > 0:
        return int(match.group(1))
    return 0


def range_min(body: str) -> int:
    mins = []
    for part in body.split(","):
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            left = part.split(":", 1)[0].strip()
            mins.append(int(left) if left.lstrip("-").isdigit() else 0)
        else:
            mins.append(0)
    return min(mins) if mins else 0


def text_min(spec_type: str) -> int | None:
    match = re.match(r"(string|hexBinary|base64)(\[\])?(?:\(([^)]*)\))?", spec_type.strip())
    if not match:
        return None
    if match.group(2) or not match.group(3):
        return 0
    return range_min(match.group(3))


def scalar_numeric(spec_type: str) -> bool:
    text = spec_type.strip()
    if re.search(r"\[\d+:\d+\]", text):
        return False
    return (
        bool(re.match(r"(unsignedInt|int|unsignedLong|long|boolean)(\(|$)", text))
        and "[]" not in text.split("(")[0]
    )


def has_instance(path: str) -> bool:
    return any(part.isdigit() for part in path.split("."))


def fixed_legal(spec_type: str, count: int) -> str:
    match = re.match(r"(?:unsignedInt|int)\((\d+):(\d+)\)", spec_type.replace(" ", ""))
    if match:
        return f"{count} 个整数，每个在 {match.group(1)} 到 {match.group(2)}"
    return f"列表长度是 {count}"


def classify_empty(path: str, value_type, spec: dict) -> dict | None:
    """判定空串是否构成 TR-181 类型违规；若允许为空则返回 None。"""
    looked = spec.get(model_path(path))
    if looked is None or is_vendor(path):
        return None
    description = looked.get("description") or ""
    if is_secret(path, description) or allows_empty_text(description):
        return None
    spec_type = looked.get("type") or ""
    soap = soap_name(value_type)
    name = path.split(".")[-1]
    count = fixed_len(spec_type)
    if count:
        return {
            "path": path,
            "specType": spec_type,
            "bucket": "fixed",
            "severity": "中",
            "legal": fixed_legal(spec_type, count),
        }
    if soap == "dateTime" or spec_type.startswith("dateTime"):
        return {
            "path": path,
            "specType": spec_type,
            "bucket": "datetime",
            "severity": "高" if path == "Device.Time.CurrentLocalTime" else "中",
            "legal": "未知时间写 0001-01-01T00:00:00Z",
        }
    numeric = soap in NUMERIC_SOAP or scalar_numeric(spec_type)
    if numeric:
        if ".Stats." in path and (
            soap in ("unsignedLong", "unsignedInt") or spec_type.startswith("unsigned")
        ):
            family = "中" if ("Device.Ethernet." in path or "Device.Bridging." in path) else "低"
            return {
                "path": path,
                "specType": spec_type or soap,
                "bucket": "counter",
                "severity": family,
                "legal": "应为 0",
            }
        if name == "Order":
            legal = "最小值是 1"
            severity = "中"
            if not has_instance(path):
                legal = "从 1 起。该参数还缺少实例号"
                severity = "高"
            return {
                "path": path,
                "specType": spec_type,
                "bucket": "order",
                "severity": severity,
                "legal": legal,
            }
        if "ShapingRate" in name:
            return {
                "path": path,
                "specType": spec_type,
                "bucket": "shaping",
                "severity": "中",
                "legal": "不整形时是 -1" if spec_type.startswith("int(-1") else "未使用时是 0",
            }
        if soap == "boolean" or spec_type.startswith("boolean"):
            legal = "合法值是 0 或 1"
        else:
            legal = "未使用时是 0"
        return {
            "path": path,
            "specType": spec_type or soap,
            "bucket": "limit",
            "severity": "低",
            "legal": legal,
        }
    minimum = text_min(spec_type)
    if minimum is not None and minimum > 0:
        return {
            "path": path,
            "specType": spec_type,
            "bucket": "limit",
            "severity": "中",
            "legal": f"最短长度是 {minimum}",
        }
    return None


def empty_bucket(path: str, value_type, spec: dict) -> str:
    looked = spec.get(model_path(path))
    if looked is None or is_vendor(path):
        return "not_in_model"
    if is_secret(path, looked.get("description") or "") or allows_empty_text(
        looked.get("description") or ""
    ):
        return "allowed"
    if classify_empty(path, value_type, spec) is None:
        return "allowed"
    return "violation"


def noresp_severity(path: str) -> str:
    if is_vendor(path):
        return "低"
    if path.startswith("Device.ManagementServer."):
        return "高"
    return "中"


def fault_severity(code: str, path: str) -> str:
    if is_vendor(path):
        return "低"
    if code == "9002":
        return "中" if ".Optical." in path else "高"
    if ".ProcessStatus.Process." in path:
        return "低"
    return "中"


def counter_rank(path: str) -> int:
    if "Device.Ethernet." in path:
        return 0
    if "Device.Bridging." in path:
        return 1
    if "Device.USB." in path:
        return 2
    if "Device.IPsec." in path:
        return 3
    if "Device.GRE." in path:
        return 4
    return 5


def bucket_order(bucket: str) -> int:
    return {"datetime": 0, "order": 1, "shaping": 2, "fixed": 3, "limit": 4, "counter": 5}.get(
        bucket, 9
    )


def group_rows(rows: list[dict], key_fn) -> list[dict]:
    groups = []
    index = {}
    for row in rows:
        key = key_fn(row)
        if key not in index:
            index[key] = {
                "key": key,
                "severity": row["severity"],
                "code": row.get("code", ""),
                "names": [],
                "rows": [],
            }
            groups.append(index[key])
        index[key]["names"].append(row["path"].split(".")[-1])
        index[key]["rows"].append(row)
        if SEVERITY_RANK[row["severity"]] < SEVERITY_RANK[index[key]["severity"]]:
            index[key]["severity"] = row["severity"]
    return groups


def noresp_meta(
    path: str,
    engine: RuleEngine | None = None,
    context: dict | None = None,
) -> tuple[str, str]:
    eng = engine or _get_default_engine()
    res = eng.evaluate(
        category="noresp",
        path=path,
        is_vendor=is_vendor(path),
        context=context,
    )
    return res["note"], res["solution"]


def noresp_note(path: str) -> str:
    return noresp_meta(path)[0]


def fault_group_meta(
    code: str,
    obj_key: str,
    names: list[str],
    engine: RuleEngine | None = None,
    context: dict | None = None,
) -> tuple[str, str]:
    eng = engine or _get_default_engine()
    sample_path = f"{obj_key}.{names[0]}" if len(names) == 1 else f"{obj_key}."
    res = eng.evaluate(
        category="fault",
        path=sample_path,
        obj_key=obj_key,
        param_names=names,
        fault_code=code,
        is_vendor=is_vendor(obj_key),
        context=context,
    )
    return res["note"], res["solution"]


def violation_meta(
    row: dict,
    engine: RuleEngine | None = None,
    context: dict | None = None,
) -> tuple[str, str]:
    eng = engine or _get_default_engine()
    path = row["path"]
    obj_key = path.rsplit(".", 1)[0] if "." in path else path
    res = eng.evaluate(
        category="violation",
        path=path,
        obj_key=obj_key,
        param_names=[path.split(".")[-1]],
        bucket=row.get("bucket", ""),
        has_instance=has_instance(path),
        is_vendor=is_vendor(path),
        legal=row.get("legal") or "默认值",
        context=context,
    )
    return res["note"], res["solution"]


def counter_group_meta(
    obj_key: str,
    names: list[str],
    engine: RuleEngine | None = None,
    context: dict | None = None,
) -> tuple[str, str]:
    eng = engine or _get_default_engine()
    sample_path = f"{obj_key}.{names[0]}" if names else obj_key
    res = eng.evaluate(
        category="violation",
        path=sample_path,
        obj_key=obj_key,
        param_names=names,
        bucket="counter",
        has_instance=has_instance(obj_key),
        is_vendor=is_vendor(obj_key),
        legal="应为 0",
        context=context,
    )
    return res["note"], res["solution"]


def _make_waived_entry(category: str, row: dict, res: dict) -> dict:
    info = res["waiveInfo"]
    entry = dict(row)
    entry["category"] = category
    entry["ruleId"] = info["ruleId"]
    entry["waiveReason"] = info["waiveReason"]
    if info.get("ticket"):
        entry["ticket"] = info["ticket"]
    if info.get("expiresAt"):
        entry["expiresAt"] = info["expiresAt"]
    if info.get("confirmedBy"):
        entry["confirmedBy"] = info["confirmedBy"]
    return entry


def build_report(
    cpe: dict,
    leaves: list[str],
    values: list[dict],
    no_response: list[dict],
    faults: list[dict],
    spec: dict,
    elapsed: float,
    spec_source: str = "",
    rule_engine: RuleEngine | None = None,
    device_context: dict | None = None,
    device_evidence: dict | None = None,
) -> dict:
    """汇总扫描结果并应用规则引擎（备注、严重度覆写、经确认豁免与设备侧取证上下文）。"""
    engine = rule_engine or RuleEngine.load(product_class=cpe.get("productClass") or "")
    effective_context = dict(device_context or {})
    if isinstance(device_evidence, dict) and isinstance(device_evidence.get("context"), dict):
        for k, v in device_evidence["context"].items():
            effective_context.setdefault(k, v)
    device_context = effective_context or None
    raw_violations = []
    allowed = 0
    not_in_model = 0
    time_misplaced = 0
    for item in values:
        if not (is_typed(item["type"]) and is_empty(item["value"])):
            continue
        bucket = empty_bucket(item["path"], item["type"], spec)
        if bucket == "not_in_model":
            not_in_model += 1
            if is_time_misplaced(item["path"]):
                time_misplaced += 1
        elif bucket == "allowed":
            allowed += 1
        else:
            found = classify_empty(item["path"], item["type"], spec)
            if found:
                raw_violations.append(found)

    waived: list[dict] = []
    expired_waive_count = 0

    active_noresp: list[dict] = []
    for row in no_response:
        rec = dict(row)
        res = engine.evaluate(
            category="noresp",
            path=rec["path"],
            is_vendor=is_vendor(rec["path"]),
            context=device_context,
        )
        if res["expiredWaiveIds"]:
            expired_waive_count += 1
            rec["expiredWaiveIds"] = res["expiredWaiveIds"]
        if res["waived"]:
            waived.append(_make_waived_entry("noresp", rec, res))
            continue
        if res["severity"]:
            rec["severity"] = res["severity"]
        rec["note"] = rec.get("note") or res["note"]
        rec["solution"] = rec.get("solution") or res["solution"]
        if res["ruleId"]:
            rec["ruleId"] = res["ruleId"]
        active_noresp.append(rec)

    active_faults: list[dict] = []
    for row in faults:
        rec = dict(row)
        obj_key = rec["path"].rsplit(".", 1)[0]
        param_name = rec["path"].split(".")[-1]
        res = engine.evaluate(
            category="fault",
            path=rec["path"],
            obj_key=obj_key,
            param_names=[param_name],
            fault_code=rec.get("code", ""),
            is_vendor=is_vendor(rec["path"]),
            context=device_context,
        )
        if res["expiredWaiveIds"]:
            expired_waive_count += 1
            rec["expiredWaiveIds"] = res["expiredWaiveIds"]
        if res["waived"]:
            waived.append(_make_waived_entry("fault", rec, res))
            continue
        if res["severity"]:
            rec["severity"] = res["severity"]
        rec["note"] = rec.get("note") or res["note"]
        rec["solution"] = rec.get("solution") or res["solution"]
        if res["ruleId"]:
            rec["ruleId"] = res["ruleId"]
        active_faults.append(rec)

    active_violations: list[dict] = []
    for row in raw_violations:
        rec = dict(row)
        obj_key = rec["path"].rsplit(".", 1)[0] if "." in rec["path"] else rec["path"]
        res = engine.evaluate(
            category="violation",
            path=rec["path"],
            obj_key=obj_key,
            param_names=[rec["path"].split(".")[-1]],
            bucket=rec.get("bucket", ""),
            has_instance=has_instance(rec["path"]),
            is_vendor=is_vendor(rec["path"]),
            legal=rec.get("legal") or "默认值",
            context=device_context,
        )
        if res["expiredWaiveIds"]:
            expired_waive_count += 1
            rec["expiredWaiveIds"] = res["expiredWaiveIds"]
        if res["waived"]:
            waived.append(_make_waived_entry("violation", rec, res))
            continue
        if res["severity"]:
            rec["severity"] = res["severity"]
        rec["note"] = rec.get("note") or res["note"]
        rec["solution"] = rec.get("solution") or res["solution"]
        if res["ruleId"]:
            rec["ruleId"] = res["ruleId"]
        active_violations.append(rec)

    active_noresp.sort(key=lambda row: (SEVERITY_RANK[row["severity"]], row["path"]))
    active_faults.sort(key=lambda row: (SEVERITY_RANK[row["severity"]], row["code"], row["path"]))
    active_violations.sort(
        key=lambda row: (bucket_order(row["bucket"]), SEVERITY_RANK[row["severity"]], row["path"])
    )
    waived.sort(key=lambda row: (row.get("category", ""), row.get("path", "")))

    result = {
        "schemaVersion": REPORT_SCHEMA_VERSION,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc)
        .astimezone()
        .isoformat(timespec="seconds"),
        "specSource": spec_source,
        "ruleSources": list(engine.loaded_sources),
        "sn": cpe["sn"],
        "acs": "",
        "cpeId": cpe["id"],
        "modelRoot": cpe["modelRoot"],
        "productClass": cpe.get("productClass") or "",
        "software": cpe.get("software") or "",
        "displayName": cpe.get("displayName") or "",
        "leafCount": len(leaves),
        "valueCount": len(values),
        "elapsedSec": round(elapsed, 1),
        "noResponse": active_noresp,
        "faults": active_faults,
        "typeViolations": active_violations,
        "waived": waived,
        "expiredWaiveCount": expired_waive_count,
        "allowedEmptyCount": allowed,
        "notInModelCount": not_in_model,
        "timeMisplacedCount": time_misplaced,
    }
    if device_evidence is not None:
        result["deviceEvidence"] = device_evidence
    return result


def public_report(report: dict, acs: str) -> dict:
    copied = dict(report)
    copied["acs"] = acs
    return copied
