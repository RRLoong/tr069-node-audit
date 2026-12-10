#!/usr/bin/env python3
"""纯 JSON 规则与已知豁免（棘轮）引擎。

安全原则：
1. 默认规则库（rules/default.json）不包含任何豁免规则。
2. 仅当规则显式声明 waive=true、填写非空 waiveReason 且未超过 expiresAt，
   同时本次运行未禁用豁免（allow_waive=True）时，才允许豁免该问题节点。
"""

from __future__ import annotations

import datetime
import fnmatch
import hashlib
import json
import os
import re
from pathlib import Path

from tr069_audit import RULES_DIR
from tr069_audit.adapters.acs_client import AcsError

DEFAULT_RULES_PATH = RULES_DIR / "default.json"
MODELS_RULES_DIR = RULES_DIR / "models"


def sanitize_model_name(model: str) -> str:
    """将机型名称转为安全文件名。"""
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", (model or "").strip())
    return cleaned or "unknown"


def model_rules_path(model: str, models_dir: Path = MODELS_RULES_DIR) -> Path:
    return models_dir / f"{sanitize_model_name(model)}.json"


def _today_iso() -> str:
    return datetime.date.today().isoformat()


def is_expired(expires_at: str | None, today: str | None = None) -> bool:
    """判断 YYYY-MM-DD 格式的过期日期是否已过期（超过该日期即失效）。"""
    if not expires_at:
        return False
    text = str(expires_at).strip()
    if not text:
        return False
    ref = today or _today_iso()
    return ref > text


def _safe_format(template: str, variables: dict[str, str]) -> str:
    """安全替换模板占位符，缺失变量保持原样不抛异常。"""
    result = template
    for key, val in variables.items():
        result = result.replace("{" + key + "}", str(val))
    return result


def _load_rule_file(path: Path, source_tier: int, source_label: str) -> list[dict]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AcsError(f"读取规则文件失败（{path}）：{exc}") from exc
    raw_rules = payload.get("rules") if isinstance(payload, dict) else None
    if not isinstance(raw_rules, list):
        raise AcsError(f"规则文件格式错误（缺少 rules 数组）：{path}")
    loaded: list[dict] = []
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            continue
        rule = dict(item)
        rule.setdefault("id", f"{source_label}-{idx}")
        rule.setdefault("priority", 50)
        rule["_tier"] = source_tier
        rule["_source"] = str(path)
        rule["_order"] = idx
        loaded.append(rule)
    return loaded


def _match_rule(
    rule: dict,
    *,
    category: str,
    path: str = "",
    obj_key: str = "",
    param_names: list[str] | None = None,
    fault_code: str = "",
    bucket: str = "",
    has_instance: bool | None = None,
    is_vendor: bool | None = None,
    context: dict | None = None,
) -> bool:
    cond = rule.get("match") or {}
    if cond.get("category") and cond["category"] != category:
        return False
    if cond.get("faultCode") is not None and str(cond["faultCode"]) != str(fault_code):
        return False
    if cond.get("bucket") is not None and str(cond["bucket"]) != str(bucket):
        return False
    if "hasInstance" in cond and cond["hasInstance"] is not None:
        if has_instance is None or bool(cond["hasInstance"]) != bool(has_instance):
            return False
    if "isVendor" in cond and cond["isVendor"] is not None:
        if is_vendor is None or bool(cond["isVendor"]) != bool(is_vendor):
            return False

    if cond.get("pathGlob"):
        if not path or not fnmatch.fnmatchcase(path, cond["pathGlob"]):
            return False
    if cond.get("pathRegex"):
        if not path or re.search(cond["pathRegex"], path) is None:
            return False
    if cond.get("objGlob"):
        if not obj_key or not fnmatch.fnmatchcase(obj_key, cond["objGlob"]):
            return False
    if cond.get("objRegex"):
        if not obj_key or re.search(cond["objRegex"], obj_key) is None:
            return False
    if cond.get("paramNamesExact"):
        expected = list(cond["paramNamesExact"])
        if not param_names or list(param_names) != expected:
            return False
    if cond.get("paramNameGlob"):
        names = param_names or ([path.split(".")[-1]] if path and not path.endswith(".") else [])
        if not names or not all(fnmatch.fnmatchcase(n, cond["paramNameGlob"]) for n in names):
            return False

    # 上下文条件（例如设备侧 SSH 取证得到的 wanMode == "bridge"）
    ctx_cond = cond.get("context")
    if isinstance(ctx_cond, dict) and ctx_cond:
        actual_ctx = context or {}
        for k, expected_val in ctx_cond.items():
            if actual_ctx.get(k) != expected_val:
                return False

    return True


class RuleEngine:
    """三层叠加规则引擎：default.json -> models/<productClass>.json -> 显式 --rules。"""

    def __init__(
        self,
        rules: list[dict],
        loaded_sources: list[str] | None = None,
        allow_waive: bool = True,
        today: str | None = None,
    ):
        # 排序规则：高 tier（explicit > model > default）优先，同 tier 高 priority 优先
        self.rules = sorted(
            rules,
            key=lambda r: (-int(r.get("_tier", 0)), -int(r.get("priority", 0)), int(r.get("_order", 0))),
        )
        self.loaded_sources = loaded_sources or []
        self.allow_waive = allow_waive
        self.today = today

    @classmethod
    def load(
        cls,
        product_class: str = "",
        extra_rules_paths: list[Path | str] | None = None,
        default_path: Path = DEFAULT_RULES_PATH,
        models_dir: Path = MODELS_RULES_DIR,
        allow_waive: bool = True,
        today: str | None = None,
    ) -> "RuleEngine":
        all_rules: list[dict] = []
        sources: list[str] = []

        if default_path.exists():
            all_rules.extend(_load_rule_file(default_path, source_tier=0, source_label="default"))
            sources.append(str(default_path))

        if product_class:
            mpath = model_rules_path(product_class, models_dir=models_dir)
            if mpath.exists():
                all_rules.extend(
                    _load_rule_file(mpath, source_tier=1, source_label=f"model:{product_class}")
                )
                sources.append(str(mpath))

        for extra in extra_rules_paths or []:
            epath = Path(extra)
            if not epath.exists():
                raise AcsError(f"指定的规则文件不存在：{epath}")
            all_rules.extend(_load_rule_file(epath, source_tier=2, source_label=f"extra:{epath.name}"))
            sources.append(str(epath))

        return cls(all_rules, loaded_sources=sources, allow_waive=allow_waive, today=today)

    def _is_valid_waive_action(self, action: dict) -> tuple[bool, bool]:
        """检查 action 是否为合法生效的豁免。返回 (是否生效豁免, 是否已过期)。"""
        if not action.get("waive"):
            return False, False
        reason = str(action.get("waiveReason") or "").strip()
        if not reason:
            # 未填写豁免原因的规则不允许豁免
            return False, False
        expired = is_expired(action.get("expiresAt"), today=self.today)
        if expired:
            return False, True
        return self.allow_waive, False

    def evaluate(
        self,
        *,
        category: str,
        path: str = "",
        obj_key: str = "",
        param_names: list[str] | None = None,
        fault_code: str = "",
        bucket: str = "",
        has_instance: bool | None = None,
        is_vendor: bool | None = None,
        legal: str = "",
        context: dict | None = None,
    ) -> dict:
        """评估一条问题记录，返回命中的规则动作（文案、严重度覆写、豁免状态等）。"""
        variables = {
            "path": path,
            "obj_key": obj_key,
            "joined": "、".join(param_names or []),
            "legal": legal or "默认值",
            "fault_code": fault_code,
        }

        waive_info: dict | None = None
        expired_waive_ids: list[str] = []
        severity_override: str | None = None
        note: str | None = None
        solution: str | None = None
        matched_rule_id: str | None = None

        for rule in self.rules:
            if not _match_rule(
                rule,
                category=category,
                path=path,
                obj_key=obj_key,
                param_names=param_names,
                fault_code=fault_code,
                bucket=bucket,
                has_instance=has_instance,
                is_vendor=is_vendor,
                context=context,
            ):
                continue

            action = rule.get("action") or {}
            # 1. 豁免判定（高优先级先命中）
            if action.get("waive") and waive_info is None:
                active, expired = self._is_valid_waive_action(action)
                if expired:
                    expired_waive_ids.append(rule["id"])
                    continue
                if active:
                    waive_info = {
                        "ruleId": rule["id"],
                        "waiveReason": str(action.get("waiveReason") or "").strip(),
                        "ticket": str(action.get("ticket") or "").strip(),
                        "expiresAt": str(action.get("expiresAt") or "").strip(),
                        "confirmedBy": str(action.get("confirmedBy") or "").strip(),
                        "source": rule.get("_source") or "",
                    }

            # 2. 严重度 / 文案覆写（若纯豁免规则未提供文案，继续往下找通用规则补齐文案）
            if severity_override is None and action.get("severity") in ("高", "中", "低"):
                severity_override = action["severity"]
            if note is None and action.get("note"):
                note = _safe_format(str(action["note"]), variables)
                matched_rule_id = matched_rule_id or rule["id"]
            if solution is None and action.get("solution"):
                solution = _safe_format(str(action["solution"]), variables)
                matched_rule_id = matched_rule_id or rule["id"]

            if note is not None and solution is not None and (waive_info is not None or not self.allow_waive):
                break

        return {
            "ruleId": matched_rule_id or "",
            "severity": severity_override,
            "note": note or "",
            "solution": solution or "",
            "waived": waive_info is not None,
            "waiveInfo": waive_info,
            "expiredWaiveIds": expired_waive_ids,
        }


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, path)


def _load_or_init_model_file(path: Path, model: str) -> dict:
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("rules"), list):
                return data
        except (OSError, json.JSONDecodeError) as exc:
            raise AcsError(f"读取机型规则文件失败（{path}）：{exc}") from exc
    return {
        "schemaVersion": 1,
        "model": model,
        "description": f"机型 {model} 专属规则与已确认豁免清单",
        "rules": [],
    }


def _make_waive_rule_id(model: str, category: str, path_glob: str, code: str = "", bucket: str = "") -> str:
    raw = f"{model}|{category}|{code}|{bucket}|{path_glob}"
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:8]
    safe_model = sanitize_model_name(model).lower()
    return f"waive-{safe_model}-{category}-{digest}"


def add_waive_rule(
    *,
    model: str,
    category: str,
    path_glob: str,
    reason: str,
    fault_code: str = "",
    bucket: str = "",
    ticket: str = "",
    expires_at: str = "",
    confirmed_by: str = "",
    models_dir: Path = MODELS_RULES_DIR,
) -> tuple[Path, dict]:
    """向机型规则文件写入一条经人工确认的豁免规则（同 ID 自动覆盖更新）。"""
    if not model or not model.strip():
        raise AcsError("登记豁免必须指定 --model（设备 productClass）")
    if category not in ("noresp", "fault", "violation"):
        raise AcsError("登记豁免 --category 仅支持 noresp、fault、violation")
    if not path_glob or not path_glob.strip():
        raise AcsError("登记豁免必须指定 --path（节点路径或通配符）")
    if not reason or not reason.strip():
        raise AcsError("未填写 --reason（豁免原因），不允许登记豁免")
    if expires_at and not re.match(r"^\d{4}-\d{2}-\d{2}$", expires_at.strip()):
        raise AcsError("--expires 必须为 YYYY-MM-DD 格式（如 2027-01-31）")

    target = model_rules_path(model, models_dir=models_dir)
    doc = _load_or_init_model_file(target, model.strip())

    match_obj: dict = {
        "category": category,
        "pathGlob": path_glob.strip(),
    }
    if category == "fault" and fault_code:
        match_obj["faultCode"] = str(fault_code).strip()
    if category == "violation" and bucket:
        match_obj["bucket"] = str(bucket).strip()

    rule_id = _make_waive_rule_id(model.strip(), category, path_glob.strip(), fault_code, bucket)
    action_obj: dict = {
        "waive": True,
        "waiveReason": reason.strip(),
    }
    if ticket.strip():
        action_obj["ticket"] = ticket.strip()
    if expires_at.strip():
        action_obj["expiresAt"] = expires_at.strip()
    if confirmed_by.strip():
        action_obj["confirmedBy"] = confirmed_by.strip()
    action_obj["createdAt"] = _today_iso()

    new_rule = {
        "id": rule_id,
        "priority": 200,
        "match": match_obj,
        "action": action_obj,
    }

    existing_rules = doc["rules"]
    replaced = False
    for i, item in enumerate(existing_rules):
        if item.get("id") == rule_id:
            existing_rules[i] = new_rule
            replaced = True
            break
    if not replaced:
        existing_rules.append(new_rule)

    _atomic_write_json(target, doc)
    return target, new_rule


def waive_from_report(
    *,
    report_path: Path | str,
    reason: str,
    model: str = "",
    category: str = "",
    fault_code: str = "",
    bucket: str = "",
    ticket: str = "",
    expires_at: str = "",
    confirmed_by: str = "",
    models_dir: Path = MODELS_RULES_DIR,
) -> tuple[Path, int]:
    """从已有报告 JSON 中按筛选条件批量登记已确认的豁免规则。"""
    if not reason or not reason.strip():
        raise AcsError("批量豁免必须提供 --reason（豁免原因）")
    rpath = Path(report_path)
    if not rpath.exists():
        raise AcsError(f"报告文件不存在：{rpath}")
    try:
        report = json.loads(rpath.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AcsError(f"解析报告 JSON 失败：{exc}") from exc

    resolved_model = (model or report.get("productClass") or "").strip()
    if not resolved_model:
        raise AcsError("报告中缺少 productClass，请通过 --model 显式指定机型")

    targets: list[tuple[str, str, str, str]] = []
    if not category or category == "noresp":
        for row in report.get("noResponse") or []:
            targets.append(("noresp", row["path"], "", ""))
    if not category or category == "fault":
        for row in report.get("faults") or []:
            code = str(row.get("code") or "")
            if fault_code and code != str(fault_code):
                continue
            targets.append(("fault", row["path"], code, ""))
    if not category or category == "violation":
        for row in report.get("typeViolations") or []:
            bkt = str(row.get("bucket") or "")
            if bucket and bkt != bucket:
                continue
            targets.append(("violation", row["path"], "", bkt))

    out_path = model_rules_path(resolved_model, models_dir=models_dir)
    for cat, path_val, code_val, bkt_val in targets:
        add_waive_rule(
            model=resolved_model,
            category=cat,
            path_glob=path_val,
            reason=reason,
            fault_code=code_val,
            bucket=bkt_val,
            ticket=ticket,
            expires_at=expires_at,
            confirmed_by=confirmed_by,
            models_dir=models_dir,
        )
    return out_path, len(targets)


def list_rules_summary(
    product_class: str = "",
    extra_rules_paths: list[Path | str] | None = None,
    default_path: Path = DEFAULT_RULES_PATH,
    models_dir: Path = MODELS_RULES_DIR,
) -> list[dict]:
    """列出当前已加载的规则与豁免状态，便于人工核对。"""
    engine = RuleEngine.load(
        product_class=product_class,
        extra_rules_paths=extra_rules_paths,
        default_path=default_path,
        models_dir=models_dir,
    )
    items = []
    for r in engine.rules:
        action = r.get("action") or {}
        is_waive = bool(action.get("waive"))
        expired = is_expired(action.get("expiresAt")) if is_waive else False
        items.append(
            {
                "id": r.get("id"),
                "priority": r.get("priority"),
                "source": r.get("_source"),
                "match": r.get("match"),
                "waive": is_waive,
                "expired": expired,
                "waiveReason": action.get("waiveReason") or "",
                "ticket": action.get("ticket") or "",
                "expiresAt": action.get("expiresAt") or "",
            }
        )
    return items
