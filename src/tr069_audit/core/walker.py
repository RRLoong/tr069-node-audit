#!/usr/bin/env python3
"""TR-069 节点遍历引擎：两阶段断点续扫、请求节流、设备探活与连续异常熔断。"""

from __future__ import annotations

import dataclasses
import json
import os
import re
import time
from pathlib import Path

from tr069_audit.adapters.acs_client import AcsError, Session
from tr069_audit.core.classifier import fault_severity, noresp_severity

DEFAULT_RUNS_DIR = Path.home() / ".cache" / "tr069-node-audit" / "runs"


@dataclasses.dataclass
class WalkConfig:
    """遍历与容错配置。"""

    interval_ms: int = 50
    consecutive_fail_limit: int = 5
    max_offline_wait: int = 60
    checkpoint_prefix: Path | None = None
    resume: bool = False
    force_resume: bool = False
    keep_checkpoint: bool = False
    flush_every: int = 10
    retry_delay_sec: float = 0.8
    expand_retries: int = 2
    probe_backoff_base: float = 5.0


class WalkAborted(AcsError):
    """遍历中途熔断或被中断，但已完成进度已持久化到断点文件。"""

    def __init__(
        self,
        reason: str,
        checkpoint_prefix: Path | None = None,
        completed: int = 0,
        total: int = 0,
    ):
        super().__init__(reason)
        self.reason = reason
        self.checkpoint_prefix = checkpoint_prefix
        self.completed = completed
        self.total = total


def default_checkpoint_prefix(sn: str, cpe_id) -> Path:
    safe_sn = re.sub(r"[^A-Za-z0-9._-]", "_", str(sn))
    safe_id = re.sub(r"[^A-Za-z0-9._-]", "_", str(cpe_id))
    return DEFAULT_RUNS_DIR / f"{safe_sn}-{safe_id}"


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_path, path)


class CheckpointStore:
    """管理两阶段断点文件：<prefix>.meta.json 与 <prefix>.values.jsonl。"""

    def __init__(self, prefix: Path):
        self.prefix = prefix
        self.meta_path = Path(f"{prefix}.meta.json")
        self.log_path = Path(f"{prefix}.values.jsonl")

    def exists(self) -> bool:
        return self.meta_path.exists()

    def save_meta(self, meta: dict) -> None:
        _atomic_write_json(self.meta_path, meta)

    def append_record(self, record: dict) -> None:
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def append_records(self, records: list[dict]) -> None:
        if not records:
            return
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            for record in records:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def reset(self) -> None:
        for path in (self.meta_path, self.log_path):
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    def load(
        self,
        expected_sn: str,
        expected_cpe_id,
        expected_software: str,
        force: bool = False,
    ) -> tuple[dict, list[dict], list[dict], list[dict], set[str]]:
        if not self.meta_path.exists():
            raise AcsError(f"断点文件不存在：{self.meta_path}")
        try:
            meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AcsError(f"读取断点元数据失败：{exc}") from exc

        if str(meta.get("sn")) != str(expected_sn) and not force:
            raise AcsError(
                f"断点 SN 不匹配（断点={meta.get('sn')}，当前={expected_sn}），"
                "如需强制复用请加 --force-resume"
            )
        if str(meta.get("cpeId")) != str(expected_cpe_id) and not force:
            raise AcsError(
                f"断点 cpeId 不匹配（断点={meta.get('cpeId')}，当前={expected_cpe_id}），"
                "如需强制复用请加 --force-resume"
            )
        old_sw = str(meta.get("software") or "")
        new_sw = str(expected_software or "")
        if old_sw != new_sw and not force:
            raise AcsError(
                f"固件版本已变化（断点={old_sw or '空'}，当前={new_sw or '空'}），"
                "拒绝复用断点；如确认继续请加 --force-resume"
            )

        values: list[dict] = []
        no_response: list[dict] = []
        faults: list[dict] = []
        done_paths: set[str] = set()

        if self.log_path.exists():
            for raw_line in self.log_path.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    # 忽略末尾可能因崩溃截断的半行
                    continue
                kind = rec.get("kind")
                item = rec.get("item")
                path = rec.get("path")
                if not path or not isinstance(item, dict) or path in done_paths:
                    continue
                done_paths.add(path)
                if kind == "value":
                    values.append(item)
                elif kind == "fault":
                    faults.append(item)
                elif kind == "noresp":
                    no_response.append(item)

        return meta, values, no_response, faults, done_paths


def _wait_for_recovery(
    session: Session,
    cpe_id,
    sn: str,
    max_wait: int,
    backoff_base: float,
) -> tuple[bool, str, bool]:
    """探活设备是否在线；若离线则按指数退避等待恢复。

    返回 (是否在线, 状态描述, 是否曾经历离线)。
    """
    online, status = session.probe_cpe_online(cpe_id, sn=sn)
    if online:
        return True, status, False
    if max_wait <= 0:
        return False, status, True

    deadline = time.time() + max_wait
    delay = max(0.5, backoff_base)
    attempt = 1
    while time.time() < deadline:
        remain = deadline - time.time()
        sleep_for = min(delay, max(0.0, remain))
        if sleep_for > 0:
            print(
                f"PROBE_OFFLINE status={status} wait={sleep_for:.1f}s (attempt {attempt})",
                flush=True,
            )
            time.sleep(sleep_for)
        online, status = session.probe_cpe_online(cpe_id, sn=sn)
        if online:
            print(f"PROBE_RECOVERED status={status}", flush=True)
            return True, status, True
        delay = min(delay * 2, 30.0)
        attempt += 1
    return False, status, True


def _throttle(interval_ms: int) -> None:
    if interval_ms > 0:
        time.sleep(interval_ms / 1000.0)


def walk(
    session: Session,
    cpe: dict | int | str,
    root: str | None = None,
    config: WalkConfig | None = None,
) -> tuple[list[str], list[dict], list[dict], list[dict]]:
    """遍历 CPE 节点树并读取所有叶子值，支持断点续扫、节流与连续异常熔断。

    兼容旧版调用方式 `walk(session, cpe_id, root)` 与新版 `walk(session, cpe_dict, config=...)`。
    """
    if isinstance(cpe, dict):
        cpe_id = cpe["id"]
        sn = str(cpe.get("sn") or cpe_id)
        model_root = root or cpe.get("modelRoot") or "Device"
        software = str(cpe.get("software") or "")
    else:
        cpe_id = cpe
        sn = str(cpe)
        model_root = root or "Device"
        software = ""

    cfg = config or WalkConfig()
    store = CheckpointStore(cfg.checkpoint_prefix) if cfg.checkpoint_prefix else None

    started = time.time()
    tree_done = False
    seen_list: list[str] = []
    seen: set[str] = set()
    queue: list[str] = [f"{model_root}."]
    leaves: list[str] = []
    leaf_set: set[str] = set()
    expand_fail: list[dict] = []

    values: list[dict] = []
    no_response_leaves: list[dict] = []
    faults: list[dict] = []
    done_paths: set[str] = set()

    if store:
        if cfg.resume and store.exists():
            meta, values, no_response_leaves, faults, done_paths = store.load(
                expected_sn=sn,
                expected_cpe_id=cpe_id,
                expected_software=software,
                force=cfg.force_resume,
            )
            tree_done = bool(meta.get("treeDone"))
            seen_list = list(meta.get("seen") or [])
            seen = set(seen_list)
            queue = list(meta.get("queue") or [])
            leaves = list(meta.get("leaves") or [])
            leaf_set = set(leaves)
            expand_fail = list(meta.get("expandFail") or [])
            print(
                f"RESUME tree_done={tree_done} seen={len(seen)} queue={len(queue)} "
                f"leaves={len(leaves)} done={len(done_paths)}",
                flush=True,
            )
        else:
            store.reset()

    def save_tree_meta(done_flag: bool) -> None:
        if not store:
            return
        store.save_meta(
            {
                "sn": sn,
                "cpeId": cpe_id,
                "software": software,
                "modelRoot": model_root,
                "treeDone": done_flag,
                "seen": seen_list,
                "queue": queue,
                "leaves": leaves,
                "expandFail": expand_fail,
            }
        )

    # 阶段 1：BFS 展开对象树
    consecutive_expand_fail = 0
    pending_expand_fail: list[tuple[str, dict]] = []
    try:
        while not tree_done and queue:
            path = queue.pop(0)
            if path in seen:
                continue
            try:
                data = {}
                max_expand_attempts = 1 + max(0, cfg.expand_retries)
                for attempt in range(max_expand_attempts):
                    data = session.children(cpe_id, path)
                    if data.get("result") == "success":
                        break
                    msg = str(data.get("msg") or "")
                    if attempt + 1 < max_expand_attempts and msg == "设备无响应":
                        if cfg.retry_delay_sec > 0:
                            time.sleep(cfg.retry_delay_sec)
                        continue
                    break
            except AcsError as exc:
                queue.insert(0, path)
                save_tree_meta(False)
                raise WalkAborted(
                    f"展开节点 {path} 时连接异常：{exc}",
                    checkpoint_prefix=cfg.checkpoint_prefix,
                    completed=len(seen),
                    total=len(seen) + len(queue),
                ) from exc

            if data.get("result") != "success":
                item = {
                    "path": path,
                    "msg": data.get("msg") or data.get("_error") or "展开失败",
                    "severity": "高",
                }
                consecutive_expand_fail += 1
                pending_expand_fail.append((path, item))
                print(f"EXPAND_FAIL {path}", flush=True)

                if (
                    cfg.consecutive_fail_limit > 0
                    and consecutive_expand_fail >= cfg.consecutive_fail_limit
                ):
                    online, status, was_offline = _wait_for_recovery(
                        session,
                        cpe_id,
                        sn,
                        cfg.max_offline_wait,
                        cfg.probe_backoff_base,
                    )
                    if not online:
                        # 将疑似因离线失败的路径放回队列，便于续扫重测
                        requeue = [p for p, _ in pending_expand_fail]
                        queue = requeue + queue
                        pending_expand_fail.clear()
                        save_tree_meta(False)
                        raise WalkAborted(
                            f"展开阶段连续 {consecutive_expand_fail} 次失败且设备离线（{status}），已熔断并保存断点",
                            checkpoint_prefix=cfg.checkpoint_prefix,
                            completed=len(seen),
                            total=len(seen) + len(queue),
                        )
                    if was_offline:
                        # 设备刚从离线恢复：重测刚才失败的路径
                        queue = [p for p, _ in pending_expand_fail] + queue
                    else:
                        for p, failed_item in pending_expand_fail:
                            seen.add(p)
                            seen_list.append(p)
                            expand_fail.append(failed_item)
                    pending_expand_fail.clear()
                    consecutive_expand_fail = 0
                _throttle(cfg.interval_ms)
                continue

            # 展开成功：确认之前暂存的真实展开失败项
            if pending_expand_fail:
                for p, failed_item in pending_expand_fail:
                    seen.add(p)
                    seen_list.append(p)
                    expand_fail.append(failed_item)
                pending_expand_fail.clear()
            consecutive_expand_fail = 0

            seen.add(path)
            seen_list.append(path)
            for child in data.get("children") or []:
                child_path = child.get("path") or ""
                if not child_path or child_path in seen:
                    continue
                if child_path.endswith("."):
                    if child_path not in queue:
                        queue.append(child_path)
                elif child_path not in leaf_set:
                    leaf_set.add(child_path)
                    leaves.append(child_path)

            if len(seen) % max(1, cfg.flush_every) == 0:
                save_tree_meta(False)
            if len(seen) % 20 == 0:
                print(
                    f"expand objects={len(seen)} leaves={len(leaves)} queue={len(queue)} {time.time()-started:.0f}s",
                    flush=True,
                )
            _throttle(cfg.interval_ms)

        if pending_expand_fail:
            for p, failed_item in pending_expand_fail:
                seen.add(p)
                seen_list.append(p)
                expand_fail.append(failed_item)
            pending_expand_fail.clear()

        if not tree_done:
            tree_done = True
            save_tree_meta(True)
            print(
                f"TREE objects={len(seen)} leaves={len(leaves)} expand_fail={len(expand_fail)}",
                flush=True,
            )
    except KeyboardInterrupt as exc:
        if pending_expand_fail:
            queue = [p for p, _ in pending_expand_fail] + queue
        save_tree_meta(False)
        raise WalkAborted(
            "用户中断了树展开阶段，已保存断点",
            checkpoint_prefix=cfg.checkpoint_prefix,
            completed=len(seen),
            total=len(seen) + len(queue),
        ) from exc

    # 阶段 2：逐叶读取 GetParameterValues
    remaining = [path for path in leaves if path not in done_paths]
    total_leaves = len(leaves)
    pending_noresp: list[tuple[str, dict]] = []
    consecutive_noresp = 0

    def commit_pending_noresp() -> None:
        nonlocal pending_noresp
        if not pending_noresp:
            return
        records = []
        for p, item in pending_noresp:
            done_paths.add(p)
            no_response_leaves.append(item)
            records.append({"kind": "noresp", "path": p, "item": item})
        if store:
            store.append_records(records)
        pending_noresp = []

    idx = 0
    try:
        while idx < len(remaining):
            path = remaining[idx]
            last = None
            try:
                for attempt in range(2):
                    last = session.value(cpe_id, path)
                    if last.get("result") == "success":
                        break
                    message = str(last.get("msg") or "")
                    if attempt == 0 and message == "设备无响应":
                        if cfg.retry_delay_sec > 0:
                            time.sleep(cfg.retry_delay_sec)
                        continue
                    break
            except AcsError as exc:
                # 连接层彻底失败时，暂存的无响应不落盘，保留给续扫重测
                raise WalkAborted(
                    f"读取叶子 {path} 时连接异常：{exc}",
                    checkpoint_prefix=cfg.checkpoint_prefix,
                    completed=len(done_paths),
                    total=total_leaves,
                ) from exc

            if last and last.get("result") == "success":
                commit_pending_noresp()
                consecutive_noresp = 0
                row = (last.get("resultData") or [{}])[0]
                item = {
                    "path": row.get("name") or path,
                    "type": row.get("type"),
                    "value": row.get("value"),
                }
                done_paths.add(path)
                values.append(item)
                if store:
                    store.append_record({"kind": "value", "path": path, "item": item})
                idx += 1
            else:
                message = str((last or {}).get("msg") or (last or {}).get("_error") or "unknown")
                if message.startswith("FAULT"):
                    commit_pending_noresp()
                    consecutive_noresp = 0
                    code_match = re.search(r"ccode=(\d+)", message)
                    code = code_match.group(1) if code_match else ""
                    item = {
                        "path": path,
                        "code": code,
                        "msg": message,
                        "severity": fault_severity(code, path),
                    }
                    done_paths.add(path)
                    faults.append(item)
                    if store:
                        store.append_record({"kind": "fault", "path": path, "item": item})
                    print(f"FAULT {path} {code}", flush=True)
                    idx += 1
                else:
                    item = {
                        "path": path,
                        "msg": message,
                        "severity": noresp_severity(path),
                    }
                    consecutive_noresp += 1
                    pending_noresp.append((path, item))
                    print(f"NO_RESP {path} {message}", flush=True)
                    idx += 1

                    if (
                        cfg.consecutive_fail_limit > 0
                        and consecutive_noresp >= cfg.consecutive_fail_limit
                    ):
                        online, status, was_offline = _wait_for_recovery(
                            session,
                            cpe_id,
                            sn,
                            cfg.max_offline_wait,
                            cfg.probe_backoff_base,
                        )
                        if not online:
                            # 离线熔断：不提交 pending_noresp，避免将离线期正常节点误报为无响应
                            pending_noresp.clear()
                            raise WalkAborted(
                                f"连续 {consecutive_noresp} 个节点无响应且设备离线（{status}），已熔断并保存断点",
                                checkpoint_prefix=cfg.checkpoint_prefix,
                                completed=len(done_paths),
                                total=total_leaves,
                            )
                        if was_offline:
                            # 设备刚从离线恢复：将刚才连续失败的节点插回当前位置重测
                            retest_paths = [p for p, _ in pending_noresp]
                            remaining[idx:idx] = retest_paths
                            pending_noresp.clear()
                            consecutive_noresp = 0
                        else:
                            # 设备全程在线，确认为真实连续超时节点
                            commit_pending_noresp()
                            consecutive_noresp = 0

            completed_now = len(done_paths) + len(pending_noresp)
            if completed_now % 25 == 0 or idx == len(remaining):
                print(
                    f"values {completed_now}/{total_leaves} ok={len(values)} "
                    f"noresp={len(expand_fail) + len(no_response_leaves) + len(pending_noresp)} "
                    f"fault={len(faults)} {time.time()-started:.0f}s",
                    flush=True,
                )
            _throttle(cfg.interval_ms)

        commit_pending_noresp()
    except KeyboardInterrupt as exc:
        # 用户手动中断时，暂存未确认的 noresp 不写入，下次续扫会重测
        raise WalkAborted(
            "用户中断了叶子读取阶段，已保存断点",
            checkpoint_prefix=cfg.checkpoint_prefix,
            completed=len(done_paths),
            total=total_leaves,
        ) from exc

    if store and not cfg.keep_checkpoint:
        store.reset()

    no_response = list(expand_fail) + no_response_leaves
    return leaves, values, no_response, faults
