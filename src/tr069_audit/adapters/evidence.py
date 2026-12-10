#!/usr/bin/env python3
"""设备侧只读自动取证扩展口（插件化平台架构，默认内置 OpenWrt SSH Provider）。

安全约束：
1. 默认关闭，仅在用户显式指定 --device-host 时启用。
2. 仅执行只读白名单命令，绝不修改设备配置或重启服务。
3. 密码仅通过环境变量 TR069_DEVICE_PASSWORD 传入，绝不写入命令行参数、日志或报告。
4. 采集到的 UCI 配置与日志片段均经过敏感字段脱敏。
"""

from __future__ import annotations

import dataclasses
import datetime
import fnmatch
import json
import os
import pty
import re
import select
import shlex
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Callable

from tr069_audit import PROFILES_DIR

SENSITIVE_UCI_RE = re.compile(
    r"((?:password|passphrase|secret|psk|key|pin|token|username_auth|auth_pass)\s*=\s*)([^\s'\"`]+|'[^']*'|\"[^\"]*\")",
    re.I,
)
SENSITIVE_KV_RE = re.compile(
    r"((?:password|passphrase|secret|psk|token)\s*[:=]\s*)([^\s,;'\"]+|'[^']*'|\"[^\"]*\")",
    re.I,
)
SENSITIVE_AUTH_HEADER_RE = re.compile(
    r"(Authorization\s*:\s*)(?:Digest|Basic|Bearer)\b[^\r\n]*",
    re.I,
)
CWMP_LOG_FILTER_RE = re.compile(
    r"(tr06cwmp|cwmp|tr069|tr-069|easycwmp|icwmp|cwmpd|9002|9005|fault|getparametervalues)",
    re.I,
)
CWMP_PROC_RE = re.compile(r"(tr06cwmpd|cwmpd|easycwmp|icwmp|tr069|tr-069|cwmp)", re.I)


@dataclasses.dataclass
class SshConfig:
    """CPE 设备侧只读 SSH 连接配置。"""

    host: str
    port: int = 22
    username: str = "root"
    password: str = ""
    identity_file: str = ""
    connect_timeout: int = 8
    command_timeout: int = 10
    cwmp_log_path: str = ""


def redact_sensitive_text(text: str) -> str:
    """对采集文本中的密码、密钥、Token 及 HTTP Authorization 头做脱敏替换。"""
    if not text:
        return ""
    masked = SENSITIVE_AUTH_HEADER_RE.sub(r"\1***REDACTED***", text)
    masked = SENSITIVE_UCI_RE.sub(r"\1'***REDACTED***'", masked)
    masked = SENSITIVE_KV_RE.sub(r"\1***REDACTED***", masked)
    return masked


class SshExecutor:
    """纯标准库 SSH 只读命令执行器（支持密钥认证、sshpass 或 PTY 密码交互）。"""

    def __init__(self, cfg: SshConfig):
        self.cfg = cfg

    def _base_ssh_cmd(self, remote_cmd: str, batch_mode: bool) -> list[str]:
        cmd = [
            "ssh",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            f"ConnectTimeout={self.cfg.connect_timeout}",
            "-o",
            "LogLevel=ERROR",
            "-p",
            str(self.cfg.port),
        ]
        if batch_mode:
            cmd.extend(["-o", "BatchMode=yes"])
        else:
            cmd.extend(["-o", "NumberOfPasswordPrompts=1", "-o", "PreferredAuthentications=password,keyboard-interactive"])
        if self.cfg.identity_file:
            cmd.extend(["-i", self.cfg.identity_file])
        cmd.append(f"{self.cfg.username}@{self.cfg.host}")
        cmd.append(remote_cmd)
        return cmd

    def _run_with_pty_password(self, cmd: list[str], timeout: int) -> tuple[int, str]:
        pid, master_fd = pty.fork()
        if pid == 0:
            os.execvp(cmd[0], cmd)
            os._exit(127)

        output_chunks: list[bytes] = []
        sent_password = False
        deadline = time.time() + timeout
        try:
            while True:
                remain = deadline - time.time()
                if remain <= 0:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except OSError:
                        pass
                    return 124, "SSH command timeout"
                ready, _, _ = select.select([master_fd], [], [], min(0.2, remain))
                if not ready:
                    done_pid, status = os.waitpid(pid, os.WNOHANG)
                    if done_pid == pid:
                        return os.waitstatus_to_exitcode(status), b"".join(output_chunks).decode(
                            "utf-8", "replace"
                        )
                    continue
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output_chunks.append(chunk)
                if not sent_password:
                    tail = b"".join(output_chunks[-3:]).decode("utf-8", "replace").lower()
                    if "password:" in tail or "passphrase" in tail:
                        os.write(master_fd, (self.cfg.password + "\n").encode("utf-8"))
                        sent_password = True
        finally:
            try:
                os.close(master_fd)
            except OSError:
                pass
        _, status = os.waitpid(pid, 0)
        raw_text = b"".join(output_chunks).decode("utf-8", "replace")
        # 清理 PTY 回显的密码提示行
        cleaned_lines = [
            line.rstrip("\r")
            for line in raw_text.splitlines()
            if "password:" not in line.lower()
        ]
        return os.waitstatus_to_exitcode(status), "\n".join(cleaned_lines)

    def run(self, remote_cmd: str) -> tuple[int, str]:
        """执行单条远程只读命令，返回 (exit_code, stdout_or_err)。"""
        timeout = max(2, int(self.cfg.command_timeout))
        if not self.cfg.password:
            cmd = self._base_ssh_cmd(remote_cmd, batch_mode=True)
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
                out = proc.stdout if proc.returncode == 0 else (proc.stderr or proc.stdout)
                return proc.returncode, out.strip()
            except subprocess.TimeoutExpired:
                return 124, "SSH command timeout"
            except OSError as exc:
                return 1, str(exc)

        sshpass_bin = shutil.which("sshpass")
        if sshpass_bin:
            cmd = [sshpass_bin, "-e"] + self._base_ssh_cmd(remote_cmd, batch_mode=False)
            env = dict(os.environ)
            env["SSHPASS"] = self.cfg.password
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    env=env,
                    check=False,
                )
                out = proc.stdout if proc.returncode == 0 else (proc.stderr or proc.stdout)
                return proc.returncode, out.strip()
            except subprocess.TimeoutExpired:
                return 124, "SSH command timeout"
            except OSError as exc:
                return 1, str(exc)

        cmd = self._base_ssh_cmd(remote_cmd, batch_mode=False)
        return self._run_with_pty_password(cmd, timeout=timeout)


def infer_openwrt_wan_mode(uci_network: str, ubus_dump: str) -> tuple[str, list[dict]]:
    """根据 OpenWrt 的 `uci show network` 与 `ubus call network.interface dump` 推断 WAN 模式。

    返回 (wanMode, wan_interfaces_summary)。
    wanMode 取值：bridge | pppoe | dhcp | static | unknown。
    """
    uci_sections: dict[str, dict[str, str]] = {}
    for raw_line in (uci_network or "").splitlines():
        line = raw_line.strip()
        if "=" not in line or not line.startswith("network."):
            continue
        left, right = line.split("=", 1)
        parts = left.split(".")
        val = right.strip().strip("'\"")
        if len(parts) == 2:
            uci_sections.setdefault(parts[1], {})["_type"] = val
        elif len(parts) >= 3:
            uci_sections.setdefault(parts[1], {})[parts[2]] = val

    ubus_ifaces: list[dict] = []
    if ubus_dump and ubus_dump.lstrip().startswith("{"):
        try:
            payload = json.loads(ubus_dump)
            if isinstance(payload, dict) and isinstance(payload.get("interface"), list):
                ubus_ifaces = payload["interface"]
        except json.JSONDecodeError:
            pass

    wan_summaries: list[dict] = []
    active_protos: list[str] = []
    has_active_bridge_wan = False
    common_device_type = str((uci_sections.get("common") or {}).get("device_type") or "").lower()

    # 1. 优先从 ubus 运行态读取 WAN 接口
    for iface in ubus_ifaces:
        name = str(iface.get("interface") or "")
        proto = str(iface.get("proto") or "").lower()
        up = bool(iface.get("up"))
        device = str(iface.get("l3_device") or iface.get("device") or "")
        if "wan" in name.lower() or proto == "pppoe":
            wan_summaries.append(
                {
                    "name": name,
                    "proto": proto,
                    "up": up,
                    "device": device,
                    "source": "ubus",
                }
            )
            if up and proto:
                active_protos.append(proto)
            if up and proto in ("none", "bridge"):
                has_active_bridge_wan = True

    # 2. 补充解析 UCI 配置态（支持多 WAN、disabled/created 过滤与 payload=router|bridged）
    for sec_name, attrs in uci_sections.items():
        if attrs.get("_type") != "interface":
            continue
        if "wan" not in sec_name.lower() and attrs.get("proto", "").lower() != "pppoe":
            continue
        # 跳过纯 IPv6 伴随接口（如 wan6_wan1）重复统计，但保留主 WAN
        if sec_name.lower().startswith("wan6_"):
            continue
        disabled = str(attrs.get("disabled") or "0") == "1"
        created = str(attrs.get("created") or "1") != "0"
        is_active = (not disabled) and created
        proto = str(attrs.get("proto") or "").lower()
        sec_type = str(attrs.get("type") or "").lower()
        payload = str(attrs.get("payload") or "").lower()
        device = str(attrs.get("device") or attrs.get("ifname") or "")

        if not any(item["name"] == sec_name for item in wan_summaries):
            wan_summaries.append(
                {
                    "name": sec_name,
                    "proto": proto or ("bridge" if sec_type == "bridge" or payload == "bridged" else ""),
                    "payload": payload or None,
                    "up": is_active,
                    "device": device,
                    "source": "uci",
                }
            )
        if not is_active:
            continue
        if payload == "bridged" or proto in ("none", "bridge") or sec_type == "bridge":
            has_active_bridge_wan = True
        elif proto:
            active_protos.append(proto)

    # 检查是否存在把 wan 口桥接到 br-lan 的纯桥接模式
    if not wan_summaries:
        for sec_name, attrs in uci_sections.items():
            if attrs.get("_type") == "device" and attrs.get("type") == "bridge":
                ports = str(attrs.get("ports") or "")
                if "wan" in ports.lower():
                    has_active_bridge_wan = True
                    wan_summaries.append(
                        {
                            "name": attrs.get("name") or sec_name,
                            "proto": "bridge",
                            "up": True,
                            "device": ports,
                            "source": "uci_bridge",
                        }
                    )

    if any(p == "pppoe" for p in active_protos):
        return "pppoe", wan_summaries
    if common_device_type == "bridge" or (
        has_active_bridge_wan and not any(p in ("dhcp", "dhcpv6", "static") for p in active_protos)
    ):
        return "bridge", wan_summaries
    if any(p in ("dhcp", "dhcpv6") for p in active_protos):
        return "dhcp", wan_summaries
    if any(p == "static" for p in active_protos):
        return "static", wan_summaries
    if has_active_bridge_wan:
        return "bridge", wan_summaries
    return "unknown", wan_summaries


def parse_cwmp_processes(ps_output: str, proc_regex: re.Pattern | None = None) -> list[dict]:
    """从 `ps` 输出中提取 cwmpd/tr069/easycwmp/icwmp 进程 PID 与命令行。"""
    pattern = proc_regex or CWMP_PROC_RE
    procs: list[dict] = []
    for raw_line in (ps_output or "").splitlines():
        line = raw_line.strip()
        if not line or not pattern.search(line):
            continue
        if "grep" in line or "awk" in line:
            continue
        parts = line.split()
        pid = next((tok for tok in parts[:3] if tok.isdigit()), "")
        procs.append(
            {
                "pid": pid,
                "command": redact_sensitive_text(line)[:160],
            }
        )
    return procs


def filter_cwmp_logs(
    raw_log: str,
    max_lines: int = 20,
    anomaly_paths: list[str] | None = None,
    log_regex: re.Pattern | None = None,
) -> list[str]:
    """从系统日志中筛选 CWMP/TR-069 相关行并脱敏，优先保留命中异常节点的行，裁剪至 max_lines 内。"""
    pattern = log_regex or CWMP_LOG_FILTER_RE
    keywords: set[str] = set()
    for path in anomaly_paths or []:
        parts = [p for p in str(path).split(".") if p and not p.isdigit()]
        if parts:
            keywords.add(parts[-1].lower())
            if len(parts) >= 2:
                keywords.add(f"{parts[-2]}.{parts[-1]}".lower())
        keywords.add(str(path).lower())

    priority_lines: list[tuple[int, str]] = []
    general_lines: list[tuple[int, str]] = []
    for idx, raw_line in enumerate((raw_log or "").splitlines()):
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        hit_anomaly = bool(keywords) and any(kw in low for kw in keywords)
        hit_cwmp = bool(pattern.search(line))
        if hit_anomaly:
            priority_lines.append((idx, redact_sensitive_text(line)))
        elif hit_cwmp:
            general_lines.append((idx, redact_sensitive_text(line)))

    if len(priority_lines) >= max_lines:
        return [text for _, text in priority_lines[-max_lines:]]

    remain = max_lines - len(priority_lines)
    merged = priority_lines + general_lines[-remain:]
    merged.sort(key=lambda item: item[0])
    return [text for _, text in merged[-max_lines:]]


_FALLBACK_PROFILE: dict = {
    "profileId": "builtin-openwrt",
    "platform": "openwrt",
    "commands": {
        "uciNetwork": "uci show network",
        "ubusInterface": "ubus call network.interface dump",
        "cwmpLog": "logread | tail -n 300",
        "release": "cat /etc/openwrt_release 2>/dev/null || uname -a",
        "uptime": "uptime",
        "processList": "ps w 2>/dev/null || ps",
    },
    "procRegex": CWMP_PROC_RE.pattern,
    "logRegex": CWMP_LOG_FILTER_RE.pattern,
}


def load_device_profile(
    product_class: str = "",
    profiles_dir: Path = PROFILES_DIR,
) -> tuple[dict, bool]:
    """按 productClass 加载已适配的设备取证 Profile，返回 (profile_dict, matched_dedicated)。"""
    model = (product_class or "").strip()
    if model and profiles_dir.exists():
        # 1. 精确文件名匹配
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", model)
        exact_path = profiles_dir / f"{safe}.json"
        if exact_path.exists():
            try:
                data = json.loads(exact_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data, True
            except (OSError, json.JSONDecodeError):
                pass

        # 2. 遍历所有非 default.json 的 matchModels 通配符匹配
        for candidate in sorted(profiles_dir.glob("*.json")):
            if candidate.name == "default.json":
                continue
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            patterns = data.get("matchModels") if isinstance(data, dict) else None
            if isinstance(patterns, list) and any(
                fnmatch.fnmatchcase(model, str(pat)) for pat in patterns
            ):
                return data, True

    # 3. 回退通用 default.json
    default_path = profiles_dir / "default.json"
    if default_path.exists():
        try:
            data = json.loads(default_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data, False
        except (OSError, json.JSONDecodeError):
            pass

    return dict(_FALLBACK_PROFILE), False


def _build_adaptation_guide(product_class: str, blocked_commands: list[str], missing_signals: list[str]) -> str:
    model_label = product_class or "<产品型号>"
    parts = [
        f"检测到产品「{model_label}」在设备侧只读取证时出现阻塞或未识别出关键信息，建议完成该产品的命令适配（参考 references/device-adaptation.md）：",
    ]
    if blocked_commands:
        parts.append("• 执行失败的只读命令：" + "；".join(blocked_commands))
    if missing_signals:
        parts.append("• 未识别到的关键运行态：" + "、".join(missing_signals))
    parts.append(
        "• 请在设备后台执行以下只读排查并将脱敏结果提供给 AI，以便生成 "
        f"profiles/{re.sub(r'[^A-Za-z0-9._-]', '_', model_label)}.json："
        "（1）查看进程命令及 TR-069 进程名；（2）查看 WAN 桥接/路由配置命令；（3）查看 CWMP 运行日志命令或路径。"
    )
    return "\n".join(parts)


class EvidenceProvider:
    """设备侧只读取证基类（不同固件平台继承此类并注册）。"""

    platform = "base"

    def __init__(
        self,
        ssh_cfg: SshConfig,
        runner: Callable[[str], tuple[int, str]] | None = None,
        product_class: str = "",
        profiles_dir: Path = PROFILES_DIR,
    ):
        self.ssh_cfg = ssh_cfg
        self._executor = SshExecutor(ssh_cfg)
        self._runner = runner or self._executor.run
        self.product_class = product_class
        self.profiles_dir = profiles_dir

    def run_readonly(self, cmd: str) -> tuple[int, str]:
        return self._runner(cmd)

    def collect(self, anomalies: dict | None = None) -> dict:
        raise NotImplementedError


class OpenWrtSshProvider(EvidenceProvider):
    """OpenWrt 固件只读 SSH 取证实现（支持按机型 Profile 自动复用与新机型阻塞提示）。"""

    platform = "openwrt"

    def collect(self, anomalies: dict | None = None) -> dict:
        started = time.time()
        profile, profile_matched = load_device_profile(
            self.product_class, profiles_dir=self.profiles_dir
        )
        cmds = dict(_FALLBACK_PROFILE["commands"])
        cmds.update(profile.get("commands") or {})
        proc_re = re.compile(profile.get("procRegex") or CWMP_PROC_RE.pattern, re.I)
        log_re = re.compile(profile.get("logRegex") or CWMP_LOG_FILTER_RE.pattern, re.I)

        errors: list[str] = []
        blocked_commands: list[str] = []

        rc_uci, uci_raw = self.run_readonly(cmds["uciNetwork"])
        if rc_uci != 0:
            errors.append(f"{cmds['uciNetwork']} failed (rc={rc_uci}): {uci_raw[:160]}")
            blocked_commands.append(cmds["uciNetwork"])
            uci_raw = ""

        rc_ubus, ubus_raw = self.run_readonly(cmds["ubusInterface"])
        if rc_ubus != 0:
            errors.append(f"{cmds['ubusInterface']} failed (rc={rc_ubus}): {ubus_raw[:160]}")
            blocked_commands.append(cmds["ubusInterface"])
            ubus_raw = ""

        if self.ssh_cfg.cwmp_log_path:
            log_cmd = f"tail -n 200 {shlex.quote(self.ssh_cfg.cwmp_log_path)}"
        else:
            log_cmd = cmds["cwmpLog"]
        rc_log, log_raw = self.run_readonly(log_cmd)
        if rc_log != 0:
            errors.append(f"{log_cmd} failed (rc={rc_log}): {log_raw[:160]}")
            blocked_commands.append(log_cmd)
            log_raw = ""

        rc_rel, rel_raw = self.run_readonly(cmds["release"])
        release_text = rel_raw.strip() if rc_rel == 0 else ""

        rc_up, up_raw = self.run_readonly(cmds["uptime"])
        uptime_text = up_raw.strip() if rc_up == 0 else ""

        rc_ps, ps_raw = self.run_readonly(cmds["processList"])
        if rc_ps != 0:
            errors.append(f"{cmds['processList']} failed (rc={rc_ps}): {ps_raw[:160]}")
            blocked_commands.append(cmds["processList"])
            cwmp_procs: list[dict] = []
        else:
            cwmp_procs = parse_cwmp_processes(ps_raw, proc_regex=proc_re)

        anomaly_paths = list((anomalies or {}).get("highMediumPaths") or [])
        wan_mode, wan_ifaces = infer_openwrt_wan_mode(uci_raw, ubus_raw)
        cwmp_logs = filter_cwmp_logs(
            log_raw, max_lines=20, anomaly_paths=anomaly_paths, log_regex=log_re
        )

        # 仅保留脱敏后的 network.wan* / bridge 片段，避免整份配置过长
        uci_snippet = []
        for line in redact_sensitive_text(uci_raw).splitlines():
            low = line.lower()
            if "wan" in low or "bridge" in low or "proto=" in low:
                uci_snippet.append(line)
        uci_snippet = uci_snippet[:40]

        if rc_uci != 0 and rc_ubus != 0 and rc_log != 0:
            status = "error"
        elif errors:
            status = "partial"
        else:
            status = "ok"

        missing_signals: list[str] = []
        if wan_mode == "unknown":
            missing_signals.append("WAN 模式（bridge/pppoe/dhcp）")
        if not cwmp_procs:
            missing_signals.append("TR-069/CWMP 守护进程")
        if not cwmp_logs:
            missing_signals.append("CWMP 运行日志")

        # 判定是否需要提示用户进行新产品命令适配
        needs_adaptation = bool(blocked_commands) or (
            not profile_matched and (wan_mode == "unknown" or not cwmp_procs)
        )
        adaptation_guide = (
            _build_adaptation_guide(self.product_class, blocked_commands, missing_signals)
            if needs_adaptation
            else ""
        )

        return {
            "enabled": True,
            "platform": self.platform,
            "productClass": self.product_class,
            "profileId": profile.get("profileId") or "default",
            "profileMatched": profile_matched,
            "host": self.ssh_cfg.host,
            "port": self.ssh_cfg.port,
            "status": status,
            "errors": errors,
            "needsAdaptation": needs_adaptation,
            "blockedCommands": blocked_commands,
            "adaptationGuide": adaptation_guide,
            "elapsedSec": round(time.time() - started, 2),
            "collectedAt": datetime.datetime.now(datetime.timezone.utc)
            .astimezone()
            .isoformat(timespec="seconds"),
            "context": {
                "wanMode": wan_mode,
                "cwmpAlive": bool(cwmp_procs),
            },
            "summary": {
                "wanMode": wan_mode,
                "wanInterfaces": wan_ifaces,
                "cwmpProcesses": cwmp_procs,
                "release": release_text[:300],
                "uptime": uptime_text[:160],
            },
            "cwmpLogSnippets": cwmp_logs,
            "uciNetworkSnippet": uci_snippet,
        }


PROVIDER_REGISTRY: dict[str, type[EvidenceProvider]] = {
    "openwrt": OpenWrtSshProvider,
}


def register_provider(name: str, provider_cls: type[EvidenceProvider]) -> None:
    """注册新固件平台的只读取证 Provider。"""
    PROVIDER_REGISTRY[name.strip().lower()] = provider_cls


def create_provider(
    platform: str,
    ssh_cfg: SshConfig,
    runner: Callable[[str], tuple[int, str]] | None = None,
    product_class: str = "",
    profiles_dir: Path = PROFILES_DIR,
) -> EvidenceProvider:
    key = (platform or "openwrt").strip().lower()
    cls = PROVIDER_REGISTRY.get(key)
    if cls is None:
        supported = ", ".join(sorted(PROVIDER_REGISTRY))
        raise ValueError(f"不支持的设备取证平台：{platform}（当前支持：{supported}）")
    return cls(ssh_cfg, runner=runner, product_class=product_class, profiles_dir=profiles_dir)
