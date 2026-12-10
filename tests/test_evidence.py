#!/usr/bin/env python3
"""Phase 3（切入点 5）自动化自测：OpenWrt 只读 SSH 取证、脱敏、规则联动、降级与多平台扩展。"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import audit  # noqa: E402
from tr069_audit.adapters.evidence import (  # noqa: E402
    EvidenceProvider,
    SshConfig,
    create_provider,
    filter_cwmp_logs,
    infer_openwrt_wan_mode,
    load_device_profile,
    parse_cwmp_processes,
    redact_sensitive_text,
    register_provider,
)
from tr069_audit.core.classifier import build_report  # noqa: E402
from tr069_audit.core.report import render_html  # noqa: E402
from tr069_audit.core.rules_engine import RuleEngine  # noqa: E402
from tr069_audit.core.spec_store import load_spec  # noqa: E402


UCI_BRIDGE = """\
network.loopback=interface
network.lan=interface
network.lan.device='br-lan'
network.wan=interface
network.wan.proto='none'
network.wan.type='bridge'
network.wan.device='eth0.100'
network.wan.password='ShouldNeverLeak'
"""

UBUS_BRIDGE = json.dumps(
    {
        "interface": [
            {"interface": "lan", "up": True, "proto": "static", "l3_device": "br-lan"},
            {"interface": "wan", "up": True, "proto": "none", "device": "eth0.100"},
        ]
    }
)

UCI_PPPOE = """\
network.wan=interface
network.wan.proto='pppoe'
network.wan.username='user001'
network.wan.password='MyPppoeSecret!'
network.wan.device='eth0.200'
"""

UBUS_PPPOE = json.dumps(
    {
        "interface": [
            {"interface": "wan", "up": True, "proto": "pppoe", "l3_device": "pppoe-wan"},
        ]
    }
)

SAMPLE_LOGREAD = """\
Tue Dec  1 15:55:01 2026 daemon.info dnsmasq[1234]: reading /tmp/resolv.conf
Tue Dec  1 15:56:10 2026 daemon.err cwmpd[888]: GetParameterValues Device.PPP.Interface.1.Enable failed fault=9002 password=TopSecretValue
Tue Dec  1 15:56:12 2026 daemon.notice easycwmp[888]: TR-069 session finished
"""


SAMPLE_PS = """\
  PID USER       VSZ STAT COMMAND
    1 root      1248 S    /sbin/procd
  888 root      4320 S    /usr/sbin/cwmpd -f /etc/cwmp/cwmpd.conf
  999 root      1024 S    grep cwmp
"""


class TestEvidenceCollector(unittest.TestCase):
    def setUp(self):
        self.spec, _ = load_spec(offline=True)
        self.cpe = {
            "id": 6,
            "sn": "45564f4762900043",
            "modelRoot": "Device",
            "productClass": "EVO1111XP",
            "software": "SG06VA_20261120_0.0.0.12",
            "displayName": "45564f4762900043",
        }
        self.faults = [
            {
                "path": "Device.PPP.Interface.1.Enable",
                "code": "9002",
                "msg": "FAULT ccode=9002 Internal error",
                "severity": "高",
            }
        ]

    def test_infer_openwrt_wan_modes(self):
        mode_b, ifaces_b = infer_openwrt_wan_mode(UCI_BRIDGE, UBUS_BRIDGE)
        self.assertEqual(mode_b, "bridge")
        self.assertTrue(any(i["name"] == "wan" for i in ifaces_b))

        mode_p, ifaces_p = infer_openwrt_wan_mode(UCI_PPPOE, UBUS_PPPOE)
        self.assertEqual(mode_p, "pppoe")
        self.assertTrue(any(i["proto"] == "pppoe" for i in ifaces_p))

        mode_d, _ = infer_openwrt_wan_mode("network.wan=interface\nnetwork.wan.proto='dhcp'\n", "")
        self.assertEqual(mode_d, "dhcp")

    def test_redaction_hides_secrets(self):
        redacted_uci = redact_sensitive_text(UCI_PPPOE)
        self.assertNotIn("MyPppoeSecret!", redacted_uci)
        self.assertIn("***REDACTED***", redacted_uci)

        redacted_log = redact_sensitive_text(SAMPLE_LOGREAD)
        self.assertNotIn("TopSecretValue", redacted_log)
        self.assertIn("***REDACTED***", redacted_log)

        auth_line = 'Authorization: Digest username="cpe", realm="realm@ecntcwmp", response="abcd1234"'
        redacted_auth = redact_sensitive_text(auth_line)
        self.assertNotIn("abcd1234", redacted_auth)
        self.assertEqual(redacted_auth, "Authorization: ***REDACTED***")

    def test_openwrt_provider_bridge_and_rule_linkage(self):
        def fake_runner(cmd: str) -> tuple[int, str]:
            if cmd.startswith("uci show network"):
                return 0, UCI_BRIDGE
            if cmd.startswith("ubus call network.interface dump"):
                return 0, UBUS_BRIDGE
            if "logread" in cmd:
                return 0, SAMPLE_LOGREAD
            if "openwrt_release" in cmd:
                return 0, "DISTRIB_DESCRIPTION='OpenWrt 23.05'"
            if cmd == "uptime":
                return 0, " 16:30:00 up 2 days,  1:10,  load average: 0.12, 0.08, 0.05"
            if cmd.startswith("ps"):
                return 0, SAMPLE_PS
            return 1, "unknown"

        provider = create_provider("openwrt", SshConfig(host="192.168.14.99"), runner=fake_runner)
        ev = provider.collect(anomalies={"highMediumPaths": ["Device.PPP.Interface.1.Enable"]})
        self.assertEqual(ev["status"], "ok")
        self.assertEqual(ev["context"]["wanMode"], "bridge")
        self.assertTrue(ev["context"]["cwmpAlive"])
        self.assertEqual(ev["summary"]["cwmpProcesses"][0]["pid"], "888")
        self.assertEqual(len(ev["cwmpLogSnippets"]), 2)
        self.assertNotIn("ShouldNeverLeak", "\n".join(ev["uciNetworkSnippet"]))
        self.assertNotIn("TopSecretValue", "\n".join(ev["cwmpLogSnippets"]))

        engine = RuleEngine.load()
        report = build_report(
            self.cpe,
            ["Device.PPP.Interface.1.Enable"],
            [],
            [],
            self.faults,
            self.spec,
            1.0,
            rule_engine=engine,
            device_evidence=ev,
        )
        self.assertEqual(len(report["faults"]), 1)
        self.assertEqual(len(report["waived"]), 0)
        self.assertIn("已核验设备当前处于桥接模式", report["faults"][0]["note"])

        html_out = render_html(
            report,
            "http://192.168.14.29:8008",
            rule_engine=engine,
            device_context=ev["context"],
        )
        self.assertIn("设备侧运行态取证（只读 SSH）", html_out)
        self.assertIn("bridge", html_out)
        self.assertNotIn("TopSecretValue", html_out)

    def test_openwrt_provider_pppoe_rule_linkage(self):
        def fake_runner(cmd: str) -> tuple[int, str]:
            if cmd.startswith("uci show network"):
                return 0, UCI_PPPOE
            if cmd.startswith("ubus call network.interface dump"):
                return 0, UBUS_PPPOE
            if "logread" in cmd:
                return 0, SAMPLE_LOGREAD
            return 0, ""

        provider = create_provider("openwrt", SshConfig(host="192.168.14.99"), runner=fake_runner)
        ev = provider.collect()
        self.assertEqual(ev["context"]["wanMode"], "pppoe")

        engine = RuleEngine.load()
        report = build_report(
            self.cpe,
            ["Device.PPP.Interface.1.Enable"],
            [],
            [],
            self.faults,
            self.spec,
            1.0,
            rule_engine=engine,
            device_evidence=ev,
        )
        self.assertIn("已核验设备当前处于 PPPoE 路由模式", report["faults"][0]["note"])
        self.assertEqual(report["faults"][0]["severity"], "高")

    def test_ssh_failure_gracefully_degrades(self):
        def failing_runner(cmd: str) -> tuple[int, str]:
            return 255, "ssh: connect to host 192.168.14.99 port 22: Connection refused"

        provider = create_provider("openwrt", SshConfig(host="192.168.14.99"), runner=failing_runner)
        ev = provider.collect()
        self.assertEqual(ev["status"], "error")
        self.assertEqual(ev["context"]["wanMode"], "unknown")
        self.assertGreaterEqual(len(ev["errors"]), 1)

    def test_extensible_platform_registration(self):
        class DummyPlatformProvider(EvidenceProvider):
            platform = "custom_test"

            def collect(self, anomalies=None):
                return {"enabled": True, "platform": self.platform, "status": "ok", "context": {"wanMode": "dhcp"}}

        register_provider("custom_test", DummyPlatformProvider)
        p = create_provider("custom_test", SshConfig(host="10.0.0.1"))
        self.assertEqual(p.collect()["context"]["wanMode"], "dhcp")

    def test_cwmp_process_parse_and_log_trim_20(self):
        procs = parse_cwmp_processes(SAMPLE_PS)
        self.assertEqual(len(procs), 1)
        self.assertEqual(procs[0]["pid"], "888")
        self.assertIn("cwmpd", procs[0]["command"])

        # 构造 40 行日志，包含 1 行早期命中异常节点的日志，验证裁剪 <= 20 行且优先保留异常命中行
        lines = [
            "Dec 1 15:00:01 cwmpd[888]: Device.PPP.Interface.1.Enable fault=9002 root cause"
        ] + [f"Dec 1 15:01:{i:02d} cwmpd[888]: generic heartbeat {i}" for i in range(40)]
        trimmed = filter_cwmp_logs(
            "\n".join(lines),
            max_lines=20,
            anomaly_paths=["Device.PPP.Interface.1.Enable"],
        )
        self.assertLessEqual(len(trimmed), 20)
        self.assertTrue(any("Device.PPP.Interface.1.Enable" in line for line in trimmed))

    def test_only_high_or_medium_anomalies_trigger_evidence(self):
        # 仅有低危项时，不应触发设备侧 SSH 取证
        low_only_values = [
            {
                "path": "Device.IPsec.Profile.1.ChildSATrafficLimit",
                "type": "xsd:unsignedLong",
                "value": "",
            }
        ]
        low_faults = [
            {
                "path": "Device.DeviceInfo.ProcessStatus.Process.1.PID",
                "code": "9005",
                "msg": "FAULT ccode=9005",
                "severity": "低",
            }
        ]
        self.assertEqual(
            audit.find_high_medium_anomaly_paths([], low_faults, low_only_values, self.spec),
            [],
        )

        # 出现高/中危项时应触发并带出路径
        hm = audit.find_high_medium_anomaly_paths([], self.faults, low_only_values, self.spec)
        self.assertEqual(hm, ["Device.PPP.Interface.1.Enable"])

    def test_evo1111xp_real_openwrt_multi_wan_and_tr06cwmpd(self):
        real_ps = """\
 4391 root      9392 S    /usr/sbin/tr06cwmpd -f --getrpcmethod
17469 root      1236 S    grep -iE cwmp|tr069
"""
        real_uci = """\
network.common=common
network.common.device_type='bridge'
network.wan1=interface
network.wan1.disabled='1'
network.wan1.created='0'
network.wan1.proto='dhcp'
network.wan2=interface
network.wan2.disabled='0'
network.wan2.created='1'
network.wan2.proto='dhcp'
network.wan2.payload='router'
network.wan2.device='pon.10'
network.wan3=interface
network.wan3.disabled='0'
network.wan3.created='1'
network.wan3.proto='dhcp'
network.wan3.payload='router'
network.wan3.device='pon.30'
network.wan4=interface
network.wan4.disabled='1'
network.wan4.created='0'
network.wan4.payload='bridged'
network.wan4.device='br-wan4'
"""
        real_log = """\
Tue Dec  1 01:43:47 2026 user.info TR06CWMP: http_send_message(1232): [DBG]inform_http success.
Tue Dec  1 01:43:55 2026 daemon.info omci: ubusclient_get_pon_wan_status(106): 2_tr069_r_vid_10
"""
        procs = parse_cwmp_processes(real_ps)
        self.assertEqual(len(procs), 1)
        self.assertEqual(procs[0]["pid"], "4391")
        self.assertIn("tr06cwmpd", procs[0]["command"])

        wan_mode, ifaces = infer_openwrt_wan_mode(real_uci, "")
        self.assertEqual(wan_mode, "bridge")
        active_names = [i["name"] for i in ifaces if i.get("up")]
        self.assertEqual(active_names, ["wan2", "wan3"])

        logs = filter_cwmp_logs(real_log, max_lines=20)
        self.assertEqual(len(logs), 2)
        self.assertTrue(any("TR06CWMP" in line for line in logs))

    def test_profile_auto_match_and_new_model_adaptation_prompt(self):
        # 1. 已适配机型 EVO1111XP 与同系列前缀 EVO1111Pro 自动命中专属 Profile
        prof_exact, matched_exact = load_device_profile("EVO1111XP")
        self.assertTrue(matched_exact)
        self.assertEqual(prof_exact["profileId"], "EVO1111XP")

        prof_series, matched_series = load_device_profile("EVO1111Pro")
        self.assertTrue(matched_series)
        self.assertEqual(prof_series["profileId"], "EVO1111XP")

        # 2. 未知新机型在命令阻塞时自动触发 needsAdaptation 并输出适配指引
        def blocked_runner(cmd: str) -> tuple[int, str]:
            if "uci" in cmd or "ubus" in cmd:
                return 127, "sh: uci: not found"
            if "ps" in cmd:
                return 0, "  1 root 1000 S /sbin/init"
            return 1, "not supported"

        provider = create_provider(
            "openwrt",
            SshConfig(host="192.168.14.200"),
            runner=blocked_runner,
            product_class="NEW_MODEL_X99",
        )
        ev = provider.collect()
        self.assertFalse(ev["profileMatched"])
        self.assertTrue(ev["needsAdaptation"])
        self.assertIn("uci show network", ev["blockedCommands"])
        self.assertIn("NEW_MODEL_X99", ev["adaptationGuide"])
        self.assertIn("profiles/NEW_MODEL_X99.json", ev["adaptationGuide"])

        engine = RuleEngine.load()
        report = build_report(
            dict(self.cpe, productClass="NEW_MODEL_X99"),
            ["Device.PPP.Interface.1.Enable"],
            [],
            [],
            self.faults,
            self.spec,
            1.0,
            rule_engine=engine,
            device_evidence=ev,
        )
        html_out = render_html(report, "http://192.168.14.29:8008", rule_engine=engine)
        self.assertIn("新产品适配提示", html_out)
        self.assertIn("NEW_MODEL_X99", html_out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
