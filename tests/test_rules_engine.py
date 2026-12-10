#!/usr/bin/env python3
"""Phase 2（切入点 3）自动化测试：纯 JSON 规则外置、严控已确认豁免、过期失效与机型覆写。"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from tr069_audit.adapters.acs_client import AcsError  # noqa: E402
from tr069_audit.core.classifier import build_report  # noqa: E402
from tr069_audit.core.report import render_html  # noqa: E402
from tr069_audit.core.rules_engine import (  # noqa: E402
    DEFAULT_RULES_PATH,
    RuleEngine,
    add_waive_rule,
    waive_from_report,
)
from tr069_audit.core.spec_store import load_spec  # noqa: E402


class TestRulesEngineAndWaiverPolicy(unittest.TestCase):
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
        self.leaves = [
            "Device.PPP.Interface.1.Enable",
            "Device.Time.CurrentLocalTime",
            "Device.Ethernet.Link.1.Stats.BytesReceived",
        ]
        self.values = [
            {"path": "Device.Time.CurrentLocalTime", "type": "xsd:dateTime", "value": ""},
            {
                "path": "Device.Ethernet.Link.1.Stats.BytesReceived",
                "type": "xsd:unsignedLong",
                "value": "",
            },
        ]
        self.faults = [
            {
                "path": "Device.PPP.Interface.1.Enable",
                "code": "9002",
                "msg": "FAULT ccode=9002 Internal error",
                "severity": "高",
            }
        ]

    def test_default_rules_never_waive_anything(self):
        engine = RuleEngine.load(default_path=DEFAULT_RULES_PATH)
        for rule in engine.rules:
            self.assertFalse((rule.get("action") or {}).get("waive"), "默认规则库绝不允许包含豁免")
        report = build_report(
            self.cpe, self.leaves, self.values, [], self.faults, self.spec, 1.0, rule_engine=engine
        )
        self.assertEqual(len(report["faults"]), 1)
        self.assertEqual(len(report["typeViolations"]), 2)
        self.assertEqual(len(report["waived"]), 0)

    def test_unconfirmed_waive_without_reason_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_rule_file = Path(tmp) / "bad.json"
            bad_rule_file.write_text(
                json.dumps(
                    {
                        "rules": [
                            {
                                "id": "bad-no-reason",
                                "priority": 300,
                                "match": {
                                    "category": "fault",
                                    "faultCode": "9002",
                                    "pathGlob": "Device.PPP.Interface.*.Enable",
                                },
                                "action": {"waive": True, "waiveReason": ""},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            engine = RuleEngine.load(extra_rules_paths=[bad_rule_file])
            report = build_report(
                self.cpe,
                self.leaves,
                self.values,
                [],
                self.faults,
                self.spec,
                1.0,
                rule_engine=engine,
            )
            self.assertEqual(len(report["faults"]), 1, "缺少豁免原因的规则不得生效")
            self.assertEqual(len(report["waived"]), 0)

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(AcsError):
                add_waive_rule(
                    model="EVO1111XP",
                    category="fault",
                    path_glob="Device.PPP.Interface.*.Enable",
                    reason="   ",
                    fault_code="9002",
                    models_dir=Path(tmp),
                )

    def test_confirmed_waive_and_no_waive_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            models_dir = Path(tmp)
            target, rule = add_waive_rule(
                model="EVO1111XP",
                category="fault",
                path_glob="Device.PPP.Interface.*.Enable",
                reason="评审确认桥接模式下本期不修",
                fault_code="9002",
                ticket="BUG-1024",
                expires_at="2099-12-31",
                confirmed_by="QA-Lead",
                models_dir=models_dir,
            )
            self.assertTrue(target.exists())
            self.assertTrue(rule["id"].startswith("waive-evo1111xp-fault-"))

            # 开启豁免：进入 waived 附表，主表 faults 清零
            engine = RuleEngine.load(
                product_class="EVO1111XP", models_dir=models_dir, allow_waive=True
            )
            report = build_report(
                self.cpe,
                self.leaves,
                self.values,
                [],
                self.faults,
                self.spec,
                1.0,
                rule_engine=engine,
            )
            self.assertEqual(len(report["faults"]), 0)
            self.assertEqual(len(report["waived"]), 1)
            self.assertEqual(report["waived"][0]["ticket"], "BUG-1024")
            html_out = render_html(report, "http://192.168.14.29:8008", rule_engine=engine)
            self.assertIn("已确认豁免的问题节点（1 个）", html_out)
            self.assertIn("BUG-1024", html_out)

            # --no-waive：忽略豁免，主表完整保留
            engine_no_waive = RuleEngine.load(
                product_class="EVO1111XP", models_dir=models_dir, allow_waive=False
            )
            report_raw = build_report(
                self.cpe,
                self.leaves,
                self.values,
                [],
                self.faults,
                self.spec,
                1.0,
                rule_engine=engine_no_waive,
            )
            self.assertEqual(len(report_raw["faults"]), 1)
            self.assertEqual(len(report_raw["waived"]), 0)

    def test_expired_waive_re_alerts(self):
        with tempfile.TemporaryDirectory() as tmp:
            models_dir = Path(tmp)
            add_waive_rule(
                model="EVO1111XP",
                category="fault",
                path_glob="Device.PPP.Interface.*.Enable",
                reason="临时豁免",
                fault_code="9002",
                expires_at="2020-01-01",
                models_dir=models_dir,
            )
            engine = RuleEngine.load(
                product_class="EVO1111XP",
                models_dir=models_dir,
                allow_waive=True,
                today="2026-12-01",
            )
            report = build_report(
                self.cpe,
                self.leaves,
                self.values,
                [],
                self.faults,
                self.spec,
                1.0,
                rule_engine=engine,
            )
            self.assertEqual(len(report["faults"]), 1, "过期的豁免必须重新进入主表告警")
            self.assertEqual(len(report["waived"]), 0)
            self.assertEqual(report["expiredWaiveCount"], 1)
            html_out = render_html(report, "http://192.168.14.29:8008", rule_engine=engine)
            self.assertIn("已过有效期", html_out)

    def test_model_override_severity_and_context_matching(self):
        with tempfile.TemporaryDirectory() as tmp:
            models_dir = Path(tmp)
            model_file = models_dir / "EVO1111XP.json"
            model_file.write_text(
                json.dumps(
                    {
                        "model": "EVO1111XP",
                        "rules": [
                            {
                                "id": "evo-downgrade-eth-counter",
                                "priority": 150,
                                "match": {
                                    "category": "violation",
                                    "bucket": "counter",
                                    "pathGlob": "Device.Ethernet.Link.*.Stats.*",
                                },
                                "action": {
                                    "severity": "低",
                                    "note": "EVO1111XP 机型专属备注：二层计数低危跟踪。",
                                },
                            }
                        ],
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            engine = RuleEngine.load(product_class="EVO1111XP", models_dir=models_dir)
            report = build_report(
                self.cpe,
                self.leaves,
                self.values,
                [],
                self.faults,
                self.spec,
                1.0,
                rule_engine=engine,
                device_context={"wanMode": "bridge"},
            )
            self.assertIn("已核验设备当前处于桥接模式", report["faults"][0]["note"])
            eth_item = [v for v in report["typeViolations"] if v["bucket"] == "counter"][0]
            self.assertEqual(eth_item["severity"], "低")
            self.assertIn("EVO1111XP 机型专属备注", eth_item["note"])

    def test_waive_from_report_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            models_dir = Path(tmp) / "models"
            report_file = Path(tmp) / "sample.json"
            engine = RuleEngine.load()
            report = build_report(
                self.cpe,
                self.leaves,
                self.values,
                [],
                self.faults,
                self.spec,
                1.0,
                rule_engine=engine,
            )
            report_file.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")

            target, count = waive_from_report(
                report_path=report_file,
                reason="评审确认本期 counter 空值暂不修复",
                category="violation",
                bucket="counter",
                expires_at="2099-12-31",
                models_dir=models_dir,
            )
            self.assertEqual(count, 1)
            self.assertTrue(target.exists())

            engine_after = RuleEngine.load(product_class="EVO1111XP", models_dir=models_dir)
            report_after = build_report(
                self.cpe,
                self.leaves,
                self.values,
                [],
                self.faults,
                self.spec,
                1.0,
                rule_engine=engine_after,
            )
            self.assertEqual(len(report_after["waived"]), 1)
            self.assertEqual(len(report_after["typeViolations"]), 1)
            self.assertEqual(report_after["typeViolations"][0]["bucket"], "datetime")


if __name__ == "__main__":
    unittest.main(verbosity=2)
