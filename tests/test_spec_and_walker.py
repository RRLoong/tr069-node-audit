#!/usr/bin/env python3
"""Phase 1 自动化测试：规范离线缓存、断点续扫、设备探活熔断与报告生成。"""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import audit  # noqa: E402
from tr069_audit.adapters.acs_client import AcsError  # noqa: E402
from tr069_audit.core.classifier import build_report, public_report  # noqa: E402
from tr069_audit.core.report import render_html  # noqa: E402
from tr069_audit.core.spec_store import BUNDLED_SPEC_PATH, load_spec, save_spec_json  # noqa: E402
from tr069_audit.core.walker import CheckpointStore, WalkAborted, WalkConfig, walk  # noqa: E402


class MockSession:
    """可控的本地 Mock ACS 会话，用于模拟正常、超时、Fault 与设备掉线恢复。"""

    def __init__(self, tree: dict[str, list[str]], values: dict[str, dict]):
        self.tree = tree
        self.values = values
        self.online = True
        self.offline_after_value_calls: int | None = None
        self.recover_on_probe_attempt: int | None = None
        self.value_calls: list[str] = []
        self.children_calls: list[str] = []
        self.probe_calls = 0

    def children(self, cpe_id, path: str) -> dict:
        self.children_calls.append(path)
        if not self.online:
            return {"result": "fail", "msg": "设备无响应"}
        if path not in self.tree:
            return {"result": "fail", "msg": "展开失败"}
        return {
            "result": "success",
            "children": [{"path": child} for child in self.tree[path]],
        }

    def value(self, cpe_id, path: str) -> dict:
        self.value_calls.append(path)
        if (
            self.offline_after_value_calls is not None
            and len(self.value_calls) > self.offline_after_value_calls
        ):
            self.online = False
        if not self.online:
            return {"result": "fail", "msg": "设备无响应"}
        return self.values[path]

    def probe_cpe_online(self, cpe_id, sn: str | None = None) -> tuple[bool, str]:
        self.probe_calls += 1
        if (
            self.recover_on_probe_attempt is not None
            and self.probe_calls >= self.recover_on_probe_attempt
        ):
            self.online = True
            self.offline_after_value_calls = None
        return (True, "online") if self.online else (False, "offline")


def _sample_tree_and_values():
    tree = {
        "Device.": ["Device.Time.", "Device.PPP."],
        "Device.Time.": [
            "Device.Time.CurrentLocalTime",
            "Device.Time.NTPServer1",
            "Device.Time.Status",
        ],
        "Device.PPP.": [
            "Device.PPP.Interface.1.",
        ],
        "Device.PPP.Interface.1.": [
            "Device.PPP.Interface.1.Enable",
            "Device.PPP.Interface.1.Name",
            "Device.PPP.Interface.1.Status",
        ],
    }
    values = {
        "Device.Time.CurrentLocalTime": {
            "result": "success",
            "resultData": [{"name": "Device.Time.CurrentLocalTime", "type": "xsd:dateTime", "value": ""}],
        },
        "Device.Time.NTPServer1": {
            "result": "success",
            "resultData": [{"name": "Device.Time.NTPServer1", "type": "xsd:string", "value": "ntp.aliyun.com"}],
        },
        "Device.Time.Status": {
            "result": "success",
            "resultData": [{"name": "Device.Time.Status", "type": "xsd:string", "value": "Synchronized"}],
        },
        "Device.PPP.Interface.1.Enable": {
            "result": "fail",
            "msg": "FAULT ccode=9002 Internal error",
        },
        "Device.PPP.Interface.1.Name": {
            "result": "success",
            "resultData": [{"name": "Device.PPP.Interface.1.Name", "type": "xsd:string", "value": "ppp0"}],
        },
        "Device.PPP.Interface.1.Status": {
            "result": "success",
            "resultData": [{"name": "Device.PPP.Interface.1.Status", "type": "xsd:string", "value": "Up"}],
        },
    }
    return tree, values


class TestSpecStore(unittest.TestCase):
    def test_bundled_offline_load_fast(self):
        self.assertTrue(BUNDLED_SPEC_PATH.exists(), "应存在仓库预解析 TR-181 索引")
        t0 = time.time()
        params, source = load_spec(offline=True)
        elapsed = time.time() - t0
        self.assertGreaterEqual(len(params), 3000)
        self.assertTrue(source.startswith("bundled:"))
        self.assertIn("Device.Time.CurrentLocalTime", params)
        self.assertLess(elapsed, 2.0)

    def test_offline_missing_all_caches_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "none.json"
            with self.assertRaises(AcsError):
                load_spec(
                    offline=True,
                    bundled_path=missing,
                    user_cache=missing,
                    legacy_html_cache=missing,
                )

    def test_refresh_failure_falls_back_to_local_cache(self):
        with mock.patch(
            "tr069_audit.core.spec_store._download_from_network",
            side_effect=AcsError("network down"),
        ):
            params, source = load_spec(refresh=True)
            self.assertGreaterEqual(len(params), 3000)
            self.assertTrue(source.startswith("fallback_bundled:"))

    def test_explicit_json_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            custom = Path(tmp) / "custom.json"
            fake_params = {f"Device.Test.P{i}": {"type": "string", "description": ""} for i in range(1005)}
            save_spec_json(fake_params, custom)
            loaded, source = load_spec(cache_path=custom, offline=True)
            self.assertEqual(len(loaded), 1005)
            self.assertEqual(source, f"explicit:{custom}")


class TestWalkerCheckpointAndCircuitBreaker(unittest.TestCase):
    def setUp(self):
        self.cpe = {
            "id": 101,
            "sn": "SEIG61500002",
            "modelRoot": "Device",
            "productClass": "G615",
            "software": "V1.0.0",
            "displayName": "SEIG61500002",
        }

    def test_offline_abort_and_resume_completes_without_false_positives(self):
        tree, values = _sample_tree_and_values()
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "run1"
            # 第一次运行：前 2 个叶子成功，第 3 个开始掉线，连续 2 次无响应即探活离线并熔断
            sess1 = MockSession(tree, values)
            sess1.offline_after_value_calls = 2
            cfg1 = WalkConfig(
                interval_ms=0,
                consecutive_fail_limit=2,
                max_offline_wait=0,
                checkpoint_prefix=prefix,
                retry_delay_sec=0.0,
            )
            with self.assertRaises(WalkAborted) as ctx:
                walk(sess1, self.cpe, config=cfg1)
            self.assertEqual(ctx.exception.completed, 2)
            self.assertEqual(ctx.exception.total, 6)
            self.assertTrue(CheckpointStore(prefix).exists())

            # 第二次运行：设备恢复在线，--resume 续扫应跳过前 2 个已完成叶子
            sess2 = MockSession(tree, values)
            cfg2 = WalkConfig(
                interval_ms=0,
                consecutive_fail_limit=2,
                max_offline_wait=0,
                checkpoint_prefix=prefix,
                resume=True,
                retry_delay_sec=0.0,
            )
            leaves, got_values, no_resp, faults = walk(sess2, self.cpe, config=cfg2)
            self.assertEqual(len(sess2.children_calls), 0, "续扫不应重复展开树")
            self.assertEqual(len(sess2.value_calls), 4, "续扫只应读取剩余 4 个叶子")
            self.assertEqual(len(leaves), 6)
            self.assertEqual(len(got_values), 5)
            self.assertEqual(len(faults), 1)
            self.assertEqual(len(no_resp), 0, "离线期失败节点不应被误报为无响应")
            self.assertFalse(CheckpointStore(prefix).exists(), "顺利完成后应默认清理断点")

    def test_temporary_offline_recovers_and_retests(self):
        tree, values = _sample_tree_and_values()
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "run_recover"
            sess = MockSession(tree, values)
            sess.offline_after_value_calls = 2
            sess.recover_on_probe_attempt = 2  # 第一次探活离线，第二次恢复在线
            cfg = WalkConfig(
                interval_ms=0,
                consecutive_fail_limit=2,
                max_offline_wait=5,
                checkpoint_prefix=prefix,
                retry_delay_sec=0.0,
                probe_backoff_base=0.05,
            )
            leaves, got_values, no_resp, faults = walk(sess, self.cpe, config=cfg)
            self.assertEqual(len(leaves), 6)
            self.assertEqual(len(got_values), 5)
            self.assertEqual(len(faults), 1)
            self.assertEqual(len(no_resp), 0, "短暂离线恢复后应重测而非误报无响应")
            self.assertGreaterEqual(sess.probe_calls, 2)

    def test_resume_rejects_software_version_change(self):
        tree, values = _sample_tree_and_values()
        with tempfile.TemporaryDirectory() as tmp:
            prefix = Path(tmp) / "run_sw"
            sess1 = MockSession(tree, values)
            sess1.offline_after_value_calls = 1
            cfg1 = WalkConfig(
                interval_ms=0,
                consecutive_fail_limit=2,
                max_offline_wait=0,
                checkpoint_prefix=prefix,
                retry_delay_sec=0.0,
            )
            with self.assertRaises(WalkAborted):
                walk(sess1, self.cpe, config=cfg1)

            upgraded_cpe = dict(self.cpe, software="V2.0.0")
            sess2 = MockSession(tree, values)
            with self.assertRaises(AcsError) as ctx:
                walk(
                    sess2,
                    upgraded_cpe,
                    config=WalkConfig(
                        interval_ms=0,
                        checkpoint_prefix=prefix,
                        resume=True,
                        retry_delay_sec=0.0,
                    ),
                )
            self.assertIn("固件版本已变化", str(ctx.exception))

            # force_resume 允许强制继续
            leaves, got_values, no_resp, faults = walk(
                sess2,
                upgraded_cpe,
                config=WalkConfig(
                    interval_ms=0,
                    checkpoint_prefix=prefix,
                    resume=True,
                    force_resume=True,
                    retry_delay_sec=0.0,
                ),
            )
            self.assertEqual(len(leaves), 6)
            self.assertEqual(len(no_resp), 0)

    def test_end_to_end_report_generation(self):
        tree, values = _sample_tree_and_values()
        spec, spec_source = load_spec(offline=True)
        sess = MockSession(tree, values)
        leaves, got_values, no_resp, faults = walk(
            sess,
            self.cpe,
            config=WalkConfig(interval_ms=0, retry_delay_sec=0.0),
        )
        report = build_report(
            self.cpe, leaves, got_values, no_resp, faults, spec, 1.2, spec_source=spec_source
        )
        self.assertEqual(report["schemaVersion"], 1)
        self.assertEqual(len(report["faults"]), 1)
        self.assertEqual(len(report["typeViolations"]), 1)
        html_out = render_html(report, "http://192.168.0.189")
        self.assertIn("SEIG61500002 问题节点", html_out)
        self.assertIn("Device.Time.CurrentLocalTime", html_out)
        self.assertIn("Device.PPP.Interface.1", html_out)
        pub = public_report(report, "http://192.168.0.189")
        self.assertEqual(pub["acs"], "http://192.168.0.189")
        # 确保可序列化为 JSON
        json.dumps(pub, ensure_ascii=False)

    def test_expand_retries_on_transient_no_response(self):
        tree, values = _sample_tree_and_values()

        class FlakyRootSession(MockSession):
            def __init__(self):
                super().__init__(tree, values)
                self.root_attempts = 0

            def children(self, cpe_id, path: str) -> dict:
                if path == "Device." and self.root_attempts == 0:
                    self.root_attempts += 1
                    return {"result": "fail", "msg": "设备无响应"}
                return super().children(cpe_id, path)

        sess = FlakyRootSession()
        leaves, got_values, no_resp, faults = walk(
            sess,
            self.cpe,
            config=WalkConfig(interval_ms=0, retry_delay_sec=0.0, expand_retries=2),
        )
        self.assertEqual(len(leaves), 6)
        self.assertEqual(len(no_resp), 0)
        self.assertEqual(len(faults), 1)


class TestCliSelfCheck(unittest.TestCase):
    def test_self_check_passes(self):
        self.assertEqual(audit.self_check(), 0)

    def test_default_output_in_project_reports_dir(self):
        out = audit.default_output("45564f4762900043")
        self.assertEqual(out.parent, REPO_ROOT / "reports")
        self.assertEqual(out.name, "45564f4762900043-问题节点.html")


if __name__ == "__main__":
    unittest.main(verbosity=2)
