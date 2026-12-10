#!/usr/bin/env python3
"""ACS HTTP 会话客户端：登录、设备定位、节点树展开、参数读取与轻量探活。"""

from __future__ import annotations

import base64
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

TRANSIENT_HTTP_CODES = {502, 503, 504}


class AcsError(Exception):
    """ACS 交互或鉴权异常。"""


def extract_json_array(text: str, marker: str):
    """从页面脚本中提取指定标记后的 JSON 数组。"""
    start = text.find(marker)
    if start < 0:
        return None
    begin = text.find("[", start)
    if begin < 0:
        return None
    depth = 0
    for index in range(begin, len(text)):
        char = text[index]
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[begin : index + 1])
                except json.JSONDecodeError:
                    return None
    return None


def sn_in_text(sn: str, text: str) -> bool:
    """按词边界匹配设备 SN，避免前缀误匹配。"""
    return re.search(rf"(?:^|[^\w]){re.escape(sn)}(?:$|[^\w])", text) is not None


class Session:
    """实验室 ACS 只读会话封装（带会话过期自动重登与瞬时网络重试）。"""

    def __init__(
        self,
        base: str,
        username: str,
        password: str,
        max_retries: int = 2,
        retry_backoff: float = 0.8,
    ):
        self.base = base.rstrip("/")
        self.username = username
        self.password = password
        self.max_retries = max(0, max_retries)
        self.retry_backoff = max(0.0, retry_backoff)
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())

    def login(self) -> None:
        self._request(
            "POST",
            "/user/login",
            {"username": self.username, "password": self.password, "language": "zh_CN"},
            20,
        )
        text, final = self._request("GET", "/mtree/dynamicTree", None, 20)
        if final == "login" or "var devices" not in text:
            raise AcsError("登录失败")

    def _request_once(
        self,
        method: str,
        path: str,
        form: dict | None,
        timeout: int,
    ) -> tuple[str, str]:
        url = self.base + path
        body = None
        headers = {}
        if form is not None:
            body = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        with self.opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            final = resp.geturl()
        text = raw.decode("utf-8", "replace")
        if "user/login" in final or (
            text.lstrip().startswith("<") and 'name="password"' in text[:2500]
        ):
            return text, "login"
        return text, final

    def _request(
        self,
        method: str,
        path: str,
        form: dict | None,
        timeout: int,
    ) -> tuple[str, str]:
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                return self._request_once(method, path, form, timeout)
            except urllib.error.HTTPError as exc:
                if exc.code in TRANSIENT_HTTP_CODES and attempt < self.max_retries:
                    last_exc = exc
                    time.sleep(self.retry_backoff * (2**attempt))
                    continue
                raise AcsError(f"ACS HTTP {exc.code} {path}") from exc
            except OSError as exc:
                if attempt < self.max_retries:
                    last_exc = exc
                    time.sleep(self.retry_backoff * (2**attempt))
                    continue
                raise AcsError(f"连接 ACS 失败：{exc}") from exc
        raise AcsError(f"连接 ACS 失败：{last_exc}")

    def _post(self, path: str, form: dict, timeout: int):
        text, final = self._request("POST", path, form, timeout)
        if final == "login":
            return {"_error": "login_page"}
        if text.lstrip().startswith("{") or text.lstrip().startswith("["):
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return {"_error": "bad_json", "_body": text[:300]}
        return "redirect" if text == "" else text

    def _get(self, path: str, timeout: int) -> str:
        text, final = self._request("GET", path, None, timeout)
        if final == "login":
            self.login()
            text, final = self._request("GET", path, None, timeout)
            if final == "login":
                raise AcsError("登录失败")
        return text

    def _post_json(self, path: str, form: dict, timeout: int) -> dict:
        data = self._post(path, form, timeout)
        if data == {"_error": "login_page"} or (
            isinstance(data, dict) and data.get("_error") == "login_page"
        ):
            self.login()
            data = self._post(path, form, timeout)
        if not isinstance(data, dict):
            return {"_error": "bad_response"}
        return data

    def find_cpe(self, sn: str) -> dict:
        """在动态设备列表中按 SN 定位 CPE 并读取基础信息。"""
        page = self._get("/mtree/dynamicTree", timeout=30)
        devices = extract_json_array(page, "var devices = ")
        if not devices:
            raise AcsError("读不到 ACS 设备列表")
        hits = []
        for device in devices:
            name = str(device.get("displayName") or "")
            if sn_in_text(sn, name):
                hits.append(device)
        if not hits:
            raise AcsError(f"设备列表里没有 SN {sn}")
        hits.sort(key=lambda item: 0 if str(item.get("statusClass")) == "online" else 1)
        chosen = hits[0]
        cpe_id = chosen.get("id")
        if cpe_id is None:
            raise AcsError(f"设备 {sn} 没有 cpeId")
        info = self._get(f"/mtree/getCpeNode?cpeId={cpe_id}", timeout=20)
        try:
            payload = json.loads(info)
        except json.JSONDecodeError as exc:
            raise AcsError("读设备信息失败") from exc
        if payload.get("result") != "success":
            raise AcsError("读设备信息失败")
        cpe = payload.get("cpe") or {}
        root = cpe.get("modelRoot") or "Device"
        return {
            "id": cpe_id,
            "sn": sn,
            "modelRoot": root,
            "displayName": chosen.get("displayName") or "",
            "status": chosen.get("statusClass") or "",
            "productClass": cpe.get("productClass") or "",
            "software": cpe.get("softwareVersion") or "",
        }

    def probe_cpe_online(self, cpe_id, sn: str | None = None) -> tuple[bool, str]:
        """轻量探测 CPE 在线状态，用于连续无响应时的熔断判定。"""
        try:
            if sn:
                page = self._get("/mtree/dynamicTree", timeout=15)
                devices = extract_json_array(page, "var devices = ") or []
                for device in devices:
                    if str(device.get("id")) == str(cpe_id) or sn_in_text(
                        sn, str(device.get("displayName") or "")
                    ):
                        status = str(device.get("statusClass") or "")
                        if status == "online":
                            return True, "online"
                        if status:
                            return False, status
            info = self._get(f"/mtree/getCpeNode?cpeId={cpe_id}", timeout=15)
            payload = json.loads(info)
            if payload.get("result") != "success":
                return False, "getCpeNode_failed"
            cpe = payload.get("cpe") or {}
            status = str(cpe.get("status") or cpe.get("statusClass") or "")
            if status.lower() in ("offline", "0", "false", "disconnected"):
                return False, status
            return True, status or "reachable"
        except (AcsError, json.JSONDecodeError, OSError) as exc:
            return False, f"probe_error: {exc}"

    def children(self, cpe_id, path: str) -> dict:
        """展开指定对象路径的直接子节点。"""
        encoded = base64.b64encode(path.encode()).decode()
        return self._post_json(
            f"/mtree/loadChildNode?cpeId={cpe_id}&path={encoded}",
            {},
            timeout=30,
        )

    def value(self, cpe_id, path: str) -> dict:
        """读取单个叶子节点的 GetParameterValues 结果。"""
        return self._post_json(
            f"/mtree/getValues?cpeId={cpe_id}",
            {"path": path, "type": "any", "instance": "", "setValue": ""},
            timeout=12,
        )
