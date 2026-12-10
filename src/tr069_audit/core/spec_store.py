#!/usr/bin/env python3
"""TR-181 2.11 数据模型解析与多级离线缓存管理。"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

from tr069_audit import DATA_DIR
from tr069_audit.adapters.acs_client import AcsError

TR181_VERSION = "tr-181-2-11-0"
TR181_URL = "https://cwmp-data-models.broadband-forum.org/tr-181-2-11-0.html"
TR181_CACHE = Path("/tmp/tr069-node-audit-tr-181-2-11-0.html")
BUNDLED_SPEC_PATH = DATA_DIR / "tr-181-2-11-0.json"
USER_SPEC_CACHE = Path.home() / ".cache" / "tr069-node-audit" / "tr-181-2-11-0.json"
MIN_EXPECTED_PARAMS = 1000


class ModelParser(HTMLParser):
    """解析 Broadband Forum TR-181 2.11 HTML 报告中的参数类型与描述。"""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.in_row = False
        self.row_class = ""
        self.capture = False
        self.skip_depth = 0
        self.cell_parts: list[str] = []
        self.cells: list[str] = []
        self.params: dict[str, dict] = {}

    def handle_starttag(self, tag, attrs):
        ad = dict(attrs)
        if tag == "tr":
            self.in_row = True
            self.row_class = ad.get("class", "")
            self.cells = []
        elif self.in_row and tag == "td" and self.skip_depth == 0 and not self.capture:
            self.capture = True
            self.cell_parts = []
        elif self.capture and tag == "td":
            self.skip_depth += 1
        elif self.capture and tag == "br":
            self.cell_parts.append(" ")
        elif self.capture and tag == "span" and ad.get("id", "").startswith("D.Device:2."):
            self.cell_parts.append("\x00" + ad["id"][len("D.Device:2.") :] + "\x00")

    def handle_endtag(self, tag):
        if tag == "td" and self.skip_depth:
            self.skip_depth -= 1
            return
        if tag == "td" and self.capture:
            text = re.sub(r"\s+", " ", "".join(self.cell_parts)).strip()
            self.cells.append(text)
            self.capture = False
        elif tag == "tr" and self.in_row:
            if self.row_class == "parameter" and len(self.cells) >= 6:
                self._store()
            self.in_row = False

    def handle_data(self, data):
        if self.capture and self.skip_depth == 0:
            self.cell_parts.append(data)

    def _store(self):
        match = re.search(r"\x00([^\x00]+)\x00", self.cells[0])
        path = match.group(1).strip() if match else ""
        if not path.startswith("Device"):
            return
        description = re.sub(r"\x00[^\x00]*\x00", "", self.cells[3]).strip()
        self.params[path] = {"type": self.cells[1], "description": description[:800]}


def load_model(html_text: str) -> dict[str, dict]:
    """从 TR-181 HTML 文本中解析参数字典。"""
    start = html_text.find('id="device211-data-model"')
    parser = ModelParser()
    parser.feed(html_text[start if start >= 0 else 0 :])
    if len(parser.params) < MIN_EXPECTED_PARAMS:
        raise AcsError("TR-181 2.11 报告解析失败")
    return parser.params


def _atomic_write_text(path: Path, content: str) -> None:
    """原子写入文本文件，避免中断导致缓存损坏。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, path)


def save_spec_json(params: dict[str, dict], out_path: Path) -> None:
    """将解析后的参数字典原子保存为紧凑 JSON 索引。"""
    payload = {
        "version": TR181_VERSION,
        "source": TR181_URL,
        "paramCount": len(params),
        "params": params,
    }
    _atomic_write_text(
        out_path,
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
    )


def _read_spec_file(path: Path) -> dict[str, dict]:
    """从本地 JSON 或 HTML 文件读取并校验参数字典。"""
    if path.suffix.lower() == ".json":
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AcsError(f"读取 TR-181 索引失败（{path}）：{exc}") from exc
        params = payload.get("params") if isinstance(payload, dict) else None
        if not isinstance(params, dict) or len(params) < MIN_EXPECTED_PARAMS:
            raise AcsError(f"TR-181 索引内容无效（{path}）")
        return params
    try:
        html_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise AcsError(f"读取 TR-181 HTML 缓存失败（{path}）：{exc}") from exc
    return load_model(html_text)


def _try_cache_user_json(params: dict[str, dict], target: Path = USER_SPEC_CACHE) -> None:
    try:
        save_spec_json(params, target)
    except OSError:
        # 缓存目录不可写时不影响主流程
        pass


def _download_from_network(
    url: str = TR181_URL,
    user_cache: Path = USER_SPEC_CACHE,
    legacy_html_cache: Path = TR181_CACHE,
    timeout: int = 60,
) -> dict[str, dict]:
    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8", "replace")
    except OSError as exc:
        raise AcsError(f"TR-181 2.11 报告下载失败：{exc}") from exc
    params = load_model(text)
    try:
        _atomic_write_text(legacy_html_cache, text)
    except OSError:
        pass
    _try_cache_user_json(params, user_cache)
    return params


def load_spec(
    cache_path: Path | str | None = None,
    refresh: bool = False,
    offline: bool = False,
    bundled_path: Path = BUNDLED_SPEC_PATH,
    user_cache: Path = USER_SPEC_CACHE,
    legacy_html_cache: Path = TR181_CACHE,
    url: str = TR181_URL,
) -> tuple[dict[str, dict], str]:
    """按多级优先级加载 TR-181 2.11 规范，返回 (params, source_desc)。

    优先级：
    1. 显式指定的 cache_path（.json 或 .html）
    2. 仓库预解析索引 data/tr-181-2-11-0.json（非 refresh）
    3. 用户持久化缓存 ~/.cache/tr069-node-audit/tr-181-2-11-0.json（非 refresh）
    4. 历史 /tmp HTML 缓存（非 refresh）
    5. 联网下载（非 offline），若 refresh 失败则尝试降级回本地缓存
    """
    if cache_path:
        explicit = Path(cache_path)
        if not explicit.exists():
            raise AcsError(f"指定的 TR-181 缓存文件不存在：{explicit}")
        return _read_spec_file(explicit), f"explicit:{explicit}"

    local_candidates = [
        ("bundled", bundled_path),
        ("user_cache", user_cache),
        ("legacy_html", legacy_html_cache),
    ]

    if not refresh:
        for label, candidate in local_candidates:
            if not candidate.exists():
                continue
            try:
                params = _read_spec_file(candidate)
                if label == "legacy_html":
                    _try_cache_user_json(params, user_cache)
                return params, f"{label}:{candidate}"
            except AcsError:
                continue

    if offline:
        raise AcsError(
            "离线模式下未找到可用的 TR-181 2.11 本地缓存（请通过 --model-cache 指定或关闭 --offline）"
        )

    try:
        params = _download_from_network(
            url=url,
            user_cache=user_cache,
            legacy_html_cache=legacy_html_cache,
        )
        return params, f"network:{url}"
    except AcsError as net_exc:
        if refresh:
            for label, candidate in local_candidates:
                if not candidate.exists():
                    continue
                try:
                    params = _read_spec_file(candidate)
                    print(
                        f"WARN refresh TR-181 失败（{net_exc}），降级使用本地缓存 {candidate}",
                        file=sys.stderr,
                        flush=True,
                    )
                    return params, f"fallback_{label}:{candidate}"
                except AcsError:
                    continue
        raise


def download_model() -> dict[str, dict]:
    """兼容旧版函数签名：优先命中本地缓存，未命中再联网下载。"""
    params, _ = load_spec()
    return params


def export_spec_json(html_path: Path, out_json_path: Path) -> int:
    """将本地 TR-181 HTML 报告转换为精简 JSON 索引并返回参数条数。"""
    params = _read_spec_file(html_path)
    save_spec_json(params, out_json_path)
    return len(params)
