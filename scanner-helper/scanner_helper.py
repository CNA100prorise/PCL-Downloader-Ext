#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PCL 多线程下载器 · 本地文件扫描助手（标准版，不含 ClamAV）。

只监听 127.0.0.1，提供两个接口：
  GET  /health  返回助手版本、已加载规则数和各静态检查库状态
  POST /scan    请求体为原始文件字节，响应 JSON：
                {ok, verdict, threats[], notes[], details, summary, partial, elapsedMs}

扫描引擎：
  - YARA-X：scanner-helper/rules/*.yar 规则（快捷方式/脚本下载执行/宏/RTF/测试文件等）
  - pefile：PE 头、节区熵、导入表（进程注入/网络下载 API 组合）、数字签名表
  - LnkParse3：解析 .lnk 的目标、参数、工作目录并判断可疑调用
  - oletools：检测 OLE / OOXML / RTF 中的 VBA 宏、自动执行入口与可疑关键字

全程只在本机处理临时文件，扫描后立即删除；不联网、不保留样本。
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import re
import sys
import tempfile
import time
import traceback
import warnings
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

VERSION = "1.0.0"
SERVICE_NAME = "pcl-scan-helper"
DEFAULT_PORT = 47821
MAX_BODY_BYTES = 80 * 1024 * 1024  # 扩展最多上传 64 MiB 采样，这里留余量
SCAN_SNIPPET_LIMIT = 64 * 1024 * 1024  # 供 pefile / LnkParse3 / oletools 解析的文件大小上限
YARA_RULES_DIR = Path(__file__).resolve().parent / "rules"

RULES = None
RULE_COUNT = 0
RULES_ERROR = ""
SCANNER = None  # yara_x.Scanner，延迟创建

_threat_counter = 0


def pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except Exception:
        return "unknown"


def load_yara():
    """编译 rules/ 下的全部 .yar 规则；失败时把原因暴露在 /health 中而不是直接崩溃。"""
    global RULES, RULE_COUNT, RULES_ERROR, SCANNER
    try:
        import yara_x  # noqa: F401
    except Exception as exc:  # pragma: no cover - 依赖缺失时
        RULES_ERROR = f"yara-x 未安装：{exc}"
        return
    if not YARA_RULES_DIR.is_dir():
        RULES_ERROR = f"规则目录不存在：{YARA_RULES_DIR}"
        return
    files = sorted(list(YARA_RULES_DIR.glob("*.yar")) + list(YARA_RULES_DIR.glob("*.yara")))
    if not files:
        RULES_ERROR = "规则目录为空"
        return
    try:
        compiler = yara_x.Compiler()
        for path in files:
            compiler.add_source(path.read_text(encoding="utf-8"))
        RULES = compiler.build()
        SCANNER = yara_x.Scanner(RULES)
        RULE_COUNT = count_rules(files)
        RULES_ERROR = ""
    except Exception as exc:
        RULES_ERROR = f"YARA 规则编译失败：{exc}"
        RULES = None
        SCANNER = None
        RULE_COUNT = 0


def count_rules(files):
    total = 0
    pattern = re.compile(r"^\s*(?:private\s+)?rule\s+\w+", re.MULTILINE)
    for path in files:
        try:
            total += len(pattern.findall(path.read_text(encoding="utf-8")))
        except Exception:
            pass
    return total


def add_threat(threats, engine, severity, name, title, detail=""):
    threats.append(
        {
            "engine": engine,
            "severity": severity if severity in ("malicious", "suspicious") else "suspicious",
            "name": name,
            "title": title,
            "detail": detail or title,
        }
    )


# ---------------------------------------------------------------------------
# YARA-X
# ---------------------------------------------------------------------------


def scan_yara(path: str, threats, notes, details):
    if RULES is None or SCANNER is None:
        if RULES_ERROR:
            notes.append(f"YARA-X 未启用：{RULES_ERROR}")
        return
    try:
        import yara_x

        scanner = yara_x.Scanner(RULES)
        try:
            scanner.set_timeout(15)
        except Exception:
            pass
        results = scanner.scan_file(path)
        matches = []
        for match in results.matching_rules:
            meta = dict(match.metadata)
            severity = str(meta.get("severity", "suspicious")).lower()
            title = str(meta.get("title") or match.identifier)
            description = str(meta.get("description") or "")
            add_threat(
                threats,
                "yara-x",
                severity,
                match.identifier,
                f"YARA 规则：{title}",
                description,
            )
            matches.append({"rule": match.identifier, "severity": severity, "title": title})
        details["yara"] = {"ruleCount": RULE_COUNT, "matches": matches}
    except Exception as exc:
        message = str(exc)
        if "can not open" in message or not os.path.exists(path):
            add_threat(
                threats,
                "yara-x",
                "suspicious",
                "scan-file-missing",
                "临时文件在扫描期间被移除",
                "扫描器无法读取临时文件，可能已被本机杀毒软件隔离：%s" % message[:160],
            )
        notes.append(f"YARA-X 扫描出错：{message}")
        details["yara"] = {"ruleCount": RULE_COUNT, "error": message}


# ---------------------------------------------------------------------------
# pefile
# ---------------------------------------------------------------------------

INJECTION_APIS = {
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
    "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "NtWriteVirtualMemory",
    "RtlCreateUserThread", "NtCreateThreadEx", "ZwWriteVirtualMemory",
}
NETWORK_APIS = {
    "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA", "InternetOpenUrlW",
    "InternetReadFile", "InternetReadFileExA", "InternetReadFileExW", "WinHttpSendRequest",
    "WinHttpOpen", "WinHttpConnect", "HttpSendRequestA", "HttpSendRequestW",
    "WSAStartup", "WSASocketA", "WSASocketW", "connect",
}


def analyze_pe(path: str, threats, notes, details):
    info = {"isPe": True, "signed": False, "machine": None, "sections": 0,
            "maxEntropy": 0.0, "importCount": 0, "suspiciousApis": []}
    try:
        import pefile
    except Exception as exc:
        notes.append(f"pefile 未安装：{exc}")
        return
    pe = None
    try:
        pe = pefile.PE(path, fast_load=True)
        try:
            pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
                ]
            )
        except Exception:
            pass

        info["machine"] = hex(int(pe.FILE_HEADER.Machine)) if pe.FILE_HEADER else None
        sections = list(pe.sections or [])
        info["sections"] = len(sections)
        entropies = []
        for section in sections:
            try:
                entropies.append((float(section.get_entropy()), int(section.SizeOfRawData)))
            except Exception:
                continue
        if entropies:
            info["maxEntropy"] = round(max(e[0] for e in entropies), 2)

        try:
            security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
            ]
            info["signed"] = bool(security and security.VirtualAddress and security.Size)
        except Exception:
            info["signed"] = False

        imports = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            for imp in entry.imports:
                if imp.name:
                    imports.append(imp.name.decode("utf-8", "ignore"))
        info["importCount"] = len(imports)
        api_names = set()
        for name in imports:
            base = name
            if base[-1:] in ("A", "W") and base[:-1] in (INJECTION_APIS | NETWORK_APIS):
                base = base[:-1]
            api_names.add(base)
        injection_found = sorted(api_names & INJECTION_APIS)
        network_found = sorted(api_names & NETWORK_APIS)
        info["suspiciousApis"] = sorted(injection_found + network_found)

        if injection_found and network_found:
            add_threat(
                threats,
                "pefile",
                "suspicious",
                "pe-inject-network",
                "PE 同时导入进程注入与网络下载相关 API",
                "导入表中出现进程注入类 API（%s）与网络类 API（%s），常见于木马加载器或下载器。"
                % ("、".join(injection_found[:4]), "、".join(network_found[:4])),
            )
        elif len(injection_found) >= 3:
            add_threat(
                threats,
                "pefile",
                "suspicious",
                "pe-injection-apis",
                "PE 导入多个进程注入相关 API",
                "导入表含 %s，可能用于向其他进程注入代码。" % "、".join(injection_found[:5]),
            )

        high_entropy_sections = [
            (ent, size) for ent, size in entropies if ent >= 7.3 and size >= 8192
        ]
        if high_entropy_sections and len(imports) <= 8:
            add_threat(
                threats,
                "pefile",
                "suspicious",
                "pe-packed",
                "PE 存在高熵节区且导入表很少（可能加壳/加密）",
                "最高节区熵 %.2f，导入函数仅 %d 个，可能是加壳或加密后的程序。"
                % (info["maxEntropy"], len(imports)),
            )

        if info["signed"]:
            notes.append("PE 带数字签名证书表。")
        else:
            notes.append("PE 未带数字签名（仅作提示，不单独判可疑）。")

        details["pe"] = {
            **info,
            "importsSample": sorted(api_names)[:20],
        }
    except Exception as exc:
        notes.append(f"PE 解析失败：{exc}")
        details["pe"] = {"isPe": True, "error": str(exc)}
    finally:
        try:
            if pe is not None:
                pe.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# LnkParse3
# ---------------------------------------------------------------------------

LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00"


def analyze_lnk(path: str, threats, notes, details):
    try:
        import LnkParse3
    except Exception as exc:
        notes.append(f"LnkParse3 未安装：{exc}")
        return
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with open(path, "rb") as fh:
                lnk = LnkParse3.lnk_file(fh)
                data = lnk.get_json() or {}
    except Exception as exc:
        notes.append(f"LNK 解析失败：{exc}")
        details["lnk"] = {"error": str(exc)}
        return

    link_info = data.get("link_info") or {}
    string_data = data.get("data") or {}
    target = str(link_info.get("local_base_path") or string_data.get("relative_path") or "")
    arguments = str(string_data.get("command_line_arguments") or "")
    working_dir = str(string_data.get("working_directory") or "")
    combined = f"{target} {arguments}".strip()
    low = combined.lower()

    indicators = []
    if re.search(r"powershell|pwsh", low):
        indicators.append("PowerShell")
    if re.search(r"(?:^|[\\/\s\"'])cmd(?:\.exe)?(?:$|\s\")", low):
        indicators.append("CMD")
    if re.search(r"mshta|rundll32|regsvr32|wscript|cscript|hh\.exe|msiexec", low):
        indicators.append("脚本宿主/系统程序")
    if re.search(r"https?://", low):
        indicators.append("远程地址")
    if re.search(
        r"(?:^|\s)(?:-w(?:indowstyle)?\s+hidden|-enc(?:odedcommand)?\b|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|bypass|executionpolicy)",
        low,
    ):
        indicators.append("隐藏/编码/下载执行参数")
    if re.search(r"\.(?:vbs|vbe|js|jse|wsf|hta|bat|cmd|ps1|scr|exe)\b", low):
        indicators.append("可执行或脚本目标")

    info = {
        "target": target[:300],
        "arguments": arguments[:500],
        "workingDirectory": working_dir[:300],
        "indicators": indicators,
    }
    details["lnk"] = info

    strong_script = re.search(r"powershell|pwsh|mshta|wscript|cscript", low) is not None
    strong_payload = re.search(
        r"(?:-w(?:indowstyle)?\s+hidden|-enc(?:odedcommand)?\b|frombase64string|downloadstring|downloadfile|invoke-expression|\biex\b|https?://)",
        low,
    ) is not None
    if strong_script and strong_payload:
        add_threat(
            threats,
            "lnkparse3",
            "malicious",
            "lnk-script-payload",
            "快捷方式调用脚本解释器并执行隐藏/编码/下载命令",
            "目标：%s；参数：%s；命中特征：%s"
            % (target or "（无）", arguments or "（无）", "、".join(indicators)),
        )
    elif len(indicators) >= 2:
        add_threat(
            threats,
            "lnkparse3",
            "suspicious",
            "lnk-suspicious-args",
            "快捷方式包含可疑目标或参数",
            "目标：%s；参数：%s；命中特征：%s"
            % (target or "（无）", arguments or "（无）", "、".join(indicators)),
        )
    elif re.search(r"https?://", low) and re.search(r"\\\\.*\\(?:cmd|powershell|mshta)", low):
        add_threat(
            threats,
            "lnkparse3",
            "suspicious",
            "lnk-remote-command",
            "快捷方式包含远程地址与命令解释器",
            "目标：%s；参数：%s" % (target or "（无）", arguments or "（无）"),
        )


# ---------------------------------------------------------------------------
# oletools（VBA 宏）
# ---------------------------------------------------------------------------

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def looks_like_office(path: str) -> bool:
    try:
        size = os.path.getsize(path)
        if size < 8 or size > SCAN_SNIPPET_LIMIT:
            return False
        with open(path, "rb") as fh:
            head = fh.read(8)
        if head == OLE_MAGIC:
            return True
        if head[:4] == b"PK\x03\x04":
            try:
                with zipfile.ZipFile(path) as zf:
                    names = set(zf.namelist())
                return any(
                    key in names
                    for key in (
                        "word/document.xml", "xl/workbook.xml", "ppt/presentation.xml",
                        "word/vbaProject.bin", "xl/vbaProject.bin", "ppt/vbaProject.bin",
                        "[Content_Types].xml",
                    )
                )
            except Exception:
                return False
        if head[:5].lower() == b"{\\rtf":
            return size <= 16 * 1024 * 1024
        return False
    except Exception:
        return False


def analyze_office(path: str, threats, notes, details):
    try:
        from oletools.olevba import VBA_Parser
    except Exception as exc:
        notes.append(f"oletools 未安装：{exc}")
        return
    info = {"hasMacros": False, "autoExec": [], "suspicious": [], "obfuscated": []}
    vp = None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            vp = VBA_Parser(path)
            if vp.detect_vba_macros():
                info["hasMacros"] = True
                try:
                    for entry in vp.analyze_macros():
                        kind, keyword, _desc = str(entry[0]), str(entry[1]), str(entry[2])
                        if kind == "AutoExec":
                            info["autoExec"].append(keyword)
                        elif kind == "Suspicious":
                            info["suspicious"].append(keyword)
                        elif kind in ("Hex String", "Base64 String", "VBA obfuscated Strings"):
                            info["obfuscated"].append(f"{kind}: {keyword}")
                except Exception as exc:
                    notes.append(f"宏分析部分失败：{exc}")
    except Exception as exc:
        notes.append(f"Office/宏解析跳过：{exc}")
        details["office"] = {**info, "error": str(exc)}
        return
    finally:
        try:
            if vp is not None:
                vp.close()
        except Exception:
            pass

    # 截断展示长度
    info["autoExec"] = info["autoExec"][:10]
    info["suspicious"] = info["suspicious"][:12]
    info["obfuscated"] = info["obfuscated"][:8]
    details["office"] = info

    if not info["hasMacros"]:
        return
    if not info["autoExec"] and not info["suspicious"] and not info["obfuscated"]:
        notes.append("文档包含 VBA 宏，但未发现自动执行入口或可疑关键字。")
        return

    signals = []
    if info["autoExec"]:
        signals.append("自动执行：%s" % "、".join(info["autoExec"][:4]))
    if info["suspicious"]:
        signals.append("可疑关键字：%s" % "、".join(info["suspicious"][:6]))
    if info["obfuscated"]:
        signals.append("混淆特征：%s" % "、".join(info["obfuscated"][:3]))

    if info["autoExec"] and len(info["suspicious"]) >= 2:
        add_threat(
            threats,
            "oletools",
            "malicious",
            "office-autoexec-macro",
            "Office 文档包含自动执行的高危宏",
            "宏会在打开文档时自动运行并调用可疑对象：" + "；".join(signals),
        )
    elif info["autoExec"] and info["suspicious"]:
        add_threat(
            threats,
            "oletools",
            "suspicious",
            "office-suspicious-macro",
            "Office 文档包含带可疑关键字的自动执行宏",
            "；".join(signals),
        )
    elif info["suspicious"] or info["obfuscated"]:
        add_threat(
            threats,
            "oletools",
            "suspicious",
            "office-obfuscated-macro",
            "Office 宏包含可疑调用或混淆特征",
            "；".join(signals),
        )


# ---------------------------------------------------------------------------
# 汇总扫描
# ---------------------------------------------------------------------------


def scan_file(path: str, original_name: str, partial: bool) -> dict:
    started = time.time()
    threats = []
    notes = []
    details = {}
    size = os.path.getsize(path)

    if size == 0:
        notes.append("文件为空（0 字节），未发现异常。")
        return {
            "ok": True,
            "verdict": "clean",
            "threats": [],
            "notes": notes,
            "details": {"size": 0},
            "summary": "未发现已知威胁（空文件）",
            "partial": False,
            "elapsedMs": 0,
        }

    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except Exception:
        head = b""

    if partial:
        notes.append("文件超过 64 MiB：扩展只上传头 48 MiB + 尾 16 MiB，以下结论基于采样内容。")

    scan_yara(path, threats, notes, details)

    if head[:2] == b"MZ":
        analyze_pe(path, threats, notes, details)
    elif head[:4] == b"PK\x03\x04" and not looks_like_office(path):
        details["pe"] = None
        notes.append("压缩包未解包（标准版不含 ClamAV 压缩包查杀）。")

    if head.startswith(LNK_MAGIC) or original_name.lower().endswith(".lnk"):
        analyze_lnk(path, threats, notes, details)

    if looks_like_office(path):
        analyze_office(path, threats, notes, details)

    # 去重（保留首次出现）
    seen = set()
    merged = []
    for item in threats:
        key = (item["engine"], item["name"], item["severity"], item["title"])
        if key in seen:
            continue
        seen.add(key)
        merged.append(item)

    if any(t["severity"] == "malicious" for t in merged):
        verdict = "malicious"
    elif any(t["severity"] == "suspicious" for t in merged):
        verdict = "suspicious"
    else:
        verdict = "clean"

    if verdict == "malicious":
        top = [t["title"] for t in merged if t["severity"] == "malicious"][:2]
        summary = "本地扫描发现危险：" + "；".join(top)
    elif verdict == "suspicious":
        top = [t["title"] for t in merged if t["severity"] == "suspicious"][:2]
        summary = "本地扫描发现可疑：" + "；".join(top)
    else:
        summary = "本地扫描未发现已知威胁"

    elapsed_ms = int((time.time() - started) * 1000)
    return {
        "ok": True,
        "verdict": verdict,
        "threats": merged,
        "notes": notes,
        "details": {
            "size": size,
            "headers": head.hex(),
            **details,
        },
        "summary": summary,
        "partial": bool(partial),
        "elapsedMs": elapsed_ms,
    }


# ---------------------------------------------------------------------------
# HTTP 服务
# ---------------------------------------------------------------------------

CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Filename, X-Partial, X-Original-Size",
    "Access-Control-Max-Age": "600",
}


class ScanHandler(BaseHTTPRequestHandler):
    server_version = f"{SERVICE_NAME}/{VERSION}"
    verbose = False

    def log_message(self, fmt, *args):  # noqa: N802
        if self.verbose:
            sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

    def _send_json(self, status: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in CORS_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_OPTIONS(self):  # noqa: N802
        self.send_response(204)
        for key, value in CORS_HEADERS.items():
            self.send_header(key, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if path in ("/health", "/"):
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": SERVICE_NAME,
                    "version": VERSION,
                    "rules": RULE_COUNT,
                    "rulesError": RULES_ERROR,
                    "engines": {
                        "yaraX": pkg_version("yara-x"),
                        "pefile": pkg_version("pefile"),
                        "LnkParse3": pkg_version("LnkParse3"),
                        "oletools": pkg_version("oletools"),
                    },
                    "maxPayloadBytes": MAX_BODY_BYTES,
                },
            )
            return
        self._send_json(404, {"ok": False, "error": "not found"})

    def do_POST(self):  # noqa: N802
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if path != "/scan":
            self._send_json(404, {"ok": False, "error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._send_json(411, {"ok": False, "error": "缺少 Content-Length"})
            return
        if length <= 0:
            self._send_json(400, {"ok": False, "error": "请求体为空"})
            return
        if length > MAX_BODY_BYTES:
            self._send_json(
                413,
                {"ok": False, "error": f"文件过大：{length} 字节，上限 {MAX_BODY_BYTES} 字节"},
            )
            return

        raw_name = unquote(self.headers.get("X-Filename", "") or "download.bin")
        original_name = os.path.basename(raw_name.replace("\\", "/")) or "download.bin"
        partial = self.headers.get("X-Partial", "") == "1"
        ext = os.path.splitext(original_name)[1].lower()
        if not re.fullmatch(r"\.[a-z0-9]{1,8}", ext):
            ext = ".bin"

        fd, temp_path = tempfile.mkstemp(prefix="pcl-scan-", suffix=ext)
        try:
            remaining = length
            with os.fdopen(fd, "wb") as out:
                while remaining > 0:
                    chunk = self.rfile.read(min(256 * 1024, remaining))
                    if not chunk:
                        break
                    out.write(chunk)
                    remaining -= len(chunk)
            result = scan_file(temp_path, original_name, partial)
            result["filename"] = original_name
            self._send_json(200, result)
        except Exception as exc:
            traceback.print_exc()
            self._send_json(500, {"ok": False, "error": f"扫描失败：{exc}"})
        finally:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def main(argv=None):
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="backslashreplace")
        except Exception:
            pass


    parser = argparse.ArgumentParser(description="PCL 多线程下载器 · 本地文件扫描助手")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认只监听本机 127.0.0.1）")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"监听端口（默认 {DEFAULT_PORT}）")
    parser.add_argument("--verbose", action="store_true", help="打印每条 HTTP 访问日志")
    args = parser.parse_args(argv)

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("[!] 安全提示：扫描助手只应监听本机地址 127.0.0.1。", file=sys.stderr)

    load_yara()
    ScanHandler.verbose = bool(args.verbose)
    httpd = ThreadingHTTPServer((args.host, args.port), ScanHandler)
    httpd.daemon_threads = True
    print(
        "[pcl-scan-helper] v%s 已启动：http://%s:%d  （YARA 规则 %d 条%s）"
        % (VERSION, args.host, args.port, RULE_COUNT, f"，错误：{RULES_ERROR}" if RULES_ERROR else ""),
        flush=True,
    )
    print("[pcl-scan-helper] 可用 Ctrl+C 停止；保持此窗口开启，扩展才能使用本地查杀。", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[pcl-scan-helper] 正在停止…", flush=True)
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
