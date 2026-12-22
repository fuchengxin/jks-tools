#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
jks_core.py - JKS 密钥与签名工具核心引擎
包含：
  - 系统工具自动发现 (JDK / Android SDK build-tools)
  - Windows DPAPI 安全加密存储 & 多项目签名预设管理 & 最近目录记忆
  - X.509 / JKS / PKCS12 / APK (V1/V2/V3/V3.1) / 鸿蒙 (.p7b / .hap / .app) 深度解析
  - APP 备案特征提取、证书有效期预警、签名一致性比对
  - APK 旧签名清理、4KB/16KB zipalign 对齐校验、Gradle signingConfigs 生成
"""

import base64
import ctypes
import faulthandler
import glob
import hashlib
import json
import logging
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import traceback
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from ctypes import wintypes
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, pkcs7
    HAS_CRYPTOGRAPHY = True
except Exception:
    HAS_CRYPTOGRAPHY = False

try:
    import certifi
except Exception:
    certifi = None


APP_TITLE = "JKS 密钥与签名工具"
APP_VERSION = "1.0.1"
TOOLS_VERSION = "2026.12-bt36.1.0-jre11"
DEFAULT_UPDATE_REPO = "fuchengxin/jks-tools"
CONFIG_PATH = os.path.join(
    os.environ.get("APPDATA", os.path.expanduser("~")),
    "jks_desktop_tool_config.json",
)
IPC_META_PATH = os.path.join(
    os.environ.get("APPDATA", os.path.expanduser("~")),
    "jks_desktop_tool_ipc.json",
)

_LOGGER = None
_LOG_DIR = ""
_ERROR_LOG_PATH = ""
_APP_LOG_PATH = ""
_FAULT_FILE = None

SENSITIVE_FLAGS = (
    "-storepass",
    "-keypass",
    "-new",
    "-srcstorepass",
    "-deststorepass",
    "-srckeypass",
    "-destkeypass",
)


# =============================================================================
# Windows 基础设施：DPI、隐藏控制台、DPAPI 加密
# =============================================================================
def enable_windows_dpi_awareness():
    """启用 Windows 高 DPI 感知，防止界面模糊。"""
    if sys.platform != "win32":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def get_subprocess_kwargs():
    """Windows 下隐藏子进程控制台黑框。"""
    kwargs = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return kwargs


def decode_bytes(data: bytes) -> str:
    """兼容 UTF-8 和中文 Windows GBK 输出解码。"""
    if not data:
        return ""
    for enc in ("utf-8", "gbk", "cp936", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def get_app_dir() -> str:
    """获取程序所在目录（兼容源码运行与 PyInstaller 打包后的 exe）。"""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def get_resource_path(filename: str) -> str:
    """获取打包内嵌资源路径。"""
    base = getattr(sys, "_MEIPASS", get_app_dir())
    return os.path.join(base, filename)


# =============================================================================
# 本地日志系统（app.log + error.log，自动脱敏密码与滚动切割）
# =============================================================================
def mask_cmd(cmd) -> list:
    """脱敏命令列表中的所有密码类参数，防止明文写入日志。"""
    masked = []
    skip_next = False
    for tok in cmd or []:
        s = str(tok)
        if skip_next:
            masked.append("******")
            skip_next = False
            continue
        if s.startswith("pass:"):
            masked.append("pass:******")
            continue
        if s.lower() in SENSITIVE_FLAGS:
            masked.append(s)
            skip_next = True
            continue
        masked.append(s)
    return masked


def format_cmd_for_log(cmd) -> str:
    """格式化脱敏后的命令行字符串。"""
    return " ".join(f'"{x}"' if (" " in x or "\t" in x) else x for x in mask_cmd(cmd))


def get_log_dir() -> str:
    """获取可写的本地日志目录：优先程序同目录 logs/，不可写时回退到 APPDATA。"""
    global _LOG_DIR
    if _LOG_DIR and os.path.isdir(_LOG_DIR):
        return _LOG_DIR

    candidates = [
        os.path.join(get_app_dir(), "logs"),
        os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "jks_desktop_tool", "logs"),
    ]
    for cand in candidates:
        try:
            os.makedirs(cand, exist_ok=True)
            probe = os.path.join(cand, ".write_test")
            with open(probe, "w", encoding="utf-8") as f:
                f.write("ok")
            os.remove(probe)
            _LOG_DIR = cand
            return _LOG_DIR
        except Exception:
            continue
    _LOG_DIR = os.path.join(os.path.expanduser("~"), "jks_tool_logs")
    os.makedirs(_LOG_DIR, exist_ok=True)
    return _LOG_DIR


def get_error_log_path() -> str:
    if _ERROR_LOG_PATH:
        return _ERROR_LOG_PATH
    return os.path.join(get_log_dir(), "error.log")


def get_app_log_path() -> str:
    if _APP_LOG_PATH:
        return _APP_LOG_PATH
    return os.path.join(get_log_dir(), "app.log")


def setup_logging() -> logging.Logger:
    """初始化本地滚动日志（app.log 全量运行日志 + error.log 专属错误日志）及全局异常钩子。"""
    global _LOGGER, _ERROR_LOG_PATH, _APP_LOG_PATH, _FAULT_FILE
    if _LOGGER is not None:
        return _LOGGER

    log_dir = get_log_dir()
    _APP_LOG_PATH = os.path.join(log_dir, "app.log")
    _ERROR_LOG_PATH = os.path.join(log_dir, "error.log")

    # 启用 faulthandler，发生 C 层/GIL 致命崩溃时也能将堆栈写入 error.log
    try:
        if _FAULT_FILE is None:
            _FAULT_FILE = open(_ERROR_LOG_PATH, "a", encoding="utf-8")
            faulthandler.enable(file=_FAULT_FILE, all_threads=True)
    except Exception:
        pass

    logger = logging.getLogger("jks_tool")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()

    fmt = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] [%(threadName)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    try:
        app_handler = RotatingFileHandler(
            _APP_LOG_PATH, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
        app_handler.setLevel(logging.INFO)
        app_handler.setFormatter(fmt)
        logger.addHandler(app_handler)

        err_handler = RotatingFileHandler(
            _ERROR_LOG_PATH, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
        err_handler.setLevel(logging.WARNING)
        err_handler.setFormatter(fmt)
        logger.addHandler(err_handler)
    except Exception:
        pass

    _LOGGER = logger

    # 捕获主线程未处理异常
    def _sys_excepthook(exc_type, exc_value, exc_tb):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        logger.critical("未捕获的主线程异常:\n%s", tb_text)

    # 捕获后台线程未处理异常
    def _threading_excepthook(args):
        tb_text = "".join(traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback))
        tname = getattr(args.thread, "name", "unknown")
        logger.critical("未捕获的后台线程异常 (%s):\n%s", tname, tb_text)

    sys.excepthook = _sys_excepthook
    if hasattr(threading, "excepthook"):
        threading.excepthook = _threading_excepthook

    logger.info(
        "=== 启动 %s v%s | OS=%s | Python=%s | Frozen=%s | AppDir=%s ===",
        APP_TITLE,
        APP_VERSION,
        platform.platform(),
        platform.python_version(),
        getattr(sys, "frozen", False),
        get_app_dir(),
    )
    return logger


def get_logger() -> logging.Logger:
    if _LOGGER is None:
        return setup_logging()
    return _LOGGER


def log_info(msg: str):
    try:
        get_logger().info("%s", msg)
    except Exception:
        pass


def log_warning(msg: str):
    try:
        get_logger().warning("%s", msg)
    except Exception:
        pass


def log_error(msg: str):
    try:
        get_logger().error("%s", msg)
    except Exception:
        pass


def log_exception(context: str, exc: BaseException = None):
    """记录带完整堆栈的异常到 error.log 和 app.log。"""
    try:
        logger = get_logger()
        if exc is not None:
            tb_text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
            logger.error("%s: %s\n%s", context, exc, tb_text.rstrip())
        else:
            logger.exception("%s", context)
    except Exception:
        pass


def run_process(cmd, input_bytes=None, timeout=240):
    """同步运行子进程并返回 (returncode, stdout_bytes, stderr_bytes)，失败时自动脱敏记录日志。"""
    kwargs = get_subprocess_kwargs()
    if input_bytes is None:
        kwargs["stdin"] = subprocess.DEVNULL
    else:
        kwargs["input"] = input_bytes
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            **kwargs,
        )
    except subprocess.TimeoutExpired as e:
        log_error(f"子进程执行超时 ({timeout}s) | cmd={format_cmd_for_log(cmd)}")
        raise TimeoutError(f"外部命令执行超时（>{timeout}秒），详见错误日志。") from e
    except Exception as e:
        log_exception(f"子进程启动失败 | cmd={format_cmd_for_log(cmd)}", e)
        raise

    if proc.returncode != 0:
        out_preview = decode_bytes(proc.stdout).strip()[:2000]
        err_preview = decode_bytes(proc.stderr).strip()[:2000]
        log_warning(
            f"外部命令返回非 0 退出码 ({proc.returncode}) | cmd={format_cmd_for_log(cmd)}"
            + (f"\n[stderr] {err_preview}" if err_preview else "")
            + (f"\n[stdout] {out_preview}" if out_preview else "")
        )
    return proc.returncode, proc.stdout, proc.stderr


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def dpapi_encrypt(plaintext: str) -> str:
    """使用 Windows DPAPI（绑定当前系统用户）加密密码，避免明文存储。"""
    if not plaintext:
        return ""
    if sys.platform != "win32":
        return "b64:" + base64.b64encode(plaintext.encode("utf-8")).decode("ascii")
    try:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        raw = plaintext.encode("utf-8")
        buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = _DATA_BLOB(len(raw), buf)
        out_blob = _DATA_BLOB()

        # CRYPTPROTECT_UI_FORBIDDEN = 0x01
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            None,
            None,
            None,
            None,
            0x01,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise OSError("CryptProtectData failed")
        try:
            enc = ctypes.string_at(out_blob.pbData, out_blob.cbData)
            return "dpapi:" + base64.b64encode(enc).decode("ascii")
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return "b64:" + base64.b64encode(plaintext.encode("utf-8")).decode("ascii")


def dpapi_decrypt(ciphertext: str) -> str:
    """解密由 dpapi_encrypt 保存的密码。"""
    if not ciphertext:
        return ""
    if ciphertext.startswith("b64:"):
        try:
            return base64.b64decode(ciphertext[4:]).decode("utf-8")
        except Exception:
            return ""
    if ciphertext.startswith("dpapi:") and sys.platform == "win32":
        try:
            crypt32 = ctypes.windll.crypt32
            kernel32 = ctypes.windll.kernel32
            kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            kernel32.LocalFree.restype = ctypes.c_void_p

            raw = base64.b64decode(ciphertext[6:])
            buf = ctypes.create_string_buffer(raw, len(raw))
            in_blob = _DATA_BLOB(len(raw), buf)
            out_blob = _DATA_BLOB()

            ok = crypt32.CryptUnprotectData(
                ctypes.byref(in_blob),
                None,
                None,
                None,
                None,
                0x01,
                ctypes.byref(out_blob),
            )
            if not ok:
                return ""
            try:
                dec = ctypes.string_at(out_blob.pbData, out_blob.cbData)
                return dec.decode("utf-8")
            finally:
                kernel32.LocalFree(out_blob.pbData)
        except Exception:
            return ""
    return ciphertext


# =============================================================================
# 外部工具发现与完整配置（工具路径 + 签名预设 + 最近目录）
# =============================================================================
TOOL_KEYS = ("java", "keytool", "jarsigner", "apksigner", "zipalign", "aapt2", "adb")


def discover_bundled_tools(app_dir: str = None) -> dict:
    """检查程序同目录下是否存在便携工具包 `tools/`，返回找到的内置工具路径。"""
    base_dir = os.path.abspath(app_dir) if app_dir else get_app_dir()
    tools_dir = os.path.join(base_dir, "tools")
    found = {k: "" for k in TOOL_KEYS}
    if not os.path.isdir(tools_dir):
        return found

    is_win = sys.platform == "win32"
    candidates_map = {
        "java": [
            os.path.join(tools_dir, "jre", "bin", "java.exe" if is_win else "java"),
            os.path.join(tools_dir, "jdk", "bin", "java.exe" if is_win else "java"),
        ],
        "keytool": [
            os.path.join(tools_dir, "jre", "bin", "keytool.exe" if is_win else "keytool"),
            os.path.join(tools_dir, "jdk", "bin", "keytool.exe" if is_win else "keytool"),
        ],
        "jarsigner": [
            os.path.join(tools_dir, "jre", "bin", "jarsigner.exe" if is_win else "jarsigner"),
            os.path.join(tools_dir, "jdk", "bin", "jarsigner.exe" if is_win else "jarsigner"),
        ],
        "apksigner": [
            os.path.join(tools_dir, "build-tools", "apksigner.jar"),
            os.path.join(tools_dir, "build-tools", "lib", "apksigner.jar"),
            os.path.join(tools_dir, "build-tools", "apksigner.bat" if is_win else "apksigner"),
            os.path.join(tools_dir, "apksigner.jar"),
        ],
        "zipalign": [
            os.path.join(tools_dir, "build-tools", "zipalign.exe" if is_win else "zipalign"),
            os.path.join(tools_dir, "zipalign.exe" if is_win else "zipalign"),
        ],
        "aapt2": [
            os.path.join(tools_dir, "build-tools", "aapt2.exe" if is_win else "aapt2"),
            os.path.join(tools_dir, "aapt2.exe" if is_win else "aapt2"),
        ],
        "adb": [
            os.path.join(tools_dir, "platform-tools", "adb.exe" if is_win else "adb"),
            os.path.join(tools_dir, "adb.exe" if is_win else "adb"),
        ],
    }
    for key, paths in candidates_map.items():
        for p in paths:
            if os.path.isfile(p):
                found[key] = os.path.normpath(p)
                break
    return found


def has_bundled_tools(app_dir: str = None) -> bool:
    """判断当前运行目录是否带有便携 `tools/` 工具链。"""
    return any(discover_bundled_tools(app_dir).values())


def discover_tools(app_dir: str = None) -> dict:
    """自动检测便携目录 `tools/` 与系统中的 java、keytool、jarsigner、apksigner、zipalign、aapt2、adb。"""
    # 0. 优先检测程序同目录随包的便携 tools/ 目录（绿包开箱即用，不受系统旧版 Java/PATH 干扰）
    found = discover_bundled_tools(app_dir)

    # 1. 再从 PATH 查找尚未找到的工具（java 排除旧版 Oracle javapath，优先与 JDK/keytool 匹配）
    for name in TOOL_KEYS:
        if found[name]:
            continue
        p = shutil.which(name)
        if p:
            if name == "java" and "oracle\\java\\javapath" in p.lower():
                continue
            found[name] = p

    # 2. 查找 JDK 工具 (java / keytool / jarsigner)
    jdk_bin_candidates = []
    for env_var in ("JAVA_HOME", "JDK_HOME"):
        val = os.environ.get(env_var)
        if val:
            jdk_bin_candidates.append(os.path.join(val, "bin"))

    jdk_patterns = [
        r"C:\Program Files\Java\*\bin",
        r"C:\Program Files\Eclipse Adoptium\*\bin",
        r"C:\Program Files\Microsoft\jdk*\bin",
        r"C:\Program Files\Android\Android Studio\jbr\bin",
        r"D:\Android\Android Studio*\jbr\bin",
        r"D:\Android\Andro Studio*\jbr\bin",
        r"D:\Java\*\bin",
    ]
    for pattern in jdk_patterns:
        jdk_bin_candidates.extend(glob.glob(pattern))

    jdk_bin_candidates = sorted(
        set(jdk_bin_candidates),
        key=lambda p: [int(x) for x in re.findall(r"\d+", p)] or [0],
        reverse=True,
    )

    if found["keytool"] and os.path.isfile(found["keytool"]):
        kt_dir = os.path.dirname(found["keytool"])
        if kt_dir in jdk_bin_candidates:
            jdk_bin_candidates.remove(kt_dir)
        jdk_bin_candidates.insert(0, kt_dir)

    for tool_name in ("java", "keytool", "jarsigner"):
        if found[tool_name] and os.path.isfile(found[tool_name]):
            continue
        exe = f"{tool_name}.exe" if sys.platform == "win32" else tool_name
        for bdir in jdk_bin_candidates:
            candidate = os.path.join(bdir, exe)
            if os.path.isfile(candidate):
                found[tool_name] = candidate
                break

    if not found["java"]:
        p = shutil.which("java")
        if p:
            found["java"] = p

    # 3. 查找 Android SDK build-tools (apksigner / zipalign / aapt2)
    sdk_roots = []
    for env_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(env_var)
        if val:
            sdk_roots.append(val)

    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        sdk_roots.append(os.path.join(local_app, "Android", "Sdk"))
    sdk_roots.extend(
        [
            r"D:\Android\AndroidSDK",
            r"D:\Android\Sdk",
            r"C:\Android\Sdk",
            r"C:\Android\AndroidSDK",
        ]
    )

    bt_dirs = []
    for root in sdk_roots:
        bt_parent = os.path.join(root, "build-tools")
        if os.path.isdir(bt_parent):
            for entry in os.listdir(bt_parent):
                full = os.path.join(bt_parent, entry)
                if os.path.isdir(full):
                    bt_dirs.append(full)

    bt_dirs = sorted(
        set(bt_dirs),
        key=lambda p: [int(x) for x in re.findall(r"\d+", os.path.basename(p))] or [0],
        reverse=True,
    )

    name_map = {
        "apksigner": ("apksigner.bat", "apksigner.exe", "apksigner") if sys.platform == "win32" else ("apksigner",),
        "zipalign": ("zipalign.exe", "zipalign") if sys.platform == "win32" else ("zipalign",),
        "aapt2": ("aapt2.exe", "aapt.exe", "aapt2", "aapt") if sys.platform == "win32" else ("aapt2", "aapt"),
    }

    for tool_key, names in name_map.items():
        if found[tool_key]:
            continue
        for bdir in bt_dirs:
            for nm in names:
                c = os.path.join(bdir, nm)
                if os.path.isfile(c):
                    found[tool_key] = c
                    break
            if found[tool_key]:
                break

    # 4. 查找 Android SDK platform-tools (adb)
    if not found["adb"]:
        adb_names = ("adb.exe", "adb") if sys.platform == "win32" else ("adb",)
        for root in sdk_roots:
            pt_dir = os.path.join(root, "platform-tools")
            if os.path.isdir(pt_dir):
                for nm in adb_names:
                    c = os.path.join(pt_dir, nm)
                    if os.path.isfile(c):
                        found["adb"] = c
                        break
            if found["adb"]:
                break

    return found


def load_full_config() -> dict:
    """加载完整应用配置（兼容 v1.x 扁平工具路径格式；便携目录存在 tools/ 时优先自动接入）。"""
    bundled_tools = discover_bundled_tools()
    auto_tools = discover_tools()
    cfg = {
        "tools": dict(auto_tools),
        "profiles": [],
        "last_dirs": {},
        "theme": {"mode": "system"},
        "close_to_tray": True,
        "update": {
            "repo": DEFAULT_UPDATE_REPO,
            "auto_check": True,
            "mirror_prefix": "",
        },
    }
    if os.path.isfile(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                saved = json.load(f)
            if isinstance(saved, dict):
                # 兼容旧版顶层直接存 tool 路径的格式
                saved_tools = saved.get("tools", saved)
                if isinstance(saved_tools, dict):
                    for k in TOOL_KEYS:
                        val = saved_tools.get(k)
                        if val and os.path.isfile(val):
                            # 若旧配置存的是 Oracle Java 8 javapath，而自动检测到了 JDK 11+，自动升级
                            if k == "java" and "oracle\\java\\javapath" in val.lower() and auto_tools.get("java") and "oracle\\java\\javapath" not in auto_tools["java"].lower():
                                continue
                            # 若旧配置指向已移走/旧版便携目录，或当前运行在绿色便携版下且旧配置也是其他目录的 tools/，优先使用当前目录 tools/
                            if bundled_tools.get(k) and (os.sep + "tools" + os.sep) in val.lower():
                                continue
                            cfg["tools"][k] = val
                if isinstance(saved.get("profiles"), list):
                    cfg["profiles"] = saved["profiles"]
                if isinstance(saved.get("last_dirs"), dict):
                    cfg["last_dirs"] = saved["last_dirs"]
                if isinstance(saved.get("theme"), dict):
                    m = saved["theme"].get("mode", "system")
                    cfg["theme"] = {"mode": m if m in ("system", "light", "dark") else "system"}
                if "close_to_tray" in saved:
                    cfg["close_to_tray"] = bool(saved["close_to_tray"])
                if isinstance(saved.get("update"), dict):
                    u = saved["update"]
                    repo = validate_repo_slug(u.get("repo", DEFAULT_UPDATE_REPO)) or DEFAULT_UPDATE_REPO
                    cfg["update"] = {
                        "repo": repo,
                        "auto_check": bool(u.get("auto_check", True)),
                        "mirror_prefix": str(u.get("mirror_prefix", "") or "").strip(),
                    }
        except Exception:
            pass
    return cfg


def save_full_config(cfg: dict):
    try:
        os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def serialize_profile(name: str, ks_path: str, storepass: str, alias: str, same_pass: bool, keypass: str, note: str = "") -> dict:
    """将签名预设序列化为安全存储字典（密码经 DPAPI 加密）。"""
    return {
        "name": name.strip(),
        "ks_path": ks_path.strip(),
        "storepass_enc": dpapi_encrypt(storepass),
        "alias": alias.strip(),
        "same_pass": bool(same_pass),
        "keypass_enc": "" if same_pass else dpapi_encrypt(keypass),
        "note": note.strip(),
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
    }


def deserialize_profile(raw: dict) -> dict:
    """读取签名预设并解密密码。"""
    same_pass = bool(raw.get("same_pass", True))
    sp = dpapi_decrypt(raw.get("storepass_enc", ""))
    kp = sp if same_pass else dpapi_decrypt(raw.get("keypass_enc", ""))
    return {
        "name": raw.get("name", ""),
        "ks_path": raw.get("ks_path", ""),
        "storepass": sp,
        "alias": raw.get("alias", ""),
        "same_pass": same_pass,
        "keypass": kp,
        "note": raw.get("note", ""),
        "updated_at": raw.get("updated_at", ""),
    }


# =============================================================================
# 证书、指纹、备案信息、有效期预警解析
# =============================================================================
def escape_dname_value(value: str) -> str:
    """转义 keytool -dname 中可能引起解析错误的特殊字符。"""
    special = r',+"<>;'
    value = value.replace("\\", "\\\\")
    for ch in special:
        value = value.replace(ch, f"\\{ch}")
    return value.strip()


def format_colon_hex(hex_str: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", hex_str).upper()
    return ":".join(h[i : i + 2] for i in range(0, len(h), 2))


def compute_cert_hashes_from_der(der_bytes: bytes) -> dict:
    md5_hex = hashlib.md5(der_bytes).hexdigest()
    sha1_hex = hashlib.sha1(der_bytes).hexdigest()
    sha256_hex = hashlib.sha256(der_bytes).hexdigest()
    return {
        "md5_colon": format_colon_hex(md5_hex),
        "md5_lower": md5_hex.lower(),
        "md5_upper": md5_hex.upper(),
        "sha1_colon": format_colon_hex(sha1_hex),
        "sha1_plain": sha1_hex.upper(),
        "sha256_colon": format_colon_hex(sha256_hex),
        "sha256_plain": sha256_hex.upper(),
    }


def compute_cert_expiry_status(valid_until_str: str = "", valid_until_ts: float = None):
    """
    评估证书有效期预警状态。
    返回 (level, message): level in ("ok", "warning", "expired", "unknown")
    """
    dt_end = None
    if valid_until_ts is not None:
        try:
            dt_end = datetime.fromtimestamp(float(valid_until_ts), tz=timezone.utc)
        except Exception:
            dt_end = None

    if dt_end is None and valid_until_str:
        s = valid_until_str.strip()
        for fmt in (
            "%Y-%m-%d %H:%M:%S UTC",
            "%Y-%m-%d %H:%M:%S",
            "%a %b %d %H:%M:%S %Z %Y",
            "%a %b %d %H:%M:%S CST %Y",
            "%a %b %d %H:%M:%S UTC %Y",
            "%a %b %d %H:%M:%S GMT %Y",
        ):
            try:
                dt_end = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
                break
            except ValueError:
                continue
        if dt_end is None:
            # 去除未知时区缩写如 "Tue Dec 15 11:30:00 GMT+08:00 2051"
            s2 = re.sub(r"\s+[A-Z]{2,5}(?:[+-]\d{2}:?\d{2})?\s+(\d{4})$", r" \1", s)
            try:
                dt_end = datetime.strptime(s2, "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
            except ValueError:
                pass

    if dt_end is None:
        return "unknown", ""

    now = datetime.now(timezone.utc)
    days_left = (dt_end - now).days
    if days_left < 0:
        return "expired", f"✘ 证书已过期（已过期 {abs(days_left)} 天）"
    if days_left <= 365:
        return "warning", f"⚠ 即将过期（仅剩 {days_left} 天，不足 1 年）"
    years = days_left / 365.25
    return "ok", f"✔ 有效期内（剩余 {days_left} 天 / 约 {years:.1f} 年）"


def parse_der_cert_details(der_bytes: bytes) -> dict:
    """使用 cryptography 解析 DER 证书元数据及 APP 备案所需公钥格式。"""
    info = compute_cert_hashes_from_der(der_bytes)
    info.setdefault("pubkey_modulus_dec", "")
    info.setdefault("pubkey_modulus_hex", "")
    info.setdefault("pubkey_raw_hex", "")
    info.setdefault("pubkey_spki_hex", "")
    info.setdefault("pubkey_pem", "")
    info.setdefault("pubkey_exponent", "")
    info.setdefault("is_ca", False)
    info.setdefault("valid_until_ts", None)
    if not HAS_CRYPTOGRAPHY:
        return info
    try:
        cert = x509.load_der_x509_certificate(der_bytes)
        info["owner"] = cert.subject.rfc4514_string()
        info["issuer"] = cert.issuer.rfc4514_string()
        info["serial"] = format(cert.serial_number, "x").upper()
        try:
            nb = cert.not_valid_before_utc
            na = cert.not_valid_after_utc
        except AttributeError:
            nb = cert.not_valid_before.replace(tzinfo=timezone.utc)
            na = cert.not_valid_after.replace(tzinfo=timezone.utc)
        info["valid_from"] = nb.strftime("%Y-%m-%d %H:%M:%S UTC")
        info["valid_until"] = na.strftime("%Y-%m-%d %H:%M:%S UTC")
        info["valid_until_ts"] = na.timestamp()

        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            info["is_ca"] = bool(bc.ca)
        except Exception:
            info["is_ca"] = False

        pub = cert.public_key()
        key_size = getattr(pub, "key_size", "")
        key_type = type(pub).__name__.replace("_", "").replace("PublicKey", "")
        info["public_key"] = f"{key_type} {key_size}-bit" if key_size else key_type

        try:
            spki_der = pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            info["pubkey_spki_hex"] = spki_der.hex().upper()
            spki_pem = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
            info["pubkey_pem"] = spki_pem.decode("ascii").strip()
        except Exception:
            pass

        if isinstance(pub, rsa.RSAPublicKey):
            nums = pub.public_numbers()
            info["pubkey_modulus_dec"] = str(nums.n)
            info["pubkey_modulus_hex"] = format(nums.n, "X")
            info["pubkey_exponent"] = str(nums.e)
            try:
                info["pubkey_raw_hex"] = pub.public_bytes(Encoding.DER, PublicFormat.PKCS1).hex().upper()
            except Exception:
                info["pubkey_raw_hex"] = info["pubkey_modulus_hex"]
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            try:
                uncompressed = pub.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint).hex().upper()
                info["pubkey_modulus_hex"] = uncompressed
                info["pubkey_raw_hex"] = uncompressed
            except Exception:
                info["pubkey_modulus_hex"] = info["pubkey_spki_hex"]
                info["pubkey_raw_hex"] = info["pubkey_spki_hex"]
        else:
            info["pubkey_modulus_hex"] = info["pubkey_spki_hex"]
            info["pubkey_raw_hex"] = info["pubkey_spki_hex"]

        sig_alg = cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else ""
        info["sig_alg"] = f"{sig_alg} ({cert.signature_algorithm_oid._name})" if sig_alg else cert.signature_algorithm_oid._name
    except Exception:
        pass
    return info


# =============================================================================
# APK (V1 / V2 / V3 / V3.1) 与 鸿蒙 (.p7b / .hap / .app) 解析
# =============================================================================
def _read_len_prefixed_items(buf: bytes) -> list:
    items = []
    pos = 0
    total = len(buf)
    while pos + 4 <= total:
        length = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        if pos + length > total:
            break
        items.append(buf[pos : pos + length])
        pos += length
    return items


def _find_zip_cd_offset(file_path: str):
    """返回 (file_size, cd_offset) 或 (file_size, None)。"""
    file_size = os.path.getsize(file_path)
    if file_size < 22:
        return file_size, None
    with open(file_path, "rb") as f:
        search_len = min(file_size, 65557)
        f.seek(file_size - search_len)
        tail = f.read(search_len)
        eocd_idx = tail.rfind(b"PK\x05\x06")
        if eocd_idx == -1 or eocd_idx + 22 > len(tail):
            return file_size, None
        cd_offset = struct.unpack_from("<I", tail, eocd_idx + 16)[0]
        if cd_offset < 32 or cd_offset > file_size:
            return file_size, None
        return file_size, cd_offset


def _extract_v2_v3_certs_from_apk(apk_path: str) -> list:
    """纯 Python 解析 APK Signing Block (V2 / V3 / V3.1) 提取签名者叶证书 DER 字节。"""
    certs = []
    try:
        _, cd_offset = _find_zip_cd_offset(apk_path)
        if not cd_offset:
            return certs
        with open(apk_path, "rb") as f:
            f.seek(cd_offset - 24)
            footer = f.read(24)
            if len(footer) != 24 or footer[8:24] != b"APK Sig Block 42":
                return certs
            block_size = struct.unpack_from("<Q", footer, 0)[0]
            block_start = cd_offset - block_size - 8
            if block_start < 0 or block_size < 24:
                return certs
            f.seek(block_start)
            size_top = struct.unpack("<Q", f.read(8))[0]
            if size_top != block_size:
                return certs
            pairs_data = f.read(block_size - 24)

        scheme_blocks = {}
        pos = 0
        total = len(pairs_data)
        while pos + 12 <= total:
            pair_len = struct.unpack_from("<Q", pairs_data, pos)[0]
            pos += 8
            if pair_len < 4 or pos + pair_len > total:
                break
            pair_id = struct.unpack_from("<I", pairs_data, pos)[0]
            pair_val = pairs_data[pos + 4 : pos + pair_len]
            pos += pair_len
            if pair_id in (0x7109871A, 0xF05368C0, 0x1B93AD61):
                scheme_blocks[pair_id] = pair_val

        for sid in (0x1B93AD61, 0xF05368C0, 0x7109871A):
            val = scheme_blocks.get(sid)
            if not val:
                continue
            signers_seq = _read_len_prefixed_items(val)
            if not signers_seq:
                continue
            for signer in _read_len_prefixed_items(signers_seq[0]):
                signer_parts = _read_len_prefixed_items(signer)
                if not signer_parts:
                    continue
                sd_parts = _read_len_prefixed_items(signer_parts[0])
                if len(sd_parts) >= 2:
                    cert_list = _read_len_prefixed_items(sd_parts[1])
                    if cert_list:
                        certs.append(cert_list[0])
    except Exception:
        pass
    return certs


def extract_apk_certs_der(apk_path: str) -> list:
    """从 APK 提取签名证书 DER 字节（兼容 V1 PKCS#7 与 V2/V3/V3.1 Signing Block）。"""
    found = []
    seen_sha256 = set()

    def add_der(der_b: bytes):
        if not der_b or der_b[:1] != b"\x30":
            return
        fp = hashlib.sha256(der_b).hexdigest()
        if fp not in seen_sha256:
            seen_sha256.add(fp)
            found.append(der_b)

    for der_b in _extract_v2_v3_certs_from_apk(apk_path):
        add_der(der_b)

    if HAS_CRYPTOGRAPHY:
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                for name in zf.namelist():
                    upper = name.upper()
                    if upper.startswith("META-INF/") and "/" not in name[9:] and upper.endswith((".RSA", ".DSA", ".EC")):
                        raw = zf.read(name)
                        try:
                            p7_certs = pkcs7.load_der_pkcs7_certificates(raw)
                            ordered = sorted(
                                p7_certs,
                                key=lambda c: bool(
                                    c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
                                    if any(ext.oid == x509.oid.ExtensionOID.BASIC_CONSTRAINTS for ext in c.extensions)
                                    else False
                                ),
                            )
                            for c in ordered:
                                add_der(c.public_bytes(Encoding.DER))
                        except Exception:
                            pass
        except Exception:
            pass

    return found


def extract_apk_badging(apk_path: str, tool_paths: dict) -> dict:
    """使用 aapt2 / aapt 提取 APK 包名、应用名称与版本信息。"""
    meta = {"package_name": "", "version_code": "", "version_name": "", "app_label": "", "raw": ""}
    aapt = tool_paths.get("aapt2", "")
    if not aapt or not os.path.isfile(aapt):
        return meta
    try:
        rc, out_b, _ = run_process([aapt, "dump", "badging", apk_path])
        out_s = decode_bytes(out_b)
        if rc == 0 and out_s:
            meta["raw"] = out_s
            m = re.search(r"package:\s+name='([^']+)'", out_s)
            if m:
                meta["package_name"] = m.group(1).strip()
            m = re.search(r"versionCode='([^']*)'", out_s)
            if m:
                meta["version_code"] = m.group(1).strip()
            m = re.search(r"versionName='([^']*)'", out_s)
            if m:
                meta["version_name"] = m.group(1).strip()
            m = re.search(r"application-label-zh-CN:'([^']*)'", out_s) or re.search(r"application-label:'([^']*)'", out_s)
            if m:
                meta["app_label"] = m.group(1).strip()
    except Exception:
        pass
    return meta


def _extract_json_from_bytes(data: bytes):
    """从二进制数据（如鸿蒙 .p7b PKCS#7 包裹内容）中定位并解析内嵌 JSON 对象。"""
    # 1. 若本身就是 JSON
    try:
        s = data.decode("utf-8").strip()
        if s.startswith("{"):
            return json.loads(s)
    except Exception:
        pass

    # 2. 查找包含鸿蒙 profile 特征字段的 JSON 起点
    anchors = [b'"bundle-info"', b'"version-code"', b'"version-name"', b'"app-distribution-type"']
    anchor_pos = -1
    for anc in anchors:
        p = data.find(anc)
        if p != -1:
            anchor_pos = p
            break
    if anchor_pos == -1:
        return None

    # 向前寻找最近的 '{'，尝试匹配平衡的大括号
    start_candidates = []
    search_from = max(0, anchor_pos - 4096)
    idx = data.find(b"{", search_from, anchor_pos)
    while idx != -1:
        start_candidates.append(idx)
        idx = data.find(b"{", idx + 1, anchor_pos)

    for start in start_candidates:
        depth = 0
        in_str = False
        escaped = False
        for pos in range(start, len(data)):
            b = data[pos]
            if in_str:
                if escaped:
                    escaped = False
                elif b == 0x5C:  # \
                    escaped = True
                elif b == 0x22:  # "
                    in_str = False
            else:
                if b == 0x22:
                    in_str = True
                elif b == 0x7B:  # {
                    depth += 1
                elif b == 0x7D:  # }
                    depth -= 1
                    if depth == 0:
                        chunk = data[start : pos + 1]
                        try:
                            obj = json.loads(chunk.decode("utf-8"))
                            if isinstance(obj, dict) and ("bundle-info" in obj or "type" in obj):
                                return obj
                        except Exception:
                            break
                        break
    return None


def parse_harmony_p7b_bytes(data: bytes, source_label: str = "profile.p7b") -> tuple:
    """
    解析鸿蒙 Profile (.p7b) 文件。
    返回 (entries_list, raw_report_str)。
    """
    entries = []
    raw_lines = [f"[鸿蒙 Profile 解析: {source_label}]"]
    profile_obj = _extract_json_from_bytes(data)

    bundle_name = ""
    prof_type = ""
    dist_type = ""
    acls_list = []
    app_id = ""
    cert_pem_list = []

    if isinstance(profile_obj, dict):
        prof_type = str(profile_obj.get("type", ""))
        dist_type = str(profile_obj.get("app-distribution-type", ""))
        binfo = profile_obj.get("bundle-info") or {}
        if isinstance(binfo, dict):
            bundle_name = str(binfo.get("bundle-name", ""))
            app_id = str(binfo.get("app-identifier", ""))
            for ckey in ("distribution-certificate", "development-certificate"):
                cval = binfo.get(ckey)
                if isinstance(cval, str) and "BEGIN CERTIFICATE" in cval:
                    cert_pem_list.append((ckey, cval))
        acls = profile_obj.get("acls") or {}
        if isinstance(acls, dict) and isinstance(acls.get("allowed-acls"), list):
            acls_list = [str(x) for x in acls["allowed-acls"]]

        pretty_profile = json.dumps(profile_obj, ensure_ascii=False, indent=2)
        raw_lines.append(pretty_profile)

    # 优先解析 Profile JSON 内嵌的应用签名证书
    if HAS_CRYPTOGRAPHY and cert_pem_list:
        for ckey, pem_str in cert_pem_list:
            try:
                cert = x509.load_pem_x509_certificate(pem_str.encode("utf-8"))
                item = parse_der_cert_details(cert.public_bytes(Encoding.DER))
                kind = "发布证书" if "distribution" in ckey else "调试证书"
                item["alias"] = f"HarmonyOS {kind} ({prof_type or 'profile'})"
                item["entry_type"] = f"鸿蒙 Profile (.p7b) · {prof_type or 'unknown'}" + (f" / {dist_type}" if dist_type else "")
                item["package_name"] = bundle_name
                item["harmony_profile_type"] = prof_type
                item["harmony_dist_type"] = dist_type
                item["harmony_acls"] = ", ".join(acls_list)
                item["harmony_app_id"] = app_id
                entries.append(item)
            except Exception:
                pass

    # 若未在 JSON 中找到证书，尝试解析 PKCS#7 外层证书
    if not entries and HAS_CRYPTOGRAPHY and data[:1] == b"\x30":
        try:
            p7_certs = pkcs7.load_der_pkcs7_certificates(data)
            parsed = [parse_der_cert_details(c.public_bytes(Encoding.DER)) for c in p7_certs]
            parsed.sort(key=lambda ci: bool(ci.get("is_ca", False)))
            for idx_c, item in enumerate(parsed):
                role = "CA证书" if item.get("is_ca") else "签名证书"
                item["alias"] = f"P7B Cert #{idx_c + 1} [{role}]"
                item["entry_type"] = f"鸿蒙 P7B ({prof_type or role})"
                item["package_name"] = bundle_name
                item["harmony_profile_type"] = prof_type
                item["harmony_dist_type"] = dist_type
                item["harmony_acls"] = ", ".join(acls_list)
                item["harmony_app_id"] = app_id
                entries.append(item)
        except Exception:
            pass

    if not entries and isinstance(profile_obj, dict):
        entries.append(
            {
                "alias": source_label,
                "entry_type": f"鸿蒙 Profile (.p7b) · {prof_type or 'unknown'}",
                "package_name": bundle_name,
                "harmony_profile_type": prof_type,
                "harmony_dist_type": dist_type,
                "harmony_acls": ", ".join(acls_list),
                "harmony_app_id": app_id,
            }
        )

    return entries, "\n".join(raw_lines)


def parse_harmony_package(pkg_path: str) -> tuple:
    """
    解析鸿蒙 .hap / .app 安装包。
    提取 bundleName / versionName / versionCode、HAP Signing Block 签名证书与内嵌 Profile。
    返回 (entries_list, raw_report_str)。
    """
    entries = []
    raw_chunks = []
    bundle_name = ""
    version_name = ""
    version_code = ""

    # 1. 读取 ZIP 内的包元数据
    try:
        with zipfile.ZipFile(pkg_path, "r") as zf:
            names = set(zf.namelist())
            if "module.json" in names:
                mj = json.loads(zf.read("module.json").decode("utf-8", errors="replace"))
                app_obj = mj.get("app") or {}
                bundle_name = str(app_obj.get("bundleName", ""))
                version_name = str(app_obj.get("versionName", ""))
                version_code = str(app_obj.get("versionCode", ""))
                raw_chunks.append(f"[module.json]\nbundleName: {bundle_name}\nversionName: {version_name} ({version_code})")
            elif "config.json" in names:
                cj = json.loads(zf.read("config.json").decode("utf-8", errors="replace"))
                app_obj = cj.get("app") or {}
                bundle_name = str(app_obj.get("bundleName", ""))
                ver = app_obj.get("version") or {}
                version_name = str(ver.get("name", ""))
                version_code = str(ver.get("code", ""))
                raw_chunks.append(f"[config.json]\nbundleName: {bundle_name}\nversionName: {version_name} ({version_code})")
            elif "pack.info" in names:
                pi = json.loads(zf.read("pack.info").decode("utf-8", errors="replace"))
                app_obj = (pi.get("summary") or {}).get("app") or {}
                bundle_name = str(app_obj.get("bundleName", ""))
                ver = app_obj.get("version") or {}
                version_name = str(ver.get("name", ""))
                version_code = str(ver.get("code", ""))
                raw_chunks.append(f"[pack.info]\nbundleName: {bundle_name}\nversionName: {version_name} ({version_code})")
    except Exception as e:
        raw_chunks.append(f"[ZIP 元数据解析提示] {e}")

    # 2. 解析 HAP Signing Block (v2 / v3)
    profile_entries = []
    try:
        _, cd_offset = _find_zip_cd_offset(pkg_path)
        if cd_offset and cd_offset >= 32:
            with open(pkg_path, "rb") as f:
                f.seek(cd_offset - 32)
                head = f.read(32)
                if len(head) == 32:
                    b_count, b_size, magic, version = struct.unpack("<IQ16sI", head)
                    if magic.lower() in (b"hap sig block 42", b"<hap sign block>") and 32 <= b_size <= cd_offset and 1 <= b_count <= 64:
                        block_start = cd_offset - b_size
                        raw_chunks.append(f"[HAP Signing Block v{version}] blocks={b_count}, size={b_size}")
                        f.seek(block_start)
                        sub_headers = [struct.unpack("<III", f.read(12)) for _ in range(b_count)]
                        for b_type, b_len, b_off in sub_headers:
                            if b_off + b_len > b_size:
                                continue
                            f.seek(block_start + b_off)
                            payload = f.read(b_len)
                            if b_type == 0x20000000 and HAS_CRYPTOGRAPHY:
                                # 签名块 PKCS#7 SignedData
                                try:
                                    p7_certs = pkcs7.load_der_pkcs7_certificates(payload)
                                    parsed = [parse_der_cert_details(c.public_bytes(Encoding.DER)) for c in p7_certs]
                                    parsed.sort(key=lambda ci: bool(ci.get("is_ca", False)))
                                    for idx_c, item in enumerate(parsed):
                                        role = "应用证书(叶)" if not item.get("is_ca") else "CA证书"
                                        item["alias"] = f"HAP Signer #{idx_c + 1} [{role}]"
                                        item["entry_type"] = f"鸿蒙安装包签名 (HAP v{version})"
                                        entries.append(item)
                                except Exception as e:
                                    raw_chunks.append(f"[HAP 签名块解析提示] {e}")
                            elif b_type == 0x20000002 or (
                                b_type == 0x20000001
                                and (b'"bundle-info"' in payload or b'"app-distribution-type"' in payload)
                            ):
                                try:
                                    p_ents, p_raw = parse_harmony_p7b_bytes(payload, f"HAP 内嵌 Profile (0x{b_type:08x})")
                                    if p_ents:
                                        profile_entries.extend(p_ents)
                                        raw_chunks.append(p_raw)
                                except Exception as e:
                                    raw_chunks.append(f"[HAP Profile 块 0x{b_type:08x} 解析提示] {e}")
    except Exception as e:
        raw_chunks.append(f"[HAP Signing Block 解析提示] {e}")

    # 合并 Profile 信息到签名条目（或直接使用 Profile 条目）
    if entries and profile_entries:
        p0 = profile_entries[0]
        for item in entries:
            for k in ("harmony_profile_type", "harmony_dist_type", "harmony_acls", "harmony_app_id"):
                if p0.get(k):
                    item[k] = p0[k]
            if not bundle_name and p0.get("package_name"):
                bundle_name = p0["package_name"]
    elif not entries and profile_entries:
        entries = profile_entries

    if not entries and bundle_name:
        entries.append(
            {
                "alias": os.path.basename(pkg_path),
                "entry_type": "鸿蒙安装包（未检测到签名块）",
            }
        )

    for item in entries:
        if bundle_name:
            item["package_name"] = bundle_name
        if version_name:
            item["version_name"] = version_name
        if version_code:
            item["version_code"] = version_code

    return entries, "\n\n".join(raw_chunks)


# =============================================================================
# apksigner / keytool 解析与高阶封装
# =============================================================================
def build_apksigner_cmd(tool_paths: dict, args: list) -> list:
    """
    构建 apksigner 命令。
    优先通过 `java -jar <build-tools>/lib/apksigner.jar` 调用，
    避免 Windows cmd 执行 .bat 时密码中的 %, &, ^, ! 等字符被错误展开。
    """
    apksigner = tool_paths.get("apksigner", "")
    java_exe = tool_paths.get("java", "")
    if not apksigner:
        raise FileNotFoundError("未找到 apksigner，请先在右上角“工具路径设置”中配置 Android SDK build-tools。")

    if apksigner.lower().endswith(".jar"):
        if not java_exe:
            raise FileNotFoundError("未找到 java，无法运行 apksigner.jar。")
        return [java_exe, "-jar", apksigner] + args

    if apksigner.lower().endswith(".bat") and java_exe:
        jar_path = os.path.join(os.path.dirname(apksigner), "lib", "apksigner.jar")
        if os.path.isfile(jar_path):
            return [java_exe, "-jar", jar_path] + args

    return [apksigner] + args


def build_zipalign_args(zipalign_exe: str, page_kb: int, src: str, dst: str = None, check_only: bool = False) -> list:
    """
    构建 zipalign 对齐或校验命令。
    注意：build-tools 中 `-P <pagesize_kb>` 不能与 `-p` 同时使用。
    """
    if check_only:
        if page_kb in (16, 64):
            return [zipalign_exe, "-c", "-P", str(page_kb), "4", src]
        return [zipalign_exe, "-c", "-p", "4", src]
    if page_kb in (16, 64):
        return [zipalign_exe, "-f", "-P", str(page_kb), "4", src, dst]
    return [zipalign_exe, "-f", "-p", "4", src, dst]


def strip_apk_signatures(src_apk: str, dst_apk: str) -> int:
    """
    复制 APK 并清除旧的 V1 签名文件（META-INF/MANIFEST.MF、*.SF、*.RSA、*.DSA、*.EC、SIG-*），
    同时保留非签名文件（如 META-INF/services/）与原有压缩方式（ZIP_STORED / ZIP_DEFLATED）。
    同时新写入的 ZIP 天然不包含旧 APK Signing Block (V2/V3)。
    返回移除的文件数量。
    """
    removed = 0
    with zipfile.ZipFile(src_apk, "r") as zin, zipfile.ZipFile(dst_apk, "w") as zout:
        for item in zin.infolist():
            name = item.filename
            upper = name.upper()
            is_sig_file = False
            if upper.startswith("META-INF/") and "/" not in name[9:]:
                base = upper[9:]
                if base == "MANIFEST.MF" or base.startswith("SIG-") or base.endswith((".SF", ".RSA", ".DSA", ".EC")):
                    is_sig_file = True
            if is_sig_file:
                removed += 1
                continue
            data = zin.read(name)
            zi = zipfile.ZipInfo(filename=name, date_time=item.date_time)
            zi.compress_type = item.compress_type
            zi.external_attr = item.external_attr
            zi.create_system = item.create_system
            zout.writestr(zi, data, compress_type=item.compress_type)
    return removed


def parse_keytool_list_output(text: str) -> list:
    """解析 `keytool -list -v`（英文 locale）的输出为条目列表。"""
    entries = []
    blocks = re.split(r"(?m)^Alias name:\s*", text)
    for block in blocks[1:]:
        lines = block.splitlines()
        alias = lines[0].strip() if lines else ""
        item = {
            "alias": alias,
            "creation_date": "",
            "entry_type": "",
            "owner": "",
            "issuer": "",
            "serial": "",
            "valid_from": "",
            "valid_until": "",
            "md5_colon": "",
            "md5_lower": "",
            "md5_upper": "",
            "sha1_colon": "",
            "sha1_plain": "",
            "sha256_colon": "",
            "sha256_plain": "",
            "sig_alg": "",
            "public_key": "",
        }
        for key, pat in [
            ("creation_date", r"(?m)^Creation date:\s*(.+)$"),
            ("entry_type", r"(?m)^Entry type:\s*(.+)$"),
            ("owner", r"(?m)^Owner:\s*(.+)$"),
            ("issuer", r"(?m)^Issuer:\s*(.+)$"),
            ("sig_alg", r"(?m)^\s*Signature algorithm name:\s*(.+)$"),
            ("public_key", r"(?m)^\s*Subject Public Key Algorithm:\s*(.+)$"),
        ]:
            m = re.search(pat, block)
            if m:
                item[key] = m.group(1).strip()
        m = re.search(r"(?m)^Serial number:\s*(.+)$", block)
        if m:
            item["serial"] = m.group(1).strip().upper()
        m = re.search(r"(?m)^Valid from:\s*(.+?)\s+until:\s*(.+)$", block)
        if m:
            item["valid_from"] = m.group(1).strip()
            item["valid_until"] = m.group(2).strip()
        m = re.search(r"(?m)^\s*MD5:\s*([0-9A-Fa-f:]+)", block)
        if m:
            raw = re.sub(r":", "", m.group(1))
            item["md5_colon"] = format_colon_hex(raw)
            item["md5_lower"] = raw.lower()
            item["md5_upper"] = raw.upper()
        m = re.search(r"(?m)^\s*SHA1:\s*([0-9A-Fa-f:]+)", block)
        if m:
            raw = re.sub(r":", "", m.group(1))
            item["sha1_colon"] = format_colon_hex(raw)
            item["sha1_plain"] = raw.upper()
        m = re.search(r"(?m)^\s*SHA256:\s*([0-9A-Fa-f:]+)", block)
        if m:
            raw = re.sub(r":", "", m.group(1))
            item["sha256_colon"] = format_colon_hex(raw)
            item["sha256_plain"] = raw.upper()
        entries.append(item)
    return entries


def parse_apksigner_certs_output(text: str) -> list:
    """解析 `apksigner verify -v --print-certs` 输出。"""
    entries = []
    schemes = []
    for v in (1, 2, 3, 4):
        m = re.search(rf"Verified using v{v} scheme.*:\s*(true|false)", text, re.IGNORECASE)
        if m:
            schemes.append(f"V{v}: {'通过' if m.group(1).lower() == 'true' else '未启用/未通过'}")
    scheme_str = " | ".join(schemes)

    signers = re.findall(r"Signer #(\d+) certificate DN:\s*(.+)", text)
    for idx, dn in signers:
        item = {
            "alias": f"APK Signer #{idx}",
            "creation_date": "",
            "entry_type": f"APK 签名 ({scheme_str})" if scheme_str else "APK 签名",
            "owner": dn.strip(),
            "issuer": dn.strip(),
            "serial": "",
            "valid_from": "",
            "valid_until": "",
            "md5_colon": "",
            "md5_lower": "",
            "md5_upper": "",
            "sha1_colon": "",
            "sha1_plain": "",
            "sha256_colon": "",
            "sha256_plain": "",
            "sig_alg": "",
            "public_key": "",
        }
        m_sha256 = re.search(rf"Signer #{idx} certificate SHA-256 digest:\s*([0-9a-fA-F]+)", text)
        if m_sha256:
            h = m_sha256.group(1).strip()
            item["sha256_colon"] = format_colon_hex(h)
            item["sha256_plain"] = h.upper()
        m_sha1 = re.search(rf"Signer #{idx} certificate SHA-1 digest:\s*([0-9a-fA-F]+)", text)
        if m_sha1:
            h = m_sha1.group(1).strip()
            item["sha1_colon"] = format_colon_hex(h)
            item["sha1_plain"] = h.upper()
        m_md5 = re.search(rf"Signer #{idx} certificate MD5 digest:\s*([0-9a-fA-F]+)", text)
        if m_md5:
            h = m_md5.group(1).strip()
            item["md5_colon"] = format_colon_hex(h)
            item["md5_lower"] = h.lower()
            item["md5_upper"] = h.upper()
        entries.append(item)
    return entries


def merge_cert_details(target: dict, cert_info: dict):
    """将 DER 证书解析结果合并到条目中（包含指纹与全部备案公钥字段）。"""
    always_copy = (
        "md5_colon",
        "md5_lower",
        "md5_upper",
        "sha1_colon",
        "sha1_plain",
        "sha256_colon",
        "sha256_plain",
        "pubkey_modulus_dec",
        "pubkey_modulus_hex",
        "pubkey_raw_hex",
        "pubkey_spki_hex",
        "pubkey_pem",
        "pubkey_exponent",
        "valid_until_ts",
    )
    for k in always_copy:
        val = cert_info.get(k)
        if val is not None and val != "":
            target[k] = val
    fill_if_empty = ("owner", "issuer", "serial", "valid_from", "valid_until", "public_key", "sig_alg")
    for k in fill_if_empty:
        if not target.get(k) and cert_info.get(k):
            target[k] = cert_info[k]


def extract_target_signatures(path: str, tool_paths: dict, storepass: str = "", alias_filter: str = "") -> tuple:
    """
    统一签名提取引擎，供 Tab 2（信息提取）与 Tab 4（签名比对）共同调用。
    支持：.jks / .keystore / .p12 / .pfx / .bks / .apk / .cer / .crt / .der / .pem / .p7b / .hap / .app
    返回 (entries_list, full_raw_text)。
    """
    if not path or not os.path.isfile(path):
        raise FileNotFoundError("目标文件不存在。")

    ext = os.path.splitext(path)[1].lower()
    entries = []
    raw_chunks = []

    if ext == ".apk":
        badging = extract_apk_badging(path, tool_paths)
        if badging.get("package_name"):
            raw_chunks.append(
                f"[APK 包信息 (aapt2)]\n"
                f"package: {badging['package_name']}\n"
                f"label: {badging.get('app_label', '')}\n"
                f"versionName: {badging.get('version_name', '')} (versionCode={badging.get('version_code', '')})\n"
            )

        apk_ders = extract_apk_certs_der(path)
        der_infos = [parse_der_cert_details(d) for d in apk_ders]
        der_by_sha256 = {ci["sha256_plain"]: ci for ci in der_infos if ci.get("sha256_plain")}

        if tool_paths.get("apksigner"):
            cmd = build_apksigner_cmd(tool_paths, ["verify", "-v", "--print-certs", path])
            rc, out_b, err_b = run_process(cmd)
            out_s = decode_bytes(out_b)
            err_s = decode_bytes(err_b)
            raw_chunks.append("[apksigner verify -v --print-certs]\n" + out_s + ("\n" + err_s if err_s.strip() else ""))
            entries = parse_apksigner_certs_output(out_s + "\n" + err_s)

        if entries and der_infos:
            for idx_e, item in enumerate(entries):
                matched = der_by_sha256.get(item.get("sha256_plain", ""))
                if not matched and idx_e < len(der_infos):
                    matched = der_infos[idx_e]
                if matched:
                    merge_cert_details(item, matched)
        elif not entries and der_infos:
            for idx_d, ci in enumerate(der_infos):
                item = dict(ci)
                item["alias"] = f"APK Signer #{idx_d + 1}"
                item["entry_type"] = "APK 证书 (内嵌 DER 解析)"
                entries.append(item)

        keytool = tool_paths.get("keytool", "")
        if keytool and os.path.isfile(keytool):
            kcmd = [keytool, "-printcert", "-J-Duser.language=en", "-J-Duser.country=US", "-jarfile", path]
            krc, kout_b, _ = run_process(kcmd)
            kout_s = decode_bytes(kout_b)
            if krc == 0 and kout_s.strip():
                raw_chunks.append("\n[keytool -printcert -jarfile]\n" + kout_s)
                if entries:
                    for fld, pat in [
                        ("issuer", r"(?m)^Issuer:\s*(.+)$"),
                        ("serial", r"(?m)^Serial number:\s*(.+)$"),
                        ("sig_alg", r"(?m)^\s*Signature algorithm name:\s*(.+)$"),
                        ("public_key", r"(?m)^\s*Subject Public Key Algorithm:\s*(.+)$"),
                    ]:
                        if not entries[0].get(fld):
                            m = re.search(pat, kout_s)
                            if m:
                                entries[0][fld] = m.group(1).strip()

        for item in entries:
            item["package_name"] = badging.get("package_name", "")
            item["app_label"] = badging.get("app_label", "")
            item["version_name"] = badging.get("version_name", "")
            item["version_code"] = badging.get("version_code", "")

        if not entries:
            raise RuntimeError("未能从 APK 中提取到签名信息，请确认 APK 是否已签名。")

    elif ext == ".p7b":
        with open(path, "rb") as f:
            data = f.read()
        entries, p_raw = parse_harmony_p7b_bytes(data, os.path.basename(path))
        raw_chunks.append(p_raw)
        if not entries:
            raise RuntimeError("未能从 .p7b 文件中解析出鸿蒙 Profile 或证书信息。")

    elif ext in (".hap", ".app"):
        entries, h_raw = parse_harmony_package(path)
        raw_chunks.append(h_raw)
        if not entries:
            raise RuntimeError(f"未能从 {ext} 安装包中解析到包信息或签名证书。")

    elif ext in (".cer", ".crt", ".der", ".pem"):
        with open(path, "rb") as f:
            data = f.read()
        der_list = []
        if b"-----BEGIN CERTIFICATE-----" in data and HAS_CRYPTOGRAPHY:
            try:
                certs = x509.load_pem_x509_certificates(data)
            except AttributeError:
                certs = [x509.load_pem_x509_certificate(data)]
            for c in certs:
                der_list.append(c.public_bytes(Encoding.DER))
        else:
            der_list.append(data)

        parsed_list = [parse_der_cert_details(d) for d in der_list]
        parsed_list.sort(key=lambda ci: bool(ci.get("is_ca", False)))
        base_name = os.path.basename(path)
        for idx_c, item in enumerate(parsed_list):
            role = "CA证书" if item.get("is_ca") else "应用证书(叶)"
            item["alias"] = f"{base_name}" if len(parsed_list) == 1 else f"{base_name} #{idx_c + 1} [{role}]"
            item["entry_type"] = f"X.509 Certificate ({role})"
            entries.append(item)

        keytool = tool_paths.get("keytool", "")
        if keytool and os.path.isfile(keytool):
            _, kout_b, _ = run_process([keytool, "-printcert", "-J-Duser.language=en", "-J-Duser.country=US", "-file", path])
            raw_chunks.append(decode_bytes(kout_b))

    else:
        # Keystore (.jks / .keystore / .p12 / .pfx / .bks)
        keytool = tool_paths.get("keytool", "")
        if not keytool or not os.path.isfile(keytool):
            raise FileNotFoundError("未找到 keytool，请在右上角“工具路径设置”中配置 JDK 路径。")
        if not storepass:
            raise ValueError("读取 JKS / Keystore 文件需要提供密钥库密码。")

        cmd = [
            keytool,
            "-list",
            "-v",
            "-J-Duser.language=en",
            "-J-Duser.country=US",
            "-keystore",
            path,
            "-storepass",
            storepass,
        ]
        if alias_filter:
            cmd.extend(["-alias", alias_filter])

        rc, out_b, err_b = run_process(cmd)
        out_s = decode_bytes(out_b)
        err_s = decode_bytes(err_b)
        raw_chunks.append(out_s + ("\n" + err_s if err_s.strip() else ""))
        if rc != 0:
            msg = err_s.strip() or out_s.strip() or f"keytool 退出码 {rc}"
            raise RuntimeError(f"读取密钥库失败：\n{msg}")

        entries = parse_keytool_list_output(out_s)
        for item in entries:
            al = item.get("alias", "")
            if not al:
                continue
            ecmd = [
                keytool,
                "-exportcert",
                "-keystore",
                path,
                "-storepass",
                storepass,
                "-alias",
                al,
            ]
            erc, der_b, _ = run_process(ecmd)
            if erc == 0 and der_b and der_b[:1] == b"\x30":
                cert_info = parse_der_cert_details(der_b)
                merge_cert_details(item, cert_info)

        if not entries:
            raise RuntimeError("密钥库中未解析到任何证书条目，请查看原始输出。")

    return entries, "\n".join(raw_chunks).strip()


# =============================================================================
# Gradle signingConfigs 代码生成器
# =============================================================================
def _escape_gradle_str(s: str) -> str:
    return (s or "").replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$")


def generate_gradle_snippets(ks_path: str, storepass: str, alias: str, keypass: str) -> dict:
    """生成 Android Groovy (build.gradle) 与 Kotlin DSL (build.gradle.kts) 签名配置代码。"""
    norm_path = (ks_path or "release.jks").replace("\\", "/")
    ep = _escape_gradle_str(norm_path)
    esp = _escape_gradle_str(storepass or "YOUR_STORE_PASSWORD")
    eal = _escape_gradle_str(alias or "key0")
    ekp = _escape_gradle_str(keypass or storepass or "YOUR_KEY_PASSWORD")

    groovy = f"""// app/build.gradle (Groovy DSL)
android {{
    signingConfigs {{
        release {{
            storeFile file("{ep}")
            storePassword "{esp}"
            keyAlias "{eal}"
            keyPassword "{ekp}"
            v1SigningEnabled true
            v2SigningEnabled true
        }}
    }}
    buildTypes {{
        release {{
            signingConfig signingConfigs.release
            minifyEnabled false
        }}
    }}
}}"""

    kts = f"""// app/build.gradle.kts (Kotlin DSL)
android {{
    signingConfigs {{
        create("release") {{
            storeFile = file("{ep}")
            storePassword = "{esp}"
            keyAlias = "{eal}"
            keyPassword = "{ekp}"
            enableV1Signing = true
            enableV2Signing = true
        }}
    }}
    buildTypes {{
        getByName("release") {{
            signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = false
        }}
    }}
}}"""

    props = f"""# keystore.properties（推荐放入 .gitignore，避免密码提交到 Git）
storeFile={norm_path}
storePassword={storepass or 'YOUR_STORE_PASSWORD'}
keyAlias={alias or 'key0'}
keyPassword={keypass or storepass or 'YOUR_KEY_PASSWORD'}"""

    return {"groovy": groovy, "kts": kts, "properties": props}


# =============================================================================
# Windows 右键菜单集成（HKCU\Software\Classes\SystemFileAssociations，无需管理员权限）
# =============================================================================
CTX_INFO_EXTS = (".apk", ".jks", ".keystore", ".p12", ".pfx", ".cer", ".pem", ".p7b", ".hap", ".app")
CTX_SIGN_EXTS = (".apk", ".jar", ".aab")
CTX_BASE_SUBKEY = r"Software\Classes\SystemFileAssociations"


def get_context_menu_launch_parts(exe_override: str = None) -> tuple:
    """返回 (command_prefix, icon_value) 供右键菜单写入注册表。"""
    if exe_override:
        ep = os.path.abspath(exe_override)
        return f'"{ep}"', f"{ep},0"
    if getattr(sys, "frozen", False):
        ep = os.path.abspath(sys.executable)
        return f'"{ep}"', f"{ep},0"
    sibling_exe = os.path.join(get_app_dir(), "jks_tool.exe")
    if os.path.isfile(sibling_exe):
        ep = os.path.abspath(sibling_exe)
        return f'"{ep}"', f"{ep},0"
    py_exe = sys.executable
    pyw_exe = os.path.join(os.path.dirname(py_exe), "pythonw.exe")
    runner = pyw_exe if os.path.isfile(pyw_exe) else py_exe
    script = os.path.join(get_app_dir(), "jks_tool.py")
    return f'"{runner}" "{script}"', ""


def _notify_shell_assoc_changed():
    if sys.platform != "win32":
        return
    try:
        # SHCNE_ASSOCCHANGED = 0x08000000, SHCNF_IDLIST = 0x0000
        ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
    except Exception:
        pass


def is_context_menu_registered(base_subkey: str = CTX_BASE_SUBKEY) -> bool:
    """检查当前用户的 Windows 右键菜单是否已注册。"""
    if sys.platform != "win32":
        return False
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf"{base_subkey}\.apk\shell\JksToolInfo\command"):
            return True
    except Exception:
        return False


def register_context_menu(base_subkey: str = CTX_BASE_SUBKEY, exe_override: str = None) -> int:
    """在 HKCU 下注册资源管理器右键菜单（无需管理员权限）。返回写入的菜单条目数。"""
    if sys.platform != "win32":
        raise OSError("右键菜单集成仅支持 Windows 系统。")
    import winreg

    cmd_prefix, icon_val = get_context_menu_launch_parts(exe_override)
    count = 0

    def _write_entry(ext: str, key_name: str, menu_title: str, flag: str):
        nonlocal count
        shell_key_path = rf"{base_subkey}\{ext}\shell\{key_name}"
        cmd_key_path = rf"{shell_key_path}\command"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, shell_key_path) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, menu_title)
            if icon_val:
                winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon_val)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, cmd_key_path) as ck:
            winreg.SetValueEx(ck, "", 0, winreg.REG_SZ, f'{cmd_prefix} {flag} "%1"')
        count += 1

    for ext in CTX_INFO_EXTS:
        _write_entry(ext, "JksToolInfo", "用 JKS 工具查看签名与备案信息", "--info")
    for ext in CTX_SIGN_EXTS:
        _write_entry(ext, "JksToolSign", "用 JKS 工具快速签名", "--sign")

    _notify_shell_assoc_changed()
    log_info(f"已注册 Windows 右键菜单 (HKCU, 共 {count} 项) | launcher={cmd_prefix}")
    return count


def unregister_context_menu(base_subkey: str = CTX_BASE_SUBKEY) -> int:
    """卸载当前用户注册的 Windows 右键菜单。返回清理的菜单条目数。"""
    if sys.platform != "win32":
        return 0
    import winreg

    removed = 0
    all_exts = sorted(set(CTX_INFO_EXTS) | set(CTX_SIGN_EXTS))
    for ext in all_exts:
        for key_name in ("JksToolInfo", "JksToolSign"):
            shell_key_path = rf"{base_subkey}\{ext}\shell\{key_name}"
            cmd_key_path = rf"{shell_key_path}\command"
            deleted_any = False
            for kp in (cmd_key_path, shell_key_path):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, kp)
                    deleted_any = True
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
            if deleted_any:
                removed += 1

    _notify_shell_assoc_changed()
    log_info(f"已卸载 Windows 右键菜单 (HKCU, 清理 {removed} 项)")
    return removed


# =============================================================================
# Windows 开机自动启动（HKCU\Software\Microsoft\Windows\CurrentVersion\Run，无需管理员权限）
# =============================================================================
AUTOSTART_RUN_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "JksDesktopTool"


def is_autostart_enabled(
    subkey: str = AUTOSTART_RUN_SUBKEY,
    value_name: str = AUTOSTART_VALUE_NAME,
) -> bool:
    """检查当前用户是否已开启 Windows 开机自动启动。"""
    if sys.platform != "win32":
        return False
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, value_name)
            return bool(str(val or "").strip())
    except Exception:
        return False


def set_autostart_enabled(
    enabled: bool,
    subkey: str = AUTOSTART_RUN_SUBKEY,
    value_name: str = AUTOSTART_VALUE_NAME,
    exe_override: str = None,
) -> bool:
    """开启或关闭 Windows 开机自动启动（开启时附加 --minimized 静默驻留托盘）。"""
    if sys.platform != "win32":
        raise OSError("开机自动启动仅支持 Windows 系统。")
    import winreg

    if enabled:
        cmd_prefix, _ = get_context_menu_launch_parts(exe_override)
        launch_cmd = f"{cmd_prefix} --minimized"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, subkey) as k:
            winreg.SetValueEx(k, value_name, 0, winreg.REG_SZ, launch_cmd)
        log_info(f"已开启 Windows 开机自启 (HKCU\\{subkey}\\{value_name}) | cmd={launch_cmd}")
        return True
    else:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, value_name)
        except FileNotFoundError:
            pass
        log_info(f"已关闭 Windows 开机自启 (HKCU\\{subkey}\\{value_name})")
        return False


# =============================================================================
# ADB 真机联动（列出设备 / 签完即装 / 提取设备已装 APK 查签名）
# =============================================================================
def adb_list_devices(adb_exe: str) -> list:
    """调用 `adb devices -l` 返回当前已连接设备列表。"""
    if not adb_exe or not os.path.isfile(adb_exe):
        raise FileNotFoundError("未找到 adb.exe，请在右上角“工具路径”中配置 Android SDK platform-tools。")
    rc, out_b, err_b = run_process([adb_exe, "devices", "-l"], timeout=15)
    out_s = decode_bytes(out_b)
    err_s = decode_bytes(err_b)
    if rc != 0:
        raise RuntimeError(err_s.strip() or out_s.strip() or f"adb devices 退出码 {rc}")

    devices = []
    for raw_line in out_s.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        kv = {}
        for tok in parts[2:]:
            if ":" in tok:
                k, v = tok.split(":", 1)
                kv[k] = v
        model = kv.get("model") or kv.get("device") or kv.get("product") or ""
        if state == "device":
            disp = f"{model} ({serial})" if model else serial
        else:
            disp = f"{model} ({serial}) [{state}]" if model else f"{serial} [{state}]"
        devices.append({"serial": serial, "state": state, "model": model, "display": disp})
    return devices


def adb_install_apk(adb_exe: str, serial: str, apk_path: str, replace: bool = True, allow_downgrade: bool = False) -> tuple:
    """
    通过 ADB 安装 APK 到指定设备。
    返回 (success: bool, output_text: str)。
    """
    if not adb_exe or not os.path.isfile(adb_exe):
        raise FileNotFoundError("未找到 adb.exe，请在右上角“工具路径”中配置 Android SDK platform-tools。")
    if not apk_path or not os.path.isfile(apk_path):
        raise FileNotFoundError(f"待安装的 APK 文件不存在：{apk_path}")

    cmd = [adb_exe]
    if serial:
        cmd.extend(["-s", serial])
    cmd.append("install")
    if replace:
        cmd.append("-r")
    if allow_downgrade:
        cmd.append("-d")
    cmd.append(apk_path)

    rc, out_b, err_b = run_process(cmd, timeout=180)
    combined = "\n".join(x for x in (decode_bytes(out_b).strip(), decode_bytes(err_b).strip()) if x).strip()
    ok = rc == 0 and ("Failure" not in combined) and ("INSTALL_FAILED" not in combined)
    if not ok:
        log_error(f"[ADB安装失败] serial={serial} | apk={apk_path}\n{combined}")
    else:
        log_info(f"[ADB安装成功] serial={serial} | apk={apk_path}")
    return ok, combined


def adb_list_packages(adb_exe: str, serial: str, third_party_only: bool = True) -> list:
    """列出设备上已安装的包名列表。"""
    if not adb_exe or not os.path.isfile(adb_exe):
        raise FileNotFoundError("未找到 adb.exe。")
    cmd = [adb_exe]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(["shell", "pm", "list", "packages"])
    if third_party_only:
        cmd.append("-3")
    rc, out_b, err_b = run_process(cmd, timeout=30)
    out_s = decode_bytes(out_b)
    err_s = decode_bytes(err_b)
    if rc != 0:
        raise RuntimeError(err_s.strip() or out_s.strip() or f"adb pm list packages 退出码 {rc}")
    pkgs = []
    for ln in out_s.splitlines():
        s = ln.strip()
        if s.startswith("package:"):
            pkgs.append(s[8:].strip())
    return sorted(set(pkgs))


def adb_pull_package_apk(adb_exe: str, serial: str, package_name: str, dest_dir: str) -> str:
    """从设备拉取指定包名的 base.apk 到本地目录，返回本地路径。"""
    if not adb_exe or not os.path.isfile(adb_exe):
        raise FileNotFoundError("未找到 adb.exe。")
    cmd = [adb_exe]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(["shell", "pm", "path", package_name])
    rc, out_b, err_b = run_process(cmd, timeout=20)
    out_s = decode_bytes(out_b)
    err_s = decode_bytes(err_b)
    if rc != 0:
        raise RuntimeError(err_s.strip() or out_s.strip() or f"未找到包路径：{package_name}")

    remote_paths = [ln.strip()[8:].strip() for ln in out_s.splitlines() if ln.strip().startswith("package:")]
    if not remote_paths:
        raise RuntimeError(f"设备上未找到包 {package_name} 对应的 APK 路径。")
    # 优先选择 base.apk（适配 Split APKs）
    remote_apk = next((p for p in remote_paths if p.endswith("/base.apk") or p.endswith("base.apk")), remote_paths[0])

    os.makedirs(dest_dir, exist_ok=True)
    safe_pkg = re.sub(r"[^0-9A-Za-z._-]", "_", package_name)
    local_apk = os.path.join(dest_dir, f"{safe_pkg}_device.apk")

    pull_cmd = [adb_exe]
    if serial:
        pull_cmd.extend(["-s", serial])
    pull_cmd.extend(["pull", remote_apk, local_apk])
    prc, pout_b, perr_b = run_process(pull_cmd, timeout=180)
    if prc != 0 or not os.path.isfile(local_apk):
        raise RuntimeError(decode_bytes(perr_b).strip() or decode_bytes(pout_b).strip() or "adb pull 失败。")
    return local_apk


# =============================================================================
# 单实例运行 & 本地 IPC 通信（右键菜单直接复用已打开窗口，不重复弹新窗口）
# =============================================================================
def send_to_existing_instance(action: str = "focus", path: str = "", ipc_path: str = IPC_META_PATH) -> bool:
    """尝试把启动动作发送给已运行的主实例。发送成功返回 True，否则返回 False。"""
    if not os.path.isfile(ipc_path):
        return False
    try:
        with open(ipc_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        port = int(meta.get("port", 0))
        token = str(meta.get("token", ""))
        if not port or not token:
            return False
    except Exception:
        return False

    payload = json.dumps({"token": token, "action": action or "focus", "path": path or ""}, ensure_ascii=False).encode("utf-8") + b"\n"
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.6) as sock:
            sock.settimeout(1.0)
            sock.sendall(payload)
            resp = sock.recv(64)
            if resp.strip() == b"OK":
                log_info(f"已转发动作到已有实例 (port={port}): action={action} | path={path}")
                return True
    except Exception:
        pass
    return False


class SingleInstanceServer:
    """本机 loopback 单实例监听服务，接收后续右键/双击唤醒指令。"""

    def __init__(self, on_message, ipc_path: str = IPC_META_PATH):
        self.on_message = on_message
        self.ipc_path = ipc_path
        self.token = secrets.token_hex(16)
        self.pid = os.getpid()
        self.port = 0
        self._sock = None
        self._stopped = False
        self._thread = None

    def start(self) -> bool:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen(8)
            sock.settimeout(0.5)
            self.port = sock.getsockname()[1]
            self._sock = sock

            os.makedirs(os.path.dirname(self.ipc_path), exist_ok=True)
            with open(self.ipc_path, "w", encoding="utf-8") as f:
                json.dump({"port": self.port, "pid": self.pid, "token": self.token}, f)

            self._thread = threading.Thread(target=self._serve_loop, name="SingleInstanceIPC", daemon=True)
            self._thread.start()
            log_info(f"单实例 IPC 服务已启动 (127.0.0.1:{self.port}, pid={self.pid})")
            return True
        except Exception as e:
            log_exception("启动单实例 IPC 服务失败", e)
            return False

    def _serve_loop(self):
        while not self._stopped and self._sock is not None:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with conn:
                    conn.settimeout(1.0)
                    chunks = []
                    while True:
                        data = conn.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                        if b"\n" in data or sum(len(c) for c in chunks) > 65536:
                            break
                    raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
                    if not raw:
                        continue
                    msg = json.loads(raw)
                    if isinstance(msg, dict) and msg.get("token") == self.token:
                        conn.sendall(b"OK\n")
                        action = str(msg.get("action", "focus"))
                        path = str(msg.get("path", ""))
                        try:
                            self.on_message(action, path)
                        except Exception as e:
                            log_exception("处理单实例 IPC 消息失败", e)
            except Exception:
                pass

    def stop(self):
        self._stopped = True
        if self._sock is not None:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        try:
            if os.path.isfile(self.ipc_path):
                with open(self.ipc_path, "r", encoding="utf-8") as f:
                    meta = json.load(f)
                if meta.get("pid") == self.pid:
                    os.remove(self.ipc_path)
        except Exception:
            pass


# =============================================================================
# GitHub Releases 自动检测更新、校验下载与 Windows 安全自替换
# =============================================================================
def validate_repo_slug(raw_repo: str) -> str:
    """规范化 GitHub 仓库标识（返回 owner/repo，无效则返回空字符串）。"""
    s = str(raw_repo or "").strip()
    if not s:
        return ""
    s = re.sub(r"^https?://(?:www\.)?github\.com/", "", s, flags=re.IGNORECASE)
    s = s.strip().strip("/")
    if s.lower().endswith(".git"):
        s = s[:-4]
    parts = s.split("/")
    if len(parts) >= 2 and re.fullmatch(r"[A-Za-z0-9._-]+", parts[0]) and re.fullmatch(r"[A-Za-z0-9._-]+", parts[1]):
        return f"{parts[0]}/{parts[1]}"
    return ""


def parse_semver(version_str: str) -> tuple:
    """将版本号（如 v1.4.7 / 1.4.7 / 1.4.7-beta1）解析为可比较的整数元组。"""
    s = str(version_str or "").strip()
    if not s:
        return (0,)
    if s[0] in ("v", "V"):
        s = s[1:]
    core_part = re.split(r"[-+]", s, maxsplit=1)[0]
    nums = [int(x) for x in re.findall(r"\d+", core_part)]
    return tuple(nums) if nums else (0,)


def is_newer_version(remote_ver: str, local_ver: str = APP_VERSION) -> bool:
    """比较远程版本是否高于本地版本。"""
    rv = list(parse_semver(remote_ver))
    lv = list(parse_semver(local_ver))
    if not any(rv):
        return False
    max_len = max(len(rv), len(lv))
    rv.extend([0] * (max_len - len(rv)))
    lv.extend([0] * (max_len - len(lv)))
    return tuple(rv) > tuple(lv)


def apply_mirror_prefix(url: str, mirror_prefix: str = "") -> str:
    """若配置了下载加速前缀且目标为 github.com，则拼接加速 URL。"""
    u = str(url or "").strip()
    prefix = str(mirror_prefix or "").strip()
    if not u or not prefix:
        return u
    if not prefix.startswith(("http://", "https://")):
        return u
    if u.startswith(prefix):
        return u
    if "github.com/" in u.lower() or "objects.githubusercontent.com/" in u.lower():
        if not prefix.endswith("/"):
            prefix += "/"
        return prefix + u
    return u


def get_github_release_urls(repo: str = DEFAULT_UPDATE_REPO) -> dict:
    slug = validate_repo_slug(repo) or DEFAULT_UPDATE_REPO
    return {
        "repo": slug,
        "repo_page": f"https://github.com/{slug}",
        "releases_page": f"https://github.com/{slug}/releases/latest",
        "manifest_url": f"https://github.com/{slug}/releases/latest/download/version.json",
        "api_url": f"https://api.github.com/repos/{slug}/releases/latest",
    }


def compute_file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def _is_ssl_cert_error(err: Exception) -> bool:
    if err is None:
        return False
    reason = getattr(err, "reason", None)
    text_low = f"{err} {reason or ''}".lower()
    return (
        isinstance(err, ssl.SSLCertVerificationError)
        or isinstance(reason, ssl.SSLCertVerificationError)
        or "certificate_verify_failed" in text_low
        or "self-signed certificate" in text_low
        or "self signed certificate" in text_low
    )


def _build_ssl_context(verify: bool = True) -> ssl.SSLContext:
    if not verify:
        return ssl._create_unverified_context()
    if certifi is not None:
        try:
            cafile = certifi.where()
            if cafile and os.path.isfile(cafile):
                return ssl.create_default_context(cafile=cafile)
        except Exception:
            pass
    return ssl.create_default_context()


def _urlopen_with_ssl_fallback(req: urllib.request.Request, timeout: float = 10.0):
    """优先使用 certifi/系统根证书校验 HTTPS；遇到代理/抓包/打包环境自签名证书错误时自动降级重试。"""
    try:
        return urllib.request.urlopen(req, timeout=timeout, context=_build_ssl_context(verify=True))
    except Exception as e:
        if _is_ssl_cert_error(e):
            log_warning(f"HTTPS 证书校验失败，尝试忽略证书校验重试 ({req.full_url}): {e}")
            return urllib.request.urlopen(req, timeout=timeout, context=_build_ssl_context(verify=False))
        raise


def _format_update_network_error(err: Exception) -> str:
    """将更新检测/下载时的底层网络或 SSL 异常转为清晰的中文排查提示。"""
    if err is None:
        return "网络超时或无法访问更新源"
    reason = getattr(err, "reason", None)
    text = f"{err} {reason or ''}"
    text_low = text.lower()
    if _is_ssl_cert_error(err):
        return (
            "SSL 证书校验失败：检测到自签名证书（可能是本机开启了 Reqable / Fiddler 等抓包工具、"
            "代理软件的 HTTPS 解密，或安全软件拦截了流量）。\n请关闭抓包/代理的 HTTPS 拦截后重试。"
        )
    if (
        isinstance(err, ConnectionRefusedError)
        or isinstance(reason, ConnectionRefusedError)
        or "10061" in text
        or "积极拒绝" in text
    ):
        return (
            "连接被拒绝（WinError 10061）：可能是系统代理已开启但代理软件尚未启动，"
            "请先启动代理客户端或关闭系统代理后重试。"
        )
    if (
        isinstance(err, (TimeoutError, socket.timeout))
        or isinstance(reason, (TimeoutError, socket.timeout))
        or "timed out" in text_low
    ):
        return "连接超时，请检查网络连接或代理设置后重试。"
    return str(err)


def _http_get_bytes(url: str, timeout: float = 10.0, accept: str = "*/*") -> bytes:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"JksDesktopTool/{APP_VERSION}",
            "Accept": accept,
            "Cache-Control": "no-cache",
        },
    )
    with _urlopen_with_ssl_fallback(req, timeout=timeout) as resp:
        return resp.read()


def check_github_update(
    repo: str = DEFAULT_UPDATE_REPO,
    mirror_prefix: str = "",
    timeout: float = 10.0,
) -> dict:
    """
    检查 GitHub Releases 最新版本。
    优先读取 Releases/latest/download/version.json（免 API 限流）；
    若返回 404，自动回退读取 GitHub REST API。
    """
    urls = get_github_release_urls(repo)
    slug = urls["repo"]
    manifest_url = urls["manifest_url"]
    tried_urls = []
    if mirror_prefix.strip():
        tried_urls.append(apply_mirror_prefix(manifest_url, mirror_prefix))
    tried_urls.append(manifest_url)

    data_obj = None
    source = "manifest"
    saw_404 = False
    last_err = None

    for target_url in tried_urls:
        try:
            raw = _http_get_bytes(target_url, timeout=timeout, accept="application/json")
            parsed = json.loads(raw.decode("utf-8-sig"))
            if isinstance(parsed, dict) and parsed.get("version"):
                data_obj = parsed
                break
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code == 404:
                saw_404 = True
            log_warning(f"检查更新清单 HTTP {e.code}: {target_url}")
        except Exception as e:
            last_err = e
            log_warning(f"检查更新清单失败 ({target_url}): {e}")

    if data_obj is not None:
        remote_ver = str(data_obj.get("version", "")).strip()
        remote_tools_ver = str(data_obj.get("tools_version", "")).strip()
        exe_url = str(data_obj.get("exe_url", "")).strip() or f"https://github.com/{slug}/releases/latest/download/jks_tool.exe"
        exe_sha = str(data_obj.get("exe_sha256", "")).strip().lower()
        portable_url = str(data_obj.get("portable_url", "")).strip()
        portable_sha = str(data_obj.get("portable_sha256", "")).strip().lower()
        changelog = str(data_obj.get("changelog", "") or "").strip()
        release_url = str(data_obj.get("release_url", "")).strip() or urls["releases_page"]
    elif saw_404:
        # 回退到 GitHub API（兼容仅发布了 Release 但未附带 version.json 的情况）
        source = "github_api"
        try:
            raw = _http_get_bytes(urls["api_url"], timeout=timeout, accept="application/vnd.github+json")
            rel = json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise RuntimeError(f"仓库 {slug} 尚未发布正式 Release（或仓库为私有/名称不正确）。") from e
            if e.code == 403:
                raise RuntimeError("GitHub API 访问受限（可能触发每小时限流），请稍后再试或上传 version.json。") from e
            raise RuntimeError(f"访问 GitHub 失败（HTTP {e.code}）。") from e
        except Exception as e:
            raise RuntimeError(f"连接更新源失败：{_format_update_network_error(e)}") from e

        remote_ver = str(rel.get("tag_name", "") or rel.get("name", "")).strip()
        if not remote_ver:
            raise RuntimeError("未能从 GitHub Release 读取版本号。")
        remote_tools_ver = ""
        exe_url = ""
        exe_sha = ""
        portable_url = ""
        portable_sha = ""
        for asset in rel.get("assets") or []:
            nm = str(asset.get("name", "")).lower()
            dl = str(asset.get("browser_download_url", "")).strip()
            digest = str(asset.get("digest", "") or "").strip().lower()
            if digest.startswith("sha256:"):
                digest = digest[7:]
            if nm == "jks_tool.exe" or (nm.endswith(".exe") and "jks" in nm and not exe_url):
                exe_url = dl
                exe_sha = digest
            elif nm.endswith(".zip") and "portable" in nm:
                portable_url = dl
                portable_sha = digest
        changelog = str(rel.get("body", "") or "").strip()
        release_url = str(rel.get("html_url", "")).strip() or urls["releases_page"]
    else:
        raise RuntimeError(f"连接更新源失败：{_format_update_network_error(last_err)}")

    has_update = is_newer_version(remote_ver, APP_VERSION)
    tools_changed = bool(remote_tools_ver and remote_tools_ver != TOOLS_VERSION)
    return {
        "has_update": has_update,
        "local_version": APP_VERSION,
        "remote_version": remote_ver.lstrip("vV") if remote_ver else "",
        "remote_tag": remote_ver,
        "local_tools_version": TOOLS_VERSION,
        "remote_tools_version": remote_tools_ver,
        "tools_changed": tools_changed,
        "exe_url": exe_url,
        "exe_sha256": exe_sha,
        "portable_url": portable_url,
        "portable_sha256": portable_sha,
        "changelog": changelog or "暂无更新说明。",
        "release_url": release_url,
        "repo": slug,
        "source": source,
    }


def download_file_with_progress(
    url: str,
    dest_path: str,
    expected_sha256: str = "",
    mirror_prefix: str = "",
    progress_cb=None,
    cancel_event=None,
    timeout: float = 20.0,
    magic_bytes: bytes = None,
) -> str:
    """流式下载更新文件到 .part 临时文件，校验魔数与 SHA256 后原子替换目标路径。"""
    if not url:
        raise ValueError("下载地址为空。")
    part_path = dest_path + ".part"
    os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)

    urls_to_try = []
    if mirror_prefix.strip():
        urls_to_try.append(apply_mirror_prefix(url, mirror_prefix))
    if not urls_to_try or urls_to_try[-1] != url:
        urls_to_try.append(url)

    last_err = None
    for idx, dl_url in enumerate(urls_to_try):
        try:
            req = urllib.request.Request(
                dl_url,
                headers={"User-Agent": f"JksDesktopTool/{APP_VERSION}"},
            )
            hasher = hashlib.sha256()
            downloaded = 0
            first_chunk = b""

            with _urlopen_with_ssl_fallback(req, timeout=timeout) as resp, open(part_path, "wb") as out_f:
                total_hdr = resp.headers.get("Content-Length")
                total = int(total_hdr) if total_hdr and total_hdr.isdigit() else 0
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        raise InterruptedError("下载已取消。")
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    if not first_chunk:
                        first_chunk = chunk[:16]
                        if magic_bytes and not first_chunk.startswith(magic_bytes):
                            raise ValueError("下载内容格式异常（可能返回了网页错误页或加速节点失效）。")
                    out_f.write(chunk)
                    hasher.update(chunk)
                    downloaded += len(chunk)
                    if progress_cb:
                        progress_cb(downloaded, total)

            if downloaded == 0:
                raise ValueError("下载文件为空。")

            if expected_sha256:
                actual = hasher.hexdigest().lower()
                expected = expected_sha256.strip().lower()
                if actual != expected:
                    raise ValueError(f"SHA256 校验失败！\n期望: {expected}\n实际: {actual}")

            os.replace(part_path, dest_path)
            log_info(f"更新文件下载校验完成: {dest_path} ({downloaded} bytes)")
            return dest_path
        except InterruptedError:
            try:
                if os.path.isfile(part_path):
                    os.remove(part_path)
            except Exception:
                pass
            raise
        except Exception as e:
            last_err = e
            try:
                if os.path.isfile(part_path):
                    os.remove(part_path)
            except Exception:
                pass
            log_warning(f"下载失败 ({dl_url}, attempt {idx + 1}/{len(urls_to_try)}): {e}")

    raise RuntimeError(f"下载失败：{_format_update_network_error(last_err)}")


def _ps_quote(s: str) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def build_self_update_ps1_content(
    new_exe_path: str,
    target_exe_path: str,
    wait_pid: int,
    relaunch: bool = True,
) -> str:
    """生成 Windows PowerShell 安全自替换脚本（支持中文路径、空格、自动备份与失败回滚）。"""
    bak_path = target_exe_path + ".bak"
    relaunch_block = (
        f"Start-Process -FilePath {_ps_quote(target_exe_path)} -WorkingDirectory {_ps_quote(os.path.dirname(target_exe_path))}\n"
        if relaunch
        else ""
    )
    return (
        "$ErrorActionPreference = 'Stop'\n"
        f"$oldPid = {int(wait_pid)}\n"
        f"$newExe = {_ps_quote(os.path.abspath(new_exe_path))}\n"
        f"$targetExe = {_ps_quote(os.path.abspath(target_exe_path))}\n"
        f"$bakExe = {_ps_quote(os.path.abspath(bak_path))}\n"
        "$scriptSelf = $MyInvocation.MyCommand.Path\n"
        "\n"
        "for ($i = 0; $i -lt 60; $i++) {\n"
        "  if (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) { break }\n"
        "  Start-Sleep -Milliseconds 250\n"
        "}\n"
        "Start-Sleep -Milliseconds 350\n"
        "\n"
        "$replaced = $false\n"
        "$hadBackup = $false\n"
        "try {\n"
        "  if (Test-Path -LiteralPath $bakExe) { Remove-Item -LiteralPath $bakExe -Force -ErrorAction SilentlyContinue }\n"
        "  if (Test-Path -LiteralPath $targetExe) {\n"
        "    for ($r = 0; $r -lt 20; $r++) {\n"
        "      try {\n"
        "        Move-Item -LiteralPath $targetExe -Destination $bakExe -Force\n"
        "        $hadBackup = $true\n"
        "        break\n"
        "      } catch {\n"
        "        Start-Sleep -Milliseconds 300\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  Move-Item -LiteralPath $newExe -Destination $targetExe -Force\n"
        "  $replaced = $true\n"
        "} catch {\n"
        "  if ($hadBackup -and (Test-Path -LiteralPath $bakExe) -and -not (Test-Path -LiteralPath $targetExe)) {\n"
        "    Move-Item -LiteralPath $bakExe -Destination $targetExe -Force -ErrorAction SilentlyContinue\n"
        "  }\n"
        "}\n"
        "\n"
        "if ($replaced) {\n"
        "  Remove-Item -LiteralPath $bakExe -Force -ErrorAction SilentlyContinue\n"
        f"  {relaunch_block}"
        "}\n"
        "if ($scriptSelf -and (Test-Path -LiteralPath $scriptSelf)) {\n"
        "  Remove-Item -LiteralPath $scriptSelf -Force -ErrorAction SilentlyContinue\n"
        "}\n"
    )


def launch_self_update_script(
    new_exe_path: str,
    target_exe_path: str = None,
    wait_pid: int = None,
    relaunch: bool = True,
) -> str:
    """写出并启动后台 PowerShell 自替换脚本，返回脚本路径。"""
    if sys.platform != "win32":
        raise OSError("自动覆盖重启仅支持 Windows 系统。")
    if target_exe_path is None:
        if not getattr(sys, "frozen", False):
            raise RuntimeError("当前为源码调试运行模式，不支持覆盖自身 exe。")
        target_exe_path = sys.executable
    if wait_pid is None:
        wait_pid = os.getpid()

    content = build_self_update_ps1_content(new_exe_path, target_exe_path, wait_pid, relaunch=relaunch)
    script_path = os.path.join(tempfile.gettempdir(), f"jks_tool_update_{os.getpid()}.ps1")
    with open(script_path, "w", encoding="utf-8-sig") as f:
        f.write(content)

    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-WindowStyle", "Hidden",
        "-File", script_path,
    ]
    flags = subprocess.CREATE_NO_WINDOW | getattr(subprocess, "DETACHED_PROCESS", 0)
    subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
        close_fds=True,
    )
    log_info(f"已拉起自更新脚本: {script_path} -> {target_exe_path}")
    return script_path


