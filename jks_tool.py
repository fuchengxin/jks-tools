#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
JKS 密钥与签名桌面工具 (JKS Keystore & Signing Studio) v1.0.0
功能：
  1. 生成 JKS / PKCS12 密钥库 + 一键生成 Gradle signingConfigs + 保存预设
  2. 提取 JKS / Keystore / APK / 证书 / 鸿蒙 (.p7b / .hap / .app) 信息 + APP 备案信息 + 证书有效期预警
  3. APK / JAR / AAB 签名与校验：4KB/16KB zipalign + 对齐校验 + 加固包清理旧 META-INF + 批量签名 + 一键认领空包
  4. JKS / APK / 证书 签名一致性比对
  5. 密钥库维护：JKS ⇄ PKCS12 互转、改密、改别名、删别名、导出 .cer/.pem
  6. 全局体验：Windows 原生文件拖放、多项目签名预设（DPAPI 加密）、记住最近目录、全页滚轮滚动
"""

import base64
import ctypes
import difflib
import math
import os
import queue
import secrets
import shutil
import string
import struct
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
import traceback
import webbrowser
import zlib
from ctypes import wintypes
from datetime import datetime
from tkinter import filedialog as _tk_filedialog
from tkinter import messagebox as _tk_messagebox
from tkinter import scrolledtext, ttk

import jks_core as core

_ACTIVE_ROOT = None


class _DefaultParentDialogProxy:
    """为 messagebox / filedialog 自动补充默认 parent=主窗口，避免多屏或无父窗口时跑偏到左上角。"""

    def __init__(self, module):
        self._module = module

    def __getattr__(self, name):
        attr = getattr(self._module, name)
        if not callable(attr):
            return attr

        def _wrapped(*args, **kwargs):
            parent = kwargs.get("parent")
            if parent is not None:
                alive = False
                try:
                    alive = bool(parent.winfo_exists())
                except Exception:
                    alive = False
                if not alive:
                    kwargs.pop("parent", None)
            if "parent" not in kwargs and _ACTIVE_ROOT is not None:
                try:
                    if _ACTIVE_ROOT.winfo_exists() and _ACTIVE_ROOT.winfo_viewable():
                        kwargs["parent"] = _ACTIVE_ROOT
                except Exception:
                    pass
            return attr(*args, **kwargs)

        return _wrapped


messagebox = _DefaultParentDialogProxy(_tk_messagebox)
filedialog = _DefaultParentDialogProxy(_tk_filedialog)

THEME_LABELS = {
    "system": "🌓 跟随系统",
    "light": "☀ 浅色",
    "dark": "🌙 深色",
}


def detect_system_theme() -> str:
    """读取 Windows 系统浅色/深色主题设置（AppsUseLightTheme: 0=深色, 1=浅色）。"""
    if sys.platform != "win32":
        return "light"
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return "dark" if int(val) == 0 else "light"
    except Exception:
        return "light"


def build_palette(theme_mode: str = "system") -> dict:
    """根据主题模式（system / light / dark）生成色板。"""
    resolved = detect_system_theme() if theme_mode == "system" else theme_mode
    if resolved == "dark":
        return {
            "mode": "dark",
            "bg": "#0F172A",
            "card": "#1E293B",
            "border": "#334155",
            "input_bg": "#0F172A",
            "readonly_bg": "#172033",
            "btn_bg": "#334155",
            "btn_hover": "#475569",
            "tab_bg": "#162032",
            "nav_hover": "#273549",
            "primary": "#3B82F6",
            "primary_hover": "#60A5FA",
            "primary_soft": "#1D3456",
            "success": "#4ADE80",
            "success_bg": "#14532D",
            "warning": "#FBBF24",
            "warning_bg": "#78350F",
            "danger": "#F87171",
            "danger_bg": "#7F1D1D",
            "text": "#F1F5F9",
            "muted": "#94A3B8",
            "log_bg": "#020617",
            "log_fg": "#E2E8F0",
        }
    return {
        "mode": "light",
        "bg": "#F4F6F9",
        "card": "#FFFFFF",
        "border": "#DCE2EB",
        "input_bg": "#FFFFFF",
        "readonly_bg": "#F8FAFC",
        "btn_bg": "#EEF2F7",
        "btn_hover": "#E2E8F0",
        "tab_bg": "#E8EEF5",
        "nav_hover": "#F1F5F9",
        "primary": "#2563EB",
        "primary_hover": "#1D4ED8",
        "primary_soft": "#EFF6FF",
        "success": "#16A34A",
        "success_bg": "#DCFCE7",
        "warning": "#D97706",
        "warning_bg": "#FEF3C7",
        "danger": "#DC2626",
        "danger_bg": "#FEE2E2",
        "text": "#1E293B",
        "muted": "#64748B",
        "log_bg": "#0F172A",
        "log_fg": "#E2E8F0",
    }


COLORS = build_palette("system")


def _hex_to_rgb(hex_color: str) -> tuple:
    s = (hex_color or "#2563EB").strip().lstrip("#")
    if len(s) != 6:
        return (37, 99, 235)
    return (int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16))


def _encode_png_b64(width: int, height: int, rgba_rows: list) -> str:
    """将 RGBA 像素行编码为 base64 PNG 字符串，供 tk.PhotoImage 直接加载。"""
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = b"".join(b"\x00" + bytes(row) for row in rgba_rows)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
    return base64.b64encode(png).decode("ascii")


def _dist_point_to_seg(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    dx, dy = bx - ax, by - ay
    if dx == 0 and dy == 0:
        return math.hypot(px - ax, py - ay)
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def _rounded_rect_sdf(px: float, py: float, cx: float, cy: float, hx: float, hy: float, r: float) -> float:
    qx = abs(px - cx) - (hx - r)
    qy = abs(py - cy) - (hy - r)
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r


def _render_indicator_png_b64(kind: str, checked: bool, disabled: bool, palette: dict) -> str:
    """渲染 16x16 抗锯齿现代风格复选框（带 ✓ 对勾）或单选框图标。"""
    size = 16
    ss = 2  # 2x 超采样抗锯齿
    bg_rgb = _hex_to_rgb(palette["readonly_bg"] if disabled else palette["input_bg"])
    border_rgb = _hex_to_rgb(palette["border"] if disabled else palette["muted"])
    primary_rgb = _hex_to_rgb(palette["muted"] if disabled else palette["primary"])
    check_rgb = (255, 255, 255)
    pad_right = 4  # 图标右侧留白 4px，让文字与勾选框间距更舒适
    out_w = size + pad_right

    rows = []
    for y in range(size):
        row = bytearray()
        for x in range(out_w):
            if x >= size:
                row.extend((0, 0, 0, 0))
                continue
            r_acc = g_acc = b_acc = a_acc = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    px = x + (sx + 0.5) / ss
                    py = y + (sy + 0.5) / ss
                    cr, cg, cb, ca = 0, 0, 0, 0

                    if kind == "check":
                        d = _rounded_rect_sdf(px, py, 8.0, 8.0, 6.8, 6.8, 2.8)
                        if d <= 0.0:
                            if checked:
                                cr, cg, cb, ca = primary_rgb[0], primary_rgb[1], primary_rgb[2], 255
                                d1 = _dist_point_to_seg(px, py, 4.1, 8.2, 6.9, 11.1)
                                d2 = _dist_point_to_seg(px, py, 6.9, 11.1, 12.1, 5.1)
                                if min(d1, d2) <= 1.15:
                                    cr, cg, cb, ca = check_rgb[0], check_rgb[1], check_rgb[2], 255
                            else:
                                if d >= -1.35:
                                    cr, cg, cb, ca = border_rgb[0], border_rgb[1], border_rgb[2], 255
                                else:
                                    cr, cg, cb, ca = bg_rgb[0], bg_rgb[1], bg_rgb[2], 255
                    else:  # radio
                        dist = math.hypot(px - 8.0, py - 8.0)
                        if dist <= 6.8:
                            if checked:
                                if dist >= 5.3:
                                    cr, cg, cb, ca = primary_rgb[0], primary_rgb[1], primary_rgb[2], 255
                                elif dist <= 3.3:
                                    cr, cg, cb, ca = primary_rgb[0], primary_rgb[1], primary_rgb[2], 255
                                else:
                                    cr, cg, cb, ca = bg_rgb[0], bg_rgb[1], bg_rgb[2], 255
                            else:
                                if dist >= 5.4:
                                    cr, cg, cb, ca = border_rgb[0], border_rgb[1], border_rgb[2], 255
                                else:
                                    cr, cg, cb, ca = bg_rgb[0], bg_rgb[1], bg_rgb[2], 255

                    r_acc += cr * (ca / 255.0)
                    g_acc += cg * (ca / 255.0)
                    b_acc += cb * (ca / 255.0)
                    a_acc += ca

            cnt = ss * ss
            a_out = int(round(a_acc / cnt))
            if a_out > 0:
                alpha_sum = a_acc / 255.0
                r_out = int(round(min(255.0, r_acc / alpha_sum)))
                g_out = int(round(min(255.0, g_acc / alpha_sum)))
                b_out = int(round(min(255.0, b_acc / alpha_sum)))
            else:
                r_out = g_out = b_out = 0
            row.extend((r_out, g_out, b_out, a_out))
        rows.append(row)
    return _encode_png_b64(out_w, size, rows)


class _RECT(ctypes.Structure):
    _fields_ = [
        ("left", wintypes.LONG),
        ("top", wintypes.LONG),
        ("right", wintypes.LONG),
        ("bottom", wintypes.LONG),
    ]


class _MONITORINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("rcMonitor", _RECT),
        ("rcWork", _RECT),
        ("dwFlags", wintypes.DWORD),
    ]


def _get_work_area_for_window(window) -> tuple:
    """获取窗口所在显示器的可用工作区 (left, top, right, bottom)，兼容多显示器与任务栏。"""
    if sys.platform == "win32" and window is not None:
        try:
            user32 = ctypes.windll.user32
            user32.GetParent.argtypes = [wintypes.HWND]
            user32.GetParent.restype = wintypes.HWND
            user32.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
            user32.MonitorFromWindow.restype = wintypes.HMONITOR
            user32.GetMonitorInfoW.argtypes = [wintypes.HMONITOR, ctypes.POINTER(_MONITORINFO)]
            user32.GetMonitorInfoW.restype = wintypes.BOOL

            hwnd = user32.GetParent(window.winfo_id()) or window.winfo_id()
            # MONITOR_DEFAULTTONEAREST = 2
            hmon = user32.MonitorFromWindow(hwnd, 2)
            if hmon:
                mi = _MONITORINFO()
                mi.cbSize = ctypes.sizeof(_MONITORINFO)
                if user32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
                    r = mi.rcWork
                    if (r.right - r.left) >= 320 and (r.bottom - r.top) >= 240:
                        return (int(r.left), int(r.top), int(r.right), int(r.bottom))
        except Exception:
            pass
    try:
        return (0, 0, int(window.winfo_screenwidth()), int(window.winfo_screenheight()) - 40)
    except Exception:
        return (0, 0, 1280, 720)


def center_window_over_parent(win, parent, width: int, height: int):
    """将弹窗相对父窗口居中（支持多显示器并自动钳制在当前显示器工作区内）。"""
    try:
        if parent is not None and parent.winfo_exists():
            parent.update_idletasks()
            work_left, work_top, work_right, work_bottom = _get_work_area_for_window(parent)
            pw = parent.winfo_width()
            ph = parent.winfo_height()
            px = parent.winfo_x()
            py = parent.winfo_y()
            if pw > 100 and ph > 100 and parent.winfo_viewable():
                x = px + (pw - width) // 2
                y = py + (ph - height) // 2
            else:
                x = work_left + ((work_right - work_left) - width) // 2
                y = work_top + ((work_bottom - work_top) - height) // 2
        else:
            work_left, work_top, work_right, work_bottom = _get_work_area_for_window(win)
            x = work_left + ((work_right - work_left) - width) // 2
            y = work_top + ((work_bottom - work_top) - height) // 2

        max_x = max(work_left, work_right - width)
        max_y = max(work_top, work_bottom - height)
        x = max(work_left, min(x, max_x))
        y = max(work_top, min(y, max_y))
        win.geometry(f"{int(width)}x{int(height)}+{int(x)}+{int(y)}")
    except Exception:
        win.geometry(f"{int(width)}x{int(height)}")


def finalize_centered_dialog(win: tk.Toplevel, parent, width: int, height: int, grab: bool = True):
    """在弹窗控件构建完毕后一次性定位居中、同步深浅标题栏并显示，避免左上角闪烁。"""
    win.update_idletasks()
    center_window_over_parent(win, parent, width, height)
    set_windows_titlebar_dark(win, COLORS.get("mode") == "dark")
    win.deiconify()
    win.lift()
    if grab:
        try:
            win.grab_set()
        except Exception:
            pass
    try:
        win.focus_set()
    except Exception:
        pass


def set_windows_titlebar_dark(window, is_dark: bool):
    """Windows 10/11 同步原生窗口标题栏深浅色。"""
    if sys.platform != "win32":
        return
    try:
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
        val = ctypes.c_int(1 if is_dark else 0)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                wintypes.HWND(hwnd),
                ctypes.c_uint(attr),
                ctypes.byref(val),
                ctypes.sizeof(val),
            )
    except Exception:
        pass


KEYSTORE_EXTS = (".jks", ".keystore", ".p12", ".pfx", ".bks")
PACKAGE_EXTS = (".apk", ".jar", ".aab")
PASSWORDLESS_INFO_EXTS = (".apk", ".cer", ".crt", ".der", ".pem", ".p7b", ".hap", ".app")


# =============================================================================
# Windows 原生文件拖放 (WM_DROPFILES, 纯 ctypes + 队列轮询，避免 Python 3.13 GIL 崩溃)
# =============================================================================
class WinFileDropTarget:
    """为 Tkinter 主窗口挂载 Windows 原生 Drag & Drop (WM_DROPFILES)。"""

    WM_DROPFILES = 0x0233
    WM_COPYDATA = 0x004A
    WM_COPYGLOBALDATA = 0x0049
    GWL_WNDPROC = -4
    MSGFLT_ALLOW = 1

    def __init__(self, root: tk.Tk, on_drop):
        self.root = root
        self.on_drop = on_drop
        self.hwnd = None
        self._old_wndproc = None
        self._new_wndproc = None
        self._queue = queue.Queue()
        self._stopped = False
        self._install_job = None
        self._poll_job = None
        if sys.platform == "win32":
            self._install_job = self.root.after(150, self._install)

    def _poll_queue(self):
        self._poll_job = None
        if self._stopped:
            return
        try:
            while True:
                files = self._queue.get_nowait()
                if files:
                    try:
                        self.on_drop(files)
                    except Exception as e:
                        core.log_exception("处理拖放文件失败", e)
        except queue.Empty:
            pass
        if not self._stopped:
            try:
                self._poll_job = self.root.after(80, self._poll_queue)
            except Exception:
                self._stopped = True

    def _install(self):
        try:
            self.root.update_idletasks()
            user32 = ctypes.windll.user32
            shell32 = ctypes.windll.shell32

            is_64 = ctypes.sizeof(ctypes.c_void_p) == 8
            LRESULT = ctypes.c_ssize_t
            WPARAM = ctypes.c_size_t
            LPARAM = ctypes.c_ssize_t
            WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

            user32.GetParent.argtypes = [wintypes.HWND]
            user32.GetParent.restype = wintypes.HWND
            hwnd = user32.GetParent(self.root.winfo_id()) or self.root.winfo_id()
            self.hwnd = hwnd

            shell32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
            shell32.DragAcceptFiles.restype = None
            shell32.DragQueryFileW.argtypes = [ctypes.c_void_p, wintypes.UINT, wintypes.LPWSTR, wintypes.UINT]
            shell32.DragQueryFileW.restype = wintypes.UINT
            shell32.DragFinish.argtypes = [ctypes.c_void_p]
            shell32.DragFinish.restype = None

            shell32.DragAcceptFiles(hwnd, True)

            # 兼容不同权限级别窗口拖放
            try:
                user32.ChangeWindowMessageFilterEx.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.DWORD, ctypes.c_void_p]
                user32.ChangeWindowMessageFilterEx.restype = wintypes.BOOL
                for msg in (self.WM_DROPFILES, self.WM_COPYDATA, self.WM_COPYGLOBALDATA):
                    user32.ChangeWindowMessageFilterEx(hwnd, msg, self.MSGFLT_ALLOW, None)
            except Exception:
                pass

            set_wl = user32.SetWindowLongPtrW if is_64 else user32.SetWindowLongW
            set_wl.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
            set_wl.restype = ctypes.c_void_p

            user32.CallWindowProcW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
            user32.CallWindowProcW.restype = LRESULT

            drop_queue = self._queue

            def wnd_proc(h, msg, wparam, lparam):
                # 注意：wnd_proc 在 Tcl 消息泵释放 GIL 期间被异步回调，禁止在此直接调用任何 Tkinter/Tcl 方法！
                if msg == self.WM_DROPFILES:
                    hdrop = ctypes.c_void_p(wparam)
                    files = []
                    try:
                        count = shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
                        for i in range(count):
                            length = shell32.DragQueryFileW(hdrop, i, None, 0)
                            buf = ctypes.create_unicode_buffer(length + 1)
                            shell32.DragQueryFileW(hdrop, i, buf, length + 1)
                            if buf.value:
                                files.append(os.path.normpath(buf.value))
                    except Exception:
                        pass
                    finally:
                        try:
                            shell32.DragFinish(hdrop)
                        except Exception:
                            pass
                    if files:
                        try:
                            drop_queue.put_nowait(files)
                        except Exception:
                            pass
                    return 0
                return user32.CallWindowProcW(self._old_wndproc, h, msg, wparam, lparam)

            self._new_wndproc = WNDPROC(wnd_proc)
            proc_ptr = ctypes.cast(self._new_wndproc, ctypes.c_void_p)
            self._old_wndproc = set_wl(hwnd, self.GWL_WNDPROC, proc_ptr)
            self.root.bind("<Destroy>", self._uninstall, add="+")
            self._poll_job = self.root.after(80, self._poll_queue)
        except Exception as e:
            core.log_exception("安装 Windows 文件拖放钩子失败", e)

    def _uninstall(self, event=None):
        if event is not None and event.widget is not self.root:
            return
        self._stopped = True
        for job_attr in ("_install_job", "_poll_job"):
            jid = getattr(self, job_attr, None)
            if jid:
                try:
                    self.root.after_cancel(jid)
                except Exception:
                    pass
                setattr(self, job_attr, None)
        if self.hwnd and self._old_wndproc:
            try:
                user32 = ctypes.windll.user32
                is_64 = ctypes.sizeof(ctypes.c_void_p) == 8
                set_wl = user32.SetWindowLongPtrW if is_64 else user32.SetWindowLongW
                set_wl(self.hwnd, self.GWL_WNDPROC, self._old_wndproc)
            except Exception:
                pass
            self._old_wndproc = None


# =============================================================================
# Windows 系统托盘图标（纯 ctypes Shell_NotifyIconW，独立 Win32 消息线程）
# =============================================================================
class _NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uTimeoutOrVersion", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
    ]


class _WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", ctypes.c_void_p),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


class _POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


class _MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("message", wintypes.UINT),
        ("wParam", ctypes.c_size_t),
        ("lParam", ctypes.c_ssize_t),
        ("time", wintypes.DWORD),
        ("pt", _POINT),
    ]


class WinTrayIcon:
    """Windows 右下角系统托盘图标与右键菜单（独立消息线程，不阻塞 Tkinter）。"""

    WM_USER = 0x0400
    WM_TRAY = WM_USER + 20
    WM_COMMAND = 0x0111
    WM_CLOSE = 0x0010
    WM_DESTROY = 0x0002
    WM_LBUTTONUP = 0x0202
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205

    NIM_ADD = 0x00000000
    NIM_MODIFY = 0x00000001
    NIM_DELETE = 0x00000002
    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004
    NIF_INFO = 0x00000010
    NIIF_INFO = 0x00000001

    MF_STRING = 0x0000
    MF_SEPARATOR = 0x0800
    MF_CHECKED = 0x0008
    MF_UNCHECKED = 0x0000
    TPM_RIGHTBUTTON = 0x0002
    TPM_BOTTOMALIGN = 0x0020
    TPM_LEFTALIGN = 0x0000

    ID_SHOW = 1001
    ID_TAB_0 = 1010
    ID_TAB_1 = 1011
    ID_TAB_2 = 1012
    ID_TAB_3 = 1013
    ID_TAB_4 = 1014
    ID_TOGGLE_CTX = 1020
    ID_TOGGLE_CLOSE_TRAY = 1021
    ID_OPEN_LOGS = 1022
    ID_TOGGLE_AUTOSTART = 1023
    ID_CHECK_UPDATE = 1024
    ID_QUIT = 1099

    def __init__(self, icon_path: str, tooltip: str, on_command, get_flags):
        self.icon_path = icon_path
        self.tooltip = tooltip[:120]
        self.on_command = on_command
        self.get_flags = get_flags
        self.hwnd = None
        self.hicon = None
        self._ready = False
        self._stopped = False
        self._thread = None
        self._wndproc_ref = None
        self._class_name = f"JksToolTrayWnd_{os.getpid()}_{id(self)}"

    @property
    def is_ready(self) -> bool:
        return self._ready and not self._stopped

    def start(self):
        if sys.platform != "win32":
            return
        self._thread = threading.Thread(target=self._run_loop, name="WinTrayIconThread", daemon=True)
        self._thread.start()

    def _load_hicon(self):
        user32 = ctypes.windll.user32
        user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT]
        user32.LoadImageW.restype = wintypes.HANDLE
        user32.LoadIconW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
        user32.LoadIconW.restype = wintypes.HICON

        # IMAGE_ICON=1, LR_LOADFROMFILE=0x0010, LR_DEFAULTSIZE=0x0040
        if self.icon_path and os.path.isfile(self.icon_path):
            h = user32.LoadImageW(None, self.icon_path, 1, 0, 0, 0x0010 | 0x0040)
            if h:
                return h
        return user32.LoadIconW(None, ctypes.c_void_p(32512))  # IDI_APPLICATION

    def _add_tray_icon(self, hwnd):
        shell32 = ctypes.windll.shell32
        shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATAW)]
        shell32.Shell_NotifyIconW.restype = wintypes.BOOL

        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = self.NIF_MESSAGE | self.NIF_ICON | self.NIF_TIP
        nid.uCallbackMessage = self.WM_TRAY
        nid.hIcon = self.hicon
        nid.szTip = self.tooltip
        return bool(shell32.Shell_NotifyIconW(self.NIM_ADD, ctypes.byref(nid)))

    def _delete_tray_icon(self, hwnd):
        try:
            shell32 = ctypes.windll.shell32
            shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATAW)]
            shell32.Shell_NotifyIconW.restype = wintypes.BOOL
            nid = _NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
            nid.hWnd = hwnd
            nid.uID = 1
            shell32.Shell_NotifyIconW(self.NIM_DELETE, ctypes.byref(nid))
        except Exception:
            pass

    def show_balloon(self, title: str, message: str):
        if not self.is_ready or not self.hwnd:
            return
        try:
            shell32 = ctypes.windll.shell32
            shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATAW)]
            shell32.Shell_NotifyIconW.restype = wintypes.BOOL
            nid = _NOTIFYICONDATAW()
            nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
            nid.hWnd = self.hwnd
            nid.uID = 1
            nid.uFlags = self.NIF_INFO
            nid.szInfoTitle = (title or core.APP_TITLE)[:60]
            nid.szInfo = (message or "")[:240]
            nid.dwInfoFlags = self.NIIF_INFO
            shell32.Shell_NotifyIconW(self.NIM_MODIFY, ctypes.byref(nid))
        except Exception:
            pass

    def _show_popup_menu(self, hwnd):
        user32 = ctypes.windll.user32
        user32.CreatePopupMenu.argtypes = []
        user32.CreatePopupMenu.restype = wintypes.HMENU
        user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
        user32.AppendMenuW.restype = wintypes.BOOL
        user32.SetMenuDefaultItem.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
        user32.SetMenuDefaultItem.restype = wintypes.BOOL
        user32.GetCursorPos.argtypes = [ctypes.POINTER(_POINT)]
        user32.GetCursorPos.restype = wintypes.BOOL
        user32.SetForegroundWindow.argtypes = [wintypes.HWND]
        user32.SetForegroundWindow.restype = wintypes.BOOL
        user32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, ctypes.c_void_p]
        user32.TrackPopupMenu.restype = wintypes.BOOL
        user32.DestroyMenu.argtypes = [wintypes.HMENU]
        user32.DestroyMenu.restype = wintypes.BOOL
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t]
        user32.PostMessageW.restype = wintypes.BOOL

        flags = self.get_flags() or {}
        ctx_on = bool(flags.get("ctx_enabled", False))
        close_tray = bool(flags.get("close_to_tray", True))
        autostart_on = bool(flags.get("autostart_enabled", False))
        new_ver = str(flags.get("available_update_ver", "") or "").strip()

        hmenu = user32.CreatePopupMenu()
        if not hmenu:
            return
        try:
            user32.AppendMenuW(hmenu, self.MF_STRING, self.ID_SHOW, "显示主窗口")
            user32.SetMenuDefaultItem(hmenu, self.ID_SHOW, 0)
            user32.AppendMenuW(hmenu, self.MF_SEPARATOR, 0, None)
            user32.AppendMenuW(hmenu, self.MF_STRING, self.ID_TAB_0, "生成 JKS")
            user32.AppendMenuW(hmenu, self.MF_STRING, self.ID_TAB_1, "提取信息 && 备案")
            user32.AppendMenuW(hmenu, self.MF_STRING, self.ID_TAB_2, "签名与校验")
            user32.AppendMenuW(hmenu, self.MF_STRING, self.ID_TAB_3, "签名比对")
            user32.AppendMenuW(hmenu, self.MF_STRING, self.ID_TAB_4, "密钥库维护")
            user32.AppendMenuW(hmenu, self.MF_SEPARATOR, 0, None)
            user32.AppendMenuW(
                hmenu,
                self.MF_STRING | (self.MF_CHECKED if ctx_on else self.MF_UNCHECKED),
                self.ID_TOGGLE_CTX,
                "Windows 右键菜单集成",
            )
            user32.AppendMenuW(
                hmenu,
                self.MF_STRING | (self.MF_CHECKED if autostart_on else self.MF_UNCHECKED),
                self.ID_TOGGLE_AUTOSTART,
                "开机自动启动（静默驻留托盘）",
            )
            user32.AppendMenuW(
                hmenu,
                self.MF_STRING | (self.MF_CHECKED if close_tray else self.MF_UNCHECKED),
                self.ID_TOGGLE_CLOSE_TRAY,
                "关闭窗口时最小化到托盘",
            )
            user32.AppendMenuW(
                hmenu,
                self.MF_STRING,
                self.ID_CHECK_UPDATE,
                f"● 发现新版本 v{new_ver}（点击更新）" if new_ver else "检查更新...",
            )
            user32.AppendMenuW(hmenu, self.MF_STRING, self.ID_OPEN_LOGS, "打开日志目录")
            user32.AppendMenuW(hmenu, self.MF_SEPARATOR, 0, None)
            user32.AppendMenuW(hmenu, self.MF_STRING, self.ID_QUIT, "退出程序")

            pt = _POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(hwnd)
            user32.TrackPopupMenu(hmenu, self.TPM_LEFTALIGN | self.TPM_BOTTOMALIGN | self.TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, None)
            user32.PostMessageW(hwnd, 0, 0, 0)
        finally:
            user32.DestroyMenu(hmenu)

    def _run_loop(self):
        try:
            user32 = ctypes.windll.user32
            kernel32 = ctypes.windll.kernel32

            LRESULT = ctypes.c_ssize_t
            WPARAM = ctypes.c_size_t
            LPARAM = ctypes.c_ssize_t
            WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

            kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetModuleHandleW.restype = wintypes.HINSTANCE
            hinst = kernel32.GetModuleHandleW(None)

            user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
            user32.DefWindowProcW.restype = LRESULT
            user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
            user32.RegisterWindowMessageW.restype = wintypes.UINT
            wm_taskbar_created = user32.RegisterWindowMessageW("TaskbarCreated")

            def wnd_proc(h, msg, wparam, lparam):
                if msg == wm_taskbar_created and wm_taskbar_created:
                    self._add_tray_icon(h)
                    return 0
                if msg == self.WM_TRAY:
                    ev = lparam & 0xFFFF
                    if ev in (self.WM_LBUTTONUP, self.WM_LBUTTONDBLCLK):
                        self.on_command("show")
                    elif ev == self.WM_RBUTTONUP:
                        self._show_popup_menu(h)
                    return 0
                if msg == self.WM_COMMAND:
                    cmd_id = wparam & 0xFFFF
                    mapping = {
                        self.ID_SHOW: "show",
                        self.ID_TAB_0: "tab:0",
                        self.ID_TAB_1: "tab:1",
                        self.ID_TAB_2: "tab:2",
                        self.ID_TAB_3: "tab:3",
                        self.ID_TAB_4: "tab:4",
                        self.ID_TOGGLE_CTX: "toggle_ctx",
                        self.ID_TOGGLE_AUTOSTART: "toggle_autostart",
                        self.ID_TOGGLE_CLOSE_TRAY: "toggle_close_tray",
                        self.ID_CHECK_UPDATE: "check_update",
                        self.ID_OPEN_LOGS: "open_logs",
                        self.ID_QUIT: "quit",
                    }
                    action = mapping.get(cmd_id)
                    if action:
                        self.on_command(action)
                    return 0
                if msg == self.WM_CLOSE:
                    user32.DestroyWindow(h)
                    return 0
                if msg == self.WM_DESTROY:
                    self._delete_tray_icon(h)
                    user32.PostQuitMessage(0)
                    return 0
                return user32.DefWindowProcW(h, msg, wparam, lparam)

            self._wndproc_ref = WNDPROC(wnd_proc)
            wc = _WNDCLASSW()
            wc.lpfnWndProc = ctypes.cast(self._wndproc_ref, ctypes.c_void_p)
            wc.hInstance = hinst
            wc.lpszClassName = self._class_name

            user32.RegisterClassW.argtypes = [ctypes.POINTER(_WNDCLASSW)]
            user32.RegisterClassW.restype = wintypes.ATOM
            user32.RegisterClassW(ctypes.byref(wc))

            user32.CreateWindowExW.argtypes = [
                wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, ctypes.c_void_p,
            ]
            user32.CreateWindowExW.restype = wintypes.HWND

            hwnd = user32.CreateWindowExW(0, self._class_name, "JksToolTray", 0, 0, 0, 0, 0, None, None, hinst, None)
            if not hwnd:
                return
            self.hwnd = hwnd
            self.hicon = self._load_hicon()
            self._ready = self._add_tray_icon(hwnd)

            user32.GetMessageW.argtypes = [ctypes.POINTER(_MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
            user32.GetMessageW.restype = wintypes.BOOL
            user32.TranslateMessage.argtypes = [ctypes.POINTER(_MSG)]
            user32.DispatchMessageW.argtypes = [ctypes.POINTER(_MSG)]

            m = _MSG()
            while not self._stopped and user32.GetMessageW(ctypes.byref(m), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(m))
                user32.DispatchMessageW(ctypes.byref(m))

            self._delete_tray_icon(hwnd)
            if self.hicon and self.icon_path and os.path.isfile(self.icon_path):
                try:
                    user32.DestroyIcon(self.hicon)
                except Exception:
                    pass
            try:
                user32.UnregisterClassW(self._class_name, hinst)
            except Exception:
                pass
        except Exception as e:
            core.log_exception("Windows 系统托盘线程异常", e)
        finally:
            self._ready = False

    def stop(self):
        self._stopped = True
        if self.hwnd and sys.platform == "win32":
            try:
                user32 = ctypes.windll.user32
                user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t]
                user32.PostMessageW.restype = wintypes.BOOL
                user32.PostMessageW(self.hwnd, self.WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)


# =============================================================================
# 通用弹窗：工具路径设置 / 签名预设管理 / Gradle 代码生成器
# =============================================================================
class InputPromptDialog(tk.Toplevel):
    """居中显示的主题自适应文本输入弹窗（替代默认贴左上角的 simpledialog）。"""

    def __init__(self, parent, title: str, prompt: str, initialvalue: str = ""):
        super().__init__(parent)
        self.withdraw()
        self.result = None
        self.title(title)
        self.resizable(False, False)
        self.configure(bg=COLORS["bg"])
        self.transient(parent)

        outer = ttk.Frame(self, padding=16)
        outer.pack(fill="both", expand=True)

        ttk.Label(
            outer,
            text=prompt,
            wraplength=420,
            justify="left",
        ).pack(anchor="w", pady=(0, 10))

        self.var = tk.StringVar(value=initialvalue or "")
        self.entry = ttk.Entry(outer, textvariable=self.var)
        self.entry.pack(fill="x", pady=(0, 14))
        self.entry.select_range(0, "end")
        self.entry.icursor("end")

        bar = ttk.Frame(outer)
        bar.pack(fill="x")
        ttk.Button(bar, text="取消", command=self._on_cancel).pack(side="right", padx=(8, 0))
        ttk.Button(bar, text="确定", style="Primary.TButton", command=self._on_ok).pack(side="right")

        self.bind("<Return>", lambda _e: self._on_ok())
        self.bind("<Escape>", lambda _e: self._on_cancel())
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)

        self.update_idletasks()
        req_w = max(450, self.winfo_reqwidth() + 12)
        req_h = max(155, self.winfo_reqheight() + 8)
        finalize_centered_dialog(self, parent, req_w, req_h)
        self.entry.focus_set()

    def _on_ok(self):
        self.result = self.var.get()
        self.destroy()

    def _on_cancel(self):
        self.result = None
        self.destroy()


def ask_centered_string(parent, title: str, prompt: str, initialvalue: str = ""):
    dlg = InputPromptDialog(parent, title, prompt, initialvalue=initialvalue)
    parent.wait_window(dlg)
    return dlg.result


class UpdateDialog(tk.Toplevel):
    """GitHub Releases 新版本提示、下载校验与一键重启更新弹窗。"""

    def __init__(self, parent, app, info: dict):
        super().__init__(parent)
        self.withdraw()
        self.app = app
        self.info = dict(info or {})
        self._downloading = False
        self._cancel_event = threading.Event()

        rver = self.info.get("remote_version", "")
        lver = self.info.get("local_version", core.APP_VERSION)
        self.title(f"发现新版本 v{rver}")
        self.minsize(560, 420)
        self.configure(bg=COLORS["bg"])
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        outer = ttk.Frame(self, padding=16)
        outer.pack(fill="both", expand=True)

        # 底部操作栏优先占位
        btn_bar = ttk.Frame(outer)
        btn_bar.pack(side="bottom", fill="x", pady=(12, 0))

        self.btn_exe_update = ttk.Button(
            btn_bar,
            text="⬇ 下载并重启更新 (.exe)",
            style="Primary.TButton",
            command=self._start_exe_update,
        )
        self.btn_exe_update.pack(side="left")

        self.btn_portable_dl = ttk.Button(
            btn_bar,
            text="📦 下载便携包 (.zip)",
            command=self._start_portable_download,
        )
        if self.info.get("portable_url"):
            self.btn_portable_dl.pack(side="left", padx=(8, 0))

        ttk.Button(
            btn_bar,
            text="🌐 Release 页面",
            command=lambda: webbrowser.open(self.info.get("release_url") or core.get_github_release_urls(self.info.get("repo", ""))["releases_page"]),
        ).pack(side="left", padx=(8, 0))

        self.btn_close = ttk.Button(btn_bar, text="稍后提醒", command=self._on_close)
        self.btn_close.pack(side="right")

        # 头部版本横幅
        head = tk.Frame(outer, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
        head.pack(fill="x", pady=(0, 10))
        tk.Label(
            head,
            text=f"发现新版本：v{rver}   （当前版本：v{lver}）",
            bg=COLORS["card"],
            fg=COLORS["primary"],
            anchor="w",
            padx=14,
            pady=8,
            font=("Microsoft YaHei UI", 11, "bold") if sys.platform == "win32" else ("Helvetica", 12, "bold"),
        ).pack(fill="x")

        if self.info.get("tools_changed"):
            tip_msg = (
                f"⚠ 内置工具链版本已变更（{self.info.get('local_tools_version', '')} → {self.info.get('remote_tools_version', '')}）。"
                "开发同事可只更新 .exe；测试/运营便携版建议同步下载新版便携包 (.zip)。"
            )
            tip_fg = COLORS["warning"]
            tip_bg = COLORS["warning_bg"]
        elif self.info.get("remote_tools_version"):
            tip_msg = "✔ 内置工具链 (tools/) 无变化，开发与便携版用户均只需热更新 jks_tool.exe。"
            tip_fg = COLORS["success"]
            tip_bg = COLORS["success_bg"]
        else:
            tip_msg = f"来源仓库：{self.info.get('repo', core.DEFAULT_UPDATE_REPO)}（下载前将自动校验文件格式与 SHA256）。"
            tip_fg = COLORS["muted"]
            tip_bg = COLORS["card"]

        self.tip_lbl = tk.Label(
            head,
            text=tip_msg,
            bg=tip_bg,
            fg=tip_fg,
            anchor="w",
            justify="left",
            wraplength=580,
            padx=14,
            pady=6,
            font=("Microsoft YaHei UI", 9) if sys.platform == "win32" else ("Helvetica", 10),
        )
        self.tip_lbl.pack(fill="x")

        # 进度区
        prog_box = ttk.Frame(outer)
        prog_box.pack(side="bottom", fill="x", pady=(8, 0))
        self.progress_var = tk.DoubleVar(value=0.0)
        self.progress_bar = ttk.Progressbar(prog_box, variable=self.progress_var, maximum=100.0, mode="determinate")
        self.progress_bar.pack(fill="x")
        self.lbl_prog = ttk.Label(prog_box, text="就绪 · 点击下方按钮开始下载更新", style="Muted.TLabel")
        self.lbl_prog.pack(anchor="w", pady=(4, 0))

        # 更新日志
        cl_card = ttk.LabelFrame(outer, text="更新说明 (Changelog)", style="Card.TLabelframe")
        cl_card.pack(fill="both", expand=True)
        txt = scrolledtext.ScrolledText(
            cl_card,
            height=9,
            font=("Microsoft YaHei UI", 9) if sys.platform == "win32" else ("Helvetica", 10),
            wrap="word",
            bg=COLORS["log_bg"],
            fg=COLORS["log_fg"],
            relief="flat",
            padx=8,
            pady=6,
        )
        txt.insert("1.0", self.info.get("changelog") or "暂无更新说明。")
        txt.configure(state="disabled")
        txt.pack(fill="both", expand=True)

        self.bind("<Escape>", lambda _e: self._on_close())
        finalize_centered_dialog(self, parent, 660, 470)

    def _safe_ui(self, fn):
        try:
            if self.winfo_exists():
                self.after(0, fn)
        except Exception:
            pass

    def _set_busy_ui(self, busy: bool):
        self._downloading = busy
        state = "disabled" if busy else "normal"
        self.btn_exe_update.configure(state=state)
        if self.info.get("portable_url"):
            self.btn_portable_dl.configure(state=state)
        self.btn_close.configure(text="取消下载" if busy else "稍后提醒")

    def _update_progress_ui(self, done: int, total: int, prefix: str):
        if total > 0:
            pct = min(100.0, done * 100.0 / total)
            self.progress_var.set(pct)
            self.lbl_prog.configure(text=f"{prefix} {pct:.1f}%  ({done / (1024 * 1024):.2f} / {total / (1024 * 1024):.2f} MB)")
        else:
            self.lbl_prog.configure(text=f"{prefix} 已下载 {done / (1024 * 1024):.2f} MB")

    def _start_exe_update(self):
        exe_url = self.info.get("exe_url", "")
        if not exe_url:
            messagebox.showwarning("提示", "该 Release 中未找到可下载的 jks_tool.exe，请点击「Release 页面」手动下载。", parent=self)
            return

        is_frozen = bool(getattr(sys, "frozen", False)) and sys.platform == "win32"
        if is_frozen:
            target_exe = os.path.abspath(sys.executable)
            dest_new = os.path.join(os.path.dirname(target_exe), "jks_tool_new.exe")
        else:
            chosen = filedialog.asksaveasfilename(
                parent=self,
                title="当前为源码调试模式，请选择新版 exe 保存位置",
                initialfile="jks_tool.exe",
                defaultextension=".exe",
                filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")],
            )
            if not chosen:
                return
            target_exe = ""
            dest_new = os.path.abspath(chosen)

        self._cancel_event.clear()
        self.progress_var.set(0.0)
        self._set_busy_ui(True)
        self.lbl_prog.configure(text="正在连接 GitHub 下载 jks_tool.exe...")
        mirror = self.app.update_cfg.get("mirror_prefix", "")
        sha256 = self.info.get("exe_sha256", "")

        def worker():
            try:
                core.download_file_with_progress(
                    url=exe_url,
                    dest_path=dest_new,
                    expected_sha256=sha256,
                    mirror_prefix=mirror,
                    progress_cb=lambda d, t: self._safe_ui(lambda dd=d, tt=t: self._update_progress_ui(dd, tt, "正在下载 jks_tool.exe...")),
                    cancel_event=self._cancel_event,
                    magic_bytes=b"MZ",
                )

                def on_done():
                    self._set_busy_ui(False)
                    self.progress_var.set(100.0)
                    if is_frozen:
                        self.lbl_prog.configure(text="下载校验通过，正在准备自动替换并重启...")
                        try:
                            core.launch_self_update_script(dest_new, target_exe, os.getpid(), relaunch=True)
                            self.destroy()
                            self.app._quit_app()
                        except Exception as e:
                            core.log_exception("启动自更新脚本失败", e)
                            messagebox.showerror("启动更新失败", f"文件已下载至：\n{dest_new}\n\n自动替换脚本启动失败：{e}", parent=self)
                    else:
                        self.lbl_prog.configure(text=f"下载校验完成：{dest_new}")
                        messagebox.showinfo(
                            "下载完成",
                            f"新版 jks_tool.exe 已下载并通过校验：\n{dest_new}\n\n（当前为源码调试模式，不自动覆盖运行环境。）",
                            parent=self,
                        )

                self._safe_ui(on_done)
            except InterruptedError:
                self._safe_ui(lambda: (self._set_busy_ui(False), self.progress_var.set(0.0), self.lbl_prog.configure(text="已取消下载。")))
            except Exception as e:
                core.log_exception("下载 jks_tool.exe 更新失败", e)
                msg = str(e)
                self._safe_ui(lambda m=msg: (
                    self._set_busy_ui(False),
                    self.lbl_prog.configure(text=f"下载失败：{m}"),
                    messagebox.showerror("更新下载失败", f"{m}\n\n提示：可在「⚙ 设置」中填写 GitHub 下载加速前缀，或点击「Release 页面」在浏览器下载。", parent=self),
                ))

        threading.Thread(target=worker, daemon=True).start()

    def _start_portable_download(self):
        p_url = self.info.get("portable_url", "")
        if not p_url:
            return
        rver = self.info.get("remote_version", "latest")
        dest_zip = filedialog.asksaveasfilename(
            parent=self,
            title="保存新版绿色便携包 (.zip)",
            initialfile=f"jks_tool_portable_v{rver}.zip",
            defaultextension=".zip",
            filetypes=[("ZIP 压缩包", "*.zip"), ("所有文件", "*.*")],
        )
        if not dest_zip:
            return

        self._cancel_event.clear()
        self.progress_var.set(0.0)
        self._set_busy_ui(True)
        self.lbl_prog.configure(text="正在连接 GitHub 下载便携包...")
        mirror = self.app.update_cfg.get("mirror_prefix", "")
        sha256 = self.info.get("portable_sha256", "")

        def worker():
            try:
                core.download_file_with_progress(
                    url=p_url,
                    dest_path=dest_zip,
                    expected_sha256=sha256,
                    mirror_prefix=mirror,
                    progress_cb=lambda d, t: self._safe_ui(lambda dd=d, tt=t: self._update_progress_ui(dd, tt, "正在下载便携包...")),
                    cancel_event=self._cancel_event,
                    magic_bytes=b"PK",
                )

                def on_done():
                    self._set_busy_ui(False)
                    self.progress_var.set(100.0)
                    self.lbl_prog.configure(text=f"便携包下载校验完成：{dest_zip}")
                    if messagebox.askyesno(
                        "下载完成",
                        f"绿色便携包已下载并通过校验：\n{dest_zip}\n\n是否立即打开所在文件夹？（覆盖前请先右键托盘彻底退出程序）",
                        parent=self,
                    ):
                        try:
                            if sys.platform == "win32":
                                subprocess.Popen(["explorer", "/select,", os.path.normpath(dest_zip)])
                        except Exception:
                            pass

                self._safe_ui(on_done)
            except InterruptedError:
                self._safe_ui(lambda: (self._set_busy_ui(False), self.progress_var.set(0.0), self.lbl_prog.configure(text="已取消下载。")))
            except Exception as e:
                core.log_exception("下载便携包更新失败", e)
                msg = str(e)
                self._safe_ui(lambda m=msg: (
                    self._set_busy_ui(False),
                    self.lbl_prog.configure(text=f"下载失败：{m}"),
                    messagebox.showerror("下载失败", m, parent=self),
                ))

        threading.Thread(target=worker, daemon=True).start()

    def _on_close(self):
        if self._downloading:
            self._cancel_event.set()
            return
        self.destroy()


class ToolSettingsDialog(tk.Toplevel):
    """外部工具路径、右键菜单、托盘行为与 GitHub 自动更新设置弹窗。"""

    def __init__(
        self,
        parent,
        tool_paths: dict,
        close_to_tray: bool,
        autostart_enabled: bool,
        update_cfg: dict,
        on_save,
        on_ctx_changed=None,
        on_check_update=None,
    ):
        super().__init__(parent)
        self.withdraw()
        self.title("工具路径与系统集成设置")
        self.resizable(True, False)
        self.configure(bg=COLORS["bg"])
        self.transient(parent)

        self.on_save = on_save
        self.on_ctx_changed = on_ctx_changed
        self.on_check_update = on_check_update
        self.vars = {k: tk.StringVar(value=tool_paths.get(k, "")) for k in core.TOOL_KEYS}
        self.v_close_to_tray = tk.BooleanVar(value=bool(close_to_tray))
        self.v_autostart = tk.BooleanVar(value=bool(autostart_enabled))
        uc = update_cfg or {}
        self.v_upd_auto = tk.BooleanVar(value=bool(uc.get("auto_check", True)))
        self.v_upd_repo = tk.StringVar(value=str(uc.get("repo", core.DEFAULT_UPDATE_REPO)))
        self.v_upd_mirror = tk.StringVar(value=str(uc.get("mirror_prefix", "")))

        container = ttk.Frame(self, padding=16)
        container.pack(fill="both", expand=True)

        intro_text = (
            "已检测到随包便携工具链 (tools/)，开箱即用无需安装 JDK / Android SDK；也可按需手动替换："
            if core.has_bundled_tools()
            else "程序已自动扫描本机 JDK 与 Android SDK，如有需要可手动指定路径："
        )
        ttk.Label(
            container,
            text=intro_text,
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(0, 8))

        grid = ttk.Frame(container)
        grid.pack(fill="x")
        grid.columnconfigure(1, weight=1)

        labels = [
            ("java", "java.exe (JDK 11+ 推荐)"),
            ("keytool", "keytool.exe (JDK)"),
            ("jarsigner", "jarsigner.exe (JDK)"),
            ("apksigner", "apksigner (.bat / .jar)"),
            ("zipalign", "zipalign.exe (SDK)"),
            ("aapt2", "aapt2.exe (SDK·APK包名)"),
            ("adb", "adb.exe (SDK·真机联动)"),
        ]

        for row, (key, title) in enumerate(labels):
            ttk.Label(grid, text=title, width=24).grid(row=row, column=0, sticky="w", pady=4)
            ttk.Entry(grid, textvariable=self.vars[key]).grid(row=row, column=1, sticky="ew", padx=8, pady=4)
            ttk.Button(grid, text="浏览...", width=9, command=lambda k=key: self._browse(k)).grid(row=row, column=2, pady=4)

        # Windows 右键菜单 & 托盘行为设置卡片
        ctx_card = ttk.LabelFrame(
            container,
            text="系统集成与托盘行为（无需管理员权限）",
            style="Card.TLabelframe",
        )
        ctx_card.pack(fill="x", pady=(12, 0))

        ctx_top = ttk.Frame(ctx_card, style="Card.TFrame")
        ctx_top.pack(fill="x")
        self.ctx_status_lbl = tk.Label(
            ctx_top,
            text="",
            bg=COLORS["card"],
            fg=COLORS["muted"],
            font=("Microsoft YaHei UI", 9, "bold") if sys.platform == "win32" else ("Helvetica", 10, "bold"),
        )
        self.ctx_status_lbl.pack(side="left")

        ttk.Button(ctx_top, text="✘ 关闭右键菜单", command=self._uninstall_ctx).pack(side="right")
        ttk.Button(ctx_top, text="✔ 启用 / 更新右键菜单", style="Primary.TButton", command=self._install_ctx).pack(side="right", padx=(0, 8))

        ttk.Label(
            ctx_card,
            text="启用后：右键 .apk/.jks/.keystore/.p12/.cer/.pem/.p7b/.hap 可直达「查看签名与备案」；右键 .apk/.jar/.aab 可直达「快速签名」（自动复用已打开窗口）。",
            style="CardMuted.TLabel",
            wraplength=710,
            justify="left",
        ).pack(anchor="w", pady=(6, 6))

        ttk.Checkbutton(
            ctx_card,
            text="开机自动启动（Windows 登录后静默最小化到右下角系统托盘，不弹窗打扰）",
            variable=self.v_autostart,
            state="normal" if sys.platform == "win32" else "disabled",
        ).pack(anchor="w", pady=(0, 4))

        ttk.Checkbutton(
            ctx_card,
            text="点击窗口右上角关闭 (×) 时最小化到右下角系统托盘（右键托盘图标可彻底退出）",
            variable=self.v_close_to_tray,
        ).pack(anchor="w")

        self._refresh_ctx_status()

        # GitHub Releases 自动更新设置卡片
        upd_card = ttk.LabelFrame(
            container,
            text=f"GitHub 在线更新设置（当前 v{core.APP_VERSION}）",
            style="Card.TLabelframe",
        )
        upd_card.pack(fill="x", pady=(10, 0))

        ttk.Checkbutton(
            upd_card,
            text="启动时后台静默检测新版本（仅在标题栏 / 托盘提醒，不自动强制更新）",
            variable=self.v_upd_auto,
        ).pack(anchor="w", pady=(0, 6))

        upd_grid = ttk.Frame(upd_card, style="Card.TFrame")
        upd_grid.pack(fill="x")
        upd_grid.columnconfigure(1, weight=1)

        ttk.Label(upd_grid, text="GitHub 仓库：", style="Card.TLabel", width=16).grid(row=0, column=0, sticky="w", pady=3)
        ttk.Entry(upd_grid, textvariable=self.v_upd_repo).grid(row=0, column=1, sticky="ew", padx=(4, 8), pady=3)
        ttk.Button(upd_grid, text="↻ 立即检查", width=11, command=self._trigger_check_update).grid(row=0, column=2, pady=3)

        ttk.Label(upd_grid, text="加速前缀 (可选)：", style="Card.TLabel", width=16).grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(upd_grid, textvariable=self.v_upd_mirror).grid(row=1, column=1, columnspan=2, sticky="ew", padx=(4, 0), pady=3)

        ttk.Label(
            upd_card,
            text="提示：默认从 Releases/latest/download/version.json 检查更新（免 API 限流）；国内直连较慢时可填写加速前缀（如 https://ghproxy.net/）。",
            style="CardMuted.TLabel",
            wraplength=710,
            justify="left",
        ).pack(anchor="w", pady=(4, 0))

        btn_bar = ttk.Frame(container)
        btn_bar.pack(fill="x", pady=(14, 0))
        ttk.Button(btn_bar, text="重新自动检测", command=self._redetect).pack(side="left")
        ttk.Button(btn_bar, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btn_bar, text="保存配置", style="Primary.TButton", command=self._save).pack(side="right")

        self.update_idletasks()
        req_h = max(725, container.winfo_reqheight() + 8)
        finalize_centered_dialog(self, parent, 780, req_h)

    def _trigger_check_update(self):
        repo = core.validate_repo_slug(self.v_upd_repo.get())
        if not repo:
            messagebox.showwarning("仓库格式错误", "请输入有效的 GitHub 仓库名，例如：fuchengxin/jks-tools", parent=self)
            return
        if self.on_check_update:
            self.on_check_update(repo=repo, mirror_prefix=self.v_upd_mirror.get().strip(), parent=self)

    def _refresh_ctx_status(self):
        if sys.platform != "win32":
            self.ctx_status_lbl.config(text="当前系统非 Windows，不支持右键菜单集成", fg=COLORS["muted"])
            return
        if core.is_context_menu_registered():
            self.ctx_status_lbl.config(text="右键菜单状态：✔ 已启用", fg=COLORS["success"])
        else:
            self.ctx_status_lbl.config(text="右键菜单状态：○ 已关闭", fg=COLORS["muted"])

    def _install_ctx(self):
        try:
            cnt = core.register_context_menu()
            self._refresh_ctx_status()
            if self.on_ctx_changed:
                self.on_ctx_changed()
            messagebox.showinfo(
                "已启用右键菜单",
                f"已成功注册 {cnt} 项 Windows 资源管理器右键菜单（仅当前用户生效，无需管理员权限）。\n\n"
                "提示：Windows 11 下可在右键菜单中点击「显示更多选项」或按 Shift+右键 查看。",
                parent=self,
            )
        except Exception as e:
            core.log_exception("注册 Windows 右键菜单失败", e)
            messagebox.showerror("注册失败", str(e), parent=self)

    def _uninstall_ctx(self):
        try:
            cnt = core.unregister_context_menu()
            self._refresh_ctx_status()
            if self.on_ctx_changed:
                self.on_ctx_changed()
            messagebox.showinfo("已关闭右键菜单", f"已关闭并清理 {cnt} 项右键菜单注册表项。", parent=self)
        except Exception as e:
            core.log_exception("关闭 Windows 右键菜单失败", e)
            messagebox.showerror("关闭失败", str(e), parent=self)

    def _browse(self, key):
        path = filedialog.askopenfilename(
            parent=self,
            title=f"选择 {key}",
            filetypes=[("可执行文件", "*.exe *.bat *.jar"), ("所有文件", "*.*")],
        )
        if path:
            self.vars[key].set(os.path.normpath(path))

    def _redetect(self):
        detected = core.discover_tools()
        for k, v in detected.items():
            self.vars[k].set(v)
        msg = "已重新扫描便携 tools/ 目录及本机 JDK 与 Android SDK 路径。" if core.has_bundled_tools() else "已重新扫描本机 JDK 与 Android SDK 路径。"
        messagebox.showinfo("检测完成", msg, parent=self)

    def _save(self):
        repo = core.validate_repo_slug(self.v_upd_repo.get())
        if not repo:
            messagebox.showwarning("仓库格式错误", "请输入有效的 GitHub 仓库名，例如：fuchengxin/jks-tools", parent=self)
            return
        new_paths = {k: v.get().strip() for k, v in self.vars.items()}
        new_update_cfg = {
            "repo": repo,
            "auto_check": bool(self.v_upd_auto.get()),
            "mirror_prefix": self.v_upd_mirror.get().strip(),
        }
        self.on_save(new_paths, self.v_close_to_tray.get(), self.v_autostart.get(), new_update_cfg)
        self.destroy()


class AdbPullApkDialog(tk.Toplevel):
    """从已连接 Android 设备拉取已安装 APK 以查看签名或比对。"""

    def __init__(self, parent, app, serial: str, device_label: str):
        super().__init__(parent)
        self.withdraw()
        self.app = app
        self.serial = serial
        self.title(f"从设备提取已安装 APK - {device_label}")
        self.minsize(540, 400)
        self.configure(bg=COLORS["bg"])
        self.transient(parent)

        self._all_pkgs = []
        self._filtered_pkgs = []

        outer = ttk.Frame(self, padding=14)
        outer.pack(fill="both", expand=True)

        top_bar = ttk.Frame(outer)
        top_bar.pack(fill="x", pady=(0, 8))
        ttk.Label(top_bar, text="搜索包名：").pack(side="left")
        self.v_search = tk.StringVar()
        self.v_search.trace_add("write", lambda *_: self._filter_list())
        ent = ttk.Entry(top_bar, textvariable=self.v_search)
        ent.pack(side="left", fill="x", expand=True, padx=6)
        self._search_entry = ent

        self.v_third_party = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            top_bar,
            text="仅第三方应用",
            variable=self.v_third_party,
            command=self._load_packages,
        ).pack(side="left", padx=(4, 6))
        ttk.Button(top_bar, text="刷新列表", style="Small.TButton", command=self._load_packages).pack(side="left")

        list_wrap = ttk.Frame(outer)
        list_wrap.pack(fill="both", expand=True)
        self.pkg_list = tk.Listbox(
            list_wrap,
            font=app.mono_font,
            bg=COLORS["input_bg"],
            fg=COLORS["text"],
            selectbackground=COLORS["primary"],
            selectforeground="#FFFFFF",
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            relief="flat",
        )
        sb = ttk.Scrollbar(list_wrap, orient="vertical", command=self.pkg_list.yview)
        self.pkg_list.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.pkg_list.pack(side="left", fill="both", expand=True)
        self.pkg_list.bind("<Double-1>", lambda _e: self._pull_selected("info"))

        self.lbl_state = ttk.Label(outer, text="正在读取设备已安装应用列表...", style="Muted.TLabel")
        self.lbl_state.pack(anchor="w", pady=(6, 6))

        btn_bar = ttk.Frame(outer)
        btn_bar.pack(fill="x")
        self.btn_pull_info = ttk.Button(
            btn_bar,
            text="▶ 提取并查看签名 & 备案",
            style="Primary.TButton",
            command=lambda: self._pull_selected("info"),
        )
        self.btn_pull_info.pack(side="left")
        self.btn_pull_cmp = ttk.Button(
            btn_bar,
            text="提取并发送到比对页 B",
            command=lambda: self._pull_selected("compare"),
        )
        self.btn_pull_cmp.pack(side="left", padx=(8, 0))
        ttk.Button(btn_bar, text="关闭", command=self.destroy).pack(side="right")

        finalize_centered_dialog(self, parent, 640, 480)
        self._search_entry.focus_set()
        self._load_packages()

    def _load_packages(self):
        adb_exe = self.app.tool_paths.get("adb", "")
        third_only = self.v_third_party.get()
        self.lbl_state.config(text="正在读取设备包名列表...")

        def worker():
            try:
                pkgs = core.adb_list_packages(adb_exe, self.serial, third_party_only=third_only)

                def done():
                    self._all_pkgs = pkgs
                    self._filter_list()

                self.after(0, done)
            except Exception as e:
                err_msg = str(e)
                core.log_exception(f"[ADB读取包列表失败] serial={self.serial}", e)

                def on_err(msg=err_msg):
                    self.lbl_state.config(text=f"读取失败：{msg}")
                    messagebox.showerror("读取失败", msg, parent=self)

                self.after(0, on_err)

        threading.Thread(target=worker, daemon=True).start()

    def _filter_list(self):
        kw = self.v_search.get().strip().lower()
        self._filtered_pkgs = [p for p in self._all_pkgs if kw in p.lower()] if kw else list(self._all_pkgs)
        self.pkg_list.delete(0, "end")
        for p in self._filtered_pkgs:
            self.pkg_list.insert("end", p)
        self.lbl_state.config(text=f"共找到 {len(self._filtered_pkgs)} 个应用（双击或点击下方按钮提取 APK）")

    def _pull_selected(self, target_mode: str):
        sel = self.pkg_list.curselection()
        if not sel:
            messagebox.showwarning("提示", "请先在列表中选中一个应用包名。", parent=self)
            return
        pkg = self._filtered_pkgs[sel[0]]
        adb_exe = self.app.tool_paths.get("adb", "")
        dest_dir = os.path.join(tempfile.gettempdir(), "jks_tool_adb_pull")

        self.btn_pull_info.configure(state="disabled")
        self.btn_pull_cmp.configure(state="disabled")
        self.lbl_state.config(text=f"正在从设备拉取 {pkg} 的 APK...")

        def worker():
            try:
                local_apk = core.adb_pull_package_apk(adb_exe, self.serial, pkg, dest_dir)

                def done():
                    self.destroy()
                    if target_mode == "info":
                        self.app.notebook.select(self.app.tab_info_page)
                        self.app.info_path.set(local_apk)
                        self.app.status_var.set(f"已从设备提取 {pkg}，正在解析签名与备案信息...")
                        self.app._start_extract_info()
                    else:
                        self.app.notebook.select(self.app.tab_cmp_page)
                        self.app.cmp_b_path.set(local_apk)
                        self.app.status_var.set(f"已从设备提取 {pkg} 并填入比对目标 B。")

                self.after(0, done)
            except Exception as e:
                err_msg = str(e)
                core.log_exception(f"[ADB提取APK失败] serial={self.serial} | pkg={pkg}", e)

                def on_err(msg=err_msg):
                    self.btn_pull_info.configure(state="normal")
                    self.btn_pull_cmp.configure(state="normal")
                    self.lbl_state.config(text=f"提取失败：{msg}")
                    messagebox.showerror("提取失败", msg, parent=self)

                self.after(0, on_err)

        threading.Thread(target=worker, daemon=True).start()


def _populate_diff_text_pair(
    txt_a: tk.Text,
    txt_b: tk.Text,
    val_a: str,
    val_b: str,
):
    """填充 A/B 完整原文到两个只读文本框，并高亮差异字符段。"""
    for w in (txt_a, txt_b):
        w.configure(state="normal")
        w.delete("1.0", "end")

    va = val_a if val_a is not None else ""
    vb = val_b if val_b is not None else ""
    if not va:
        txt_a.insert("1.0", "（无）", "empty_hint")
    else:
        txt_a.insert("1.0", va)
    if not vb:
        txt_b.insert("1.0", "（无）", "empty_hint")
    else:
        txt_b.insert("1.0", vb)

    if va and vb and va != vb:
        if max(len(va), len(vb)) <= 4000:
            sm = difflib.SequenceMatcher(None, va, vb, autojunk=False)
            for tag, i1, i2, j1, j2 in sm.get_opcodes():
                if tag == "equal":
                    continue
                if i2 > i1:
                    txt_a.tag_add("diff_hl", f"1.0+{i1}c", f"1.0+{i2}c")
                if j2 > j1:
                    txt_b.tag_add("diff_hl", f"1.0+{j1}c", f"1.0+{j2}c")
        else:
            prefix = 0
            limit = min(len(va), len(vb))
            while prefix < limit and va[prefix] == vb[prefix]:
                prefix += 1
            suffix = 0
            while suffix < (limit - prefix) and va[len(va) - 1 - suffix] == vb[len(vb) - 1 - suffix]:
                suffix += 1
            if prefix < len(va) - suffix:
                txt_a.tag_add("diff_hl", f"1.0+{prefix}c", f"1.0+{len(va) - suffix}c")
            if prefix < len(vb) - suffix:
                txt_b.tag_add("diff_hl", f"1.0+{prefix}c", f"1.0+{len(vb) - suffix}c")

    for w in (txt_a, txt_b):
        w.configure(state="disabled")


class CompareDetailDialog(tk.Toplevel):
    """比对项完整内容对照弹窗（支持差异高亮与一键复制）。"""

    def __init__(self, parent, row_data: dict, copy_fn, mono_font):
        super().__init__(parent)
        self.withdraw()
        self.row_data = row_data
        self.copy_fn = copy_fn
        label = row_data.get("label", "比对项")
        status = row_data.get("status", "")
        va = row_data.get("val_a", "")
        vb = row_data.get("val_b", "")

        self.title(f"比对详情 - {label} ({status})")
        self.minsize(560, 360)
        self.configure(bg=COLORS["bg"])
        self.transient(parent)

        outer = ttk.Frame(self, padding=14)
        outer.pack(fill="both", expand=True)

        status_fg = COLORS["success"] if row_data.get("tag") == "match" else (COLORS["danger"] if row_data.get("tag") == "diff" else COLORS["muted"])
        head = tk.Frame(outer, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
        head.pack(fill="x", pady=(0, 10))
        tk.Label(
            head,
            text=f"{label}  ·  {status}   （目标 A: {len(va)} 字符 | 目标 B: {len(vb)} 字符）",
            bg=COLORS["card"],
            fg=status_fg,
            anchor="w",
            padx=12,
            pady=8,
            font=("Microsoft YaHei UI", 10, "bold") if sys.platform == "win32" else ("Helvetica", 11, "bold"),
        ).pack(fill="x")

        for title, val_text, tag_key in (("目标 A 完整值", va, "a"), ("目标 B 完整值", vb, "b")):
            sec = ttk.LabelFrame(outer, text=title, style="Card.TLabelframe")
            sec.pack(fill="both", expand=True, pady=(0, 8))
            btn_row = ttk.Frame(sec, style="Card.TFrame")
            btn_row.pack(fill="x", pady=(0, 4))
            ttk.Label(btn_row, text=f"共 {len(val_text)} 字符", style="CardMuted.TLabel").pack(side="left")
            ttk.Button(
                btn_row,
                text=f"📋 复制目标 {tag_key.upper()}",
                style="Small.TButton",
                command=lambda v=val_text, lb=f"目标 {tag_key.upper()} · {label}": self.copy_fn(v, lb),
            ).pack(side="right")

            wrap = ttk.Frame(sec, style="Card.TFrame")
            wrap.pack(fill="both", expand=True)
            txt = tk.Text(
                wrap,
                height=5,
                font=mono_font,
                wrap="char",
                bg=COLORS["input_bg"],
                fg=COLORS["text"],
                insertbackground=COLORS["text"],
                selectbackground=COLORS["primary"],
                selectforeground="#FFFFFF",
                highlightthickness=1,
                highlightbackground=COLORS["border"],
                relief="flat",
                padx=6,
                pady=6,
            )
            sb = ttk.Scrollbar(wrap, orient="vertical", command=txt.yview)
            txt.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            txt.pack(side="left", fill="both", expand=True)
            txt.tag_configure("diff_hl", background=COLORS["danger_bg"], foreground=COLORS["danger"])
            txt.tag_configure("empty_hint", foreground=COLORS["muted"])
            if tag_key == "a":
                self.txt_a = txt
            else:
                self.txt_b = txt

        _populate_diff_text_pair(self.txt_a, self.txt_b, va, vb)

        bar = ttk.Frame(outer)
        bar.pack(fill="x", pady=(4, 0))
        ttk.Button(
            bar,
            text="📄 复制本行 (A & B)",
            style="Primary.TButton",
            command=lambda: self.copy_fn(f"[{label}] ({status})\n目标 A: {va or '（无）'}\n目标 B: {vb or '（无）'}", f"{label} 完整对比"),
        ).pack(side="left")
        ttk.Button(bar, text="关闭", command=self.destroy).pack(side="right")
        self.bind("<Escape>", lambda _e: self.destroy())
        finalize_centered_dialog(self, parent, 760, 480)


class ProfileManagerDialog(tk.Toplevel):
    """多项目签名预设管理弹窗（Windows DPAPI 加密保存密码）。"""

    def __init__(self, parent, app):
        super().__init__(parent)
        self.withdraw()
        self.app = app
        self.title("多项目签名预设管理 (DPAPI 安全加密)")
        self.minsize(720, 480)
        self.configure(bg=COLORS["bg"])
        self.transient(parent)

        outer = ttk.Frame(self, padding=14)
        outer.pack(fill="both", expand=True)

        ttk.Label(
            outer,
            text="密码使用 Windows DPAPI 绑定当前系统账户加密存储，不会明文落盘。双击或点击下方按钮可应用到签名页。",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(0, 8))

        cols = ("name", "alias", "ks_path", "updated")
        self.tree = ttk.Treeview(outer, columns=cols, show="headings", height=9)
        self.tree.heading("name", text="项目 / 预设名称")
        self.tree.heading("alias", text="别名 (Alias)")
        self.tree.heading("ks_path", text="密钥库路径")
        self.tree.heading("updated", text="更新时间")
        self.tree.column("name", width=160)
        self.tree.column("alias", width=120)
        self.tree.column("ks_path", width=360)
        self.tree.column("updated", width=130)
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda _e: self._apply_to_sign())

        # 编辑区
        edit = ttk.LabelFrame(outer, text="新增 / 编辑预设", style="Card.TLabelframe")
        edit.pack(fill="x", pady=(10, 6))
        edit.columnconfigure(1, weight=1)
        edit.columnconfigure(3, weight=1)

        self.v_name = tk.StringVar()
        self.v_ks = tk.StringVar()
        self.v_sp = tk.StringVar()
        self.v_alias = tk.StringVar()
        self.v_same = tk.BooleanVar(value=True)
        self.v_kp = tk.StringVar()
        self.v_show = tk.BooleanVar(value=False)

        ttk.Label(edit, text="预设名称：", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=3)
        ttk.Entry(edit, textvariable=self.v_name).grid(row=0, column=1, sticky="ew", padx=(4, 12), pady=3)
        ttk.Label(edit, text="密钥别名：", style="Card.TLabel").grid(row=0, column=2, sticky="w", pady=3)
        ttk.Entry(edit, textvariable=self.v_alias).grid(row=0, column=3, sticky="ew", padx=4, pady=3)

        ttk.Label(edit, text="JKS 路径：", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=3)
        ks_r = ttk.Frame(edit, style="Card.TFrame")
        ks_r.grid(row=1, column=1, columnspan=3, sticky="ew", padx=4, pady=3)
        ks_r.columnconfigure(0, weight=1)
        ttk.Entry(ks_r, textvariable=self.v_ks).grid(row=0, column=0, sticky="ew")
        ttk.Button(ks_r, text="浏览...", width=8, command=self._browse_ks).grid(row=0, column=1, padx=(6, 0))

        ttk.Label(edit, text="密钥库密码：", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=3)
        self.e_sp = ttk.Entry(edit, textvariable=self.v_sp, show="*")
        self.e_sp.grid(row=2, column=1, sticky="ew", padx=(4, 12), pady=3)

        ttk.Label(edit, text="别名密码：", style="Card.TLabel").grid(row=2, column=2, sticky="w", pady=3)
        kp_r = ttk.Frame(edit, style="Card.TFrame")
        kp_r.grid(row=2, column=3, sticky="ew", padx=4, pady=3)
        kp_r.columnconfigure(0, weight=1)
        self.e_kp = ttk.Entry(kp_r, textvariable=self.v_kp, show="*", state="disabled")
        self.e_kp.grid(row=0, column=0, sticky="ew")
        ttk.Checkbutton(kp_r, text="同密码", variable=self.v_same, command=self._toggle_same).grid(row=0, column=1, padx=(4, 0))

        bar = ttk.Frame(outer)
        bar.pack(fill="x", pady=(4, 0))
        ttk.Button(bar, text="保存 / 更新预设", style="Primary.TButton", command=self._save_profile).pack(side="left")
        ttk.Button(bar, text="删除选中", command=self._delete_profile).pack(side="left", padx=(8, 0))
        ttk.Button(bar, text="应用到签名页", command=self._apply_to_sign).pack(side="left", padx=(8, 0))
        ttk.Button(bar, text="应用到提取页", command=self._apply_to_info).pack(side="left", padx=(8, 0))
        ttk.Checkbutton(bar, text="显示密码", variable=self.v_show, command=self._toggle_show).pack(side="left", padx=(14, 0))
        ttk.Button(bar, text="关闭", command=self.destroy).pack(side="right")

        self._reload_tree()
        finalize_centered_dialog(self, parent, 820, 545)

    def _toggle_same(self):
        self.e_kp.configure(state="disabled" if self.v_same.get() else "normal")

    def _toggle_show(self):
        ch = "" if self.v_show.get() else "*"
        self.e_sp.configure(show=ch)
        self.e_kp.configure(show=ch)

    def _browse_ks(self):
        path = filedialog.askopenfilename(
            parent=self,
            title="选择 JKS / Keystore 文件",
            initialdir=self.app._get_last_dir("jks"),
            filetypes=[("Keystore 文件", "*.jks *.keystore *.p12 *.pfx *.bks"), ("所有文件", "*.*")],
        )
        if path:
            self.app._remember_dir("jks", path)
            self.v_ks.set(os.path.normpath(path))

    def _reload_tree(self):
        for iid in self.tree.get_children():
            self.tree.delete(iid)
        for idx, p in enumerate(self.app.config.get("profiles", [])):
            self.tree.insert("", "end", iid=str(idx), values=(p.get("name", ""), p.get("alias", ""), p.get("ks_path", ""), p.get("updated_at", "")))

    def _on_select(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        profiles = self.app.config.get("profiles", [])
        if 0 <= idx < len(profiles):
            d = core.deserialize_profile(profiles[idx])
            self.v_name.set(d["name"])
            self.v_ks.set(d["ks_path"])
            self.v_sp.set(d["storepass"])
            self.v_alias.set(d["alias"])
            self.v_same.set(d["same_pass"])
            self._toggle_same()
            self.v_kp.set("" if d["same_pass"] else d["keypass"])

    def _save_profile(self):
        name = self.v_name.get().strip()
        ks = self.v_ks.get().strip()
        if not name or not ks:
            messagebox.showwarning("提示", "请填写预设名称和 JKS 路径。", parent=self)
            return
        self.app.upsert_profile(name, ks, self.v_sp.get(), self.v_alias.get().strip(), self.v_same.get(), self.v_kp.get())
        self._reload_tree()
        messagebox.showinfo("已保存", f"签名预设「{name}」已加密保存。", parent=self)

    def _delete_profile(self):
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        profiles = self.app.config.get("profiles", [])
        if 0 <= idx < len(profiles):
            pname = profiles[idx].get("name", "")
            if messagebox.askyesno("删除确认", f"确定删除预设「{pname}」吗？", parent=self):
                profiles.pop(idx)
                self.app.save_config_now()
                self.app.refresh_all_profile_combos()
                self._reload_tree()

    def _apply_to_sign(self):
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        self.app.apply_profile_by_index("sign", idx)
        self.app.notebook.select(self.app.tab_sign_page)
        self.destroy()

    def _apply_to_info(self):
        sel = self.tree.selection()
        if not sel:
            return
        idx = int(sel[0])
        self.app.apply_profile_by_index("info", idx)
        self.app.notebook.select(self.app.tab_info_page)
        self.destroy()


class GradleSnippetDialog(tk.Toplevel):
    """一键生成 Android Gradle signingConfigs 代码弹窗。"""

    def __init__(self, parent, ks_path: str, storepass: str, alias: str, keypass: str, copy_fn):
        super().__init__(parent)
        self.withdraw()
        self.title("Android Gradle 签名配置代码生成器")
        self.minsize(580, 380)
        self.configure(bg=COLORS["bg"])
        self.transient(parent)
        self.copy_fn = copy_fn
        self.snippets = core.generate_gradle_snippets(ks_path, storepass, alias, keypass)

        outer = ttk.Frame(self, padding=12)
        outer.pack(fill="both", expand=True)

        bar = ttk.Frame(outer)
        bar.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Button(bar, text="📋 复制当前页代码", style="Primary.TButton", command=self._copy_current).pack(side="left")
        ttk.Button(bar, text="关闭", command=self.destroy).pack(side="right")

        nb = ttk.Notebook(outer)
        nb.pack(fill="both", expand=True)

        self.texts = {}
        mono = ("Consolas", 10) if sys.platform == "win32" else ("Courier", 10)
        for key, title in [("groovy", "  Groovy (build.gradle)  "), ("kts", "  Kotlin DSL (build.gradle.kts)  "), ("properties", "  keystore.properties  ")]:
            f = ttk.Frame(nb, padding=6)
            nb.add(f, text=title)
            txt = scrolledtext.ScrolledText(f, height=16, font=mono, bg=COLORS["log_bg"], fg=COLORS["log_fg"], relief="flat", wrap="none")
            txt.insert("1.0", self.snippets[key])
            txt.configure(state="disabled")
            txt.pack(fill="both", expand=True)
            self.texts[key] = txt

        self.nb = nb
        self.bind("<Escape>", lambda _e: self.destroy())
        finalize_centered_dialog(self, parent, 720, 460)

    def _copy_current(self):
        keys = ["groovy", "kts", "properties"]
        idx = self.nb.index(self.nb.select())
        key = keys[idx]
        self.copy_fn(self.snippets[key], f"Gradle ({key}) 签名配置")


# =============================================================================
# 自适应可滚动标签页容器
# =============================================================================
class ScrollableTab(ttk.Frame):
    """支持鼠标滚轮与垂直滚动条的自适应标签页容器。"""

    def __init__(self, parent, bg=COLORS["bg"], padding=10):
        super().__init__(parent)
        self._last_size = (0, 0)

        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0, yscrollincrement=24)
        self.vbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.vbar.set)

        self.vbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.content = ttk.Frame(self.canvas, padding=padding)
        self._win_id = self.canvas.create_window((0, 0), window=self.content, anchor="nw")

        self.canvas.bind("<Configure>", self._on_configure)
        self.content.bind("<Configure>", self._on_configure)

    def _on_configure(self, _event=None):
        self.update_layout()

    def update_layout(self):
        cw = self.canvas.winfo_width()
        ch = self.canvas.winfo_height()
        if cw <= 1 or ch <= 1:
            return
        req_h = self.content.winfo_reqheight()
        target_h = max(ch, req_h)
        if (cw, target_h) != self._last_size:
            self._last_size = (cw, target_h)
            self.canvas.itemconfigure(self._win_id, width=cw, height=target_h)
            self.canvas.configure(scrollregion=(0, 0, cw, target_h))
        if target_h <= ch:
            self.canvas.yview_moveto(0.0)

    def can_scroll(self) -> bool:
        ch = self.canvas.winfo_height()
        req_h = self.content.winfo_reqheight()
        return ch > 1 and req_h > ch

    def scroll_units(self, units: int):
        if self.can_scroll():
            self.canvas.yview_scroll(units, "units")


class ModernTabView(tk.Frame):
    """现代化扁平分段导航栏 + 内容切换容器（无虚线框、带悬停高亮与底部主色指示条）。"""

    def __init__(self, parent, on_change=None):
        super().__init__(parent, bg=COLORS["bg"], bd=0, highlightthickness=0)
        self._on_change = on_change
        self._pages = []
        self._items = []  # [{"wrap", "lbl", "bar", "hovered"}]
        self._active_idx = -1

        self._font_normal = ("Microsoft YaHei UI", 9) if sys.platform == "win32" else ("Helvetica", 10)
        self._font_active = ("Microsoft YaHei UI", 9, "bold") if sys.platform == "win32" else ("Helvetica", 10, "bold")

        # 导航栏卡片容器
        self.nav_shell = tk.Frame(
            self,
            bg=COLORS["card"],
            bd=0,
            highlightthickness=1,
            highlightbackground=COLORS["border"],
        )
        self.nav_shell.pack(fill="x", side="top", pady=(0, 8))

        self.nav_inner = tk.Frame(self.nav_shell, bg=COLORS["card"], bd=0)
        self.nav_inner.pack(fill="x", padx=6, pady=(4, 0))

        # 内容承载区
        self.body = tk.Frame(self, bg=COLORS["bg"], bd=0, highlightthickness=0)
        self.body.pack(fill="both", expand=True)

    def add(self, page: tk.Widget, text: str = ""):
        idx = len(self._pages)
        self._pages.append(page)

        self.nav_inner.columnconfigure(idx, weight=1, uniform="nav_tabs")

        wrap = tk.Frame(self.nav_inner, bg=COLORS["card"], bd=0, cursor="hand2")
        wrap.grid(row=0, column=idx, sticky="ew", padx=3)

        lbl = tk.Label(
            wrap,
            text=text.strip(),
            font=self._font_normal,
            bg=COLORS["card"],
            fg=COLORS["muted"],
            padx=10,
            pady=8,
            cursor="hand2",
        )
        lbl.pack(fill="x", side="top")

        bar = tk.Frame(wrap, bg=COLORS["card"], height=3, bd=0)
        bar.pack(fill="x", side="bottom")

        item = {"wrap": wrap, "lbl": lbl, "bar": bar, "hovered": False}
        self._items.append(item)

        def on_click(_e, i=idx):
            self.select(i)

        def on_enter(_e, i=idx):
            self._items[i]["hovered"] = True
            self._paint_item(i)

        def on_leave(_e, i=idx):
            self._items[i]["hovered"] = False
            self._paint_item(i)

        for w in (wrap, lbl, bar):
            w.bind("<Button-1>", on_click)
            w.bind("<Enter>", on_enter)
            w.bind("<Leave>", on_leave)

        if self._active_idx == -1:
            self.select(0, fire_event=False)

    def _paint_item(self, idx: int):
        item = self._items[idx]
        is_sel = idx == self._active_idx
        if is_sel:
            bg = COLORS["primary_soft"]
            fg = COLORS["primary"]
            bar_bg = COLORS["primary"]
            font = self._font_active
        elif item["hovered"]:
            bg = COLORS["nav_hover"]
            fg = COLORS["text"]
            bar_bg = COLORS["border"]
            font = self._font_normal
        else:
            bg = COLORS["card"]
            fg = COLORS["muted"]
            bar_bg = COLORS["card"]
            font = self._font_normal

        item["wrap"].configure(bg=bg)
        item["lbl"].configure(bg=bg, fg=fg, font=font)
        item["bar"].configure(bg=bar_bg)

    def apply_theme(self, _palette=None):
        self.configure(bg=COLORS["bg"])
        self.body.configure(bg=COLORS["bg"])
        self.nav_shell.configure(bg=COLORS["card"], highlightbackground=COLORS["border"])
        self.nav_inner.configure(bg=COLORS["card"])
        for i in range(len(self._items)):
            self._paint_item(i)

    def select(self, target=None, fire_event: bool = True):
        if target is None:
            if 0 <= self._active_idx < len(self._pages):
                return self._pages[self._active_idx]
            return None

        if isinstance(target, int):
            new_idx = target
        elif target in self._pages:
            new_idx = self._pages.index(target)
        else:
            return None

        if not (0 <= new_idx < len(self._pages)):
            return None

        old_idx = self._active_idx
        if old_idx == new_idx and self._pages[new_idx].winfo_ismapped():
            return self._pages[new_idx]

        if 0 <= old_idx < len(self._pages):
            self._pages[old_idx].pack_forget()

        self._active_idx = new_idx
        self._pages[new_idx].pack(in_=self.body, fill="both", expand=True)

        for i in range(len(self._items)):
            self._paint_item(i)

        if fire_event and self._on_change:
            self._on_change(new_idx)
        return self._pages[new_idx]

    def index(self, item):
        if item == "end":
            return len(self._pages)
        if isinstance(item, int):
            return item
        if item in self._pages:
            return self._pages.index(item)
        return self._active_idx

    def current_page(self):
        if 0 <= self._active_idx < len(self._pages):
            return self._pages[self._active_idx]
        return None

    def nametowidget(self, name):
        if isinstance(name, tk.Widget):
            return name
        return super().nametowidget(name)


# =============================================================================
# 主桌面应用
# =============================================================================
class JksDesktopApp:
    def __init__(self, root: tk.Tk, startup_action=None, enable_background_services: bool = True, start_minimized: bool = False):
        global _ACTIVE_ROOT
        self.root = root
        _ACTIVE_ROOT = root
        self._startup_action = startup_action
        self._enable_bg_services = enable_background_services
        self._start_minimized = bool(start_minimized)
        self._adb_devices = []
        self._adb_inited = False
        self._tray_hint_shown = False
        self._quitting = False
        self._event_queue = queue.Queue()
        self._ipc_server = None
        self._tray_icon = None
        self._event_poll_job = None
        self._cmp_raw_rows = {}
        self._cmp_last_targets = ("", "")
        self._cmp_tip_win = None
        self._cmp_tip_job = None
        self._cmp_tip_target = None
        self.root.title(f"{core.APP_TITLE} v{core.APP_VERSION}")
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        win_w = min(1160, max(880, sw - 80))
        win_h = min(900, max(640, sh - 100))
        pos_x = max(0, (sw - win_w) // 2)
        pos_y = max(0, (sh - win_h - 40) // 2)
        self.root.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")
        self.root.minsize(820, 540)
        self.root.configure(bg=COLORS["bg"])

        icon_file = core.get_resource_path("jks_tool.ico")
        if os.path.isfile(icon_file):
            try:
                self.root.iconbitmap(icon_file)
            except Exception:
                pass

        self.config = core.load_full_config()
        self.tool_paths = self.config["tools"]
        self.close_to_tray = bool(self.config.get("close_to_tray", True))
        self.update_cfg = dict(self.config.get("update", {
            "repo": core.DEFAULT_UPDATE_REPO,
            "auto_check": True,
            "mirror_prefix": "",
        }))
        self._latest_update_info = None
        self._update_checking = False
        self._startup_update_job = None
        saved_mode = self.config.get("theme", {}).get("mode", "system")
        self.theme_mode = saved_mode if saved_mode in ("system", "light", "dark") else "system"
        self.theme_mode_var = tk.StringVar(value=self.theme_mode)
        COLORS.update(build_palette(self.theme_mode))
        self.root.configure(bg=COLORS["bg"])
        core.log_info(f"工具路径配置: {self.tool_paths}")
        self.extracted_entries = []
        self._last_extract_raw = ""
        self._profile_combos = []
        self._indicator_imgs = {}
        self._custom_indicators_ready = False

        self._setup_styles()
        self._build_header()
        self._build_tabs()
        self._build_statusbar()
        self._bind_global_mousewheel()
        self._refresh_tool_status()
        self.refresh_all_profile_combos()
        self._apply_theme_to_widgets()
        set_windows_titlebar_dark(self.root, COLORS.get("mode") == "dark")
        self._drop_target = WinFileDropTarget(self.root, self._handle_dropped_files)
        self._theme_poll_job = self.root.after(3000, self._poll_system_theme)
        self.root.bind("<Destroy>", self._on_root_destroy, add="+")
        self.root.protocol("WM_DELETE_WINDOW", self._on_window_close)

        if self._enable_bg_services:
            self._ipc_server = core.SingleInstanceServer(
                on_message=lambda action, path: self._event_queue.put(("ipc", action, path))
            )
            self._ipc_server.start()

            if sys.platform == "win32":
                self._tray_icon = WinTrayIcon(
                    icon_path=icon_file,
                    tooltip=f"{core.APP_TITLE} v{core.APP_VERSION}",
                    on_command=lambda cmd: self._event_queue.put(("tray", cmd, "")),
                    get_flags=lambda: {
                        "ctx_enabled": core.is_context_menu_registered(),
                        "autostart_enabled": core.is_autostart_enabled(),
                        "close_to_tray": self.close_to_tray,
                        "available_update_ver": (self._latest_update_info or {}).get("remote_version", ""),
                    },
                )
                self._tray_icon.start()
            self._event_poll_job = self.root.after(80, self._poll_bg_events)
            if self.update_cfg.get("auto_check", True):
                self._startup_update_job = self.root.after(2500, lambda: self._check_update_async(silent=True))

        if self._startup_action:
            self.root.after(180, self._apply_startup_action)

    def _poll_bg_events(self):
        self._event_poll_job = None
        if self._quitting:
            return
        try:
            while True:
                kind, arg1, arg2 = self._event_queue.get_nowait()
                if kind == "ipc":
                    if arg1 == "minimized":
                        continue
                    self._show_window()
                    if arg1 in ("info", "sign") and arg2:
                        self._dispatch_action(arg1, arg2)
                elif kind == "tray":
                    self._handle_tray_command(arg1)
        except queue.Empty:
            pass
        if not self._quitting:
            try:
                self._event_poll_job = self.root.after(80, self._poll_bg_events)
            except Exception:
                pass

    def _handle_tray_command(self, cmd: str):
        if cmd == "show":
            self._show_window()
        elif cmd.startswith("tab:"):
            self._show_window()
            try:
                self.notebook.select(int(cmd.split(":", 1)[1]))
            except Exception:
                pass
        elif cmd == "toggle_ctx":
            self._toggle_context_menu(show_popup=False)
        elif cmd == "toggle_autostart":
            self._toggle_autostart(show_popup=False)
        elif cmd == "toggle_close_tray":
            self.close_to_tray = not self.close_to_tray
            self.config["close_to_tray"] = self.close_to_tray
            self.save_config_now()
            self.status_var.set("已开启关闭窗口最小化到托盘" if self.close_to_tray else "已关闭最小化到托盘（点 × 直接退出）")
        elif cmd == "check_update":
            self._show_window()
            if self._latest_update_info:
                UpdateDialog(self.root, self, self._latest_update_info)
            else:
                self._check_update_async(silent=False)
        elif cmd == "open_logs":
            self._open_log_dir()
        elif cmd == "quit":
            self._quit_app()

    def _show_window(self):
        """从托盘或最小化恢复窗口并置顶激活。"""
        try:
            self.root.deiconify()
            self.root.state("normal")
            self.root.lift()
            self.root.attributes("-topmost", True)
            self.root.after(120, lambda: self._safe_unset_topmost())
            self.root.focus_force()
            self._refresh_active_tab_scroll()
        except Exception:
            pass

    def _safe_unset_topmost(self):
        try:
            if not self._quitting:
                self.root.attributes("-topmost", False)
        except Exception:
            pass

    def _hide_to_tray(self):
        try:
            self.root.withdraw()
            if not self._tray_hint_shown and self._tray_icon and self._tray_icon.is_ready:
                self._tray_hint_shown = True
                self._tray_icon.show_balloon(
                    core.APP_TITLE,
                    "已最小化到右下角系统托盘。单击/双击图标恢复窗口，右键图标可切换功能或彻底退出。",
                )
        except Exception:
            pass

    def _on_window_close(self):
        if self.close_to_tray and self._tray_icon and self._tray_icon.is_ready:
            self._hide_to_tray()
        else:
            self._quit_app()

    def _quit_app(self):
        if self._quitting:
            return
        self._quitting = True
        self._cleanup_services()
        try:
            self.root.destroy()
        except Exception:
            pass

    def _cleanup_services(self):
        self._hide_cmp_tooltip()
        for attr in ("_theme_poll_job", "_event_poll_job", "_startup_update_job"):
            jid = getattr(self, attr, None)
            if jid:
                try:
                    self.root.after_cancel(jid)
                except Exception:
                    pass
                setattr(self, attr, None)
        if self._ipc_server is not None:
            try:
                self._ipc_server.stop()
            except Exception:
                pass
            self._ipc_server = None
        if self._tray_icon is not None:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
            self._tray_icon = None

    def _apply_startup_action(self):
        """处理通过右键菜单或命令行参数传入的启动动作。"""
        if not self._startup_action:
            return
        mode, fpath = self._startup_action
        self._startup_action = None
        self._dispatch_action(mode, fpath)

    def _dispatch_action(self, mode: str, fpath: str):
        if not fpath or not os.path.isfile(fpath):
            return
        norm_p = os.path.normpath(os.path.abspath(fpath))
        ext = os.path.splitext(norm_p)[1].lower()
        core.log_info(f"执行启动/唤醒动作: mode={mode} | path={norm_p}")

        if mode == "sign" and ext in PACKAGE_EXTS:
            self.notebook.select(self.tab_sign_page)
            self.sign_mode_nb.select(self.sign_single_tab)
            self.sign_input_path.set(norm_p)
            self._auto_fill_sign_output()
            self._remember_dir("apk", norm_p)
            self.status_var.set(f"已从右键菜单载入待签名文件：{os.path.basename(norm_p)}")
            return

        # 默认 info 模式（查看签名与备案）
        self.notebook.select(self.tab_info_page)
        self.info_path.set(norm_p)
        self._remember_dir("jks" if ext in KEYSTORE_EXTS else "apk", norm_p)
        if ext in PASSWORDLESS_INFO_EXTS:
            self.status_var.set(f"已从右键菜单载入 {os.path.basename(norm_p)}，正在自动提取...")
            self._start_extract_info()
        else:
            self.status_var.set(f"已从右键菜单载入密钥库 {os.path.basename(norm_p)}，请输入密码或选择预设后提取。")
            try:
                self.info_pwd_entry.focus_set()
            except Exception:
                pass

    def _on_root_destroy(self, event=None):
        global _ACTIVE_ROOT
        if event is not None and event.widget is not self.root:
            return
        if _ACTIVE_ROOT is self.root:
            _ACTIVE_ROOT = None
        self._quitting = True
        self._cleanup_services()

    # -------------------------------------------------------------------------
    # 样式、主题热切换、配置、预设与全局辅助
    # -------------------------------------------------------------------------
    def _setup_styles(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        base_font = ("Microsoft YaHei UI", 9) if sys.platform == "win32" else ("Helvetica", 10)
        bold_font = ("Microsoft YaHei UI", 9, "bold") if sys.platform == "win32" else ("Helvetica", 10, "bold")
        self.mono_font = ("Consolas", 9) if sys.platform == "win32" else ("Courier", 10)

        bg = COLORS["bg"]
        card = COLORS["card"]
        border = COLORS["border"]
        text = COLORS["text"]
        muted = COLORS["muted"]
        primary = COLORS["primary"]
        primary_hover = COLORS["primary_hover"]
        input_bg = COLORS["input_bg"]
        readonly_bg = COLORS["readonly_bg"]
        btn_bg = COLORS["btn_bg"]
        btn_hover = COLORS["btn_hover"]
        tab_bg = COLORS["tab_bg"]

        style.configure(".", font=base_font, background=bg, foreground=text, bordercolor=border)
        style.configure("TFrame", background=bg)
        style.configure("Card.TFrame", background=card, relief="flat")
        style.configure("Card.TLabelframe", background=card, bordercolor=border, lightcolor=border, darkcolor=border, padding=10)
        style.configure("Card.TLabelframe.Label", background=card, foreground=primary, font=bold_font)
        style.configure("TLabel", background=bg, foreground=text)
        style.configure("Card.TLabel", background=card, foreground=text)
        style.configure("Muted.TLabel", background=bg, foreground=muted)
        style.configure("CardMuted.TLabel", background=card, foreground=muted)

        style.configure("TCheckbutton", background=card, foreground=text)
        style.map("TCheckbutton", background=[("active", card)], foreground=[("disabled", muted)])
        style.configure("TRadiobutton", background=card, foreground=text)
        style.map("TRadiobutton", background=[("active", card)], foreground=[("disabled", muted)])
        self._update_custom_indicators(style)

        style.configure("TEntry", fieldbackground=input_bg, foreground=text, insertcolor=text, bordercolor=border, lightcolor=border, darkcolor=border, padding=3)
        style.map("TEntry", fieldbackground=[("readonly", readonly_bg), ("disabled", readonly_bg)], foreground=[("disabled", muted)], bordercolor=[("focus", primary)])

        style.configure("TCombobox", fieldbackground=input_bg, background=btn_bg, foreground=text, arrowcolor=text, bordercolor=border, padding=3)
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", input_bg), ("disabled", readonly_bg)],
            foreground=[("readonly", text), ("disabled", muted)],
            background=[("active", btn_hover)],
            bordercolor=[("focus", primary)],
        )

        style.configure("TButton", width=0, background=btn_bg, foreground=text, bordercolor=border, lightcolor=btn_bg, darkcolor=border, padding=[10, 4], relief="flat")
        style.map("TButton", background=[("active", btn_hover), ("pressed", border), ("disabled", readonly_bg)], foreground=[("disabled", muted)])

        style.configure("Header.TButton", width=0, background=btn_bg, foreground=text, bordercolor=border, lightcolor=btn_bg, darkcolor=border, padding=[8, 4], relief="flat")
        style.map("Header.TButton", background=[("active", btn_hover), ("pressed", border)], foreground=[("disabled", muted)])

        style.configure("Primary.TButton", width=0, font=bold_font, background=primary, foreground="#FFFFFF", bordercolor=primary, lightcolor=primary, darkcolor=primary, padding=[12, 5], relief="flat")
        style.map("Primary.TButton", background=[("active", primary_hover), ("pressed", primary_hover), ("disabled", border)], foreground=[("active", "#FFFFFF"), ("disabled", muted)])

        style.configure("Small.TButton", width=0, background=btn_bg, foreground=text, bordercolor=border, lightcolor=btn_bg, darkcolor=border, padding=[6, 2], relief="flat")
        style.map("Small.TButton", background=[("active", btn_hover), ("disabled", readonly_bg)], foreground=[("disabled", muted)])

        style.configure("TNotebook", background=card, bordercolor=border, borderwidth=1, tabmargins=[0, 4, 0, 0])
        style.configure("TNotebook.Tab", background=tab_bg, foreground=muted, bordercolor=border, padding=[14, 6], font=bold_font)
        style.map(
            "TNotebook.Tab",
            background=[("selected", card), ("active", btn_hover)],
            foreground=[("selected", primary), ("active", text)],
            expand=[("selected", [0, 0, 0, 0])],
        )
        # 移除子 Notebook 标签上的虚线焦点框，保持平整干净
        try:
            style.layout(
                "TNotebook.Tab",
                [
                    (
                        "Notebook.tab",
                        {
                            "sticky": "nswe",
                            "children": [
                                (
                                    "Notebook.padding",
                                    {
                                        "side": "top",
                                        "sticky": "nswe",
                                        "children": [("Notebook.label", {"side": "top", "sticky": ""})],
                                    },
                                )
                            ],
                        },
                    )
                ],
            )
        except Exception:
            pass

        style.configure("Treeview", background=card, fieldbackground=card, foreground=text, bordercolor=border, rowheight=26, font=base_font)
        style.map("Treeview", background=[("selected", primary)], foreground=[("selected", "#FFFFFF")])
        style.configure("Treeview.Heading", background=tab_bg, foreground=text, bordercolor=border, font=bold_font, relief="flat")
        style.map("Treeview.Heading", background=[("active", btn_hover)])

        style.configure("TProgressbar", background=primary, troughcolor=tab_bg, bordercolor=border, lightcolor=primary, darkcolor=primary)
        style.configure("Vertical.TScrollbar", background=btn_bg, troughcolor=bg, bordercolor=bg, arrowcolor=muted)
        style.configure("TSeparator", background=border)

        # 下拉框弹出列表配色（Tk 经典 Option DB）
        try:
            self.root.option_add("*TCombobox*Listbox.background", card)
            self.root.option_add("*TCombobox*Listbox.foreground", text)
            self.root.option_add("*TCombobox*Listbox.selectBackground", primary)
            self.root.option_add("*TCombobox*Listbox.selectForeground", "#FFFFFF")
        except Exception:
            pass

    def _update_custom_indicators(self, style: ttk.Style):
        """使用自定义抗锯齿 ✓ 复选框和圆点单选框替换 clam 主题默认的 × 图标。"""
        specs = [
            ("chk_off", "check", False, False),
            ("chk_on", "check", True, False),
            ("chk_dis_off", "check", False, True),
            ("chk_dis_on", "check", True, True),
            ("rad_off", "radio", False, False),
            ("rad_on", "radio", True, False),
            ("rad_dis_off", "radio", False, True),
            ("rad_dis_on", "radio", True, True),
        ]
        try:
            for key, kind, checked, disabled in specs:
                b64 = _render_indicator_png_b64(kind, checked, disabled, COLORS)
                if key in self._indicator_imgs:
                    self._indicator_imgs[key].configure(data=b64)
                else:
                    self._indicator_imgs[key] = tk.PhotoImage(master=self.root, data=b64)

            if not self._custom_indicators_ready:
                style.element_create(
                    "Custom.Check.indicator",
                    "image",
                    self._indicator_imgs["chk_off"],
                    ("disabled", "selected", self._indicator_imgs["chk_dis_on"]),
                    ("disabled", self._indicator_imgs["chk_dis_off"]),
                    ("selected", self._indicator_imgs["chk_on"]),
                    border=0,
                    sticky="w",
                )
                style.layout(
                    "TCheckbutton",
                    [
                        (
                            "Checkbutton.padding",
                            {
                                "sticky": "nswe",
                                "children": [
                                    ("Custom.Check.indicator", {"side": "left", "sticky": ""}),
                                    (
                                        "Checkbutton.focus",
                                        {
                                            "side": "left",
                                            "sticky": "w",
                                            "children": [("Checkbutton.label", {"sticky": "nswe"})],
                                        },
                                    ),
                                ],
                            },
                        )
                    ],
                )

                style.element_create(
                    "Custom.Radio.indicator",
                    "image",
                    self._indicator_imgs["rad_off"],
                    ("disabled", "selected", self._indicator_imgs["rad_dis_on"]),
                    ("disabled", self._indicator_imgs["rad_dis_off"]),
                    ("selected", self._indicator_imgs["rad_on"]),
                    border=0,
                    sticky="w",
                )
                style.layout(
                    "TRadiobutton",
                    [
                        (
                            "Radiobutton.padding",
                            {
                                "sticky": "nswe",
                                "children": [
                                    ("Custom.Radio.indicator", {"side": "left", "sticky": ""}),
                                    (
                                        "Radiobutton.focus",
                                        {
                                            "side": "left",
                                            "sticky": "w",
                                            "children": [("Radiobutton.label", {"sticky": "nswe"})],
                                        },
                                    ),
                                ],
                            },
                        )
                    ],
                )
                self._custom_indicators_ready = True
        except Exception as e:
            core.log_exception("创建自定义勾选框图标失败", e)

    def _apply_theme_to_widgets(self):
        """实时热刷新所有原生 tk 控件的颜色。"""
        self.root.configure(bg=COLORS["bg"])
        if hasattr(self, "header_accent"):
            self.header_accent.configure(bg=COLORS["primary"])
        if hasattr(self, "header_bar"):
            self.header_bar.configure(bg=COLORS["card"], highlightbackground=COLORS["border"])
            self.header_left.configure(bg=COLORS["card"])
            self.header_right.configure(bg=COLORS["card"])
            self.header_title.configure(bg=COLORS["card"], fg=COLORS["text"])
            self.header_sub.configure(bg=COLORS["card"], fg=COLORS["muted"])
            self.tool_badge.configure(bg=COLORS["card"])
            self._refresh_tool_status()
        if hasattr(self, "statusbar"):
            self.statusbar.configure(bg=COLORS["card"], highlightbackground=COLORS["border"])
            self.status_lbl.configure(bg=COLORS["card"], fg=COLORS["muted"])
        if hasattr(self, "notebook") and isinstance(self.notebook, ModernTabView):
            self.notebook.apply_theme(COLORS)
        for page_name in ("tab_gen_page", "tab_info_page", "tab_sign_page", "tab_cmp_page", "tab_maint_page"):
            page = getattr(self, page_name, None)
            if page is not None:
                page.canvas.configure(bg=COLORS["bg"])
        for txt_name in ("gen_log", "info_raw", "sign_log", "maint_log"):
            w = getattr(self, txt_name, None)
            if w is not None:
                w.configure(bg=COLORS["log_bg"], fg=COLORS["log_fg"], insertbackground=COLORS["log_fg"])
        if hasattr(self, "batch_listbox"):
            self.batch_listbox.configure(
                bg=COLORS["input_bg"],
                fg=COLORS["text"],
                selectbackground=COLORS["primary"],
                selectforeground="#FFFFFF",
                highlightbackground=COLORS["border"],
            )
        if hasattr(self, "cmp_tree"):
            self.cmp_tree.tag_configure("match", foreground=COLORS["success"])
            self.cmp_tree.tag_configure("diff", foreground=COLORS["danger"])
            self.cmp_tree.tag_configure("info", foreground=COLORS["muted"])
        for tname in ("cmp_detail_a", "cmp_detail_b"):
            tw = getattr(self, tname, None)
            if tw is not None:
                tw.configure(
                    bg=COLORS["input_bg"],
                    fg=COLORS["text"],
                    insertbackground=COLORS["text"],
                    selectbackground=COLORS["primary"],
                    selectforeground="#FFFFFF",
                    highlightbackground=COLORS["border"],
                )
                tw.tag_configure("diff_hl", background=COLORS["danger_bg"], foreground=COLORS["danger"])
                tw.tag_configure("empty_hint", foreground=COLORS["muted"])
        if hasattr(self, "cmp_detail_title"):
            self._update_cmp_detail_title_color()
        if hasattr(self, "expiry_banner"):
            if self._current_entry:
                self._refresh_expiry_banner(self._current_entry)
            else:
                self.expiry_banner.configure(bg=COLORS["card"], fg=COLORS["muted"], highlightbackground=COLORS["border"])
        if hasattr(self, "cmp_banner"):
            txt = self.cmp_banner.cget("text")
            if txt.startswith("✔"):
                self.cmp_banner.configure(bg=COLORS["success_bg"], fg=COLORS["success"], highlightbackground=COLORS["border"])
            elif txt.startswith("✘"):
                self.cmp_banner.configure(bg=COLORS["danger_bg"], fg=COLORS["danger"], highlightbackground=COLORS["border"])
            else:
                self.cmp_banner.configure(bg=COLORS["card"], fg=COLORS["muted"], highlightbackground=COLORS["border"])

    def _set_theme_mode(self, mode: str, announce: bool = True):
        if mode not in ("system", "light", "dark"):
            mode = "system"
        self.theme_mode = mode
        self.theme_mode_var.set(mode)
        self.config["theme"] = {"mode": mode}
        self.save_config_now()
        COLORS.update(build_palette(mode))
        self._setup_styles()
        self._apply_theme_to_widgets()
        set_windows_titlebar_dark(self.root, COLORS.get("mode") == "dark")
        if hasattr(self, "theme_btn"):
            self.theme_btn.configure(text=THEME_LABELS[mode])
        if announce:
            resolved_txt = "深色" if COLORS.get("mode") == "dark" else "浅色"
            if mode == "system":
                self.status_var.set(f"主题已切换为：跟随系统（当前系统为{resolved_txt}）")
            else:
                self.status_var.set(f"主题已切换为：{resolved_txt}")

    def _open_theme_menu(self):
        menu = tk.Menu(
            self.root,
            tearoff=0,
            bg=COLORS["card"],
            fg=COLORS["text"],
            activebackground=COLORS["primary"],
            activeforeground="#FFFFFF",
            selectcolor=COLORS["primary"],
        )
        for key in ("system", "light", "dark"):
            menu.add_radiobutton(
                label=THEME_LABELS[key],
                variable=self.theme_mode_var,
                value=key,
                command=lambda m=key: self._set_theme_mode(m),
            )
        x = self.theme_btn.winfo_rootx()
        y = self.theme_btn.winfo_rooty() + self.theme_btn.winfo_height() + 2
        try:
            menu.tk_popup(x, y)
        finally:
            menu.grab_release()

    def _poll_system_theme(self):
        """跟随系统模式下定时检测 Windows 深浅色变化并自动热切换。"""
        self._theme_poll_job = None
        try:
            if self.theme_mode == "system":
                sys_mode = detect_system_theme()
                if sys_mode != COLORS.get("mode"):
                    COLORS.update(build_palette("system"))
                    self._setup_styles()
                    self._apply_theme_to_widgets()
                    set_windows_titlebar_dark(self.root, COLORS.get("mode") == "dark")
            self._theme_poll_job = self.root.after(3000, self._poll_system_theme)
        except Exception:
            pass

    def save_config_now(self):
        self.config["tools"] = self.tool_paths
        core.save_full_config(self.config)

    def _get_last_dir(self, category: str) -> str:
        d = self.config.get("last_dirs", {}).get(category, "")
        if d and os.path.isdir(d):
            return d
        return core.get_app_dir()

    def _remember_dir(self, category: str, path: str):
        if not path:
            return
        folder = path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path))
        if folder and os.path.isdir(folder):
            self.config.setdefault("last_dirs", {})[category] = folder
            self.save_config_now()

    def upsert_profile(self, name: str, ks_path: str, storepass: str, alias: str, same_pass: bool, keypass: str):
        rec = core.serialize_profile(name, ks_path, storepass, alias, same_pass, keypass)
        profiles = self.config.setdefault("profiles", [])
        for i, p in enumerate(profiles):
            if p.get("name") == rec["name"]:
                profiles[i] = rec
                break
        else:
            profiles.append(rec)
        self.save_config_now()
        self.refresh_all_profile_combos()

    def refresh_all_profile_combos(self):
        names = [p.get("name", "") for p in self.config.get("profiles", [])]
        display = ["— 选择已保存预设 —"] + names if names else ["（暂无预设，可点击右侧保存）"]
        for cb in self._profile_combos:
            try:
                cb.configure(values=display)
                cb.current(0)
            except Exception:
                pass

    def apply_profile_by_index(self, target: str, idx: int):
        profiles = self.config.get("profiles", [])
        if not (0 <= idx < len(profiles)):
            return
        d = core.deserialize_profile(profiles[idx])
        if target == "info":
            self.info_path.set(d["ks_path"])
            self.info_storepass.set(d["storepass"])
            self.info_alias.set(d["alias"])
            self.info_same_pass.set(d["same_pass"])
            self._toggle_info_same_pass()
            self.info_keypass.set("" if d["same_pass"] else d["keypass"])
        elif target == "sign":
            self.sign_ks_path.set(d["ks_path"])
            self.sign_storepass.set(d["storepass"])
            self.sign_alias.set(d["alias"])
            self.sign_same_pass.set(d["same_pass"])
            self._toggle_sign_same_pass()
            self.sign_keypass.set("" if d["same_pass"] else d["keypass"])
        elif target == "cmp_a":
            self.cmp_a_path.set(d["ks_path"])
            self.cmp_a_pass.set(d["storepass"])
            self.cmp_a_alias.set(d["alias"])
        elif target == "cmp_b":
            self.cmp_b_path.set(d["ks_path"])
            self.cmp_b_pass.set(d["storepass"])
            self.cmp_b_alias.set(d["alias"])
        elif target == "maint":
            self.maint_ks_path.set(d["ks_path"])
            self.maint_storepass.set(d["storepass"])
            self.maint_alias.set(d["alias"])
            self.maint_keypass.set(d["keypass"])
        self.status_var.set(f"已加载签名预设：{d['name']}")

    def _prompt_save_profile(self, ks_path: str, storepass: str, alias: str, same_pass: bool, keypass: str):
        if not ks_path:
            messagebox.showwarning("提示", "请先选择或填写 JKS 路径。")
            return
        default_name = os.path.splitext(os.path.basename(ks_path))[0]
        name = ask_centered_string(
            self.root,
            "保存签名预设",
            "请输入项目 / 预设名称（密码将由 Windows DPAPI 加密保存）：",
            initialvalue=default_name,
        )
        if not name or not name.strip():
            return
        self.upsert_profile(name.strip(), ks_path, storepass, alias, same_pass, keypass)
        self.status_var.set(f"已加密保存签名预设：{name.strip()}")

    def _build_header(self):
        self.header_accent = tk.Frame(self.root, bg=COLORS["primary"], height=3, bd=0)
        self.header_accent.pack(fill="x", side="top")

        self.header_bar = tk.Frame(self.root, bg=COLORS["card"], bd=0, highlightthickness=1, highlightbackground=COLORS["border"])
        self.header_bar.pack(fill="x", side="top")

        # 右侧操作按钮优先占位，确保窗口缩窄时绝不被裁切
        self.header_right = tk.Frame(self.header_bar, bg=COLORS["card"])
        self.header_right.pack(side="right", padx=12, pady=8)

        self.theme_btn = ttk.Button(
            self.header_right,
            text=THEME_LABELS.get(self.theme_mode, THEME_LABELS["system"]),
            style="Header.TButton",
            command=self._open_theme_menu,
        )
        self.theme_btn.pack(side="left", padx=(0, 5))
        self.ctx_btn = ttk.Button(
            self.header_right,
            text="",
            style="Header.TButton",
            command=self._open_ctx_menu,
        )
        self.ctx_btn.pack(side="left", padx=(0, 5))
        self._refresh_ctx_btn()
        ttk.Button(self.header_right, text="★ 预设", style="Header.TButton", command=self._open_profiles).pack(side="left", padx=(0, 5))
        ttk.Button(self.header_right, text="📄 日志", style="Header.TButton", command=self._open_log_dir).pack(side="left", padx=(0, 5))
        self.update_btn = ttk.Button(
            self.header_right,
            text="↻ 更新",
            style="Header.TButton",
            command=self._on_header_update_click,
        )
        self.update_btn.pack(side="left", padx=(0, 5))
        ttk.Button(self.header_right, text="⚙ 设置", style="Header.TButton", command=self._open_settings).pack(side="left")

        self.header_left = tk.Frame(self.header_bar, bg=COLORS["card"])
        self.header_left.pack(side="left", fill="x", expand=True, padx=(14, 8), pady=8)

        self.header_title = tk.Label(
            self.header_left,
            text=f"{core.APP_TITLE}",
            font=("Microsoft YaHei UI", 12, "bold") if sys.platform == "win32" else ("Helvetica", 13, "bold"),
            bg=COLORS["card"],
            fg=COLORS["text"],
        )
        self.header_title.pack(side="left")

        self.header_sub = tk.Label(
            self.header_left,
            text="  |  支持拖放",
            font=("Microsoft YaHei UI", 9) if sys.platform == "win32" else ("Helvetica", 10),
            bg=COLORS["card"],
            fg=COLORS["muted"],
        )
        self.header_sub.pack(side="left", pady=(2, 0))

    def _refresh_ctx_btn(self):
        if not hasattr(self, "ctx_btn"):
            return
        if sys.platform != "win32":
            self.ctx_btn.configure(text="○ 右键", state="disabled")
            return
        on = core.is_context_menu_registered()
        self.ctx_btn.configure(text="✔ 右键已开" if on else "○ 右键未开")

    def _toggle_context_menu(self, enable=None, show_popup: bool = True):
        if sys.platform != "win32":
            return
        current = core.is_context_menu_registered()
        target = (not current) if enable is None else bool(enable)
        try:
            if target:
                cnt = core.register_context_menu()
                self._refresh_ctx_btn()
                self.status_var.set(f"已启用 Windows 右键菜单（共 {cnt} 项）")
                if show_popup:
                    messagebox.showinfo(
                        "已启用右键菜单",
                        f"已注册 {cnt} 项 Windows 右键菜单（仅当前用户生效，无需管理员权限）。\n"
                        "右键 APK / JKS / 证书 / 鸿蒙文件将直接复用当前窗口打开。",
                    )
            else:
                cnt = core.unregister_context_menu()
                self._refresh_ctx_btn()
                self.status_var.set(f"已关闭 Windows 右键菜单（清理 {cnt} 项）")
                if show_popup:
                    messagebox.showinfo("已关闭右键菜单", f"已关闭并清理 {cnt} 项 Windows 右键菜单。")
        except Exception as e:
            core.log_exception("切换 Windows 右键菜单失败", e)
            self._show_error("右键菜单设置失败", str(e))

    def _open_ctx_menu(self):
        on = core.is_context_menu_registered()
        menu = tk.Menu(
            self.root,
            tearoff=0,
            bg=COLORS["card"],
            fg=COLORS["text"],
            activebackground=COLORS["primary"],
            activeforeground="#FFFFFF",
        )
        menu.add_command(
            label=("✔ 重新注册 / 更新右键菜单" if on else "✔ 启用 Windows 右键菜单"),
            command=lambda: self._toggle_context_menu(enable=True, show_popup=True),
        )
        menu.add_command(
            label="✘ 关闭 Windows 右键菜单",
            state="normal" if on else "disabled",
            command=lambda: self._toggle_context_menu(enable=False, show_popup=True),
        )
        menu.add_separator()
        menu.add_command(
            label="ℹ 查看支持的右键格式",
            command=lambda: messagebox.showinfo(
                "Windows 右键菜单说明",
                "• 查看签名与备案信息：\n  .apk / .jks / .keystore / .p12 / .pfx / .cer / .pem / .p7b / .hap / .app\n\n"
                "• 快速签名：\n  .apk / .jar / .aab\n\n"
                "• 自动单实例：窗口已打开或在托盘时，右键会直接唤醒当前窗口，不再重复弹新窗口。",
            ),
        )
        x = self.ctx_btn.winfo_rootx()
        y = self.ctx_btn.winfo_rooty() + self.ctx_btn.winfo_height() + 2
        try:
            menu.tk_popup(x, y)
        finally:
            menu.grab_release()

    def _build_tabs(self):
        self.notebook = ModernTabView(self.root, on_change=self._on_main_tab_changed)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=(8, 4))

        self.tab_gen_page = ScrollableTab(self.notebook.body, bg=COLORS["bg"], padding=8)
        self.tab_info_page = ScrollableTab(self.notebook.body, bg=COLORS["bg"], padding=8)
        self.tab_sign_page = ScrollableTab(self.notebook.body, bg=COLORS["bg"], padding=8)
        self.tab_cmp_page = ScrollableTab(self.notebook.body, bg=COLORS["bg"], padding=8)
        self.tab_maint_page = ScrollableTab(self.notebook.body, bg=COLORS["bg"], padding=8)

        self.tab_gen = self.tab_gen_page.content
        self.tab_info = self.tab_info_page.content
        self.tab_sign = self.tab_sign_page.content
        self.tab_cmp = self.tab_cmp_page.content
        self.tab_maint = self.tab_maint_page.content

        self.notebook.add(self.tab_gen_page, text="🔑 生成 JKS")
        self.notebook.add(self.tab_info_page, text="🔍 提取信息 & 备案")
        self.notebook.add(self.tab_sign_page, text="✍ 签名与校验")
        self.notebook.add(self.tab_cmp_page, text="⚖ 签名比对")
        self.notebook.add(self.tab_maint_page, text="🛠 密钥库维护")

        # 支持 Ctrl+1 ~ Ctrl+5 快捷切换页签
        for i in range(5):
            self.root.bind(f"<Control-Key-{i + 1}>", lambda _e, idx=i: self.notebook.select(idx))

        self._build_generate_tab()
        self._build_extract_tab()
        self._build_sign_tab()
        self._build_compare_tab()
        self._build_maint_tab()
        self.root.after_idle(self._refresh_active_tab_scroll)

    def _on_main_tab_changed(self, idx=None):
        self.root.after_idle(self._refresh_active_tab_scroll)
        if idx == 2 and not self._adb_inited:
            self._adb_inited = True
            self._refresh_adb_devices(silent=True)

    def _refresh_active_tab_scroll(self):
        try:
            tab = self.notebook.nametowidget(self.notebook.select())
            if isinstance(tab, ScrollableTab):
                tab.update_layout()
        except Exception:
            pass

    def _bind_global_mousewheel(self):
        self.root.bind_all("<MouseWheel>", self._on_mousewheel, add="+")
        self.root.bind_all("<Button-4>", self._on_mousewheel_linux, add="+")
        self.root.bind_all("<Button-5>", self._on_mousewheel_linux, add="+")

    def _route_mousewheel(self, event, step_units: int):
        try:
            widget = self.root.winfo_containing(event.x_root, event.y_root) or event.widget
        except Exception:
            widget = event.widget
        if widget is None:
            return
        try:
            if widget.winfo_toplevel() is not self.root:
                return
        except Exception:
            return
        if isinstance(widget, (ttk.Combobox, tk.Listbox, ttk.Treeview)):
            return
        if isinstance(widget, tk.Text):
            try:
                first, last = widget.yview()
                if step_units < 0 and first > 0.0:
                    return
                if step_units > 0 and last < 1.0:
                    return
            except Exception:
                return
        try:
            tab = self.notebook.nametowidget(self.notebook.select())
            if isinstance(tab, ScrollableTab):
                tab.scroll_units(step_units)
        except Exception:
            pass

    def _on_mousewheel(self, event):
        delta = getattr(event, "delta", 0)
        if not delta:
            return
        if sys.platform == "darwin":
            units = -1 if delta > 0 else 1
        else:
            units = int(-1 * (delta / 120)) * 2
            if units == 0:
                units = -2 if delta > 0 else 2
        self._route_mousewheel(event, units)

    def _on_mousewheel_linux(self, event):
        self._route_mousewheel(event, -2 if event.num == 4 else 2)

    def _build_statusbar(self):
        self.statusbar = tk.Frame(self.root, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["border"])
        self.statusbar.pack(fill="x", side="bottom")

        self.status_var = tk.StringVar(value="就绪 · 可直接拖放文件到窗口")
        self.status_lbl = tk.Label(
            self.statusbar,
            textvariable=self.status_var,
            bg=COLORS["card"],
            fg=COLORS["muted"],
            anchor="w",
            padx=12,
            pady=4,
            font=("Microsoft YaHei UI", 8) if sys.platform == "win32" else ("Helvetica", 9),
        )
        self.status_lbl.pack(side="left", fill="x", expand=True)

        self.progress = ttk.Progressbar(self.statusbar, mode="indeterminate", length=110)

        self.tool_badge = tk.Label(
            self.statusbar,
            text="",
            font=("Microsoft YaHei UI", 8) if sys.platform == "win32" else ("Helvetica", 9),
            bg=COLORS["card"],
            fg=COLORS["muted"],
            cursor="hand2",
        )
        self.tool_badge.pack(side="right", padx=(8, 12), pady=4)
        self.tool_badge.bind("<Button-1>", lambda _e: self._open_settings())

    def _set_busy(self, busy: bool, message: str = ""):
        if message:
            self.status_var.set(message)
        if busy:
            if not self.progress.winfo_ismapped():
                self.tool_badge.pack_configure(padx=(8, 6))
                self.progress.pack(side="right", before=self.tool_badge, padx=(6, 12), pady=4)
            self.progress.start(12)
        else:
            self.progress.stop()
            if self.progress.winfo_ismapped():
                self.progress.pack_forget()
                self.tool_badge.pack_configure(padx=(8, 12))

    def _refresh_tool_status(self):
        items = []
        for key in ("keytool", "jarsigner", "apksigner", "zipalign", "aapt2", "adb"):
            ok = bool(self.tool_paths.get(key) and os.path.isfile(self.tool_paths[key]))
            items.append(f"{'●' if ok else '○'} {key}")
        all_ok = all(self.tool_paths.get(k) and os.path.isfile(self.tool_paths[k]) for k in ("keytool", "apksigner", "zipalign"))
        self.tool_badge.config(text="  ".join(items), fg=COLORS["success"] if all_ok else COLORS["warning"])

    def _toggle_autostart(self, enable=None, show_popup: bool = False):
        if sys.platform != "win32":
            return
        current = core.is_autostart_enabled()
        target = (not current) if enable is None else bool(enable)
        try:
            core.set_autostart_enabled(target)
            msg = "已开启开机自动启动（开机后静默驻留托盘）" if target else "已关闭开机自动启动"
            self.status_var.set(msg)
            if show_popup:
                messagebox.showinfo("开机自启设置", msg)
        except Exception as e:
            core.log_exception("切换 Windows 开机自启失败", e)
            self._show_error("开机自启设置失败", str(e))

    def _safe_after(self, fn):
        if self._quitting:
            return
        try:
            if self.root.winfo_exists():
                self.root.after(0, fn)
        except Exception:
            pass

    def _on_header_update_click(self):
        if self._latest_update_info:
            UpdateDialog(self.root, self, self._latest_update_info)
        else:
            self._check_update_async(silent=False)

    def _check_update_async(self, silent: bool = False, repo: str = None, mirror_prefix: str = None, parent=None):
        self._startup_update_job = None
        if self._update_checking:
            if not silent:
                self.status_var.set("正在检查更新，请稍候...")
            return

        target_repo = core.validate_repo_slug(repo or self.update_cfg.get("repo", core.DEFAULT_UPDATE_REPO)) or core.DEFAULT_UPDATE_REPO
        target_mirror = self.update_cfg.get("mirror_prefix", "") if mirror_prefix is None else str(mirror_prefix).strip()
        dlg_parent = parent if parent is not None else self.root

        def resolve_parent():
            if dlg_parent is not None:
                try:
                    if dlg_parent.winfo_exists():
                        return dlg_parent
                except Exception:
                    pass
            return self.root

        self._update_checking = True
        if not silent:
            self.status_var.set("正在检查更新...")
            if hasattr(self, "update_btn"):
                self.update_btn.configure(text="检测中...", state="disabled")

        def worker():
            try:
                info = core.check_github_update(
                    repo=target_repo,
                    mirror_prefix=target_mirror,
                    timeout=8.0 if silent else 12.0,
                )

                def on_ok():
                    self._update_checking = False
                    if info.get("has_update"):
                        self._latest_update_info = info
                        rver = info["remote_version"]
                        if hasattr(self, "update_btn"):
                            self.update_btn.configure(text=f"● v{rver}", state="normal")
                        self.status_var.set(f"发现新版本 v{rver}（当前 v{core.APP_VERSION}），点击右上角「● v{rver}」查看更新")
                        core.log_info(f"检测到新版本: v{rver} (repo={target_repo}, source={info.get('source')})")
                        if silent:
                            if self._tray_icon and self._tray_icon.is_ready:
                                self._tray_icon.show_balloon(
                                    f"发现新版本 v{rver}",
                                    "点击右上角或右键托盘菜单即可下载并重启更新。",
                                )
                        else:
                            UpdateDialog(resolve_parent(), self, info)
                    else:
                        self._latest_update_info = None
                        if hasattr(self, "update_btn"):
                            self.update_btn.configure(text="↻ 更新", state="normal")
                        if silent:
                            core.log_info(f"后台静默检测更新：当前已是最新 v{core.APP_VERSION} (remote={info.get('remote_version')})")
                        else:
                            self.status_var.set(f"当前已是最新版本 v{core.APP_VERSION}")
                            messagebox.showinfo(
                                "已是最新版本",
                                f"当前版本 v{core.APP_VERSION} 已是最新版本。",
                                parent=resolve_parent(),
                            )

                self._safe_after(on_ok)
            except Exception as e:
                err_msg = str(e)

                def on_err():
                    self._update_checking = False
                    if hasattr(self, "update_btn"):
                        self.update_btn.configure(
                            text=f"● v{self._latest_update_info['remote_version']}" if self._latest_update_info else "↻ 更新",
                            state="normal",
                        )
                    if silent:
                        core.log_info(f"启动后台静默检测更新跳过: {err_msg}")
                    else:
                        core.log_warning(f"手动检查更新失败: {err_msg}")
                        self.status_var.set("检查更新失败，请检查网络或仓库设置")
                        if messagebox.askyesno(
                            "检查更新失败",
                            f"{err_msg}\n\n是否直接在浏览器中打开 GitHub Release 页面查看？",
                            parent=resolve_parent(),
                        ):
                            webbrowser.open(core.get_github_release_urls(target_repo)["releases_page"])

                self._safe_after(on_err)

        threading.Thread(target=worker, name="GitHubUpdateCheck", daemon=True).start()

    def _open_settings(self):
        def on_save(new_paths, close_to_tray, autostart_enabled, new_update_cfg):
            self.tool_paths = new_paths
            self.close_to_tray = bool(close_to_tray)
            self.config["close_to_tray"] = self.close_to_tray
            self.update_cfg = dict(new_update_cfg)
            self.config["update"] = dict(self.update_cfg)
            self.save_config_now()
            if sys.platform == "win32":
                try:
                    if bool(autostart_enabled) != core.is_autostart_enabled():
                        core.set_autostart_enabled(bool(autostart_enabled))
                except Exception as e:
                    core.log_exception("保存开机自启设置失败", e)
                    self._show_error("开机自启设置失败", str(e))
            self._refresh_tool_status()
            self._refresh_ctx_btn()
            self.status_var.set("工具路径、系统集成与更新设置已保存。")

        ToolSettingsDialog(
            self.root,
            self.tool_paths,
            self.close_to_tray,
            core.is_autostart_enabled(),
            self.update_cfg,
            on_save,
            on_ctx_changed=self._refresh_ctx_btn,
            on_check_update=lambda repo, mirror_prefix, parent: self._check_update_async(
                silent=False, repo=repo, mirror_prefix=mirror_prefix, parent=parent
            ),
        )

    def _open_profiles(self):
        ProfileManagerDialog(self.root, self)

    def _open_log_dir(self):
        log_dir = core.get_log_dir()
        err_log = core.get_error_log_path()
        try:
            if sys.platform == "win32":
                if os.path.isfile(err_log) and os.path.getsize(err_log) > 0:
                    subprocess.Popen(["explorer", "/select,", os.path.normpath(err_log)])
                else:
                    os.startfile(log_dir)
            else:
                subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", log_dir])
        except Exception as e:
            core.log_exception("打开日志目录失败", e)
            messagebox.showinfo("日志目录", f"本地日志目录：\n{log_dir}")

    def _show_error(self, title: str, message: str):
        err_log = core.get_error_log_path()
        messagebox.showerror(title, f"{message}\n\n错误日志已记录至：\n{err_log}")

    def _open_gradle_dialog(self, ks_path: str, storepass: str, alias: str, keypass: str):
        GradleSnippetDialog(self.root, ks_path, storepass, alias, keypass, self._copy_text)

    def _copy_text(self, value: str, label: str = "内容"):
        val = (value or "").strip()
        if not val:
            self.status_var.set(f"{label}为空，未复制。")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(val)
        self.root.update_idletasks()
        self.status_var.set(f"已复制 {label} 到剪贴板。")

    def _append_log(self, widget: scrolledtext.ScrolledText, text: str):
        widget.configure(state="normal")
        widget.insert("end", text + ("\n" if not text.endswith("\n") else ""))
        widget.see("end")
        widget.configure(state="disabled")

    def _clear_log(self, widget: scrolledtext.ScrolledText):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.configure(state="disabled")

    # -------------------------------------------------------------------------
    # 全局文件拖放分发
    # -------------------------------------------------------------------------
    def _handle_dropped_files(self, paths: list):
        if not paths:
            return
        active_idx = self.notebook.index(self.notebook.select())
        first = paths[0]
        ext = os.path.splitext(first)[1].lower()

        # Tab 1: 生成 JKS -> 拖入文件夹更新保存目录
        if active_idx == 0:
            if os.path.isdir(first):
                cur_name = os.path.basename(self.gen_path.get().strip() or "release.jks")
                self.gen_path.set(os.path.join(first, cur_name))
                self.status_var.set(f"已将保存目录切换至：{first}")
            else:
                # 拖入文件时自动切换到提取页并解析
                self.notebook.select(self.tab_info_page)
                self._drop_to_info_tab(first)
            return

        # Tab 2: 提取信息
        if active_idx == 1:
            self._drop_to_info_tab(first)
            return

        # Tab 3: 签名与校验
        if active_idx == 2:
            ks_files = [p for p in paths if os.path.isfile(p) and os.path.splitext(p)[1].lower() in KEYSTORE_EXTS]
            pkg_files = [p for p in paths if os.path.isfile(p) and os.path.splitext(p)[1].lower() in PACKAGE_EXTS]
            dirs = [p for p in paths if os.path.isdir(p)]
            if ks_files:
                self.sign_ks_path.set(ks_files[0])
                self._remember_dir("jks", ks_files[0])
                self.status_var.set(f"已载入密钥库：{os.path.basename(ks_files[0])}")
            if dirs:
                added = 0
                for d in dirs:
                    for fn in sorted(os.listdir(d)):
                        if fn.lower().endswith(".apk"):
                            full = os.path.join(d, fn)
                            if full not in self.batch_apk_files:
                                self.batch_apk_files.append(full)
                                added += 1
                if added:
                    self._refresh_batch_listbox()
                    self.sign_mode_nb.select(self.sign_batch_tab)
                    self.status_var.set(f"已从目录批量添加 {added} 个 APK")
            elif len(pkg_files) > 1:
                added = 0
                for fp in pkg_files:
                    if fp not in self.batch_apk_files:
                        self.batch_apk_files.append(fp)
                        added += 1
                self._refresh_batch_listbox()
                self.sign_mode_nb.select(self.sign_batch_tab)
                self.status_var.set(f"已批量添加 {added} 个待签名文件")
            elif len(pkg_files) == 1:
                self.sign_input_path.set(pkg_files[0])
                self._remember_dir("apk", pkg_files[0])
                self._auto_fill_sign_output()
                self.sign_mode_nb.select(self.sign_single_tab)
                self.status_var.set(f"已载入待签名文件：{os.path.basename(pkg_files[0])}")
            return

        # Tab 4: 签名比对
        if active_idx == 3:
            file_paths = [p for p in paths if os.path.isfile(p)]
            if len(file_paths) >= 2:
                self.cmp_a_path.set(file_paths[0])
                self.cmp_b_path.set(file_paths[1])
                self.status_var.set("已同时载入比对目标 A 和目标 B")
            elif len(file_paths) == 1:
                if not self.cmp_a_path.get().strip():
                    self.cmp_a_path.set(file_paths[0])
                    self.status_var.set(f"已载入比对目标 A：{os.path.basename(file_paths[0])}")
                else:
                    self.cmp_b_path.set(file_paths[0])
                    self.status_var.set(f"已载入比对目标 B：{os.path.basename(file_paths[0])}")
            return

        # Tab 5: 密钥库维护
        if active_idx == 4:
            if os.path.isfile(first) and ext in KEYSTORE_EXTS:
                self.maint_ks_path.set(first)
                self._remember_dir("jks", first)
                self._auto_fill_maint_convert_out()
                self.status_var.set(f"已载入维护密钥库：{os.path.basename(first)}")

    def _drop_to_info_tab(self, path: str):
        if not os.path.isfile(path):
            return
        ext = os.path.splitext(path)[1].lower()
        self.info_path.set(path)
        self._remember_dir("jks" if ext in KEYSTORE_EXTS else "apk", path)
        if ext in PASSWORDLESS_INFO_EXTS:
            self.status_var.set(f"已拖入 {os.path.basename(path)}，正在自动提取...")
            self._start_extract_info()
        else:
            self.status_var.set(f"已拖入密钥库 {os.path.basename(path)}，请输入密码后点击提取。")

    # =========================================================================
    # Tab 1: 生成 JKS
    # =========================================================================
    def _build_generate_tab(self):
        top = ttk.Frame(self.tab_gen)
        top.pack(fill="x")
        top.columnconfigure(0, weight=1)
        top.columnconfigure(1, weight=1)

        left_card = ttk.LabelFrame(top, text="密钥库与密钥参数", style="Card.TLabelframe")
        left_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        left_card.columnconfigure(1, weight=1)

        self.gen_path = tk.StringVar(value=os.path.join(core.get_app_dir(), "release.jks"))
        self.gen_storetype = tk.StringVar(value="JKS")
        self.gen_storepass = tk.StringVar()
        self.gen_storepass_confirm = tk.StringVar()
        self.gen_alias = tk.StringVar(value="key0")
        self.gen_same_pass = tk.BooleanVar(value=True)
        self.gen_keypass = tk.StringVar()
        self.gen_keyalg = tk.StringVar(value="RSA")
        self.gen_keysize = tk.StringVar(value="2048")
        self.gen_sigalg = tk.StringVar(value="SHA256withRSA")
        self.gen_validity = tk.StringVar(value="9125")
        self.gen_show_pwd = tk.BooleanVar(value=False)

        r = 0
        ttk.Label(left_card, text="保存路径：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=4)
        p_row = ttk.Frame(left_card, style="Card.TFrame")
        p_row.grid(row=r, column=1, sticky="ew", pady=4)
        p_row.columnconfigure(0, weight=1)
        ttk.Entry(p_row, textvariable=self.gen_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(p_row, text="选择...", width=8, command=self._browse_gen_save).grid(row=0, column=1, padx=(6, 0))

        r += 1
        ttk.Label(left_card, text="密钥库格式：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=4)
        fmt_row = ttk.Frame(left_card, style="Card.TFrame")
        fmt_row.grid(row=r, column=1, sticky="ew", pady=4)
        ttk.Combobox(fmt_row, textvariable=self.gen_storetype, values=["JKS", "PKCS12"], state="readonly", width=11).pack(side="left")
        ttk.Label(fmt_row, text="  别名 (Alias)：", style="Card.TLabel").pack(side="left")
        ttk.Entry(fmt_row, textvariable=self.gen_alias, width=16).pack(side="left", fill="x", expand=True)

        r += 1
        ttk.Label(left_card, text="密钥库密码：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=4)
        pwd_row = ttk.Frame(left_card, style="Card.TFrame")
        pwd_row.grid(row=r, column=1, sticky="ew", pady=4)
        pwd_row.columnconfigure(0, weight=1)
        self.gen_storepass_entry = ttk.Entry(pwd_row, textvariable=self.gen_storepass, show="*")
        self.gen_storepass_entry.grid(row=0, column=0, sticky="ew")
        ttk.Button(pwd_row, text="随机密码", width=9, command=self._gen_random_password).grid(row=0, column=1, padx=(6, 0))

        r += 1
        ttk.Label(left_card, text="确认密码：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=4)
        self.gen_confirm_entry = ttk.Entry(left_card, textvariable=self.gen_storepass_confirm, show="*")
        self.gen_confirm_entry.grid(row=r, column=1, sticky="ew", pady=4)

        r += 1
        ttk.Label(left_card, text="密钥密码：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=4)
        kp_row = ttk.Frame(left_card, style="Card.TFrame")
        kp_row.grid(row=r, column=1, sticky="ew", pady=4)
        kp_row.columnconfigure(0, weight=1)
        self.gen_keypass_entry = ttk.Entry(kp_row, textvariable=self.gen_keypass, show="*", state="disabled")
        self.gen_keypass_entry.grid(row=0, column=0, sticky="ew")
        ttk.Checkbutton(kp_row, text="同密钥库密码", variable=self.gen_same_pass, command=self._toggle_gen_same_pass).grid(row=0, column=1, padx=(6, 0))

        r += 1
        ttk.Label(left_card, text="加密算法：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=4)
        alg_row = ttk.Frame(left_card, style="Card.TFrame")
        alg_row.grid(row=r, column=1, sticky="ew", pady=4)
        alg_cb = ttk.Combobox(alg_row, textvariable=self.gen_keyalg, values=["RSA", "EC"], state="readonly", width=5)
        alg_cb.pack(side="left")
        alg_cb.bind("<<ComboboxSelected>>", self._on_gen_alg_change)
        ttk.Label(alg_row, text=" 位数：", style="Card.TLabel").pack(side="left")
        self.gen_keysize_cb = ttk.Combobox(alg_row, textvariable=self.gen_keysize, values=["2048", "3072", "4096"], state="readonly", width=5)
        self.gen_keysize_cb.pack(side="left")
        ttk.Label(alg_row, text=" 签名：", style="Card.TLabel").pack(side="left")
        self.gen_sigalg_cb = ttk.Combobox(
            alg_row,
            textvariable=self.gen_sigalg,
            values=["SHA256withRSA", "SHA384withRSA", "SHA512withRSA"],
            state="readonly",
            width=10,
        )
        self.gen_sigalg_cb.pack(side="left", fill="x", expand=True)

        r += 1
        ttk.Label(left_card, text="有效期 (天)：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=4)
        val_row = ttk.Frame(left_card, style="Card.TFrame")
        val_row.grid(row=r, column=1, sticky="ew", pady=4)
        ttk.Entry(val_row, textvariable=self.gen_validity, width=7).pack(side="left")
        ttk.Button(val_row, text="25年", style="Small.TButton", command=lambda: self.gen_validity.set("9125")).pack(side="left", padx=(5, 2))
        ttk.Button(val_row, text="50年", style="Small.TButton", command=lambda: self.gen_validity.set("18250")).pack(side="left", padx=2)
        ttk.Button(val_row, text="100年", style="Small.TButton", command=lambda: self.gen_validity.set("36500")).pack(side="left", padx=2)
        ttk.Checkbutton(val_row, text="显示密码", variable=self.gen_show_pwd, command=self._toggle_gen_show_pwd).pack(side="right", padx=(6, 0))

        right_card = ttk.LabelFrame(top, text="证书所有者信息 (Distinguished Name)", style="Card.TLabelframe")
        right_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        right_card.columnconfigure(1, weight=1)

        self.gen_cn = tk.StringVar(value="Android Release")
        self.gen_ou = tk.StringVar(value="Dev")
        self.gen_o = tk.StringVar(value="MyCompany")
        self.gen_l = tk.StringVar(value="Wuhan")
        self.gen_st = tk.StringVar(value="Hubei")
        self.gen_c = tk.StringVar(value="CN")

        dn_fields = [
            ("通用名称 (CN)：", self.gen_cn, "发布者 / 应用名"),
            ("组织单位 (OU)：", self.gen_ou, "部门，如 Mobile"),
            ("组织名称 (O)：", self.gen_o, "公司 / 团队名称"),
            ("城市/地区 (L)：", self.gen_l, "所在城市"),
            ("省/市 (ST)：", self.gen_st, "省份 / 直辖市"),
            ("国家代码 (C)：", self.gen_c, "国家码，如 CN"),
        ]
        for idx, (lbl, var, hint) in enumerate(dn_fields):
            ttk.Label(right_card, text=lbl, style="Card.TLabel").grid(row=idx, column=0, sticky="w", pady=5)
            ttk.Entry(right_card, textvariable=var, width=13).grid(row=idx, column=1, sticky="ew", padx=(4, 6), pady=5)
            ttk.Label(right_card, text=hint, style="CardMuted.TLabel").grid(row=idx, column=2, sticky="w", pady=5)

        ttk.Label(
            right_card,
            text="提示：keytool 要求密码不少于 6 位；生成后可保存为预设或生成 Gradle 配置。",
            style="CardMuted.TLabel",
            wraplength=320,
            justify="left",
        ).grid(row=len(dn_fields), column=0, columnspan=3, sticky="w", pady=(8, 0))

        action_bar = ttk.Frame(self.tab_gen)
        action_bar.pack(fill="x", pady=10)

        self.btn_generate = ttk.Button(action_bar, text="▶ 生成 JKS 密钥库", style="Primary.TButton", command=self._start_generate_jks)
        self.btn_generate.pack(side="left")
        ttk.Button(action_bar, text="查看签名与备案信息", command=self._send_gen_to_info).pack(side="left", padx=(8, 0))
        ttk.Button(action_bar, text="发送到签名页", command=self._send_gen_to_sign).pack(side="left", padx=(6, 0))
        ttk.Button(
            action_bar,
            text="Gradle 签名配置",
            command=lambda: self._open_gradle_dialog(
                self.gen_path.get().strip(),
                self.gen_storepass.get(),
                self.gen_alias.get().strip(),
                self.gen_storepass.get() if self.gen_same_pass.get() else self.gen_keypass.get(),
            ),
        ).pack(side="left", padx=(6, 0))
        ttk.Button(
            action_bar,
            text="★ 保存为预设",
            command=lambda: self._prompt_save_profile(
                self.gen_path.get().strip(),
                self.gen_storepass.get(),
                self.gen_alias.get().strip(),
                self.gen_same_pass.get(),
                self.gen_keypass.get(),
            ),
        ).pack(side="left", padx=(6, 0))
        ttk.Button(action_bar, text="清空日志", command=lambda: self._clear_log(self.gen_log)).pack(side="right")

        log_frame = ttk.LabelFrame(self.tab_gen, text="执行日志", style="Card.TLabelframe")
        log_frame.pack(fill="both", expand=True)
        self.gen_log = scrolledtext.ScrolledText(
            log_frame,
            height=11,
            font=self.mono_font,
            bg=COLORS["log_bg"],
            fg=COLORS["log_fg"],
            insertbackground=COLORS["log_fg"],
            relief="flat",
            state="disabled",
            wrap="word",
        )
        self.gen_log.pack(fill="both", expand=True)

    def _browse_gen_save(self):
        path = filedialog.asksaveasfilename(
            title="选择 JKS 保存路径",
            initialdir=self._get_last_dir("jks"),
            defaultextension=".jks",
            initialfile=os.path.basename(self.gen_path.get() or "release.jks"),
            filetypes=[("Java KeyStore (*.jks)", "*.jks"), ("Keystore (*.keystore)", "*.keystore"), ("PKCS12 (*.p12)", "*.p12"), ("所有文件", "*.*")],
        )
        if path:
            self._remember_dir("jks", path)
            self.gen_path.set(os.path.normpath(path))
            if path.lower().endswith((".p12", ".pfx")):
                self.gen_storetype.set("PKCS12")

    def _gen_random_password(self):
        alphabet = string.ascii_letters + string.digits
        pwd = "".join(secrets.choice(alphabet) for _ in range(16))
        self.gen_storepass.set(pwd)
        self.gen_storepass_confirm.set(pwd)
        if not self.gen_same_pass.get():
            self.gen_keypass.set(pwd)
        self.gen_show_pwd.set(True)
        self._toggle_gen_show_pwd()
        self._copy_text(pwd, "随机密码")

    def _toggle_gen_same_pass(self):
        self.gen_keypass_entry.configure(state="disabled" if self.gen_same_pass.get() else "normal")

    def _toggle_gen_show_pwd(self):
        ch = "" if self.gen_show_pwd.get() else "*"
        self.gen_storepass_entry.configure(show=ch)
        self.gen_confirm_entry.configure(show=ch)
        self.gen_keypass_entry.configure(show=ch)

    def _on_gen_alg_change(self, _event=None):
        if self.gen_keyalg.get() == "EC":
            self.gen_keysize_cb.configure(values=["256", "384", "521"])
            self.gen_keysize.set("256")
            self.gen_sigalg_cb.configure(values=["SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA"])
            self.gen_sigalg.set("SHA256withECDSA")
        else:
            self.gen_keysize_cb.configure(values=["2048", "3072", "4096"])
            self.gen_keysize.set("2048")
            self.gen_sigalg_cb.configure(values=["SHA256withRSA", "SHA384withRSA", "SHA512withRSA"])
            self.gen_sigalg.set("SHA256withRSA")

    def _send_gen_to_info(self):
        p = self.gen_path.get().strip()
        if not p or not os.path.isfile(p):
            messagebox.showwarning("提示", "请先生成有效的 JKS 文件。")
            return
        self.info_path.set(p)
        self.info_storepass.set(self.gen_storepass.get())
        self.info_alias.set(self.gen_alias.get().strip())
        if not self.gen_same_pass.get() and self.gen_keypass.get():
            self.info_same_pass.set(False)
            self._toggle_info_same_pass()
            self.info_keypass.set(self.gen_keypass.get())
        else:
            self.info_same_pass.set(True)
            self._toggle_info_same_pass()
        self.notebook.select(self.tab_info_page)
        self._start_extract_info()

    def _send_gen_to_sign(self):
        p = self.gen_path.get().strip()
        if p:
            self.sign_ks_path.set(p)
        if self.gen_storepass.get():
            self.sign_storepass.set(self.gen_storepass.get())
        if self.gen_alias.get().strip():
            self.sign_alias.set(self.gen_alias.get().strip())
        if not self.gen_same_pass.get() and self.gen_keypass.get():
            self.sign_same_pass.set(False)
            self._toggle_sign_same_pass()
            self.sign_keypass.set(self.gen_keypass.get())
        else:
            self.sign_same_pass.set(True)
            self._toggle_sign_same_pass()
        self.notebook.select(self.tab_sign_page)

    def _start_generate_jks(self):
        keytool = self.tool_paths.get("keytool", "")
        if not keytool or not os.path.isfile(keytool):
            messagebox.showerror("缺少工具", "未找到 keytool，请在右上角“工具路径”中配置 JDK 路径。")
            return

        out_path = self.gen_path.get().strip()
        alias = self.gen_alias.get().strip()
        storepass = self.gen_storepass.get()
        confirm = self.gen_storepass_confirm.get()
        keypass = storepass if self.gen_same_pass.get() else self.gen_keypass.get()
        validity = self.gen_validity.get().strip()

        if not out_path:
            messagebox.showwarning("参数错误", "请指定 JKS 保存路径。")
            return
        if not alias:
            messagebox.showwarning("参数错误", "请填写密钥别名 (Alias)。")
            return
        if len(storepass) < 6:
            messagebox.showwarning("参数错误", "密钥库密码长度不能少于 6 位。")
            return
        if storepass != confirm:
            messagebox.showwarning("参数错误", "两次输入的密钥库密码不一致。")
            return
        if len(keypass) < 6:
            messagebox.showwarning("参数错误", "密钥密码长度不能少于 6 位。")
            return
        if not validity.isdigit() or int(validity) <= 0:
            messagebox.showwarning("参数错误", "有效期天数必须是正整数。")
            return

        overwrite_existing = False
        if os.path.exists(out_path):
            ans = messagebox.askyesnocancel(
                "文件已存在",
                f"文件已存在：\n{out_path}\n\n"
                "选择 [是]：删除旧文件并重新生成\n"
                "选择 [否]：保留原文件并向其中追加新别名\n"
                "选择 [取消]：放弃操作",
            )
            if ans is None:
                return
            overwrite_existing = bool(ans)

        dn_parts = []
        for k, var in [("CN", self.gen_cn), ("OU", self.gen_ou), ("O", self.gen_o), ("L", self.gen_l), ("ST", self.gen_st), ("C", self.gen_c)]:
            val = var.get().strip()
            if val:
                dn_parts.append(f"{k}={core.escape_dname_value(val)}")
        dname = ", ".join(dn_parts) if dn_parts else "CN=Android Release"

        cmd = [
            keytool,
            "-genkeypair",
            "-J-Duser.language=en",
            "-J-Duser.country=US",
            "-v",
            "-keystore",
            out_path,
            "-storetype",
            self.gen_storetype.get(),
            "-alias",
            alias,
            "-keyalg",
            self.gen_keyalg.get(),
            "-keysize",
            self.gen_keysize.get(),
            "-sigalg",
            self.gen_sigalg.get(),
            "-validity",
            validity,
            "-storepass",
            storepass,
            "-keypass",
            keypass,
            "-dname",
            dname,
        ]

        masked, skip_next = [], False
        for token in cmd:
            if skip_next:
                masked.append("******")
                skip_next = False
            else:
                masked.append(token)
                if token in ("-storepass", "-keypass"):
                    skip_next = True

        self._append_log(self.gen_log, f"[{datetime.now().strftime('%H:%M:%S')}] 开始生成密钥库...")
        self._append_log(self.gen_log, "命令: " + " ".join(f'"{x}"' if " " in x else x for x in masked))

        self.btn_generate.configure(state="disabled")
        self._set_busy(True, "正在生成 JKS...")

        def worker():
            try:
                parent_dir = os.path.dirname(out_path)
                if parent_dir:
                    os.makedirs(parent_dir, exist_ok=True)
                if overwrite_existing and os.path.exists(out_path):
                    os.remove(out_path)
                rc, out_b, err_b = core.run_process(cmd)
                out_s = core.decode_bytes(out_b)
                err_s = core.decode_bytes(err_b)

                def finish():
                    self.btn_generate.configure(state="normal")
                    self._set_busy(False, "生成完成" if rc == 0 else "生成失败")
                    if out_s.strip():
                        self._append_log(self.gen_log, out_s.strip())
                    if err_s.strip():
                        self._append_log(self.gen_log, err_s.strip())
                    if rc == 0:
                        self._remember_dir("jks", out_path)
                        self._append_log(self.gen_log, f"✔ 成功生成密钥库: {out_path}\n" + "-" * 60)
                        messagebox.showinfo("生成成功", f"密钥库已成功生成：\n{out_path}\n\n别名：{alias}")
                    else:
                        core.log_error(f"[生成JKS失败] 退出码={rc} | target={out_path}\n{err_s or out_s}")
                        self._append_log(self.gen_log, f"✘ 生成失败 (退出码 {rc})\n" + "-" * 60)
                        self._show_error("生成失败", f"keytool 执行失败（退出码 {rc}），请查看日志详情。")

                self.root.after(0, finish)
            except Exception as e:
                core.log_exception(f"[生成JKS异常] target={out_path}", e)
                err_msg = str(e)

                def on_err(msg=err_msg):
                    self.btn_generate.configure(state="normal")
                    self._set_busy(False, "生成异常")
                    self._append_log(self.gen_log, f"✘ 异常: {msg}")
                    self._show_error("执行异常", msg)

                self.root.after(0, on_err)

        threading.Thread(target=worker, daemon=True).start()

    # =========================================================================
    # Tab 2: 提取 JKS / APK / 鸿蒙信息 & APP 备案
    # =========================================================================
    def _build_extract_tab(self):
        top_card = ttk.LabelFrame(
            self.tab_info,
            text="选择或拖入文件（支持 .jks / .keystore / .p12 / .apk / .cer / .pem / 鸿蒙 .p7b / .hap / .app）",
            style="Card.TLabelframe",
        )
        top_card.pack(fill="x")
        top_card.columnconfigure(1, weight=1)

        self.info_path = tk.StringVar()
        self.info_storepass = tk.StringVar()
        self.info_alias = tk.StringVar()
        self.info_same_pass = tk.BooleanVar(value=True)
        self.info_keypass = tk.StringVar()
        self.info_show_pwd = tk.BooleanVar(value=False)

        # Row 0: 预设快选 + 切换条目
        ttk.Label(top_card, text="签名预设：", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=2)
        pr_row = ttk.Frame(top_card, style="Card.TFrame")
        pr_row.grid(row=0, column=1, columnspan=3, sticky="ew", pady=2)
        self.info_profile_cb = ttk.Combobox(pr_row, state="readonly", width=22)
        self.info_profile_cb.pack(side="left")
        self.info_profile_cb.bind("<<ComboboxSelected>>", lambda _e: self._on_profile_combo(self.info_profile_cb, "info"))
        self._profile_combos.append(self.info_profile_cb)
        ttk.Button(
            pr_row,
            text="保存预设",
            style="Small.TButton",
            command=lambda: self._prompt_save_profile(
                self.info_path.get().strip(),
                self.info_storepass.get(),
                self.info_alias.get().strip() or self._current_entry.get("alias", ""),
                self.info_same_pass.get(),
                self.info_keypass.get(),
            ),
        ).pack(side="left", padx=(6, 0))

        self.info_entry_selector = ttk.Combobox(pr_row, state="readonly", width=20)
        self.info_entry_selector.pack(side="right")
        self.info_entry_selector.bind("<<ComboboxSelected>>", self._on_select_extracted_entry)
        ttk.Label(pr_row, text="切换条目：", style="Card.TLabel").pack(side="right", padx=(10, 4))

        # Row 1: 目标文件
        ttk.Label(top_card, text="目标文件：", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=3)
        file_row = ttk.Frame(top_card, style="Card.TFrame")
        file_row.grid(row=1, column=1, columnspan=3, sticky="ew", pady=3)
        file_row.columnconfigure(0, weight=1)
        ttk.Entry(file_row, textvariable=self.info_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(file_row, text="选择文件...", width=10, command=self._browse_info_file).grid(row=0, column=1, padx=(6, 0))

        # Row 2: 密码 & 别名
        ttk.Label(top_card, text="密钥库密码：", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=3)
        self.info_pwd_entry = ttk.Entry(top_card, textvariable=self.info_storepass, show="*")
        self.info_pwd_entry.grid(row=2, column=1, sticky="ew", pady=3, padx=(0, 12))

        ttk.Label(top_card, text="别名 (可选)：", style="Card.TLabel").grid(row=2, column=2, sticky="w", pady=3)
        alias_row = ttk.Frame(top_card, style="Card.TFrame")
        alias_row.grid(row=2, column=3, sticky="ew", pady=3)
        ttk.Entry(alias_row, textvariable=self.info_alias, width=16).pack(side="left")
        ttk.Checkbutton(alias_row, text="显示密码", variable=self.info_show_pwd, command=self._toggle_info_pwd).pack(side="left", padx=(8, 0))

        # Row 3: 别名密码
        ttk.Label(top_card, text="别名密码：", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=3)
        kp_row = ttk.Frame(top_card, style="Card.TFrame")
        kp_row.grid(row=3, column=1, sticky="ew", pady=3, padx=(0, 12))
        kp_row.columnconfigure(0, weight=1)
        self.info_keypass_entry = ttk.Entry(kp_row, textvariable=self.info_keypass, show="*", state="disabled")
        self.info_keypass_entry.grid(row=0, column=0, sticky="ew")
        ttk.Checkbutton(kp_row, text="同密钥库密码", variable=self.info_same_pass, command=self._toggle_info_same_pass).grid(row=0, column=1, padx=(6, 0))

        ttk.Label(
            top_card,
            text="APK / 证书 / 鸿蒙无需密码；别名密码不同可取消勾选",
            style="CardMuted.TLabel",
        ).grid(row=3, column=2, columnspan=2, sticky="w", pady=3)

        # Row 4: 操作按钮栏
        btn_row = ttk.Frame(top_card, style="Card.TFrame")
        btn_row.grid(row=4, column=0, columnspan=4, sticky="ew", pady=(6, 2))

        self.btn_extract = ttk.Button(btn_row, text="▶ 提取签名信息", style="Primary.TButton", command=self._start_extract_info)
        self.btn_extract.pack(side="left")
        ttk.Button(btn_row, text="📋 复制备案信息", command=self._copy_beian_info).pack(side="left", padx=(8, 0))
        ttk.Button(btn_row, text="复制完整摘要", command=self._copy_all_info).pack(side="left", padx=(6, 0))
        ttk.Button(btn_row, text="导出 TXT", command=self._export_info_txt).pack(side="left", padx=(6, 0))
        ttk.Button(
            btn_row,
            text="Gradle 配置",
            command=lambda: self._open_gradle_dialog(
                self.info_path.get().strip(),
                self.info_storepass.get(),
                self.info_alias.get().strip() or self._current_entry.get("alias", ""),
                self.info_storepass.get() if self.info_same_pass.get() else self.info_keypass.get(),
            ),
        ).pack(side="left", padx=(6, 0))
        ttk.Button(btn_row, text="发送到签名页", command=self._send_info_to_sign).pack(side="left", padx=(6, 0))

        # 证书有效期预警条（动态变色）
        self.expiry_banner = tk.Label(
            self.tab_info,
            text="证书状态：等待提取...",
            bg=COLORS["card"],
            fg=COLORS["muted"],
            anchor="w",
            padx=12,
            pady=5,
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            font=("Microsoft YaHei UI", 9, "bold") if sys.platform == "win32" else ("Helvetica", 10, "bold"),
        )
        self.expiry_banner.pack(fill="x", pady=(6, 4))

        # APP 备案专用信息卡片
        beian_card = ttk.LabelFrame(
            self.tab_info,
            text="APP 备案专用信息（工信部 / 阿里云 / 腾讯云 / 华为云 · 安卓 & 鸿蒙一键复制）",
            style="Card.TLabelframe",
        )
        beian_card.pack(fill="x", pady=(2, 6))
        beian_card.columnconfigure(1, weight=1)

        self.info_fields = {}
        self._current_entry = {}

        # Row 0: 包名
        self.info_fields["package_name_disp"] = tk.StringVar()
        ttk.Label(beian_card, text="应用包名 (Package)：", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=2, padx=(0, 8))
        ttk.Entry(beian_card, textvariable=self.info_fields["package_name_disp"], state="readonly", font=self.mono_font).grid(row=0, column=1, sticky="ew", pady=2)
        b0 = ttk.Frame(beian_card, style="Card.TFrame")
        b0.grid(row=0, column=2, sticky="w", padx=(6, 0), pady=2)
        ttk.Button(b0, text="复制包名", style="Small.TButton", width=9, command=lambda: self._copy_text(self._current_entry.get("package_name", ""), "应用包名")).pack(side="left")

        # Row 1: 备案 MD5
        self.info_fields["md5_lower"] = tk.StringVar()
        ttk.Label(beian_card, text="签名 MD5 (无冒号)：", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=2, padx=(0, 8))
        ttk.Entry(beian_card, textvariable=self.info_fields["md5_lower"], state="readonly", font=self.mono_font).grid(row=1, column=1, sticky="ew", pady=2)
        b1 = ttk.Frame(beian_card, style="Card.TFrame")
        b1.grid(row=1, column=2, sticky="w", padx=(6, 0), pady=2)
        ttk.Button(b1, text="复制小写", style="Small.TButton", width=9, command=lambda: self._copy_text(self._current_entry.get("md5_lower", ""), "备案 MD5 (小写)")).pack(side="left")
        ttk.Button(b1, text="复制大写", style="Small.TButton", width=9, command=lambda: self._copy_text(self._current_entry.get("md5_upper", ""), "备案 MD5 (大写)")).pack(side="left", padx=(4, 0))

        # Row 2: 公钥十进制模数
        self.info_fields["pubkey_modulus_dec"] = tk.StringVar()
        ttk.Label(beian_card, text="公钥 · 模数(十进制)：", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=2, padx=(0, 8))
        ttk.Entry(beian_card, textvariable=self.info_fields["pubkey_modulus_dec"], state="readonly", font=self.mono_font).grid(row=2, column=1, sticky="ew", pady=2)
        b2 = ttk.Frame(beian_card, style="Card.TFrame")
        b2.grid(row=2, column=2, sticky="w", padx=(6, 0), pady=2)
        ttk.Button(b2, text="复制(安卓)", style="Small.TButton", width=9, command=lambda: self._copy_text(self._current_entry.get("pubkey_modulus_dec", ""), "备案公钥 (十进制模数)")).pack(side="left")
        ttk.Button(b2, text="查看全文", style="Small.TButton", width=9, command=lambda: self.info_detail_nb.select(self.info_sub_raw)).pack(side="left", padx=(4, 0))

        # Row 3: 公钥十六进制
        self.info_fields["pubkey_modulus_hex"] = tk.StringVar()
        ttk.Label(beian_card, text="公钥 · 十六进制：", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=2, padx=(0, 8))
        ttk.Entry(beian_card, textvariable=self.info_fields["pubkey_modulus_hex"], state="readonly", font=self.mono_font).grid(row=3, column=1, sticky="ew", pady=2)
        b3 = ttk.Frame(beian_card, style="Card.TFrame")
        b3.grid(row=3, column=2, sticky="w", padx=(6, 0), pady=2)
        ttk.Button(b3, text="复制 Hex", style="Small.TButton", width=9, command=lambda: self._copy_text(self._current_entry.get("pubkey_modulus_hex", ""), "备案公钥 (十六进制)")).pack(side="left")
        ttk.Button(b3, text="X.509 Hex", style="Small.TButton", width=9, command=lambda: self._copy_text(self._current_entry.get("pubkey_spki_hex", ""), "X.509 公钥 (SPKI Hex)")).pack(side="left", padx=(4, 0))

        # Row 4: PEM & SHA1/SHA256
        self.info_fields["pubkey_pem_preview"] = tk.StringVar()
        ttk.Label(beian_card, text="公钥 PEM / 指纹：", style="Card.TLabel").grid(row=4, column=0, sticky="w", pady=2, padx=(0, 8))
        ttk.Entry(beian_card, textvariable=self.info_fields["pubkey_pem_preview"], state="readonly", font=self.mono_font).grid(row=4, column=1, sticky="ew", pady=2)
        b4 = ttk.Frame(beian_card, style="Card.TFrame")
        b4.grid(row=4, column=2, sticky="w", padx=(6, 0), pady=2)
        ttk.Button(b4, text="复制 PEM", style="Small.TButton", width=9, command=lambda: self._copy_text(self._current_entry.get("pubkey_pem", ""), "PEM 格式公钥")).pack(side="left")
        ttk.Button(b4, text="SHA1无冒号", style="Small.TButton", width=9, command=lambda: self._copy_text(self._current_entry.get("sha1_plain", ""), "SHA1 指纹 (无冒号)")).pack(side="left", padx=(4, 0))

        # Row 5: 鸿蒙 Profile 专属信息（受限权限 / 分发类型）
        self.info_fields["harmony_extra"] = tk.StringVar()
        ttk.Label(beian_card, text="鸿蒙 Profile / ACL：", style="Card.TLabel").grid(row=5, column=0, sticky="w", pady=2, padx=(0, 8))
        ttk.Entry(beian_card, textvariable=self.info_fields["harmony_extra"], state="readonly", font=self.mono_font).grid(row=5, column=1, sticky="ew", pady=2)
        b5 = ttk.Frame(beian_card, style="Card.TFrame")
        b5.grid(row=5, column=2, sticky="w", padx=(6, 0), pady=2)
        ttk.Button(b5, text="SHA256冒号", style="Small.TButton", width=9, command=lambda: self._copy_text(self._current_entry.get("sha256_colon", ""), "鸿蒙 AGC SHA256")).pack(side="left")
        ttk.Button(b5, text="复制 ACL", style="Small.TButton", width=9, command=lambda: self._copy_text(self._current_entry.get("harmony_acls", ""), "鸿蒙受限权限 ACL")).pack(side="left", padx=(4, 0))

        # 底部子标签页
        self.info_detail_nb = ttk.Notebook(self.tab_info)
        self.info_detail_nb.pack(fill="both", expand=True)
        self.info_detail_nb.bind("<<NotebookTabChanged>>", lambda _e: self.root.after_idle(self.tab_info_page.update_layout))

        self.info_sub_detail = ttk.Frame(self.info_detail_nb, padding=8, style="Card.TFrame")
        self.info_sub_raw = ttk.Frame(self.info_detail_nb, padding=6, style="Card.TFrame")
        self.info_detail_nb.add(self.info_sub_detail, text="  完整指纹与证书详情  ")
        self.info_detail_nb.add(self.info_sub_raw, text="  备案公钥全文与原始输出  ")

        self.info_sub_detail.columnconfigure(1, weight=1)
        detail_defs = [
            ("alias", "别名 / 签名者"),
            ("entry_type", "条目类型 / 方案"),
            ("md5_colon", "MD5 (冒号分隔)"),
            ("sha1_colon", "SHA1 (冒号分隔)"),
            ("sha256_colon", "SHA256 (冒号分隔)"),
            ("owner", "所有者 (Owner)"),
            ("issuer", "签发者 (Issuer)"),
            ("validity", "有效期"),
            ("meta", "算法与序列号"),
        ]
        for row, (key, label) in enumerate(detail_defs):
            var = tk.StringVar()
            self.info_fields[key] = var
            ttk.Label(self.info_sub_detail, text=label + "：", style="Card.TLabel").grid(row=row, column=0, sticky="w", pady=2, padx=(0, 8))
            ent = ttk.Entry(
                self.info_sub_detail,
                textvariable=var,
                state="readonly",
                font=self.mono_font if key in ("md5_colon", "sha1_colon", "sha256_colon") else None,
            )
            ent.grid(row=row, column=1, sticky="ew", pady=2)
            ttk.Button(
                self.info_sub_detail,
                text="复制",
                style="Small.TButton",
                width=6,
                command=lambda k=key, lbl=label: self._copy_text(self.info_fields[k].get(), lbl),
            ).grid(row=row, column=2, padx=(6, 0), pady=2)

        self.info_raw = scrolledtext.ScrolledText(
            self.info_sub_raw,
            height=12,
            font=self.mono_font,
            bg=COLORS["log_bg"],
            fg=COLORS["log_fg"],
            relief="flat",
            state="disabled",
            wrap="word",
        )
        self.info_raw.pack(fill="both", expand=True)

    def _on_profile_combo(self, cb: ttk.Combobox, target: str):
        idx = cb.current()
        if idx > 0:
            self.apply_profile_by_index(target, idx - 1)

    def _toggle_info_pwd(self):
        ch = "" if self.info_show_pwd.get() else "*"
        self.info_pwd_entry.configure(show=ch)
        self.info_keypass_entry.configure(show=ch)

    def _toggle_info_same_pass(self):
        self.info_keypass_entry.configure(state="disabled" if self.info_same_pass.get() else "normal")

    def _browse_info_file(self):
        path = filedialog.askopenfilename(
            title="选择 JKS / APK / 证书 / 鸿蒙文件",
            initialdir=self._get_last_dir("jks"),
            filetypes=[
                ("所有支持文件", "*.jks *.keystore *.p12 *.pfx *.bks *.apk *.cer *.crt *.pem *.der *.p7b *.hap *.app"),
                ("Java KeyStore", "*.jks *.keystore *.p12 *.pfx"),
                ("Android APK", "*.apk"),
                ("鸿蒙签名与安装包", "*.p7b *.hap *.app *.cer"),
                ("证书文件", "*.cer *.crt *.pem *.der"),
                ("所有文件", "*.*"),
            ],
        )
        if path:
            ext = os.path.splitext(path)[1].lower()
            self._remember_dir("jks" if ext in KEYSTORE_EXTS else "apk", path)
            self.info_path.set(os.path.normpath(path))

    def _populate_info_fields(self, item: dict):
        self._current_entry = item
        pkg = item.get("package_name", "")
        if pkg:
            extra = []
            if item.get("app_label"):
                extra.append(item["app_label"])
            if item.get("version_name"):
                vc = f" ({item['version_code']})" if item.get("version_code") else ""
                extra.append(f"v{item['version_name']}{vc}")
            self.info_fields["package_name_disp"].set(f"{pkg}   [{' | '.join(extra)}]" if extra else pkg)
        else:
            self.info_fields["package_name_disp"].set("（从 APK / 鸿蒙 .p7b / .hap 提取时自动显示；JKS 本身不含包名）")

        self.info_fields["md5_lower"].set(item.get("md5_lower", ""))
        mod_dec = item.get("pubkey_modulus_dec", "")
        self.info_fields["pubkey_modulus_dec"].set(
            mod_dec if mod_dec else ("（EC 密钥无十进制模数，请使用十六进制或 PEM 公钥）" if item.get("pubkey_modulus_hex") else "")
        )
        self.info_fields["pubkey_modulus_hex"].set(item.get("pubkey_modulus_hex", ""))
        pem = item.get("pubkey_pem", "")
        self.info_fields["pubkey_pem_preview"].set(" ".join(ln.strip() for ln in pem.splitlines() if ln.strip()) if pem else "")

        hm_parts = []
        if item.get("harmony_profile_type"):
            hm_parts.append(f"类型: {item['harmony_profile_type']}")
        if item.get("harmony_dist_type"):
            hm_parts.append(f"分发: {item['harmony_dist_type']}")
        if item.get("harmony_app_id"):
            hm_parts.append(f"AppID: {item['harmony_app_id']}")
        if item.get("harmony_acls"):
            hm_parts.append(f"ACL: {item['harmony_acls']}")
        self.info_fields["harmony_extra"].set(" | ".join(hm_parts) if hm_parts else "（解析鸿蒙 .p7b / .hap / .app 时自动显示）")

        self.info_fields["alias"].set(item.get("alias", ""))
        self.info_fields["entry_type"].set(item.get("entry_type", ""))
        self.info_fields["md5_colon"].set(item.get("md5_colon", ""))
        self.info_fields["sha1_colon"].set(item.get("sha1_colon", ""))
        self.info_fields["sha256_colon"].set(item.get("sha256_colon", ""))
        self.info_fields["owner"].set(item.get("owner", ""))
        self.info_fields["issuer"].set(item.get("issuer", ""))
        vf, vu = item.get("valid_from", ""), item.get("valid_until", "")
        self.info_fields["validity"].set(f"{vf}  至  {vu}" if (vf or vu) else "")

        # 有效期预警徽标
        self._refresh_expiry_banner(item)

        meta_parts = []
        for lbl, key in [("签名算法", "sig_alg"), ("公钥", "public_key"), ("序列号", "serial"), ("创建日期", "creation_date")]:
            if item.get(key):
                meta_parts.append(f"{lbl}: {item[key]}")
        self.info_fields["meta"].set(" | ".join(meta_parts))
        self._render_raw_with_pubkeys(item, self._last_extract_raw)

    def _refresh_expiry_banner(self, item: dict):
        lvl, msg = core.compute_cert_expiry_status(item.get("valid_until", ""), item.get("valid_until_ts"))
        if lvl == "expired":
            self.expiry_banner.config(text=f"证书有效期预警：{msg}", bg=COLORS["danger_bg"], fg=COLORS["danger"], highlightbackground=COLORS["border"])
        elif lvl == "warning":
            self.expiry_banner.config(text=f"证书有效期预警：{msg}", bg=COLORS["warning_bg"], fg=COLORS["warning"], highlightbackground=COLORS["border"])
        elif lvl == "ok":
            self.expiry_banner.config(text=f"证书有效期状态：{msg}", bg=COLORS["success_bg"], fg=COLORS["success"], highlightbackground=COLORS["border"])
        else:
            self.expiry_banner.config(text="证书有效期状态：未包含有效期信息", bg=COLORS["card"], fg=COLORS["muted"], highlightbackground=COLORS["border"])

    def _render_raw_with_pubkeys(self, item: dict, raw_base: str):
        blocks = ["=== APP 备案公钥与特征信息全文 ==="]
        if item.get("package_name"):
            blocks.append(f"应用包名 (Package / BundleName): {item['package_name']}")
        if item.get("md5_lower"):
            blocks.append(f"备案签名 MD5 (小写): {item['md5_lower']}")
            blocks.append(f"备案签名 MD5 (大写): {item.get('md5_upper', '')}")
        if item.get("sha1_plain"):
            blocks.append(f"证书 SHA1 指纹 (无冒号): {item['sha1_plain']}")
        if item.get("sha256_colon"):
            blocks.append(f"证书 SHA256 (冒号·鸿蒙AGC): {item['sha256_colon']}")
        if item.get("harmony_profile_type") or item.get("harmony_acls"):
            blocks.append(f"鸿蒙 Profile: type={item.get('harmony_profile_type', '')}, dist={item.get('harmony_dist_type', '')}, ACL=[{item.get('harmony_acls', '')}]")
        if item.get("pubkey_modulus_dec"):
            blocks.append(f"\n[公钥模数 Modulus · 十进制 (安卓 APP 备案标准，共 {len(item['pubkey_modulus_dec'])} 位)]\n{item['pubkey_modulus_dec']}")
        if item.get("pubkey_modulus_hex"):
            blocks.append(f"\n[公钥 · 十六进制 (模数 Hex / EC 公钥点)]\n{item['pubkey_modulus_hex']}")
        if item.get("pubkey_spki_hex"):
            blocks.append(f"\n[公钥 · X.509 SubjectPublicKeyInfo Hex]\n{item['pubkey_spki_hex']}")
        if item.get("pubkey_pem"):
            blocks.append(f"\n[公钥 · PEM 格式]\n{item['pubkey_pem']}")
        if raw_base:
            blocks.append("\n" + "=" * 60 + "\n=== 原始命令 / 解析输出 ===\n" + raw_base)
        self._clear_log(self.info_raw)
        self._append_log(self.info_raw, "\n".join(blocks))

    def _on_select_extracted_entry(self, _event=None):
        idx = self.info_entry_selector.current()
        if 0 <= idx < len(self.extracted_entries):
            self._populate_info_fields(self.extracted_entries[idx])

    def _format_beian_text(self) -> str:
        if not self.extracted_entries:
            return ""
        item = self.extracted_entries[max(0, self.info_entry_selector.current())]
        lines = ["=== APP 备案特征信息 ==="]
        if item.get("package_name"):
            lines.append(f"应用包名 (Package / BundleName): {item['package_name']}")
        lines.append(f"签名 MD5 (32位小写无冒号): {item.get('md5_lower', '')}")
        lines.append(f"签名 MD5 (32位大写无冒号): {item.get('md5_upper', '')}")
        lines.append(f"证书 SHA1 指纹 (无冒号): {item.get('sha1_plain', '')}")
        lines.append(f"证书 SHA256 (冒号·鸿蒙AGC): {item.get('sha256_colon', '')}")
        if item.get("pubkey_modulus_dec"):
            lines.append(f"公钥 - 模数 (十进制·安卓推荐): {item['pubkey_modulus_dec']}")
        if item.get("pubkey_modulus_hex"):
            lines.append(f"公钥 - 十六进制 (模数/EC公钥): {item['pubkey_modulus_hex']}")
        if item.get("pubkey_spki_hex"):
            lines.append(f"公钥 - X.509 Hex (SPKI): {item['pubkey_spki_hex']}")
        if item.get("pubkey_pem"):
            lines.append(f"公钥 - PEM 格式:\n{item['pubkey_pem']}")
        return "\n".join(lines)

    def _copy_beian_info(self):
        txt = self._format_beian_text()
        if not txt:
            messagebox.showinfo("提示", "暂无可复制的备案信息，请先提取签名信息。")
            return
        self._copy_text(txt, "APP 备案信息")

    def _format_summary_text(self) -> str:
        if not self.extracted_entries:
            return ""
        item = self.extracted_entries[max(0, self.info_entry_selector.current())]
        lines = [
            f"文件: {self.info_path.get().strip()}",
            f"别名/签名者: {item.get('alias', '')}",
            f"类型: {item.get('entry_type', '')}",
        ]
        if item.get("package_name"):
            lines.append(f"应用包名: {item['package_name']}")
        if item.get("harmony_acls"):
            lines.append(f"鸿蒙受限权限 (ACL): {item['harmony_acls']}")
        lines.extend(
            [
                f"MD5 (冒号): {item.get('md5_colon', '')}",
                f"MD5 (去冒号小写): {item.get('md5_lower', '')}",
                f"SHA1 (冒号): {item.get('sha1_colon', '')}",
                f"SHA256 (冒号): {item.get('sha256_colon', '')}",
                f"所有者: {item.get('owner', '')}",
                f"签发者: {item.get('issuer', '')}",
                f"有效期: {item.get('valid_from', '')} -> {item.get('valid_until', '')}",
                f"签名算法: {item.get('sig_alg', '')}",
                f"公钥类型: {item.get('public_key', '')}",
                f"序列号: {item.get('serial', '')}",
                "",
                self._format_beian_text(),
            ]
        )
        return "\n".join(lines)

    def _copy_all_info(self):
        txt = self._format_summary_text()
        if not txt:
            messagebox.showinfo("提示", "暂无可复制的提取结果。")
            return
        self._copy_text(txt, "完整签名与备案摘要")

    def _export_info_txt(self):
        txt = self._format_summary_text()
        if not txt:
            messagebox.showinfo("提示", "暂无可导出的提取结果。")
            return
        base = os.path.splitext(os.path.basename(self.info_path.get().strip() or "signature"))[0]
        save_path = filedialog.asksaveasfilename(
            title="导出签名与备案信息",
            initialdir=self._get_last_dir("export"),
            defaultextension=".txt",
            initialfile=f"{base}_signature_beian_info.txt",
            filetypes=[("文本文件 (*.txt)", "*.txt"), ("所有文件", "*.*")],
        )
        if not save_path:
            return
        self._remember_dir("export", save_path)
        with open(save_path, "w", encoding="utf-8") as f:
            f.write("=== 签名与 APP 备案信息摘要 ===\n" + txt + "\n\n")
            if self._last_extract_raw.strip():
                f.write("=== 原始命令输出 ===\n" + self._last_extract_raw.strip() + "\n")
        self.status_var.set(f"已导出到: {save_path}")
        messagebox.showinfo("导出成功", f"签名与备案信息已保存到：\n{save_path}")

    def _send_info_to_sign(self):
        p = self.info_path.get().strip()
        if not p:
            return
        ext = os.path.splitext(p)[1].lower()
        if ext in PACKAGE_EXTS:
            self.sign_input_path.set(p)
            self._auto_fill_sign_output()
        elif ext in KEYSTORE_EXTS:
            self.sign_ks_path.set(p)
            if self.info_storepass.get():
                self.sign_storepass.set(self.info_storepass.get())
            if not self.info_same_pass.get() and self.info_keypass.get():
                self.sign_same_pass.set(False)
                self._toggle_sign_same_pass()
                self.sign_keypass.set(self.info_keypass.get())
            else:
                self.sign_same_pass.set(True)
                self._toggle_sign_same_pass()
            idx = self.info_entry_selector.current()
            if 0 <= idx < len(self.extracted_entries):
                alias = self.extracted_entries[idx].get("alias", "")
                if alias and not alias.startswith(("APK ", "HAP ", "HarmonyOS ", "P7B ")):
                    self.sign_alias.set(alias)
        self.notebook.select(self.tab_sign_page)

    def _start_extract_info(self):
        path = self.info_path.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showwarning("提示", "请选择有效的文件。")
            return
        storepass = self.info_storepass.get()
        alias_filter = self.info_alias.get().strip()

        self.btn_extract.configure(state="disabled")
        self._set_busy(True, "正在提取签名与备案信息...")
        self._clear_log(self.info_raw)

        def worker():
            try:
                entries, full_raw = core.extract_target_signatures(path, self.tool_paths, storepass, alias_filter)

                def finish():
                    self.btn_extract.configure(state="normal")
                    self._set_busy(False, f"提取成功，共 {len(entries)} 个证书条目（含 APP 备案信息）。")
                    self._last_extract_raw = full_raw
                    self.extracted_entries = entries
                    labels = [f"{i + 1}. {e.get('alias', '未命名')}" for i, e in enumerate(entries)]
                    self.info_entry_selector.configure(values=labels)
                    if labels:
                        self.info_entry_selector.current(0)
                        self._populate_info_fields(entries[0])
                    self.tab_info_page.update_layout()

                self.root.after(0, finish)
            except Exception as e:
                core.log_exception(f"[提取信息失败] target={path}", e)
                err_msg = str(e)

                def on_err(msg=err_msg):
                    self.btn_extract.configure(state="normal")
                    self._set_busy(False, "提取失败")
                    self._append_log(self.info_raw, f"✘ 错误: {msg}")
                    self._show_error("提取失败", msg)

                self.root.after(0, on_err)

        threading.Thread(target=worker, daemon=True).start()

    # =========================================================================
    # Tab 3: APK / JAR 签名与校验（含批量签名、16KB对齐、加固重签、认领空包）
    # =========================================================================
    def _build_sign_tab(self):
        # 顶部预设快选条
        preset_bar = ttk.LabelFrame(self.tab_sign, text="多项目签名预设（选择预设一键填充下方密钥配置）", style="Card.TLabelframe")
        preset_bar.pack(fill="x", pady=(0, 8))

        self.sign_profile_cb = ttk.Combobox(preset_bar, state="readonly", width=28)
        self.sign_profile_cb.pack(side="left")
        self.sign_profile_cb.bind("<<ComboboxSelected>>", lambda _e: self._on_profile_combo(self.sign_profile_cb, "sign"))
        self._profile_combos.append(self.sign_profile_cb)

        ttk.Button(
            preset_bar,
            text="★ 保存当前为预设",
            style="Small.TButton",
            command=lambda: self._prompt_save_profile(
                self.sign_ks_path.get().strip(),
                self.sign_storepass.get(),
                self.sign_alias.get().strip(),
                self.sign_same_pass.get(),
                self.sign_keypass.get(),
            ),
        ).pack(side="left", padx=(8, 0))
        ttk.Button(preset_bar, text="管理预设...", style="Small.TButton", command=self._open_profiles).pack(side="left", padx=(6, 0))
        ttk.Button(
            preset_bar,
            text="Gradle 签名配置",
            style="Small.TButton",
            command=lambda: self._open_gradle_dialog(
                self.sign_ks_path.get().strip(),
                self.sign_storepass.get(),
                self.sign_alias.get().strip(),
                self.sign_storepass.get() if self.sign_same_pass.get() else self.sign_keypass.get(),
            ),
        ).pack(side="left", padx=(6, 0))
        ttk.Button(
            preset_bar,
            text="🏷 一键认领空包签名",
            style="Small.TButton",
            command=self._start_claim_blank_apk,
        ).pack(side="right")

        top = ttk.Frame(self.tab_sign)
        top.pack(fill="x")
        top.columnconfigure(0, weight=3)
        top.columnconfigure(1, weight=2)

        # 左卡片：密钥库 + 单文件/批量模式
        left_card = ttk.LabelFrame(top, text="密钥库与待签名文件（支持直接拖入单个或多个 APK / JKS）", style="Card.TLabelframe")
        left_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        left_card.columnconfigure(1, weight=1)

        self.sign_input_path = tk.StringVar()
        self.sign_output_path = tk.StringVar()
        self.sign_ks_path = tk.StringVar()
        self.sign_storepass = tk.StringVar()
        self.sign_alias = tk.StringVar()
        self.sign_same_pass = tk.BooleanVar(value=True)
        self.sign_keypass = tk.StringVar()
        self.sign_show_pwd = tk.BooleanVar(value=False)
        self.batch_apk_files = []
        self.batch_out_dir = tk.StringVar()

        r = 0
        ttk.Label(left_card, text="JKS 密钥库：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=3)
        ks_row = ttk.Frame(left_card, style="Card.TFrame")
        ks_row.grid(row=r, column=1, sticky="ew", pady=3)
        ks_row.columnconfigure(0, weight=1)
        ttk.Entry(ks_row, textvariable=self.sign_ks_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(ks_row, text="选择...", width=8, command=self._browse_sign_ks).grid(row=0, column=1, padx=(6, 0))

        r += 1
        ttk.Label(left_card, text="密钥库密码：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=3)
        sp_row = ttk.Frame(left_card, style="Card.TFrame")
        sp_row.grid(row=r, column=1, sticky="ew", pady=3)
        sp_row.columnconfigure(0, weight=1)
        self.sign_sp_entry = ttk.Entry(sp_row, textvariable=self.sign_storepass, show="*")
        self.sign_sp_entry.grid(row=0, column=0, sticky="ew")
        ttk.Checkbutton(sp_row, text="显示密码", variable=self.sign_show_pwd, command=self._toggle_sign_show_pwd).grid(row=0, column=1, padx=(6, 0))

        r += 1
        ttk.Label(left_card, text="密钥别名：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=3)
        al_row = ttk.Frame(left_card, style="Card.TFrame")
        al_row.grid(row=r, column=1, sticky="ew", pady=3)
        al_row.columnconfigure(0, weight=1)
        self.sign_alias_cb = ttk.Combobox(al_row, textvariable=self.sign_alias)
        self.sign_alias_cb.grid(row=0, column=0, sticky="ew")
        ttk.Button(al_row, text="自动读取别名", width=12, command=self._load_sign_aliases).grid(row=0, column=1, padx=(6, 0))

        r += 1
        ttk.Label(left_card, text="密钥密码：", style="Card.TLabel").grid(row=r, column=0, sticky="w", pady=3)
        kp_row = ttk.Frame(left_card, style="Card.TFrame")
        kp_row.grid(row=r, column=1, sticky="ew", pady=3)
        kp_row.columnconfigure(0, weight=1)
        self.sign_kp_entry = ttk.Entry(kp_row, textvariable=self.sign_keypass, show="*", state="disabled")
        self.sign_kp_entry.grid(row=0, column=0, sticky="ew")
        ttk.Checkbutton(kp_row, text="同密钥库密码", variable=self.sign_same_pass, command=self._toggle_sign_same_pass).grid(row=0, column=1, padx=(6, 0))

        # 单文件 / 批量模式子标签页
        r += 1
        self.sign_mode_nb = ttk.Notebook(left_card)
        self.sign_mode_nb.grid(row=r, column=0, columnspan=2, sticky="ew", pady=(8, 0))

        self.sign_single_tab = ttk.Frame(self.sign_mode_nb, padding=8, style="Card.TFrame")
        self.sign_batch_tab = ttk.Frame(self.sign_mode_nb, padding=8, style="Card.TFrame")
        self.sign_mode_nb.add(self.sign_single_tab, text="  单文件签名  ")
        self.sign_mode_nb.add(self.sign_batch_tab, text="  批量 APK 签名  ")

        # 单文件子页
        self.sign_single_tab.columnconfigure(1, weight=1)
        ttk.Label(self.sign_single_tab, text="待签名文件：", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=4)
        in_row = ttk.Frame(self.sign_single_tab, style="Card.TFrame")
        in_row.grid(row=0, column=1, sticky="ew", pady=4)
        in_row.columnconfigure(0, weight=1)
        ttk.Entry(in_row, textvariable=self.sign_input_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(in_row, text="选择...", width=8, command=self._browse_sign_input).grid(row=0, column=1, padx=(6, 0))

        ttk.Label(self.sign_single_tab, text="输出路径：", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        out_row = ttk.Frame(self.sign_single_tab, style="Card.TFrame")
        out_row.grid(row=1, column=1, sticky="ew", pady=4)
        out_row.columnconfigure(0, weight=1)
        ttk.Entry(out_row, textvariable=self.sign_output_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(out_row, text="另存为...", width=8, command=self._browse_sign_output).grid(row=0, column=1, padx=(6, 0))

        # 批量子页
        self.sign_batch_tab.columnconfigure(0, weight=1)
        b_btn_row = ttk.Frame(self.sign_batch_tab, style="Card.TFrame")
        b_btn_row.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        ttk.Button(b_btn_row, text="+ 添加 APK...", style="Small.TButton", command=self._batch_add_files).pack(side="left")
        ttk.Button(b_btn_row, text="+ 添加文件夹...", style="Small.TButton", command=self._batch_add_folder).pack(side="left", padx=(6, 0))
        ttk.Button(b_btn_row, text="移除选中", style="Small.TButton", command=self._batch_remove_selected).pack(side="left", padx=(6, 0))
        ttk.Button(b_btn_row, text="清空", style="Small.TButton", command=self._batch_clear).pack(side="right")

        self.batch_listbox = tk.Listbox(self.sign_batch_tab, height=4, selectmode="extended", font=self.mono_font)
        self.batch_listbox.grid(row=1, column=0, sticky="ew", pady=2)

        bo_row = ttk.Frame(self.sign_batch_tab, style="Card.TFrame")
        bo_row.grid(row=2, column=0, sticky="ew", pady=(4, 0))
        bo_row.columnconfigure(1, weight=1)
        ttk.Label(bo_row, text="输出目录(留空同目录)：", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(bo_row, textvariable=self.batch_out_dir).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(bo_row, text="选择...", style="Small.TButton", command=self._batch_browse_out_dir).grid(row=0, column=2)

        # 右卡片：签名引擎与高级实战选项
        right_card = ttk.LabelFrame(top, text="签名引擎与实战选项", style="Card.TLabelframe")
        right_card.grid(row=0, column=1, sticky="nsew", padx=(6, 0))

        self.sign_engine = tk.StringVar(value="apksigner")
        self.sign_zipalign = tk.BooleanVar(value=True)
        self.sign_align_page = tk.StringVar(value="16KB")
        self.sign_strip_meta = tk.BooleanVar(value=False)
        self.sign_min_sdk = tk.StringVar(value="")
        self.sign_v1 = tk.BooleanVar(value=True)
        self.sign_v2 = tk.BooleanVar(value=True)
        self.sign_v3 = tk.BooleanVar(value=True)
        self.sign_v4 = tk.BooleanVar(value=False)
        self.sign_jar_digest = tk.StringVar(value="SHA-256")
        self.sign_jar_sigalg = tk.StringVar(value="SHA256withRSA")

        ttk.Radiobutton(right_card, text="apksigner（APK 推荐，支持 V1/V2/V3/V4）", variable=self.sign_engine, value="apksigner", command=self._toggle_sign_engine_ui).pack(anchor="w", pady=(2, 3))
        ttk.Radiobutton(right_card, text="jarsigner（JAR / AAB / 传统 V1 签名）", variable=self.sign_engine, value="jarsigner", command=self._toggle_sign_engine_ui).pack(anchor="w", pady=(0, 6))
        ttk.Separator(right_card, orient="horizontal").pack(fill="x", pady=4)

        self.apksigner_opts_frame = ttk.Frame(right_card, style="Card.TFrame")
        self.apksigner_opts_frame.pack(fill="x", pady=2)

        za_row = ttk.Frame(self.apksigner_opts_frame, style="Card.TFrame")
        za_row.pack(fill="x", pady=2)
        ttk.Checkbutton(za_row, text="zipalign 对齐：", variable=self.sign_zipalign).pack(side="left")
        ttk.Combobox(za_row, textvariable=self.sign_align_page, values=["16KB", "4KB"], state="readonly", width=6).pack(side="left", padx=(4, 4))
        ttk.Label(za_row, text="(Android 15+ 推荐)", style="CardMuted.TLabel").pack(side="left")

        v_row = ttk.Frame(self.apksigner_opts_frame, style="Card.TFrame")
        v_row.pack(anchor="w", pady=3)
        ttk.Label(v_row, text="签名方案：", style="Card.TLabel").pack(side="left")
        ttk.Checkbutton(v_row, text="V1", variable=self.sign_v1).pack(side="left", padx=4)
        ttk.Checkbutton(v_row, text="V2", variable=self.sign_v2).pack(side="left", padx=4)
        ttk.Checkbutton(v_row, text="V3", variable=self.sign_v3).pack(side="left", padx=4)
        ttk.Checkbutton(v_row, text="V4", variable=self.sign_v4).pack(side="left", padx=4)

        ttk.Checkbutton(
            self.apksigner_opts_frame,
            text="重签前清理旧 META-INF（加固包/重签/认领空包推荐）",
            variable=self.sign_strip_meta,
        ).pack(anchor="w", pady=2)

        sdk_row = ttk.Frame(self.apksigner_opts_frame, style="Card.TFrame")
        sdk_row.pack(anchor="w", pady=3)
        ttk.Label(sdk_row, text="--min-sdk-version：", style="Card.TLabel").pack(side="left")
        ttk.Entry(sdk_row, textvariable=self.sign_min_sdk, width=6).pack(side="left", padx=4)
        ttk.Label(sdk_row, text="留空自动（加固可填 24）", style="CardMuted.TLabel").pack(side="left")

        self.jarsigner_opts_frame = ttk.Frame(right_card, style="Card.TFrame")
        ttk.Label(self.jarsigner_opts_frame, text="摘要算法：", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=3)
        ttk.Combobox(self.jarsigner_opts_frame, textvariable=self.sign_jar_digest, values=["SHA-256", "SHA-384", "SHA-512", "SHA1"], state="readonly", width=16).grid(row=0, column=1, sticky="w", padx=6, pady=3)
        ttk.Label(self.jarsigner_opts_frame, text="签名算法：", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Combobox(self.jarsigner_opts_frame, textvariable=self.sign_jar_sigalg, values=["SHA256withRSA", "SHA384withRSA", "SHA512withRSA", "SHA1withRSA", "SHA256withECDSA"], state="readonly", width=16).grid(row=1, column=1, sticky="w", padx=6, pady=3)

        ttk.Label(
            right_card,
            text="说明：签名后自动执行 apksigner verify 与 zipalign -c 双重校验。",
            style="CardMuted.TLabel",
            wraplength=310,
            justify="left",
        ).pack(anchor="w", pady=(8, 0))

        # ADB 真机联动（签完即装 + 提取设备 APK）
        adb_card = ttk.LabelFrame(self.tab_sign, text="ADB 真机联动（签完即装 & 从设备提取 APK）", style="Card.TLabelframe")
        adb_card.pack(fill="x", pady=(8, 0))

        self.sign_auto_install = tk.BooleanVar(value=False)
        self.sign_install_downgrade = tk.BooleanVar(value=False)
        self.adb_device_var = tk.StringVar(value="（点击右侧“刷新设备”检测已连接真机/模拟器）")

        adb_r1 = ttk.Frame(adb_card, style="Card.TFrame")
        adb_r1.pack(fill="x", pady=(0, 4))
        ttk.Checkbutton(
            adb_r1,
            text="签名后自动安装 (adb install -r)",
            variable=self.sign_auto_install,
        ).pack(side="left")
        ttk.Checkbutton(
            adb_r1,
            text="允许降级 (-d)",
            variable=self.sign_install_downgrade,
        ).pack(side="left", padx=(10, 0))
        self.btn_adb_install = ttk.Button(
            adb_r1,
            text="📲 立即安装输出 APK",
            style="Small.TButton",
            command=self._start_adb_install_now,
        )
        self.btn_adb_install.pack(side="right")
        ttk.Button(
            adb_r1,
            text="📥 从设备提取 APK",
            style="Small.TButton",
            command=self._open_adb_pull_dialog,
        ).pack(side="right", padx=(0, 6))

        adb_r2 = ttk.Frame(adb_card, style="Card.TFrame")
        adb_r2.pack(fill="x")
        adb_r2.columnconfigure(1, weight=1)
        ttk.Label(adb_r2, text="目标设备：", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        self.adb_device_cb = ttk.Combobox(adb_r2, textvariable=self.adb_device_var, state="readonly")
        self.adb_device_cb.grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(
            adb_r2,
            text="🔄 刷新设备",
            style="Small.TButton",
            command=lambda: self._refresh_adb_devices(silent=False),
        ).grid(row=0, column=2)

        action_bar = ttk.Frame(self.tab_sign)
        action_bar.pack(fill="x", pady=8)

        self.btn_sign = ttk.Button(action_bar, text="▶ 开始签名", style="Primary.TButton", command=self._start_signing)
        self.btn_sign.pack(side="left")
        self.btn_verify = ttk.Button(action_bar, text="✔ 校验签名与对齐", command=self._start_verify)
        self.btn_verify.pack(side="left", padx=(8, 0))
        ttk.Button(action_bar, text="打开输出目录", command=self._open_sign_output_dir).pack(side="left", padx=(8, 0))
        ttk.Button(action_bar, text="清空日志", command=lambda: self._clear_log(self.sign_log)).pack(side="right")

        log_card = ttk.LabelFrame(self.tab_sign, text="签名与校验日志", style="Card.TLabelframe")
        log_card.pack(fill="both", expand=True)
        self.sign_log = scrolledtext.ScrolledText(
            log_card,
            height=12,
            font=self.mono_font,
            bg=COLORS["log_bg"],
            fg=COLORS["log_fg"],
            relief="flat",
            state="disabled",
            wrap="word",
        )
        self.sign_log.pack(fill="both", expand=True)

    def _toggle_sign_same_pass(self):
        self.sign_kp_entry.configure(state="disabled" if self.sign_same_pass.get() else "normal")

    def _toggle_sign_show_pwd(self):
        ch = "" if self.sign_show_pwd.get() else "*"
        self.sign_sp_entry.configure(show=ch)
        self.sign_kp_entry.configure(show=ch)

    def _toggle_sign_engine_ui(self):
        if self.sign_engine.get() == "apksigner":
            self.jarsigner_opts_frame.pack_forget()
            self.apksigner_opts_frame.pack(fill="x", pady=2)
        else:
            self.apksigner_opts_frame.pack_forget()
            self.jarsigner_opts_frame.pack(fill="x", pady=2)

    def _auto_fill_sign_output(self):
        inp = self.sign_input_path.get().strip()
        if not inp:
            return
        stem, ext = os.path.splitext(inp)
        self.sign_output_path.set(f"{stem}_signed{ext}")
        if ext.lower() in (".jar", ".aab"):
            self.sign_engine.set("jarsigner")
            self._toggle_sign_engine_ui()
        elif ext.lower() == ".apk":
            self.sign_engine.set("apksigner")
            self._toggle_sign_engine_ui()

    def _browse_sign_input(self):
        path = filedialog.askopenfilename(
            title="选择待签名的 APK / JAR / AAB 文件",
            initialdir=self._get_last_dir("apk"),
            filetypes=[("Android APK (*.apk)", "*.apk"), ("JAR / AAB (*.jar *.aab)", "*.jar *.aab"), ("所有文件", "*.*")],
        )
        if path:
            self._remember_dir("apk", path)
            self.sign_input_path.set(os.path.normpath(path))
            self._auto_fill_sign_output()

    def _browse_sign_output(self):
        inp = self.sign_input_path.get().strip()
        ext = os.path.splitext(inp)[1] if inp else ".apk"
        path = filedialog.asksaveasfilename(
            title="选择签名后输出路径",
            initialdir=self._get_last_dir("output"),
            defaultextension=ext,
            initialfile=os.path.basename(self.sign_output_path.get() or f"app_signed{ext}"),
            filetypes=[("APK 文件 (*.apk)", "*.apk"), ("JAR / AAB", "*.jar *.aab"), ("所有文件", "*.*")],
        )
        if path:
            self._remember_dir("output", path)
            self.sign_output_path.set(os.path.normpath(path))

    def _browse_sign_ks(self):
        path = filedialog.askopenfilename(
            title="选择 JKS / Keystore 文件",
            initialdir=self._get_last_dir("jks"),
            filetypes=[("Keystore 文件", "*.jks *.keystore *.p12 *.pfx *.bks"), ("所有文件", "*.*")],
        )
        if path:
            self._remember_dir("jks", path)
            self.sign_ks_path.set(os.path.normpath(path))

    def _refresh_batch_listbox(self):
        self.batch_listbox.delete(0, "end")
        for fp in self.batch_apk_files:
            self.batch_listbox.insert("end", fp)

    def _batch_add_files(self):
        paths = filedialog.askopenfilenames(
            title="批量选择 APK 文件",
            initialdir=self._get_last_dir("apk"),
            filetypes=[("Android APK (*.apk)", "*.apk"), ("所有文件", "*.*")],
        )
        if paths:
            self._remember_dir("apk", paths[0])
            for p in paths:
                np = os.path.normpath(p)
                if np not in self.batch_apk_files:
                    self.batch_apk_files.append(np)
            self._refresh_batch_listbox()

    def _batch_add_folder(self):
        folder = filedialog.askdirectory(title="选择包含 APK 的文件夹", initialdir=self._get_last_dir("apk"))
        if not folder:
            return
        self._remember_dir("apk", folder)
        added = 0
        for fn in sorted(os.listdir(folder)):
            if fn.lower().endswith(".apk"):
                full = os.path.normpath(os.path.join(folder, fn))
                if full not in self.batch_apk_files:
                    self.batch_apk_files.append(full)
                    added += 1
        self._refresh_batch_listbox()
        self.status_var.set(f"已从目录添加 {added} 个 APK 文件。")

    def _batch_remove_selected(self):
        sel = list(self.batch_listbox.curselection())
        for idx in reversed(sel):
            if 0 <= idx < len(self.batch_apk_files):
                self.batch_apk_files.pop(idx)
        self._refresh_batch_listbox()

    def _batch_clear(self):
        self.batch_apk_files.clear()
        self._refresh_batch_listbox()

    def _batch_browse_out_dir(self):
        folder = filedialog.askdirectory(title="选择批量签名输出目录", initialdir=self._get_last_dir("output"))
        if folder:
            self._remember_dir("output", folder)
            self.batch_out_dir.set(os.path.normpath(folder))

    def _start_claim_blank_apk(self):
        """应用商店认领空包一键重签（自动选择空包 -> 清理旧签名 -> 16KB对齐 -> V1/V2/V3签名校验）。"""
        ks = self.sign_ks_path.get().strip()
        sp = self.sign_storepass.get()
        alias = self.sign_alias.get().strip()
        if not (ks and os.path.isfile(ks) and sp and alias):
            messagebox.showwarning("请先配置签名信息", "请先在上方选择签名预设，或填写 JKS 路径、密钥库密码与别名，再点击「一键认领空包签名」。")
            return
        blank_apk = filedialog.askopenfilename(
            title="选择应用商店官方认领空包 (.apk)",
            initialdir=self._get_last_dir("apk"),
            filetypes=[("Android APK (*.apk)", "*.apk"), ("所有文件", "*.*")],
        )
        if not blank_apk:
            return
        self._remember_dir("apk", blank_apk)
        stem, ext = os.path.splitext(os.path.normpath(blank_apk))
        self.sign_mode_nb.select(self.sign_single_tab)
        self.sign_input_path.set(os.path.normpath(blank_apk))
        self.sign_output_path.set(f"{stem}_claim_signed{ext}")
        self.sign_engine.set("apksigner")
        self._toggle_sign_engine_ui()
        self.sign_zipalign.set(True)
        self.sign_strip_meta.set(True)
        self.sign_v1.set(True)
        self.sign_v2.set(True)
        self.sign_v3.set(True)
        self._append_log(self.sign_log, f"[{datetime.now().strftime('%H:%M:%S')}] 启动应用商店认领空包一键签名模式...")
        self._start_signing()

    def _load_sign_aliases(self):
        self._load_aliases_into_combo(self.sign_ks_path.get().strip(), self.sign_storepass.get(), self.sign_alias_cb, self.sign_alias)

    def _load_aliases_into_combo(self, ks: str, sp: str, combo: ttk.Combobox, var: tk.StringVar):
        keytool = self.tool_paths.get("keytool", "")
        if not keytool or not os.path.isfile(keytool):
            messagebox.showerror("缺少工具", "未找到 keytool。")
            return
        if not ks or not os.path.isfile(ks):
            messagebox.showwarning("提示", "请先选择有效的 JKS 密钥库文件。")
            return
        if not sp:
            messagebox.showwarning("提示", "请先输入密钥库密码。")
            return
        self._set_busy(True, "正在读取密钥库别名...")

        def worker():
            try:
                cmd = [keytool, "-list", "-v", "-J-Duser.language=en", "-J-Duser.country=US", "-keystore", ks, "-storepass", sp]
                rc, out_b, err_b = core.run_process(cmd)
                out_s, err_s = core.decode_bytes(out_b), core.decode_bytes(err_b)
                if rc != 0:
                    raise RuntimeError(err_s.strip() or out_s.strip() or "密码错误或密钥库损坏。")
                aliases = [e["alias"] for e in core.parse_keytool_list_output(out_s) if e.get("alias")]
                if not aliases:
                    raise RuntimeError("未在密钥库中找到任何别名。")

                def finish():
                    self._set_busy(False, f"读取到 {len(aliases)} 个别名。")
                    combo.configure(values=aliases)
                    var.set(aliases[0])

                self.root.after(0, finish)
            except Exception as e:
                core.log_exception(f"[读取别名失败] ks={ks}", e)
                err_msg = str(e)

                def on_err(msg=err_msg):
                    self._set_busy(False, "读取别名失败")
                    self._show_error("读取失败", msg)

                self.root.after(0, on_err)

        threading.Thread(target=worker, daemon=True).start()

    def _open_sign_output_dir(self):
        is_batch = self.sign_mode_nb.index(self.sign_mode_nb.select()) == 1
        if is_batch:
            folder = self.batch_out_dir.get().strip() or (os.path.dirname(self.batch_apk_files[0]) if self.batch_apk_files else "")
            if folder and os.path.isdir(folder):
                os.startfile(folder) if sys.platform == "win32" else subprocess.Popen(["open", folder])
            return
        target = self.sign_output_path.get().strip() or self.sign_input_path.get().strip()
        if not target:
            return
        if sys.platform == "win32":
            if os.path.isfile(target):
                subprocess.Popen(["explorer", "/select,", os.path.normpath(target)])
            elif os.path.isdir(os.path.dirname(target)):
                os.startfile(os.path.dirname(target))

    def _sign_single_file_sync(self, inp: str, outp: str, ks: str, sp: str, alias: str, kp: str, engine: str, opts: dict, log_fn):
        """在后台线程中同步完成单个文件的清理/对齐/签名/校验。返回 (verify_ok, verify_report)。"""
        temp_stripped = None
        temp_aligned = None
        try:
            out_dir = os.path.dirname(outp)
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)

            if engine == "apksigner":
                src = inp
                # 1. 可选清理旧 META-INF
                if opts["strip_meta"]:
                    fd, temp_stripped = tempfile.mkstemp(prefix="jks_clean_", suffix=".apk")
                    os.close(fd)
                    removed = core.strip_apk_signatures(src, temp_stripped)
                    src = temp_stripped
                    log_fn(f"→ 已清理旧 META-INF 签名文件 ({removed} 个)")

                # 2. 可选 zipalign（4KB / 16KB）
                page_kb = opts["page_kb"]
                zipalign = self.tool_paths.get("zipalign", "")
                if opts["zipalign"]:
                    if zipalign and os.path.isfile(zipalign):
                        fd, temp_aligned = tempfile.mkstemp(prefix="jks_aligned_", suffix=".apk")
                        os.close(fd)
                        zcmd = core.build_zipalign_args(zipalign, page_kb, src, temp_aligned, check_only=False)
                        log_fn(f"→ 执行 zipalign ({page_kb}KB 页对齐)...")
                        zrc, zout, zerr = core.run_process(zcmd)
                        if zrc != 0:
                            raise RuntimeError(f"zipalign 对齐失败：\n{core.decode_bytes(zerr) or core.decode_bytes(zout)}")
                        src = temp_aligned
                        log_fn(f"✔ zipalign ({page_kb}KB) 对齐完成")
                    else:
                        log_fn("⚠ 未找到 zipalign，跳过对齐步骤。")

                # 3. apksigner sign
                args = [
                    "sign",
                    "--ks", ks,
                    "--ks-pass", f"pass:{sp}",
                    "--ks-key-alias", alias,
                    "--key-pass", f"pass:{kp}",
                    "--v1-signing-enabled", "true" if opts["v1"] else "false",
                    "--v2-signing-enabled", "true" if opts["v2"] else "false",
                    "--v3-signing-enabled", "true" if opts["v3"] else "false",
                ]
                if opts["v4"]:
                    args.extend(["--v4-signing-enabled", "true"])
                if opts["min_sdk"]:
                    args.extend(["--min-sdk-version", opts["min_sdk"]])
                args.extend(["--out", outp, src])

                cmd = core.build_apksigner_cmd(self.tool_paths, args)
                masked = ["pass:******" if isinstance(tok, str) and tok.startswith("pass:") else tok for tok in cmd]
                log_fn(f"→ 正在执行 apksigner 签名 (V1={opts['v1']}, V2={opts['v2']}, V3={opts['v3']}, V4={opts['v4']})...")
                log_fn("  命令: " + " ".join(f'"{x}"' if " " in x else x for x in masked))

                rc, out_b, err_b = core.run_process(cmd)
                out_s, err_s = core.decode_bytes(out_b), core.decode_bytes(err_b)
                if rc != 0:
                    raise RuntimeError(f"apksigner 签名失败（退出码 {rc}）：\n{err_s.strip() or out_s.strip() or '无详细输出'}")

                # 4. 自动校验签名 + 对齐状态
                v_args = ["verify", "-v", "--print-certs"]
                if opts["min_sdk"]:
                    v_args.extend(["--min-sdk-version", opts["min_sdk"]])
                v_args.append(outp)
                vrc, vout_b, verr_b = core.run_process(core.build_apksigner_cmd(self.tool_paths, v_args))
                v_report = (core.decode_bytes(vout_b) + ("\n" + core.decode_bytes(verr_b) if verr_b else "")).strip()

                align_note = ""
                if opts["zipalign"] and zipalign and os.path.isfile(zipalign):
                    chk_rc, _, _ = core.run_process(core.build_zipalign_args(zipalign, page_kb, outp, check_only=True))
                    align_note = f"zipalign {page_kb}KB 对齐校验: {'✔ 通过' if chk_rc == 0 else '⚠ 未通过'}"
                return vrc == 0, (align_note + "\n" if align_note else "") + v_report

            else:
                # jarsigner 模式
                jarsigner = self.tool_paths.get("jarsigner", "")
                if not jarsigner or not os.path.isfile(jarsigner):
                    raise FileNotFoundError("未找到 jarsigner，请在右上角“工具路径”中配置 JDK 路径。")
                target_out = outp
                if os.path.abspath(inp) == os.path.abspath(outp):
                    fd, target_out = tempfile.mkstemp(prefix="jks_jarsign_", suffix=os.path.splitext(inp)[1])
                    os.close(fd)
                cmd = [
                    jarsigner, "-J-Duser.language=en", "-J-Duser.country=US", "-verbose",
                    "-sigalg", opts["jar_sigalg"], "-digestalg", opts["jar_digest"],
                    "-keystore", ks, "-storepass", sp, "-keypass", kp,
                    "-signedjar", target_out, inp, alias,
                ]
                rc, out_b, err_b = core.run_process(cmd)
                out_s, err_s = core.decode_bytes(out_b), core.decode_bytes(err_b)
                if rc != 0:
                    if target_out != outp and os.path.exists(target_out):
                        os.remove(target_out)
                    raise RuntimeError(f"jarsigner 签名失败（退出码 {rc}）：\n{err_s or out_s}")
                if target_out != outp:
                    shutil.move(target_out, outp)
                lines = [ln for ln in (out_s + "\n" + err_s).splitlines() if ln.strip()]
                tail = "\n".join(lines[-25:])
                return True, tail
        finally:
            for tmp in (temp_stripped, temp_aligned):
                if tmp and os.path.exists(tmp):
                    try:
                        os.remove(tmp)
                    except Exception:
                        pass

    def _get_selected_adb_serial(self) -> tuple:
        """返回 (serial, display_label)。若未选中在线设备返回 ('', '')。"""
        idx = self.adb_device_cb.current()
        if 0 <= idx < len(self._adb_devices):
            dev = self._adb_devices[idx]
            if dev.get("state") == "device":
                return dev["serial"], dev["display"]
        # 兜底：若只有一台在线设备，自动选中它
        online = [d for d in self._adb_devices if d.get("state") == "device"]
        if len(online) == 1:
            return online[0]["serial"], online[0]["display"]
        return "", ""

    def _refresh_adb_devices(self, silent: bool = False):
        adb_exe = self.tool_paths.get("adb", "")
        if not adb_exe or not os.path.isfile(adb_exe):
            if not silent:
                messagebox.showerror("缺少工具", "未找到 adb.exe，请在右上角“工具路径”中配置 Android SDK platform-tools。")
            else:
                self.adb_device_var.set("（未检测到 adb.exe，请在工具路径中配置）")
            return

        if not silent:
            self._set_busy(True, "正在扫描已连接的 Android 设备...")

        def worker():
            try:
                devices = core.adb_list_devices(adb_exe)

                def finish():
                    if not silent:
                        self._set_busy(False, f"检测到 {len(devices)} 台 ADB 设备。")
                    self._adb_devices = devices
                    if devices:
                        displays = [d["display"] for d in devices]
                        self.adb_device_cb.configure(values=displays)
                        # 优先选中第一个在线设备
                        first_online = next((i for i, d in enumerate(devices) if d["state"] == "device"), 0)
                        self.adb_device_cb.current(first_online)
                    else:
                        self.adb_device_cb.configure(values=["（未检测到已连接的 Android 设备 / 模拟器）"])
                        self.adb_device_cb.current(0)

                self._safe_after(finish)
            except Exception as e:
                err_msg = str(e)
                core.log_exception("刷新 ADB 设备列表失败", e)

                def on_err(msg=err_msg):
                    if not silent:
                        self._set_busy(False, "刷新 ADB 设备失败")
                        self._show_error("ADB 检测失败", msg)

                self._safe_after(on_err)

        threading.Thread(target=worker, daemon=True).start()

    def _open_adb_pull_dialog(self):
        adb_exe = self.tool_paths.get("adb", "")
        if not adb_exe or not os.path.isfile(adb_exe):
            messagebox.showerror("缺少工具", "未找到 adb.exe，请在右上角“工具路径”中配置 Android SDK platform-tools。")
            return
        serial, label = self._get_selected_adb_serial()
        if not serial:
            # 尝试即时扫描一次
            try:
                devices = core.adb_list_devices(adb_exe)
                self._adb_devices = devices
                online = [d for d in devices if d.get("state") == "device"]
                if online:
                    self.adb_device_cb.configure(values=[d["display"] for d in devices])
                    idx = devices.index(online[0])
                    self.adb_device_cb.current(idx)
                    serial, label = online[0]["serial"], online[0]["display"]
            except Exception:
                pass
        if not serial:
            messagebox.showwarning("未检测到设备", "未找到状态为在线 (device) 的 Android 真机或模拟器。\n请开启 USB 调试连接设备后点击「刷新设备」。")
            return
        AdbPullApkDialog(self.root, self, serial, label)

    def _start_adb_install_now(self):
        adb_exe = self.tool_paths.get("adb", "")
        if not adb_exe or not os.path.isfile(adb_exe):
            messagebox.showerror("缺少工具", "未找到 adb.exe，请在右上角“工具路径”中配置 Android SDK platform-tools。")
            return
        outp = self.sign_output_path.get().strip()
        inp = self.sign_input_path.get().strip()
        target = outp if (outp and os.path.isfile(outp) and outp.lower().endswith(".apk")) else (inp if (inp and os.path.isfile(inp) and inp.lower().endswith(".apk")) else "")
        if not target:
            target = filedialog.askopenfilename(
                title="选择要安装到设备的 APK 文件",
                initialdir=self._get_last_dir("output"),
                filetypes=[("Android APK (*.apk)", "*.apk")],
            )
            if not target:
                return

        serial, label = self._get_selected_adb_serial()
        allow_dg = self.sign_install_downgrade.get()

        self.btn_sign.configure(state="disabled")
        self.btn_verify.configure(state="disabled")
        self.btn_adb_install.configure(state="disabled")
        self._set_busy(True, "正在通过 ADB 安装 APK...")
        self._append_log(self.sign_log, f"[{datetime.now().strftime('%H:%M:%S')}] → 开始 ADB 安装：{os.path.basename(target)} -> {label or '默认设备'}")

        def worker():
            try:
                use_serial, use_label = serial, label
                if not use_serial:
                    devs = core.adb_list_devices(adb_exe)
                    online = [d for d in devs if d.get("state") == "device"]
                    if not online:
                        raise RuntimeError("未检测到在线 (device) 的 Android 设备或模拟器，请连接后重试。")
                    if len(online) > 1:
                        raise RuntimeError("检测到多台设备，请先点击「刷新设备」并在下拉框中选择目标设备。")
                    use_serial, use_label = online[0]["serial"], online[0]["display"]

                ok, out_txt = core.adb_install_apk(adb_exe, use_serial, target, replace=True, allow_downgrade=allow_dg)

                def done():
                    self.btn_sign.configure(state="normal")
                    self.btn_verify.configure(state="normal")
                    self.btn_adb_install.configure(state="normal")
                    self._set_busy(False, "ADB 安装成功" if ok else "ADB 安装失败")
                    if out_txt:
                        self._append_log(self.sign_log, out_txt)
                    if ok:
                        self._append_log(self.sign_log, f"✔ ADB 安装成功 ({use_label})\n" + "-" * 60)
                        messagebox.showinfo("安装成功", f"APK 已成功安装到设备：\n{use_label}\n\n文件：{os.path.basename(target)}")
                    else:
                        self._append_log(self.sign_log, f"✘ ADB 安装失败 ({use_label})\n" + "-" * 60)
                        self._show_error("ADB 安装失败", f"设备：{use_label}\n\n{out_txt or '安装返回失败，请检查签名冲突或版本降级选项。'}")

                self.root.after(0, done)
            except Exception as e:
                err_msg = str(e)
                core.log_exception(f"[ADB独立安装异常] apk={target}", e)

                def on_err(msg=err_msg):
                    self.btn_sign.configure(state="normal")
                    self.btn_verify.configure(state="normal")
                    self.btn_adb_install.configure(state="normal")
                    self._set_busy(False, "ADB 安装异常")
                    self._append_log(self.sign_log, f"✘ ADB 安装异常：{msg}\n" + "-" * 60)
                    self._show_error("ADB 安装异常", msg)

                self.root.after(0, on_err)

        threading.Thread(target=worker, daemon=True).start()

    def _start_signing(self):
        ks = self.sign_ks_path.get().strip()
        sp = self.sign_storepass.get()
        alias = self.sign_alias.get().strip()
        kp = sp if self.sign_same_pass.get() else self.sign_keypass.get()
        engine = self.sign_engine.get()
        min_sdk = self.sign_min_sdk.get().strip()

        if not ks or not os.path.isfile(ks):
            messagebox.showwarning("参数错误", "请选择有效的 JKS 密钥库文件。")
            return
        if not sp:
            messagebox.showwarning("参数错误", "请输入密钥库密码。")
            return
        if not self.sign_same_pass.get() and not kp:
            messagebox.showwarning("参数错误", "请输入密钥密码（别名密码），或勾选「同密钥库密码」。")
            return
        if not alias:
            messagebox.showwarning("参数错误", "请输入或自动读取密钥别名 (Alias)。")
            return
        if min_sdk and not min_sdk.isdigit():
            messagebox.showwarning("参数错误", "--min-sdk-version 必须为整数（如 24）或留空。")
            return

        opts = {
            "zipalign": self.sign_zipalign.get(),
            "page_kb": 16 if self.sign_align_page.get().startswith("16") else 4,
            "strip_meta": self.sign_strip_meta.get(),
            "min_sdk": min_sdk,
            "v1": self.sign_v1.get(),
            "v2": self.sign_v2.get(),
            "v3": self.sign_v3.get(),
            "v4": self.sign_v4.get(),
            "jar_digest": self.sign_jar_digest.get(),
            "jar_sigalg": self.sign_jar_sigalg.get(),
        }

        is_batch = self.sign_mode_nb.index(self.sign_mode_nb.select()) == 1
        tasks = []
        if is_batch:
            if not self.batch_apk_files:
                messagebox.showwarning("提示", "批量列表为空，请先添加 APK 文件或直接拖入多个 APK。")
                return
            out_dir_custom = self.batch_out_dir.get().strip()
            for fp in self.batch_apk_files:
                if not os.path.isfile(fp):
                    continue
                stem, ext = os.path.splitext(os.path.basename(fp))
                out_dir = out_dir_custom if out_dir_custom else os.path.dirname(fp)
                tasks.append((fp, os.path.join(out_dir, f"{stem}_signed{ext}")))
            if not tasks:
                messagebox.showwarning("提示", "批量列表中没有有效的文件。")
                return
        else:
            inp = self.sign_input_path.get().strip()
            outp = self.sign_output_path.get().strip()
            if not inp or not os.path.isfile(inp):
                messagebox.showwarning("参数错误", "请选择有效的待签名文件。")
                return
            if not outp:
                messagebox.showwarning("参数错误", "请指定输出文件路径。")
                return
            if os.path.abspath(inp) == os.path.abspath(outp):
                if not messagebox.askyesno("覆盖确认", "输出路径与输入路径相同，将直接覆盖原文件，确定继续吗？"):
                    return
            tasks.append((inp, outp))

        auto_install = self.sign_auto_install.get()
        allow_downgrade = self.sign_install_downgrade.get()
        adb_exe = self.tool_paths.get("adb", "")
        selected_serial, selected_label = self._get_selected_adb_serial()

        self.btn_sign.configure(state="disabled")
        self.btn_verify.configure(state="disabled")
        self.btn_adb_install.configure(state="disabled")
        self._set_busy(True, f"正在签名 ({len(tasks)} 个文件)...")

        def log_async(msg: str):
            self.root.after(0, lambda m=msg: self._append_log(self.sign_log, m))

        def worker():
            ok_cnt, fail_cnt = 0, 0
            install_ok_cnt, install_fail_cnt = 0, 0
            last_out = ""
            last_vok = True
            last_install_note = ""

            for idx, (inp, outp) in enumerate(tasks, 1):
                log_async(f"[{datetime.now().strftime('%H:%M:%S')}] ({idx}/{len(tasks)}) 开始使用 {engine} 签名：{os.path.basename(inp)}")
                try:
                    vok, report = self._sign_single_file_sync(inp, outp, ks, sp, alias, kp, engine, opts, log_async)
                    ok_cnt += 1
                    last_out = outp
                    last_vok = vok
                    log_async(f"✔ 签名成功：{outp}")
                    if report.strip():
                        log_async("--- 自动校验结果 ---\n" + report.strip())

                    # 签完即装：勾选后自动通过 ADB 安装到设备
                    if auto_install and outp.lower().endswith(".apk"):
                        try:
                            if not adb_exe or not os.path.isfile(adb_exe):
                                raise FileNotFoundError("未找到 adb.exe，跳过自动安装。")
                            use_serial, use_label = selected_serial, selected_label
                            if not use_serial:
                                devs = core.adb_list_devices(adb_exe)
                                online = [d for d in devs if d.get("state") == "device"]
                                if not online:
                                    raise RuntimeError("未检测到在线 Android 设备，无法自动安装。")
                                if len(online) > 1:
                                    raise RuntimeError("检测到多台设备，请先在下拉框中选择目标设备。")
                                use_serial, use_label = online[0]["serial"], online[0]["display"]

                            log_async(f"→ 签完即装：正在 adb install 到 {use_label}...")
                            iok, itxt = core.adb_install_apk(adb_exe, use_serial, outp, replace=True, allow_downgrade=allow_downgrade)
                            if itxt:
                                log_async(itxt)
                            if iok:
                                install_ok_cnt += 1
                                last_install_note = f"✔ 已自动安装到设备：{use_label}"
                                log_async(last_install_note)
                            else:
                                install_fail_cnt += 1
                                last_install_note = f"✘ 自动安装失败 ({use_label})：{itxt}"
                                log_async(last_install_note)
                        except Exception as ie:
                            install_fail_cnt += 1
                            core.log_exception(f"[签完即装失败] apk={outp}", ie)
                            last_install_note = f"✘ 自动安装失败：{ie}"
                            log_async(last_install_note)

                    log_async("-" * 60)
                except Exception as e:
                    fail_cnt += 1
                    core.log_exception(f"[签名失败] engine={engine} | input={inp} | output={outp}", e)
                    log_async(f"✘ 失败 ({os.path.basename(inp)})：{e}\n" + "-" * 60)

            def done():
                self.btn_sign.configure(state="normal")
                self.btn_verify.configure(state="normal")
                self.btn_adb_install.configure(state="normal")
                status_txt = f"签名完成：成功 {ok_cnt} 个，失败 {fail_cnt} 个"
                if auto_install and (install_ok_cnt or install_fail_cnt):
                    status_txt += f" | ADB安装成功 {install_ok_cnt} / 失败 {install_fail_cnt}"
                self._set_busy(False, status_txt)

                if len(tasks) == 1:
                    if fail_cnt == 0:
                        install_suffix = f"\n\n{last_install_note}" if last_install_note else ""
                        if last_vok and install_fail_cnt == 0:
                            messagebox.showinfo("签名成功", f"签名并校验通过！\n\n输出文件：\n{last_out}{install_suffix}")
                        else:
                            messagebox.showwarning("签名完成（提示）", f"已生成文件：\n{last_out}{install_suffix}\n\n详情请查看下方日志。")
                    else:
                        self._show_error("签名失败", "签名执行失败，请查看下方日志详情。")
                else:
                    install_summary = f"\nADB 自动安装：成功 {install_ok_cnt} 个，失败 {install_fail_cnt} 个" if auto_install else ""
                    extra = f"\n\n错误日志：{core.get_error_log_path()}" if (fail_cnt > 0 or install_fail_cnt > 0) else ""
                    messagebox.showinfo("批量签名完成", f"批量签名已结束：\n成功：{ok_cnt} 个\n失败：{fail_cnt} 个{install_summary}{extra}")

            self.root.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    def _start_verify(self):
        outp = self.sign_output_path.get().strip()
        inp = self.sign_input_path.get().strip()
        target = outp if (outp and os.path.isfile(outp)) else inp
        if not target or not os.path.isfile(target):
            target = filedialog.askopenfilename(
                title="选择要校验签名的 APK / JAR / AAB 文件",
                initialdir=self._get_last_dir("apk"),
                filetypes=[("安装包/归档", "*.apk *.jar *.aab"), ("所有文件", "*.*")],
            )
            if not target:
                return
        min_sdk = self.sign_min_sdk.get().strip()
        page_kb = 16 if self.sign_align_page.get().startswith("16") else 4

        self.btn_sign.configure(state="disabled")
        self.btn_verify.configure(state="disabled")
        self._set_busy(True, "正在校验签名与对齐状态...")
        self._append_log(self.sign_log, f"[{datetime.now().strftime('%H:%M:%S')}] 正在校验: {target}")

        def worker():
            try:
                ext = os.path.splitext(target)[1].lower()
                if ext == ".apk" and self.tool_paths.get("apksigner"):
                    vargs = ["verify", "-v", "--print-certs"]
                    if min_sdk and min_sdk.isdigit():
                        vargs.extend(["--min-sdk-version", min_sdk])
                    vargs.append(target)
                    cmd = core.build_apksigner_cmd(self.tool_paths, vargs)
                else:
                    jarsigner = self.tool_paths.get("jarsigner", "")
                    if not jarsigner or not os.path.isfile(jarsigner):
                        raise FileNotFoundError("未找到 jarsigner 或 apksigner。")
                    cmd = [jarsigner, "-J-Duser.language=en", "-J-Duser.country=US", "-verify", "-certs", target]

                rc, out_b, err_b = core.run_process(cmd)
                out_s, err_s = core.decode_bytes(out_b), core.decode_bytes(err_b)

                align_info = ""
                zipalign = self.tool_paths.get("zipalign", "")
                if ext == ".apk" and zipalign and os.path.isfile(zipalign):
                    rc4, _, _ = core.run_process(core.build_zipalign_args(zipalign, 4, target, check_only=True))
                    rc16, _, _ = core.run_process(core.build_zipalign_args(zipalign, 16, target, check_only=True))
                    align_info = f"zipalign 对齐检查：4KB={'✔ 通过' if rc4 == 0 else '✘ 未对齐'}  |  16KB={'✔ 通过' if rc16 == 0 else '✘ 未对齐'}"

                def finish():
                    self.btn_sign.configure(state="normal")
                    self.btn_verify.configure(state="normal")
                    self._set_busy(False, "校验通过" if rc == 0 else "校验未通过")
                    if align_info:
                        self._append_log(self.sign_log, align_info)
                    if out_s.strip():
                        self._append_log(self.sign_log, out_s.strip())
                    if err_s.strip():
                        self._append_log(self.sign_log, err_s.strip())
                    if rc == 0:
                        self._append_log(self.sign_log, "✔ 签名校验通过！\n" + "-" * 60)
                        messagebox.showinfo("校验通过", f"文件签名有效：\n{target}\n\n{align_info}")
                    else:
                        self._append_log(self.sign_log, f"✘ 签名校验失败 (退出码 {rc})\n" + "-" * 60)
                        messagebox.showwarning("校验失败", f"签名校验未通过，请查看日志详情：\n{target}")

                self.root.after(0, finish)
            except Exception as e:
                core.log_exception(f"[签名校验异常] target={target}", e)
                err_msg = str(e)

                def on_err(msg=err_msg):
                    self.btn_sign.configure(state="normal")
                    self.btn_verify.configure(state="normal")
                    self._set_busy(False, "校验异常")
                    self._append_log(self.sign_log, f"✘ 校验异常：{msg}")
                    self._show_error("校验异常", msg)

                self.root.after(0, on_err)

        threading.Thread(target=worker, daemon=True).start()

    # =========================================================================
    # Tab 4: JKS / APK / 证书 签名一致性比对
    # =========================================================================
    def _build_compare_tab(self):
        top = ttk.Frame(self.tab_cmp)
        top.pack(fill="x")
        top.columnconfigure(0, weight=1)
        top.columnconfigure(1, weight=1)

        self.cmp_a_path = tk.StringVar()
        self.cmp_a_pass = tk.StringVar()
        self.cmp_a_alias = tk.StringVar()
        self.cmp_b_path = tk.StringVar()
        self.cmp_b_pass = tk.StringVar()
        self.cmp_b_alias = tk.StringVar()

        for col, (tag, title, vp, vpw, val) in enumerate([
            ("cmp_a", "比对目标 A（JKS / APK / 证书 / 鸿蒙）", self.cmp_a_path, self.cmp_a_pass, self.cmp_a_alias),
            ("cmp_b", "比对目标 B（JKS / APK / 证书 / 鸿蒙）", self.cmp_b_path, self.cmp_b_pass, self.cmp_b_alias),
        ]):
            card = ttk.LabelFrame(top, text=title, style="Card.TLabelframe")
            card.grid(row=0, column=col, sticky="nsew", padx=(0, 6) if col == 0 else (6, 0))
            card.columnconfigure(1, weight=1)

            ttk.Label(card, text="预设快选：", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=3)
            pcb = ttk.Combobox(card, state="readonly")
            pcb.grid(row=0, column=1, sticky="ew", pady=3)
            pcb.bind("<<ComboboxSelected>>", lambda _e, c=pcb, t=tag: self._on_profile_combo(c, t))
            self._profile_combos.append(pcb)

            ttk.Label(card, text="目标文件：", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=3)
            fr = ttk.Frame(card, style="Card.TFrame")
            fr.grid(row=1, column=1, sticky="ew", pady=3)
            fr.columnconfigure(0, weight=1)
            ttk.Entry(fr, textvariable=vp).grid(row=0, column=0, sticky="ew")
            ttk.Button(fr, text="选择...", width=8, command=lambda v=vp: self._browse_cmp_file(v)).grid(row=0, column=1, padx=(6, 0))

            ttk.Label(card, text="密钥库密码：", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=3)
            ttk.Entry(card, textvariable=vpw, show="*").grid(row=2, column=1, sticky="ew", pady=3)

            ttk.Label(card, text="别名 (可选)：", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=3)
            ttk.Entry(card, textvariable=val).grid(row=3, column=1, sticky="ew", pady=3)

        act = ttk.Frame(self.tab_cmp)
        act.pack(fill="x", pady=8)
        self.btn_compare = ttk.Button(act, text="▶ 开始比对签名一致性", style="Primary.TButton", command=self._start_compare)
        self.btn_compare.pack(side="left")
        ttk.Button(act, text="互换 A / B", command=self._swap_compare_targets).pack(side="left", padx=(8, 0))
        ttk.Button(act, text="清空", command=self._clear_compare).pack(side="left", padx=(8, 0))
        ttk.Button(act, text="📑 复制全部比对结果", command=self._copy_all_compare_results).pack(side="right")

        self.cmp_banner = tk.Label(
            self.tab_cmp,
            text="请选择或拖入两个文件（例如一个 JKS 和一个加固/渠道 APK）进行签名一致性比对",
            bg=COLORS["card"],
            fg=COLORS["muted"],
            anchor="w",
            justify="left",
            wraplength=740,
            padx=14,
            pady=8,
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            font=("Microsoft YaHei UI", 10, "bold") if sys.platform == "win32" else ("Helvetica", 11, "bold"),
        )
        self.cmp_banner.pack(fill="x", pady=(0, 8))
        self.cmp_banner.bind(
            "<Configure>",
            lambda e: self.cmp_banner.configure(wraplength=max(240, e.width - 28)),
        )

        # 底部选中项完整内容预览区（先 side="bottom" 占位，确保缩窗时不挤压详情预览）
        self.cmp_detail_card = ttk.LabelFrame(
            self.tab_cmp,
            text="选中项完整内容（单击表格行查看 · 双击单元格复制 · 悬停显示全文 · 右键更多操作）",
            style="Card.TLabelframe",
        )
        self.cmp_detail_card.pack(side="bottom", fill="x", pady=(8, 0))

        det_head = ttk.Frame(self.cmp_detail_card, style="Card.TFrame")
        det_head.pack(fill="x", pady=(0, 6))

        ttk.Button(det_head, text="🔎 弹窗看全文", style="Small.TButton", command=self._open_selected_cmp_dialog).pack(side="right")
        ttk.Button(det_head, text="📋 复制 B", style="Small.TButton", command=lambda: self._copy_selected_cmp_side("b")).pack(side="right", padx=(0, 6))
        ttk.Button(det_head, text="📋 复制 A", style="Small.TButton", command=lambda: self._copy_selected_cmp_side("a")).pack(side="right", padx=(0, 6))

        self.cmp_detail_title = tk.Label(
            det_head,
            text="当前未选中比对项（执行比对后自动选中）",
            bg=COLORS["card"],
            fg=COLORS["muted"],
            anchor="w",
            justify="left",
            font=("Microsoft YaHei UI", 9, "bold") if sys.platform == "win32" else ("Helvetica", 10, "bold"),
        )
        self.cmp_detail_title.pack(side="left", fill="x", expand=True, padx=(0, 8))

        det_grid = ttk.Frame(self.cmp_detail_card, style="Card.TFrame")
        det_grid.pack(fill="x")
        det_grid.columnconfigure(0, weight=1, uniform="cmp_det_col")
        det_grid.columnconfigure(1, weight=1, uniform="cmp_det_col")

        for col_idx, (attr_name, lbl_txt, pad_cfg) in enumerate([
            ("cmp_detail_a", "目标 A 完整值", (0, 6)),
            ("cmp_detail_b", "目标 B 完整值", (6, 0)),
        ]):
            col_frame = ttk.Frame(det_grid, style="Card.TFrame")
            col_frame.grid(row=0, column=col_idx, sticky="ew", padx=pad_cfg)
            ttk.Label(col_frame, text=lbl_txt, style="CardMuted.TLabel").pack(anchor="w", pady=(0, 2))
            tw_wrap = ttk.Frame(col_frame, style="Card.TFrame")
            tw_wrap.pack(fill="x")
            tw = tk.Text(
                tw_wrap,
                height=4,
                width=20,
                font=self.mono_font,
                wrap="char",
                bg=COLORS["input_bg"],
                fg=COLORS["text"],
                insertbackground=COLORS["text"],
                selectbackground=COLORS["primary"],
                selectforeground="#FFFFFF",
                highlightthickness=1,
                highlightbackground=COLORS["border"],
                relief="flat",
                padx=6,
                pady=4,
                state="disabled",
            )
            sb = ttk.Scrollbar(tw_wrap, orient="vertical", command=tw.yview)
            tw.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y")
            tw.pack(side="left", fill="x", expand=True)
            tw.tag_configure("diff_hl", background=COLORS["danger_bg"], foreground=COLORS["danger"])
            tw.tag_configure("empty_hint", foreground=COLORS["muted"])
            setattr(self, attr_name, tw)

        tbl_card = ttk.LabelFrame(self.tab_cmp, text="逐项比对详情", style="Card.TLabelframe")
        tbl_card.pack(fill="both", expand=True)

        tree_wrap = ttk.Frame(tbl_card, style="Card.TFrame")
        tree_wrap.pack(fill="both", expand=True)

        cols = ("field", "status", "val_a", "val_b")
        self.cmp_tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", height=8)
        self.cmp_tree.heading("field", text="比对项")
        self.cmp_tree.heading("status", text="结果")
        self.cmp_tree.heading("val_a", text="目标 A")
        self.cmp_tree.heading("val_b", text="目标 B")
        self.cmp_tree.column("field", width=145, minwidth=100, anchor="w")
        self.cmp_tree.column("status", width=75, minwidth=60, anchor="center")
        self.cmp_tree.column("val_a", width=250, minwidth=150, anchor="w")
        self.cmp_tree.column("val_b", width=250, minwidth=150, anchor="w")
        self.cmp_tree.tag_configure("match", foreground=COLORS["success"])
        self.cmp_tree.tag_configure("diff", foreground=COLORS["danger"])
        self.cmp_tree.tag_configure("info", foreground=COLORS["muted"])

        v_sb = ttk.Scrollbar(tree_wrap, orient="vertical", command=self.cmp_tree.yview)
        h_sb = ttk.Scrollbar(tree_wrap, orient="horizontal", command=self.cmp_tree.xview)
        self.cmp_tree.configure(yscrollcommand=v_sb.set, xscrollcommand=h_sb.set)
        v_sb.pack(side="right", fill="y")
        h_sb.pack(side="bottom", fill="x")
        self.cmp_tree.pack(side="left", fill="both", expand=True)

        self.cmp_tree.bind("<<TreeviewSelect>>", self._on_cmp_tree_select)
        self.cmp_tree.bind("<Double-1>", self._on_cmp_tree_double_click)
        self.cmp_tree.bind("<Button-3>", self._on_cmp_tree_right_click)
        self.cmp_tree.bind("<Motion>", self._on_cmp_tree_motion)
        self.cmp_tree.bind("<Leave>", lambda _e: self._hide_cmp_tooltip())
        self.cmp_tree.bind("<ButtonPress>", lambda _e: self._hide_cmp_tooltip(), add="+")
        self.cmp_tree.bind("<MouseWheel>", lambda _e: self._hide_cmp_tooltip(), add="+")
        self.cmp_tree.bind("<Unmap>", lambda _e: self._hide_cmp_tooltip(), add="+")

    def _get_selected_cmp_row(self):
        sel = self.cmp_tree.selection()
        if not sel:
            return None
        return self._cmp_raw_rows.get(sel[0])

    def _update_cmp_detail_title_color(self):
        row = self._get_selected_cmp_row()
        if not row:
            self.cmp_detail_title.configure(bg=COLORS["card"], fg=COLORS["muted"])
            return
        tag = row.get("tag", "info")
        fg = COLORS["success"] if tag == "match" else (COLORS["danger"] if tag == "diff" else COLORS["muted"])
        self.cmp_detail_title.configure(bg=COLORS["card"], fg=fg)

    def _clear_cmp_detail_pane(self):
        self.cmp_detail_title.configure(text="当前未选中比对项（执行比对后自动选中）", fg=COLORS["muted"])
        for tw in (self.cmp_detail_a, self.cmp_detail_b):
            tw.configure(state="normal")
            tw.delete("1.0", "end")
            tw.configure(state="disabled")

    def _on_cmp_tree_select(self, _event=None):
        row = self._get_selected_cmp_row()
        if not row:
            self._clear_cmp_detail_pane()
            return
        label = row["label"]
        st = row["status"]
        va = row["val_a"]
        vb = row["val_b"]
        self.cmp_detail_title.configure(text=f"当前查看：{label}  ·  {st}（A: {len(va)} 字符 | B: {len(vb)} 字符）")
        self._update_cmp_detail_title_color()
        _populate_diff_text_pair(self.cmp_detail_a, self.cmp_detail_b, va, vb)

    def _copy_cmp_row_side(self, row: dict, side: str):
        if not row:
            return
        label = row["label"]
        if side == "a":
            val = row["val_a"]
            self._copy_text(val, f"目标 A · {label}（{len(val)} 字符）")
        else:
            val = row["val_b"]
            self._copy_text(val, f"目标 B · {label}（{len(val)} 字符）")

    def _copy_selected_cmp_side(self, side: str):
        row = self._get_selected_cmp_row()
        if not row:
            self.status_var.set("请先在表格中选中一行比对项。")
            return
        self._copy_cmp_row_side(row, side)

    def _copy_cmp_row_both(self, row: dict):
        if not row:
            return
        txt = (
            f"[{row['label']}] ({row['status']})\n"
            f"目标 A: {row['val_a'] or '（无）'}\n"
            f"目标 B: {row['val_b'] or '（无）'}"
        )
        self._copy_text(txt, f"{row['label']} (A & B)")

    def _copy_all_compare_results(self):
        if not self._cmp_raw_rows:
            messagebox.showinfo("提示", "暂无可复制的比对结果，请先执行签名比对。")
            return
        pa, pb = self._cmp_last_targets
        lines = ["=== 签名一致性比对完整结果 ==="]
        if pa:
            lines.append(f"目标 A 文件: {pa}")
        if pb:
            lines.append(f"目标 B 文件: {pb}")
        lines.append(f"结论: {self.cmp_banner.cget('text')}")
        lines.append("")
        for iid in self.cmp_tree.get_children():
            row = self._cmp_raw_rows.get(iid)
            if not row:
                continue
            lines.append(f"[{row['label']}] {row['status']}")
            lines.append(f"  目标 A: {row['val_a'] or '（无）'}")
            lines.append(f"  目标 B: {row['val_b'] or '（无）'}")
        self._copy_text("\n".join(lines), "全部签名比对结果")

    def _open_selected_cmp_dialog(self, row: dict = None):
        target = row or self._get_selected_cmp_row()
        if not target:
            self.status_var.set("请先在表格中选中一行比对项。")
            return
        self._hide_cmp_tooltip()
        CompareDetailDialog(self.root, target, self._copy_text, self.mono_font)

    def _on_cmp_tree_double_click(self, event):
        self._hide_cmp_tooltip()
        iid = self.cmp_tree.identify_row(event.y)
        col = self.cmp_tree.identify_column(event.x)
        if not iid:
            return
        row = self._cmp_raw_rows.get(iid)
        if not row:
            return
        self.cmp_tree.selection_set(iid)
        if col == "#3":
            self._copy_cmp_row_side(row, "a")
        elif col == "#4":
            self._copy_cmp_row_side(row, "b")
        else:
            self._open_selected_cmp_dialog(row)

    def _on_cmp_tree_right_click(self, event):
        self._hide_cmp_tooltip()
        iid = self.cmp_tree.identify_row(event.y)
        if not iid:
            return
        row = self._cmp_raw_rows.get(iid)
        if not row:
            return
        self.cmp_tree.selection_set(iid)
        self.cmp_tree.focus(iid)

        menu = tk.Menu(
            self.root,
            tearoff=0,
            bg=COLORS["card"],
            fg=COLORS["text"],
            activebackground=COLORS["primary"],
            activeforeground="#FFFFFF",
        )
        menu.add_command(
            label=f"📋 复制目标 A 完整值（{len(row['val_a'])} 字符）",
            state="normal" if row["val_a"] else "disabled",
            command=lambda r=row: self._copy_cmp_row_side(r, "a"),
        )
        menu.add_command(
            label=f"📋 复制目标 B 完整值（{len(row['val_b'])} 字符）",
            state="normal" if row["val_b"] else "disabled",
            command=lambda r=row: self._copy_cmp_row_side(r, "b"),
        )
        menu.add_command(
            label="📄 复制当前行 (A & B)",
            command=lambda r=row: self._copy_cmp_row_both(r),
        )
        menu.add_command(
            label="🔎 弹窗查看完整对比",
            command=lambda r=row: self._open_selected_cmp_dialog(r),
        )
        menu.add_separator()
        menu.add_command(
            label="📑 复制全部比对结果",
            command=self._copy_all_compare_results,
        )
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _on_cmp_tree_motion(self, event):
        region = self.cmp_tree.identify_region(event.x, event.y)
        if region != "cell":
            self._hide_cmp_tooltip()
            return
        iid = self.cmp_tree.identify_row(event.y)
        col = self.cmp_tree.identify_column(event.x)
        if not iid or col not in ("#1", "#3", "#4"):
            self._hide_cmp_tooltip()
            return
        target = (iid, col)
        if target == self._cmp_tip_target and self._cmp_tip_win is not None:
            return
        self._hide_cmp_tooltip()
        self._cmp_tip_target = target
        x_root, y_root = event.x_root, event.y_root
        self._cmp_tip_job = self.root.after(
            350,
            lambda t=target, xr=x_root, yr=y_root: self._show_cmp_tooltip(t, xr, yr),
        )

    def _show_cmp_tooltip(self, target: tuple, x_root: int, y_root: int):
        self._cmp_tip_job = None
        if self._quitting or target != self._cmp_tip_target:
            return
        iid, col = target
        row = self._cmp_raw_rows.get(iid)
        if not row:
            return
        if col == "#3":
            raw = row["val_a"]
            if not raw:
                return
            tip_text = f"目标 A · {row['label']}（{len(raw)} 字符，双击复制）\n{raw}"
        elif col == "#4":
            raw = row["val_b"]
            if not raw:
                return
            tip_text = f"目标 B · {row['label']}（{len(raw)} 字符，双击复制）\n{raw}"
        else:
            tip_text = f"{row['label']}（{row['status']}）\n双击查看完整对比弹窗，右键查看更多操作"

        win = tk.Toplevel(self.root)
        win.wm_overrideredirect(True)
        try:
            win.attributes("-topmost", True)
            win.attributes("-alpha", 0.98)
        except Exception:
            pass
        frame = tk.Frame(win, bg=COLORS["card"], highlightthickness=1, highlightbackground=COLORS["primary"])
        frame.pack(fill="both", expand=True)
        lbl = tk.Label(
            frame,
            text=tip_text,
            bg=COLORS["card"],
            fg=COLORS["text"],
            font=self.mono_font,
            justify="left",
            anchor="w",
            wraplength=520,
            padx=10,
            pady=7,
        )
        lbl.pack()
        win.update_idletasks()
        tw = win.winfo_reqwidth()
        th = win.winfo_reqheight()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        px = min(x_root + 14, max(8, sw - tw - 12))
        py = y_root + 18
        if py + th > sh - 40:
            py = max(8, y_root - th - 12)
        win.wm_geometry(f"+{px}+{py}")
        self._cmp_tip_win = win

    def _hide_cmp_tooltip(self):
        if getattr(self, "_cmp_tip_job", None):
            try:
                self.root.after_cancel(self._cmp_tip_job)
            except Exception:
                pass
            self._cmp_tip_job = None
        if getattr(self, "_cmp_tip_win", None) is not None:
            try:
                self._cmp_tip_win.destroy()
            except Exception:
                pass
            self._cmp_tip_win = None
        self._cmp_tip_target = None

    def _browse_cmp_file(self, var: tk.StringVar):
        path = filedialog.askopenfilename(
            title="选择待比对的文件",
            initialdir=self._get_last_dir("apk"),
            filetypes=[
                ("所有支持文件", "*.apk *.jks *.keystore *.p12 *.pfx *.cer *.crt *.pem *.der *.p7b *.hap *.app"),
                ("Android APK", "*.apk"),
                ("Keystore", "*.jks *.keystore *.p12 *.pfx"),
                ("所有文件", "*.*"),
            ],
        )
        if path:
            ext = os.path.splitext(path)[1].lower()
            self._remember_dir("jks" if ext in KEYSTORE_EXTS else "apk", path)
            var.set(os.path.normpath(path))

    def _swap_compare_targets(self):
        a = (self.cmp_a_path.get(), self.cmp_a_pass.get(), self.cmp_a_alias.get())
        b = (self.cmp_b_path.get(), self.cmp_b_pass.get(), self.cmp_b_alias.get())
        self.cmp_a_path.set(b[0])
        self.cmp_a_pass.set(b[1])
        self.cmp_a_alias.set(b[2])
        self.cmp_b_path.set(a[0])
        self.cmp_b_pass.set(a[1])
        self.cmp_b_alias.set(a[2])

    def _clear_compare(self):
        self._hide_cmp_tooltip()
        for v in (self.cmp_a_path, self.cmp_a_pass, self.cmp_a_alias, self.cmp_b_path, self.cmp_b_pass, self.cmp_b_alias):
            v.set("")
        self._cmp_raw_rows.clear()
        self._cmp_last_targets = ("", "")
        for iid in self.cmp_tree.get_children():
            self.cmp_tree.delete(iid)
        self._clear_cmp_detail_pane()
        self.cmp_banner.config(text="已清空比对目标。", bg=COLORS["card"], fg=COLORS["muted"])

    def _start_compare(self):
        pa, pb = self.cmp_a_path.get().strip(), self.cmp_b_path.get().strip()
        if not pa or not os.path.isfile(pa):
            messagebox.showwarning("提示", "请选择有效的比对目标 A。")
            return
        if not pb or not os.path.isfile(pb):
            messagebox.showwarning("提示", "请选择有效的比对目标 B。")
            return

        pwa, ala = self.cmp_a_pass.get(), self.cmp_a_alias.get().strip()
        pwb, alb = self.cmp_b_pass.get(), self.cmp_b_alias.get().strip()

        self.btn_compare.configure(state="disabled")
        self._set_busy(True, "正在提取并比对两个目标的签名...")

        def worker():
            try:
                ea_list, _ = core.extract_target_signatures(pa, self.tool_paths, pwa, ala)
                eb_list, _ = core.extract_target_signatures(pb, self.tool_paths, pwb, alb)
                ea, eb = ea_list[0], eb_list[0]

                rows = []
                core_checks = [
                    ("SHA256 指纹", "sha256_colon", True),
                    ("SHA1 指纹", "sha1_colon", True),
                    ("MD5 (无冒号小写)", "md5_lower", True),
                    ("备案公钥 (十进制模数)", "pubkey_modulus_dec", True),
                    ("备案公钥 (十六进制)", "pubkey_modulus_hex", True),
                    ("所有者 (Owner)", "owner", False),
                    ("有效期截止", "valid_until", False),
                    ("应用包名", "package_name", False),
                ]
                critical_results = []
                for label, key, is_critical in core_checks:
                    va = str(ea.get(key, "") or "")
                    vb = str(eb.get(key, "") or "")
                    disp_a = (va[:48] + f"... ({len(va)}字符)") if len(va) > 56 else va
                    disp_b = (vb[:48] + f"... ({len(vb)}字符)") if len(vb) > 56 else vb
                    if not va and not vb:
                        rows.append((label, "—", "（无）", "（无）", "info", va, vb))
                    elif va == vb:
                        rows.append((label, "✔ 一致", disp_a, disp_b, "match", va, vb))
                        if is_critical:
                            critical_results.append(True)
                    else:
                        tag = "diff" if is_critical else "info"
                        rows.append((label, "✘ 不一致" if is_critical else "不同", disp_a or "（无）", disp_b or "（无）", tag, va, vb))
                        if is_critical:
                            critical_results.append(False)

                all_match = bool(critical_results) and all(critical_results)

                def finish():
                    self.btn_compare.configure(state="normal")
                    self._set_busy(False, "比对完成")
                    self._hide_cmp_tooltip()
                    self._cmp_raw_rows.clear()
                    self._cmp_last_targets = (pa, pb)
                    for iid in self.cmp_tree.get_children():
                        self.cmp_tree.delete(iid)
                    first_iid = None
                    first_diff_iid = None
                    for label, st, da, db, tag, raw_a, raw_b in rows:
                        iid = self.cmp_tree.insert("", "end", values=(label, st, da, db), tags=(tag,))
                        self._cmp_raw_rows[iid] = {
                            "label": label,
                            "status": st,
                            "val_a": raw_a,
                            "val_b": raw_b,
                            "tag": tag,
                        }
                        if first_iid is None:
                            first_iid = iid
                        if first_diff_iid is None and tag == "diff":
                            first_diff_iid = iid
                    auto_sel = first_diff_iid or first_iid
                    if auto_sel:
                        self.cmp_tree.selection_set(auto_sel)
                        self.cmp_tree.focus(auto_sel)
                        self._on_cmp_tree_select()
                    else:
                        self._clear_cmp_detail_pane()
                    if all_match:
                        self.cmp_banner.config(
                            text=f"✔ 签名完全一致！[{os.path.basename(pa)}] 与 [{os.path.basename(pb)}] 使用同一签名证书。",
                            bg=COLORS["success_bg"],
                            fg=COLORS["success"],
                        )
                    else:
                        self.cmp_banner.config(
                            text=f"✘ 签名不一致！[{os.path.basename(pa)}] 与 [{os.path.basename(pb)}] 签名证书不同，无法覆盖安装。",
                            bg=COLORS["danger_bg"],
                            fg=COLORS["danger"],
                        )

                self.root.after(0, finish)
            except Exception as e:
                core.log_exception(f"[签名比对失败] A={pa} | B={pb}", e)
                err_msg = str(e)

                def on_err(msg=err_msg):
                    self.btn_compare.configure(state="normal")
                    self._set_busy(False, "比对失败")
                    self.cmp_banner.config(text=f"✘ 比对出错：{msg}", bg=COLORS["danger_bg"], fg=COLORS["danger"])
                    self._show_error("比对失败", msg)

                self.root.after(0, on_err)

        threading.Thread(target=worker, daemon=True).start()

    # =========================================================================
    # Tab 5: 密钥库维护与格式转换
    # =========================================================================
    def _build_maint_tab(self):
        top_card = ttk.LabelFrame(self.tab_maint, text="选择要维护的密钥库（JKS / PKCS12）", style="Card.TLabelframe")
        top_card.pack(fill="x")
        top_card.columnconfigure(1, weight=1)
        top_card.columnconfigure(3, weight=1)

        self.maint_ks_path = tk.StringVar()
        self.maint_storepass = tk.StringVar()
        self.maint_alias = tk.StringVar()
        self.maint_keypass = tk.StringVar()
        self.maint_show_pwd = tk.BooleanVar(value=False)

        ttk.Label(top_card, text="预设快选：", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=3)
        m_pcb = ttk.Combobox(top_card, state="readonly", width=26)
        m_pcb.grid(row=0, column=1, sticky="w", pady=3)
        m_pcb.bind("<<ComboboxSelected>>", lambda _e: self._on_profile_combo(m_pcb, "maint"))
        self._profile_combos.append(m_pcb)
        ttk.Checkbutton(top_card, text="显示密码", variable=self.maint_show_pwd, command=self._toggle_maint_pwd).grid(row=0, column=3, sticky="e", pady=3)

        ttk.Label(top_card, text="密钥库文件：", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=3)
        ks_r = ttk.Frame(top_card, style="Card.TFrame")
        ks_r.grid(row=1, column=1, columnspan=3, sticky="ew", pady=3)
        ks_r.columnconfigure(0, weight=1)
        ttk.Entry(ks_r, textvariable=self.maint_ks_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(ks_r, text="选择...", width=9, command=self._browse_maint_ks).grid(row=0, column=1, padx=(6, 0))

        ttk.Label(top_card, text="密钥库密码：", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=3)
        self.maint_sp_entry = ttk.Entry(top_card, textvariable=self.maint_storepass, show="*")
        self.maint_sp_entry.grid(row=2, column=1, sticky="ew", padx=(0, 12), pady=3)

        ttk.Label(top_card, text="目标别名：", style="Card.TLabel").grid(row=2, column=2, sticky="w", pady=3)
        al_r = ttk.Frame(top_card, style="Card.TFrame")
        al_r.grid(row=2, column=3, sticky="ew", pady=3)
        al_r.columnconfigure(0, weight=1)
        self.maint_alias_cb = ttk.Combobox(al_r, textvariable=self.maint_alias)
        self.maint_alias_cb.grid(row=0, column=0, sticky="ew")
        ttk.Button(al_r, text="读取别名", width=9, command=lambda: self._load_aliases_into_combo(self.maint_ks_path.get().strip(), self.maint_storepass.get(), self.maint_alias_cb, self.maint_alias)).grid(row=0, column=1, padx=(6, 0))

        ttk.Label(top_card, text="当前别名密码：", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=3)
        self.maint_kp_entry = ttk.Entry(top_card, textvariable=self.maint_keypass, show="*")
        self.maint_kp_entry.grid(row=3, column=1, sticky="ew", padx=(0, 12), pady=3)
        ttk.Label(top_card, text="（留空默认同密钥库密码；改别名密码/改别名/互转时使用）", style="CardMuted.TLabel").grid(row=3, column=2, columnspan=2, sticky="w", pady=3)

        # 功能子页签
        ops_nb = ttk.Notebook(self.tab_maint)
        ops_nb.pack(fill="x", pady=8)

        # 5.1 JKS <-> PKCS12 互转
        t_conv = ttk.Frame(ops_nb, padding=10, style="Card.TFrame")
        ops_nb.add(t_conv, text="  1. JKS ⇄ PKCS12 格式互转  ")
        t_conv.columnconfigure(1, weight=1)

        self.conv_target_type = tk.StringVar(value="PKCS12")
        self.conv_out_path = tk.StringVar()
        self.conv_dest_pass = tk.StringVar()

        ttk.Label(t_conv, text="目标格式：", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=4)
        cf_row = ttk.Frame(t_conv, style="Card.TFrame")
        cf_row.grid(row=0, column=1, sticky="ew", pady=4)
        cb_fmt = ttk.Combobox(cf_row, textvariable=self.conv_target_type, values=["PKCS12", "JKS"], state="readonly", width=12)
        cb_fmt.pack(side="left")
        cb_fmt.bind("<<ComboboxSelected>>", lambda _e: self._auto_fill_maint_convert_out())
        ttk.Label(cf_row, text="  目标密码 (留空同原密码)：", style="Card.TLabel").pack(side="left")
        ttk.Entry(cf_row, textvariable=self.conv_dest_pass, show="*", width=22).pack(side="left")

        ttk.Label(t_conv, text="输出路径：", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        co_row = ttk.Frame(t_conv, style="Card.TFrame")
        co_row.grid(row=1, column=1, sticky="ew", pady=4)
        co_row.columnconfigure(0, weight=1)
        ttk.Entry(co_row, textvariable=self.conv_out_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(co_row, text="另存为...", width=9, command=self._browse_conv_out).grid(row=0, column=1, padx=(6, 0))
        ttk.Button(t_conv, text="▶ 开始格式转换", style="Primary.TButton", command=self._run_convert_keystore).grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 0))

        # 5.2 修改密码 / 重命名 / 删除别名
        t_pwd = ttk.Frame(ops_nb, padding=10, style="Card.TFrame")
        ops_nb.add(t_pwd, text="  2. 改密 / 重命名 / 删除别名  ")
        t_pwd.columnconfigure(1, weight=1)

        self.maint_new_storepass = tk.StringVar()
        self.maint_new_keypass = tk.StringVar()
        self.maint_new_alias = tk.StringVar()

        ttk.Label(t_pwd, text="新密钥库密码：", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(t_pwd, textvariable=self.maint_new_storepass, show="*").grid(row=0, column=1, sticky="ew", padx=8, pady=4)
        ttk.Button(t_pwd, text="修改密钥库密码", width=16, command=self._run_change_storepass).grid(row=0, column=2, pady=4)

        ttk.Label(t_pwd, text="新别名密钥密码：", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(t_pwd, textvariable=self.maint_new_keypass, show="*").grid(row=1, column=1, sticky="ew", padx=8, pady=4)
        ttk.Button(t_pwd, text="修改别名密码", width=16, command=self._run_change_keypass).grid(row=1, column=2, pady=4)

        ttk.Label(t_pwd, text="新别名名称：", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(t_pwd, textvariable=self.maint_new_alias).grid(row=2, column=1, sticky="ew", padx=8, pady=4)
        ttk.Button(t_pwd, text="重命名当前别名", width=16, command=self._run_rename_alias).grid(row=2, column=2, pady=4)

        ttk.Label(t_pwd, text="危险操作：", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=(8, 2))
        ttk.Button(t_pwd, text="🗑 删除当前选中别名", command=self._run_delete_alias).grid(row=3, column=1, sticky="w", padx=8, pady=(8, 2))

        # 5.3 导出证书
        t_exp = ttk.Frame(ops_nb, padding=10, style="Card.TFrame")
        ops_nb.add(t_exp, text="  3. 导出证书 (.cer / .pem)  ")
        t_exp.columnconfigure(1, weight=1)

        self.exp_cert_fmt = tk.StringVar(value="PEM (.pem 文本)")
        self.exp_cert_path = tk.StringVar()

        ttk.Label(t_exp, text="导出格式：", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=4)
        cb_ec = ttk.Combobox(t_exp, textvariable=self.exp_cert_fmt, values=["PEM (.pem 文本)", "DER (.cer 二进制)"], state="readonly", width=22)
        cb_ec.grid(row=0, column=1, sticky="w", pady=4)
        cb_ec.bind("<<ComboboxSelected>>", lambda _e: self._auto_fill_exp_cert_out())

        ttk.Label(t_exp, text="保存路径：", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=4)
        eo_row = ttk.Frame(t_exp, style="Card.TFrame")
        eo_row.grid(row=1, column=1, sticky="ew", pady=4)
        eo_row.columnconfigure(0, weight=1)
        ttk.Entry(eo_row, textvariable=self.exp_cert_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(eo_row, text="另存为...", width=9, command=self._browse_exp_cert_out).grid(row=0, column=1, padx=(6, 0))
        ttk.Button(t_exp, text="▶ 导出公钥证书", style="Primary.TButton", command=self._run_export_cert).grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 0))

        # 日志区
        log_card = ttk.LabelFrame(self.tab_maint, text="维护操作日志", style="Card.TLabelframe")
        log_card.pack(fill="both", expand=True)
        self.maint_log = scrolledtext.ScrolledText(
            log_card,
            height=10,
            font=self.mono_font,
            bg=COLORS["log_bg"],
            fg=COLORS["log_fg"],
            relief="flat",
            state="disabled",
            wrap="word",
        )
        self.maint_log.pack(fill="both", expand=True)

    def _toggle_maint_pwd(self):
        ch = "" if self.maint_show_pwd.get() else "*"
        self.maint_sp_entry.configure(show=ch)
        self.maint_kp_entry.configure(show=ch)

    def _browse_maint_ks(self):
        path = filedialog.askopenfilename(
            title="选择密钥库文件",
            initialdir=self._get_last_dir("jks"),
            filetypes=[("Keystore 文件", "*.jks *.keystore *.p12 *.pfx"), ("所有文件", "*.*")],
        )
        if path:
            self._remember_dir("jks", path)
            self.maint_ks_path.set(os.path.normpath(path))
            if path.lower().endswith((".p12", ".pfx")):
                self.conv_target_type.set("JKS")
            else:
                self.conv_target_type.set("PKCS12")
            self._auto_fill_maint_convert_out()
            self._auto_fill_exp_cert_out()

    def _auto_fill_maint_convert_out(self):
        src = self.maint_ks_path.get().strip()
        if not src:
            return
        stem = os.path.splitext(src)[0]
        ext = ".p12" if self.conv_target_type.get() == "PKCS12" else ".jks"
        out = f"{stem}_converted{ext}" if src.lower().endswith(ext) else f"{stem}{ext}"
        self.conv_out_path.set(out)

    def _browse_conv_out(self):
        ext = ".p12" if self.conv_target_type.get() == "PKCS12" else ".jks"
        path = filedialog.asksaveasfilename(
            title="选择转换后保存路径",
            initialdir=self._get_last_dir("jks"),
            defaultextension=ext,
            initialfile=os.path.basename(self.conv_out_path.get() or f"converted{ext}"),
        )
        if path:
            self.conv_out_path.set(os.path.normpath(path))

    def _auto_fill_exp_cert_out(self):
        src = self.maint_ks_path.get().strip()
        if not src:
            return
        stem = os.path.splitext(src)[0]
        ext = ".pem" if self.exp_cert_fmt.get().startswith("PEM") else ".cer"
        self.exp_cert_path.set(f"{stem}{ext}")

    def _browse_exp_cert_out(self):
        ext = ".pem" if self.exp_cert_fmt.get().startswith("PEM") else ".cer"
        path = filedialog.asksaveasfilename(
            title="选择导出证书路径",
            initialdir=self._get_last_dir("export"),
            defaultextension=ext,
            initialfile=os.path.basename(self.exp_cert_path.get() or f"cert{ext}"),
        )
        if path:
            self._remember_dir("export", path)
            self.exp_cert_path.set(os.path.normpath(path))

    def _exec_keytool_maint(self, title: str, cmd: list, success_msg: str, on_success=None):
        masked, skip = [], False
        for t in cmd:
            if skip:
                masked.append("******")
                skip = False
            else:
                masked.append(t)
                if t in ("-storepass", "-keypass", "-new", "-srcstorepass", "-deststorepass", "-srckeypass", "-destkeypass"):
                    skip = True
        self._append_log(self.maint_log, f"[{datetime.now().strftime('%H:%M:%S')}] 开始执行：{title}")
        self._append_log(self.maint_log, "  命令: " + " ".join(f'"{x}"' if " " in x else x for x in masked))
        self._set_busy(True, f"正在执行：{title}...")

        def worker():
            try:
                rc, out_b, err_b = core.run_process(cmd)
                out_s, err_s = core.decode_bytes(out_b), core.decode_bytes(err_b)

                def done():
                    self._set_busy(False, f"{title}完成" if rc == 0 else f"{title}失败")
                    if out_s.strip():
                        self._append_log(self.maint_log, out_s.strip())
                    if err_s.strip():
                        self._append_log(self.maint_log, err_s.strip())
                    if rc == 0:
                        self._append_log(self.maint_log, f"✔ {success_msg}\n" + "-" * 60)
                        if on_success:
                            on_success()
                        messagebox.showinfo("操作成功", success_msg)
                    else:
                        core.log_error(f"[密钥库维护失败] op={title} | 退出码={rc}\n{err_s or out_s}")
                        self._append_log(self.maint_log, f"✘ 执行失败 (退出码 {rc})\n" + "-" * 60)
                        self._show_error("操作失败", f"{title}失败（退出码 {rc}），请查看下方日志。")

                self.root.after(0, done)
            except Exception as e:
                core.log_exception(f"[密钥库维护异常] op={title}", e)
                err_msg = str(e)

                def on_err(msg=err_msg):
                    self._set_busy(False, f"{title}异常")
                    self._append_log(self.maint_log, f"✘ 异常：{msg}\n" + "-" * 60)
                    self._show_error("执行异常", msg)

                self.root.after(0, on_err)

        threading.Thread(target=worker, daemon=True).start()

    def _validate_maint_base(self, need_alias: bool = False):
        keytool = self.tool_paths.get("keytool", "")
        ks = self.maint_ks_path.get().strip()
        sp = self.maint_storepass.get()
        alias = self.maint_alias.get().strip()
        kp = self.maint_keypass.get() or sp
        if not keytool or not os.path.isfile(keytool):
            messagebox.showerror("缺少工具", "未找到 keytool。")
            return None
        if not ks or not os.path.isfile(ks):
            messagebox.showwarning("提示", "请选择有效的密钥库文件。")
            return None
        if not sp:
            messagebox.showwarning("提示", "请输入当前密钥库密码。")
            return None
        if need_alias and not alias:
            messagebox.showwarning("提示", "请先填写或点击「读取别名」选择目标别名。")
            return None
        return keytool, ks, sp, alias, kp

    def _run_convert_keystore(self):
        base = self._validate_maint_base(need_alias=False)
        if not base:
            return
        keytool, ks, sp, alias, kp = base
        outp = self.conv_out_path.get().strip()
        dest_type = self.conv_target_type.get()
        dest_pass = self.conv_dest_pass.get() or sp
        if not outp:
            messagebox.showwarning("提示", "请指定输出文件路径。")
            return
        if os.path.exists(outp):
            if not messagebox.askyesno("覆盖确认", f"目标文件已存在，确定删除并重新生成吗？\n{outp}"):
                return
            os.remove(outp)
        cmd = [
            keytool, "-importkeystore", "-J-Duser.language=en", "-J-Duser.country=US",
            "-srckeystore", ks, "-destkeystore", outp,
            "-srcstorepass", sp, "-deststorepass", dest_pass,
            "-deststoretype", dest_type, "-noprompt",
        ]
        if alias:
            cmd.extend(["-srcalias", alias, "-srckeypass", kp])
        self._exec_keytool_maint(f"转换为 {dest_type}", cmd, f"已成功转换为 {dest_type}：\n{outp}")

    def _run_change_storepass(self):
        base = self._validate_maint_base(need_alias=False)
        if not base:
            return
        keytool, ks, sp, _, _ = base
        new_sp = self.maint_new_storepass.get()
        if len(new_sp) < 6:
            messagebox.showwarning("提示", "新密钥库密码长度不能少于 6 位。")
            return
        cmd = [keytool, "-storepasswd", "-J-Duser.language=en", "-J-Duser.country=US", "-keystore", ks, "-storepass", sp, "-new", new_sp]
        self._exec_keytool_maint("修改密钥库密码", cmd, "密钥库密码已修改成功。", on_success=lambda: self.maint_storepass.set(new_sp))

    def _run_change_keypass(self):
        base = self._validate_maint_base(need_alias=True)
        if not base:
            return
        keytool, ks, sp, alias, kp = base
        new_kp = self.maint_new_keypass.get()
        if len(new_kp) < 6:
            messagebox.showwarning("提示", "新别名密钥密码长度不能少于 6 位。")
            return
        cmd = [keytool, "-keypasswd", "-J-Duser.language=en", "-J-Duser.country=US", "-keystore", ks, "-storepass", sp, "-alias", alias, "-keypass", kp, "-new", new_kp]
        self._exec_keytool_maint("修改别名密码", cmd, f"别名「{alias}」密码已修改成功。", on_success=lambda: self.maint_keypass.set(new_kp))

    def _run_rename_alias(self):
        base = self._validate_maint_base(need_alias=True)
        if not base:
            return
        keytool, ks, sp, alias, kp = base
        new_al = self.maint_new_alias.get().strip()
        if not new_al:
            messagebox.showwarning("提示", "请输入新别名名称。")
            return
        cmd = [keytool, "-changealias", "-J-Duser.language=en", "-J-Duser.country=US", "-keystore", ks, "-storepass", sp, "-alias", alias, "-destalias", new_al, "-keypass", kp]
        self._exec_keytool_maint("重命名别名", cmd, f"别名「{alias}」已重命名为「{new_al}」。", on_success=lambda: self.maint_alias.set(new_al))

    def _run_delete_alias(self):
        base = self._validate_maint_base(need_alias=True)
        if not base:
            return
        keytool, ks, sp, alias, _ = base
        if not messagebox.askyesno("高危操作确认", f"确定从以下密钥库中永久删除别名「{alias}」吗？\n\n{ks}\n\n删除后无法恢复，建议先备份原文件！"):
            return
        cmd = [keytool, "-delete", "-J-Duser.language=en", "-J-Duser.country=US", "-keystore", ks, "-storepass", sp, "-alias", alias]
        self._exec_keytool_maint("删除别名", cmd, f"已从密钥库删除别名「{alias}」。", on_success=lambda: self.maint_alias.set(""))

    def _run_export_cert(self):
        base = self._validate_maint_base(need_alias=True)
        if not base:
            return
        keytool, ks, sp, alias, _ = base
        outp = self.exp_cert_path.get().strip()
        if not outp:
            messagebox.showwarning("提示", "请指定导出证书的保存路径。")
            return
        is_pem = self.exp_cert_fmt.get().startswith("PEM")
        cmd = [keytool, "-exportcert", "-J-Duser.language=en", "-J-Duser.country=US", "-keystore", ks, "-storepass", sp, "-alias", alias, "-file", outp]
        if is_pem:
            cmd.append("-rfc")
        self._exec_keytool_maint("导出证书", cmd, f"证书已导出至：\n{outp}")


def _parse_startup_args(argv: list):
    """解析右键菜单或命令行启动参数：--info <path> | --sign <path> | --minimized | <path>。"""
    if not argv:
        return None
    if len(argv) >= 2 and argv[0] in ("--info", "-i"):
        return ("info", argv[1])
    if len(argv) >= 2 and argv[0] in ("--sign", "-s"):
        return ("sign", argv[1])
    if argv[0] in ("--minimized", "-m", "--tray"):
        return ("minimized", "")
    if os.path.isfile(argv[0]):
        return ("info", argv[0])
    return None


def main():
    core.setup_logging()
    core.enable_windows_dpi_awareness()
    startup_action = _parse_startup_args(sys.argv[1:])

    # 单实例检查：如果已有主实例在运行，直接转发动作并唤醒已有窗口，不重复打开新窗口
    act_mode, act_path = startup_action if startup_action else ("focus", "")
    if core.send_to_existing_instance(act_mode, act_path):
        return

    start_minimized = act_mode == "minimized"
    if start_minimized:
        startup_action = None

    try:
        root = tk.Tk()
        if start_minimized:
            root.withdraw()

        def _tk_exception_handler(exc_type, exc_val, exc_tb):
            tb_text = "".join(traceback.format_exception(exc_type, exc_val, exc_tb))
            core.get_logger().error("未捕获的界面回调异常:\n%s", tb_text.rstrip())
            try:
                messagebox.showerror(
                    "程序运行异常",
                    f"操作发生未预期的异常：\n{exc_val}\n\n完整堆栈已写入错误日志：\n{core.get_error_log_path()}",
                )
            except Exception:
                pass

        root.report_callback_exception = _tk_exception_handler
        JksDesktopApp(root, startup_action=startup_action, start_minimized=start_minimized)
        root.mainloop()
    except Exception as e:
        core.log_exception("程序启动或主循环发生致命异常", e)
        raise


if __name__ == "__main__":
    main()
