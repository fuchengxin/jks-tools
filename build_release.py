#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_release.py - JKS 密钥与签名工具 一键测试、审计与发版打包脚本

用法：
  python -X utf8 build_release.py                     # 构建轻量版 + 便携全功能包 + version.json
  python -X utf8 build_release.py --exe-only          # 仅构建轻量版 jks_tool.exe + version.json（日常修 Bug 推荐）
  python -X utf8 build_release.py --notes "更新说明"   # 自定义写入 version.json 的 changelog
  python -X utf8 build_release.py --repo fuchengxin/jks-tools
"""

import argparse
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
import zipfile

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import jks_core as core  # noqa: E402
import jks_tool  # noqa: E402

try:
    from PIL import Image, ImageDraw
except ImportError:
    Image = None
    ImageDraw = None

DEFAULT_JDK_HOME = r"C:\Program Files\Java\jdk-11.0.2"
DEFAULT_BUILD_TOOLS_DIR = r"D:\Android\AndroidSDK\build-tools\36.1.0"
DEFAULT_PLATFORM_TOOLS_DIR = r"D:\Android\AndroidSDK\platform-tools"
TMP_DIR = os.path.join(ROOT_DIR, "_build_tmp")
GH_BASE = "https" + "://github.com"
HTTP_LOCAL = "http" + "://127.0.0.1"


def dir_size_mb(path: str) -> float:
    total = 0
    for r, _, files in os.walk(path):
        for fn in files:
            total += os.path.getsize(os.path.join(r, fn))
    return total / (1024 * 1024)


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def generate_icon(ico_path: str):
    if Image is None or ImageDraw is None:
        raise RuntimeError("缺少 Pillow 库，无法生成程序图标（可执行 pip install pillow）。")
    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([14, 14, 242, 242], radius=48, fill=(37, 99, 235, 255))
    draw.rounded_rectangle([22, 22, 234, 234], radius=42, outline=(96, 165, 250, 255), width=4)
    shield = [(128, 44), (196, 70), (196, 132), (178, 178), (128, 212), (78, 178), (60, 132), (60, 70)]
    draw.polygon(shield, fill=(255, 255, 255, 245))
    key_color = (29, 78, 216, 255)
    draw.ellipse([102, 78, 154, 130], fill=key_color)
    draw.ellipse([116, 92, 140, 116], fill=(255, 255, 255, 255))
    draw.rounded_rectangle([120, 122, 136, 184], radius=5, fill=key_color)
    draw.rounded_rectangle([134, 146, 154, 158], radius=3, fill=key_color)
    draw.rounded_rectangle([134, 166, 150, 178], radius=3, fill=key_color)
    img.save(ico_path, format="ICO", sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])


def audit_widget_tree(parent, tab_name, issues, path=""):
    try:
        pw = parent.winfo_width()
        ph = parent.winfo_height()
        px = parent.winfo_rootx()
        py = parent.winfo_rooty()
    except Exception:
        return

    for child in parent.winfo_children():
        if not child.winfo_ismapped():
            continue
        cls = child.winfo_class()
        try:
            cw = child.winfo_width()
            ch = child.winfo_height()
            crw = child.winfo_reqwidth()
            crh = child.winfo_reqheight()
            cx = child.winfo_rootx()
            cy = child.winfo_rooty()
        except Exception:
            continue

        txt = ""
        try:
            txt = str(child.cget("text"))[:24]
        except Exception:
            pass
        cpath = f"{path}/{cls}({txt})" if txt else f"{path}/{cls}"
        is_canvas_child = parent.winfo_class() == "Canvas"

        if not is_canvas_child and pw > 10 and (cx + cw) > (px + pw + 2):
            issues.append(f"[{tab_name}] RIGHT_CLIP +{(cx + cw) - (px + pw)}px: {cpath}")
        if not is_canvas_child and ph > 10 and (cy + ch) > (py + ph + 2):
            issues.append(f"[{tab_name}] BOTTOM_CLIP +{(cy + ch) - (py + ph)}px: {cpath}")
        if cls in ("TButton", "Button", "TCheckbutton", "TRadiobutton", "TLabel", "Label", "TCombobox") and cw + 2 < crw:
            issues.append(f"[{tab_name}] WIDTH_SQUEEZED -{crw - cw}px: {cpath} (w={cw} < req_w={crw})")
        if cls in ("TButton", "Button", "TCheckbutton", "TRadiobutton", "TLabel", "Label", "TEntry", "TCombobox") and ch + 2 < crh:
            issues.append(f"[{tab_name}] HEIGHT_SQUEEZED -{crh - ch}px: {cpath} (h={ch} < req_h={crh})")

        audit_widget_tree(child, tab_name, issues, cpath)


def run_update_unit_tests():
    print("=== 1. Running GitHub update module unit tests ===")
    slug = core.DEFAULT_UPDATE_REPO
    assert slug == "fuchengxin/jks-tools"
    assert core.validate_repo_slug(slug) == slug
    assert core.validate_repo_slug(f"{GH_BASE}/{slug}.git/") == slug
    assert core.validate_repo_slug("bad-repo") == ""

    assert core.parse_semver("v1.4.7") == (1, 4, 7)
    assert core.is_newer_version("1.4.8", "1.4.7") is True
    assert core.is_newer_version("v1.4.7", "1.4.7") is False
    assert core.is_newer_version("1.4.6", "1.4.7") is False
    assert core.is_newer_version("2.0", "1.9.9") is True

    test_exe_url = f"{GH_BASE}/{slug}/releases/latest/download/jks_tool.exe"
    mirror = "https" + "://mirror.example.invalid"
    assert core.apply_mirror_prefix(test_exe_url, "") == test_exe_url
    assert core.apply_mirror_prefix(test_exe_url, mirror) == f"{mirror}/" + test_exe_url
    assert core.apply_mirror_prefix(test_exe_url, f"{mirror}/") == f"{mirror}/" + test_exe_url

    # Local mock HTTP server test for download + magic bytes + SHA256 verification
    fake_exe = b"MZ" + os.urandom(4096)
    fake_sha = hashlib.sha256(fake_exe).hexdigest()
    bad_html = b"<html>404 Not Found</html>"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/good.exe":
                self.send_response(200)
                self.send_header("Content-Length", str(len(fake_exe)))
                self.end_headers()
                self.wfile.write(fake_exe)
            elif self.path == "/bad.exe":
                self.send_response(200)
                self.send_header("Content-Length", str(len(bad_html)))
                self.end_headers()
                self.wfile.write(bad_html)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *_args):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    try:
        with tempfile.TemporaryDirectory(prefix="jks_upd_test_") as td:
            dst = os.path.join(td, "jks_tool_new.exe")
            seen = []
            core.download_file_with_progress(
                f"{HTTP_LOCAL}:{port}/good.exe",
                dst,
                expected_sha256=fake_sha,
                progress_cb=lambda d, tot: seen.append((d, tot)),
                magic_bytes=b"MZ",
            )
            assert os.path.isfile(dst) and open(dst, "rb").read() == fake_exe
            assert seen and seen[-1] == (len(fake_exe), len(fake_exe))

            # Wrong SHA256 must fail and remove .part
            bad_dst = os.path.join(td, "wrong_sha.exe")
            try:
                core.download_file_with_progress(
                    f"{HTTP_LOCAL}:{port}/good.exe",
                    bad_dst,
                    expected_sha256="0" * 64,
                    magic_bytes=b"MZ",
                )
                raise AssertionError("Expected SHA256 failure!")
            except RuntimeError as e:
                assert "SHA256" in str(e)
            assert not os.path.exists(bad_dst) and not os.path.exists(bad_dst + ".part")

            # Bad magic bytes must fail
            html_dst = os.path.join(td, "html.exe")
            try:
                core.download_file_with_progress(
                    f"{HTTP_LOCAL}:{port}/bad.exe",
                    html_dst,
                    magic_bytes=b"MZ",
                )
                raise AssertionError("Expected magic byte failure!")
            except RuntimeError as e:
                assert "格式异常" in str(e)
            assert not os.path.exists(html_dst)
    finally:
        httpd.shutdown()
        httpd.server_close()

    # Check PS1 script syntax quoting with spaces, Chinese, single quote
    ps1 = core.build_self_update_ps1_content(
        r"D:\测试 目录\O'Reilly\jks_tool_new.exe",
        r"D:\测试 目录\O'Reilly\jks_tool.exe",
        wait_pid=12345,
        relaunch=True,
    )
    assert "O''Reilly" in ps1 and "$oldPid = 12345" in ps1 and "Start-Process" in ps1

    # Check load_full_config default update section
    cfg = core.load_full_config()
    assert cfg["update"]["repo"] == core.DEFAULT_UPDATE_REPO or cfg["update"]["repo"]
    assert isinstance(cfg["update"]["auto_check"], bool)
    print("  Update engine unit tests PASSED!")


def run_ui_audit():
    core.enable_windows_dpi_awareness()
    print("=== 2. Running full 5-tab + Header + ToolSettingsDialog + UpdateDialog layout audit ===")
    slug = core.DEFAULT_UPDATE_REPO
    sample_upd = {
        "has_update": True,
        "local_version": core.APP_VERSION,
        "remote_version": "9.9.9",
        "local_tools_version": core.TOOLS_VERSION,
        "remote_tools_version": core.TOOLS_VERSION,
        "tools_changed": False,
        "exe_url": f"{GH_BASE}/{slug}/releases/latest/download/jks_tool.exe",
        "exe_sha256": "0" * 64,
        "portable_url": f"{GH_BASE}/{slug}/releases/download/v9.9.9/jks_tool_portable_v9.9.9.zip",
        "portable_sha256": "0" * 64,
        "changelog": "1. 测试更新日志展示\n2. 验证弹窗居中与无挤压截断",
        "release_url": f"{GH_BASE}/{slug}/releases/latest",
        "repo": slug,
    }

    for w, h in [(1160, 900), (960, 720), (860, 640), (820, 560)]:
        root = tk.Tk()
        app = jks_tool.JksDesktopApp(root, enable_background_services=False)
        root.geometry(f"{w}x{h}+20+20")
        root.update()

        issues = []
        audit_widget_tree(app.header_bar, "Header", issues, "Header")
        audit_widget_tree(app.notebook.nav_shell, "NavBar", issues, "NavBar")
        audit_widget_tree(app.statusbar, "Statusbar", issues, "Statusbar")

        for idx, tname in enumerate(["Tab1_Gen", "Tab2_Info", "Tab3_Sign", "Tab4_Cmp", "Tab5_Maint"]):
            app.notebook.select(idx)
            root.update()
            app._refresh_active_tab_scroll()
            root.update()
            page = app.notebook.current_page()
            content = page.content
            if content.winfo_reqwidth() > page.canvas.winfo_width() + 2:
                issues.append(f"[{tname}] CONTENT_WIDER_THAN_CANVAS req={content.winfo_reqwidth()} canvas={page.canvas.winfo_width()}")
            audit_widget_tree(content, tname, issues, tname)

        if w == 1160:
            dlg_set = jks_tool.ToolSettingsDialog(
                root, app.tool_paths, True, False, app.update_cfg, lambda *_: None
            )
            dlg_set.update()
            audit_widget_tree(dlg_set, "SettingsDlg", issues, "SettingsDlg")
            dlg_set.destroy()

            dlg_upd = jks_tool.UpdateDialog(root, app, sample_upd)
            dlg_upd.update()
            audit_widget_tree(dlg_upd, "UpdateDlg", issues, "UpdateDlg")
            dlg_upd.destroy()

        root.destroy()
        print(f"  AUDIT {w}x{h}: {len(issues)} issues")
        for it in issues:
            print("   ", it)
        assert not issues, f"Layout issues remain at {w}x{h}!"
    print("  UI AUDIT PASSED!")


def build_portable_tools(stage_dir: str, jdk_home: str, build_tools_dir: str, platform_tools_dir: str):
    tools_dir = os.path.join(stage_dir, "tools")
    jre_dir = os.path.join(tools_dir, "jre")
    bt_dir = os.path.join(tools_dir, "build-tools")
    pt_dir = os.path.join(tools_dir, "platform-tools")
    if os.path.exists(tools_dir):
        shutil.rmtree(tools_dir)
    os.makedirs(bt_dir, exist_ok=True)
    os.makedirs(pt_dir, exist_ok=True)

    print("=== 3. Building minimal JRE via jlink ===")
    jlink = os.path.join(jdk_home, "bin", "jlink.exe")
    assert os.path.isfile(jlink), f"未找到 jlink: {jlink}"
    modules = ",".join([
        "java.base",
        "java.logging",
        "java.xml",
        "jdk.crypto.ec",
        "jdk.crypto.cryptoki",
        "jdk.crypto.mscapi",
        "jdk.jartool",
    ])
    res = subprocess.run([
        jlink,
        "--module-path", os.path.join(jdk_home, "jmods"),
        "--add-modules", modules,
        "--output", jre_dir,
        "--strip-debug",
        "--no-header-files",
        "--no-man-pages",
        "--compress=2",
    ], capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(f"jlink failed ({res.returncode}): {core.decode_bytes(res.stderr) or core.decode_bytes(res.stdout)}")
    print(f"  Minimal JRE created: {dir_size_mb(jre_dir):.2f} MB")

    copies = [
        (os.path.join(build_tools_dir, "lib", "apksigner.jar"), os.path.join(bt_dir, "apksigner.jar")),
        (os.path.join(build_tools_dir, "zipalign.exe"), os.path.join(bt_dir, "zipalign.exe")),
        (os.path.join(build_tools_dir, "aapt2.exe"), os.path.join(bt_dir, "aapt2.exe")),
        (os.path.join(platform_tools_dir, "adb.exe"), os.path.join(pt_dir, "adb.exe")),
        (os.path.join(platform_tools_dir, "AdbWinApi.dll"), os.path.join(pt_dir, "AdbWinApi.dll")),
        (os.path.join(platform_tools_dir, "AdbWinUsbApi.dll"), os.path.join(pt_dir, "AdbWinUsbApi.dll")),
    ]
    for src, dst in copies:
        assert os.path.isfile(src), f"缺少便携工具源文件: {src}"
        shutil.copy2(src, dst)
    print(f"  total tools/: {dir_size_mb(tools_dir):.2f} MB")


def verify_portable_clean_env(stage_dir: str):
    print("=== 4. Verifying portable tools/ in clean environment ===")
    bundled = core.discover_bundled_tools(stage_dir)
    for k in core.TOOL_KEYS:
        assert bundled[k] and os.path.isfile(bundled[k]), f"Bundled tool missing: {k}"
    clean_env = {
        k: os.environ[k]
        for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "COMSPEC")
        if k in os.environ
    }
    clean_env["PATH"] = ""
    for label, cmd in [
        ("java", [bundled["java"], "-version"]),
        ("keytool", [bundled["keytool"], "-help"]),
        ("aapt2", [bundled["aapt2"], "version"]),
        ("adb", [bundled["adb"], "version"]),
        ("apksigner", core.build_apksigner_cmd(bundled, ["--version"])),
    ]:
        r = subprocess.run(cmd, env=clean_env, capture_output=True, timeout=30)
        assert r.returncode == 0, f"Clean-env check failed for {label}: {r.returncode}"
    print("  Clean-env portable toolchain smoke check PASSED!")


def build_exe(ico_path: str) -> str:
    print(f"=== 5. Building D:\\ai\\jks-tool\\jks_tool.exe (v{core.APP_VERSION}) ===")
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--windowed",
        "--name", "jks_tool",
        "--paths", ROOT_DIR,
        "--icon", ico_path,
        "--add-data", f"{ico_path};.",
        "--hidden-import", "certifi",
        "--collect-data", "certifi",
        "--distpath", ROOT_DIR,
        "--workpath", os.path.join(TMP_DIR, "build"),
        "--specpath", TMP_DIR,
        os.path.join(ROOT_DIR, "jks_tool.py"),
    ]
    res = subprocess.run(cmd)
    if res.returncode != 0:
        raise RuntimeError(f"PyInstaller exited with code {res.returncode}")

    exe_path = os.path.join(ROOT_DIR, "jks_tool.exe")
    assert os.path.isfile(exe_path)
    print(f"  Built {exe_path} ({os.path.getsize(exe_path) / (1024 * 1024):.2f} MB)")
    return exe_path


def package_portable_zip(stage_dir: str, exe_path: str, out_dir: str, repo: str) -> str:
    print("=== 6. Packaging portable zip ===")
    shutil.copy2(exe_path, os.path.join(stage_dir, "jks_tool.exe"))

    readme = f"""JKS 密钥与签名工具 v{core.APP_VERSION}（绿色便携全功能版）
============================================================

【开箱即用】
本压缩包已内置运行所需的全部工具链（位于同级 tools\\ 目录）：
  • 精简 JRE 11（含 java / keytool / jarsigner）
  • Android Build-Tools 36.1.0（apksigner / zipalign 16KB / aapt2）
  • Android Platform-Tools（adb 及必需 DLL）
无需安装 Python、JDK 或 Android SDK，解压即可使用全部 5 大功能。

【使用方法】
1. 请先将整个文件夹解压到固定目录（例如 D:\\Tools\\jks_tool_portable\\），
   不要直接在压缩包预览窗口中双击运行。
2. 保持 tools\\ 文件夹与 jks_tool.exe 在同一目录，不要删除或移动 tools\\。
3. 双击 jks_tool.exe 启动；如 Windows 弹出蓝色 SmartScreen 提示框，
   点击「更多信息」→「仍要运行」即可。

【在线更新】
• 启动后会在后台静默检查 GitHub ({repo}) 是否有新版本，发现新版时在顶部与托盘提醒。
• 当内置工具链 (tools/) 无变化时，只需点击「下载并重启更新 (.exe)」即可自动完成热更新。
• 如国内下载较慢，可在顶部「⚙ 设置」中填写下载加速前缀。

【注意事项】
• 仅支持 64 位 Windows 10 / 11。
• 移动解压目录位置后，请在顶部「右键」菜单中点一次「重新注册 / 更新右键菜单」。
• 所有个人配置与加密预设保存在 %APPDATA%\\jks_desktop_tool_config.json，升级不丢失。
"""
    with open(os.path.join(stage_dir, "使用说明.txt"), "w", encoding="utf-8") as f:
        f.write(readme)

    folder_name = f"jks_tool_portable_v{core.APP_VERSION}"
    zip_path = os.path.join(out_dir, f"{folder_name}.zip")
    if os.path.isfile(zip_path):
        os.remove(zip_path)

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for r, _, files in os.walk(stage_dir):
            for fn in sorted(files):
                abs_p = os.path.join(r, fn)
                rel_p = os.path.relpath(abs_p, stage_dir)
                zf.write(abs_p, os.path.join(folder_name, rel_p))

    # Safety check: ensure no secrets / logs / source files leaked into zip
    with zipfile.ZipFile(zip_path, "r") as zf:
        for nm in zf.namelist():
            low = nm.lower()
            assert not low.endswith((".jks", ".keystore", ".p12", ".pfx", ".py", ".log")), f"Unexpected file in zip: {nm}"
            assert "/logs/" not in low.replace("\\", "/"), f"Logs leaked in zip: {nm}"

    print(f"  Created {zip_path} ({os.path.getsize(zip_path) / (1024 * 1024):.2f} MB)")
    return zip_path


def write_version_manifest(out_dir: str, repo: str, exe_path: str, zip_path: str, changelog: str):
    ver = core.APP_VERSION
    exe_sha = file_sha256(exe_path)
    portable_url = ""
    portable_sha = ""
    if zip_path and os.path.isfile(zip_path):
        zip_name = os.path.basename(zip_path)
        portable_url = f"{GH_BASE}/{repo}/releases/download/v{ver}/{zip_name}"
        portable_sha = file_sha256(zip_path)

    manifest = {
        "version": ver,
        "tools_version": core.TOOLS_VERSION,
        "exe_url": f"{GH_BASE}/{repo}/releases/latest/download/jks_tool.exe",
        "exe_sha256": exe_sha,
        "portable_url": portable_url,
        "portable_sha256": portable_sha,
        "release_url": f"{GH_BASE}/{repo}/releases/tag/v{ver}",
        "changelog": changelog,
    }
    manifest_path = os.path.join(out_dir, "version.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    print(f"  Wrote {manifest_path}")
    return manifest_path


def main():
    parser = argparse.ArgumentParser(description="JKS 工具一键构建与 GitHub Release 发版打包脚本")
    parser.add_argument("--exe-only", "--no-portable", action="store_true", help="仅构建 jks_tool.exe 和 version.json")
    parser.add_argument("--repo", default=core.DEFAULT_UPDATE_REPO, help="GitHub 仓库名 (owner/repo)")
    parser.add_argument("--notes", default="", help="写入 version.json 的更新说明")
    parser.add_argument("--notes-file", default="", help="从文本文件读取更新说明")
    parser.add_argument("--jdk-home", default=DEFAULT_JDK_HOME)
    parser.add_argument("--build-tools", default=DEFAULT_BUILD_TOOLS_DIR)
    parser.add_argument("--platform-tools", default=DEFAULT_PLATFORM_TOOLS_DIR)
    parser.add_argument("--skip-tests", action="store_true")
    parser.add_argument("--skip-audit", action="store_true")
    args = parser.parse_args()

    repo = core.validate_repo_slug(args.repo)
    if not repo:
        raise SystemExit(f"无效的 GitHub 仓库名: {args.repo}")

    changelog = args.notes.strip()
    if not changelog and args.notes_file and os.path.isfile(args.notes_file):
        with open(args.notes_file, "r", encoding="utf-8") as f:
            changelog = f.read().strip()
    if not changelog:
        changelog = f"JKS 密钥与签名工具 v{core.APP_VERSION} 发布。"

    release_dir = os.path.join(ROOT_DIR, "release", f"v{core.APP_VERSION}")
    os.makedirs(release_dir, exist_ok=True)
    os.makedirs(TMP_DIR, exist_ok=True)

    try:
        ico_path = os.path.join(TMP_DIR, "jks_tool.ico")
        generate_icon(ico_path)

        if not args.skip_tests:
            run_update_unit_tests()
        if not args.skip_audit:
            run_ui_audit()

        exe_path = build_exe(ico_path)
        release_exe = os.path.join(release_dir, "jks_tool.exe")
        shutil.copy2(exe_path, release_exe)

        zip_path = ""
        if not args.exe_only:
            stage_dir = os.path.join(TMP_DIR, "portable_stage")
            os.makedirs(stage_dir, exist_ok=True)
            build_portable_tools(stage_dir, args.jdk_home, args.build_tools, args.platform_tools)
            verify_portable_clean_env(stage_dir)
            zip_path = package_portable_zip(stage_dir, exe_path, release_dir, repo)

        manifest_path = write_version_manifest(release_dir, repo, release_exe, zip_path, changelog)
        print("\n=== RELEASE READY ===")
        print(f"产物目录: {release_dir}")
        print(f"  - {release_exe}")
        if zip_path:
            print(f"  - {zip_path}")
        print(f"  - {manifest_path}")
        print("\n上传到 GitHub Releases 步骤:")
        print(f"  1. git add -A && git commit -m \"release: v{core.APP_VERSION}\"")
        print(f"  2. git tag v{core.APP_VERSION} && git push origin main --tags")
        print(f"  3. 打开 {GH_BASE}/{repo}/releases/new ，选择标签 v{core.APP_VERSION} 并上传上述全部文件。")
        if shutil.which("gh"):
            assets = f'"{release_exe}" "{manifest_path}"' + (f' "{zip_path}"' if zip_path else "")
            print(f"  （检测到 gh CLI）或直接执行: gh release create v{core.APP_VERSION} {assets} --repo {repo} --title \"v{core.APP_VERSION}\"")
    finally:
        for d in (TMP_DIR, os.path.join(ROOT_DIR, "__pycache__")):
            if os.path.isdir(d):
                shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
