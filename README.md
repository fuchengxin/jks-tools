# JKS 密钥与签名工具 (JKS Keystore & Signing Studio)

[![Latest Release](https://img.shields.io/github/v/release/fuchengxin/jks-tools?display_name=tag)](https://github.com/fuchengxin/jks-tools/releases/latest)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D6)](#下载使用)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)](#源码运行)

面向 Android / 鸿蒙开发者的 Windows 桌面端密钥库与应用签名工具。集 **JKS / PKCS12 生成、信息与 APP 备案特征提取、APK/JAR/AAB 签名与校验、签名一致性比对、密钥库维护** 于一体，提供开箱即用的绿色便携版和内置在线更新能力。

---

## 下载使用

前往 [Releases 页面](https://github.com/fuchengxin/jks-tools/releases/latest) 下载，提供两种打包形式：

| 版本 | 文件名 | 适用场景 |
| --- | --- | --- |
| **绿色便携版（推荐）** | `jks_tool_portable_v1.0.0.zip` | 内置精简 JRE 11 + Android `build-tools 36.1.0` + `adb`，解压即用，**无需本机配置 Java / Android SDK 环境** |
| **轻量单文件版** | `jks_tool.exe` | 体积小巧，适合本机已安装 JDK 与 Android SDK 的开发机（自动探测工具链路径） |

> 仅支持 64 位 Windows 10 / 11。

---

## 核心功能

### 1. 🔑 生成 JKS / PKCS12 密钥库
- 可视化生成 JKS 或 PKCS12 密钥库，支持自定义别名、有效期与证书信息
- 一键生成可直接粘贴的 Gradle `signingConfigs` 配置代码
- 支持保存为项目签名预设，密码使用 **Windows DPAPI** 本机加密存储

### 2. 🔍 提取信息 & APP 备案特征
- 支持解析 **JKS / Keystore / PKCS12 / 证书（`.cer` / `.pem`）**
- 支持深度解析 **Android APK（V1 / V2 / V3 / V3.1）** 与 **鸿蒙（`.p7b` / `.hap` / `.app`，HAP Signing Block v2/v3）**
- 一键提取 **APP 备案所需公钥、MD5 / SHA1 / SHA256 指纹** 等核心特征
- 内置证书有效期检测与临期预警

### 3. ✍ 签名与校验
- 支持 **APK / JAR / AAB** 签名与签名校验（V1 / V2 / V3 / V4）
- 支持 **4KB / 16KB `zipalign`** 对齐与对齐状态校验
- 支持加固包清理旧 `META-INF` 残留、批量签名、一键认领空包
- 集成 **ADB 签完即装** 与 **真机拉取已安装 APK** 查看/比对签名

### 4. ⚖ 签名一致性比对
- 快速比对 JKS、APK、证书及鸿蒙 Profile 之间的签名指纹与证书信息，排查“覆盖安装签名不一致”问题

### 5. 🛠 密钥库维护
- JKS ⇄ PKCS12 格式互转
- 修改密钥库密码 / 私钥密码、修改别名、删除别名
- 导出 `.cer` / `.pem` 公钥证书

### 桌面体验与在线更新
- **文件拖放**：支持直接将 `.jks` / `.apk` / `.hap` / `.p7b` 等文件拖入窗口
- **右键菜单**：支持一键注册/卸载 Windows 资源管理器右键菜单（单实例唤起，无需管理员权限）
- **托盘与外观**：支持系统托盘常驻、开机自启、浅色 / 深色 / 跟随系统主题、`Ctrl+1` ~ `Ctrl+5` 快速切换页签
- **在线更新**：启动后后台静默检测 GitHub Releases（`fuchengxin/jks-tools`），支持 SHA256 校验、一键重启自替换，并可在「⚙ 设置」中配置国内下载加速前缀

---

## 源码运行

本工具基于 Python `tkinter` 开发，核心逻辑以标准库为主，推荐安装 `cryptography` 以启用完整的 X.509 与鸿蒙证书深度解析：

```powershell
pip install cryptography
python jks_tool.py
```

---

## 自行构建发布包

项目自带一键测试、UI 布局审计与打包脚本 `build_release.py`（依赖 `pyinstaller`、`pillow`，构建便携版需本机有 JDK 11+ 与 Android SDK `build-tools` / `platform-tools`）：

```powershell
pip install pyinstaller pillow cryptography

# 完整构建（含单元测试、UI 审计、jks_tool.exe、绿色便携 zip 与 version.json）
python -X utf8 build_release.py

# 仅构建轻量单文件版 jks_tool.exe + version.json
python -X utf8 build_release.py --exe-only

# 自定义 Release 仓库与更新说明
python -X utf8 build_release.py --repo fuchengxin/jks-tools --notes "更新说明"
```

构建产物会输出到 `release/v<版本号>/` 目录。

---

## 项目结构

```text
.
├── jks_tool.py        # 桌面 GUI 主程序（5 大功能页签、主题、托盘、右键菜单、更新弹窗）
├── jks_core.py        # 核心引擎（工具链自动发现、DPAPI 加密、JKS/APK/鸿蒙解析与签名）
└── build_release.py   # 一键单元测试、UI 布局审计、PyInstaller 与精简 JRE 便携包构建脚本
```

## 注意事项

- 个人配置与加密后的签名预设保存在 `%APPDATA%\jks_desktop_tool_config.json`，版本升级不丢失。
- 移动便携版解压目录后，请在程序顶部右键菜单设置中点击一次重新注册，以更新右键菜单路径。
- 如访问 GitHub Releases 较慢，可在顶部「⚙ 设置」中填写下载加速前缀。
