**简体中文** | [详细使用与开发文档](docs/guide.md)

<div align="center">

<img src="icons/icon128.png" alt="Logo" width="80" height="80">

# PCL 多线程下载器

[![Stars](https://img.shields.io/github/stars/CNA100prorise/PCL-Downloader-Ext?style=for-the-badge&label=stars&labelColor=444444&color=eac54f&logo=github)](https://github.com/CNA100prorise/PCL-Downloader-Ext/stargazers)
![GitHub Release](https://img.shields.io/github/v/release/CNA100prorise/PCL-Downloader-Ext?label=release&logo=github&style=for-the-badge)
![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/CNA100prorise/PCL-Downloader-Ext/build-test.yml?style=for-the-badge&label=build)

[![Issues](https://img.shields.io/github/issues/CNA100prorise/PCL-Downloader-Ext?style=for-the-badge&label=issues&labelColor=444444&color=1F883D&logo=github)](https://github.com/CNA100prorise/PCL-Downloader-Ext/issues)
[![Pull requests](https://img.shields.io/github/issues-pr/CNA100prorise/PCL-Downloader-Ext?style=for-the-badge&label=pull%20requests&labelColor=444444&color=1F883D&logo=github)](https://github.com/CNA100prorise/PCL-Downloader-Ext/pulls)
![GitHub Downloads (all assets, all releases)](https://img.shields.io/github/downloads/CNA100prorise/PCL-Downloader-Ext/total?style=for-the-badge)
![License](https://img.shields.io/badge/license-Apache--2.0-blue?style=for-the-badge)

[下载最新版](https://github.com/CNA100prorise/PCL-Downloader-Ext/releases/latest) |
[提交问题](https://github.com/CNA100prorise/PCL-Downloader-Ext/issues/new/choose) |
[贡献指南](CONTRIBUTING.md) |
[详细文档](docs/guide.md)

</div>

PCL 多线程下载器是参考 [PCL CE](https://github.com/PCL-Community/PCL-CE) 的 `AdaptiveRangeDownloader` 下载策略实现的**独立第三方浏览器扩展**（Edge / Chromium MV3）。顶部提供「下载 / 进度 / 日志 / 安全」四个标签页，输入公开直链后由后台 offscreen document 分段并发下载到 OPFS 临时区，最后通过浏览器「下载」保存到下载目录；**不依赖 PCL 客户端，也不修改 PCL 本体**。

v1.6.0 在下载流程中加入了保存前安全扫描：扩展内置 Google **Magika** 文件类型识别与文件名伪装检查，可选配合本机 `scanner-helper`（**YARA-X / pefile / LnkParse3 / oletools**，标准版不含 ClamAV）查杀；「安全」页还提供高级二级菜单，可自定义判定阈值、接入 **360 云查 V2** 或你自己的 HTTP 安全服务。

![弹窗「下载」页截图（460px 宽）](docs/screenshot.png)

![弹窗「安全」页截图（460px 宽）](docs/security.png)

## 💻 支持平台

| 浏览器 | 版本 | 架构 | 支持情况 | 环境要求 |
|---|---|---|---|---|
| Microsoft Edge 桌面版 | 116 及以上 | x64、ARM64 | ✅ 完整支持 | 打开「开发人员模式」加载解压缩扩展 |
| Google Chrome 桌面版 | 116 及以上 | x64、ARM64 | ✅ 完整支持 | 打开「开发人员模式」加载解压缩扩展 |
| 其他 Chromium 内核桌面浏览器 | 116 及以上 | 随内核 | ⚠️ 有限支持 | 需支持 Manifest V3、`offscreen` 与 OPFS，未逐一验证 |
| Firefox / Safari / 移动端浏览器 | / | / | ❌ 不支持 | 依赖 Chromium 的 offscreen document 与 `chrome.downloads` 行为 |

<small>本地扫描助手采用 Python 3.10+ 编写，`install-helper.cmd` / `register-native-host.ps1` 面向 Windows；其他系统可手动创建 venv 并运行 `scanner_helper.py`。</small>

## ✨ 功能

- **多线程分段下载**：`Range: bytes=0-0` 探测是否支持分段与文件总大小；文件 ≥ 4 MiB 且支持 Range 时按约 8 MiB 分段并发下载，并发数可在 **1–64** 之间用滑块调整（默认 8，并记住上次选择）。小文件、服务器忽略 Range 或带 `Content-Encoding` 时自动回退单线程；慢段/失败段自动重试并二分拆分，最多 2048 段。
- **四个标签页的弹窗界面**：460px 宽的 PCL CE CatBlue 风格弹窗（Light / Dark 自适应），只显示当前标签页；**关掉弹窗下载也会在后台继续**，重新打开即可看到最新进度、日志与结果。
- **真实进度与取消**：显示百分比、已下载/总量、实时速度、活跃连接数、分段统计；取消后中止全部连接、关闭临时文件并清理 OPFS 临时项，不会生成成品。
- **三态慢速浏览器下载设置**：后台监控浏览器自带下载（含 Xget Now 等第三方扩展发起的下载，跳过本扩展自己的保存任务）。已知大小 ≥ 4 MiB（未知大小时已接收 ≥ 1 MiB）预热 10 秒后，最近至少 8 秒平均速度低于 **128 KiB/s** 即判定为慢速：
  - **每次询问我**（默认）：直接弹出扩展自己的询问窗口，可点「改用 PCL」或保持原下载；
  - **永不提醒**：不监控、不取消、不提示；
  - **自动取消 Edge 下载，交给 PCL 下载（8 线程）**：先启动 PCL 任务，**PCL 文件真正保存完成后才取消原浏览器下载**；PCL 正忙或失败时保留原下载。
- **下载安全扫描三态**（写入下载目录之前扫描）：**自动帮我处理**（危险或可疑直接拦截并删除临时文件）、**提醒我**（默认，弹窗询问「仍要保存 / 阻止并删除」）、**不处理**（完全跳过扫描直接保存）。被拦截的文件不会出现在下载目录。
- **内置引擎**：Magika（TensorFlow.js 离线推理，只读文件头尾各 4 KiB 判断真实内容类型）+ 文件名伪装检查（双重扩展名、RLO 方向控制字符、尾随空白扩展名等）。
- **可选本地扫描助手**（`scanner-helper/`，仅监听 `127.0.0.1:47821`）：
  - `YARA-X` + 8 条内置规则（银狐类钓鱼快捷方式、编码 PowerShell、脚本下载执行、LOLBin 滥用、Office 宏、EICAR 测试文件等）；
  - `pefile` 检查 PE 节区熵、可疑导入组合、数字签名证书；
  - `LnkParse3` 解析快捷方式目标、参数与工作目录；
  - `oletools` 检测 Office / RTF 中的 VBA 宏、自动执行入口与混淆关键字。
- **安全高级二级菜单（1.6.0）**：自由配置 Magika 开关/置信度阈值/不符级别、文件名检查级别、助手开关/地址/超时/失败策略、扫描未完成策略、外部服务失败策略；支持 **360 云查 V2**（APPID/Secret + level 阈值）和**自定义安全服务**（地址、JSON 判定路径、规则表达式、未命中策略）；底部可随时**恢复默认**并保存。
- **文件名保护**：通过本扩展自己的 `onDeterminingFilename` 监听器显式 `suggest` 文件名，避免其他下载扩展注册监听导致 `downloads.download` 的 `filename` 失效而保存成 UUID。

## 📦 下载与安装

> Edge / Chrome 在 Windows 上会阻止双击本地 `.crx` 安装第三方扩展，因此采用「加载解压缩的扩展」方式，只需操作一次。

1. 从 [Releases](https://github.com/CNA100prorise/PCL-Downloader-Ext/releases/latest) 下载最新 zip 并解压，或直接执行 `git clone https://github.com/CNA100prorise/PCL-Downloader-Ext.git` 后把仓库放到固定目录（**加载后不要删除或移动该文件夹**）。
2. 打开 `edge://extensions/`（Chrome 为 `chrome://extensions/`），打开「开发人员模式」。
3. 点击「加载解压缩的扩展」，选择仓库根目录（文件夹里直接能看到 `manifest.json`）。
4. 在扩展菜单把「PCL 多线程下载器」固定到工具栏，点击图标即可打开弹窗。

**升级**：更新文件后在 `edge://extensions/` 点击「重新加载」，确认卡片版本号变成 **1.6.0**，再关闭并重新打开弹窗。自 1.5.1 起 `manifest.json` 固定了 `key`（扩展 ID 固定为 `jpmpnboljflcmchcdcigeaipjminkojc`，用于 native messaging 白名单）。

### 可选：启动本地扫描助手

不启动助手也能正常下载，此时只使用内置 Magika + 文件名检查；启动后额外启用 YARA-X / pefile / LnkParse3 / oletools 查杀。

```powershell
# 首次安装依赖（创建 scanner-helper\.venv，约 60–100 MB，需要 Python 3.10+）
scanner-helper\install-helper.cmd

# 启动助手（每次使用前运行，保持黑窗口开启）
scanner-helper\start-helper.cmd

# 可选：注册「安全 → 启动本地助手」按钮使用的 native messaging 启动器（只需一次）
powershell -NoProfile -ExecutionPolicy Bypass -File scanner-helper\register-native-host.ps1
```

注册后，在弹窗顶部「安全」页点击 **启动本地助手**，即可在后台拉起助手并等待 `/health` 就绪，无需手动开黑窗口。

## 🚀 使用

1. **「下载」页**：输入 `http://` 或 `https://` 公开直链（不支持 Cookie / 自定义 Referer / POST）；文件名留空会根据网址自动填写；拖动滑块选择并发数 1–64（默认 8）；下方选择慢速下载三态。点击 **开始下载** 自动切到「进度」页。
2. **「进度」页**：查看进度条、速度、活跃连接数、分段统计与最终保存结果；下载中可点击「取消」。安全扫描结果会显示在底部。
3. **「日志」页**：最近 200 行运行日志，包括 Range 请求、分段、重试、安全扫描命中与备注。
4. **「安全」页**：选择安全扫描三态并查看本地助手状态；点击「启动本地助手」或进入底部 **「高级」** 配置更多判定规则。高级保存后在下一次**新建下载任务**时生效；「恢复默认」会立即重置并保存。

完整的判定阈值、扫描流程、JSON 规则写法、360 云查签名逻辑与后端结构说明见 [docs/guide.md](docs/guide.md)。

## 🔐 权限与隐私

- 所有扩展页面均为本地文件，**无远程代码、无统计上报**；Magika 模型（`models/magika/`）与推理 bundle 已打包在扩展内，离线可用。
- 本地扫描助手只监听 `127.0.0.1`，不联网、不保留样本（临时文件扫描后即删）。
- 360 云查 V2 与自定义安全服务默认关闭；开启后仅按对应协议发送文件哈希（360 云查只发送整文件 MD5/SHA1）或文件字节（自定义服务，>64 MiB 只采样头 48 MiB + 尾 16 MiB）。

| 权限 | 用途 |
|---|---|
| `http://*/*`、`https://*/*` | 跨域 `fetch` 下载公开直链、调用本机扫描助手 |
| `downloads` | 保存合并后的文件；监控并取消浏览器自带下载 |
| `notifications`、`alarms` | 慢速下载提示兜底与后台定期扫描 |
| `offscreen` | 创建后台 offscreen document 执行分段下载与安全扫描 |
| `storage`、`unlimitedStorage` | `chrome.storage` 保存状态/设置；OPFS 存放临时分段文件（需要约两倍文件大小空间） |
| `nativeMessaging` | 仅在点击「启动本地助手」时调用本机注册的 `com.pcl.scan_helper` |

## 🧱 项目结构

```text
pcl-downloader-ext/
├─ manifest.json               MV3 清单（固定 key / 扩展 ID）
├─ background.js               service worker 入口
├─ downloader.html/.css/.js    460px 四标签页弹窗界面与交互
├─ offscreen.html / offscreen.js  后台下载与安全扫描编排（OPFS + Magika + 本地助手 + 360/自定义服务）
├─ prompt.html/.js             慢速下载询问窗口
├─ scan-prompt.html/.js        安全扫描确认窗口
├─ lib/
│  ├─ downloader-core.js       Range 分段下载核心（AdaptiveRangeDownloader 移植）
│  ├─ download-job-service.js  下载任务状态机（session storage 持久化）
│  ├─ slow-download-service.js / slow-download-watcher.js  慢速下载监控三态
│  ├─ security-scan.js         Magika/文件名判定、助手协议、360 云查 V2、自定义服务、高级设置规范化
│  ├─ hash.js                  增量 MD5 / SHA1（360 云查签名与文件哈希）
│  ├─ background-client.js     弹窗与后台通信（连接重试）
│  └─ vendor/magika.bundle.js  esbuild 打包的 Magika 浏览器 bundle
├─ models/magika/              Magika standard_v3_3 模型（离线）
├─ scanner-helper/             可选的本地扫描助手（Python，YARA-X / pefile / LnkParse3 / oletools）
├─ tests/                      Node 单元与集成测试（fake chrome API）
├─ tools/                      Edge CDP E2E、慢速测试服务器、截图与并发验证脚本
├─ docs/                       指南、截图与 PCL 原始许可说明
├─ .github/                    Issue / PR 模板与 CI / Release 工作流
└─ LICENSE / NOTICE / CONTRIBUTING.md
```

## 🛠️ 开发与测试

需要 **Node.js 22+**；运行本地助手测试还需要 Python 3.10+。

```bash
npm install                 # 安装 esbuild / magika 构建依赖
npm test                    # 单元 + 集成测试（包含真实 Python 助手测试）
npm run build:magika        # 重新打包 lib/vendor/magika.bundle.js
```

真实 Edge 的端到端验证脚本（需要本机 Edge 与已安装扩展环境，脚本会自行启动隔离 profile）：

```bash
npm run e2e                 # 基础弹窗/下载/进度
npm run e2e:slow            # 慢速询问三态
npm run e2e:realworld       # 同时加载 Xget Now / FetchV 的冲突环境
npm run e2e:security        # 安全扫描三态
npm run e2e:security:advanced
```

CI（`.github/workflows/build-test.yml`）会在 Ubuntu 与 Windows 上安装 Node 22 与 Python 依赖并运行 `npm test`；推送 `v*` 标签触发 `.github/workflows/release.yml` 生成发布包并创建 GitHub Release。

## 🔒 许可证

- 本项目原创代码与文档使用 [Apache License 2.0](LICENSE)。
- 下载策略参考自 PCL CE 的 `AdaptiveRangeDownloader`；PCL CE 的 `PCL.Launcher.Core/` 原受《PCL 分发有限许可》与《PCL 存储库合理使用指南》约束，原文见 [docs/PCL-LICENCE.md](docs/PCL-LICENCE.md)。**本项目是独立第三方作品，与 PCL 官方及 PCL 社区无隶属关系，也未包含 PCL 原始 C# 源码。**
- 内置 Magika（Google，Apache-2.0）及其 `standard_v3_3` 模型；其余第三方库许可见 [NOTICE](NOTICE) 与 `scanner-helper/requirements.txt`。

## 🤝 贡献

欢迎提交 Issue 和 Pull Request！提交前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [AI 使用规范](AGENTS.md)；使用生成式 AI 辅助时请在 PR 中如实披露。

[![Contributors](https://contrib.rocks/image?repo=CNA100prorise/PCL-Downloader-Ext)](https://github.com/CNA100prorise/PCL-Downloader-Ext/graphs/contributors)

[![Star History Chart](https://api.star-history.com/svg?repos=CNA100prorise/PCL-Downloader-Ext&type=Date)](https://star-history.com/#CNA100prorise/PCL-Downloader-Ext&Date)
