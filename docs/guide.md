> 本文是 v1.6.0 完整使用与开发指南；概览、安装步骤与徽章见根目录 [README.md](../README.md)。许可证说明以根目录 `LICENSE`、`NOTICE` 与 `docs/PCL-LICENCE.md` 为准，旧文中「PCL CE 核心逻辑为 Apache-2.0」的表述仅指仓库其余目录，`PCL.Launcher.Core` 实际适用《PCL 分发有限许可》。

# PCL 多线程下载器（Edge / Chromium 扩展）v1.6.0

把 PCL CE 的 `AdaptiveRangeDownloader` 多线程分段下载策略移植成一个**独立的浏览器扩展**：点击工具栏图标弹出 460px 宽、带「下载 / 进度 / 日志 / 安全」四个标签页的 PCL CE 风格 popup（「安全」页含下载安全扫描设置与启动本地助手按钮），输入直链后由后台的 offscreen document 分段并发下载，再通过浏览器「下载」落盘。不依赖 PCL 客户端，也不修改 PCL 本体。

![弹窗界面截图（460px 宽）](docs/screenshot.png)

## 功能

- **四个标签页**：`action.default_popup` 指向 `downloader.html`，460px 宽的 PCL CE CatBlue 风格界面（Light / Dark 自适应）。界面顶部的「下载 / 进度 / 日志 / 安全」是四个互斥标签页，只显示对应子页面，点击或方向键切换都不会清空输入、不会中断下载，也不会丢失日志和进度；开始下载后自动切到「进度」页。关闭弹窗不影响正在进行的下载；重新点开即可看到最新进度、结果和日志。**「安全」页（1.5.1）**包含下载安全扫描三选一、本地助手状态与「启动本地助手」按钮。
- **后台连接自动重试（1.3.1 修复）**：Edge 刚被唤醒、刚重新加载扩展或 MV3 service worker 被回收时，弹窗发出的第一条 `runtime.sendMessage` 可能暂时找不到 `onMessage` 接收方，报「Could not establish connection. Receiving end does not exist.」。弹窗现在会对这种**连接类**错误自动重试 7 次（间隔离散为 80/160/320/640/1000/1200/1500 ms，约 4.9 秒），成功后再继续；业务错误和「已送达但处理失败」的消息不会重试，避免重复启动下载。重试耗尽后会提示关闭并重新打开弹窗，或到 `edge://extensions` 重新加载扩展。
- **弹窗高度贴合内容（1.3.2 修复）**：`html` 的 `min-height: 100%` 和渐变预览背景现在只在 ≥600px 宽的页面预览环境生效。460px 弹窗下页面不再被初始视口撑高，进度/日志区下方不会多出灰色空白。
- **后台下载，不占用 popup**：service worker 只负责调度；真正传输数据的是 `chrome.offscreen` 创建的 offscreen document，分段写入扩展私有 OPFS 临时文件，合并成功后把带 `application/octet-stream` 类型的 Blob URL 交给 service worker，再通过 `chrome.downloads.download` 保存。**弹窗甚至整个扩展页面关掉，下载仍会继续**。
- **Range 探测**：`Range: bytes=0-0` 探测服务器是否支持分段以及文件总大小。
- **自适应多线程**：文件 ≥ 4 MiB 且支持 Range 时，按约 8 MiB 分段，用多个并发连接同时下载，按偏移量直接写入 OPFS；**最大并发连接上限提升到 64（默认 8）**，可在下载页用「并发连接数」滑块在 1–64 之间调整，右侧实时显示数值，并会记住上次选择；下载进行中滑块和输入框会被锁定。
- **单线程回退**：小文件（< 4 MiB）、服务器忽略 Range（返回 200）或响应带 `Content-Encoding` 时，自动回退为单线程顺序下载。
- **慢速分段与重试**：沿用 PCL 的策略，段失败自动重试；剩余数据 ≥ 2 MiB 时把慢段/失败段拆成两半继续下载，最多扩展到 2048 段。
- **真实进度与取消**：进度页显示进度条、百分比、已下载/总量、实时速度、当前活跃连接数、分段统计和结果提示；日志页显示最近 200 行中文运行日志。取消后中止所有连接、关闭临时文件并清理 OPFS 临时项，不会生成成品。
- **三态浏览器慢速下载设置（1.4.1 修复）**：在后台观察浏览器自带下载（含 Xget 等第三方扩展发起的 HTTP/S 下载，只跳过本扩展自己的保存任务）。已知总大小 ≥ 4 MiB（未知大小时至少已收到 1 MiB）的下载，前 10 秒预热后用最近至少 8 秒的平均速度判断；低于 **128 KiB/s** 且仍在下载时触发。下载页提供：**每次询问我**（默认，直接弹出扩展自己的询问小窗口，不依赖可能被 Windows 关闭横幅的系统通知；点「改用 PCL」直接启动 PCL）、**永不提醒**（不监控、不取消、不提示，立即关闭已有询问窗口）、**自动取消 Edge 下载，交给 PCL 下载（8 线程）**（不询问直接启动 PCL）。三种模式统一保证：**只有 PCL 文件真正保存完成后才取消原浏览器下载**；若 PCL 正忙、启动失败或中途失败/取消，原下载保留（自动模式 PCL 忙时冷却 30 秒可重试）。保存文件名通过本扩展自己的 `onDeterminingFilename` 监听器强制给出，避免其他扩展监听导致 `filename` 参数失效而存成 UUID。
- **下载安全扫描（1.5.0 新增，1.5.1 移入「安全」标签页 + 启动按钮）**：文件从 OPFS 临时区写入「下载」文件夹**之前**先扫描：扩展内置 **Magika**（TensorFlow.js 本地推理，只读文件头尾各 4 KiB，识别真实文件类型）+ 文件名伪装检查（双重扩展名、RLO 控制字符等）；可选启动 `scanner-helper` 本地助手再做 **YARA-X 规则、pefile、LnkParse3、oletools** 检查（标准版，不含 ClamAV，不解压压缩包）。顶部 **「安全」标签页**提供三选一并持久化：**自动帮我处理**（危险或可疑自动拦截并删除临时文件）、**提醒我**（默认，弹出 `scan-prompt.html` 让用户选「仍要保存」或「阻止并删除」，直接关窗按阻止处理）、**不处理**（完全不加载 Magika、不连助手，下载完直接保存）。同一页的 **「启动本地助手」按钮**通过 native messaging 启动器（`scanner-helper\native-host-launcher.cmd` → `native_host.py`）在后台拉起便携助手并等待健康检查通过；未注册启动器时显示中文原因并提示运行 `scanner-helper\register-native-host.ps1`。被拦截时文件**不会写入下载目录**，慢速接管场景还会顺带取消原浏览器下载。
- 权限：`http://*/*`、`https://*/*`（跨域直链 fetch），`downloads`（保存结果 + 慢速监控），`notifications` 与 `alarms`（慢速提示），`offscreen`（后台下载），`storage`（状态和设置），`unlimitedStorage`（大文件 OPFS 临时文件），`nativeMessaging`（「启动本地助手」按钮，只调用本机注册的 `com.pcl.scan_helper`）。

## 安装（Edge）

1. 地址栏打开 `edge://extensions/`。
2. 打开左侧 **开发人员模式**。
3. 点击 **加载解压缩的扩展**，选择本目录（`pcl-downloader-ext`）。
4. 在工具栏 / 扩展菜单中点击 **PCL 多线程下载器** 图标，会弹出 460px 宽的下载器弹窗。

Chrome 同理（`chrome://extensions/`）。要求桌面版 Edge / Chromium **116 及以上**。

> 从 1.6.0 起：安全页新增「高级」二级页面（自定义判定 / 360 云查 V2 / 自定义安全服务），扩展版本 1.6.0。升级后请在 `edge://extensions` 重新加载并确认卡片版本号为 **1.6.0**，重新打开弹窗；高级设置默认值保持原有行为不变。
>
> 从旧版本升级到 1.5.1：在 `edge://extensions/` 里对「PCL 多线程下载器」点 **重新加载**，并确认卡片版本号变成 **1.6.0**，再关闭并重新打开弹窗。1.5.1 起 manifest 固定了 `key`（扩展 ID 固定为 `jpmpnboljflcmchcdcigeaipjminkojc`，用于 native messaging 白名单），从旧版路径派生 ID 升级时 Edge 可能把它视为新条目/重置本地设置，重新加载或重新点一下「加载解压缩的扩展」并重选安全模式即可。**改过扩展文件后必须重新加载**，否则后台仍运行旧 service worker。Chrome / Edge 升级后若工具栏图标没有显示，可在扩展菜单中把图标固定到工具栏。
>
> 启停本地助手（1.5.1）：便携包/复制脚本会自动注册 native messaging 启动器（`scanner-helper\register-native-host.ps1`，写入 HKCU Edge 与 Chrome 的 NativeMessagingHosts）；之后在扩展顶部**「安全」页**直接点**「启动本地助手」**即可后台拉起（无黑窗口），再点会复用在线的助手。若未用复制脚本/未注册，按钮会提示运行 `scanner-helper\register-native-host.ps1` 或手动双击 `scanner-helper\start-helper.cmd`。
>
> 可选本地扫描助手（源码目录版首次安装一次即可，标准版约 60–100 MB）：双击 `scanner-helper\install-helper.cmd` 创建 `.venv` 并安装 `yara-x`、`pefile`、`LnkParse3`、`oletools`；之后每次使用前运行 `scanner-helper\start-helper.cmd`（或保持该黑窗口开启）。不启动也能用，只有扩展内置 Magika 类型识别与文件名检查。详见 `scanner-helper\README.md`。

## 使用

1. 点击扩展图标打开弹窗。顶部有 **下载**、**进度**、**日志**、**安全** 四个标签页：点击标签，或聚焦标签后按 ← / → / Home / End 即可切换。每次只显示当前标签对应的子页面；**「安全」页**用于设置下载安全扫描三态和启动本地助手。
2. 在「下载」页输入 `http://` 或 `https://` 直链；文件名留空会根据网址自动填写，也可手动填写。拖动「并发连接数」滑块选择 1–64（默认 8），右侧数值和滑块填充实时变化，选择会被记住。连接数与实际并发可参考下方「已知限制」。
3. 点击 **开始下载**，界面自动切到「进度」页。**不再弹出系统「另存为」对话框**：后台先写入浏览器私有存储中的临时文件，完成后自动交给浏览器保存到 Edge 的下载目录，进度页显示保存结果。
4. 此时可以直接关闭弹窗，下载在后台继续；再次打开弹窗会看到最新的进度和结果。下载期间可以自由切换四个标签页，输入、进度和日志都会保留。
5. 下载期间切回「下载」页，点击 **取消**。如果状态已经是「正在交给浏览器保存」，这一阶段不会响应取消，保存完成后即可看到文件名。
6. 临时文件在完成、失败或取消后自动清理；下载过程需要约两倍文件大小的空闲磁盘空间（临时文件 + 最终保存的文件）。

> 不支持 Cookie / 登录态、自定义 Referer / User-Agent、POST 等浏览器 Fetch 无法自由设置或扩展不代传的请求信息；仅适合公开直链。

### 浏览器自带下载过慢时

「下载」页的设置区域提供三个单选项，选择会立即保存并生效，也会记住：

- **每次询问我**（默认）：判断为慢速下载后，直接打开一个扩展自带的弹出小窗口（`prompt.html`，显示文件名和当前速度），不使用系统横幅通知（本机 Windows 对 Edge 的通知横幅 `ShowBanner=0` 时，系统通知只会静默进通知中心，用户根本看不到弹窗）：
  - **改用 PCL 多线程下载**：立即启动 PCL 任务并打开下载进度页。PCL 文件真正保存到下载目录后，后台才自动取消原浏览器下载；如果 PCL 正忙或启动失败，窗口会显示原因并保持打开，原浏览器下载也不受影响，可稍后重试。
  - **继续使用浏览器下载**（或直接关掉窗口 / 按 Esc）：保留原下载，不再为同一个下载重复弹窗。原下载先完成或出错时，询问窗口会自动关闭清理。
- **永不提醒**：不监控浏览器下载，不会取消也不会提示；切到该项会立即关闭已有的询问窗口、清理通知和监控状态。切回「每次询问我」会重新扫描正在进行的下载。
- **自动取消 Edge 下载，交给 PCL 下载**：不弹询问窗口。检测到慢速后直接用 8 线程启动 PCL 任务（沿用原 URL 与文件名）；**PCL 文件保存完成后才取消原 Edge 下载**。若 PCL 正忙或启动失败，不取消原下载，冷却 30 秒后仍慢速可自动重试；若 PCL 中途失败，原下载继续保留。

判定阈值为：总大小 ≥ 4 MiB（未知大小时已接收 ≥ 1 MiB）、预热 10 秒、最近 8 秒平均速度 < 128 KiB/s。暂停不判定，恢复后重新预热；本扩展自己发起的下载（`byExtensionId` 为本扩展 ID）不提示，其他扩展（如 Xget Now 重定向）发起的 HTTP(S) 下载正常参与判定。**1.4.2 起只要存在进行中的跟踪任务，后台每 1 秒主动 `downloads.search` 一次**（Chromium/Edge 的 `downloads.onChanged` 不会持续随 `bytesReceived` 进度触发，1.4.1 及以前只靠 30 秒 alarm，导致实际要等 10–37 秒才判断）；30 秒 alarm 仅作为 worker 休眠后的兜底。切换三态设置会立即重置旧模式的提示标记并作用于当前进行中的下载。

### 下载安全扫描（1.5.0 新增，1.5.1 位于顶部「安全」标签页）

打开弹窗顶部 **「安全」** 标签页：上半部分是下载安全扫描三选一，下方是本地助手状态和 **「启动本地助手」** 按钮（保存在 `chrome.storage.local` 的 `pcl-downloader-ext.security-mode`，新建下载任务时读取并随 `job.security` 传给 offscreen；进行中的任务在开始后不会改变策略）：

**高级二级页面（1.6.0）**

「安全」页底部有 **「高级」** 入口，点击进入独立的高级设置二级页面（左上角「← 返回安全」回去）。保存后写入 `chrome.storage.local` 的 `pcl-downloader-ext.security-advanced.v1`，在下一次新建下载任务时随 `job.security.advanced` 传给 offscreen 生效（Secret 仅保存在本机，不写入日志）。可自由配置：

| 区块 | 可配置项 |
|---|---|
| 内置引擎与失败策略 | 启用/关闭内置 Magika；Magika 置信度阈值（0–100%，默认 50）；类型不符判为「可疑 / 危险」；启用/关闭文件名伪装检查及其判定级别；启用/关闭本地扫描助手；助手地址；助手超时（3–180 秒，默认 45）；助手不可用时「仅提示并继续 / 判为可疑 / 判为危险」；扫描未完成时「放行并提示 / 判为可疑 / 判为危险」；360 或自定义服务失败时「仅记录并继续 / 判为可疑 / 判为危险」 |
| 360 云查 V2（兼容 360 云查杀） | 启用开关；APPID（`X-360-Key`）与 Secret（salt）；查询地址（默认 `https://api.f.360.cn/files/std/v2/cloud_safe_info`）；危险阈值（level ≥，默认 70）；可疑阈值（level ≥，默认 50）；超时（1–120 秒，默认 15）。按官方 V2 接口对整文件计算 MD5 + SHA1，请求体 `{"data":[{"md5","sha1"}]}`，按 `X-360-Key / X-360-Nonce / X-360-Timestamp / X-360-Signature` 签名（`md5(md5(body)+appid+nonce+timestamp+secret)` 取后 16 位）。level 语义：10 纯白 / 20 白 / 30 灰白 / 40 灰色 / 50 低疑似 / 60 高疑似 / 70 确认黑；命中后生成 `engine: 360-cloud` 的威胁或备注，未收录视为干净。 |
| 自定义安全服务（自己提供判断方式） | 启用开关；服务名称；服务地址；超时；判定字段 JSON 路径（如 `verdict`、`result.risk`、`data.results[0].info.level`）；危险值/条件列表；可疑值/条件列表；未命中任何条件时「视为干净 / 判为可疑 / 判为危险」。扩展以 `application/octet-stream` POST 文件原始字节（>64 MiB 采样头 48 MiB + 尾 16 MiB，带 `X-Filename`/`X-Partial`/`X-Original-Size`），解析 JSON 后按路径取值：规则支持字符串（`malicious`、`=danger`）、数值比较（`>=70`、`<50`）、子串（`contains:关键词`）、通配符 `*`，逗号分隔；响应中的 `message`/`reason`/`detail`/`msg` 会写入详情。 |

高级页底部有 **保存高级设置** 与 **恢复默认**。未保存的修改不会生效；「恢复默认」填回默认值并立即保存。

**「启动本地助手」按钮行为（1.5.1）**

- 点击后后台先查 `http://127.0.0.1:47821/health`：在线直接提示「已经在线」；离线则通过 `chrome.runtime.sendNativeMessage('com.pcl.scan_helper', { action: 'start', port })` 调本机 native messaging 主机。
- 启动器是 `scanner-helper/native-host-launcher.cmd`（运行同目录 `native_host.py`，优先用便携版 `python\python.exe`，否则用源码版 `.venv\Scripts\python.exe`）；它用 `CREATE_NO_WINDOW` 在后台启动 `scanner_helper.py --port <端口>`（日志写 `scanner-helper/helper.log`）并等端口就绪，最多约 30 秒；随后扩展再确认 `/health` 并把状态刷新为「本地助手：在线」。
- 注册：便携包/复制脚本会自动调用 `scanner-helper/register-native-host.ps1`，写入 `scanner-helper/com.pcl.scan_helper.json` 以及 `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\com.pcl.scan_helper` 与 Chrome 对应键。手动安装时运行一次：`powershell -NoProfile -ExecutionPolicy Bypass -File scanner-helper\register-native-host.ps1`。
- 未注册时按钮会显示中文失败原因（如「未注册本地助手启动器」）并提示运行注册脚本或手动双击 `start-helper.cmd`。native messaging 白名单绑定固定扩展 ID（`jpmpnboljflcmchcdcigeaipjminkojc`），扩展 manifest 的 `key` 已固定该 ID，换电脑/换路径不变。

| 选项 | 扫描后行为 |
|---|---|
| **自动帮我处理** | `verdict = malicious` 或 `suspicious` 时直接阻止保存：不调用 `chrome.downloads.download`，清理 OPFS 临时文件，任务状态变为 `blocked`，进度页显示「已阻止保存」及命中项。若任务是慢速接管而来，还会取消原浏览器下载，避免同一个可疑文件被原下载保存。干净或扫描未完成时正常保存。 |
| **提醒我**（默认） | 干净 / 扫描未完成时直接保存；发现危险或可疑时弹出扩展自己的确认小窗口 `scan-prompt.html`（列出来源、结论和命中详情），由用户选择「仍要保存」或「阻止并删除」。**直接关闭窗口 / 按 Esc 按阻止处理**；在任务等待确认时于弹窗页点取消，会关闭确认窗口并取消本次下载。 |
| **不处理** | 完全跳过扫描：不加载 Magika bundle、不调用本地助手，直接保存。进度区显示「安全扫描：已关闭 / 未扫描」。 |

**扫描引擎与判断**

1. **内置 Magika（扩展内，离线）**：`lib/vendor/magika.bundle.js`（TensorFlow.js CPU 推理）+ `models/magika/standard_v3_3` 模型文件，约 4.4 MB。只读取文件头 4 KiB 与尾 4 KiB 识别真实内容类型，再与扩展名比对：如 `.jpg` 实际是 PE、`.exe` 实际是纯文本等判为可疑；支持伪装可执行文件、图片/文档/压缩包错配等场景。
2. **文件名检查（扩展内纯规则）**：双重扩展名（如 `invoice.pdf.exe`、`photo.jpg .scr`）、Unicode 双向控制字符（RLO）、风险扩展名带尾随空白等。
3. **本地扫描助手（可选，`scanner-helper/`，127.0.0.1:47821）**：
   - `YARA-X` + `rules/builtin.yar`（8 条内置规则）：快捷方式调用编码 PowerShell（银狐类钓鱼快捷方式特征）、可疑 LNK 参数、PowerShell 隐藏编码执行、脚本下载并执行、LOLBin 滥用、RTF 对象更新链、Office 宏自动执行、EICAR 测试文件；
   - `pefile`：PE 节区熵、导入表（进程注入 + 网络下载 API 组合）、证书表（未签名只作备注，不单独判可疑）；
   - `LnkParse3`：解析 `.lnk` 目标、参数、工作目录并给出可疑特征；
   - `oletools`：检测 OLE/OOXML/RTF 中的 VBA 宏、自动执行入口、可疑与混淆关键字（仅 ≤32 MiB）。
4. **合并结论**：任一 `malicious` → 危险；否则任一 `suspicious` → 可疑；有引擎实际完成且无命中 → 干净；两个引擎都失败 → `unknown`（「扫描未完成」）。**助手未启动或连接失败时仍使用内置 Magika + 文件名检查**，结论备注「本地助手未连接」，不会卡住下载；两个引擎都未能完成时在自动/提醒模式下都放行保存并在进度页/日志明确写「扫描未完成」。
5. **大文件与超时**：Magika 始终只读头尾 4 KiB；本地助手对 ≤64 MiB 文件上传完整内容，超过则只上传头 48 MiB + 尾 16 MiB 并标注 `partial`（仍能触发 YARA/LNK/PE/宏规则，但不是全文件扫描）。助手请求超时 45 秒；用户取消下载时立即中止请求。**标准版不包含 ClamAV**，不解压压缩包扫描内部文件。
6. 进度页底部新增安全扫描结果块（状态徽标、结论、命中项与详情、引擎备注），日志页记录 `安全扫描命中 [引擎] 标题`、`安全扫描完成` 与备注。

> 本地助手只监听 `127.0.0.1`，不联网、不保留样本（临时文件扫描后即删）。接口：`GET /health`、`POST /scan`；扩展里可用 `chrome.storage.local` 键 `pcl-downloader-ext.security-helper-url` 改地址（默认 `http://127.0.0.1:47821/scan`）。弹窗中的「本地助手：在线/未连接」状态会随弹窗打开与切回时刷新。助手使用的开源库许可见 `scanner-helper/README.md` 与各自仓库；Magika 为 Apache-2.0。

> 文件名保护（1.4.1）：Chromium / Edge 规定**只要有任何扩展注册了 `onDeterminingFilename`，`downloads.download` 的 `filename` 参数就会被忽略**（本机 Xget Now 与 FetchV 都注册了，导致 1.4.0 把 PCL 成品存成无扩展名的 blob UUID）。1.4.1 起本扩展自己也注册该监听器，并在 `downloads.download` 前按 `blobUrl` 记录期望文件名、匹配时显式调用 `suggest({ filename, conflictAction: 'uniquify' })`；在 PCL 安装时间晚于 Xget/FetchV（本机真实配置即如此）时优先级最高。若原下载仍在进行、暂用名已被占用，PCL 可能保存为 `name (1).bin`（去重），完成后原下载取消，进度页显示真实落盘文件名。

## 后台架构

```
popup（downloader.html / .js）
  │  chrome.runtime.sendMessage({ target: 'pcl-background', ... })
  ▼
background.js（MV3 service worker，只做状态机与调度，不传输大文件）
  │  状态存 chrome.storage.session；事件通过 runtime.sendMessage 推给 popup
  │  chrome.offscreen.createDocument({ reasons: ['BLOBS'] })
  ▼
offscreen.html / offscreen.js
  │  downloadFile() → Range 分段 fetch → OPFS 临时文件（pcl-downloader-jobs/<jobId>.part）
  │  对合并结果先做安全扫描：Magika（内置）+ 可选本地助手（127.0.0.1:47821）
  │    ├─ 命中且 auto（或 ask 时用户选阻止/关窗）→ 删除 OPFS 临时项 → blocked，不保存
  │    └─ 通过 / 用户选仍要保存 → 继续
  │  new Blob([file], { type: 'application/octet-stream' }) → blob URL
  ▼
chrome.downloads.download({ url: blobUrl, filename, conflictAction: 'uniquify', saveAs: false })
  → 保存到 Edge 下载目录；downloads.onChanged 的 state=complete 触发最终收尾
```

- 弹窗关掉以后 offscreen document 仍在跑，service worker 可以由消息/事件重新唤醒；状态在 `chrome.storage.session`，service worker 被回收后重启能从该状态恢复。并发线程选择保存在 `localStorage`；慢速三态设置保存在 `chrome.storage.local`（新键 `pcl-downloader-ext.slow-download-mode`，旧布尔键 `pcl-downloader-ext.slow-prompt-enabled` 继续兼容迁移：`false` → 永不提醒，`true` → 每次询问；选择永不提醒/自动接管时也会同步旧键为 `false`/`true`）。安全扫描设置同样保存在 `chrome.storage.local`（`pcl-downloader-ext.security-mode`、`pcl-downloader-ext.security-helper-url`）；由于 offscreen document 不能直接访问 `chrome.storage`，**后台 service worker 在新建任务时读取安全设置并放入 `job.security` 随 `pcl-offscreen:start` 传给 offscreen**。提醒模式的确认窗口通过 `pcl-scan-prompt` 消息路由到后台的待确认状态，窗口关闭默认按阻止处理。
- 后台测试方法：`node tests/download-job-service-tests.mjs`（用 fake chrome API 模拟 offscreen / downloads / storage 的生命周期）；安全功能测试：`node tests/security-scan-tests.mjs`、`node tests/security-job-tests.mjs`、`node tests/security-helper-tests.mjs`（启动真实 Python 助手，需要先运行 `scanner-helper/install-helper.cmd` 或已有 `.venv`）；全部单元与集成测试用 `npm test`。安全端到端：`node tools/e2e-security.mjs 9460`（真实 Edge + 本地助手）。
- 真实浏览器 E2E 用真实 `chrome.offscreen`、OPFS、Blob URL 和 `chrome.downloads`，不替换关键 API。
- 弹窗与 service worker 的通信走 `lib/background-client.js`：`sendBackgroundMessage(send, message, options)` 只对 `Could not establish connection` / `Receiving end does not exist` 这类消息未送达的错误做短间隔重试；带 `ok: false` 的业务响应、`message port closed` 等其他错误不重试，避免把 `pcl:start` 重发成多个下载任务。

## 与 PCL CE 源码的对照

参考文件：[`PCL.Launcher.Core/Network/Downloader/AdaptiveRangeDownloader.cs`](https://github.com/PCL-Community/PCL-CE/blob/dev/PCL.Launcher.Core/Network/Downloader/AdaptiveRangeDownloader.cs)（Apache-2.0）。

| 策略 | PCL CE 原值 / 本扩展取值 |
| --- | --- |
| 小文件阈值（走顺序下载） | 4 MiB |
| 目标分段大小 | 8 MiB |
| 最大计划分段数 | 1024 |
| 最大扩展分段数 | 2048 |
| 最大并发连接 | PCL CE 上限 8；**本扩展按需求改为上限 64（默认 8）** |
| 读取超时 | 15 s |
| 慢段检查间隔 | 8 s |
| 慢速判定 | 慢于其他活跃/已完成段中位速率的 1/4 且对方 ≥ 128 KiB/s；或自身 < 50 KiB/s 且最快连接 ≥ 128 KiB/s 并快于自身的 4 倍 |
| 慢段拆分阈值 | 剩余 ≥ 2 MiB |
| 单段最大重试 | 2 次 |

浏览器版与原 C# 实现的主要差异：使用 `fetch` + `ReadableStream`，下载数据写入调用方提供的随机偏移写入 Sink（`write(position, data)` / `close(size)` / `abort()`）；C# 中直接持有文件流/HttpClient 的部分由浏览器 API 替代。核心逻辑全部在 [`lib/downloader-core.js`](lib/downloader-core.js)，不依赖 DOM，可在 Node 中做单元测试。

## 文件结构

```
manifest.json                    MV3 清单（version 1.4.0；action.default_popup）
background.js                    service worker：慢速监控 + 下载任务调度
downloader.html / .css / .js     460px 四标签页弹窗界面（下载/进度/日志/安全，含线程滑块、启动本地助手按钮）与交互；只发消息/渲染状态，不下载大文件
offscreen.html / offscreen.js    后台下载器：fetch、Range 分段、OPFS 写入与合并、Blob URL
lib/downloader-core.js           Range 探测、分段调度、慢段拆分/重试、顺序回退
lib/download-job-service.js      后台任务状态机、offscreen 生命周期、chrome.downloads 保存
lib/background-client.js         弹窗 → 后台消息的连接类错误判定与有限重试
lib/slow-download-watcher.js     慢速判定纯函数、阈值与交接 URL
lib/slow-download-service.js     downloads/notifications/alarms/storage 事件处理
icons/                           16/32/48/128 图标
tests/run-tests.mjs              核心逻辑 Node 单元测试（本地 Range 服务器，8 项）
tests/slow-download-tests.mjs    慢速判定、三态设置与通知服务单元测试（fake chrome API，12 项）
tests/download-job-service-tests.mjs  后台任务/offscreen/下载落盘状态机测试（fake chrome API，13 项）
tests/background-client-tests.mjs     后台连接错误识别与重试策略测试（6 项）
tools/e2e-browser.mjs            真实 Edge 弹窗 E2E（下载、取消、关闭弹窗继续）
tools/e2e-slow-prompt.mjs        真实 Edge 慢速下载 → 通知 → 清理 E2E
tools/e2e-slow-auto.mjs          真实 Edge 慢速下载 → 自动取消并交给 PCL 下载 → 校验落盘 E2E
tools/launch-test-edge.ps1       启动带扩展的隔离无头 Edge（端口 9333）
tools/capture-screenshot.mjs     从测试 Edge 截取界面图（按 popup 实际宽度）
tools/make_icons.py              图标生成脚本
docs/screenshot.png              弹窗界面截图（460px 宽 @2x）
```

## 测试

### Node 单元测试（共 39 项）

```powershell
node tests/run-tests.mjs                    # 8 passed
node tests/slow-download-tests.mjs          # 12 passed
node tests/download-job-service-tests.mjs   # 13 passed
node tests/background-client-tests.mjs      # 6 passed
# 或一次跑完
node tests/run-tests.mjs && node tests/slow-download-tests.mjs && node tests/download-job-service-tests.mjs && node tests/background-client-tests.mjs
```

核心测试覆盖：解析工具函数、Range 探测、20 MiB 多线程分段与字节一致性、1 MiB 顺序回退、忽略 Range 回退、0 字节文件、取消语义、错误提示。慢速测试覆盖：阈值、预热/暂停/恢复、未知大小、只提示一次、交接 URL、通知按钮、关闭通知、三态设置及旧布尔键迁移、alarm 扫描、session 恢复、跳过扩展下载；还覆盖自动接管成功（先启动 PCL 再取消原下载、无通知）、PCL 启动失败或已有任务时保留原下载，以及询问中切换到自动模式会清通知并接管当前慢速下载。后台任务测试覆盖：参数校验、创建 offscreen、进度/日志转发、保存与 search 收尾、浏览器中断/offscreen 错误、取消、保存阶段不可取消、过期 jobId 忽略、service worker 重启恢复、offscreen 创建失败后重试。后台连接测试覆盖：首次成功不重试、连接错误重试后成功、收发端错误文本识别、业务错误不重试、重试耗尽抛出最后一次错误、默认重试预算。

### 真实浏览器 E2E（需要本机有 Edge）

在一个**管理员** PowerShell 里启动隔离的无头 Edge（不会影响你正常使用的 Edge 窗口；它会先结束占用测试端口 9333 的旧测试实例）：

```powershell
cd D:\workbuddy\deepseek-harness\pcl-downloader-ext
powershell -NoProfile -ExecutionPolicy Bypass -File tools/launch-test-edge.ps1
node tools/e2e-browser.mjs 9333
node tools/e2e-slow-prompt.mjs 9333
node tools/e2e-slow-auto.mjs 9333
node tools/e2e-slow-realworld.mjs 9345
node tools/e2e-security.mjs 9460
```

`e2e-security.mjs` 会自己起隔离 Edge、本地测试文件服务器与本地扫描助手（不需要预先启动助手或 Edge），结束后清理临时 profile。

说明：

- `launch-test-edge.ps1` 默认用 `%TEMP%\pcl-ext-edge-test-profile` 这个隔离配置目录；它会把该 profile 的 Edge 默认下载目录设为项目下的 `.e2e-downloads`（所以不污染你的真实「下载」文件夹），并打开 9333 远程调试端口。
- **不要**在测试里用 CDP `Browser.setDownloadBehavior` 去覆盖下载目录：实测 Edge 159 一旦设置了这个覆盖，`chrome.downloads.download` 的 `filename` 选项会失效，落盘名变成 UUID.txt。测试是通过上面的 profile 首选项来隔离下载目录的。
- E2E 通过时如果看到 `INFO 清理测试下载目录时文件仍被 Edge 占用` 属正常：测试 Edge 还开着时会锁住刚下载完的文件，任务本身已经 PASS（退出码 0）。结束测试用 Edge 后 `.e2e-downloads` 可以手工删除。测试脚本不会杀掉你正常使用的 Edge。
- 若要重跑弹窗 E2E，建议重新运行 `launch-test-edge.ps1` 得到一个干净的 profile（后台 `storage.session` 会保留上一次的完成/取消状态，初始断言会失败）。

最近一次本机实测（Edge 159.0.4402.72，无头，隔离 profile）：

- Node：**73 passed, 0 failed**（8 核心 + 15 慢速 + 15 后台任务 + 6 后台连接 + 11 安全核心 + 9 安全任务状态机 + 9 本地助手集成）。
- `e2e-security.mjs`（2026-12-26，Edge + 真实 offscreen/Magika + 真实本地助手）：**全部通过**——干净文件双引擎扫描并落盘一致；恶意 LNK 在「自动」下拦截且下载目录无文件；「提醒我」弹窗阻止、以及可疑脚本弹窗选「仍要保存」后落盘；伪装成 `.jpg` 的 PE 由内置 Magika 识别并拦截；「不处理」即使助手地址不可用也跳过扫描直接保存。
- `e2e-browser.mjs`：**ALL BROWSER E2E PASSED**，exit 0：
  - 弹窗加载：460px 布局、3 个标签页、1–64 范围滑块默认 8、`action.default_popup` 已配置；
  - 标签页：下载 / 进度 / 日志互斥切换，点击与方向键均有效，切换不清空输入；
  - 线程滑块：1–64 范围、实时显示数值与填充比例，选到 33 后刷新页面仍保留；
  - 32 MiB、4 线程后台下载：UI 与服务端都观察到 4 个并发连接、5 个请求；完成时展示「已保存：e2e-main.bin」；SHA-256 与源一致；运行期间有 OPFS `*.part` / `*.part.crswap` 临时项，完成后已清理；下载中线程滑块被锁定，完成后恢复；
  - 1.5 MiB 小文件自动单线程并完整落盘（1572864 字节）；
  - 下载进行中关闭扩展页面，后台继续、最终落盘；重新打开可看到完成状态与结果；
  - 取消：UI 复位、OPFS 临时项清理、不生成成品文件、服务端连接断开。
- `e2e-slow-prompt.mjs`：**ALL SLOW-DOWNLOAD BROWSER E2E PASSED**，exit 0：三态设置默认「每次询问我」，三个选项会持久化，切换「永不提醒/自动接管」也会同步旧布尔键；交接参数预填 URL/文件名并显示橙色提示；真实 8 MiB 下载限速约 40 KiB/s 后约 10 秒收到一次通知（实测约 41036 B/s）；持续慢速不重复提示；取消原下载后询问、通知与跟踪状态都被清理。
- `e2e-slow-auto.mjs`：**ALL SLOW-AUTO BROWSER E2E PASSED**，exit 0：在下载页选「自动接管」并确认写入 `mode=auto`；真实 Edge 慢速下载约 8 MiB（16 KiB/400 ms）被自动接管：PCL 任务使用 8 线程和 `slow-auto.bin` 文件名，先启动成功后原 Edge 下载变为 `interrupted / USER_CANCELED`，PCL 保存条目为 `complete`；自动模式全程无 `pcl-slow-*` 通知；接管完成后慢速监控状态清空；`.e2e-downloads/slow-auto.bin` 落盘 8388608 字节且 SHA-256 与源一致，服务器记录到 Range 请求（探测 + 分段）1 条慢速连接并已关闭。

## 已知限制

- **64 只是配置上限**：浏览器的网络栈仍会限制对同一主机的并发连接（HTTP/1.1 通常约 6 条；HTTP/2 多路复用下实际并行度取决于服务器和浏览器调度）。把连接数设为 64 不会保证对端真的看到 64 条同时活跃的连接；同时设置过高连接数也可能给服务器带来不必要的负载，必要时请调低。
- **不能断点续传 / 跨会话恢复**：关闭弹窗继续下载是支持的；但关闭浏览器、退出 Edge 或扩展被禁用会中断当前任务。任务状态保存在 `chrome.storage.session`，service worker 被浏览器回收后重新唤醒可以恢复进行中的任务，但如果此时 offscreen document 已经不存在，会把任务标记为失败（不会假装已完成）。
- **保存位置是浏览器下载目录**：不再使用 File System Access 的「另存为」对话框，不能为单个文件自由选路径；请在 Edge 设置里修改默认下载位置。保存阶段由 `chrome.downloads.download` 执行，若已有同名文件浏览器会自动加后缀（`conflictAction: 'uniquify'`），弹窗显示的以浏览器返回的实际文件名为准。
- 源站必须支持 `Range` 并按请求返回 206 与准确的 `Content-Range`；否则只能单线程。服务器返回长度不一致时核心会报错。
- 受浏览器安全限制，无法设置 Cookie、自定义 Referer、部分请求头，也不内置代理，仅适合公开直链。
- **安全扫描是静态启发式，不是完整杀毒软件**：标准版不含 ClamAV 病毒库、不解压压缩包扫描内部文件；大文件仅上传/扫描采样（头 48 MiB + 尾 16 MiB，或 Magika 头尾各 4 KiB）；PE/宏/YARA 规则可能误报（「提醒我」模式可手动放行）；无法识别纯内存执行、无文件攻击和全新的未知样本。运行时仍应保留 Edge SmartScreen 与 Microsoft Defender 的实时保护。
- **某些危险扩展名（如 `.lnk`）Edge 不允许 `chrome.downloads.download` 保存**：会返回 `Invalid filename`。选中「仍要保存」也会失败，进度页显示中文原因（改名后再试）；「自动帮我处理」与「提醒我 → 阻止并删除」不受影响。安全设置按新建任务时的值生效，已在进行的下载不会中途改变策略。
- 安全设置按新建任务时的值生效：若下载已经进入扫描/等待确认阶段再切换「自动/提醒/不处理」，该次任务仍按开始时读取的设置执行，下一次新建下载生效。
- 大文件下载期间 OPFS 会占用等量临时空间，保存时还要再写一份成品；请确保磁盘有约两倍文件大小的空间。
- 本扩展为独立的浏览器移植实现，并非 PCL / PCL CE 官方扩展；原项目与本移植的作者无关联。原 PCL CE 代码为 Apache-2.0 许可。

## 故障排查

- **弹窗显示「无法连接扩展后台：Could not establish connection. Receiving end does not exist.」**：这是 Chrome 的 `runtime.sendMessage` 在那一刻没有找到监听消息的后台 service worker。常见于刚重新加载扩展、Edge 刚从休眠恢复或 worker 刚被回收。1.3.1 起弹窗会自动短暂重试；若仍显示该提示，请关闭弹窗后重新打开，或到 `edge://extensions/` 点本扩展的「重新加载」，确认版本号显示为 1.4.0 后再打开弹窗。**改过扩展目录里的文件后不点重新加载，旧 worker 可能一直没有消息监听——自动重试也救不了，必须重新加载扩展。**
- **弹窗下方多出一整块灰色空白（1.3.2 修复）**：旧版给 `html` 设了全局 `min-height: 100%` 和渐变背景，弹出窗口按内容测量高度时被初始视口高度撑到 600px，内容只有 429px，下方就露出一大块灰色。1.3.2 只有在宽度 ≥600px 的预览页里才设置该规则；在 460px 弹窗中背景由 `body` 的窗口底色铺满。
- **安全栏显示「本地助手：未连接」**：直接点「安全」页里的 **「启动本地助手」**；若提示未注册启动器，运行一次 `scanner-helper\register-native-host.ps1`（便携包双击「复制到本机并打开Edge.cmd」已自动注册）。仍失败可手动双击 `scanner-helper\start-helper.cmd` 并保持窗口开启，首次使用源码版先运行 `scanner-helper\install-helper.cmd`。未启动助手不影响下载，只是查杀只靠内置 Magika；也可在控制台执行 `chrome.storage.local.set({ 'pcl-downloader-ext.security-helper-url': 'http://127.0.0.1:端口/scan' })` 改端口，改后重新打开弹窗刷新状态。
- **「仍要保存」后报「无法交给浏览器保存：浏览器拒绝了该文件名」**：Edge 的 `downloads.download` 不允许保存 `.lnk` 等危险扩展名（返回 `Invalid filename`）。这是浏览器行为，不是扫描误判；可改文件名或放弃该文件。
- **扫描一直停在「安全扫描中…」**：先检查本地助手端口是否可达（`curl http://127.0.0.1:47821/health`）；助手请求 45 秒超时会自动转为仅内置识别结果继续保存，同时日志/进度页会写明助手不可用。若卡在「等待确认扫描结果…」，检查是否打开了 `scan-prompt.html` 小窗（Windows 可能在任务栏闪烁），直接关窗会按阻止保存收尾。
