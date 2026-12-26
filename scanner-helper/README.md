# 本地扫描助手（标准版 · 不含 ClamAV）

这是「PCL 多线程下载器」的可选本地查杀服务，只监听 `127.0.0.1:47821`，不联网、不上传样本。

## 组成

| 引擎 | 作用 |
|---|---|
| YARA-X + `rules/builtin.yar` | 快捷方式调用编码 PowerShell、脚本下载执行、LOLBin 滥用、Office 宏、RTF 对象更新、EICAR 测试文件等规则 |
| pefile | 解析 PE 头、节区熵、导入表（进程注入 / 网络 API 组合）、数字签名证书表 |
| LnkParse3 | 解析 `.lnk` 的目标路径、命令行参数、工作目录，判断是否指向脚本解释器 / 隐藏编码参数 |
| oletools | 检测 OLE / OOXML / RTF 中的 VBA 宏、自动执行入口与可疑关键字 |

## 安装与启动

1. 首次使用双击 `install-helper.cmd`（会创建 `.venv` 并安装 `requirements.txt` 里的 4 个库，约 60–100 MB）。
2. 之后每次下载前双击 `start-helper.cmd`，保持黑窗口开着即可。
3. 在扩展弹窗「下载安全扫描」下方可以看到「本地助手：在线（YARA-X 规则 N 条）」。
   不启动助手也能用：只剩扩展内置 Magika 类型识别 + 文件名检查。

命令行：`start-helper.cmd --port 47821 --verbose`（`--verbose` 打印访问日志）。

## 接口

- `GET /health` → `{ok, version, rules, engines:{yaraX, pefile, LnkParse3, oletools}}`
- `POST /scan`（`Content-Type: application/octet-stream`，请求体为文件原始字节）
  - 请求头可选：`X-Filename: <encodeURIComponent 文件名>`、`X-Partial: 1`、`X-Original-Size`
  - 响应：`{ok, verdict: clean|suspicious|malicious, threats[], notes[], details, summary, partial, elapsedMs}`

## 边界与限制

- 标准版**不含 ClamAV 病毒库**，不会解包压缩包；压缩包只做类型识别，不解压扫描。
- 大文件由扩展采样上传（头 48 MiB + 尾 16 MiB），结论标注 `partial`。
- 宏/PE 规则属于行为与结构启发式，可能误报；「提醒我」模式下可以在弹窗里选择「仍要保存」。
- 所有检查都在临时文件上进行，扫描完成立即删除；服务不写日志文件。
