# 如何为项目做贡献

> **重要：** 提交 Issue 或 Pull Request 前，请先阅读 [开发与测试说明](README.md#️-开发与测试) 与 [AI 使用规范](AGENTS.md)。使用生成式 AI 工具时，必须如实披露使用情况，并对提交内容的正确性承担全部责任。

## 开始之前

- 查看 [Issues](https://github.com/CNA100prorise/PCL-Downloader-Ext/issues) 寻找可以参与的任务，或创建新 Issue 讨论你的想法。
- 本项目是独立第三方浏览器扩展，与 PCL 官方及 PCL 社区无隶属关系；请勿向 PCL 社区仓库反馈本扩展的问题。

## 贡献流程

### 报告问题

1. 在提交 Issue 前，请先搜索是否已有相关 Issue。
2. 使用提供的 Issue 模板（Bug 反馈 / 优化建议）。
3. 包含以下信息：清晰的问题描述、复现步骤、扩展版本与浏览器/系统信息、预期与实际行为对比、相关日志/截图（如有）。
4. 请先在自己机器上复现并核实；AI 生成的未核实内容不要直接提交。

### 提交代码

1. Fork 仓库并克隆到本地：

   ```bash
   git clone https://github.com/你的用户名/PCL-Downloader-Ext.git
   ```

2. 创建你的分支（请以 `dev` 为基准）：

   ```bash
   git checkout dev
   git checkout -b feat/your-feat-name
   # 或
   git checkout -b fix/issue-number-desc
   ```

3. 遵循项目代码风格进行编写，不要提交与修改无关的文件。
4. 提交前在本地运行测试（见下节）。
5. 使用 Angular 规范提交信息：

   ```bash
   git commit -m "<type>(scope): <subject>"
   ```

   常见 type：`feat`、`fix`、`docs`、`refactor`、`test`、`chore`、`ci`。
6. 推送分支到你的 Fork 并创建 Pull Request，目标分支为 `dev`，详细填写 PR 模板。

## 开发规范

### 环境与测试

- 需要 Node.js 22+；本地助手测试需要 Python 3.10+（或先运行 `scanner-helper/install-helper.cmd` 创建 `.venv`）。
- 提交前请运行：

  ```bash
  npm install
  npm test
  ```

- 改动下载核心 / 状态机 / 安全扫描时，请补充或更新 `tests/` 下的单元测试；改动 UI 时建议在真实 Edge 运行对应 `tools/e2e-*.mjs` 验证。
- 修改 `lib/magika-browser.js` 或升级 Magika 后，请运行 `npm run build:magika` 重新生成 `lib/vendor/magika.bundle.js`。

### 代码约定

- 扩展运行代码使用原生 ES Modules，不引入运行时打包步骤（仅 Magika bundle 由 esbuild 预构建）。
- 新增扫描引擎或规则时，保持结论语义一致：`verdict` 仅取 `clean` / `suspicious` / `malicious` / `unknown`；新增规则需附带误报/漏报说明与测试用例。
- 不要提交以下内容：`key.pem`（扩展 ID 私钥）、`node_modules/`、`scanner-helper/.venv/`、`scanner-helper/helper.log`、`scanner-helper/com.pcl.scan_helper.json`（本机绝对路径）、`.e2e-downloads/`、`dist/` 或打包 zip。
- 不要引入远程代码、统计上报或未经说明的网络请求；新增外部请求必须在 README / PR 中明确说明发送的数据内容与默认开关状态。

## 行为准则

请保持友善与尊重，就事论事；不提交恶意样本、凭据或他人的隐私信息。安全相关问题请优先通过 Issue 私下沟通修复细节，避免公开可直接利用的细节。
