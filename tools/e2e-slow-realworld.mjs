// 真实冲突环境 E2E：
// 同时加载本扩展 + Xget Now + FetchV（它们都注册了 onDeterminingFilename），
// 复现真实用户 Edge 里「filename 参数被忽略」的环境，并验证：
//   A. 自动接管：文件名正确（不是 UUID）、PCL 保存完成后才取消原下载；
//   B. 每次询问：打开可见的扩展询问窗口，点击「改用 PCL」真正启动并保存正确文件名；
//   C. 永不提醒：慢速期间不弹窗、不发通知；
//   D. 其他扩展发起的下载（byExtensionId 非空，模拟 Xget 重定向）也能触发询问。
// 用法：node tools/e2e-slow-realworld.mjs [cdpPort=9345]
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';

const cdpPort = Number(process.argv[2] || 9345);
const cdpBase = `http://127.0.0.1:${cdpPort}`;
const projectRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const EXTENSION_NAME = 'PCL 多线程下载器';
const MODE_KEY = 'pcl-downloader-ext.slow-download-mode';
const STATE_KEY = 'pcl-downloader-ext.slow-download-state';
const JOB_KEY = 'pclDownloaderJob.v1';
const SIZE = 8 * 1024 * 1024;
const CHUNK = 16 * 1024;
const INTERVAL_MS = 400;

const edgeExtRoot = path.join(os.homedir(), 'AppData/Local/Microsoft/Edge/User Data/Profile 2/Extensions');
function findLatestExtDir(id) {
  const dir = path.join(edgeExtRoot, id);
  if (!fs.existsSync(dir)) return null;
  const versions = fs.readdirSync(dir).filter((n) => fs.existsSync(path.join(dir, n, 'manifest.json')));
  return versions.length ? path.join(dir, versions.sort().at(-1)) : null;
}
const companionExts = [
  ['Xget Now', findLatestExtDir('jigpfhbegabdenhihpplcjhpfdcgnalc')],
  ['FetchV', findLatestExtDir('dbepbhhcmhodojepbagfppgpieeplpik')],
].filter(([, p]) => p);

const profileDir = path.join(os.tmpdir(), `pcl-realworld-e2e-${process.pid}`);
const downloadDir = path.join(profileDir, 'downloads');

// 内容确定性：SHA-256 校验合并文件字节
const content = Buffer.alloc(SIZE);
for (let i = 0; i < SIZE; i += 1) content[i] = (i * 17 + 3) & 0xff;
const expectedSha256 = crypto.createHash('sha256').update(content).digest('hex');
const serverStats = {};

function record(name, key) {
  serverStats[name] ||= { slowStarts: 0, rangeRequests: 0, slowClosed: 0 };
  serverStats[name][key] = (serverStats[name][key] || 0) + 1;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  const match = url.pathname.match(/^\/([a-z-]+)\.bin$/);
  if (!match) {
    res.writeHead(404);
    res.end('not found');
    return;
  }
  const name = `${match[1]}.bin`;
  const range = req.headers.range;
  if (range) {
    record(name, 'rangeRequests');
    const m = String(range).match(/bytes=(\d+)-(\d*)/);
    const start = m ? Number(m[1]) : 0;
    const end = m && m[2] ? Math.min(SIZE - 1, Number(m[2])) : SIZE - 1;
    if (start >= SIZE || start > end) {
      res.writeHead(416, { 'Content-Range': `bytes */${SIZE}` });
      res.end();
      return;
    }
    res.writeHead(206, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(end - start + 1),
      'Content-Range': `bytes ${start}-${end}/${SIZE}`,
      'Accept-Ranges': 'bytes',
      'Content-Disposition': `attachment; filename="${name}"`,
      'Cache-Control': 'no-store',
    });
    res.end(content.subarray(start, end + 1));
    return;
  }

  record(name, 'slowStarts');
  res.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': String(SIZE),
    'Accept-Ranges': 'bytes',
    'Content-Disposition': `attachment; filename="${name}"`,
    'Cache-Control': 'no-store',
  });
  const chunk = content.subarray(0, CHUNK);
  let sent = 0;
  let closed = false;
  let timer = null;
  const cleanup = () => {
    if (closed) return;
    closed = true;
    if (timer) clearInterval(timer);
    record(name, 'slowClosed');
  };
  res.on('close', cleanup);
  timer = setInterval(() => {
    if (closed || res.destroyed) return cleanup();
    if (sent >= SIZE) {
      res.end();
      return cleanup();
    }
    res.write(chunk);
    sent += CHUNK;
  }, INTERVAL_MS);
});

function connect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 0;
    const pending = new Map();
    const api = {
      send(method, params = {}) {
        return new Promise((res, rej) => {
          const id = ++nextId;
          pending.set(id, { res, rej });
          ws.send(JSON.stringify({ id, method, params }));
        });
      },
      close() {
        try { ws.close(); } catch {}
      },
    };
    ws.onopen = () => resolve(api);
    ws.onerror = (e) => reject(new Error(`WS error: ${e.message || 'unknown'}`));
    ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id && pending.has(msg.id)) {
        const { res, rej } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(msg.error.message));
        else res(msg.result);
      }
    };
  });
}

async function evaluate(client, expression) {
  const r = await client.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
}

function assert(cond, msg) {
  if (!cond) throw new Error(`assert failed: ${msg}`);
}

async function listTargets() {
  return (await fetch(`${cdpBase}/json/list`)).json();
}

async function openTarget(url) {
  const r = await fetch(`${cdpBase}/json/new?${encodeURIComponent(url)}`, { method: 'PUT' });
  if (!r.ok) throw new Error(`openTarget failed ${url}: ${r.status}`);
  return r.json();
}

async function closeTarget(id) {
  try { await fetch(`${cdpBase}/json/close/${id}`); } catch {}
}

async function findExtensionId() {
  for (let i = 0; i < 40; i += 1) {
    const targets = await listTargets();
    for (const t of targets.filter((x) => x.type === 'service_worker' && x.url.endsWith('/background.js'))) {
      try {
        const c = await connect(t.webSocketDebuggerUrl);
        const name = await evaluate(c, 'chrome.runtime.getManifest().name');
        c.close();
        if (name === EXTENSION_NAME) return new URL(t.url).hostname;
      } catch {}
    }
    await delay(250);
  }
  throw new Error('未找到 PCL 扩展 service worker');
}

async function setMode(extClient, mode) {
  await evaluate(extClient, `(async () => { await chrome.storage.local.set({ ${JSON.stringify(MODE_KEY)}: ${JSON.stringify(mode)}, 'pcl-downloader-ext.slow-prompt-enabled': ${mode !== 'never'} }); return true; })()`);
}

async function getJob(extClient) {
  return JSON.parse(await evaluate(extClient, `(async () => JSON.stringify((await chrome.storage.session.get(${JSON.stringify(JOB_KEY)}))[${JSON.stringify(JOB_KEY)}] || null))()`));
}

async function getMonitor(extClient) {
  return JSON.parse(await evaluate(extClient, `(async () => JSON.stringify((await chrome.storage.session.get(${JSON.stringify(STATE_KEY)}))[${JSON.stringify(STATE_KEY)}] || {trackers:{},prompts:{}}))()`));
}

async function getDownloads(extClient) {
  return JSON.parse(await evaluate(extClient, '(async () => JSON.stringify(await chrome.downloads.search({})))()'));
}

async function getOpenPromptTargets(extensionId) {
  const prefix = `chrome-extension://${extensionId}/prompt.html`;
  return (await listTargets()).filter((t) => t.type === 'page' && t.url.startsWith(prefix));
}

async function waitForJobDoneAfter(extClient, previousJobId, timeoutMs = 20000) {
  const startedAt = Date.now();
  const deadline = startedAt + timeoutMs;
  let job = null;
  while (Date.now() < deadline) {
    job = await getJob(extClient);
    if (job?.jobId && job.jobId !== previousJobId && (job.status === 'done' || job.status === 'error')) {
      return { ...job, waitedMs: Date.now() - startedAt };
    }
    await delay(300);
  }
  throw new Error(`等待 PCL 任务完成超时(${timeoutMs}ms)：${JSON.stringify(job)} stats=${JSON.stringify(serverStats)}`);
}

async function verifySavedFile(extensionId, extClient, job, expectedName, label) {
  assert(job.status === 'done', `${label}: PCL 状态应为 done: ${JSON.stringify(job)}`);
  const items = await getDownloads(extClient);
  const pclItem = items.find((i) => i.id === job.downloadId);
  assert(pclItem && pclItem.state === 'complete', `${label}: PCL 浏览器下载条目应完成: ${JSON.stringify(pclItem)}`);
  const leaf = String(pclItem.filename || '').split(/[\\/]/).pop();
  // 原下载尚未取消期间仍占用目标名，因此 PCL 可能以「name (1).bin」去重命名；绝不能再是裸 blob UUID。
  const stem = expectedName.replace(/\.bin$/, '');
  const expectedPattern = new RegExp(`^${stem}( \\(\\d+\\))?\\.bin$`);
  assert(expectedPattern.test(leaf), `${label}: 文件名应为 ${expectedName} 或其去重形式，实际 ${leaf}`);
  assert(!/^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(leaf), `${label}: 文件名仍是 blob UUID: ${leaf}`);
  assert(job.resultMessage.includes(leaf), `${label}: 结果提示应包含实际落盘文件名 ${leaf}，实际 ${job.resultMessage}`);
  const filePath = path.join(downloadDir, leaf);
  assert(fs.existsSync(filePath), `${label}: 下载目录中应存在 ${leaf}（实际：${fs.readdirSync(downloadDir).join(',')}）`);
  const sha = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
  assert(sha === expectedSha256, `${label}: 文件 SHA-256 不匹配`);
  return items;
}

let edgeProc = null;
let extClient = null;
let extPageTarget = null;

async function main() {
  fs.rmSync(profileDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(profileDir, 'Default'), { recursive: true });
  fs.mkdirSync(downloadDir, { recursive: true });
  fs.writeFileSync(path.join(profileDir, 'Default', 'Preferences'), JSON.stringify({
    download: { default_directory: downloadDir, prompt_for_download: false, directory_upgrade: true },
  }));

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  // 与真实 Profile 2 一致：Xget/FetchV 早已安装（2026-08），本扩展最后加载（安装最晚）。
  const allExts = [...companionExts.map(([, p]) => p), projectRoot];
  console.log(`INFO  伴随扩展：${companionExts.map(([n]) => n).join('、') || '无'}`);

  const args = [
    `--remote-debugging-port=${cdpPort}`,
    `--user-data-dir=${profileDir}`,
    `--disable-extensions-except=${allExts.join(',')}`,
    `--load-extension=${allExts.join(',')}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-features=msEdgeFirstRunExperience,msEdgeSidebarV2',
    '--window-size=1280,900',
    'about:blank',
  ];
  edgeProc = spawn(EDGE, args, { stdio: 'ignore' });

  for (let i = 0; i < 80; i += 1) {
    try { await listTargets(); break; } catch { await delay(250); }
  }
  const extensionId = await findExtensionId();
  console.log(`INFO  本扩展 ID: ${extensionId}`);
  extPageTarget = await openTarget(`chrome-extension://${extensionId}/downloader.html`);
  extClient = await connect(extPageTarget.webSocketDebuggerUrl);
  for (let i = 0; i < 60; i += 1) {
    if (await evaluate(extClient, 'document.readyState === "complete"')) break;
    await delay(100);
  }

  // 记录当前 Edge 是否真的有其他扩展的 onDeterminingFilename 生效环境（通过最终保存文件名即可证明）。

  // ---------- A. 自动接管 ----------
  await setMode(extClient, 'auto');
  const beforeAuto = await getJob(extClient);
  const pageTarget = await openTarget('about:blank');
  const pageClient = await connect(pageTarget.webSocketDebuggerUrl);
  await pageClient.send('Page.enable');
  await pageClient.send('Page.navigate', { url: `${baseUrl}/auto-test.bin?run=${Date.now()}` });
  await delay(1500);
  const jobAuto = await waitForJobDoneAfter(extClient, beforeAuto?.jobId);
  let items = await verifySavedFile(extensionId, extClient, jobAuto, 'auto-test.bin', '[自动]');
  const origAuto = items.find((i) => i.url.startsWith(`${baseUrl}/auto-test.bin`));
  assert(origAuto && origAuto.state === 'interrupted', `[自动] 原下载应在 PCL 完成后被取消: ${JSON.stringify(origAuto)}`);
  assert(jobAuto.logs.some((l) => l.includes(`已取消原浏览器下载 #${origAuto.id}`)), `[自动] 日志应记录保存完成后取消原下载: ${jobAuto.logs.join(' | ')}`);
  console.log('PASS A 自动模式：文件名保持 auto-test.bin（非 UUID），PCL 保存完成后才取消原 Edge 下载，SHA-256 一致');

  // ---------- B. 每次询问：弹出窗口 → 点击「改用 PCL」 ----------
  await setMode(extClient, 'ask');
  await delay(500);
  const beforeAsk = await getJob(extClient);
  await pageClient.send('Page.navigate', { url: `${baseUrl}/ask-test.bin?run=${Date.now()}` });
  const askNavAt = Date.now();
  let promptTargets = [];
  const promptDeadline = Date.now() + 16_000;
  while (Date.now() < promptDeadline) {
    promptTargets = await getOpenPromptTargets(extensionId);
    if (promptTargets.length === 1) break;
    await delay(250);
  }
  const askPromptMs = Date.now() - askNavAt;
  assert(promptTargets.length === 1, `[询问] 16 秒内应打开 1 个可见询问窗口，实际 ${promptTargets.length}`);
  assert(askPromptMs <= 16_000, `[询问] 弹窗出现太慢：${askPromptMs}ms`);
  const pClient = await connect(promptTargets[0].webSocketDebuggerUrl);
  for (let i = 0; i < 30; i += 1) {
    if (await evaluate(pClient, 'document.body.dataset.ready === "1"')) break;
    await delay(100);
  }
  const promptText = await evaluate(pClient, 'JSON.stringify({file:document.getElementById("file-name").textContent, speed:document.getElementById("file-speed").textContent, useBtn:!document.getElementById("use-pcl-btn").disabled})');
  const pt = JSON.parse(promptText);
  assert(pt.file.includes('ask-test'), `[询问] 弹窗应显示文件名: ${promptText}`);
  assert(pt.speed.includes('KiB/s'), `[询问] 弹窗应显示当前速度: ${promptText}`);
  assert(pt.useBtn, '[询问] 主按钮应可点击');

  // 先确认：点按钮前原下载仍在进行。
  items = await getDownloads(extClient);
  const origAskBefore = items.find((i) => i.url.startsWith(`${baseUrl}/ask-test.bin`));
  assert(origAskBefore?.state === 'in_progress', '[询问] 点按钮前原下载应仍在进行');

  await evaluate(pClient, 'document.getElementById("use-pcl-btn").click(); true');
  pClient.close();
  const jobAsk = await waitForJobDoneAfter(extClient, beforeAsk?.jobId);
  items = await verifySavedFile(extensionId, extClient, jobAsk, 'ask-test.bin', '[询问]');
  const origAsk = items.find((i) => i.id === origAskBefore.id);
  assert(origAsk?.state === 'interrupted', '[询问] PCL 保存成功后原下载被取消');
  const remainingPrompts = await getOpenPromptTargets(extensionId);
  assert(remainingPrompts.length === 0, '[询问] 接管后询问窗口应全部关闭');
  console.log('PASS B 每次询问：弹出可见扩展窗口（不依赖系统横幅通知），点「改用 PCL」真正启动 PCL，文件名正确且原下载安全收尾');

  // ---------- C. 永不提醒 ----------
  await setMode(extClient, 'never');
  await delay(500);
  await pageClient.send('Page.navigate', { url: `${baseUrl}/never-test.bin?run=${Date.now()}` });
  await delay(15_000);
  const neverPrompts = await getOpenPromptTargets(extensionId);
  const monitorNever = await getMonitor(extClient);
  items = await getDownloads(extClient);
  const origNever = items.find((i) => i.url.startsWith(`${baseUrl}/never-test.bin`));
  assert(neverPrompts.length === 0 && Object.keys(monitorNever.prompts || {}).length === 0, '[永不] 15 秒后不应有任何询问');
  assert(origNever?.state === 'in_progress', '[永不] 原下载不应被自动取消');
  await evaluate(extClient, `(async () => { await chrome.downloads.cancel(${origNever.id}); return true; })()`);
  console.log('PASS C 永不提醒：慢速超过预热期仍无窗口/通知，原下载不被取消');

  // ---------- D. 其他扩展发起的下载（byExtensionId 非空，直接用 Xget Now 的身份发起） ----------
  await setMode(extClient, 'ask');
  await delay(500);
  const xgetId = 'jigpfhbegabdenhihpplcjhpfdcgnalc';
  const xgetTarget = await openTarget(`chrome-extension://${xgetId}/manifest.json`);
  const xgetClient = await connect(xgetTarget.webSocketDebuggerUrl);
  await delay(300);
  const dlResult = await evaluate(xgetClient, `(async () => {
    try {
      if (!chrome.downloads) return JSON.stringify({ err: 'no chrome.downloads' });
      const id = await chrome.downloads.download({ url: ${JSON.stringify(baseUrl + '/by-ext.bin?run=' + Date.now())} });
      return JSON.stringify({ id, selfId: chrome.runtime.id });
    } catch (e) { return JSON.stringify({ err: String(e) }); }
  })()`);
  console.log('INFO  Xget 页面发起下载结果:', dlResult);
  xgetClient.close();
  await closeTarget(xgetTarget.id);

  let stubItem = null;
  for (let i = 0; i < 20; i += 1) {
    items = await getDownloads(extClient);
    stubItem = items.find((i) => i.url.startsWith(`${baseUrl}/by-ext.bin`));
    if (stubItem) break;
    await delay(200);
  }
  assert(stubItem && stubItem.byExtensionId === xgetId, `该下载应由 Xget Now 发起（byExtensionId 非空）: ${JSON.stringify(stubItem)}`);

  const extPromptDeadline = Date.now() + 16_000;
  let extPrompts = [];
  while (Date.now() < extPromptDeadline) {
    extPrompts = await getOpenPromptTargets(extensionId);
    if (extPrompts.length > 0) break;
    await delay(400);
  }
  assert(extPrompts.length === 1, '[扩展下载] byExtensionId 非空的慢速下载也应触发询问窗口');
  // 关闭询问并取消原下载。
  const epClient = await connect(extPrompts[0].webSocketDebuggerUrl);
  await evaluate(epClient, 'document.getElementById("keep-btn").click(); true');
  epClient.close();
  await evaluate(extClient, `(async () => { await chrome.downloads.cancel(${stubItem.id}); return true; })()`);
  console.log('PASS D 第三方扩展发起的下载：不再被 byExtensionId 过滤漏掉，慢速同样弹窗询问');

  pageClient.close();
  await closeTarget(pageTarget.id);
  console.log('ALL REALWORLD SLOW-DOWNLOAD E2E PASSED');
}

main()
  .catch((err) => {
    console.error(err.stack || err);
    process.exitCode = 1;
  })
  .finally(async () => {
    try { extClient?.close(); } catch {}
    if (extPageTarget) await closeTarget(extPageTarget.id);
    try { server.close(); server.closeAllConnections?.(); } catch {}
    if (edgeProc) {
      try { edgeProc.kill(); } catch {}
      await delay(800);
    }
    // 只清理本脚本自建的临时测试目录与下载副本，不碰用户文件。
    try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
  });
