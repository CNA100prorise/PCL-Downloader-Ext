// 安全扫描端到端验证：真实 Edge（隔离 profile）+ 扩展 + 本地扫描助手。
// 运行：node tools/e2e-security.mjs 9460
// 覆盖：自动拦截（YARA 恶意 LNK / Magika 伪装 PE）、提醒我（阻止 / 仍要保存）、不处理（零扫描直通保存）。

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');
const helperDir = path.join(projectRoot, 'scanner-helper');
const helperPython = path.join(helperDir, '.venv', 'Scripts', 'python.exe');
const EDGE = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
const CDP_PORT = Number(process.argv[2] || 9460);

const log = (...args) => console.log('[e2e-security]', ...args);
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

/* ---------- 测试文件 ---------- */
const cleanText = Buffer.from('PCL security e2e clean file — 这是一份正常文本。\n'.repeat(120), 'utf8');
const lnkMagic = Buffer.from('4c00000001140200', 'hex');
const evilLnk = Buffer.concat([
  lnkMagic,
  Buffer.alloc(48),
  Buffer.from('powershell'),
  Buffer.from(' -encodedcommand '),
  Buffer.from('SQBFAFgA'),
  Buffer.from(' hidden'),
]);
const psRun = ['power', 'shell', '.exe -NoProfile -WindowStyle Hidden -Encoded', 'Command SQBFAFgA\n'].join('');
const suspiciousText = Buffer.from(psRun, 'utf8');
const notepadPath = 'C:/Windows/System32/notepad.exe';
assert(fs.existsSync(notepadPath), '测试需要 C:/Windows/System32/notepad.exe');
const fakeJpgPe = fs.readFileSync(notepadPath);

const files = {
  '/clean.txt': { body: cleanText, type: 'text/plain; charset=utf-8', name: 'clean.txt' },
  '/evil.lnk': { body: evilLnk, type: 'application/octet-stream', name: 'evil.lnk' },
  '/suspicious.txt': { body: suspiciousText, type: 'text/plain; charset=utf-8', name: 'suspicious.txt' },
  '/photo.jpg': { body: fakeJpgPe, type: 'image/jpeg', name: 'photo.jpg' },
};

/* ---------- 本地下载服务器 ---------- */
const fileServer = http.createServer((req, res) => {
  const pathname = new URL(req.url, 'http://x').pathname;
  const entry = files[pathname];
  if (!entry) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
    return;
  }
  const body = entry.body;
  const range = req.headers.range;
  if (range) {
    const m = /bytes=(\d+)-(\d*)/.exec(range);
    if (m) {
      const start = Number(m[1]);
      const end = m[2] === '' ? body.length - 1 : Math.min(body.length - 1, Number(m[2]));
      if (start > end || start >= body.length) {
        res.writeHead(416, { 'Content-Range': `bytes */${body.length}` });
        res.end();
        return;
      }
      const chunk = body.subarray(start, end + 1);
      res.writeHead(206, {
        'Content-Type': entry.type,
        'Content-Length': String(chunk.length),
        'Content-Range': `bytes ${start}-${end}/${body.length}`,
        'Accept-Ranges': 'bytes',
        'Content-Disposition': `attachment; filename="${entry.name}"`,
        'Cache-Control': 'no-store',
      });
      res.end(chunk);
      return;
    }
  }
  res.writeHead(200, {
    'Content-Type': entry.type,
    'Content-Length': String(body.length),
    'Accept-Ranges': 'bytes',
    'Content-Disposition': `attachment; filename="${entry.name}"`,
    'Cache-Control': 'no-store',
  });
  res.end(body);
});
await new Promise((resolve) => fileServer.listen(0, '127.0.0.1', resolve));
const fileBaseUrl = `http://127.0.0.1:${fileServer.address().port}`;

/* ---------- 本地扫描助手 ---------- */
function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}
const helperPort = await freePort();
const helperBaseUrl = `http://127.0.0.1:${helperPort}`;
let helperLog = '';
const helperProc = spawn(helperPython, [path.join(helperDir, 'scanner_helper.py'), '--port', String(helperPort)], {
  cwd: helperDir,
  stdio: ['ignore', 'pipe', 'pipe'],
});
helperProc.stdout.on('data', (d) => { helperLog += d.toString(); });
helperProc.stderr.on('data', (d) => { helperLog += d.toString(); });

async function waitHelperReady(timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${helperBaseUrl}/health`);
      if (res.ok) return await res.json();
    } catch {
      // 重试。
    }
    await delay(200);
  }
  throw new Error(`本地扫描助手未就绪：${helperLog.slice(0, 500)}`);
}
const helperHealth = await waitHelperReady();
log(`本地助手已启动 :${helperPort}，规则 ${helperHealth.rules} 条`);

/* ---------- 隔离 Edge ---------- */
const profileDir = path.join(os.tmpdir(), `pcl-sec-e2e-${Date.now()}`);
const downloadDir = path.join(profileDir, 'downloads');
fs.mkdirSync(path.join(profileDir, 'Default'), { recursive: true });
fs.mkdirSync(downloadDir, { recursive: true });
fs.writeFileSync(
  path.join(profileDir, 'Default', 'Preferences'),
  JSON.stringify({
    download: { default_directory: downloadDir, prompt_for_download: false, directory_upgrade: true },
  }),
);

const edgeProc = spawn(
  EDGE,
  [
    `--remote-debugging-port=${CDP_PORT}`,
    `--user-data-dir=${profileDir}`,
    `--disable-extensions-except=${projectRoot}`,
    `--load-extension=${projectRoot}`,
    '--no-first-run',
    '--no-default-browser-check',
    'about:blank',
  ],
  { stdio: 'ignore' },
);

const listTargets = async () => (await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`)).json();

function connect(wsUrl, onEvent = null) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let seq = 0;
    const pending = new Map();
    ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      } else if (msg.method && onEvent) {
        onEvent(msg);
      }
    };
    ws.onopen = () => resolve({
      send(method, params = {}) {
        return new Promise((res) => {
          const id = ++seq;
          pending.set(id, res);
          ws.send(JSON.stringify({ id, method, params }));
        });
      },
      close() { ws.close(); },
    });
    ws.onerror = reject;
  });
}

async function evaluate(client, expression) {
  const reply = await client.send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (reply.result?.exceptionDetails) {
    throw new Error(`页面脚本异常：${JSON.stringify(reply.result.exceptionDetails).slice(0, 600)}`);
  }
  return reply.result?.result?.value;
}

function waitForFile(filePath, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  return (async () => {
    while (Date.now() < deadline) {
      if (fs.existsSync(filePath)) return true;
      await delay(100);
    }
    return false;
  })();
}

let pageClient = null;
let extId = '';
let swClient = null;

try {
  // 等待 Edge 与扩展 service worker
  let swTarget = null;
  const swDeadline = Date.now() + 40000;
  while (Date.now() < swDeadline && !swTarget) {
    try {
      const targets = await listTargets();
      for (const t of targets.filter((x) => x.type === 'service_worker' && x.url.endsWith('/background.js'))) {
        try {
          const c = await connect(t.webSocketDebuggerUrl);
          const name = await evaluate(c, 'chrome.runtime.getManifest().name');
          if (name === 'PCL 多线程下载器') {
            swTarget = t;
            extId = new URL(t.url).hostname;
            swClient = c;
            break;
          }
          c.close();
        } catch {
          // 继续找。
        }
      }
    } catch {
      // Edge 未就绪。
    }
    if (!swTarget) await delay(300);
  }
  assert(swTarget, '未找到扩展 service worker');
  log(`扩展已加载：${extId}`);

  if (swClient) {
    await swClient.send('Runtime.enable');
    swClient.send('Log.enable');
    const swEvents = [];
    // 重新连接以便收集事件
    swClient.close();
    swClient = await connect(swTarget.webSocketDebuggerUrl, (msg) => {
      if (msg.method === 'Runtime.exceptionThrown') {
        swEvents.push(`EXC ${JSON.stringify(msg.params.exceptionDetails).slice(0, 300)}`);
      }
      if (msg.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(msg.params.type)) {
        swEvents.push(`CONSOLE(${msg.params.type}) ${msg.params.args.map((a) => a.value || a.description).join(' ')}`.slice(0, 400));
      }
    });
    await swClient.send('Runtime.enable');
    globalThis.__swEvents = swEvents;
  }

  // 打开扩展弹窗页（以标签页形式便于真实操作控件）
  const pageTarget = await (await fetch(
    `http://127.0.0.1:${CDP_PORT}/json/new?${encodeURIComponent(`chrome-extension://${extId}/downloader.html`)}`,
    { method: 'PUT' },
  )).json();
  pageClient = await connect(pageTarget.webSocketDebuggerUrl);
  for (let i = 0; i < 80; i += 1) {
    try {
      const ready = await evaluate(pageClient, 'document.body?.dataset?.ready || ""');
      if (ready === '1') break;
    } catch {
      // 页面尚未加载。
    }
    await delay(200);
  }
  assert.equal(await evaluate(pageClient, 'document.body.dataset.ready'), '1', '弹窗页未初始化完成');

  // 设置本地助手地址，刷新页面让状态栏检测在线
  await evaluate(pageClient, `chrome.storage.local.set({ 'pcl-downloader-ext.security-helper-url': ${JSON.stringify(`${helperBaseUrl}/scan`)} })`);
  await evaluate(pageClient, 'location.reload()').catch(() => {});
  for (let i = 0; i < 80; i += 1) {
    await delay(200);
    try {
      const ready = await evaluate(pageClient, 'document.body?.dataset?.ready || ""');
      const helperState = await evaluate(pageClient, 'document.getElementById("helper-status")?.dataset?.state || ""');
      if (ready === '1' && helperState === 'online') break;
    } catch {
      // 页面刷新中。
    }
  }
  const helperText = await evaluate(pageClient, 'document.getElementById("helper-status").textContent');
  log(`弹窗助手状态：${helperText}`);
  assert.match(helperText, /在线/);

  // 注入真实交互辅助函数（操作表单与读取 storage）
  await evaluate(pageClient, `(() => {
    window.__e2e = {
      async setMode(mode) {
        const input = document.querySelector('input[name="security-mode"][value="' + mode + '"]');
        if (!input) throw new Error('未找到安全模式选项 ' + mode);
        input.click();
        await new Promise((r) => setTimeout(r, 350));
        const stored = await chrome.storage.local.get('pcl-downloader-ext.security-mode');
        return stored['pcl-downloader-ext.security-mode'];
      },
      async getJob() {
        const stored = await chrome.storage.session.get('pclDownloaderJob.v1');
        return stored['pclDownloaderJob.v1'] || null;
      },
      async start(url, fileName) {
        const u = document.getElementById('url');
        u.value = url;
        u.dispatchEvent(new Event('input', { bubbles: true }));
        const n = document.getElementById('filename');
        n.value = fileName;
        n.dispatchEvent(new Event('input', { bubbles: true }));
        document.getElementById('start-btn').click();
        return true;
      },
      async setHelperUrl(url) {
        await chrome.storage.local.set({ 'pcl-downloader-ext.security-helper-url': url });
        return true;
      },
    };
    return true;
  })()`);

  async function setMode(mode) {
    const applied = await evaluate(pageClient, `window.__e2e.setMode(${JSON.stringify(mode)})`);
    assert.equal(applied, mode, `模式 ${mode} 未写入存储`);
  }

  async function startDownload(url, fileName) {
    const before = JSON.parse(await evaluate(pageClient, 'window.__e2e.getJob().then((j) => JSON.stringify(j))'));
    await evaluate(pageClient, `window.__e2e.start(${JSON.stringify(url)}, ${JSON.stringify(fileName)})`);
    return before?.jobId || null;
  }

  async function waitForJob(previousJobId, predicate, timeoutMs = 60000) {
    const deadline = Date.now() + timeoutMs;
    let last = null;
    while (Date.now() < deadline) {
      last = JSON.parse(await evaluate(pageClient, 'window.__e2e.getJob().then((j) => JSON.stringify(j))'));
      if (last && last.jobId !== previousJobId && predicate(last)) return last;
      await delay(250);
    }
    throw new Error(`等待任务状态超时，最后状态=${JSON.stringify(last)}`);
  }

  const terminal = (job) => ['done', 'blocked', 'error', 'canceled'].includes(job?.status);

  async function promptTargets() {
    return (await listTargets()).filter(
      (t) => t.type === 'page' && t.url.startsWith(`chrome-extension://${extId}/scan-prompt.html`),
    );
  }

  async function openPromptClient(timeoutMs = 30000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const targets = await promptTargets();
      if (targets.length === 1) {
        const client = await connect(targets[0].webSocketDebuggerUrl);
        for (let i = 0; i < 40; i += 1) {
          await delay(150);
          try {
            const ready = await evaluate(client, 'document.body?.dataset?.ready || ""');
            if (ready === '1') return { client, url: targets[0].url };
          } catch {
            // 页面加载中。
          }
        }
        client.close();
      }
      await delay(250);
    }
    throw new Error('等待扫描确认窗口超时');
  }

  /* ============ A. 自动帮我处理 + 干净文件：放行保存，双引擎均运行 ============ */
  await setMode('auto');
  let prevId = await startDownload(`${fileBaseUrl}/clean.txt`, 'clean.txt');
  let job = await waitForJob(prevId, terminal);
  log('A 干净文件（auto）:', job.status, job.security?.verdict, job.security?.summary);
  assert.equal(job.status, 'done', JSON.stringify(job.resultMessage));
  assert.equal(job.security?.verdict, 'clean');
  assert.equal(job.security?.engines?.helperOnline, true);
  assert.ok(job.security?.engines?.magika?.label, 'Magika 应完成类型识别');
  assert.equal(job.security?.engines?.helper?.verdict, 'clean');
  assert.ok(job.logs.some((l) => l.includes('安全扫描完成')), '日志应包含扫描完成');
  assert.equal(await waitForFile(path.join(downloadDir, 'clean.txt')), true);
  assert.equal(sha256(fs.readFileSync(path.join(downloadDir, 'clean.txt'))), sha256(cleanText));

  /* ============ B. 自动帮我处理 + 恶意 LNK：直接拦截，文件不落盘 ============ */
  prevId = await startDownload(`${fileBaseUrl}/evil.lnk`, 'evil-auto.lnk');
  job = await waitForJob(prevId, terminal);
  log('B 恶意 LNK（auto）:', job.status, job.security?.verdict, job.resultMessage);
  assert.equal(job.status, 'blocked');
  assert.equal(job.security?.verdict, 'malicious');
  assert.ok(job.security?.threats?.some((t) => t.engine === 'yara-x' && t.severity === 'malicious'));
  assert.match(job.resultMessage, /已阻止保存/);
  assert.match(job.resultMessage, /下载目录未写入/);
  assert.ok(job.logs.some((l) => l.includes('安全扫描命中 [yara-x]')));
  assert.equal(fs.existsSync(path.join(downloadDir, 'evil-auto.lnk')), false, '拦截文件不应出现在下载目录');
  const browserItems = await evaluate(pageClient, `chrome.downloads.search({}).then((items) => JSON.stringify(items.map((i) => ({ id: i.id, filename: i.filename, state: i.state }))))`);
  const savedEvil = JSON.parse(browserItems).find((i) => i.filename.endsWith('evil-auto.lnk'));
  assert.equal(savedEvil, undefined, `chrome.downloads 不应存在被拦截文件: ${browserItems}`);

  /* ============ C1. 提醒我 + 恶意 LNK：弹窗 -> 阻止并删除 ============ */
  await setMode('ask');
  prevId = await startDownload(`${fileBaseUrl}/evil.lnk`, 'evil-ask-block.lnk');
  const waitingJob = await waitForJob(prevId, (j) => j.phase === '等待确认扫描结果…' || terminal(j));
  assert.equal(waitingJob.status, 'running', `应停在等待确认，实际 ${JSON.stringify(waitingJob)}`);
  const prompt1 = await openPromptClient();
  assert.match(prompt1.url, /scan-prompt\.html\?key=/);
  const p1Title = await evaluate(prompt1.client, 'document.getElementById("prompt-title").textContent');
  const p1File = await evaluate(prompt1.client, 'document.getElementById("file-name").textContent');
  const p1Threats = await evaluate(prompt1.client, 'document.getElementById("threat-list").children.length');
  log('C1 弹窗:', p1Title, '|', p1File, '| 威胁条数', p1Threats);
  assert.match(p1Title, /危险/);
  assert.match(p1File, /evil-ask-block\.lnk/);
  assert.ok(p1Threats >= 1);
  await evaluate(prompt1.client, 'document.getElementById("block-btn").click(); true');
  prompt1.client.close();
  job = await waitForJob(prevId, terminal);
  log('C1 阻止结果:', job.status, job.resultMessage);
  assert.equal(job.status, 'blocked');
  assert.equal(fs.existsSync(path.join(downloadDir, 'evil-ask-block.lnk')), false);
  // 确认窗口应随选择关闭（yield 给系统一点时间）
  await delay(500);
  assert.equal((await promptTargets()).length, 0, '选择后确认窗口应关闭');

  /* ============ C2. 提醒我 + 可疑脚本：弹窗 -> 仍要保存（Edge 不允许扩展保存 .lnk，故用 .txt 验证放行） ============ */
  await setMode('ask');
  prevId = await startDownload(`${fileBaseUrl}/suspicious.txt`, 'suspicious-ask-save.txt');
  await waitForJob(prevId, (j) => j.phase === '等待确认扫描结果…');
  const prompt2 = await openPromptClient();
  const p2Title = await evaluate(prompt2.client, 'document.getElementById("prompt-title").textContent');
  const p2Verdict = await evaluate(prompt2.client, 'document.getElementById("verdict-text").textContent');
  log('C2 弹窗:', p2Title, '|', p2Verdict);
  assert.match(p2Title, /可疑/);
  assert.match(p2Verdict, /发现可疑/);
  await evaluate(prompt2.client, 'document.getElementById("save-btn").click(); true');
  prompt2.client.close();
  job = await waitForJob(prevId, terminal, 60000);
  log('C2 保存结果:', job.status, job.resultMessage);
  assert.equal(job.status, 'done', JSON.stringify(job.resultMessage));
  assert.equal(job.security?.verdict, 'suspicious');
  assert.match(job.resultTone, /ok/);
  assert.equal(await waitForFile(path.join(downloadDir, 'suspicious-ask-save.txt')), true);
  assert.equal(sha256(fs.readFileSync(path.join(downloadDir, 'suspicious-ask-save.txt'))), sha256(suspiciousText));

  /* ============ D. 自动帮我处理 + 伪装成 .jpg 的 PE：Magika 扩展内识别拦截 ============ */
  await setMode('auto');
  prevId = await startDownload(`${fileBaseUrl}/photo.jpg`, 'photo.jpg');
  job = await waitForJob(prevId, terminal, 90000);
  log('D 伪装 PE（auto）:', job.status, job.security?.verdict, job.security?.summary);
  assert.equal(job.status, 'blocked');
  assert.equal(job.security?.verdict, 'suspicious');
  assert.ok(
    job.security?.threats?.some((t) => t.engine === 'magika' || t.name === 'type-mismatch'),
    `应由 Magika 识别出类型伪装: ${JSON.stringify(job.security?.threats)}`,
  );
  assert.equal(fs.existsSync(path.join(downloadDir, 'photo.jpg')), false);

  /* ============ E. 不处理 + 可疑脚本：跳过扫描直接保存（即使助手地址不可用） ============ */
  await evaluate(pageClient, `window.__e2e.setHelperUrl('http://127.0.0.1:1/scan')`);
  await setMode('off');
  prevId = await startDownload(`${fileBaseUrl}/suspicious.txt?off=1`, 'evil-off.txt');
  job = await waitForJob(prevId, terminal, 30000);
  log('E 不处理:', job.status, job.security?.summary);
  assert.equal(job.status, 'done', JSON.stringify(job.resultMessage));
  assert.equal(job.security?.skipped, true);
  assert.equal(job.security?.durationMs, 0);
  assert.ok(job.logs.some((l) => l.includes('不处理（已跳过）')));
  assert.equal(job.security?.notes?.some((n) => n.includes('助手')), false, '不处理模式不应连接本地助手');
  assert.equal(await waitForFile(path.join(downloadDir, 'evil-off.txt')), true);
  assert.equal(sha256(fs.readFileSync(path.join(downloadDir, 'evil-off.txt'))), sha256(suspiciousText));

  log('全部安全扫描端到端场景通过 ✅');
  if (globalThis.__swEvents?.length) {
    log('service worker 事件：', globalThis.__swEvents.join(' | '));
  }
} catch (error) {
  console.error('\n[e2e-security] 失败：', error?.stack || error);
  if (globalThis.__swEvents?.length) console.error('SW 事件：', globalThis.__swEvents.join('\n'));
  if (helperLog) console.error('助手日志：', helperLog.slice(0, 1200));
  process.exitCode = 1;
} finally {
  try { pageClient?.close(); } catch {}
  try { swClient?.close(); } catch {}
  try { edgeProc.kill(); } catch {}
  try { helperProc.kill(); } catch {}
  await delay(700);
  try { fileServer.close(); } catch {}
  try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
}
