// 真实浏览器 E2E：慢速设置选「自动接管」后，应取消 Edge 原下载并由 PCL 下载任务完成。
// 需要一个已用 --load-extension 启动、带远程调试端口的 Edge（见 tools/launch-test-edge.ps1）。
// 用法：node tools/e2e-slow-auto.mjs [cdpPort=9333]
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cdpPort = process.argv[2] || '9333';
const cdpBase = `http://127.0.0.1:${cdpPort}`;
const EXTENSION_NAME = 'PCL 多线程下载器';
const MODE_KEY = 'pcl-downloader-ext.slow-download-mode';
const STATE_KEY = 'pcl-downloader-ext.slow-download-state';
const JOB_KEY = 'pclDownloaderJob.v1';
const SLOW_SIZE = 8 * 1024 * 1024;
const SLOW_CHUNK = 16 * 1024;
const SLOW_INTERVAL_MS = 400;
const downloadDir = path.join(projectRoot, '.e2e-downloads');
const targetFile = path.join(downloadDir, 'slow-auto.bin');

const content = Buffer.alloc(SLOW_SIZE);
for (let i = 0; i < SLOW_SIZE; i += 1) content[i] = (i * 31 + 7) & 0xff;
const expectedSha256 = crypto.createHash('sha256').update(content).digest('hex');

function connect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 0;
    const pending = new Map();
    let closed = false;
    const api = {
      get closed() {
        return closed;
      },
      send(method, params = {}) {
        if (closed) return Promise.reject(new Error('WebSocket 已关闭'));
        return new Promise((res, rej) => {
          const id = ++nextId;
          pending.set(id, { res, rej });
          ws.send(JSON.stringify({ id, method, params }));
        });
      },
      close() {
        try {
          ws.close();
        } catch {}
      },
    };
    ws.onopen = () => resolve(api);
    ws.onerror = (event) => reject(new Error(`CDP WebSocket error: ${event.message || 'unknown'}`));
    ws.onclose = () => {
      closed = true;
      for (const { rej } of pending.values()) rej(new Error('WebSocket 已关闭'));
      pending.clear();
    };
    ws.onmessage = (event) => {
      const message = JSON.parse(event.data);
      if (message.id && pending.has(message.id)) {
        const { res, rej } = pending.get(message.id);
        pending.delete(message.id);
        if (message.error) rej(new Error(`CDP ${message.error.message}`));
        else res(message.result);
      }
    };
  });
}

async function evaluate(client, expression) {
  const result = await client.send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
    userGesture: true,
  });
  if (result.exceptionDetails) {
    const detail = result.exceptionDetails.exception?.description || result.exceptionDetails.text;
    throw new Error(`页面脚本异常：${detail}`);
  }
  return result.result.value;
}

function assert(condition, message) {
  if (!condition) throw new Error(`assert failed: ${message}`);
}

async function listTargets() {
  return (await fetch(`${cdpBase}/json/list`)).json();
}

async function openTarget(url) {
  const response = await fetch(`${cdpBase}/json/new?${encodeURIComponent(url)}`, { method: 'PUT' });
  if (!response.ok) throw new Error(`无法打开页面：${url}`);
  return response.json();
}

async function closeTarget(id) {
  try {
    await fetch(`${cdpBase}/json/close/${id}`);
  } catch {}
}

async function findExtensionId() {
  const targets = await listTargets();
  for (const target of targets.filter((t) => /^chrome-extension:\/\/[a-p]{32}\/downloader\.html/.test(t.url))) {
    return new URL(target.url).hostname;
  }
  for (const target of targets.filter((t) => t.type === 'service_worker' && t.url.endsWith('/background.js'))) {
    let client = null;
    try {
      client = await connect(target.webSocketDebuggerUrl);
      const info = JSON.parse(await evaluate(client, 'JSON.stringify({ name: chrome.runtime.getManifest().name, id: chrome.runtime.id })'));
      if (info.name === EXTENSION_NAME) return info.id;
    } catch {
      // 有些内置扩展的 worker 不允许读取，继续看下一个。
    } finally {
      client?.close();
    }
  }
  throw new Error('未找到 PCL 多线程下载器（请确认 Edge 已经 --load-extension 启动）');
}

// ---------- 本地测试服务器 ----------
// 浏览器自己的下载（不带 Range）故意慢；PCL 的 Range 请求（探测 + 分段）快速返回。
const serverState = { slowConnections: 0, rangeRequests: 0, rangeBytes: 0, closedSlowConnections: 0 };
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  if (url.pathname === '/start-auto.html') {
    const target = `/slow-auto.bin${url.search}`;
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(`<!doctype html><meta charset="utf-8"><a id="slow" href="${target}">slow download</a><script>slow.click();</script>`);
    return;
  }
  if (url.pathname !== '/slow-auto.bin') {
    res.writeHead(404);
    res.end('not found');
    return;
  }

  const rangeHeader = typeof req.headers.range === 'string' ? req.headers.range : '';
  const rangeMatch = /^bytes=(\d+)-(\d*)$/.exec(rangeHeader);
  if (rangeMatch) {
    const from = Number(rangeMatch[1]);
    const requestedTo = rangeMatch[2] === '' ? SLOW_SIZE - 1 : Number(rangeMatch[2]);
    const to = Math.min(requestedTo, SLOW_SIZE - 1);
    if (!Number.isInteger(from) || !Number.isInteger(to) || from < 0 || from > to || from >= SLOW_SIZE) {
      res.writeHead(416, { 'Content-Range': `bytes */${SLOW_SIZE}` });
      res.end();
      return;
    }
    const slice = content.subarray(from, to + 1);
    serverState.rangeRequests += 1;
    serverState.rangeBytes += slice.length;
    res.writeHead(206, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(slice.length),
      'Content-Range': `bytes ${from}-${to}/${SLOW_SIZE}`,
      'Content-Disposition': 'attachment; filename="slow-auto.bin"',
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'no-store',
    });
    res.end(slice);
    return;
  }

  serverState.slowConnections += 1;
  res.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': String(SLOW_SIZE),
    'Content-Disposition': 'attachment; filename="slow-auto.bin"',
    'Cache-Control': 'no-store',
  });
  const chunk = Buffer.alloc(SLOW_CHUNK, 0x5a);
  let sent = 0;
  let cleaned = false;
  let timer = null;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (timer) clearInterval(timer);
    serverState.closedSlowConnections += 1;
  };
  res.on('close', cleanup);
  res.on('error', cleanup);
  timer = setInterval(() => {
    if (cleaned || res.destroyed) {
      cleanup();
      return;
    }
    if (sent >= SLOW_SIZE) {
      res.end();
      cleanup();
      return;
    }
    const count = Math.min(SLOW_CHUNK, SLOW_SIZE - sent);
    res.write(chunk.subarray(0, count));
    sent += count;
  }, SLOW_INTERVAL_MS);
});

async function readSessionState(extClient, key) {
  const raw = await evaluate(
    extClient,
    `(async () => {
      const all = await chrome.storage.session.get(${JSON.stringify(key)});
      return JSON.stringify(all[${JSON.stringify(key)}] ?? null);
    })()`,
  );
  return JSON.parse(raw);
}

async function readDownloads(extClient) {
  return JSON.parse(await evaluate(extClient, '(async () => JSON.stringify(await chrome.downloads.search({})))()'));
}

async function readNotifications(extClient) {
  return JSON.parse(await evaluate(extClient, '(async () => JSON.stringify(await chrome.notifications.getAll()))()'));
}

async function main() {
  fs.rmSync(downloadDir, { recursive: true, force: true });
  fs.mkdirSync(downloadDir, { recursive: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const slowUrl = `${baseUrl}/slow-auto.bin?e2e=${Date.now()}`;
  let page = null;
  let extClient = null;
  let extTarget = null;

  try {
    const extensionId = await findExtensionId();
    console.log(`INFO  扩展 ID: ${extensionId}`);
    extTarget = await openTarget(`chrome-extension://${extensionId}/downloader.html`);
    extClient = await connect(extTarget.webSocketDebuggerUrl);
    for (let i = 0; i < 60; i += 1) {
      const ready = await evaluate(extClient, 'document.readyState === "complete" && document.querySelectorAll(\'input[name="slow-mode"]\').length === 3');
      if (ready) break;
      await delay(100);
    }

    // 1) 设为自动接管。用页面里的单选项点击，覆盖真实 UI → storage → service worker 的完整路径。
    await evaluate(extClient, 'document.querySelector(\'input[name="slow-mode"][value="auto"]\').click()');
    let modeSaved = false;
    for (let i = 0; i < 30 && !modeSaved; i += 1) {
      await delay(100);
      modeSaved = Boolean(await evaluate(
        extClient,
        `(async () => (await chrome.storage.local.get(${JSON.stringify(MODE_KEY)}))[${JSON.stringify(MODE_KEY)}] === 'auto')()`,
      ));
    }
    assert(modeSaved, '选择「自动接管」后应写入 mode=auto');
    const beforeJob = await readSessionState(extClient, JOB_KEY);
    console.log(`INFO  模式已设为 auto；原下载任务状态=${beforeJob?.status || 'null'}`);

    // 2) 用普通网页点击链接，启动一个真正的浏览器下载（不带 Range，慢速）。
    page = await openTarget('about:blank');
    const pageClient = await connect(page.webSocketDebuggerUrl);
    await pageClient.send('Page.enable');
    await pageClient.send('Runtime.enable');
    await pageClient.send('Page.navigate', { url: `${baseUrl}/start-auto.html?e2e=${Date.now()}` });
    pageClient.close();

    // 3) 等监控发现慢速并自动启动 PCL 任务，再等 PCL 把 8 MiB 完整下载并交给浏览器下载保存。
    const deadline = Date.now() + 60_000;
    let job = null;
    let lastMonitor = null;
    while (Date.now() < deadline) {
      await delay(500);
      job = await readSessionState(extClient, JOB_KEY);
      lastMonitor = await readSessionState(extClient, STATE_KEY);
      if (job?.jobId && job.jobId !== beforeJob?.jobId && (job.status === 'done' || job.status === 'error')) break;
    }
    if (!job || job.jobId === beforeJob?.jobId || job.status !== 'done') {
      throw new Error(`60 秒内自动接管未完成。job=${JSON.stringify(job)} monitor=${JSON.stringify(lastMonitor)} server=${JSON.stringify(serverState)}`);
    }
    const expectedJobUrl = new URL(slowUrl);
    let jobUrl = null;
    try {
      jobUrl = new URL(job.request?.url);
    } catch {}
    assert(jobUrl && jobUrl.origin === expectedJobUrl.origin && jobUrl.pathname === expectedJobUrl.pathname,
      `PCL 任务 URL 不对：${JSON.stringify(job.request)}`);
    assert(job.request?.fileName === 'slow-auto.bin', `PCL 任务文件名不对：${JSON.stringify(job.request)}`);
    assert(job.request?.threads === 8, `自动接管应使用 8 线程：${JSON.stringify(job.request)}`);
    assert(job.resultMessage.includes('slow-auto.bin'), `结果提示未包含文件名：${job.resultMessage}`);
    console.log(`PASS  慢速被自动接管：PCL 任务 ${job.jobId} 已完成，${job.resultMessage}`);

    // 4) 原来的 Edge 下载必须被取消；PCL 的下载条目应是另一个（扩展创建的）并完成。
    const downloads = await readDownloads(extClient);
    const sameUrlItems = downloads.filter((item) => {
      try {
        const itemUrls = [item.url, item.finalUrl].filter(Boolean).map((value) => new URL(value));
        return itemUrls.some((itemUrl) => itemUrl.host === new URL(baseUrl).host && itemUrl.pathname === '/slow-auto.bin');
      } catch {
        return false;
      }
    });
    const browserItem = sameUrlItems.find((item) => !item.byExtensionId);
    const pclItem = downloads.find((item) => item.id === job.downloadId)
      || downloads.find((item) => item.byExtensionId === extensionId && /slow-auto\.bin$/i.test(item.filename || ''));
    assert(browserItem && browserItem.state === 'interrupted' && browserItem.error === 'USER_CANCELED',
      `原 Edge 下载应被取消：${JSON.stringify(sameUrlItems.map((x) => ({ id: x.id, state: x.state, error: x.error, byExtensionId: x.byExtensionId })))}`);
    assert(pclItem && pclItem.state === 'complete', `PCL 交给浏览器保存的下载应完成：${JSON.stringify(pclItem)}`);
    console.log('PASS  原 Edge 下载为 interrupted/USER_CANCELED，PCL 保存的下载条目为 complete');

    // 5) 自动模式不应该弹出询问通知，监控状态也应清理干净。
    const notifications = await readNotifications(extClient);
    assert(Object.keys(notifications).filter((id) => id.startsWith('pcl-slow-')).length === 0,
      `自动模式不应出现慢速询问通知：${JSON.stringify(notifications)}`);
    for (let i = 0; i < 20; i += 1) {
      const m = await readSessionState(extClient, STATE_KEY);
      if (!m || (Object.keys(m.prompts).length === 0 && Object.keys(m.trackers).length === 0)) break;
      await delay(200);
    }
    const monitorAfter = await readSessionState(extClient, STATE_KEY);
    assert(Object.keys(monitorAfter?.prompts || {}).length === 0 && Object.keys(monitorAfter?.trackers || {}).length === 0,
      `原下载取消后监控状态应清空：${JSON.stringify(monitorAfter)}`);
    console.log('PASS  自动模式无询问通知；接管完成后慢速监控状态已清空');

    // 6) 等文件落盘并校验 SHA-256。
    let fileSha = '';
    for (let i = 0; i < 60 && !fileSha; i += 1) {
      await delay(200);
      if (fs.existsSync(targetFile)) {
        const bytes = fs.readFileSync(targetFile);
        if (bytes.length === SLOW_SIZE) fileSha = crypto.createHash('sha256').update(bytes).digest('hex');
      }
    }
    assert(fileSha === expectedSha256, `落盘文件校验失败：${fileSha || '文件不存在/大小不对'}`);
    assert(serverState.slowConnections >= 1 && serverState.rangeRequests >= 2, `服务器流量不符合预期：${JSON.stringify(serverState)}`);
    assert(serverState.closedSlowConnections >= 1, `原慢速连接应已关闭：${JSON.stringify(serverState)}`);
    console.log(`PASS  PCL 下载文件落盘并通过 SHA-256 校验：${targetFile}（${SLOW_SIZE} 字节）`);
    console.log(`INFO  服务器统计：${JSON.stringify(serverState)}`);
    console.log('ALL SLOW-AUTO BROWSER E2E PASSED');
  } finally {
    if (extClient) {
      try {
        await evaluate(extClient, 'document.querySelector(\'input[name="slow-mode"][value="ask"]\').click()');
        await delay(200);
      } catch {}
      extClient.close();
    }
    if (extTarget) await closeTarget(extTarget.id);
    if (page) await closeTarget(page.id);
    server.close();
    server.closeAllConnections?.();
    fs.rmSync(downloadDir, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error.stack || error);
  try {
    server.close();
    server.closeAllConnections?.();
  } catch {}
  process.exitCode = 1;
});
