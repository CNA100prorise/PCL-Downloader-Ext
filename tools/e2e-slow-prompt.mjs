// 真实浏览器 E2E：验证「浏览器自带下载过慢」会被发现并弹出启用询问。
// 需要一个已用 --load-extension 启动、带远程调试端口的 Edge。
// 用法：node tools/e2e-slow-prompt.mjs [cdpPort=9333]
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

const cdpPort = process.argv[2] || '9333';
const cdpBase = `http://127.0.0.1:${cdpPort}`;
const EXTENSION_NAME = 'PCL 多线程下载器';
const SETTING_KEY = 'pcl-downloader-ext.slow-prompt-enabled';
const MODE_KEY = 'pcl-downloader-ext.slow-download-mode';
const STATE_KEY = 'pcl-downloader-ext.slow-download-state';
const SLOW_SIZE = 8 * 1024 * 1024;
const SLOW_CHUNK = 16 * 1024;
const SLOW_INTERVAL_MS = 400;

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

// ---------- 本地慢速测试服务器 ----------
const serverState = { connections: 0, closedConnections: 0, bytesSent: 0 };
const server = http.createServer((req, res) => {
  const pathname = new URL(req.url, 'http://127.0.0.1').pathname;
  if (pathname === '/start.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end('<!doctype html><meta charset="utf-8"><a id="slow" href="/slow.bin">slow download</a><script>slow.click();</script>');
    return;
  }
  if (pathname !== '/slow.bin') {
    res.writeHead(404);
    res.end('not found');
    return;
  }
  serverState.connections += 1;
  res.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': String(SLOW_SIZE),
    'Content-Disposition': 'attachment; filename="slow-e2e.bin"',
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
    serverState.closedConnections += 1;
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
    serverState.bytesSent += count;
  }, SLOW_INTERVAL_MS);
});

function extensionApi(client, expression) {
  return evaluate(client, expression);
}

async function readMonitorState(extClient) {
  const raw = await evaluate(
    extClient,
    `(async () => {
      const all = await chrome.storage.session.get(${JSON.stringify(STATE_KEY)});
      return JSON.stringify(all[${JSON.stringify(STATE_KEY)}] ?? null);
    })()`,
  );
  return JSON.parse(raw);
}

async function readNotifications(extClient) {
  return JSON.parse(await evaluate(extClient, '(async () => JSON.stringify(await chrome.notifications.getAll()))()'));
}

async function readDownloads(extClient) {
  return JSON.parse(await evaluate(extClient, '(async () => JSON.stringify(await chrome.downloads.search({})))()'));
}

async function main() {
  const downloadDir = path.join(os.tmpdir(), `pcl-slow-e2e-downloads-${process.pid}`);
  fs.rmSync(downloadDir, { recursive: true, force: true });
  fs.mkdirSync(downloadDir, { recursive: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  let page = null;
  let extClient = null;
  let extTarget = null;

  try {
    const extensionId = await findExtensionId();
    console.log(`INFO  扩展 ID: ${extensionId}`);

    // 1) 扩展页：三态设置存在且默认「每次询问我」；切换后写入 chrome.storage.local，再恢复。
    extTarget = await openTarget(`chrome-extension://${extensionId}/downloader.html`);
    extClient = await connect(extTarget.webSocketDebuggerUrl);
    for (let i = 0; i < 60; i += 1) {
      const ready = await evaluate(extClient, 'document.readyState === "complete" && document.querySelectorAll(\'input[name="slow-mode"]\').length === 3');
      if (ready) break;
      await delay(100);
    }
    const settingUi = JSON.parse(
      await evaluate(
        extClient,
        `JSON.stringify({
          modes: Array.from(document.querySelectorAll('input[name="slow-mode"]')).map((input) => ({
            value: input.value,
            checked: input.checked,
            text: input.closest('label')?.textContent.trim() || ''
          })),
          fieldsetVisible: Boolean(document.getElementById('slow-mode-options')?.offsetParent),
          hint: document.getElementById('slow-mode-hint')?.textContent.trim() || '',
          version: document.getElementById('app-version')?.textContent || '',
        })`,
      ),
    );
    assert(settingUi.version === '1.4.0', `版本号应为 1.4.0: ${settingUi.version}`);
    assert(settingUi.fieldsetVisible, '三态设置区应可见');
    assert(settingUi.modes.length === 3 && settingUi.modes.every((m) => m.text), `应有三个设置选项: ${JSON.stringify(settingUi.modes)}`);
    assert(settingUi.modes.find((m) => m.value === 'ask')?.checked === true, `默认应为「每次询问我」: ${JSON.stringify(settingUi.modes)}`);
    assert(settingUi.modes.some((m) => m.text.includes('每次询问我')), '缺少「每次询问我」');
    assert(settingUi.modes.some((m) => m.text.includes('永不提醒')), '缺少「永不提醒」');
    assert(settingUi.modes.some((m) => m.text.includes('自动') && m.text.includes('PCL')), '缺少「自动取消 Edge 下载，交给 PCL 下载」');
    assert(settingUi.hint.includes('128 KiB/s'), `应说明触发条件: ${settingUi.hint}`);

    async function storedSetting() {
      return JSON.parse(
        await evaluate(
          extClient,
          `(async () => JSON.stringify(await chrome.storage.local.get([${JSON.stringify(MODE_KEY)}, ${JSON.stringify(SETTING_KEY)}])))()`,
        ),
      );
    }
    async function chooseMode(mode) {
      await evaluate(
        extClient,
        `document.querySelector('input[name="slow-mode"][value="${mode}"]').click()`,
      );
      let saved = null;
      for (let i = 0; i < 30; i += 1) {
        await delay(100);
        saved = await storedSetting();
        if (saved[MODE_KEY] === mode) break;
      }
      return saved;
    }

    const savedNever = await chooseMode('never');
    assert(savedNever[MODE_KEY] === 'never', `选「永不提醒」应写入 mode=never: ${JSON.stringify(savedNever)}`);
    assert(savedNever[SETTING_KEY] === false, '选「永不提醒」应同步旧的布尔开关为 false');
    const savedAuto = await chooseMode('auto');
    assert(savedAuto[MODE_KEY] === 'auto', `选自动接管应写入 mode=auto: ${JSON.stringify(savedAuto)}`);
    assert(savedAuto[SETTING_KEY] === true, '选自动接管时旧布尔开关应为 true');
    const savedAsk = await chooseMode('ask');
    assert(savedAsk[MODE_KEY] === 'ask', `切回「每次询问我」应写入 mode=ask: ${JSON.stringify(savedAsk)}`);
    console.log('PASS  三态慢速设置：三个选项渲染正确，默认 ask，切换 never/auto/ask 会持久化');

    // 2) 交接页面参数与提示文案。
    const handoff = new URL(`chrome-extension://${extensionId}/downloader.html`);
    handoff.searchParams.set('source', 'slow-download');
    handoff.searchParams.set('url', 'https://example.com/files/My%20File.zip?token=abc');
    handoff.searchParams.set('filename', '慢速 文件.zip');
    const handoffTarget = await openTarget(handoff.toString());
    const handoffClient = await connect(handoffTarget.webSocketDebuggerUrl);
    try {
      let handoffReady = false;
      for (let i = 0; i < 60 && !handoffReady; i += 1) {
        await delay(100);
        handoffReady = Boolean(await evaluate(handoffClient, 'document.readyState === "complete" && Boolean(document.getElementById("handoff-notice"))'));
      }
      await delay(300);
      const handoffView = JSON.parse(
        await evaluate(
          handoffClient,
          `JSON.stringify({
            url: document.getElementById('url').value,
            filename: document.getElementById('filename').value,
            noticeHidden: document.getElementById('handoff-notice').hidden,
            noticeText: document.getElementById('handoff-notice').textContent.trim(),
            logs: document.getElementById('log').textContent
          })`,
        ),
      );
      assert(handoffView.url === 'https://example.com/files/My%20File.zip?token=abc', `交接 URL 被改写: ${JSON.stringify(handoffView)}`);
      assert(handoffView.filename === '慢速 文件.zip', `交接文件名为 ${handoffView.filename}`);
      assert(handoffView.noticeHidden === false && handoffView.noticeText.includes('已从浏览器慢速下载转入'), '应展示慢速下载交接提示');
      console.log('PASS  交接页：URL/文件名预填，显示「已从浏览器慢速下载转入」提示');
    } finally {
      handoffClient.close();
      await closeTarget(handoffTarget.id);
    }

    // 3) 触发普通浏览器慢速下载（非扩展下载）。页面脚本点击带 download 的链接。
    page = await openTarget('about:blank');
    const pageClient = await connect(page.webSocketDebuggerUrl);
    await pageClient.send('Page.enable');
    await pageClient.send('Runtime.enable');
    await pageClient.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: downloadDir });
    await pageClient.send('Page.navigate', { url: `${baseUrl}/start.html` });
    pageClient.close();

    let prompted = null;
    const promptDeadline = Date.now() + 45_000;
    let lastState = null;
    while (Date.now() < promptDeadline) {
      await delay(500);
      try {
        lastState = await readMonitorState(extClient);
      } catch (error) {
        console.log(`INFO  暂未读到监控状态: ${error.message}`);
        continue;
      }
      if (lastState?.prompts && Object.keys(lastState.prompts).length > 0) {
        prompted = lastState;
        break;
      }
    }
    if (!prompted) {
      const debugDownloads = await readDownloads(extClient).catch((error) => `search failed: ${error.message}`);
      throw new Error(`45 秒内未弹慢速询问。state=${JSON.stringify(lastState)} downloads=${JSON.stringify(debugDownloads)} server=${JSON.stringify(serverState)}`);
    }
    const promptIds = Object.keys(prompted.prompts);
    assert(promptIds.length === 1, `应只有一个慢速询问: ${JSON.stringify(promptIds)}`);
    const promptId = promptIds[0];
    assert(/^pcl-slow-\d+$/.test(promptId), `通知 ID 形态异常: ${promptId}`);
    const prompt = prompted.prompts[promptId];
    assert(prompt.url === `${baseUrl}/slow.bin`, `通知携带的下载 URL 被改写: ${prompt.url}`);
    assert(prompt.filename === 'slow-e2e.bin', `通知携带文件名不对: ${prompt.filename}`);
    const trackers = Object.values(prompted.trackers).filter((t) => t.url === `${baseUrl}/slow.bin`);
    assert(trackers.length === 1, `应有一个 tracker: ${JSON.stringify(prompted.trackers)}`);
    const tracker = trackers[0];
    assert(tracker.prompted === true && tracker.speedBytesPerSecond < 128 * 1024, `速度低于阈值应提示: ${JSON.stringify(tracker)}`);
    console.log(`INFO  慢速提示出现：speed=${Math.round(tracker.speedBytesPerSecond)}B/s，通知 ID=${promptId}`);
    const notifications = await readNotifications(extClient);
    assert(notifications[promptId] === true, `chrome.notifications 中应有 ${promptId}: ${JSON.stringify(notifications)}`);
    const downloads = await readDownloads(extClient);
    const slowItem = downloads.find((item) => item.url === `${baseUrl}/slow.bin`);
    assert(slowItem && slowItem.state === 'in_progress', `通知出现时原下载应仍在进行: ${JSON.stringify(slowItem)}`);
    assert(slowItem.bytesReceived > 0 && slowItem.totalBytes === SLOW_SIZE, `下载大小信息不对: ${JSON.stringify(slowItem)}`);
    console.log('PASS  真实慢速下载触发一次询问：chrome.notifications 已创建，通知携带可交接的 URL/文件名，原下载仍在进行');

    // 再等几秒，确认每个下载只提示一次。
    await delay(2500);
    const afterWait = await readMonitorState(extClient);
    assert(Object.keys(afterWait.prompts).length === 1, '持续慢速期间不应重复创建询问通知');
    console.log('PASS  持续慢速期间只提示一次');

    // 4) 清理：取消原下载应触发 tracker/prompt 清理。
    await evaluate(extClient, `(async () => { await chrome.downloads.cancel(${slowItem.id}); return true; })()`);
    let cleaned = false;
    for (let i = 0; i < 40 && !cleaned; i += 1) {
      await delay(200);
      const s = await readMonitorState(extClient);
      cleaned = !s?.prompts?.[promptId] && !s?.trackers?.[slowItem.id];
    }
    assert(cleaned, '取消下载后应清理 prompt/tracker');
    const notificationsAfter = await readNotifications(extClient);
    assert(!notificationsAfter[promptId], '取消下载后应清除通知');
    console.log('PASS  取消原下载后询问与跟踪状态、通知均被清理');
    console.log('ALL SLOW-DOWNLOAD BROWSER E2E PASSED');
  } finally {
    extClient?.close();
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
