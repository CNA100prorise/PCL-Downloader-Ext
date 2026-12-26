// 浏览器端 E2E 测试（1.4.0）：连接已由 --load-extension 启动的 Edge 远程调试端口。
// 验证弹窗标签页与线程滑块、后台 offscreen 多线程下载、chrome.downloads 落盘、取消、关闭页面后继续。
// 用法：node tools/e2e-browser.mjs [cdpPort=9333] [profileDir]
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';

const cdpPort = process.argv[2] || '9333';
const profileDir = process.argv[3] || path.join(os.tmpdir(), 'pcl-ext-edge-test-profile');
const projectRoot = path.resolve(
  path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')),
  '..',
);

function connect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 0;
    const pending = new Map();
    const listeners = new Map();
    ws.onopen = () => {
      resolve({
        send(method, params = {}) {
          return new Promise((res, rej) => {
            const id = ++nextId;
            pending.set(id, { res, rej });
            ws.send(JSON.stringify({ id, method, params }));
          });
        },
        on(method, callback) {
          if (!listeners.has(method)) listeners.set(method, []);
          listeners.get(method).push(callback);
        },
        close() {
          ws.close();
        },
      });
    };
    ws.onerror = (event) => reject(new Error(`CDP WebSocket error: ${event.message || 'unknown'}`));
    ws.onmessage = (event) => {
      const message = JSON.parse(event.data);
      if (message.id && pending.has(message.id)) {
        const { res, rej } = pending.get(message.id);
        pending.delete(message.id);
        if (message.error) rej(new Error(`CDP ${message.error.message}`));
        else res(message.result);
        return;
      }
      if (message.method && listeners.has(message.method)) {
        for (const callback of listeners.get(message.method)) callback(message.params);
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

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

// ---------- 本地测试服务器 ----------
const MiB = 1024 * 1024;
const routes = {
  '/main.bin': { data: crypto.randomBytes(32 * MiB), delayMs: 6 },
  '/cancel.bin': { data: crypto.randomBytes(24 * MiB), delayMs: 30 },
  '/continue.bin': { data: crypto.randomBytes(24 * MiB), delayMs: 20 },
  '/small.bin': { data: crypto.randomBytes(1.5 * MiB), delayMs: 0 },
};
const routeStats = {};
for (const route of Object.keys(routes)) {
  routeStats[route] = { requests: 0, active: 0, maxActive: 0, ranges: [] };
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    const route = routes[url.pathname];
    const stats = routeStats[url.pathname];
    if (!route || !stats) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('not found');
      return;
    }
    stats.requests += 1;
    const total = route.data.byteLength;
    const rangeHeader = req.headers.range;
    let start = 0;
    let end = total - 1;
    let status = 200;
    if (rangeHeader) {
      const match = /^bytes=(\d+)-(\d*)$/.exec(rangeHeader);
      if (!match) {
        res.writeHead(416, { 'Content-Range': `bytes */${total}` });
        res.end();
        return;
      }
      start = Number(match[1]);
      end = match[2] ? Math.min(Number(match[2]), total - 1) : total - 1;
      status = 206;
      stats.ranges.push(rangeHeader);
    }
    const length = end - start + 1;
    res.writeHead(status, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': length,
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'no-store',
      ...(status === 206 ? { 'Content-Range': `bytes ${start}-${end}/${total}` } : {}),
    });
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    stats.active += 1;
    stats.maxActive = Math.max(stats.maxActive, stats.active);
    let closed = false;
    res.on('close', () => {
      if (!closed) {
        closed = true;
        stats.active -= 1;
      }
    });
    const chunk = 64 * 1024;
    for (let offset = start; offset <= end; offset += chunk) {
      if (res.destroyed) return;
      const piece = route.data.subarray(offset, Math.min(offset + chunk, end + 1));
      if (!res.write(piece)) await new Promise((resolve) => res.once('drain', resolve));
      if (route.delayMs > 0) await delay(route.delayMs);
    }
    if (!closed) {
      closed = true;
      stats.active -= 1;
    }
    res.end();
  } catch (error) {
    try {
      res.writeHead(500);
      res.end(String(error));
    } catch {}
  }
});

function listen(serverInstance) {
  return new Promise((resolve) => {
    serverInstance.listen(0, '127.0.0.1', () => resolve(serverInstance.address().port));
  });
}

// ---------- 扩展定位 / 页面操作 ----------
function findExtensionId(profile) {
  for (const name of ['Secure Preferences', 'Preferences']) {
    const file = path.join(profile, 'Default', name);
    if (!fs.existsSync(file)) continue;
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    } catch {
      continue;
    }
    for (const [id, value] of Object.entries(parsed?.extensions?.settings || {})) {
      const extPath = String(value?.path || '').toLowerCase();
      if (
        value?.manifest?.name === 'PCL 多线程下载器' ||
        extPath === projectRoot.toLowerCase() ||
        extPath === `${projectRoot.toLowerCase()}\\`
      ) {
        return id;
      }
    }
  }
  return null;
}

async function findExtensionIdFromTargets() {
  const targets = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();
  for (const target of targets.filter(
    (item) => item.type === 'service_worker' && item.url.endsWith('/background.js'),
  )) {
    let wsClient = null;
    try {
      wsClient = await connect(target.webSocketDebuggerUrl);
      const info = JSON.parse(
        await evaluate(
          wsClient,
          `JSON.stringify({ name: chrome.runtime.getManifest().name, id: chrome.runtime.id })`,
        ),
      );
      if (info.name === 'PCL 多线程下载器') return info.id;
    } catch {
      // 其它扩展的 worker 可能已退出，继续。
    } finally {
      try {
        wsClient?.close();
      } catch {}
    }
  }
  return null;
}

function attachErrorCollector(client, sink) {
  client.on('Runtime.exceptionThrown', (event) => {
    sink.push(
      `exception: ${event.exceptionDetails?.exception?.description || event.exceptionDetails?.text}`,
    );
  });
  client.on('Runtime.consoleAPICalled', (event) => {
    if (event.type === 'error') {
      sink.push(`console.error: ${event.args?.map((arg) => arg.value || arg.description).join(' ')}`);
    }
  });
  client.on('Log.entryAdded', (event) => {
    if (event.entry?.level === 'error') sink.push(`log.error: ${event.entry.text}`);
  });
}

async function openExtensionPage(extensionId, consoleErrors) {
  const pageUrl = `chrome-extension://${extensionId}/downloader.html`;
  const target = await (
    await fetch(`http://127.0.0.1:${cdpPort}/json/new?${encodeURIComponent(pageUrl)}`, {
      method: 'PUT',
    })
  ).json();
  const client = await connect(target.webSocketDebuggerUrl);
  await client.send('Runtime.enable');
  await client.send('Log.enable');
  await client.send('Page.enable');
  attachErrorCollector(client, consoleErrors);
  return { target, client, pageUrl };
}

async function closeTarget(targetId) {
  await fetch(`http://127.0.0.1:${cdpPort}/json/close/${encodeURIComponent(targetId)}`);
}

async function snapshot(client) {
  return evaluate(
    client,
    `(() => {
      const el = (id) => document.getElementById(id);
      return {
        title: document.title,
        readyState: document.readyState,
        ready: document.body.dataset.ready || '',
        version: el('app-version')?.textContent || '',
        bodyWidth: Math.round(document.body.getBoundingClientRect().width),
        tabsCount: document.querySelectorAll('.pcl-tab[role="tab"]').length,
        activeTab: document.querySelector('.pcl-tab[aria-selected="true"]')?.dataset.tab || '',
        visiblePanels: [...document.querySelectorAll('.tab-panel')]
          .filter((panel) => !panel.hidden)
          .map((panel) => panel.id)
          .join(','),
        threadType: el('threads')?.type || '',
        threadMin: el('threads')?.min || '',
        threadMax: el('threads')?.max || '',
        threadStep: el('threads')?.step || '',
        threadValue: el('threads')?.value || '',
        threadDisplay: el('threads-value')?.textContent || '',
        threadAria: el('threads')?.getAttribute('aria-valuetext') || '',
        threadFill: el('threads')?.style.getPropertyValue('--slider-fill') || '',
        threadDisabled: Boolean(el('threads')?.disabled),
        threadStored: (() => {
          try {
            return localStorage.getItem('pcl-downloader-ext.threads');
          } catch {
            return null;
          }
        })(),
        badge: el('phase-badge')?.textContent,
        badgeClass: el('phase-badge')?.className,
        percent: el('percent')?.textContent,
        statProgress: el('stat-progress')?.textContent,
        statSpeed: el('stat-speed')?.textContent,
        statActive: el('stat-active')?.textContent,
        statSegments: el('stat-segments')?.textContent,
        result: el('result')?.textContent || '',
        resultHidden: el('result')?.hidden,
        startDisabled: el('start-btn')?.disabled,
        cancelDisabled: el('cancel-btn')?.disabled,
        urlDisabled: el('url')?.disabled,
        logText: el('log')?.textContent || '',
        urlValue: el('url')?.value || '',
        filenameValue: el('filename')?.value || '',
      };
    })()`,
  );
}

async function waitForPageReady(client, timeoutMs = 15000) {
  const started = Date.now();
  let last = null;
  while (Date.now() - started < timeoutMs) {
    last = await snapshot(client);
    if (last.readyState === 'complete' && last.ready === '1' && last.tabsCount === 3 && last.threadType === 'range' && last.threadMax === '64') {
      if (last.badge === '等待开始' || last.badge === '下载完成' || last.badge === '已取消' || last.badge === '下载失败') {
        return last;
      }
    }
    await delay(80);
  }
  throw new Error(`扩展页面未就绪：${JSON.stringify(last)}`);
}

async function submitDownload(client, { url, filename, threads }) {
  return evaluate(
    client,
    `(() => {
      const setValue = (id, value, eventType) => {
        const el = document.getElementById(id);
        el.value = value;
        el.dispatchEvent(new Event(eventType, { bubbles: true }));
      };
      setValue('url', ${JSON.stringify(url)}, 'input');
      setValue('filename', ${JSON.stringify(filename)}, 'input');
      setValue('threads', ${JSON.stringify(String(threads))}, 'input');
      document.getElementById('download-form').requestSubmit();
      return { url: document.getElementById('url').value, filename: document.getElementById('filename').value };
    })()`,
  );
}

async function waitForFinish(client, timeoutMs, onSnapshot) {
  const startedAt = Date.now();
  const history = [];
  let last = null;
  while (Date.now() - startedAt < timeoutMs) {
    last = await snapshot(client);
    history.push(last);
    if (onSnapshot) await onSnapshot(last, history.length);
    if (!last.startDisabled && ['下载完成', '已取消', '下载失败'].includes(last.badge)) {
      return { final: last, history };
    }
    await delay(40);
  }
  return { final: last, history, timedOut: true };
}

async function listOpfsEntries(client) {
  return evaluate(
    client,
    `(async () => {
      try {
        const root = await navigator.storage.getDirectory();
        const directory = await root.getDirectoryHandle('pcl-downloader-jobs', { create: false });
        const names = [];
        for await (const [name, handle] of directory.entries()) names.push(handle.kind + ':' + name);
        return names;
      } catch (error) {
        return { error: String(error) };
      }
    })()`,
  );
}

function waitForFile(downloadDir, filename, expectedSize, timeoutMs = 15000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const candidates = fs.readdirSync(downloadDir).filter((name) => name === filename);
    if (candidates.length > 0) {
      const fullPath = path.join(downloadDir, filename);
      try {
        if (fs.statSync(fullPath).size === expectedSize) return fullPath;
      } catch {}
    }
    return delay(80).then(() => waitForFile(downloadDir, filename, expectedSize, timeoutMs - (Date.now() - started)));
  }
  return null;
}

async function waitUntil(predicate, timeoutMs, intervalMs = 100) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (await predicate()) return true;
    await delay(intervalMs);
  }
  return false;
}

async function main() {
  const serverPort = await listen(server);
  const baseUrl = `http://127.0.0.1:${serverPort}`;
  const downloadDir = path.join(projectRoot, '.e2e-downloads');
  fs.rmSync(downloadDir, { recursive: true, force: true });
  fs.mkdirSync(downloadDir, { recursive: true });

  const consoleErrors = [];
  let page = null;
  try {
    const extensionId = findExtensionId(profileDir) || (await findExtensionIdFromTargets());
    assert(extensionId, `未找到已加载的 PCL 多线程下载器（profile=${profileDir}）`);
    console.log(`INFO  扩展 ID: ${extensionId}`);
    // 注意：不要设置 CDP 的 Browser.setDownloadBehavior(downloadPath)。
    // 在 Edge 159 中这样会让 chrome.downloads.download() 的 filename 选项被忽略，
    // 保存成 blob URL 的 UUID 名（.txt）。这里让浏览器使用 profile 的
    // download.default_directory 偏好指向同一个 .e2e-downloads 目录。

    page = await openExtensionPage(extensionId, consoleErrors);
    let initial = await waitForPageReady(page.client);
    assert(initial.title === 'PCL 多线程下载器', `页面标题不符：${initial.title}`);
    assert(initial.version === '1.4.0', `版本号不符：${initial.version}`);
    assert(initial.badge === '等待开始', `初始徽标不符：${initial.badge}`);
    assert(initial.percent === '0%', `初始百分比不符：${initial.percent}`);
    assert(initial.resultHidden === true, '初始时不应显示结果提示');
    assert(initial.startDisabled === false && initial.cancelDisabled === true, '初始按钮状态不符');
    assert(initial.tabsCount === 3, `应有 3 个标签页：${initial.tabsCount}`);
    assert(initial.activeTab === 'download' && initial.visiblePanels === 'panel-download',
      `初始应只显示下载页：${initial.activeTab} / ${initial.visiblePanels}`);
    assert(initial.threadType === 'range' && initial.threadMin === '1' && initial.threadMax === '64' && initial.threadStep === '1',
      `线程控件应为 1..64 的范围滑块：${JSON.stringify({ type: initial.threadType, min: initial.threadMin, max: initial.threadMax, step: initial.threadStep })}`);
    assert(initial.threadValue === '8' && initial.threadDisplay === '8' && initial.threadAria === '8 个线程',
      `线程滑块默认应为 8：${JSON.stringify({ value: initial.threadValue, display: initial.threadDisplay, aria: initial.threadAria })}`);
    assert(/^\d+(\.\d+)?%$/.test(initial.threadFill), `线程滑块填充比例未设置：${initial.threadFill}`);
    assert(initial.threadDisabled === false, '初始时线程滑块应可用');
    assert(initial.bodyWidth <= 480, `弹窗宽度应为 460 左右，实际 ${initial.bodyWidth}`);
    assert(initial.statSegments === '—', `初始分段应为空：${initial.statSegments}`);

    const manifest = JSON.parse(
      await evaluate(page.client, 'JSON.stringify(chrome.runtime.getManifest())'),
    );
    assert(manifest.action?.default_popup === 'downloader.html', 'manifest 缺少 default_popup');
    assert(manifest.permissions?.includes('offscreen'), 'manifest 应声明 offscreen 权限');
    assert(manifest.permissions?.includes('unlimitedStorage'), 'manifest 应声明 unlimitedStorage 权限');
    console.log('PASS  弹窗加载：460px 布局、3 个标签页、1–64 范围滑块默认 8、action popup 已配置');

    // ---------- 三个标签页是互斥子页面 ----------
    const keptUrl = `${baseUrl}/main.bin`;
    await evaluate(
      page.client,
      `(() => {
        const url = document.getElementById('url');
        url.value = ${JSON.stringify(keptUrl)};
        url.dispatchEvent(new Event('input', { bubbles: true }));
        const name = document.getElementById('filename');
        name.value = 'keep-me.bin';
        name.dispatchEvent(new Event('input', { bubbles: true }));
      })()`,
    );
    for (const [tabName, panelId] of [['progress', 'panel-progress'], ['logs', 'panel-logs'], ['download', 'panel-download']]) {
      await evaluate(page.client, `document.getElementById('tab-${tabName}').click()`);
      const tabState = await snapshot(page.client);
      assert(tabState.activeTab === tabName && tabState.visiblePanels === panelId,
        `点击「${tabName}」后应只显示 ${panelId}：${tabState.activeTab} / ${tabState.visiblePanels}`);
      assert(tabState.urlValue === keptUrl && tabState.filenameValue === 'keep-me.bin',
        '切换标签页不应清空输入');
    }
    await evaluate(page.client, `document.getElementById('tab-download').focus()`);
    await evaluate(
      page.client,
      `document.getElementById('tab-download').dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }))`,
    );
    let keyboardTab = await snapshot(page.client);
    assert(keyboardTab.activeTab === 'progress' && keyboardTab.visiblePanels === 'panel-progress',
      '标签页方向键切换失效');
    await evaluate(page.client, `document.getElementById('tab-download').click()`);
    console.log('PASS  标签页：下载/进度/日志互斥切换，点击与方向键均有效，切换不清空输入');

    // ---------- 线程滑块：范围、显示、记住选择 ----------
    let slider = await evaluate(
      page.client,
      `(() => {
        const input = document.getElementById('threads');
        input.value = '64';
        input.dispatchEvent(new Event('input', { bubbles: true }));
        return {
          value: input.value,
          display: document.getElementById('threads-value').textContent,
          stored: localStorage.getItem('pcl-downloader-ext.threads'),
          fill: input.style.getPropertyValue('--slider-fill'),
          aria: input.getAttribute('aria-valuetext')
        };
      })()`,
    );
    assert(slider.value === '64' && slider.display === '64' && slider.stored === '64' && slider.fill === '100.00%' && slider.aria === '64 个线程',
      `把线程滑块拖到 64 后显示/保存不符：${JSON.stringify(slider)}`);
    await evaluate(
      page.client,
      `(() => {
        const input = document.getElementById('threads');
        input.value = '33';
        input.dispatchEvent(new Event('input', { bubbles: true }));
      })()`,
    );
    await page.client.send('Page.reload');
    await delay(500);
    const afterReload = await waitForPageReady(page.client);
    assert(afterReload.threadValue === '33' && afterReload.threadDisplay === '33' && afterReload.threadStored === '33',
      `刷新后应记住上次线程数 33：${JSON.stringify({ value: afterReload.threadValue, display: afterReload.threadDisplay, stored: afterReload.threadStored })}`);
    console.log('PASS  线程滑块：1–64 范围、实时显示与填充、上一次选择 33 刷新后仍保留');

    const mainSize = routes['/main.bin'].data.byteLength;
    const submitInfo = await submitDownload(page.client, {
      url: `${baseUrl}/main.bin`,
      filename: 'e2e-main.bin',
      threads: 4,
    });
    assert(submitInfo.filename === 'e2e-main.bin', `文件名被意外改写：${submitInfo.filename}`);
    const afterSubmit = await snapshot(page.client);
    assert(afterSubmit.activeTab === 'progress' && afterSubmit.visiblePanels === 'panel-progress',
      `开始下载后应自动切到进度页：${afterSubmit.activeTab} / ${afterSubmit.visiblePanels}`);

    let tempEntriesDuringRun = null;
    let textWhileRunning = null;
    let sawThreadLocked = false;
    const mainRun = await waitForFinish(page.client, 45000, async (snap) => {
      if (!tempEntriesDuringRun && snap.statActive && Number(snap.statActive) > 0) {
        tempEntriesDuringRun = await listOpfsEntries(page.client);
        textWhileRunning = { badge: snap.badge, percent: snap.percent, segments: snap.statSegments };
      }
      if (snap.threadDisabled) sawThreadLocked = true;
    });
    assert(!mainRun.timedOut, `32 MiB 下载超时：${JSON.stringify(mainRun.final)}`);
    const mainFinal = mainRun.final;
    assert(mainFinal.badge === '下载完成', `完成徽标不符：${mainFinal.badge} / ${mainFinal.result}`);
    assert(mainFinal.percent === '100%', `完成百分比不符：${mainFinal.percent}`);
    assert(mainFinal.result === '已保存到浏览器下载目录：e2e-main.bin', `完成提示不符：${mainFinal.result}`);
    assert(mainFinal.startDisabled === false && mainFinal.cancelDisabled === true, '完成后按钮状态不符');
    assert(mainFinal.urlDisabled === false, '完成后输入框应恢复可用');
    assert(mainFinal.threadDisabled === false, '完成后线程滑块应恢复可用');
    const mainHistory = mainRun.history;
    let maxActive = 0;
    let sawSegment = false;
    for (const snap of mainHistory) {
      const active = Number(snap.statActive);
      if (Number.isFinite(active)) maxActive = Math.max(maxActive, active);
      if (snap.badge && snap.badge.includes('分段下载中')) sawSegment = true;
    }
    assert(sawSegment, `未观察到分段下载中的状态：${JSON.stringify(mainHistory.map((s) => s.badge))}`);
    assert(maxActive >= 2, `界面统计未观察到多线程并发：maxActive=${maxActive}`);
    assert(sawThreadLocked, '下载进行中应锁定线程滑块');
    assert(Array.isArray(tempEntriesDuringRun) && tempEntriesDuringRun.length >= 1, `下载中应存在 OPFS 临时文件：${JSON.stringify(tempEntriesDuringRun)}`);
    assert(routeStats['/main.bin'].maxActive >= 2, `服务端未观察到并发连接：${routeStats['/main.bin'].maxActive}`);
    assert(routeStats['/main.bin'].requests >= 5, `请求数异常：${JSON.stringify(routeStats['/main.bin'])}`);
    const mainPath = await waitForFile(downloadDir, 'e2e-main.bin', mainSize);
    assert(mainPath, '未在下载目录找到 e2e-main.bin');
    const mainBytes = fs.readFileSync(mainPath);
    assert(mainBytes.byteLength === mainSize, `落盘大小不符：${mainBytes.byteLength} != ${mainSize}`);
    assert(sha256Hex(mainBytes) === sha256Hex(routes['/main.bin'].data), 'main.bin 落盘 SHA-256 不一致');
    await delay(200);
    const opfsAfterMain = await listOpfsEntries(page.client);
    assert(Array.isArray(opfsAfterMain) && opfsAfterMain.length === 0, `完成后临时文件未清理：${JSON.stringify(opfsAfterMain)}`);
    console.log(
      'PASS  32 MiB 多线程后台下载：%s；并发 UI=%d 服务端=%d，请求=%d，运行中临时项=%j，完成后已清理',
      textWhileRunning && JSON.stringify(textWhileRunning),
      maxActive,
      routeStats['/main.bin'].maxActive,
      routeStats['/main.bin'].requests,
      tempEntriesDuringRun,
    );

    const smallSize = routes['/small.bin'].data.byteLength;
    await submitDownload(page.client, {
      url: `${baseUrl}/small.bin`,
      filename: 'e2e-small.bin',
      threads: 8,
    });
    const smallRun = await waitForFinish(page.client, 20000);
    assert(!smallRun.timedOut, `1.5 MiB 下载超时：${JSON.stringify(smallRun.final)}`);
    assert(smallRun.final.badge === '下载完成', `小文件完成徽标不符：${smallRun.final.badge}`);
    assert(smallRun.final.statSegments === '单线程', `1.5 MiB 应走单线程：${smallRun.final.statSegments}`);
    assert(smallRun.final.result.includes('e2e-small.bin'), `小文件完成提示不符：${smallRun.final.result}`);
    const smallPath = await waitForFile(downloadDir, 'e2e-small.bin', smallSize);
    assert(smallPath, '未找到 e2e-small.bin');
    assert(sha256Hex(fs.readFileSync(smallPath)) === sha256Hex(routes['/small.bin'].data), 'small.bin SHA-256 不一致');
    console.log('PASS  1.5 MiB 小文件自动单线程并完整落盘（%s 字节）', smallSize);

    // ---------- 关闭扩展页面后，下载应继续并最终落盘 ----------
    const continueSize = routes['/continue.bin'].data.byteLength;
    await submitDownload(page.client, {
      url: `${baseUrl}/continue.bin`,
      filename: 'e2e-continued.bin',
      threads: 4,
    });
    let sawRunningBeforeClose = false;
    const closeDeadline = Date.now() + 8000;
    let beforeClose = null;
    while (Date.now() < closeDeadline) {
      beforeClose = await snapshot(page.client);
      if (beforeClose.badge.includes('分段下载中') && Number(beforeClose.statActive) > 0) {
        sawRunningBeforeClose = true;
        break;
      }
      // 提交是异步的：刚提交后的前几毫秒界面仍可能显示上一次的“下载完成”。
      // 只在新任务明确失败时提前退出，不能把旧徽标当成新任务结束。
      if (beforeClose.badge === '下载失败') break;
      await delay(30);
    }
    assert(sawRunningBeforeClose, `关闭页面前未进入分段下载：${JSON.stringify(beforeClose)}`);
    const closedTargetId = page.target.id;
    page.client.close();
    page = null;
    await closeTarget(closedTargetId);
    console.log('INFO  已在下载进行中关闭扩展页面，等待后台任务完成…');

    const continuedDeadline = Date.now() + 30000;
    let continuedPath = null;
    while (Date.now() < continuedDeadline) {
      const candidate = path.join(downloadDir, 'e2e-continued.bin');
      if (fs.existsSync(candidate)) {
        try {
          if (fs.statSync(candidate).size === continueSize) {
            continuedPath = candidate;
            break;
          }
        } catch {}
      }
      await delay(100);
    }
    assert(continuedPath, '关闭扩展页面后，24 MiB 下载未在 30 秒内完成落盘');
    assert(sha256Hex(fs.readFileSync(continuedPath)) === sha256Hex(routes['/continue.bin'].data), '关闭页面后的下载 SHA-256 不一致');

    page = await openExtensionPage(extensionId, consoleErrors);
    const reopened = await waitForPageReady(page.client);
    assert(reopened.badge === '下载完成', `重新打开页面应看到完成状态：${reopened.badge}`);
    assert(reopened.result.includes('e2e-continued.bin'), `重新打开页面的结果提示不符：${reopened.result}`);
    assert(reopened.percent === '100%', `重新打开页面的百分比不符：${reopened.percent}`);
    assert(reopened.urlDisabled === false && reopened.cancelDisabled === true, '重新打开页面后控件应可再次下载');
    console.log('PASS  关闭扩展页面期间下载继续并落盘；重新打开可看到完成状态与结果');

    // ---------- 取消路径 ----------
    await submitDownload(page.client, {
      url: `${baseUrl}/cancel.bin`,
      filename: 'e2e-cancel.bin',
      threads: 4,
    });
    let cancelRunning = null;
    const cancelDeadline = Date.now() + 8000;
    while (Date.now() < cancelDeadline) {
      cancelRunning = await snapshot(page.client);
      if (cancelRunning.badge.includes('分段下载中') && Number(cancelRunning.statActive) > 0) break;
      if (cancelRunning.badge === '下载失败') break;
      await delay(30);
    }
    assert(cancelRunning.badge.includes('分段下载中'), `取消前未进入下载：${JSON.stringify(cancelRunning)}`);
    await evaluate(page.client, `document.getElementById('tab-download').click()`);
    const beforeCancel = await snapshot(page.client);
    assert(beforeCancel.activeTab === 'download' && beforeCancel.visiblePanels === 'panel-download',
      '下载进行中应能切回下载页');
    assert(beforeCancel.cancelDisabled === false, '下载进行中取消按钮应可用');
    await evaluate(page.client, `document.getElementById('cancel-btn').click()`);
    let cancelFinal = null;
    const cancelFinishDeadline = Date.now() + 10000;
    while (Date.now() < cancelFinishDeadline) {
      cancelFinal = await snapshot(page.client);
      if (cancelFinal.badge === '已取消') break;
      await delay(50);
    }
    assert(cancelFinal && cancelFinal.badge === '已取消', `取消后徽标不符：${JSON.stringify(cancelFinal)}`);
    assert(cancelFinal.result.includes('下载已取消'), `取消提示不符：${cancelFinal.result}`);
    assert(cancelFinal.startDisabled === false && cancelFinal.cancelDisabled === true, '取消后按钮状态未复位');
    await delay(300);
    assert(!fs.existsSync(path.join(downloadDir, 'e2e-cancel.bin')), '取消后不应产生可用的 e2e-cancel.bin');
    const opfsAfterCancel = await listOpfsEntries(page.client);
    assert(Array.isArray(opfsAfterCancel) && opfsAfterCancel.length === 0, `取消后临时文件未清理：${JSON.stringify(opfsAfterCancel)}`);
    const cancelRequestsClosed = await waitUntil(() => routeStats['/cancel.bin'].active === 0, 5000, 100);
    assert(cancelRequestsClosed, `取消后服务端连接未断开：${JSON.stringify(routeStats['/cancel.bin'])}`);
    console.log('PASS  取消：UI 复位、临时文件清理、无成品文件、服务端连接断开');

    assert(consoleErrors.length === 0, `页面出现错误输出：${consoleErrors.join(' | ')}`);
    console.log('ALL BROWSER E2E PASSED');
  } finally {
    try {
      page?.client.close();
    } catch {}
    try {
    } catch {}
    server.closeAllConnections?.();
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, 1500);
      server.close(() => {
        clearTimeout(timer);
        resolve();
      });
    });
    try {
      fs.rmSync(downloadDir, { recursive: true, force: true });
    } catch (error) {
      // 测试用 Edge 还开着时 Windows 会锁住刚下载完的文件；停掉测试用 Edge 后
      // 再清理即可，不应把已经通过的 E2E 判成失败。
      console.log(`INFO  清理测试下载目录时文件仍被 Edge 占用（${error.code || error.message}），停止测试用 Edge 后可删除。`);
    }
  }
}

main().catch((error) => {
  console.error('E2E FAILED:', error.stack || error);
  process.exitCode = 1;
});
