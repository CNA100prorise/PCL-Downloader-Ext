// 高级设置端到端验证：真实 Edge + 真实扩展 + 本地模拟 360 云查/自定义安全服务。
// 验证：安全页「高级」二级页面保存、360 云查 V2 签名与 level 判定、自定义服务规则判定，
// 以及两者命中后自动模式拦截文件落盘。

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '..');
const EDGE = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe';
const CDP_PORT = Number(process.argv[2] || 9480);
const log = (...args) => console.log('[e2e-security-advanced]', ...args);

const fileContent = Buffer.from('advanced e2e file content — 高级设置测试。\n'.repeat(20), 'utf8');
const expectedMd5 = crypto.createHash('md5').update(fileContent).digest('hex');
const expectedSha1 = crypto.createHash('sha1').update(fileContent).digest('hex');
const APPID = 'test-appid';
const SECRET = 'test-secret';

const captures = { cloud360: null, custom: null, customBodyOk: false };

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/file.txt') {
      res.writeHead(200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Content-Length': String(fileContent.length),
        'Accept-Ranges': 'bytes',
        'Content-Disposition': 'attachment; filename="file.txt"',
        'Cache-Control': 'no-store',
      });
      res.end(fileContent);
      return;
    }
    if (url.pathname === '/mock-360' && req.method === 'POST') {
      const body = (await readBody(req)).toString('utf8');
      const nonce = String(req.headers['x-360-nonce'] || '');
      const timestamp = String(req.headers['x-360-timestamp'] || '');
      const key = String(req.headers['x-360-key'] || '');
      const bodyMd5 = crypto.createHash('md5').update(body).digest('hex');
      const expected = crypto.createHash('md5')
        .update(`${bodyMd5}${APPID}${nonce}${timestamp}${SECRET}`).digest('hex').slice(16);
      const signatureOk = key === APPID && String(req.headers['x-360-signature']) === expected;
      captures.cloud360 = { body: JSON.parse(body), key, nonce, timestamp, signatureOk };
      if (!signatureOk) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 1, msg: 'bad sign' }));
        return;
      }
      const gotMd5 = captures.cloud360.body?.data?.[0]?.md5;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        code: 0,
        msg: 'success',
        data: {
          results: [{
            md5: gotMd5,
            info: {
              level: 70,
              malware: 'Win32/Test.AdvancedE2E',
              exts: [{ key: 'type_desc', value: '测试木马' }],
            },
          }],
        },
      }));
      return;
    }
    if (url.pathname === '/mock-custom' && req.method === 'POST') {
      const body = await readBody(req);
      captures.customBodyOk = body.equals(fileContent);
      captures.custom = {
        headers: {
          filename: String(req.headers['x-filename'] || ''),
          partial: String(req.headers['x-partial'] || ''),
          originalSize: String(req.headers['x-original-size'] || ''),
          contentType: String(req.headers['content-type'] || ''),
        },
        bodySize: body.length,
      };
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ result: { risk: 75 }, message: '自建规则命中' }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  } catch (error) {
    res.writeHead(500, { 'Content-Type': 'text/plain' });
    res.end(String(error));
  }
});
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const baseUrl = `http://127.0.0.1:${server.address().port}`;
log('测试服务:', baseUrl);

const profileDir = path.join(os.tmpdir(), `pcl-adv-e2e-${Date.now()}`);
const downloadDir = path.join(profileDir, 'downloads');
fs.mkdirSync(path.join(profileDir, 'Default'), { recursive: true });
fs.mkdirSync(downloadDir, { recursive: true });
fs.writeFileSync(path.join(profileDir, 'Default', 'Preferences'), JSON.stringify({
  download: { default_directory: downloadDir, prompt_for_download: false, directory_upgrade: true },
}));

const edgeProc = spawn(EDGE, [
  `--remote-debugging-port=${CDP_PORT}`,
  `--user-data-dir=${profileDir}`,
  `--disable-extensions-except=${projectRoot}`,
  `--load-extension=${projectRoot}`,
  '--no-first-run', '--no-default-browser-check', 'about:blank',
], { stdio: 'ignore' });

const listTargets = async () => (await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`)).json();
function connect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let seq = 0;
    const pending = new Map();
    ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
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
  const reply = await client.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
  if (reply.result?.exceptionDetails) {
    throw new Error(`页面脚本异常：${JSON.stringify(reply.result.exceptionDetails).slice(0, 700)}`);
  }
  return reply.result?.result?.value;
}

let pageClient = null;
try {
  let swTarget = null;
  const deadline = Date.now() + 40000;
  while (Date.now() < deadline && !swTarget) {
    try {
      for (const t of (await listTargets()).filter((x) => x.type === 'service_worker' && x.url.endsWith('/background.js'))) {
        try {
          const c = await connect(t.webSocketDebuggerUrl);
          const name = await evaluate(c, 'chrome.runtime.getManifest().name');
          if (name === 'PCL 多线程下载器') { swTarget = t; c.close(); break; }
          c.close();
        } catch { /* next */ }
      }
    } catch { /* wait */ }
    if (!swTarget) await delay(300);
  }
  assert(swTarget, '未找到扩展 service worker');
  const extId = new URL(swTarget.url).hostname;
  log('扩展已加载:', extId);

  const pageTarget = await (await fetch(
    `http://127.0.0.1:${CDP_PORT}/json/new?${encodeURIComponent(`chrome-extension://${extId}/downloader.html`)}`,
    { method: 'PUT' },
  )).json();
  pageClient = await connect(pageTarget.webSocketDebuggerUrl);
  await pageClient.send('Emulation.setDeviceMetricsOverride', { width: 460, height: 700, deviceScaleFactor: 1, mobile: false });
  for (let i = 0; i < 80; i += 1) {
    await delay(200);
    try { if (await evaluate(pageClient, 'document.body?.dataset?.ready || ""') === '1') break; } catch { /* loading */ }
  }
  assert.equal(await evaluate(pageClient, 'document.body.dataset.ready'), '1');

  // 模式设为自动，打开 安全 -> 高级
  await evaluate(pageClient, `chrome.storage.local.set({ 'pcl-downloader-ext.security-mode': 'auto' })`);
  await evaluate(pageClient, `document.getElementById('tab-security').click()`);
  await delay(300);
  await evaluate(pageClient, `document.getElementById('open-security-advanced').click()`);
  for (let i = 0; i < 30; i += 1) {
    await delay(150);
    if (await evaluate(pageClient, '!document.getElementById("security-advanced-view").hidden')) break;
  }
  assert.equal(await evaluate(pageClient, 'document.getElementById("security-main-view").hidden'), true);
  assert.equal(await evaluate(pageClient, 'document.getElementById("security-advanced-view").hidden'), false);

  // 模拟用户填写高级表单并保存
  const saveStatus = await evaluate(pageClient, `(async () => {
    const setVal = (id, value) => { const el = document.getElementById(id); el.value = value; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); };
    const setCheck = (id, checked) => { const el = document.getElementById(id); el.checked = checked; el.dispatchEvent(new Event('change', { bubbles: true })); };
    setCheck('adv-magika-enabled', false);
    setCheck('adv-filename-enabled', true);
    setVal('adv-filename-severity', 'suspicious');
    setCheck('adv-helper-enabled', false);
    setVal('adv-unknown-action', 'save');
    setVal('adv-external-fail', 'ignore');
    setCheck('adv-360-enabled', true);
    setVal('adv-360-appid', ${JSON.stringify(APPID)});
    setVal('adv-360-secret', ${JSON.stringify(SECRET)});
    setVal('adv-360-endpoint', ${JSON.stringify(`${baseUrl}/mock-360`)});
    setVal('adv-360-mal-level', '70');
    setVal('adv-360-sus-level', '50');
    setVal('adv-360-timeout', '10');
    setCheck('adv-custom-enabled', true);
    setVal('adv-custom-label', '自定义审计服务');
    setVal('adv-custom-endpoint', ${JSON.stringify(`${baseUrl}/mock-custom`)});
    setVal('adv-custom-path', 'result.risk');
    setVal('adv-custom-malicious', '>=70');
    setVal('adv-custom-suspicious', 'contains:risk');
    setVal('adv-custom-unmatched', 'clean');
    setVal('adv-custom-timeout', '10');
    document.getElementById('save-advanced-btn').click();
    for (let i = 0; i < 30; i += 1) {
      await new Promise((r) => setTimeout(r, 100));
      const msg = document.getElementById('advanced-status');
      if (msg && !msg.hidden && msg.textContent.includes('已保存')) break;
    }
    const msg = document.getElementById('advanced-status');
    const stored = await chrome.storage.local.get('pcl-downloader-ext.security-advanced.v1');
    return JSON.stringify({ text: msg.textContent, tone: msg.dataset.tone, advanced: stored['pcl-downloader-ext.security-advanced.v1'] });
  })()`);
  const saved = JSON.parse(saveStatus);
  log('保存高级设置:', saved.text, '| tone=', saved.tone);
  assert.match(saved.text, /已保存/);
  assert.equal(saved.tone, 'ok');
  assert.equal(saved.advanced.magikaEnabled, false);
  assert.equal(saved.advanced.helperEnabled, false);
  assert.equal(saved.advanced.cloud360.enabled, true);
  assert.equal(saved.advanced.cloud360.appid, APPID);
  assert.equal(saved.advanced.cloud360.endpoint, `${baseUrl}/mock-360`);
  assert.equal(saved.advanced.custom.enabled, true);
  assert.equal(saved.advanced.custom.label, '自定义审计服务');
  assert.equal(saved.advanced.custom.verdictPath, 'result.risk');
  assert.equal(saved.advanced.custom.maliciousRules, '>=70');

  // 截图便于检查高级页面布局
  const shot = await pageClient.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
  fs.writeFileSync(path.join(projectRoot, '..', '..', '..', 'workbuddy', '2026-12-23-21-54-43', 'advanced-view.png'), Buffer.from(shot.result.data, 'base64'));

  // 重新打开页面让新设置生效（新建任务时读取 storage）
  await evaluate(pageClient, 'location.reload()');
  await delay(1200);
  for (let i = 0; i < 60; i += 1) {
    await delay(200);
    try { if (await evaluate(pageClient, 'document.body?.dataset?.ready || ""') === '1') break; } catch { /* loading */ }
  }
  await evaluate(pageClient, `document.getElementById('tab-security').click()`);
  await delay(200);
  await evaluate(pageClient, `document.getElementById('open-security-advanced').click()`);
  await delay(500);
  const persisted = JSON.parse(await evaluate(pageClient, `JSON.stringify({
    appid: document.getElementById('adv-360-appid').value,
    secret: document.getElementById('adv-360-secret').value,
    endpoint: document.getElementById('adv-360-endpoint').value,
    customLabel: document.getElementById('adv-custom-label').value,
    customPath: document.getElementById('adv-custom-path').value,
    magika: document.getElementById('adv-magika-enabled').checked,
    helper: document.getElementById('adv-helper-enabled').checked
  })`));
  assert.equal(persisted.appid, APPID);
  assert.equal(persisted.secret, SECRET);
  assert.equal(persisted.endpoint, `${baseUrl}/mock-360`);
  assert.equal(persisted.customLabel, '自定义审计服务');
  assert.equal(persisted.customPath, 'result.risk');
  assert.equal(persisted.magika, false);
  assert.equal(persisted.helper, false);
  log('刷新后高级设置已回填 ✅');

  // 开始下载并等待被 360 + 自定义服务拦截
  await evaluate(pageClient, `(() => {
    const u = document.getElementById('url');
    u.value = ${JSON.stringify(`${baseUrl}/file.txt`)};
    u.dispatchEvent(new Event('input', { bubbles: true }));
    const n = document.getElementById('filename');
    n.value = 'advanced-file.txt';
    n.dispatchEvent(new Event('input', { bubbles: true }));
    document.getElementById('start-btn').click();
    return true;
  })()`);

  let job = null;
  const jobDeadline = Date.now() + 60000;
  while (Date.now() < jobDeadline) {
    const raw = await evaluate(pageClient, `chrome.storage.session.get('pclDownloaderJob.v1').then((s) => JSON.stringify(s['pclDownloaderJob.v1'] || null))`);
    job = JSON.parse(raw);
    if (job && job.status === 'blocked') break;
    await delay(300);
  }
  assert(job, '未获取到任务状态');
  log('下载结果:', job.status, '|', job.security?.summary);
  assert.equal(job.status, 'blocked', JSON.stringify(job.resultMessage));
  assert.equal(job.security?.verdict, 'malicious');
  const threats = job.security?.threats || [];
  assert.ok(threats.some((t) => t.engine === '360-cloud' && t.severity === 'malicious'), `应命中 360 云查：${JSON.stringify(threats)}`);
  assert.ok(threats.some((t) => t.engine === 'custom' && t.title.includes('自定义审计服务')), `应命中自定义服务：${JSON.stringify(threats)}`);
  assert.ok(threats.some((t) => t.detail?.includes('Win32/Test.AdvancedE2E')));
  assert.ok(threats.some((t) => t.detail?.includes('自建规则命中')));
  assert.equal(job.security.engines.cloud360?.level, 70);
  assert.equal(job.security.engines.custom?.appLabel, '自定义审计服务');
  assert.ok(job.logs.some((l) => l.includes('安全扫描命中 [360-cloud]')));
  assert.ok(job.logs.some((l) => l.includes('安全扫描命中 [custom]')));
  assert.equal(fs.existsSync(path.join(downloadDir, 'advanced-file.txt')), false, '拦截后不应下载文件');

  // 校验 mock 服务收到的签名/内容
  assert(captures.cloud360, 'mock 360 未收到请求');
  assert.equal(captures.cloud360.signatureOk, true, `360 签名校验失败：${JSON.stringify(captures.cloud360)}`);
  assert.equal(captures.cloud360.body.data[0].md5, expectedMd5);
  assert.equal(captures.cloud360.body.data[0].sha1, expectedSha1);
  assert(captures.custom, 'mock 自定义服务未收到请求');
  assert.equal(captures.customBodyOk, true, '自定义服务收到的文件内容不一致');
  assert.equal(captures.custom.headers.partial, '0');
  assert.equal(captures.custom.headers.contentType, 'application/octet-stream');
  assert.equal(captures.custom.headers.originalSize, String(fileContent.length));
  assert.equal(captures.custom.headers.filename, encodeURIComponent('advanced-file.txt'));
  log('360 签名/请求体与自定义服务上传均校验通过 ✅');

  // 恢复默认按钮验证
  await evaluate(pageClient, `document.getElementById('reset-advanced-btn').click()`);
  await delay(600);
  const resetState = JSON.parse(await evaluate(pageClient, `chrome.storage.local.get('pcl-downloader-ext.security-advanced.v1').then((s) => JSON.stringify(s['pcl-downloader-ext.security-advanced.v1'] || null))`));
  assert.equal(resetState.magikaEnabled, true);
  assert.equal(resetState.helperEnabled, true);
  assert.equal(resetState.cloud360.enabled, false);
  assert.equal(resetState.custom.enabled, false);
  assert.equal(resetState.cloud360.endpoint, 'https://api.f.360.cn/files/std/v2/cloud_safe_info');
  log('恢复默认并保存校验通过 ✅');

  log('全部高级设置端到端场景通过 ✅');
} catch (error) {
  console.error('\n[e2e-security-advanced] 失败：', error?.stack || error);
  process.exitCode = 1;
} finally {
  try { pageClient?.close(); } catch {}
  try { edgeProc.kill(); } catch {}
  try { server.close(); } catch {}
  await delay(900);
  try { fs.rmSync(profileDir, { recursive: true, force: true }); } catch {}
}
