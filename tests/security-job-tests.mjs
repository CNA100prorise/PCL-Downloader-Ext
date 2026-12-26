import assert from 'node:assert/strict';
import {
  BACKGROUND_TARGET,
  JOB_STATE_KEY,
  OFFSCREEN_TARGET,
  POPUP_TARGET,
  createDownloadJobService,
  createInitialState,
} from '../lib/download-job-service.js';
import { defaultAdvancedSecurityConfig } from '../lib/security-scan.js';

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`PASS  ${name}`);
  } catch (error) {
    failed += 1;
    console.error(`FAIL  ${name}`);
    console.error(error);
  }
}

function makeScan(overrides = {}) {
  return {
    mode: 'auto',
    skipped: false,
    verdict: 'malicious',
    summary: '发现危险：钓鱼快捷方式',
    threats: [
      {
        engine: 'yara-x',
        severity: 'malicious',
        name: 'SilverFox_LNK_Encoded_PowerShell',
        title: '快捷方式调用编码 PowerShell',
        detail: '隐藏窗口',
      },
    ],
    notes: ['本地扫描助手已扫描。'],
    engines: { magika: { label: 'lnk' }, helper: { verdict: 'malicious', threatCount: 1 }, helperOnline: true },
    fileName: 'evil.lnk',
    size: 2048,
    durationMs: 37,
    ...overrides,
  };
}

function createFakeChrome() {
  const state = {
    session: {},
    local: {},
    broadcasts: [],
    offscreenCalls: [],
    downloadCalls: [],
    canceledDownloadIds: [],
    windowsCreated: [],
    windowsRemoved: [],
    nextWindowId: 700,
    downloadId: 420,
    downloads: new Map(),
    windowRemovedListeners: [],
    downloadChangedListeners: [],
    alive: true,
  };

  const chromeApi = {
    storage: {
      local: {
        async get(keys) {
          if (Array.isArray(keys)) {
            const out = {};
            for (const key of keys) {
              if (Object.prototype.hasOwnProperty.call(state.local, key)) out[key] = state.local[key];
            }
            return out;
          }
          if (typeof keys === 'string') {
            return Object.prototype.hasOwnProperty.call(state.local, keys) ? { [keys]: state.local[keys] } : {};
          }
          return { ...state.local };
        },
        async set(values) {
          Object.assign(state.local, values);
        },
      },
      session: {
        async get(key) {
          if (state.session && Object.prototype.hasOwnProperty.call(state.session, key)) {
            return { [key]: JSON.parse(JSON.stringify(state.session[key])) };
          }
          return {};
        },
        async set(values) {
          for (const [key, value] of Object.entries(values)) {
            state.session[key] = JSON.parse(JSON.stringify(value));
          }
        },
      },
    },
    runtime: {
      id: 'job-test-ext-id',
      getURL(path) {
        return `chrome-extension://job-test/${path}`;
      },
      async getContexts() {
        return state.alive ? [{ contextType: 'OFFSCREEN_DOCUMENT' }] : [];
      },
      sendMessage(message) {
        if (message?.target === POPUP_TARGET) {
          state.broadcasts.push(message);
          return Promise.resolve();
        }
        if (message?.target === OFFSCREEN_TARGET) {
          state.offscreenCalls.push(message);
          if (message.type === 'pcl-offscreen:ping') return Promise.resolve({ ok: true });
          if (message.type === 'pcl-offscreen:start') return Promise.resolve({ ok: true });
          return Promise.resolve({ ok: true });
        }
        return Promise.reject(new Error('no receiver'));
      },
    },
    offscreen: {
      async createDocument() {
        state.alive = true;
      },
    },
    downloads: {
      onChanged: {
        addListener(fn) {
          state.downloadChangedListeners.push(fn);
        },
      },
      onDeterminingFilename: {
        addListener() {},
      },
      async download(config) {
        state.downloadCalls.push(config);
        return state.downloadId;
      },
      async cancel(id) {
        state.canceledDownloadIds.push(id);
      },
      async search(query = {}) {
        if (query.id !== undefined) {
          const item = state.downloads.get(query.id);
          return item ? [{ ...item }] : [];
        }
        return [...state.downloads.values()].map((item) => ({ ...item }));
      },
    },
    windows: {
      async create(options) {
        const id = state.nextWindowId++;
        state.windowsCreated.push({ id, ...options });
        return { id };
      },
      async remove(id) {
        state.windowsRemoved.push(id);
      },
      onRemoved: {
        addListener(fn) {
          state.windowRemovedListeners.push(fn);
        },
      },
    },
  };
  return { chromeApi, state };
}

function send(service, type, extra = {}) {
  return service.handleMessage({ target: BACKGROUND_TARGET, type, ...extra });
}

async function startJob(service, request = {}) {
  const result = await send(service, 'pcl:start', {
    request: { url: 'https://example.com/files/evil.lnk', fileName: 'evil.lnk', threads: 4, ...request },
  });
  assert.equal(result.ok, true, result.error);
  return result.state;
}

await test('后台读取安全设置并随任务传给 offscreen（默认值 / 自定义地址）', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  await startJob(service);
  let startCall = state.offscreenCalls.find((c) => c.type === 'pcl-offscreen:start');
  assert.deepEqual(startCall.job.security, { mode: 'ask', endpoint: 'http://127.0.0.1:47821/scan', advanced: defaultAdvancedSecurityConfig() });

  state.local['pcl-downloader-ext.security-mode'] = 'auto';
  state.local['pcl-downloader-ext.security-helper-url'] = 'http://127.0.0.1:5000';
  const fresh = createFakeChrome();
  fresh.state.local['pcl-downloader-ext.security-mode'] = 'auto';
  fresh.state.local['pcl-downloader-ext.security-helper-url'] = 'http://127.0.0.1:5000';
  const service2 = createDownloadJobService(fresh.chromeApi);
  await service2.init();
  await startJob(service2);
  startCall = fresh.state.offscreenCalls.find((c) => c.type === 'pcl-offscreen:start');
  assert.deepEqual(startCall.job.security, { mode: 'auto', endpoint: 'http://127.0.0.1:5000/scan', advanced: defaultAdvancedSecurityConfig() });

  // 非法值回退默认
  fresh.state.local['pcl-downloader-ext.security-mode'] = 'hacked';
  const third = createFakeChrome();
  third.state.local['pcl-downloader-ext.security-mode'] = 'hacked';
  third.state.local['pcl-downloader-ext.security-helper-url'] = 'ftp://bad/scan';
  const service3 = createDownloadJobService(third.chromeApi);
  await service3.init();
  await startJob(service3);
  startCall = third.state.offscreenCalls.find((c) => c.type === 'pcl-offscreen:start');
  assert.deepEqual(startCall.job.security, { mode: 'ask', endpoint: 'http://127.0.0.1:47821/scan', advanced: defaultAdvancedSecurityConfig() });
});

await test('高级设置随任务传给 offscreen 并做规范化（阈值/失败策略/360/自定义）', async () => {
  const { chromeApi, state } = createFakeChrome();
  state.local['pcl-downloader-ext.security-advanced.v1'] = {
    magikaThreshold: 150,
    magikaMismatchSeverity: 'bad',
    helperTimeoutSec: 999,
    helperFailAction: 'malicious',
    unknownAction: 'suspicious',
    externalFailAction: 'weird',
    cloud360: { enabled: true, appid: ' app ', secret: ' sec ', maliciousLevel: 80, suspiciousLevel: 60, timeoutSec: 0 },
    custom: { enabled: true, label: '  我的服务  ', endpoint: 'http://127.0.0.1:9999/scan', verdictPath: 'risk.level', maliciousRules: '>=70', suspiciousRules: '>=40', unmatchedAction: 'suspicious', timeoutSec: 500 },
  };
  const service = createDownloadJobService(chromeApi);
  await service.init();
  await startJob(service);
  const call = state.offscreenCalls.find((c) => c.type === 'pcl-offscreen:start');
  const adv = call.job.security.advanced;
  assert.equal(adv.magikaThreshold, 100);
  assert.equal(adv.magikaMismatchSeverity, 'suspicious');
  assert.equal(adv.helperTimeoutSec, 180);
  assert.equal(adv.helperFailAction, 'malicious');
  assert.equal(adv.unknownAction, 'suspicious');
  assert.equal(adv.externalFailAction, 'ignore');
  assert.equal(adv.cloud360.enabled, true);
  assert.equal(adv.cloud360.appid, 'app');
  assert.equal(adv.cloud360.secret, 'sec');
  assert.equal(adv.cloud360.timeoutSec, 1);
  assert.equal(adv.custom.label, '我的服务');
  assert.equal(adv.custom.verdictPath, 'risk.level');
  assert.equal(adv.custom.maliciousRules, '>=70');
  assert.equal(adv.custom.unmatchedAction, 'suspicious');
  assert.equal(adv.custom.timeoutSec, 120);
});

await test('自动帮我处理：危险结果直接返回 block，阻止后状态为 blocked 并取消原下载', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  service.attach();

  state.downloads.set(77, { id: 77, state: 'in_progress', filename: 'C:\\dl\\evil.lnk' });
  await startJob(service, { originalDownloadId: 77 });

  let answer = await send(service, 'pcl-offscreen:scan-status', { jobId: service.publicState().jobId, mode: 'auto' });
  assert.equal(answer.ok, true);
  assert.equal(service.publicState().phase, '安全扫描中…');
  assert.equal(service.publicState().security.status, 'scanning');

  const jobId = service.publicState().jobId;
  answer = await send(service, 'pcl-offscreen:scan-result', { jobId, scan: makeScan({ mode: 'auto' }) });
  assert.deepEqual(answer, { ok: true, action: 'block' });
  assert.equal(state.windowsCreated.length, 0);
  assert.equal(state.downloadCalls.length, 0);

  answer = await send(service, 'pcl-offscreen:blocked', { jobId, scan: makeScan({ mode: 'auto' }) });
  assert.equal(answer.ok, true);
  const current = service.publicState();
  assert.equal(current.status, 'blocked');
  assert.equal(current.phase, '已阻止保存');
  assert.equal(current.phaseTone, 'danger');
  assert.match(current.resultMessage, /已阻止保存/);
  assert.match(current.resultMessage, /下载目录未写入/);
  assert.equal(current.security.status, 'blocked');
  assert.equal(current.security.verdict, 'malicious');
  assert.equal(current.originalDownloadId, null);
  assert.deepEqual(state.canceledDownloadIds, [77]);
  assert.equal(current.logs.some((line) => line.includes('已同时取消慢速接管的原浏览器下载 #77')), true);
  assert.equal(state.session[JOB_STATE_KEY].status, 'blocked');
});

await test('提醒我：危险结果打开确认窗口并等待；选仍要保存后通知 offscreen 放行并完成保存', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  service.attach();

  await startJob(service);
  const jobId = service.publicState().jobId;
  let answer = await send(service, 'pcl-offscreen:scan-result', { jobId, scan: makeScan({ mode: 'ask' }) });
  assert.deepEqual(answer, { ok: true, action: 'wait' });
  assert.equal(state.windowsCreated.length, 1);
  const created = state.windowsCreated[0];
  assert.equal(created.url, `chrome-extension://job-test/scan-prompt.html?key=${encodeURIComponent(jobId)}`);
  assert.equal(created.type, 'popup');
  assert.equal(service.publicState().phase, '等待确认扫描结果…');
  assert.equal(state.offscreenCalls.some((c) => c.type === 'pcl-offscreen:scan-decision'), false);

  const promptAnswer = await service.handleScanPromptMessage({ target: 'pcl-scan-prompt', key: jobId, type: 'get' });
  assert.equal(promptAnswer.ok, true);
  assert.equal(promptAnswer.prompt.fileName, 'evil.lnk');
  assert.equal(promptAnswer.prompt.verdict, 'malicious');
  assert.equal(promptAnswer.prompt.threats.length, 1);

  answer = await service.handleScanPromptMessage({ target: 'pcl-scan-prompt', key: jobId, type: 'action', action: 'save' });
  assert.equal(answer.ok, true);
  const decision = state.offscreenCalls.find((c) => c.type === 'pcl-offscreen:scan-decision');
  assert.deepEqual({ jobId: decision.jobId, action: decision.action }, { jobId, action: 'save' });
  assert.equal(service.publicState().phase, '浏览器正在保存…');

  // 模拟 offscreen 收到 decision 后发来 ready，再完成下载
  answer = await send(service, 'pcl-offscreen:ready', { jobId, blobUrl: 'blob:test/1' });
  assert.equal(answer.ok, true);
  assert.equal(service.publicState().status, 'saving');
  const done = await service.handleDownloadChanged({ id: 420, state: { current: 'complete' } });
  assert.equal(done, true);
  assert.equal(service.publicState().status, 'done');
  assert.equal(service.publicState().security.verdict, 'malicious');
  assert.equal(service.publicState().resultTone, 'ok');
});

await test('提醒我：在确认窗口选阻止并删除，通知 offscreen block；重复操作提示失效', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  await startJob(service);
  const jobId = service.publicState().jobId;
  await send(service, 'pcl-offscreen:scan-result', { jobId, scan: makeScan({ mode: 'ask', verdict: 'suspicious', summary: '发现可疑' }) });
  assert.equal(state.windowsCreated.length, 1);

  const first = await service.handleScanPromptMessage({ target: 'pcl-scan-prompt', key: jobId, type: 'action', action: 'block' });
  assert.equal(first.ok, true);
  const decision = state.offscreenCalls.find((c) => c.type === 'pcl-offscreen:scan-decision');
  assert.equal(decision.action, 'block');

  const second = await service.handleScanPromptMessage({ target: 'pcl-scan-prompt', key: jobId, type: 'action', action: 'save' });
  assert.equal(second.ok, false);
  assert.match(second.error, /已失效/);

  const expired = await service.handleScanPromptMessage({ target: 'pcl-scan-prompt', key: jobId, type: 'get' });
  assert.equal(expired.prompt, null);
});

await test('提醒我：直接关闭确认窗口按阻止保存处理（安全默认）', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  service.attach();
  await startJob(service);
  const jobId = service.publicState().jobId;
  await send(service, 'pcl-offscreen:scan-result', { jobId, scan: makeScan({ mode: 'ask' }) });
  const windowId = state.windowsCreated[0].id;

  assert.equal(state.windowRemovedListeners.length, 1);
  await state.windowRemovedListeners[0](windowId);
  await new Promise((resolve) => setTimeout(resolve, 10));
  const decision = state.offscreenCalls.find((c) => c.type === 'pcl-offscreen:scan-decision');
  assert.equal(decision?.action, 'block');
  assert.equal(service.publicState().logs.some((line) => line.includes('按阻止保存处理')), true);
});

await test('提醒我：干净结果不弹窗直接返回 save；不处理直接跳过', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  await startJob(service);
  const jobId = service.publicState().jobId;

  let answer = await send(service, 'pcl-offscreen:scan-result', {
    jobId,
    scan: makeScan({ mode: 'ask', verdict: 'clean', summary: '未发现已知威胁', threats: [] }),
  });
  assert.deepEqual(answer, { ok: true, action: 'save' });
  assert.equal(state.windowsCreated.length, 0);
  assert.equal(service.publicState().phase, '浏览器正在保存…');
  assert.equal(service.publicState().security.verdict, 'clean');

  // 不处理
  const { chromeApi: chrome2, state: state2 } = createFakeChrome();
  const service2 = createDownloadJobService(chrome2);
  await service2.init();
  await startJob(service2);
  answer = await send(service2, 'pcl-offscreen:scan-result', {
    jobId: service2.publicState().jobId,
    scan: makeScan({ mode: 'off', skipped: true, verdict: 'unknown', summary: '未扫描（安全设置为“不处理”）', threats: [] }),
  });
  assert.deepEqual(answer, { ok: true, action: 'save' });
  assert.equal(state2.windowsCreated.length, 0);
  assert.equal(service2.publicState().security.skipped, true);
  assert.equal(service2.publicState().logs.some((line) => line.includes('安全扫描：不处理（已跳过）')), true);
});

await test('提醒我：扫描未完成（unknown）放行并提示，不弹确认窗', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  await startJob(service);
  const jobId = service.publicState().jobId;
  const answer = await send(service, 'pcl-offscreen:scan-result', {
    jobId,
    scan: makeScan({ mode: 'ask', verdict: 'unknown', summary: '扫描未完成，无法判断文件是否安全', threats: [] }),
  });
  assert.deepEqual(answer, { ok: true, action: 'save' });
  assert.equal(state.windowsCreated.length, 0);
  assert.equal(service.publicState().security.verdict, 'unknown');
});

await test('等待确认期间取消下载：关闭询问窗口并通知 offscreen 取消', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  await startJob(service);
  const jobId = service.publicState().jobId;
  await send(service, 'pcl-offscreen:scan-result', { jobId, scan: makeScan({ mode: 'ask' }) });
  const windowId = state.windowsCreated[0].id;

  const cancel = await send(service, 'pcl:cancel');
  assert.equal(cancel.ok, true);
  assert.deepEqual(state.windowsRemoved, [windowId]);
  const cancelCall = state.offscreenCalls.find((c) => c.type === 'pcl-offscreen:cancel');
  assert.equal(cancelCall?.jobId, jobId);

  // 之后 prompt 消息应已失效
  const stale = await service.handleScanPromptMessage({ target: 'pcl-scan-prompt', key: jobId, type: 'action', action: 'save' });
  assert.equal(stale.ok, false);

  await send(service, 'pcl-offscreen:aborted', { jobId });
  assert.equal(service.publicState().status, 'canceled');
});

await test('阻止后继续操作不会重复处理；新任务重置安全状态', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  await startJob(service);
  const jobId = service.publicState().jobId;
  await send(service, 'pcl-offscreen:scan-result', { jobId, scan: makeScan({ mode: 'auto' }) });
  await send(service, 'pcl-offscreen:blocked', { jobId, scan: makeScan({ mode: 'auto' }) });
  assert.equal(service.publicState().status, 'blocked');
  const logsBefore = service.publicState().logs.length;
  const extra = await send(service, 'pcl-offscreen:blocked', { jobId, scan: makeScan({ mode: 'auto' }) });
  assert.equal(extra.ok, true);
  assert.equal(service.publicState().logs.length, logsBefore);
  assert.equal(state.canceledDownloadIds.length, 0);

  // 新任务开始后状态重置
  await startJob(service, { url: 'https://example.com/clean.txt', fileName: 'clean.txt' });
  const fresh = service.publicState();
  assert.equal(fresh.status, 'running');
  assert.equal(fresh.security, null);
  assert.deepEqual(createInitialState().security, null);
});

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exitCode = 1;
