import assert from 'node:assert/strict';
import {
  BACKGROUND_TARGET,
  JOB_STATE_KEY,
  MAX_LOG_LINES,
  OFFSCREEN_TARGET,
  POPUP_TARGET,
  createDownloadJobService,
  createInitialState,
} from '../lib/download-job-service.js';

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

function createFakeChrome(options = {}) {
  const state = {
    alive: Boolean(options.alive),
    session: options.session || {},
    broadcasts: [],
    offscreenCalls: [],
    downloadCalls: [],
    createdDocuments: [],
    searchCalls: [],
    createError: null,
    downloadError: null,
    downloadId: options.downloadId || 41,
    searchItem: null,
    startAnswer: { ok: true },
    onChangedListeners: [],
  };

  const chromeApi = {
    storage: {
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
          if (message.type === 'pcl-offscreen:start') {
            return Promise.resolve(state.startAnswer);
          }
          return Promise.resolve({ ok: true });
        }
        return Promise.reject(new Error('no receiver'));
      },
    },
    offscreen: {
      async createDocument(config) {
        state.createdDocuments.push(config);
        if (state.createError) throw state.createError;
        state.alive = true;
      },
    },
    downloads: {
      onChanged: {
        addListener(fn) {
          state.onChangedListeners.push(fn);
        },
      },
      onDeterminingFilename: {
        addListener(fn) {
          (state.determiningListeners ||= []).push(fn);
        },
      },
      async cancel(id) {
        state.canceledIds ||= [];
        state.canceledIds.push(id);
      },
      async download(config) {
        state.downloadCalls.push(config);
        if (state.downloadError) throw state.downloadError;
        return state.downloadId;
      },
      async search(query) {
        state.searchCalls.push(query);
        if (query?.id !== undefined && state.searchById?.has(query.id)) {
          return [state.searchById.get(query.id)];
        }
        return state.searchItem ? [state.searchItem] : [];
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
    request: {
      url: 'https://example.com/files/a.iso',
      fileName: 'a.iso',
      threads: 4,
      ...request,
    },
  });
  assert.equal(result.ok, true, result.error);
  return result.state;
}

await test('初始状态与 get-state；未知目标消息不处理', async () => {
  const { chromeApi } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  assert.deepEqual(service.publicState(), createInitialState());

  const answer = await send(service, 'pcl:get-state');
  assert.equal(answer.ok, true);
  assert.deepEqual(answer.state, createInitialState());
  assert.equal(
    await service.handleMessage({ target: 'another-target', type: 'pcl:get-state' }),
    undefined,
  );
});

await test('开始前校验非法地址；无效请求不会启动后台', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();

  let answer = await send(service, 'pcl:start', { request: { url: 'not a url' } });
  assert.equal(answer.ok, false);
  assert.match(answer.error, /请输入有效/);

  answer = await send(service, 'pcl:start', { request: { url: 'ftp://example.com/a.zip' } });
  assert.equal(answer.ok, false);
  assert.match(answer.error, /只支持/);

  assert.equal(service.publicState().status, 'idle');
  assert.equal(state.createdDocuments.length, 0);
  assert.equal(state.offscreenCalls.length, 0);
});

await test('pcl:start 创建 offscreen，规范化请求，持久化并广播', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();

  const answer = await send(service, 'pcl:start', {
    request: { url: 'https://example.com/files/b.bin?token=1', fileName: '  ', threads: 999 },
  });
  assert.equal(answer.ok, true);
  const snapshot = service.publicState();
  assert.equal(snapshot.status, 'running');
  assert.equal(snapshot.phase, '探测下载源…');
  assert.equal(snapshot.phaseTone, 'busy');
  assert.equal(snapshot.request.url, 'https://example.com/files/b.bin?token=1');
  assert.equal(snapshot.request.threads, 64);
  assert.ok(snapshot.request.fileName.length > 0);
  assert.ok(snapshot.jobId);
  assert.equal(snapshot.logs.length, 2);
  assert.match(snapshot.logs[0], /下载地址：/);
  assert.match(snapshot.logs[1], /保存文件名：/);

  assert.equal(state.createdDocuments.length, 1);
  assert.equal(state.createdDocuments[0].url, 'chrome-extension://job-test/offscreen.html');
  assert.deepEqual(state.createdDocuments[0].reasons, ['BLOBS']);

  const startCall = state.offscreenCalls.find((call) => call.type === 'pcl-offscreen:start');
  assert.ok(startCall);
  assert.equal(startCall.job.jobId, snapshot.jobId);
  assert.equal(startCall.job.threads, 64);
  assert.equal(startCall.job.url, snapshot.request.url);

  assert.deepEqual(state.session[JOB_STATE_KEY], snapshot);
  const lastBroadcast = state.broadcasts.at(-1);
  assert.equal(lastBroadcast.target, POPUP_TARGET);
  assert.equal(lastBroadcast.type, 'pcl:state-changed');
  assert.equal(lastBroadcast.state.jobId, snapshot.jobId);

  const duplicate = await send(service, 'pcl:start', {
    request: { url: 'https://example.com/other.bin' },
  });
  assert.equal(duplicate.ok, false);
  assert.match(duplicate.error, /已有下载任务/);
});

await test('接收进度与日志，更新阶段与百分比；忽略旧 jobId', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  const started = await startJob(service);
  const jobId = started.jobId;

  await send(service, 'pcl-offscreen:log', { jobId, message: '探测成功：支持 Range' });
  assert.match(service.publicState().logs.at(-1), /探测成功：支持 Range/);

  await send(service, 'pcl-offscreen:progress', {
    jobId,
    progress: {
      phase: 'adaptive',
      downloaded: 50,
      total: 100,
      speed: 1024,
      active: 3,
      segmentCount: 8,
      expandedSegmentCount: 10,
    },
  });
  let snapshot = service.publicState();
  assert.equal(snapshot.percent, 50);
  assert.equal(snapshot.phase, '分段下载中 · 3 个连接');
  assert.equal(snapshot.progress.expandedSegmentCount, 10);

  await send(service, 'pcl-offscreen:progress', {
    jobId: 'stale-job',
    progress: { phase: 'adaptive', downloaded: 99, total: 100, active: 9 },
  });
  assert.equal(service.publicState().percent, 50);

  await send(service, 'pcl-offscreen:progress', {
    jobId,
    progress: { phase: 'adaptive', downloaded: 100, total: 100, done: true, segmentCount: 8 },
  });
  snapshot = service.publicState();
  assert.equal(snapshot.percent, 100);
  assert.equal(snapshot.phase, '正在保存文件…');
  assert.equal(snapshot.status, 'running');

  for (let index = 0; index < MAX_LOG_LINES + 30; index += 1) {
    await send(service, 'pcl-offscreen:log', { jobId, message: `line-${index}` });
  }
  assert.equal(service.publicState().logs.length, MAX_LOG_LINES);
  assert.match(service.publicState().logs.at(-1), /line-229/);
  assert.equal(state.broadcasts.at(-1).type, 'pcl:state-changed');
});

await test('ready → chrome.downloads.download → complete 清理并完成', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  const started = await startJob(service, { fileName: '已命名.bin', threads: 6 });
  const jobId = started.jobId;

  const ready = await send(service, 'pcl-offscreen:ready', {
    jobId,
    blobUrl: 'blob:chrome-extension://job-test/abc',
    size: 100,
    totalSize: 100,
    mode: 'adaptive',
  });
  assert.equal(ready.ok, true);
  assert.equal(ready.downloadId, 41);
  let snapshot = service.publicState();
  assert.equal(snapshot.status, 'saving');
  assert.equal(snapshot.phase, '浏览器正在保存…');
  assert.equal(snapshot.downloadId, 41);
  assert.equal(snapshot.percent, 100);
  assert.equal(state.downloadCalls.length, 1);
  assert.deepEqual(state.downloadCalls[0], {
    url: 'blob:chrome-extension://job-test/abc',
    filename: '已命名.bin',
    conflictAction: 'uniquify',
    saveAs: false,
  });

  state.searchItem = {
    id: 999,
    state: 'complete',
    filename: 'C:\\Users\\tester\\Downloads\\other.bin',
  };
  assert.equal(await service.handleDownloadChanged({ id: 999, state: { current: 'complete' } }), false);
  assert.equal(service.publicState().status, 'saving');

  state.searchItem = {
    id: 41,
    state: 'complete',
    filename: 'C:\\Users\\tester\\Downloads\\已命名 (1).bin',
  };
  const handled = await service.handleDownloadChanged({
    id: 41,
    state: { current: 'complete' },
  });
  assert.equal(handled, true);
  snapshot = service.publicState();
  assert.equal(snapshot.status, 'done');
  assert.equal(snapshot.phase, '下载完成');
  assert.equal(snapshot.phaseTone, 'ok');
  assert.equal(snapshot.percent, 100);
  assert.equal(snapshot.resultTone, 'ok');
  assert.equal(snapshot.resultMessage, '已保存到浏览器下载目录：已命名 (1).bin');
  assert.ok(snapshot.finishedAt > 0);
  const cleanup = state.offscreenCalls.find((call) => call.type === 'pcl-offscreen:cleanup');
  assert.ok(cleanup);
  assert.equal(cleanup.jobId, jobId);

  // 完成后可以开始下一次任务。
  const next = await startJob(service, { url: 'https://example.com/second.bin' });
  assert.equal(next.status, 'running');
  assert.notEqual(next.jobId, jobId);
  assert.equal(next.logs.length, 2);
});

await test('ready 后的 search 若已 complete 也能直接收尾', async () => {
  const { chromeApi, state } = createFakeChrome({ downloadId: 52 });
  const service = createDownloadJobService(chromeApi);
  await service.init();
  const started = await startJob(service, { fileName: 'quick.bin' });
  state.searchItem = {
    id: 52,
    state: 'complete',
    filename: 'C:\\Users\\tester\\Downloads\\quick.bin',
  };

  const ready = await send(service, 'pcl-offscreen:ready', {
    jobId: started.jobId,
    blobUrl: 'blob:chrome-extension://job-test/quick',
    size: 10,
    totalSize: 10,
    mode: 'sequential',
  });
  assert.equal(ready.ok, true);
  assert.equal(service.publicState().status, 'done');
  assert.equal(service.publicState().resultMessage, '已保存到浏览器下载目录：quick.bin');
  assert.ok(state.offscreenCalls.some((call) => call.type === 'pcl-offscreen:cleanup'));
});

await test('浏览器保存被中断时映射错误并清理临时文件', async () => {
  const { chromeApi, state } = createFakeChrome({ downloadId: 61 });
  const service = createDownloadJobService(chromeApi);
  await service.init();
  const started = await startJob(service);
  await send(service, 'pcl-offscreen:ready', {
    jobId: started.jobId,
    blobUrl: 'blob:chrome-extension://job-test/interrupted',
    size: 10,
    totalSize: 10,
    mode: 'sequential',
  });
  assert.equal(service.publicState().status, 'saving');

  const handled = await service.handleDownloadChanged({
    id: 61,
    state: { current: 'interrupted' },
    error: { current: 'FILE_NO_SPACE' },
  });
  assert.equal(handled, true);
  const snapshot = service.publicState();
  assert.equal(snapshot.status, 'error');
  assert.equal(snapshot.phase, '下载失败');
  assert.equal(snapshot.phaseTone, 'danger');
  assert.equal(snapshot.resultTone, 'error');
  assert.match(snapshot.resultMessage, /磁盘空间不足/);
  assert.ok(state.offscreenCalls.some((call) => call.type === 'pcl-offscreen:cleanup'));
  assert.equal(await service.handleDownloadChanged({ id: 61, state: { current: 'complete' } }), false);
});

await test('取消：发送取消、阶段变化、收到 aborted 后置为已取消', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();

  let answer = await send(service, 'pcl:cancel');
  assert.equal(answer.ok, false);
  assert.match(answer.error, /没有正在进行/);

  const started = await startJob(service);
  answer = await send(service, 'pcl:cancel');
  assert.equal(answer.ok, true);
  assert.equal(service.publicState().phase, '正在取消…');
  assert.match(service.publicState().logs.at(-1), /正在取消下载/);
  const cancelCall = state.offscreenCalls.find((call) => call.type === 'pcl-offscreen:cancel');
  assert.ok(cancelCall);
  assert.equal(cancelCall.jobId, started.jobId);

  await send(service, 'pcl-offscreen:aborted', { jobId: started.jobId });
  const snapshot = service.publicState();
  assert.equal(snapshot.status, 'canceled');
  assert.equal(snapshot.phase, '已取消');
  assert.equal(snapshot.phaseTone, 'warn');
  assert.equal(snapshot.percent, 0);
  assert.equal(snapshot.progress, null);
  assert.match(snapshot.resultMessage, /下载已取消/);
  assert.match(snapshot.logs.at(-1), /下载已取消/);
});

await test('正在交给浏览器保存时不能取消', async () => {
  const { chromeApi } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  const started = await startJob(service);
  await send(service, 'pcl-offscreen:ready', {
    jobId: started.jobId,
    blobUrl: 'blob:chrome-extension://job-test/saving',
    size: 10,
    totalSize: 10,
    mode: 'adaptive',
  });
  assert.equal(service.publicState().status, 'saving');
  const answer = await send(service, 'pcl:cancel');
  assert.equal(answer.ok, false);
  assert.match(answer.error, /无法取消/);
  assert.equal(service.publicState().status, 'saving');
});

await test('offscreen 错误进入下载失败；过期 jobId 的消息被忽略', async () => {
  const { chromeApi } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  const started = await startJob(service);
  await send(service, 'pcl-offscreen:error', { jobId: 'old', message: 'HTTP 500' });
  assert.equal(service.publicState().status, 'running');

  await send(service, 'pcl-offscreen:error', { jobId: started.jobId, message: 'HTTP 500' });
  const snapshot = service.publicState();
  assert.equal(snapshot.status, 'error');
  assert.equal(snapshot.phase, '下载失败');
  assert.equal(snapshot.resultMessage, '下载失败：HTTP 500');
  assert.match(snapshot.logs.at(-1), /下载失败：HTTP 500/);

  await send(service, 'pcl-offscreen:aborted', { jobId: started.jobId });
  assert.equal(service.publicState().status, 'error');
});

await test('Service Worker 重启后从 storage.session 恢复运行中任务', async () => {
  const first = createFakeChrome();
  const firstService = createDownloadJobService(first.chromeApi);
  await firstService.init();
  const started = await startJob(firstService);

  const second = createFakeChrome({ session: first.state.session, alive: true });
  const secondService = createDownloadJobService(second.chromeApi);
  await secondService.init();
  const snapshot = secondService.publicState();
  assert.equal(snapshot.status, 'running');
  assert.equal(snapshot.jobId, started.jobId);
  assert.equal(snapshot.request.url, started.request.url);

  await send(secondService, 'pcl-offscreen:progress', {
    jobId: started.jobId,
    progress: { phase: 'adaptive', downloaded: 30, total: 60, active: 2 },
  });
  assert.equal(secondService.publicState().percent, 50);
  assert.equal(secondService.publicState().phase, '分段下载中 · 2 个连接');
});

await test('重启后若 offscreen 已不存在，把中断状态标为失败', async () => {
  const first = createFakeChrome();
  const firstService = createDownloadJobService(first.chromeApi);
  await firstService.init();
  await startJob(firstService);

  const second = createFakeChrome({ session: first.state.session, alive: false });
  const secondService = createDownloadJobService(second.chromeApi);
  await secondService.init();
  const snapshot = secondService.publicState();
  assert.equal(snapshot.status, 'error');
  assert.equal(snapshot.phase, '下载失败');
  assert.match(snapshot.resultMessage, /后台任务已中断/);
  assert.equal(snapshot.resultTone, 'error');
});

await test('offscreen 创建失败返回错误并可再次尝试启动', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  state.createError = new Error('offscreen unavailable');
  let answer = await send(service, 'pcl:start', {
    request: { url: 'https://example.com/retry.bin' },
  });
  assert.equal(answer.ok, false);
  assert.match(answer.error, /offscreen unavailable/);
  let snapshot = service.publicState();
  assert.equal(snapshot.status, 'error');
  assert.match(snapshot.resultMessage, /offscreen unavailable/);

  state.createError = null;
  answer = await send(service, 'pcl:start', {
    request: { url: 'https://example.com/retry.bin' },
  });
  assert.equal(answer.ok, true);
  assert.equal(service.publicState().status, 'running');
  assert.ok(state.offscreenCalls.some((call) => call.type === 'pcl-offscreen:start'));
});

await test('onDeterminingFilename：只对本扩展待保存的 PCL 文件强制给文件名，不受其他扩展监听器影响', async () => {
  const { chromeApi, state } = createFakeChrome();
  const service = createDownloadJobService(chromeApi);
  await service.init();
  service.attach();
  assert.equal(state.determiningListeners.length, 1);
  await startJob(service, { fileName: '接管 文件.zip', threads: 8, originalDownloadId: 77 });

  const blobUrl = 'blob:chrome-extension://job-test-ext-id/uuid-1234';
  await send(service, 'pcl-offscreen:ready', { jobId: service.publicState().jobId, blobUrl });

  const suggestions = [];
  const handled = service.handleDeterminingFilename(
    { id: 41, url: blobUrl, finalUrl: blobUrl, byExtensionId: 'job-test-ext-id' },
    (s) => suggestions.push(s),
  );
  assert.equal(handled, false);
  assert.deepEqual(suggestions, [{ filename: '接管 文件.zip', conflictAction: 'uniquify' }]);

  const foreignSuggestions = [];
  service.handleDeterminingFilename(
    { id: 999, url: 'https://example.com/other.bin', byExtensionId: 'other-ext' },
    (s) => foreignSuggestions.push(s),
  );
  assert.deepEqual(foreignSuggestions, [], '普通下载不应被本扩展改文件名');
});

await test('originalDownloadId：仅当 PCL 保存成功后才取消原下载，PCL 失败/取消时保留原下载', async () => {
  const { chromeApi, state } = createFakeChrome({ downloadId: 41 });
  const service = createDownloadJobService(chromeApi);
  await service.init();
  await startJob(service, { fileName: 'safe.bin', originalDownloadId: 77 });
  assert.deepEqual(state.canceledIds || [], [], 'PCL 刚启动时不能取消原下载');

  const jobId = service.publicState().jobId;
  state.searchItem = { id: 41, state: 'in_progress', url: 'blob:chrome-extension://job-test-ext-id/x' };
  state.searchById = new Map([[77, { id: 77, state: 'in_progress' }]]);
  await send(service, 'pcl-offscreen:ready', { jobId, blobUrl: 'blob:chrome-extension://job-test-ext-id/x' });
  assert.deepEqual(state.canceledIds || [], [], 'PCL 仍在保存时不能取消原下载');

  state.searchById.set(41, { id: 41, state: 'complete', filename: 'C:\\Downloads\\safe.bin' });
  await service.handleDownloadChanged({ id: 41, state: { current: 'complete' } });
  assert.deepEqual(state.canceledIds, [77], 'PCL 完成后才取消原下载 #77');
  assert.equal(service.publicState().originalDownloadId, null);

  // 失败场景：原下载 #78 保留。
  state.searchById.set(78, { id: 78, state: 'in_progress' });
  await startJob(service, { fileName: 'will-fail.bin', originalDownloadId: 78 });
  await send(service, 'pcl-offscreen:error', { jobId: service.publicState().jobId, message: '网络错误' });
  assert.equal(service.publicState().status, 'error');
  assert.equal(service.publicState().originalDownloadId, null);
  assert.deepEqual(state.canceledIds, [77], 'PCL 失败不取消原下载 #78');
});

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exitCode = 1;
