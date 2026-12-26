import assert from 'node:assert/strict';
import {
  SLOW_DOWNLOAD_DEFAULTS,
  SLOW_DOWNLOAD_MODES,
  SLOW_MODE_SETTING_KEY,
  SLOW_PROMPT_SETTING_KEY,
  buildDownloaderHandoffUrl,
  createSlowDownloadTracker,
  evaluateSlowDownload,
  isEligibleBrowserDownload,
  isSlowDownloadMode,
  pickDownloadUrl,
  resolveSlowDownloadMode,
} from '../lib/slow-download-watcher.js';
import {
  SLOW_MONITOR_ALARM,
  SLOW_MONITOR_STATE_KEY,
  SLOW_NOTIFICATION_PREFIX,
  createSlowDownloadService,
} from '../lib/slow-download-service.js';

const MiB = 1024 * 1024;
const KiB = 1024;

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

function makeItem(overrides = {}) {
  return {
    id: 1,
    url: 'https://example.com/files/big.iso',
    finalUrl: '',
    filename: 'C:\\Users\\tester\\Downloads\\big.iso',
    totalBytes: 8 * MiB,
    bytesReceived: 0,
    state: 'in_progress',
    paused: false,
    ...overrides,
  };
}

function makeEvent() {
  const listeners = new Set();
  return {
    addListener(fn) {
      listeners.add(fn);
    },
    removeListener(fn) {
      listeners.delete(fn);
    },
    emit(...args) {
      for (const fn of [...listeners]) fn(...args);
    },
  };
}

function createFakeChrome({ withWindows = true } = {}) {
  let nextWindowId = 1000;
  const state = {
    local: {},
    session: {},
    items: new Map(),
    notifications: new Map(),
    windows: new Map(),
    created: [],
    cleared: [],
    canceled: [],
    tabs: [],
    windowsCreated: [],
    windowsRemoved: [],
    alarms: [],
    logs: [],
  };
  const events = {
    downloadCreated: makeEvent(),
    downloadChanged: makeEvent(),
    notificationButton: makeEvent(),
    notificationClosed: makeEvent(),
    notificationClicked: makeEvent(),
    windowRemoved: makeEvent(),
    alarm: makeEvent(),
    storageChanged: makeEvent(),
  };

  const readArea = (area) => async (key) => {
    if (typeof key === 'string') {
      return Object.prototype.hasOwnProperty.call(area, key) ? { [key]: area[key] } : {};
    }
    return { ...area };
  };

  const chromeApi = {
    runtime: { id: 'pcltest', getURL: (path) => `chrome-extension://pcltest/${path}` },
    storage: {
      local: {
        get: readArea(state.local),
        async set(values) {
          const changes = {};
          for (const [key, value] of Object.entries(values)) {
            changes[key] = { oldValue: state.local[key], newValue: value };
            state.local[key] = value;
          }
          events.storageChanged.emit(changes, 'local');
        },
      },
      session: {
        get: readArea(state.session),
        async set(values) {
          Object.assign(state.session, values);
        },
      },
      onChanged: events.storageChanged,
    },
    downloads: {
      onCreated: events.downloadCreated,
      onChanged: events.downloadChanged,
      async search(query = {}) {
        return [...state.items.values()]
          .filter((item) => query.id === undefined || item.id === query.id)
          .filter((item) => query.state === undefined || item.state === query.state)
          .map((item) => ({ ...item }));
      },
      async cancel(id) {
        state.canceled.push(id);
        const item = state.items.get(id);
        if (item) {
          item.state = 'interrupted';
          item.error = 'USER_CANCELED';
        }
      },
    },
    notifications: {
      async create(id, options) {
        state.created.push({ id, options });
        state.notifications.set(id, options);
        return id;
      },
      async clear(id) {
        state.cleared.push(id);
        state.notifications.delete(id);
        return true;
      },
      async getAll() {
        return Object.fromEntries(state.notifications.keys().map((id) => [id, true]));
      },
      onButtonClicked: events.notificationButton,
      onClosed: events.notificationClosed,
      onClicked: events.notificationClicked,
    },
    tabs: {
      async create(options) {
        state.tabs.push(options);
        return { id: state.tabs.length };
      },
    },
    alarms: {
      create(name, info) {
        state.alarms.push({ name, info });
        return Promise.resolve();
      },
      onAlarm: events.alarm,
    },
  };

  if (withWindows) {
    chromeApi.windows = {
      onRemoved: events.windowRemoved,
      async create(options) {
        const id = ++nextWindowId;
        state.windowsCreated.push({ id, options });
        state.windows.set(id, options);
        return { id };
      },
      async remove(id) {
        if (!state.windows.has(id)) throw new Error('window not found');
        state.windows.delete(id);
        state.windowsRemoved.push(id);
        events.windowRemoved.emit(id);
        return true;
      },
    };
  }

  return { state, events, chromeApi };
}

function installService(env, clock, options = {}) {
  const service = createSlowDownloadService(env.chromeApi, {
    now: () => clock.t,
    logger: {
      error(...args) {
        env.state.logs.push(args);
      },
    },
    pollIntervalMs: 0,
    ...options,
  });
  service.register();
  service.ensureAlarm();
  return service;
}

await test('慢速下载判定：大小、暂停、扩展下载与 URL 过滤', () => {
  assert.equal(SLOW_DOWNLOAD_DEFAULTS.slowBytesPerSecond, 128 * KiB);
  assert.equal(SLOW_DOWNLOAD_DEFAULTS.warmupMs, 10_000);
  assert.equal(SLOW_DOWNLOAD_DEFAULTS.windowMs, 8_000);

  assert.equal(isEligibleBrowserDownload(makeItem()), true);
  assert.equal(isEligibleBrowserDownload(makeItem({ totalBytes: 2 * MiB })), false);
  assert.equal(isEligibleBrowserDownload(makeItem({ totalBytes: -1 })), true);
  assert.equal(isEligibleBrowserDownload(makeItem({ paused: true })), false);
  assert.equal(isEligibleBrowserDownload(makeItem({ state: 'complete' })), false);
  assert.equal(isEligibleBrowserDownload(makeItem({ url: 'blob:chrome-extension://x/y' })), false);
  // 其他扩展（Xget Now / FetchV）发起的 HTTP 下载仍应监控；只跳过本扩展自己发起的下载。
  assert.equal(isEligibleBrowserDownload(makeItem({ byExtensionId: 'other-extension' })), true);
  assert.equal(
    isEligibleBrowserDownload(makeItem({ byExtensionId: 'pcltest' }), SLOW_DOWNLOAD_DEFAULTS, 'pcltest'),
    false,
  );

  assert.equal(pickDownloadUrl(makeItem({ finalUrl: 'https://cdn.example.com/final.zip' })), 'https://cdn.example.com/final.zip');
  assert.equal(pickDownloadUrl(makeItem({ url: 'ftp://example.com/a', finalUrl: '' })), '');
  assert.equal(createSlowDownloadTracker(makeItem(), 1).filename, 'big.iso');
});

await test('慢速下载判定：预热、慢速只提示一次、快速与停滞', () => {
  const t = 1000;
  let tracker = createSlowDownloadTracker(makeItem({ bytesReceived: 0 }), t);

  let result = evaluateSlowDownload(tracker, makeItem({ bytesReceived: 0 }), t + 5000);
  assert.equal(result.status, 'warming-up');
  assert.equal(result.speedBytesPerSecond, null);
  assert.equal(result.shouldPrompt, false);
  tracker = result.tracker;

  result = evaluateSlowDownload(tracker, makeItem({ bytesReceived: 100 * KiB }), t + 10_000);
  assert.equal(result.status, 'slow');
  assert.equal(result.shouldPrompt, true);
  assert.equal(result.tracker.prompted, true);
  assert.ok(result.speedBytesPerSecond < 128 * KiB);
  tracker = result.tracker;

  result = evaluateSlowDownload(tracker, makeItem({ bytesReceived: 200 * KiB }), t + 18_000);
  assert.equal(result.status, 'already-prompted');
  assert.equal(result.shouldPrompt, false);

  let fast = createSlowDownloadTracker(makeItem({ bytesReceived: 0 }), t);
  result = evaluateSlowDownload(fast, makeItem({ bytesReceived: 4 * MiB }), t + 10_000);
  assert.equal(result.status, 'fast');
  assert.equal(result.shouldPrompt, false);

  let stalled = createSlowDownloadTracker(makeItem({ bytesReceived: 0 }), t);
  result = evaluateSlowDownload(stalled, makeItem({ bytesReceived: 0 }), t + 10_000);
  assert.equal(result.status, 'slow');
  assert.equal(result.shouldPrompt, true);
  assert.equal(result.speedBytesPerSecond, 0);
});

await test('慢速下载判定：暂停不判定、恢复重新预热、未知大小需达到 1 MiB', () => {
  const t = 1000;
  let tracker = createSlowDownloadTracker(makeItem({ bytesReceived: 0 }), t);
  let result = evaluateSlowDownload(tracker, makeItem({ bytesReceived: 40 * KiB }), t + 2000);
  tracker = result.tracker;

  result = evaluateSlowDownload(tracker, makeItem({ bytesReceived: 40 * KiB, paused: true }), t + 3000);
  assert.equal(result.status, 'paused');
  assert.equal(result.shouldPrompt, false);
  tracker = result.tracker;

  result = evaluateSlowDownload(tracker, makeItem({ bytesReceived: 40 * KiB, paused: true }), t + 20_000);
  assert.equal(result.status, 'paused');
  tracker = result.tracker;

  result = evaluateSlowDownload(tracker, makeItem({ bytesReceived: 40 * KiB }), t + 21_000);
  assert.equal(result.status, 'warming-up');
  assert.equal(result.shouldPrompt, false);
  tracker = result.tracker;

  result = evaluateSlowDownload(tracker, makeItem({ bytesReceived: 50 * KiB }), t + 31_000);
  assert.equal(result.status, 'slow');
  assert.equal(result.shouldPrompt, true);

  let unknown = createSlowDownloadTracker(makeItem({ totalBytes: -1, bytesReceived: 0 }), t);
  result = evaluateSlowDownload(unknown, makeItem({ totalBytes: -1, bytesReceived: 60 * KiB }), t + 10_000);
  assert.equal(result.status, 'unknown-size');
  assert.equal(result.shouldPrompt, false);
  unknown = result.tracker;
  result = evaluateSlowDownload(unknown, makeItem({ totalBytes: -1, bytesReceived: 1100 * KiB }), t + 20_000);
  assert.equal(result.status, 'slow');
  assert.equal(result.shouldPrompt, true);

  const tooSmall = createSlowDownloadTracker(makeItem({ bytesReceived: 0 }), t);
  result = evaluateSlowDownload(tooSmall, makeItem({ totalBytes: 2 * MiB, bytesReceived: 100 * KiB }), t + 10_000);
  assert.equal(result.status, 'too-small');
  assert.equal(result.shouldPrompt, false);

  result = evaluateSlowDownload(tooSmall, makeItem({ state: 'complete', bytesReceived: 8 * MiB }), t + 20_000);
  assert.equal(result.finished, true);
});

await test('交接 URL 保留原始地址与文件名，并带有来源标记', () => {
  const value = buildDownloaderHandoffUrl('chrome-extension://abc/downloader.html#log-card', {
    url: 'https://example.com/a%20b.zip?x=1&y=2',
    filename: '中文 文件.zip',
  });
  const parsed = new URL(value);
  assert.equal(parsed.protocol, 'chrome-extension:');
  assert.equal(parsed.hostname, 'abc');
  assert.equal(parsed.pathname, '/downloader.html');
  assert.equal(parsed.searchParams.get('source'), 'slow-download');
  assert.equal(parsed.searchParams.get('url'), 'https://example.com/a%20b.zip?x=1&y=2');
  assert.equal(parsed.searchParams.get('filename'), '中文 文件.zip');
  assert.equal(parsed.hash, '');
});

await test('慢速下载服务：每次询问打开扩展弹窗一次，点「改用 PCL」安全启动并保留原下载到保存完成', async () => {
  const env = createFakeChrome();
  const clock = { t: 1_000_000 };
  const calls = [];
  const service = installService(env, clock, {
    startDownload: async (request) => {
      calls.push(request);
      return { ok: true, state: { status: 'running' } };
    },
  });
  assert.deepEqual(env.state.alarms[0], { name: SLOW_MONITOR_ALARM, info: { periodInMinutes: 0.5 } });

  const first = makeItem({ id: 1 });
  env.state.items.set(1, first);
  env.events.downloadCreated.emit({ ...first });
  await service.flush();
  assert.ok(env.state.session[SLOW_MONITOR_STATE_KEY].trackers['1']);

  clock.t += 10_000;
  first.bytesReceived = 100 * KiB;
  env.events.downloadChanged.emit({ id: 1 });
  await service.flush();

  assert.equal(env.state.windowsCreated.length, 1, '每次询问应打开弹窗');
  assert.equal(env.state.created.length, 0, '弹窗可用时不依赖系统通知');
  const winUrl = new URL(env.state.windowsCreated[0].options.url);
  assert.equal(winUrl.pathname, '/prompt.html');
  assert.equal(winUrl.searchParams.get('key'), 'pcl-slow-1');
  assert.equal(env.state.windowsCreated[0].options.type, 'popup');

  let snapshot = env.state.session[SLOW_MONITOR_STATE_KEY];
  assert.equal(snapshot.trackers['1'].prompted, true);
  assert.equal(snapshot.prompts['pcl-slow-1'].downloadId, 1);

  clock.t += 8_000;
  first.bytesReceived = 110 * KiB;
  env.events.downloadChanged.emit({ id: 1 });
  await service.flush();
  assert.equal(env.state.windowsCreated.length, 1, '持续慢速不重复弹窗');

  // PCL 正在下载时，原浏览器下载必须仍然在进行（由 download-job-service 在保存完成后取消）。
  const answer = await service.handleSlowPromptMessage({ type: 'action', action: 'use-pcl', key: 'pcl-slow-1' });
  await service.flush();
  assert.equal(answer.ok, true);
  assert.deepEqual(calls, [{ url: first.url, fileName: 'big.iso', threads: 8, originalDownloadId: 1 }]);
  assert.deepEqual(env.state.canceled, [], '慢速服务本身不提前取消原下载');
  assert.equal(env.state.windows.size, 0, '确认后询问窗口关闭');
  assert.equal(env.state.tabs.length, 1);
  assert.equal(new URL(env.state.tabs[0].url).pathname, '/downloader.html');
  snapshot = env.state.session[SLOW_MONITOR_STATE_KEY];
  assert.equal(snapshot.prompts['pcl-slow-1'], undefined);
  assert.equal(env.state.logs.length, 0);
});

await test('慢速下载服务：点「改用 PCL」启动失败时不关询问、不取消原下载，可重试成功', async () => {
  const env = createFakeChrome();
  const clock = { t: 1_500_000 };
  let shouldFail = true;
  const calls = [];
  const service = installService(env, clock, {
    startDownload: async (request) => {
      calls.push(request);
      return shouldFail ? { ok: false, error: '已有下载任务正在进行' } : { ok: true };
    },
  });
  const item = makeItem({ id: 2 });
  env.state.items.set(2, item);
  env.events.downloadCreated.emit({ ...item });
  await service.flush();
  clock.t += 10_000;
  item.bytesReceived = 80 * KiB;
  env.events.downloadChanged.emit({ id: 2 });
  await service.flush();

  const firstTry = await service.handleSlowPromptMessage({ type: 'action', action: 'use-pcl', key: 'pcl-slow-2' });
  await service.flush();
  assert.equal(firstTry.ok, false);
  assert.match(firstTry.error, /正在进行/);
  assert.equal(env.state.windows.size, 1, '失败后询问窗口保留供重试');
  assert.deepEqual(env.state.canceled, []);
  assert.equal(env.state.tabs.length, 0);
  assert.ok(env.state.session[SLOW_MONITOR_STATE_KEY].prompts['pcl-slow-2']);

  shouldFail = false;
  const secondTry = await service.handleSlowPromptMessage({ type: 'action', action: 'use-pcl', key: 'pcl-slow-2' });
  await service.flush();
  assert.equal(secondTry.ok, true);
  assert.equal(calls.length, 2);
  assert.equal(env.state.windows.size, 0);
});

await test('慢速下载服务：保持浏览器下载或手动关窗都不取消原下载，也不再重复询问', async () => {
  const env = createFakeChrome();
  const clock = { t: 2_000_000 };
  const service = installService(env, clock);
  const item = makeItem({ id: 3, filename: 'C:\\Users\\tester\\Downloads\\archive.tar.gz' });
  env.state.items.set(3, item);
  env.events.downloadCreated.emit({ ...item });
  await service.flush();

  clock.t += 10_000;
  item.bytesReceived = 80 * KiB;
  env.events.downloadChanged.emit({ id: 3 });
  await service.flush();
  assert.equal(env.state.windowsCreated.length, 1);

  await service.handleSlowPromptMessage({ type: 'action', action: 'keep-browser', key: 'pcl-slow-3' });
  await service.flush();
  const winId = env.state.windowsCreated[0].id;
  env.chromeApi.windows.remove(winId).catch(() => {});
  await service.flush();
  assert.deepEqual(env.state.canceled, []);
  assert.equal(env.state.tabs.length, 0);
  assert.equal(env.state.session[SLOW_MONITOR_STATE_KEY].prompts['pcl-slow-3'], undefined);

  clock.t += 8_000;
  item.bytesReceived = 90 * KiB;
  env.events.downloadChanged.emit({ id: 3 });
  await service.flush();
  assert.equal(env.state.windowsCreated.length, 1, '同一浏览器下载只询问一次');

  // 第二个下载由用户直接点窗口 X 关闭：onRemoved 清理 prompts，不取消下载。
  const item2 = makeItem({ id: 30 });
  env.state.items.set(30, item2);
  env.events.downloadCreated.emit({ ...item2 });
  await service.flush();
  clock.t += 10_000;
  item2.bytesReceived = 60 * KiB;
  env.events.downloadChanged.emit({ id: 30 });
  await service.flush();
  assert.equal(env.state.windowsCreated.length, 2);
  const winId2 = env.state.windowsCreated[1].id;
  await env.chromeApi.windows.remove(winId2);
  await service.flush();
  assert.equal(env.state.session[SLOW_MONITOR_STATE_KEY].prompts['pcl-slow-30'], undefined);
  assert.equal(env.state.session[SLOW_MONITOR_STATE_KEY].trackers['30'].prompted, true);
  assert.deepEqual(env.state.canceled, []);

  // 原下载完成时 tracker 被清理，无残留窗口。
  item.state = 'complete';
  item.bytesReceived = 8 * MiB;
  clock.t += 1000;
  env.events.downloadChanged.emit({ id: 3 });
  await service.flush();
  const snapshot = env.state.session[SLOW_MONITOR_STATE_KEY];
  assert.equal(snapshot.trackers['3'], undefined);
  assert.deepEqual(snapshot.prompts, {});
  assert.equal(env.state.logs.length, 0);
});

await test('慢速下载服务：永不提醒清状态、关已有弹窗，重新开启后恢复扫描', async () => {
  const env = createFakeChrome();
  const clock = { t: 3_000_000 };
  const service = installService(env, clock);

  const first = makeItem({ id: 4 });
  env.state.items.set(4, first);
  env.events.downloadCreated.emit({ ...first });
  await service.flush();
  clock.t += 10_000;
  first.bytesReceived = 70 * KiB;
  env.events.downloadChanged.emit({ id: 4 });
  await service.flush();
  assert.equal(env.state.windowsCreated.length, 1);

  await env.chromeApi.storage.local.set({ [SLOW_MODE_SETTING_KEY]: SLOW_DOWNLOAD_MODES.never });
  await service.flush();
  let snapshot = env.state.session[SLOW_MONITOR_STATE_KEY];
  assert.deepEqual(snapshot.trackers, {});
  assert.deepEqual(snapshot.prompts, {});
  assert.equal(env.state.windows.size, 0, '切到永不提醒后已有询问弹窗立即关闭');

  const second = makeItem({ id: 5 });
  env.state.items.set(5, second);
  env.events.downloadCreated.emit({ ...second });
  await service.flush();
  clock.t += 10_000;
  second.bytesReceived = 50 * KiB;
  env.events.downloadChanged.emit({ id: 5 });
  await service.flush();
  assert.equal(env.state.windowsCreated.length, 1, '永不提醒期间不弹窗');
  assert.equal(env.state.session[SLOW_MONITOR_STATE_KEY].trackers['5'], undefined);

  await env.chromeApi.storage.local.set({
    [SLOW_MODE_SETTING_KEY]: SLOW_DOWNLOAD_MODES.ask,
    [SLOW_PROMPT_SETTING_KEY]: true,
  });
  await service.flush();
  snapshot = env.state.session[SLOW_MONITOR_STATE_KEY];
  assert.ok(snapshot.trackers['5'], '切回每次询问后重新扫描进行中的下载');
  clock.t += 10_000;
  second.bytesReceived = 120 * KiB;
  env.events.downloadChanged.emit({ id: 5 });
  await service.flush();
  assert.equal(env.state.windowsCreated.length, 2);
});

await test('慢速下载服务：alarm 扫描可发现停滞下载，session 恢复跟踪，只跳过本扩展下载', async () => {
  const env = createFakeChrome();
  const clock = { t: 4_000_000 };
  const service = installService(env, clock);

  const stalled = makeItem({ id: 6 });
  env.state.items.set(6, stalled);
  env.events.downloadCreated.emit({ ...stalled });
  await service.flush();
  clock.t += 12_000;
  stalled.bytesReceived = 300 * KiB;
  env.events.alarm.emit({ name: SLOW_MONITOR_ALARM });
  await service.flush();
  assert.equal(env.state.windowsCreated.length, 1);

  stalled.state = 'complete';
  stalled.bytesReceived = 8 * MiB;
  env.events.alarm.emit({ name: SLOW_MONITOR_ALARM });
  await service.flush();
  let snapshot = env.state.session[SLOW_MONITOR_STATE_KEY];
  assert.equal(snapshot.trackers['6'], undefined);
  assert.equal(env.state.windows.size, 0, '原下载结束后未处理的询问窗口也被关闭');

  // 其他扩展发起的下载仍会被跟踪；本扩展发起的下载被跳过。
  const otherExtDownload = makeItem({ id: 61, byExtensionId: 'xget-now-id' });
  env.state.items.set(61, otherExtDownload);
  env.events.downloadCreated.emit({ ...otherExtDownload });
  await service.flush();
  snapshot = env.state.session[SLOW_MONITOR_STATE_KEY];
  assert.ok(snapshot.trackers['61'], 'Xget 等第三方扩展发起的 HTTP 下载也应被监控');

  const ownDownload = makeItem({ id: 62, byExtensionId: 'pcltest' });
  env.state.items.set(62, ownDownload);
  env.events.downloadCreated.emit({ ...ownDownload });
  await service.flush();
  snapshot = env.state.session[SLOW_MONITOR_STATE_KEY];
  assert.equal(snapshot.trackers['62'], undefined);

  const restoredEnv = createFakeChrome();
  const restoredItem = makeItem({ id: 7 });
  restoredEnv.state.items.set(7, restoredItem);
  restoredEnv.state.session[SLOW_MONITOR_STATE_KEY] = {
    trackers: { 7: createSlowDownloadTracker(makeItem({ id: 7, bytesReceived: 0 }), clock.t) },
    prompts: {},
  };
  const restoredClock = { t: clock.t + 10_000 };
  const restored = installService(restoredEnv, restoredClock);
  restoredItem.bytesReceived = 60 * KiB;
  restoredEnv.events.downloadChanged.emit({ id: 7 });
  await restored.flush();
  assert.equal(restoredEnv.state.windowsCreated.length, 1);
});

await test('三态设置解析：默认询问、旧布尔开关迁移、新 key 优先', () => {
  assert.equal(resolveSlowDownloadMode({}), 'ask');
  assert.equal(resolveSlowDownloadMode({ [SLOW_PROMPT_SETTING_KEY]: true }), 'ask');
  assert.equal(resolveSlowDownloadMode({ [SLOW_PROMPT_SETTING_KEY]: false }), 'never');
  assert.equal(resolveSlowDownloadMode({ [SLOW_MODE_SETTING_KEY]: 'auto' }), 'auto');
  assert.equal(
    resolveSlowDownloadMode({ [SLOW_MODE_SETTING_KEY]: 'never', [SLOW_PROMPT_SETTING_KEY]: true }),
    'never',
  );
  assert.equal(
    resolveSlowDownloadMode({ [SLOW_MODE_SETTING_KEY]: 'ask', [SLOW_PROMPT_SETTING_KEY]: false }),
    'ask',
  );
  assert.equal(
    resolveSlowDownloadMode({ [SLOW_MODE_SETTING_KEY]: 'unknown', [SLOW_PROMPT_SETTING_KEY]: false }),
    'never',
  );
  for (const value of Object.values(SLOW_DOWNLOAD_MODES)) assert.equal(isSlowDownloadMode(value), true);
  assert.equal(isSlowDownloadMode('unknown'), false);
});

await test('慢速下载服务：自动模式启动 PCL 后不立即取消原下载，不发询问', async () => {
  const env = createFakeChrome();
  const clock = { t: 5_000_000 };
  const calls = [];
  const service = installService(env, clock, {
    startDownload: async (request) => {
      calls.push(request);
      return { ok: true, state: { status: 'running' } };
    },
  });
  env.state.local[SLOW_MODE_SETTING_KEY] = SLOW_DOWNLOAD_MODES.auto;

  const item = makeItem({ id: 20 });
  env.state.items.set(20, item);
  env.events.downloadCreated.emit({ ...item });
  await service.flush();
  clock.t += 10_000;
  item.bytesReceived = 100 * KiB;
  env.events.downloadChanged.emit({ id: 20 });
  await service.flush();

  assert.deepEqual(calls, [{ url: item.url, fileName: 'big.iso', threads: 8, originalDownloadId: 20 }]);
  assert.deepEqual(env.state.canceled, [], '原下载由任务服务在 PCL 保存完成后再取消');
  assert.equal(env.state.created.length, 0, '自动模式不创建询问');
  assert.equal(env.state.windowsCreated.length, 0);
  assert.equal(env.state.tabs.length, 0);
});

await test('慢速下载服务：自动模式 PCL 忙时不取消原下载，冷却后可再次尝试', async () => {
  const env = createFakeChrome();
  const clock = { t: 6_000_000 };
  let calls = 0;
  const service = installService(env, clock, {
    startDownload: async () => {
      calls += 1;
      return calls === 1
        ? { ok: false, error: '已有下载任务正在进行，请等待完成或先取消。' }
        : { ok: true };
    },
  });
  env.state.local[SLOW_MODE_SETTING_KEY] = SLOW_DOWNLOAD_MODES.auto;

  const item = makeItem({ id: 21 });
  env.state.items.set(21, item);
  env.events.downloadCreated.emit({ ...item });
  await service.flush();
  clock.t += 10_000;
  item.bytesReceived = 90 * KiB;
  env.events.downloadChanged.emit({ id: 21 });
  await service.flush();

  assert.equal(calls, 1);
  assert.deepEqual(env.state.canceled, []);
  assert.equal(env.state.items.get(21).state, 'in_progress');
  assert.equal(env.state.session[SLOW_MONITOR_STATE_KEY].trackers['21'].prompted, false);

  clock.t += 5_000;
  item.bytesReceived = 130 * KiB;
  env.events.downloadChanged.emit({ id: 21 });
  await service.flush();
  assert.equal(calls, 1, '冷却期内不频繁重试');

  clock.t += 26_000;
  item.bytesReceived = 170 * KiB;
  env.events.downloadChanged.emit({ id: 21 });
  await service.flush();
  assert.equal(calls, 2, '冷却结束后自动重试接管');
});

await test('慢速下载服务：询问中切到自动会关闭询问弹窗，并把当前慢速下载交给 PCL', async () => {
  const env = createFakeChrome();
  const clock = { t: 7_000_000 };
  const calls = [];
  const service = installService(env, clock, {
    startDownload: async (request) => {
      calls.push(request);
      return { ok: true };
    },
  });

  const item = makeItem({ id: 22 });
  env.state.items.set(22, item);
  env.events.downloadCreated.emit({ ...item });
  await service.flush();
  clock.t += 10_000;
  item.bytesReceived = 100 * KiB;
  env.events.downloadChanged.emit({ id: 22 });
  await service.flush();
  assert.equal(env.state.windowsCreated.length, 1);
  assert.equal(calls.length, 0);

  await env.chromeApi.storage.local.set({
    [SLOW_MODE_SETTING_KEY]: SLOW_DOWNLOAD_MODES.auto,
    [SLOW_PROMPT_SETTING_KEY]: true,
  });
  await service.flush();

  assert.equal(calls.length, 1);
  assert.equal(calls[0].fileName, 'big.iso');
  assert.equal(calls[0].originalDownloadId, 22);
  assert.equal(env.state.windows.size, 0, '切到自动后旧的询问弹窗关闭');
  assert.equal(env.state.windowsCreated.length, 1);
});

await test('慢速下载服务：没有 onChanged 进度事件时，内部 1 秒轮询仍能在约 10 秒触发自动接管', async () => {
  const env = createFakeChrome();
  const clock = { t: 9_000_000 };
  const calls = [];
  const service = installService(env, clock, {
    pollIntervalMs: 15,
    startDownload: async (request) => {
      calls.push(request);
      return { ok: true };
    },
  });
  env.state.local[SLOW_MODE_SETTING_KEY] = SLOW_DOWNLOAD_MODES.auto;

  const item = makeItem({ id: 50 });
  env.state.items.set(50, item);
  // 只发 onCreated（真实 Edge 对普通下载只会零星发 onChanged），之后不再发任何下载事件和 alarm。
  env.events.downloadCreated.emit({ ...item });
  await service.flush();
  assert.equal(calls.length, 0);

  // 时间推进到预热期刚结束，此时仍未触发；轮询（每 15ms 真实时间）读取到新字节数后应触发。
  clock.t += 10_000;
  item.bytesReceived = 100 * KiB;
  for (let i = 0; i < 20 && calls.length === 0; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 25));
    await service.flush();
  }
  assert.equal(calls.length, 1, '仅靠轮询也应在约 10 秒触发自动接管');
  assert.equal(calls[0].originalDownloadId, 50);
  assert.equal(env.state.session[SLOW_MONITOR_STATE_KEY].trackers['50'].prompted, true);
});

await test('慢速下载服务：系统通知兜底（无 windows API）也能安全交接', async () => {
  const env = createFakeChrome({ withWindows: false });
  const clock = { t: 8_000_000 };
  const calls = [];
  const service = installService(env, clock, {
    startDownload: async (request) => {
      calls.push(request);
      return { ok: true };
    },
  });
  const item = makeItem({ id: 40 });
  env.state.items.set(40, item);
  env.events.downloadCreated.emit({ ...item });
  await service.flush();
  clock.t += 10_000;
  item.bytesReceived = 80 * KiB;
  env.events.downloadChanged.emit({ id: 40 });
  await service.flush();
  assert.equal(env.state.created.length, 1);
  assert.equal(env.state.notifications.has('pcl-slow-40'), true);

  env.events.notificationButton.emit('pcl-slow-40', 0);
  await service.flush();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].originalDownloadId, 40);
  assert.deepEqual(env.state.canceled, [], '兜底通知也不再提前取消原下载');
  assert.equal(env.state.notifications.size, 0);
});


console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exitCode = 1;
