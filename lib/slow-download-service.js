import { formatBytes } from './downloader-core.js';
import {
  SLOW_DOWNLOAD_DEFAULTS,
  SLOW_DOWNLOAD_MODE_DEFAULT,
  SLOW_DOWNLOAD_MODES,
  SLOW_MODE_SETTING_KEY,
  SLOW_PROMPT_SETTING_KEY,
  createSlowDownloadTracker,
  evaluateSlowDownload,
  isEligibleBrowserDownload,
  resolveSlowDownloadMode,
} from './slow-download-watcher.js';

export const SLOW_MONITOR_STATE_KEY = 'pcl-downloader-ext.slow-download-state';
export const SLOW_MONITOR_ALARM = 'pcl-slow-download-scan';
export const SLOW_NOTIFICATION_PREFIX = 'pcl-slow-';
export const SLOW_PROMPT_TARGET = 'pcl-slow-prompt';

const AUTO_RETRY_COOLDOWN_MS = 30_000;
const PROMPT_WINDOW_WIDTH = 460;
const PROMPT_WINDOW_HEIGHT = 330;

function readableError(error) {
  return error instanceof Error ? error.message : String(error ?? '未知错误');
}

/**
 * 慢速下载监察器：把 Chrome 的 downloads / windows / notifications / storage / alarms
 * 事件串成一条 Promise 队列，避免 onChanged 与定时扫描互相覆盖。
 *
 * 注意：Windows 上 Edge 的「横幅通知」可能被系统关闭（ShowBanner=0），此时 chrome.notifications
 * 只进通知中心、屏幕上看不到。因此「每次询问」默认打开一个扩展自身的弹出小窗（prompt.html），
 * 系统通知仅作为 windows API 不可用时的兜底。
 */
export function createSlowDownloadService(
  chromeApi,
  {
    now = () => Date.now(),
    logger = console,
    settings = SLOW_DOWNLOAD_DEFAULTS,
    startDownload = null,
    autoThreads = 8,
    pollIntervalMs = 1000,
  } = {},
) {
  const thresholds = { ...SLOW_DOWNLOAD_DEFAULTS, ...(settings ?? {}) };
  const sessionArea = chromeApi.storage.session || chromeApi.storage.local;

  let state = { trackers: {}, prompts: {} };
  let loaded = false;
  let queue = Promise.resolve();
  let pollTimer = null;

  function hasActiveTrackers() {
    return Object.keys(state.trackers).length > 0;
  }

  function stopPolling() {
    if (pollTimer !== null) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  /**
   * Chromium / Edge 的 downloads.onChanged 不会随 bytesReceived 进度持续触发，
   * 只靠 30 秒的 alarm 会让「10 秒预热」实际拖到 10–60 秒。
   * 有活动追踪任务时每 1 秒主动 search 一次，既及时判断，也顺带保持 MV3 worker 活跃。
   */
  function ensurePolling() {
    if (pollIntervalMs <= 0 || pollTimer !== null) return;
    const timer = setTimeout(() => {
      pollTimer = null;
      enqueue(scanActiveDownloads).catch(reportError);
    }, pollIntervalMs);
    if (typeof timer?.unref === 'function') timer.unref();
    pollTimer = timer;
  }

  function reportError(error) {
    try {
      logger?.error?.('[PCL 多线程下载器] 慢速下载监控出错：', error);
    } catch {
      // 日志本身不应让事件队列失败。
    }
  }

  async function loadState() {
    if (loaded) return;
    loaded = true;
    try {
      const stored = await sessionArea.get(SLOW_MONITOR_STATE_KEY);
      const value = stored?.[SLOW_MONITOR_STATE_KEY];
      if (value && typeof value === 'object') {
        state = {
          trackers: value.trackers && typeof value.trackers === 'object' ? value.trackers : {},
          prompts: value.prompts && typeof value.prompts === 'object' ? value.prompts : {},
        };
      }
    } catch (error) {
      reportError(error);
    }
  }

  async function persistState() {
    try {
      await sessionArea.set({ [SLOW_MONITOR_STATE_KEY]: state });
    } catch (error) {
      reportError(error);
    }
  }

  async function getMode() {
    let mode = SLOW_DOWNLOAD_MODE_DEFAULT;
    try {
      const stored = await chromeApi.storage.local.get([
        SLOW_MODE_SETTING_KEY,
        SLOW_PROMPT_SETTING_KEY,
      ]);
      mode = resolveSlowDownloadMode(stored);
    } catch (error) {
      reportError(error);
    }
    return mode;
  }

  function notificationIdFor(downloadId) {
    return `${SLOW_NOTIFICATION_PREFIX}${downloadId}`;
  }

  function promptPageUrl(promptKey) {
    return `${chromeApi.runtime.getURL('prompt.html')}?key=${encodeURIComponent(promptKey)}`;
  }

  async function closeWindow(windowId) {
    if (!Number.isFinite(windowId) || typeof chromeApi.windows?.remove !== 'function') return;
    try {
      await chromeApi.windows.remove(windowId);
    } catch {
      // 窗口可能已被用户手动关闭。
    }
  }

  async function clearNotification(notificationId) {
    try {
      await chromeApi.notifications?.clear?.(notificationId);
    } catch {
      // 通知可能不存在。
    }
  }

  async function clearAllPromptArtifacts(oldPrompts = {}) {
    for (const [key, entry] of Object.entries(oldPrompts)) {
      await closeWindow(entry?.windowId);
      await clearNotification(key);
    }
    if (typeof chromeApi.notifications?.getAll === 'function') {
      try {
        const all = await chromeApi.notifications.getAll();
        for (const id of Object.keys(all || {})) {
          if (id.startsWith(SLOW_NOTIFICATION_PREFIX)) await clearNotification(id);
        }
      } catch {
        // 兜底清理失败不影响设置切换。
      }
    }
  }

  async function removeTracker(downloadId, { clearPrompt = true } = {}) {
    const notificationId = notificationIdFor(downloadId);
    const promptEntry = state.prompts[notificationId] || null;
    let changed = false;
    if (state.trackers[downloadId]) {
      delete state.trackers[downloadId];
      changed = true;
    }
    if (state.prompts[notificationId]) {
      delete state.prompts[notificationId];
      changed = true;
    }
    if (changed) await persistState();
    if (!hasActiveTrackers()) stopPolling();
    if (clearPrompt) {
      if (promptEntry?.windowId) await closeWindow(promptEntry.windowId);
      await clearNotification(notificationId);
    }
  }

  async function showSlowPrompt(tracker, speedBytesPerSecond) {
    const promptKey = notificationIdFor(tracker.id);
    const entry = {
      downloadId: tracker.id,
      url: tracker.url,
      filename: tracker.filename,
      speedBytesPerSecond,
      createdAt: now(),
      windowId: null,
    };
    state.prompts[promptKey] = entry;
    await persistState();

    if (typeof chromeApi.windows?.create === 'function') {
      try {
        const win = await chromeApi.windows.create({
          url: promptPageUrl(promptKey),
          type: 'popup',
          width: PROMPT_WINDOW_WIDTH,
          height: PROMPT_WINDOW_HEIGHT,
          focused: true,
        });
        if (win && Number.isFinite(win.id)) {
          // 若创建窗口期间下载已完成并清理了询问，把刚开出来的窗口也关掉。
          if (!state.prompts[promptKey]) {
            await closeWindow(win.id);
            return;
          }
          state.prompts[promptKey].windowId = win.id;
          await persistState();
          return;
        }
      } catch (error) {
        reportError(error);
      }
    }

    // 兜底：系统通知（仅在窗口创建不可用时使用）。
    const fullName = tracker.filename || '未知文件';
    const shortName = fullName.length > 60 ? `${fullName.slice(0, 57)}…` : fullName;
    const speedText = `${formatBytes(Math.max(0, Math.round(speedBytesPerSecond)))}/s`;
    const message = `「${shortName}」当前约 ${speedText}。要改用 PCL 多线程下载器吗？PCL 保存成功后才会取消原下载。`;
    try {
      await chromeApi.notifications.create(promptKey, {
        type: 'basic',
        iconUrl: chromeApi.runtime.getURL('icons/icon128.png'),
        title: '检测到浏览器下载速度过慢',
        message,
        contextMessage: 'PCL 多线程下载器',
        priority: 2,
        requireInteraction: true,
        buttons: [{ title: '改用 PCL 下载' }, { title: '保持浏览器下载' }],
      });
    } catch (error) {
      reportError(error);
    }
  }

  async function startPclDownload(request) {
    if (typeof startDownload !== 'function') {
      return { ok: false, error: '未配置 PCL 接管下载函数。' };
    }
    try {
      const answer = await startDownload(request);
      if (answer?.ok) return { ok: true };
      return { ok: false, error: answer?.error || '启动 PCL 下载失败。' };
    } catch (error) {
      reportError(error);
      return { ok: false, error: readableError(error) };
    }
  }

  /**
   * 自动接管：只负责把 PCL 任务启动起来；原浏览器下载不在这里取消，
   * 而是由任务状态机在 PCL 文件真正交给浏览器保存完成后再取消（originalDownloadId）。
   */
  async function autoTakeOverSlowDownload(tracker) {
    const result = await startPclDownload({
      url: tracker.url,
      fileName: tracker.filename,
      threads: autoThreads,
      originalDownloadId: tracker.id,
    });
    if (!result.ok) {
      try {
        logger?.warn?.('[PCL 多线程下载器] 无法自动接管慢速下载：', result.error);
      } catch {
        // 忽略日志异常。
      }
      return false;
    }
    return true;
  }

  async function processItem(item, mode = SLOW_DOWNLOAD_MODES.ask) {
    const at = now();
    const tracker = state.trackers[item.id];
    if (!tracker) {
      if (!isEligibleBrowserDownload(item, thresholds, chromeApi.runtime?.id || '')) return;
      state.trackers[item.id] = createSlowDownloadTracker(item, at, thresholds);
      await persistState();
      ensurePolling();
      return;
    }

    if (tracker.retryAfter && at < tracker.retryAfter) return;

    const result = evaluateSlowDownload(tracker, item, at, thresholds);
    if (result.finished) {
      await removeTracker(item.id);
      return;
    }
    state.trackers[item.id] = result.tracker;
    if (result.shouldPrompt) {
      if (mode === SLOW_DOWNLOAD_MODES.auto) {
        const ok = await autoTakeOverSlowDownload(result.tracker);
        if (!ok) {
          // PCL 正忙或启动失败：不取消原下载，允许冷却后再尝试，而不是永久沉默。
          state.trackers[item.id].prompted = false;
          state.trackers[item.id].retryAfter = now() + AUTO_RETRY_COOLDOWN_MS;
        } else {
          state.trackers[item.id].retryAfter = 0;
        }
      } else {
        await showSlowPrompt(result.tracker, result.speedBytesPerSecond);
      }
    }
    await persistState();
  }

  async function handleDownloadActivity(downloadId) {
    await loadState();
    const mode = await getMode();
    if (mode === SLOW_DOWNLOAD_MODES.never) return;
    let item;
    try {
      const matches = await chromeApi.downloads.search({ id: downloadId });
      item = Array.isArray(matches) ? matches[0] : null;
    } catch (error) {
      reportError(error);
      return;
    }
    if (!item) {
      await removeTracker(downloadId);
      return;
    }
    await processItem(item, mode);
    if (hasActiveTrackers()) ensurePolling();
  }

  async function scanActiveDownloads() {
    await loadState();
    const mode = await getMode();
    if (mode === SLOW_DOWNLOAD_MODES.never) {
      stopPolling();
      return;
    }
    let active;
    try {
      active = await chromeApi.downloads.search({ state: 'in_progress' });
    } catch (error) {
      reportError(error);
      if (hasActiveTrackers()) ensurePolling();
      return;
    }
    if (!Array.isArray(active)) active = [];
    const activeIds = new Set(active.map((item) => item.id));
    for (const item of active) await processItem(item, mode);
    for (const id of Object.keys(state.trackers)) {
      if (!activeIds.has(Number(id))) await removeTracker(Number(id));
    }
    if (hasActiveTrackers()) ensurePolling();
    else stopPolling();
  }

  async function handleSettingChange() {
    await loadState();
    const mode = await getMode();
    if (mode === SLOW_DOWNLOAD_MODES.never) {
      const oldPrompts = state.prompts;
      stopPolling();
      state = { trackers: {}, prompts: {} };
      await persistState();
      await clearAllPromptArtifacts(oldPrompts);
      return;
    }
    // 慢速设置发生变化时，关闭旧模式遗留的询问，重置已提示/冷却标记，让新模式立即作用于进行中的下载。
    const oldPrompts = state.prompts;
    state.prompts = {};
    for (const tracker of Object.values(state.trackers)) {
      tracker.prompted = false;
      tracker.retryAfter = 0;
    }
    await persistState();
    await clearAllPromptArtifacts(oldPrompts);
    await scanActiveDownloads();
  }

  async function handleNotificationClicked(notificationId) {
    await loadState();
    await dismissPrompt(notificationId);
  }

  async function dismissPrompt(promptKey) {
    await loadState();
    const entry = state.prompts[promptKey];
    if (!entry) {
      await clearNotification(promptKey);
      return false;
    }
    delete state.prompts[promptKey];
    await persistState();
    if (entry.windowId) await closeWindow(entry.windowId);
    await clearNotification(promptKey);
    return true;
  }

  async function usePclForPrompt(promptKey) {
    await loadState();
    const prompt = state.prompts[promptKey];
    if (!prompt) return { ok: false, error: '这条询问已经失效（原下载可能已结束）。' };

    const started = await startPclDownload({
      url: prompt.url,
      fileName: prompt.filename,
      threads: autoThreads,
      originalDownloadId: prompt.downloadId,
    });
    if (!started.ok) {
      // 启动失败时保留询问窗口、保留原浏览器下载，让用户可以稍后重试。
      return { ok: false, error: started.error };
    }

    await dismissPrompt(promptKey);
    try {
      await chromeApi.tabs.create({
        url: chromeApi.runtime.getURL('downloader.html'),
        active: true,
      });
    } catch (error) {
      reportError(error);
    }
    return { ok: true };
  }

  async function handleSlowPromptMessage(message) {
    if (message.type === 'get') {
      await loadState();
      return { ok: true, prompt: state.prompts[message.key] || null };
    }
    if (message.type === 'action') {
      if (message.action === 'use-pcl') return usePclForPrompt(message.key);
      if (message.action === 'keep-browser') {
        // 窗口由 prompt.js 自己关闭，避免响应未返回渲染进程就被销毁。
        await loadState();
        if (state.prompts[message.key]) {
          delete state.prompts[message.key];
          await persistState();
        }
        await clearNotification(message.key);
        return { ok: true };
      }
    }
    return { ok: false, error: '未知的询问操作。' };
  }

  async function handleNotificationButton(notificationId, buttonIndex) {
    await loadState();
    const prompt = state.prompts[notificationId];
    if (!prompt) {
      await clearNotification(notificationId);
      return;
    }
    if (buttonIndex !== 0) {
      await dismissPrompt(notificationId);
      return;
    }
    // 兜底通知的「改用 PCL」与弹窗按钮一致：PCL 启动成功，原下载留待 PCL 保存完成后取消。
    await usePclForPrompt(notificationId);
  }

  async function handleWindowRemoved(windowId) {
    await loadState();
    const found = Object.entries(state.prompts).find(([, entry]) => entry?.windowId === windowId);
    if (!found) return;
    const [key] = found;
    delete state.prompts[key];
    await persistState();
    await clearNotification(key);
  }

  function enqueue(task) {
    const run = queue.then(task, task);
    queue = run.catch(reportError);
    return run;
  }

  function dispatch(task) {
    enqueue(task).catch(reportError);
  }

  function register() {
    chromeApi.downloads.onCreated.addListener((item) => {
      if (item && Number.isFinite(item.id)) dispatch(() => handleDownloadActivity(item.id));
    });
    chromeApi.downloads.onChanged.addListener((delta) => {
      if (delta && Number.isFinite(delta.id)) dispatch(() => handleDownloadActivity(delta.id));
    });
    chromeApi.alarms.onAlarm.addListener((alarm) => {
      if (alarm?.name === SLOW_MONITOR_ALARM) dispatch(scanActiveDownloads);
    });
    chromeApi.notifications?.onButtonClicked?.addListener((notificationId, buttonIndex) => {
      dispatch(() => handleNotificationButton(notificationId, buttonIndex));
    });
    chromeApi.notifications?.onClosed?.addListener((notificationId) => {
      if (typeof notificationId === 'string' && notificationId.startsWith(SLOW_NOTIFICATION_PREFIX)) {
        dispatch(async () => {
          await loadState();
          if (!state.prompts[notificationId]) return;
          delete state.prompts[notificationId];
          await persistState();
        });
      }
    });
    chromeApi.notifications?.onClicked?.addListener((notificationId) => {
      dispatch(() => handleNotificationClicked(notificationId));
    });
    chromeApi.windows?.onRemoved?.addListener((windowId) => {
      dispatch(() => handleWindowRemoved(windowId));
    });
    chromeApi.runtime?.onMessage?.addListener((message, _sender, sendResponse) => {
      if (!message || message.target !== SLOW_PROMPT_TARGET) return false;
      handleSlowPromptMessage(message).then(
        (result) => sendResponse(result),
        (error) => sendResponse({ ok: false, error: readableError(error) }),
      );
      return true;
    });
    chromeApi.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== 'local') return;
      if (!changes?.[SLOW_MODE_SETTING_KEY] && !changes?.[SLOW_PROMPT_SETTING_KEY]) return;
      dispatch(handleSettingChange);
    });
  }

  function ensureAlarm() {
    try {
      const result = chromeApi.alarms.create(SLOW_MONITOR_ALARM, { periodInMinutes: 0.5 });
      if (result && typeof result.catch === 'function') result.catch(reportError);
    } catch (error) {
      reportError(error);
    }
  }

  function scanNow() {
    dispatch(scanActiveDownloads);
  }

  function flush() {
    return queue;
  }

  return { register, ensureAlarm, scanNow, flush, handleSlowPromptMessage };
}
