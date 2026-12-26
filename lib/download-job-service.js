import { EngineConfig, filenameFromUrl, sanitizeFilename } from './downloader-core.js';
import {
  SECURITY_ADVANCED_KEY,
  SECURITY_HELPER_URL_DEFAULT,
  SECURITY_HELPER_URL_KEY,
  SECURITY_MODE_DEFAULT,
  SECURITY_MODE_SETTING_KEY,
  SECURITY_MODES,
  decideScanAction,
  isSecurityMode,
  normalizeAdvancedSecurityConfig,
  normalizeHelperEndpoint,
  startLocalHelper,
} from './security-scan.js';

export const JOB_STATE_KEY = 'pclDownloaderJob.v1';
export const SCAN_PROMPT_TARGET = 'pcl-scan-prompt';
export const BACKGROUND_TARGET = 'pcl-background';
export const OFFSCREEN_TARGET = 'pcl-offscreen';
export const POPUP_TARGET = 'pcl-popup';
export const MAX_LOG_LINES = 200;
const SCAN_PROMPT_WIDTH = 520;
const SCAN_PROMPT_HEIGHT = 460;

const BUSY_STATUSES = new Set(['running', 'saving']);

export function createInitialState() {
  return {
    status: 'idle',
    jobId: null,
    request: null,
    phase: '等待开始',
    phaseTone: 'idle',
    percent: 0,
    progress: null,
    resultMessage: '',
    resultTone: '',
    logs: [],
    security: null,
    downloadId: null,
    originalDownloadId: null,
    startedAt: 0,
    finishedAt: 0,
  };
}

function errorMessage(error) {
  if (error instanceof Error) return error.message;
  return String(error ?? '未知错误');
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function clampThreads(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return 8;
  return Math.max(1, Math.min(EngineConfig.maxThreads, Math.round(number)));
}

function clockText(date = new Date()) {
  try {
    return date.toLocaleTimeString('zh-CN', { hour12: false });
  } catch {
    return date.toTimeString().slice(0, 8);
  }
}

function basename(path) {
  if (typeof path !== 'string') return '';
  return path.split(/[\\/]/).filter(Boolean).pop() || '';
}

function normalizeStoredState(raw) {
  const initial = createInitialState();
  if (!raw || typeof raw !== 'object') return initial;
  const merged = { ...initial, ...raw };
  if (!Array.isArray(merged.logs)) merged.logs = [];
  if (typeof merged.percent !== 'number' || !Number.isFinite(merged.percent)) merged.percent = 0;
  return merged;
}

/**
 * 下载任务的后台状态机与消息接线。
 *
 * 真正的分片下载与 OPFS 写入由 offscreen 文档执行；本服务负责：
 * - 校验请求、保存可恢复的界面状态；
 * - 接收 offscreen 的日志/进度/结果并转发给 popup；
 * - 把已合并的 blob 交给 chrome.downloads 保存，并跟踪完成状态。
 */
export function createDownloadJobService(chromeApi) {
  let state = createInitialState();
  let creatingOffscreen = null;
  let pendingCleanup = Promise.resolve();
  let initialized = false;
  let attached = false;
  // 其他扩展只要注册了 onDeterminingFilename，浏览器就会忽略 downloads.download 的 filename 参数。
  // 因此这里必须自己监听该事件，按 blob URL / downloadId 强制给出保存文件名。
  const pendingSaveNames = new Map();
  // 等待用户在 scan-prompt 窗口里决定的扫描结果。
  let pendingScan = null;

  const sessionStorage = chromeApi.storage?.session || chromeApi.storage?.local;

  function publicState() {
    return clone(state);
  }

  async function publish() {
    const snapshot = publicState();
    try {
      if (sessionStorage) await sessionStorage.set({ [JOB_STATE_KEY]: snapshot });
    } catch {
      // 状态持久化失败不应打断正在进行的下载。
    }
    try {
      const pending = chromeApi.runtime.sendMessage({
        target: POPUP_TARGET,
        type: 'pcl:state-changed',
        state: snapshot,
      });
      if (pending && typeof pending.catch === 'function') pending.catch(() => {});
    } catch {
      // popup 关闭时没有接收方，这是正常情况。
    }
    return snapshot;
  }

  function appendLog(message) {
    const line = `[${clockText()}] ${message}`;
    state.logs = state.logs.slice(-(MAX_LOG_LINES - 1));
    state.logs.push(line);
  }

  function isCurrentJob(message) {
    return Boolean(message && state.jobId && message.jobId === state.jobId);
  }

  function requestOffscreenCleanup(jobId) {
    pendingCleanup = Promise.resolve()
      .then(() =>
        sendToOffscreen({
          type: 'pcl-offscreen:cleanup',
          jobId,
        }),
      )
      .catch(() => {});
    return pendingCleanup;
  }

  function closeWindow(windowId) {
    if (!Number.isFinite(windowId)) return;
    try {
      const result = chromeApi.windows?.remove?.(windowId);
      if (result && typeof result.catch === 'function') result.catch(() => {});
    } catch {
      // 窗口可能已关闭。
    }
  }

  function clearPendingScan({ closePrompt = true } = {}) {
    if (!pendingScan) return;
    const windowId = pendingScan.windowId;
    pendingScan = null;
    if (closePrompt) closeWindow(windowId);
  }

  function scanPromptPayload(scan) {
    return {
      fileName: scan?.fileName || state.request?.fileName || 'download.bin',
      size: Number(scan?.size) || 0,
      verdict: scan?.verdict || 'suspicious',
      summary: scan?.summary || '',
      threats: Array.isArray(scan?.threats)
        ? scan.threats.map((item) => ({
            severity: item.severity,
            engine: item.engine,
            title: item.title,
            detail: item.detail || '',
          }))
        : [],
    };
  }

  async function openScanPrompt(jobId, scan) {
    if (typeof chromeApi.windows?.create !== 'function') return false;
    pendingScan = { jobId, scan, windowId: null };
    try {
      const win = await chromeApi.windows.create({
        url: `${chromeApi.runtime.getURL('scan-prompt.html')}?key=${encodeURIComponent(jobId)}`,
        type: 'popup',
        width: SCAN_PROMPT_WIDTH,
        height: SCAN_PROMPT_HEIGHT,
        focused: true,
      });
      if (!win || !Number.isFinite(win.id)) {
        pendingScan = null;
        return false;
      }
      // 创建窗口期间任务可能已被取消并清理。
      if (pendingScan?.jobId === jobId) pendingScan.windowId = win.id;
      else closeWindow(win.id);
      return Boolean(pendingScan);
    } catch {
      pendingScan = null;
      return false;
    }
  }

  async function ensureOffscreen() {
    const url = chromeApi.runtime.getURL('offscreen.html');

    if (typeof chromeApi.runtime.getContexts === 'function') {
      try {
        const contexts = await chromeApi.runtime.getContexts({
          contextTypes: ['OFFSCREEN_DOCUMENT'],
          documentUrls: [url],
        });
        if (contexts && contexts.length > 0) return;
      } catch {
        // 旧版 Chromium 可能还没有 getContexts，改用 createDocument 的错误判断。
      }
    }

    if (!creatingOffscreen) {
      creatingOffscreen = (async () => {
        try {
          await chromeApi.offscreen.createDocument({
            url,
            reasons: ['BLOBS'],
            justification: '在后台执行多线程分段下载、通过 OPFS 合并大文件，再将结果交给浏览器保存。',
          });
        } catch (error) {
          const text = errorMessage(error);
          if (!/single offscreen|only a single|already exists|already been created/i.test(text)) {
            throw error;
          }
        }

        // createDocument 返回时脚本不一定已注册 onMessage，用 ping 等待其就绪。
        let lastError = null;
        for (let attempt = 0; attempt < 50; attempt += 1) {
          try {
            const answer = await chromeApi.runtime.sendMessage({
              target: OFFSCREEN_TARGET,
              type: 'pcl-offscreen:ping',
            });
            if (answer?.ok) return;
          } catch (error) {
            lastError = error;
          }
          await new Promise((resolve) => setTimeout(resolve, 40));
        }
        throw new Error(`后台页面初始化超时${lastError ? `：${errorMessage(lastError)}` : ''}`);
      })().finally(() => {
        creatingOffscreen = null;
      });
    }
    await creatingOffscreen;
  }

  function sendToOffscreen(message) {
    return chromeApi.runtime.sendMessage({ target: OFFSCREEN_TARGET, ...message });
  }

  async function failJob(message, jobId = state.jobId) {
    if (jobId && state.jobId !== jobId) return publicState();
    if (!['running', 'saving'].includes(state.status)) return publicState();
    clearPendingScan();
    state.originalDownloadId = null;
    state.status = 'error';
    state.phase = '下载失败';
    state.phaseTone = 'danger';
    state.resultMessage = `下载失败：${message}`;
    state.resultTone = 'error';
    state.finishedAt = Date.now();
    await publish();
    return publicState();
  }

  async function startJob(input) {
    if (BUSY_STATUSES.has(state.status)) {
      return { ok: false, error: '已有下载任务正在进行，请等待完成或先取消。' };
    }

    const url = typeof input?.url === 'string' ? input.url.trim() : '';
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      return { ok: false, error: '请输入有效的下载地址（http:// 或 https://）。' };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, error: '只支持 http:// 或 https:// 下载地址。' };
    }

    let fileName = typeof input?.fileName === 'string' ? input.fileName.trim() : '';
    if (!fileName) fileName = filenameFromUrl(url, 'download.bin');
    fileName = sanitizeFilename(fileName, 'download.bin');
    const threads = clampThreads(input?.threads);
    const rawOriginalId = Number(input?.originalDownloadId);
    const originalDownloadId =
      Number.isInteger(rawOriginalId) && rawOriginalId > 0 ? rawOriginalId : null;

    // offscreen 文档不能直接读取 chrome.storage，安全设置在这里读好随任务传过去。
    let security = {
      mode: SECURITY_MODE_DEFAULT,
      endpoint: SECURITY_HELPER_URL_DEFAULT,
      advanced: normalizeAdvancedSecurityConfig(undefined),
    };
    try {
      const stored = await chromeApi.storage?.local?.get?.([
        SECURITY_MODE_SETTING_KEY,
        SECURITY_HELPER_URL_KEY,
        SECURITY_ADVANCED_KEY,
      ]);
      if (stored && typeof stored === 'object') {
        security = {
          mode: isSecurityMode(stored[SECURITY_MODE_SETTING_KEY])
            ? stored[SECURITY_MODE_SETTING_KEY]
            : SECURITY_MODE_DEFAULT,
          endpoint: normalizeHelperEndpoint(stored[SECURITY_HELPER_URL_KEY]),
          advanced: normalizeAdvancedSecurityConfig(stored[SECURITY_ADVANCED_KEY]),
        };
      }
    } catch {
      // 读取失败时按默认（提醒我 + 默认助手地址 + 默认高级设置）处理。
    }

    const jobId =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;

    state = {
      ...createInitialState(),
      status: 'running',
      jobId,
      request: { url, fileName, threads },
      originalDownloadId,
      phase: '探测下载源…',
      phaseTone: 'busy',
      startedAt: Date.now(),
    };
    appendLog(`下载地址：${url}`);
    appendLog(`保存文件名：${fileName}`);

    await publish();

    try {
      await pendingCleanup;
      await ensureOffscreen();
      const answer = await sendToOffscreen({
        type: 'pcl-offscreen:start',
        job: { jobId, url, fileName, threads, security },
      });
      if (!answer?.ok) throw new Error(answer?.error || '后台下载模块启动失败。');
      return { ok: true, state: publicState() };
    } catch (error) {
      const message = errorMessage(error);
      await failJob(message, jobId);
      return { ok: false, error: message };
    }
  }

  async function cancelJob() {
    if (!BUSY_STATUSES.has(state.status)) {
      return { ok: false, error: '当前没有正在进行的下载任务。' };
    }
    if (state.status === 'saving') {
      return { ok: false, error: '文件已下载完成，正在保存到浏览器下载目录，无法取消。' };
    }
    clearPendingScan();
    try {
      const answer = await sendToOffscreen({
        type: 'pcl-offscreen:cancel',
        jobId: state.jobId,
      });
      if (answer && answer.ok === false) {
        return { ok: false, error: answer.error || '取消失败。' };
      }
      appendLog('正在取消下载…');
      state.phase = '正在取消…';
      await publish();
      return { ok: true };
    } catch (error) {
      return { ok: false, error: errorMessage(error) };
    }
  }

  async function handleOffscreenLog(message) {
    if (!isCurrentJob(message)) return { ok: true };
    if (message.message) appendLog(String(message.message));
    await publish();
    return { ok: true };
  }

  async function handleOffscreenProgress(message) {
    if (!isCurrentJob(message)) return { ok: true };
    if (state.status !== 'running') return { ok: true };
    const progress = message.progress;
    if (!progress || typeof progress !== 'object') return { ok: true };

    state.progress = progress;
    const total = Number(progress.total);
    const downloaded = Number(progress.downloaded);
    if (progress.done) {
      state.percent = 100;
      state.phase = '正在保存文件…';
      state.phaseTone = 'busy';
    } else if (Number.isFinite(total) && total > 0 && Number.isFinite(downloaded)) {
      state.percent = Math.max(0, Math.min(100, (downloaded / total) * 100));
      if (progress.phase === 'adaptive') {
        const active = Number(progress.active) || 0;
        state.phase = active > 0 ? `分段下载中 · ${active} 个连接` : '分段下载中';
        state.phaseTone = 'busy';
      } else if (progress.phase === 'sequential') {
        state.phase = '单线程下载中';
        state.phaseTone = 'busy';
      }
    } else if (progress.phase === 'sequential') {
      state.phase = '单线程下载中';
      state.phaseTone = 'busy';
    } else if (progress.phase === 'adaptive') {
      const active = Number(progress.active) || 0;
      state.phase = active > 0 ? `分段下载中 · ${active} 个连接` : '分段下载中';
      state.phaseTone = 'busy';
    }
    await publish();
    return { ok: true };
  }

  async function handleOffscreenError(message) {
    if (!isCurrentJob(message)) return { ok: true };
    if (!['running', 'saving'].includes(state.status)) return { ok: true };
    clearPendingScan();
    const messageText = message.message || '后台下载出错。';
    appendLog(`下载失败：${messageText}`);
    state.originalDownloadId = null;
    state.status = 'error';
    state.phase = '下载失败';
    state.phaseTone = 'danger';
    state.resultMessage = `下载失败：${messageText}`;
    state.resultTone = 'error';
    state.finishedAt = Date.now();
    await publish();
    return { ok: true };
  }

  async function handleOffscreenAborted(message) {
    if (!isCurrentJob(message)) return { ok: true };
    if (state.status !== 'running') return { ok: true };
    clearPendingScan();
    appendLog('下载已取消。');
    state.originalDownloadId = null;
    state.status = 'canceled';
    state.phase = '已取消';
    state.phaseTone = 'warn';
    state.percent = 0;
    state.progress = null;
    state.resultMessage = '下载已取消；目标文件未写入（或保持原样）。';
    state.resultTone = 'warn';
    state.finishedAt = Date.now();
    await publish();
    return { ok: true };
  }

  async function handleOffscreenReady(message) {
    if (!isCurrentJob(message) || state.status !== 'running') {
      return { ok: false, error: '后台任务状态已变化，无法保存文件。' };
    }
    state.status = 'saving';
    state.phase = '浏览器正在保存…';
    state.phaseTone = 'busy';
    state.percent = 100;
    await publish();

    if (!message.blobUrl) {
      await failJob('后台没有提供可保存的文件。');
      return { ok: false, error: '后台没有提供可保存的文件。' };
    }

    const saveName = state.request?.fileName || 'download.bin';
    pendingSaveNames.set(message.blobUrl, saveName);
    while (pendingSaveNames.size > 40) {
      pendingSaveNames.delete(pendingSaveNames.keys().next().value);
    }

    let downloadId;
    try {
      downloadId = await chromeApi.downloads.download({
        url: message.blobUrl,
        filename: saveName,
        conflictAction: 'uniquify',
        saveAs: false,
      });
      if (!Number.isFinite(downloadId)) throw new Error('浏览器未返回下载编号。');
      pendingSaveNames.set(`id:${downloadId}`, saveName);
    } catch (error) {
      const raw = errorMessage(error);
      const text = /Invalid filename/i.test(raw)
        ? `无法交给浏览器保存：浏览器拒绝了该文件名（${saveName}）。部分危险扩展名（如 .lnk）不允许通过扩展保存，请改名后再试。`
        : `无法交给浏览器保存：${raw}`;
      await failJob(text);
      return { ok: false, error: text };
    }

    state.downloadId = downloadId;
    await publish();

    // 如果完成事件比 downloads.download() 的返回值先到，handler 可能没认领到它；
    // 这里用 search 补一次状态检查。
    try {
      const [item] = (await chromeApi.downloads.search({ id: downloadId })) || [];
      if (item?.state === 'complete') {
        await completeDownload(downloadId, item);
      } else if (item?.state === 'interrupted') {
        await saveInterrupted(downloadId, item.error || 'INTERRUPTED');
      }
    } catch {
      // search 仅用于补查；正常完成事件仍会通过 onChanged 到达。
    }

    return { ok: true, downloadId };
  }

  async function cancelOriginalDownloadIfNeeded() {
    const originalId = state.originalDownloadId;
    state.originalDownloadId = null;
    if (!Number.isInteger(originalId) || originalId <= 0) return;
    try {
      const found = (await chromeApi.downloads.search({ id: originalId })) || [];
      const original = found.find((entry) => entry?.id === originalId) || null;
      if (original && original.state === 'in_progress') {
        await chromeApi.downloads.cancel?.(originalId);
        appendLog(`PCL 保存成功，已取消原浏览器下载 #${originalId}。`);
      }
    } catch {
      // 原下载可能已经结束或不存在；不影响 PCL 文件已完成的事实。
    }
  }

  async function completeDownload(downloadId, item) {
    if (state.status !== 'saving' || state.downloadId !== downloadId) return;
    pendingSaveNames.delete(`id:${downloadId}`);
    if (item?.url) pendingSaveNames.delete(item.url);
    if (item?.finalUrl) pendingSaveNames.delete(item.finalUrl);
    let savedName = state.request?.fileName || 'download.bin';
    if (item && typeof item.filename === 'string' && item.filename) {
      savedName = basename(item.filename) || savedName;
    }
    state.status = 'done';
    state.phase = '下载完成';
    state.phaseTone = 'ok';
    state.percent = 100;
    state.resultMessage = `已保存到浏览器下载目录：${savedName}`;
    state.resultTone = 'ok';
    state.finishedAt = Date.now();
    await cancelOriginalDownloadIfNeeded();
    await requestOffscreenCleanup(state.jobId);
    await publish();
  }

  function handleDeterminingFilename(downloadItem, suggest) {
    if (typeof suggest !== 'function' || !downloadItem) return false;
    const byId = Number.isFinite(downloadItem.id)
      ? pendingSaveNames.get(`id:${downloadItem.id}`)
      : undefined;
    const byUrl =
      (downloadItem.url && pendingSaveNames.get(downloadItem.url)) ||
      (downloadItem.finalUrl && pendingSaveNames.get(downloadItem.finalUrl));
    const fileName = byId || byUrl;
    if (!fileName) return false;
    if (
      chromeApi.runtime?.id &&
      downloadItem.byExtensionId &&
      downloadItem.byExtensionId !== chromeApi.runtime.id
    ) {
      return false;
    }
    // Chromium 官方规则：多个扩展同时给建议时，安装较晚且传入 suggestion 对象的扩展生效。
    // 本扩展只要不是比 Xget/FetchV 更早安装即可；这里同步、只调用一次 suggest。
    suggest({ filename: fileName, conflictAction: 'uniquify' });
    return false;
  }

  async function saveInterrupted(downloadId, errorCode) {
    if (state.status !== 'saving' || state.downloadId !== downloadId) return;
    pendingSaveNames.delete(`id:${downloadId}`);
    const code = errorCode || 'UNKNOWN';
    const known = {
      USER_CANCELED: '浏览器下载被取消',
      FILE_ACCESS_DENIED: '没有权限写入下载目录',
      FILE_NO_SPACE: '磁盘空间不足',
    };
    await requestOffscreenCleanup(state.jobId);
    await failJob(known[code] || `浏览器保存被中断（${code}）`);
  }

  async function handleDownloadChanged(delta) {
    if (!delta || !Number.isFinite(delta.id)) return false;
    if (state.status !== 'saving' || state.downloadId !== delta.id) return false;
    const current = delta.state?.current;
    if (current === 'complete') {
      let item = null;
      try {
        const found = (await chromeApi.downloads.search({ id: delta.id })) || [];
        item = found[0] || null;
      } catch {
        // 没有 search 结果时仍可按 delta 判定完成。
      }
      await completeDownload(delta.id, item);
      return true;
    }
    if (current === 'interrupted') {
      await saveInterrupted(delta.id, delta.error?.current || 'INTERRUPTED');
      return true;
    }
    return false;
  }

  async function handleOffscreenScanStatus(message) {
    if (!isCurrentJob(message) || state.status !== 'running') return { ok: true };
    if (!message.mode) return { ok: true };
    state.security = { status: 'scanning', mode: message.mode };
    state.phase = '安全扫描中…';
    state.phaseTone = 'busy';
    appendLog('下载完成，正在执行安全扫描…');
    await publish();
    return { ok: true };
  }

  async function handleOffscreenScanResult(message) {
    if (!isCurrentJob(message) || state.status !== 'running') {
      return { ok: false, error: '后台任务状态已变化，无法处理安全扫描结果。' };
    }
    const scan = message.scan && typeof message.scan === 'object' ? message.scan : null;
    if (!scan) return { ok: false, error: '后台没有收到安全扫描结果。' };
    const mode = scan.mode || SECURITY_MODE_DEFAULT;
    state.security = { status: 'done', ...scan };

    if (scan.skipped || mode === SECURITY_MODES.off) {
      appendLog('安全扫描：不处理（已跳过）。');
      state.phase = '浏览器正在保存…';
      await publish();
      return { ok: true, action: 'save' };
    }

    for (const threat of (scan.threats || []).slice(0, 10)) {
      appendLog(
        `安全扫描命中 [${threat.engine}] ${threat.title}${threat.detail ? `：${threat.detail}` : ''}`.slice(0, 420),
      );
    }
    appendLog(
      `安全扫描完成：${scan.summary || scan.verdict}（用时 ${Number(scan.durationMs) || 0} ms）`,
    );
    for (const note of (scan.notes || []).slice(0, 10)) {
      appendLog(`安全扫描备注：${String(note).slice(0, 300)}`);
    }

    const action = decideScanAction(mode, scan.verdict);
    if (action === 'block') {
      state.phase = '检测到风险，正在拦截…';
      state.phaseTone = 'danger';
      await publish();
      return { ok: true, action: 'block' };
    }
    if (action === 'ask') {
      const opened = await openScanPrompt(state.jobId, scan);
      if (opened) {
        state.phase = '等待确认扫描结果…';
        state.phaseTone = 'warn';
        await publish();
        return { ok: true, action: 'wait' };
      }
      appendLog('无法打开扫描确认窗口，按阻止保存处理。');
      state.phase = '检测到风险，正在拦截…';
      state.phaseTone = 'danger';
      await publish();
      return { ok: true, action: 'block' };
    }
    state.phase = '浏览器正在保存…';
    await publish();
    return { ok: true, action: 'save' };
  }

  async function handleOffscreenBlocked(message) {
    if (!isCurrentJob(message)) return { ok: true };
    if (!['running', 'saving'].includes(state.status)) return { ok: true };
    clearPendingScan();
    const scan = message.scan && typeof message.scan === 'object' ? message.scan : state.security;
    if (scan) state.security = { status: 'blocked', ...scan };
    state.status = 'blocked';
    state.phase = '已阻止保存';
    state.phaseTone = 'danger';
    state.percent = 100;
    if (state.progress && typeof state.progress === 'object') {
      state.progress = { ...state.progress, done: true };
    }
    state.resultMessage = `已阻止保存：${scan?.summary || '检测到安全风险'}。临时文件已删除，下载目录未写入该文件。`;
    state.resultTone = 'error';
    state.finishedAt = Date.now();
    appendLog('已阻止保存并删除临时文件（文件未写入下载目录）。');

    // 慢速接管场景：原浏览器下载还在运行时也必须取消，否则它会把同一个可疑文件保存下来。
    const originalId = state.originalDownloadId;
    state.originalDownloadId = null;
    if (Number.isInteger(originalId) && originalId > 0) {
      try {
        const found = (await chromeApi.downloads.search({ id: originalId })) || [];
        const original = found.find((entry) => entry?.id === originalId);
        if (original && original.state === 'in_progress') {
          await chromeApi.downloads.cancel?.(originalId);
          appendLog(`已同时取消慢速接管的原浏览器下载 #${originalId}。`);
        }
      } catch {
        // 原下载可能已经结束或不存在。
      }
    }
    await requestOffscreenCleanup(state.jobId);
    await publish();
    return { ok: true };
  }

  async function handleScanPromptMessage(message) {
    const key = typeof message?.key === 'string' ? message.key : '';
    if (message?.type === 'get') {
      if (!pendingScan || pendingScan.jobId !== key) return { ok: true, prompt: null };
      return { ok: true, prompt: scanPromptPayload(pendingScan.scan) };
    }
    if (message?.type === 'action') {
      const action = message.action === 'save' ? 'save' : 'block';
      if (!pendingScan || pendingScan.jobId !== key) {
        return { ok: false, error: '这条扫描确认已失效（任务可能已结束或被取消）。' };
      }
      const jobId = pendingScan.jobId;
      pendingScan = null;
      appendLog(action === 'save' ? '已按你的选择允许保存该文件。' : '已按你的选择阻止保存该文件。');
      state.phase = action === 'save' ? '浏览器正在保存…' : '正在阻止并清理临时文件…';
      state.phaseTone = action === 'save' ? 'busy' : 'danger';
      await publish();
      try {
        await sendToOffscreen({ type: 'pcl-offscreen:scan-decision', jobId, action });
      } catch (error) {
        return { ok: false, error: `无法通知后台页面：${errorMessage(error)}` };
      }
      return { ok: true };
    }
    return { ok: false, error: '未知的扫描确认操作。' };
  }

  async function handleWindowRemoved(windowId) {
    if (!pendingScan || pendingScan.windowId !== windowId) return;
    const { jobId } = pendingScan;
    pendingScan = null;
    if (state.jobId !== jobId || state.status !== 'running') return;
    appendLog('扫描确认窗口已关闭且未作出选择，按阻止保存处理。');
    state.phase = '正在阻止并清理临时文件…';
    state.phaseTone = 'danger';
    await publish();
    try {
      await sendToOffscreen({ type: 'pcl-offscreen:scan-decision', jobId, action: 'block' });
    } catch {
      // 后台 offscreen 可能已结束；任务状态由后续 aborted/error 消息收尾。
    }
  }

  async function handleStartHelper() {
    let endpoint = SECURITY_HELPER_URL_DEFAULT;
    try {
      const stored = await chromeApi.storage?.local?.get?.([SECURITY_HELPER_URL_KEY]);
      if (stored && typeof stored === 'object') {
        endpoint = normalizeHelperEndpoint(stored[SECURITY_HELPER_URL_KEY]);
      }
    } catch {
      // 读取失败时使用默认地址。
    }
    return startLocalHelper({
      chromeApi,
      endpoint,
      fetchImpl: typeof fetch === 'function' ? fetch : undefined,
    });
  }

  async function handleMessage(message, sender) {
    if (!message || message.target !== BACKGROUND_TARGET) return undefined;
    switch (message.type) {
      case 'pcl:get-state':
        return { ok: true, state: publicState() };
      case 'pcl:start':
        return startJob(message.request);
      case 'pcl:cancel':
        return cancelJob();
      case 'pcl:start-helper':
        return handleStartHelper();
      case 'pcl-offscreen:log':
        return handleOffscreenLog(message);
      case 'pcl-offscreen:progress':
        return handleOffscreenProgress(message);
      case 'pcl-offscreen:scan-status':
        return handleOffscreenScanStatus(message);
      case 'pcl-offscreen:scan-result':
        return handleOffscreenScanResult(message);
      case 'pcl-offscreen:blocked':
        return handleOffscreenBlocked(message);
      case 'pcl-offscreen:ready':
        return handleOffscreenReady(message);
      case 'pcl-offscreen:error':
        return handleOffscreenError(message);
      case 'pcl-offscreen:aborted':
        return handleOffscreenAborted(message);
      default:
        return { ok: false, error: `未知消息类型：${message.type || 'undefined'}` };
    }
  }

  function attach() {
    if (attached) return;
    attached = true;
    chromeApi.downloads.onChanged.addListener((delta) => {
      handleDownloadChanged(delta).catch(() => {});
    });
    chromeApi.downloads.onDeterminingFilename?.addListener((item, suggest) =>
      handleDeterminingFilename(item, suggest),
    );
    chromeApi.windows?.onRemoved?.addListener((windowId) => {
      handleWindowRemoved(windowId).catch(() => {});
    });
  }

  async function init() {
    if (initialized) return;
    initialized = true;
    try {
      const stored = sessionStorage
        ? (await sessionStorage.get(JOB_STATE_KEY))?.[JOB_STATE_KEY]
        : null;
      state = normalizeStoredState(stored);
    } catch {
      state = createInitialState();
    }

    if (BUSY_STATUSES.has(state.status) && typeof chromeApi.runtime.getContexts === 'function') {
      try {
        const url = chromeApi.runtime.getURL('offscreen.html');
        const contexts = await chromeApi.runtime.getContexts({
          contextTypes: ['OFFSCREEN_DOCUMENT'],
          documentUrls: [url],
        });
        if (!contexts || contexts.length === 0) {
          state.status = 'error';
          state.phase = '下载失败';
          state.phaseTone = 'danger';
          state.resultMessage = '下载失败：后台任务已中断，请重新开始下载。';
          state.resultTone = 'error';
          state.finishedAt = Date.now();
          await publish();
        }
      } catch {
        // 无法查询时保留原状态，等待 offscreen 的下一条消息。
      }
    }
  }

  return {
    init,
    attach,
    handleMessage,
    handleScanPromptMessage,
    handleDownloadChanged,
    handleDeterminingFilename,
    publicState,
  };
}
