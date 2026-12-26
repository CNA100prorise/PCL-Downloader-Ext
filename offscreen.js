import { downloadFile, isAbortError, makeAbortError } from './lib/downloader-core.js';
import {
  MAGIKA_BLOCK_BYTES,
  SECURITY_HELPER_URL_DEFAULT,
  SECURITY_MODE_DEFAULT,
  SECURITY_MODES,
  buildMagikaSample,
  buildScanResult,
  isSecurityMode,
  normalizeAdvancedSecurityConfig,
  normalizeHelperEndpoint,
  requestHelperScan,
  scanWith360Cloud,
  scanWithCustomService,
} from './lib/security-scan.js';

const BACKGROUND_TARGET = 'pcl-background';
const OFFSCREEN_TARGET = 'pcl-offscreen';
const JOB_DIR_NAME = 'pcl-downloader-jobs';

let currentJob = null;
const pendingScanDecisions = new Map();

class OffscreenFileSink {
  constructor(writable) {
    this.writable = writable;
    this.closed = false;
    this.aborted = false;
    this.chain = Promise.resolve();
  }

  write(position, data) {
    if (this.closed || this.aborted) {
      return Promise.reject(new Error('写入流已关闭'));
    }
    // FileSystemWritableFileStream 可能持有会被复用的读缓冲区，写入前先复制。
    const copy = data.slice();
    const task = this.chain.then(() =>
      this.writable.write({ type: 'write', position, data: copy }),
    );
    this.chain = task.catch(() => {});
    return task;
  }

  async close(size) {
    await this.chain;
    if (typeof size === 'number' && Number.isFinite(size) && size >= 0) {
      try {
        await this.writable.truncate(size);
      } catch {
        // truncate 只是收尾对齐；个别实现不支持也不应该阻止 close。
      }
    }
    this.closed = true;
    await this.writable.close();
  }

  async abort() {
    if (this.closed || this.aborted) return;
    this.aborted = true;
    try {
      await this.writable.abort();
    } catch {
      // 忽略 abort 异常。
    }
  }
}

function errorMessage(error) {
  if (error instanceof Error) return error.message;
  return String(error ?? '未知错误');
}

function sendBackground(message) {
  return chrome.runtime.sendMessage({ target: BACKGROUND_TARGET, ...message });
}

function notifyBackground(message) {
  sendBackground(message).catch(() => {});
}

async function getJobDirectory() {
  const root = await navigator.storage.getDirectory();
  return root.getDirectoryHandle(JOB_DIR_NAME, { create: true });
}

async function sweepStaleJobs() {
  try {
    const directory = await getJobDirectory();
    const names = [];
    for await (const [name, handle] of directory.entries()) {
      if (handle.kind === 'file') names.push(name);
    }
    for (const name of names) {
      try {
        await directory.removeEntry(name);
      } catch {
        // 清理失败不影响新任务。
      }
    }
  } catch {
    // 没有 OPFS 或目录尚不存在时，留到任务开始时再处理。
  }
}

const sweepPromise = sweepStaleJobs();

/* ---------- 下载后安全扫描 ---------- */

let magikaBundlePromise = null;
let magikaEnginePromise = null;

async function loadMagikaBundle() {
  if (!magikaBundlePromise) {
    magikaBundlePromise = import(chrome.runtime.getURL('lib/vendor/magika.bundle.js'));
    magikaBundlePromise.catch(() => {
      magikaBundlePromise = null;
    });
  }
  return magikaBundlePromise;
}

async function getMagikaEngine() {
  if (!magikaEnginePromise) {
    magikaEnginePromise = (async () => {
      const bundle = await loadMagikaBundle();
      const engine = await bundle.createMagikaEngine({
        modelURL: chrome.runtime.getURL('models/magika/model.json'),
        modelConfigURL: chrome.runtime.getURL('models/magika/config.min.json'),
      });
      return { bundle, engine };
    })();
    magikaEnginePromise.catch(() => {
      magikaEnginePromise = null;
    });
  }
  return magikaEnginePromise;
}

async function readMagikaSample(file) {
  const size = Number(file.size) || 0;
  if (size <= MAGIKA_BLOCK_BYTES * 2) {
    return new Uint8Array(await file.slice(0, size).arrayBuffer());
  }
  const [headBuf, tailBuf] = await Promise.all([
    file.slice(0, MAGIKA_BLOCK_BYTES).arrayBuffer(),
    file.slice(Math.max(0, size - MAGIKA_BLOCK_BYTES), size).arrayBuffer(),
  ]);
  return buildMagikaSample(new Uint8Array(headBuf), new Uint8Array(tailBuf), size);
}

async function detectWithMagika(file) {
  const { bundle, engine } = await getMagikaEngine();
  const sample = await readMagikaSample(file);
  const result = await bundle.identifyWithMagika(engine, sample);
  return {
    label: result.label,
    score: result.score,
    isText: result.isText,
  };
}

function resolveJobSecurity(job) {
  const raw = job?.security && typeof job.security === 'object' ? job.security : {};
  return {
    mode: isSecurityMode(raw.mode) ? raw.mode : SECURITY_MODE_DEFAULT,
    endpoint: normalizeHelperEndpoint(raw.endpoint || SECURITY_HELPER_URL_DEFAULT),
    advanced: normalizeAdvancedSecurityConfig(raw.advanced),
  };
}

function waitForScanDecision(jobId, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(makeAbortError());
      return;
    }
    let settled = false;
    let timer = null;
    const cleanup = () => {
      settled = true;
      if (timer !== null) clearTimeout(timer);
      signal?.removeEventListener?.('abort', onAbort);
      pendingScanDecisions.delete(jobId);
    };
    const onAbort = () => {
      if (settled) return;
      cleanup();
      reject(makeAbortError());
    };
    signal?.addEventListener?.('abort', onAbort, { once: true });
    // 兜底：若询问窗口/后台长时间没有回应，按阻止处理更安全。
    timer = setTimeout(() => {
      if (settled) return;
      cleanup();
      resolve('block');
    }, 5 * 60 * 1000);
    pendingScanDecisions.set(jobId, (action) => {
      if (settled) return;
      cleanup();
      resolve(action === 'save' ? 'save' : 'block');
    });
  });
}

/**
 * 在文件写入浏览器下载目录前执行扫描；返回 {blocked, scan}。
 * “不处理”时不会加载 Magika bundle，也不会连接本地助手。
 */
async function scanDownloadedFile(job, file, entry) {
  const settings = resolveJobSecurity(job);
  if (settings.mode === SECURITY_MODES.off) {
    const scan = buildScanResult({ mode: settings.mode, fileName: job.fileName, size: file.size });
    const answer = await sendBackground({ type: 'pcl-offscreen:scan-result', jobId: job.jobId, scan });
    if (answer?.ok === false) throw new Error(answer.error || '后台无法处理安全扫描结果。');
    return { blocked: false, scan };
  }

  await sendBackground({
    type: 'pcl-offscreen:scan-status',
    jobId: job.jobId,
    mode: settings.mode,
  }).catch(() => {});

  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const signal = entry.controller.signal;
  const advanced = settings.advanced;
  let magika = null;
  let magikaError = null;
  let helper = null;
  let helperError = null;
  let cloud360 = null;
  let custom = null;

  if (advanced.magikaEnabled) {
    try {
      if (signal.aborted) throw makeAbortError();
      magika = await detectWithMagika(file);
    } catch (error) {
      if (signal.aborted || isAbortError(error)) throw makeAbortError(error);
      magikaError = errorMessage(error);
    }
  }

  if (advanced.helperEnabled) {
    try {
      if (signal.aborted) throw makeAbortError();
      helper = await requestHelperScan({
        file,
        fileName: job.fileName,
        endpoint: settings.endpoint,
        signal,
        timeoutMs: Math.round(advanced.helperTimeoutSec * 1000),
      });
    } catch (error) {
      if (signal.aborted || isAbortError(error)) throw makeAbortError(error);
      helperError = errorMessage(error);
    }
  }

  if (advanced.cloud360.enabled) {
    try {
      if (signal.aborted) throw makeAbortError();
      cloud360 = await scanWith360Cloud({
        file,
        fileName: job.fileName,
        config: advanced.cloud360,
        signal,
      });
    } catch (error) {
      if (signal.aborted || isAbortError(error)) throw makeAbortError(error);
      cloud360 = { configured: true, ok: false, error: errorMessage(error) };
    }
  }

  if (advanced.custom.enabled) {
    try {
      if (signal.aborted) throw makeAbortError();
      custom = await scanWithCustomService({
        file,
        fileName: job.fileName,
        config: advanced.custom,
        signal,
      });
    } catch (error) {
      if (signal.aborted || isAbortError(error)) throw makeAbortError(error);
      custom = { configured: true, ok: false, error: errorMessage(error) };
    }
  }

  if (signal.aborted) throw makeAbortError();

  const elapsed = (typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt;
  const scan = buildScanResult({
    mode: settings.mode,
    fileName: job.fileName,
    size: file.size,
    magika,
    helper,
    magikaError,
    helperError,
    advanced,
    cloud360,
    custom,
    durationMs: Math.round(Number.isFinite(elapsed) ? elapsed : 0),
  });

  const answer = await sendBackground({
    type: 'pcl-offscreen:scan-result',
    jobId: job.jobId,
    scan,
  });
  if (!answer || answer.ok === false) {
    throw new Error(answer?.error || '后台无法处理安全扫描结果。');
  }
  let action = answer.action;
  if (action === 'wait') {
    action = await waitForScanDecision(job.jobId, signal);
  }
  return { blocked: action === 'block', scan };
}

async function cleanupEntry(entry) {
  if (!entry || entry.cleaned) return;
  entry.cleaned = true;

  if (entry.wakeLock) {
    try {
      await entry.wakeLock.release();
    } catch {
      // 已经释放。
    }
    entry.wakeLock = null;
  }

  if (entry.blobUrl) {
    try {
      URL.revokeObjectURL(entry.blobUrl);
    } catch {
      // 忽略。
    }
    entry.blobUrl = null;
  }

  if (entry.directory && entry.opfsName) {
    try {
      await entry.directory.removeEntry(entry.opfsName);
    } catch {
      // 文件可能已经被浏览器清掉，或者从未创建。
    }
  }
  entry.directory = null;
  entry.fileHandle = null;
  entry.sink = null;
  entry.opfsName = null;
}

async function runJob(job, entry) {
  let rawWritable = null;
  try {
    if (navigator.wakeLock && typeof navigator.wakeLock.request === 'function') {
      navigator.wakeLock
        .request('screen')
        .then((lock) => {
          if (entry.cleaned) {
            lock.release().catch(() => {});
          } else {
            entry.wakeLock = lock;
          }
        })
        .catch(() => {});
    }

    const directory = await getJobDirectory();
    entry.directory = directory;
    entry.opfsName = `${job.jobId}.part`;
    const fileHandle = await directory.getFileHandle(entry.opfsName, { create: true });
    entry.fileHandle = fileHandle;
    rawWritable = await fileHandle.createWritable({ keepExistingData: false });
    const sink = new OffscreenFileSink(rawWritable);
    entry.sink = sink;

    const result = await downloadFile({
      url: job.url,
      sink,
      threads: job.threads,
      signal: entry.controller.signal,
      onProgress: (progress) => {
        sendBackground({
          type: 'pcl-offscreen:progress',
          jobId: job.jobId,
          progress,
        }).catch(() => {});
      },
      onLog: (message) => {
        sendBackground({
          type: 'pcl-offscreen:log',
          jobId: job.jobId,
          message,
        }).catch(() => {});
      },
    });

    const file = await fileHandle.getFile();
    if (Number.isFinite(result.totalSize) && file.size !== result.totalSize) {
      throw new Error(`合并后的文件大小不符：${file.size}，应为 ${result.totalSize}`);
    }

    // 保存前安全扫描：命中危险/可疑按设置拦截，阻止时临时文件不进入下载目录。
    const scanOutcome = await scanDownloadedFile(job, file, entry);
    if (scanOutcome.blocked) {
      await cleanupEntry(entry);
      if (currentJob === entry) currentJob = null;
      notifyBackground({
        type: 'pcl-offscreen:blocked',
        jobId: job.jobId,
        scan: scanOutcome.scan,
      });
      return;
    }

    // OPFS 的 File 没有 MIME 类型，直接建 blob URL 会被 Edge 识别成 text/plain，
    // 下载时把文件名扩展名改成 .txt（例如 e2e-main.bin 变成 e2e-main.txt）。
    // 包一层 application/octet-stream，让浏览器保留用户输入的文件名与扩展名。
    const blob = new Blob([file], { type: 'application/octet-stream' });
    const blobUrl = URL.createObjectURL(blob);
    entry.blobUrl = blobUrl;

    const answer = await sendBackground({
      type: 'pcl-offscreen:ready',
      jobId: job.jobId,
      blobUrl,
      size: file.size,
      totalSize: result.totalSize,
      mode: result.mode,
      fileName: job.fileName,
    });
    if (!answer || answer.ok === false) {
      throw new Error(answer?.error || '浏览器没有接受要保存的文件。');
    }

    if (entry.wakeLock) {
      try {
        await entry.wakeLock.release();
      } catch {
        // 忽略。
      }
      entry.wakeLock = null;
    }
    // 成功后保持 currentJob 与 blob URL，等后台在浏览器保存完成后发 cleanup。
  } catch (error) {
    if (entry.sink) {
      await entry.sink.abort();
    } else if (rawWritable) {
      try {
        await rawWritable.abort();
      } catch {
        // 忽略。
      }
    }

    const wasAborted = entry.controller.signal.aborted || isAbortError(error);
    await cleanupEntry(entry);
    if (currentJob === entry) currentJob = null;

    if (wasAborted) {
      notifyBackground({
        type: 'pcl-offscreen:log',
        jobId: job.jobId,
        message: '下载已取消。',
      });
      notifyBackground({ type: 'pcl-offscreen:aborted', jobId: job.jobId });
    } else {
      const message = errorMessage(error);
      notifyBackground({
        type: 'pcl-offscreen:log',
        jobId: job.jobId,
        message: `下载失败：${message}`,
      });
      notifyBackground({
        type: 'pcl-offscreen:error',
        jobId: job.jobId,
        message,
      });
    }
  }
}

async function handleStart(job) {
  if (!job || typeof job.jobId !== 'string') {
    return { ok: false, error: '后台任务参数无效。' };
  }
  if (currentJob) {
    return { ok: false, error: '后台已有尚未结束的下载任务。' };
  }

  await sweepPromise;
  if (currentJob) {
    return { ok: false, error: '后台已有尚未结束的下载任务。' };
  }

  const entry = {
    jobId: job.jobId,
    controller: new AbortController(),
    directory: null,
    opfsName: null,
    fileHandle: null,
    sink: null,
    blobUrl: null,
    wakeLock: null,
    cleaned: false,
  };
  currentJob = entry;
  void runJob(job, entry);
  return { ok: true };
}

async function handleCleanup(jobId) {
  if (!currentJob || currentJob.jobId !== jobId) return { ok: true };
  const entry = currentJob;
  await cleanupEntry(entry);
  if (currentJob === entry) currentJob = null;
  return { ok: true };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.target !== OFFSCREEN_TARGET) return false;

  if (message.type === 'pcl-offscreen:ping') {
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === 'pcl-offscreen:start') {
    handleStart(message.job).then(sendResponse, (error) =>
      sendResponse({ ok: false, error: errorMessage(error) }),
    );
    return true;
  }

  if (message.type === 'pcl-offscreen:cancel') {
    if (!currentJob || currentJob.jobId !== message.jobId) {
      sendResponse({ ok: false, error: '后台没有正在进行的下载任务。' });
      return false;
    }
    currentJob.controller.abort();
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === 'pcl-offscreen:cleanup') {
    handleCleanup(message.jobId).then(sendResponse, () => sendResponse({ ok: true }));
    return true;
  }

  if (message.type === 'pcl-offscreen:scan-decision') {
    const resolver = pendingScanDecisions.get(message.jobId);
    if (resolver) resolver(message.action === 'save' ? 'save' : 'block');
    sendResponse({ ok: true });
    return false;
  }

  return false;
});
