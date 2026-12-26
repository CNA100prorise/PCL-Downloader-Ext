// PCL CE AdaptiveRangeDownloader 的浏览器版移植。
// 参考: PCL-Community/PCL-CE (dev) PCL.Launcher.Core/Network/Downloader/AdaptiveRangeDownloader.cs
// 与原实现的区别：使用浏览器 Fetch + ReadableStream，输出写入由调用方提供的 Sink。

export const EngineConfig = Object.freeze({
  smallFileThreshold: 4 * 1024 * 1024,
  targetSegmentSize: 8 * 1024 * 1024,
  maxSegmentCount: 1024,
  maxExpandedSegmentCount: 2048,
  readTimeoutMs: 15_000,
  slowCheckMs: 8_000,
  slowSpeedBytesPerSecond: 50 * 1024,
  clearlyFastBytesPerSecond: 128 * 1024,
  slowSplitThreshold: 2 * 1024 * 1024,
  minimumRestartRemaining: 1 * 1024 * 1024,
  maxSegmentRetries: 2,
  maxThreads: 64,
  progressIntervalMs: 200,
});

export class DownloadError extends Error {
  constructor(message) {
    super(message);
    this.name = 'DownloadError';
  }
}

export class RangeUnsupportedError extends DownloadError {
  constructor(message) {
    super(message);
    this.name = 'RangeUnsupportedError';
  }
}

class RetryableError extends DownloadError {
  constructor(message) {
    super(message);
    this.name = 'RetryableError';
  }
}

class SlowSegmentError extends RetryableError {
  constructor(message) {
    super(message);
    this.name = 'SlowSegmentError';
  }
}

function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

export function makeAbortError(cause) {
  if (cause instanceof Error && cause.name === 'AbortError') return cause;
  try {
    return new DOMException('下载已取消', 'AbortError');
  } catch {
    const error = new Error('下载已取消');
    error.name = 'AbortError';
    return error;
  }
}

export function isAbortError(error) {
  return error?.name === 'AbortError';
}

function safeCall(fn, arg) {
  try {
    return fn?.(arg);
  } catch {
    return undefined;
  }
}

export function formatBytes(bytes) {
  if (bytes == null || !Number.isFinite(bytes)) return '未知';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return `${value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2)} ${units[i]}`;
}

export function parseContentRange(header) {
  if (!header) return null;
  const match = /^bytes\s+(\d+)-(\d+)\/(\d+|\*)$/i.exec(header.trim());
  if (!match) return null;
  return {
    from: Number(match[1]),
    to: Number(match[2]),
    total: match[3] === '*' ? null : Number(match[3]),
  };
}

export function parseUnsatisfiedRange(header) {
  if (!header) return null;
  const match = /^bytes\s+\*\/(\d+|\*)$/i.exec(header.trim());
  if (!match) return null;
  return { total: match[1] === '*' ? null : Number(match[1]) };
}

export function parseContentDispositionFilename(header) {
  if (!header) return null;
  let match = /filename\*\s*=\s*([^;]+)/i.exec(header);
  if (match) {
    let value = match[1].trim().replace(/^"(.*)"$/, '$1');
    const split = value.indexOf("''");
    if (split >= 0) value = value.slice(split + 2);
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }
  match = /filename\s*=\s*("(?:[^"\\]|\\.)*"|[^;]+)/i.exec(header);
  if (!match) return null;
  let value = match[1].trim();
  if (value.startsWith('"') && value.endsWith('"')) {
    value = value.slice(1, -1).replace(/\\(.)/g, '$1');
  }
  return value || null;
}

export function sanitizeFilename(name, fallback = 'download.bin') {
  let result = String(name ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[<>:"/\\|?*]/g, '_')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/[. ]+$/g, '');
  if (!result || result === '.' || result === '..') result = fallback;
  if (result.length > 200) {
    const dot = result.lastIndexOf('.');
    const ext = dot > 0 && result.length - dot <= 12 ? result.slice(dot) : '';
    result = result.slice(0, 200 - ext.length) + ext;
  }
  return result;
}

export function filenameFromUrl(rawUrl, fallback = 'download.bin') {
  try {
    const url = new URL(rawUrl);
    const raw = url.pathname.split('/').filter(Boolean).pop();
    if (raw) {
      let decoded = raw;
      try {
        decoded = decodeURIComponent(raw);
      } catch {
        // 保留原始值
      }
      return sanitizeFilename(decoded, fallback);
    }
  } catch {
    // 非法 URL 时使用默认文件名
  }
  return fallback;
}

function parseContentLength(response) {
  const value = response.headers.get('content-length');
  if (value == null || value.trim() === '') return null;
  const length = Number(value);
  return Number.isFinite(length) && length >= 0 ? length : null;
}

function contentEncoding(response) {
  const value = (response.headers.get('content-encoding') || '').trim().toLowerCase();
  return value && value !== 'identity' ? value : null;
}

async function cancelResponse(response) {
  try {
    await response.body?.cancel();
  } catch {
    // 忽略取消响应体时的异常
  }
}

async function readWithTimeout(reader, timeoutMs, signal) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      reject(new RetryableError('读取数据超时'));
    }, timeoutMs);

    const onAbort = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(makeAbortError(signal?.reason));
    };
    if (signal?.aborted) {
      onAbort();
      return;
    }
    signal?.addEventListener('abort', onAbort, { once: true });

    reader.read().then(
      (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
        reject(error);
      },
    );
  });
}

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(makeAbortError(signal.reason));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(makeAbortError(signal?.reason));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * 用 Range: bytes=0-0 探测下载源。
 * @returns {Promise<{rangeSupported:boolean,totalSize:number|null,fileName:string|null}>}
 */
export async function probeSource(url, { signal } = {}) {
  let response;
  try {
    response = await fetch(url, {
      method: 'GET',
      headers: { Range: 'bytes=0-0' },
      signal,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'follow',
    });
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new DownloadError(`无法连接下载地址：${error?.message || error}`);
  }

  const fileName = parseContentDispositionFilename(response.headers.get('content-disposition'));
  const encoding = contentEncoding(response);

  try {
    if (response.status === 416) {
      const unsatisfied = parseUnsatisfiedRange(response.headers.get('content-range'));
      if (unsatisfied?.total === 0) {
        return { rangeSupported: true, totalSize: 0, fileName };
      }
      throw new DownloadError(`服务器拒绝了 Range 请求（HTTP 416）`);
    }

    if (!response.ok) {
      throw new DownloadError(`服务器返回 HTTP ${response.status} ${response.statusText || ''}`.trim());
    }

    const contentRange = parseContentRange(response.headers.get('content-range'));
    if (
      response.status === 206 &&
      !encoding &&
      contentRange &&
      contentRange.from === 0 &&
      contentRange.to === 0 &&
      contentRange.total !== null &&
      contentRange.total > 0
    ) {
      return { rangeSupported: true, totalSize: contentRange.total, fileName };
    }

    // 服务器忽略 Range（200）或返回的 Content-Range 不可靠：退化为顺序下载。
    return {
      rangeSupported: false,
      totalSize: encoding ? null : parseContentLength(response),
      fileName,
    };
  } finally {
    await cancelResponse(response);
  }
}

/**
 * 下载入口：先探测，再按 PCL 的策略决定使用自适应分段（>=4 MiB 且支持 Range）或顺序下载。
 * @param {object} options
 * @param {string} options.url
 * @param {{write:(position:number,data:Uint8Array)=>Promise<void>,close:(size?:number)=>Promise<void>}} options.sink
 */
export async function downloadFile({
  url,
  sink,
  threads = EngineConfig.maxThreads,
  signal,
  onProgress,
  onLog,
}) {
  const report = (patch) => safeCall(onProgress, { url, ...patch });
  const log = (message) => safeCall(onLog, message);

  const probe = await probeSource(url, { signal });
  const totalSize = probe.totalSize;
  const mode = probe.rangeSupported && totalSize !== null && totalSize >= EngineConfig.smallFileThreshold
    ? 'adaptive'
    : 'sequential';

  log(
    `探测结果：${probe.rangeSupported ? '支持 Range' : '不支持 Range'}，` +
    `大小 ${totalSize == null ? '未知' : formatBytes(totalSize)}，` +
    `使用${mode === 'adaptive' ? `分段下载（最多 ${clamp(Math.trunc(threads) || 1, 1, EngineConfig.maxThreads)} 线程）` : '单线程顺序下载'}`,
  );

  if (probe.rangeSupported && totalSize === 0) {
    await sink.close(0);
    report({ phase: 'done', downloaded: 0, total: 0, speed: 0, active: 0, done: true });
    return { mode: 'empty', totalSize: 0, fileName: probe.fileName || '' };
  }

  if (mode === 'adaptive') {
    await downloadAdaptive(url, {
      totalSize,
      maxThreads: clamp(Math.trunc(threads) || 1, 1, EngineConfig.maxThreads),
      sink,
      signal,
      onProgress: report,
      onLog: log,
    });
  } else {
    await downloadSequential(url, {
      totalSizeHint: probe.rangeSupported ? totalSize : null,
      sink,
      signal,
      onProgress: report,
      onLog: log,
    });
  }

  return { mode, totalSize, fileName: probe.fileName || '' };
}

async function downloadSequential(url, { totalSizeHint, sink, signal, onProgress, onLog }) {
  let response;
  try {
    response = await fetch(url, {
      method: 'GET',
      signal,
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'follow',
    });
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new DownloadError(`无法连接下载地址：${error?.message || error}`);
  }
  if (!response.ok) {
    await cancelResponse(response);
    throw new DownloadError(`服务器返回 HTTP ${response.status} ${response.statusText || ''}`.trim());
  }

  const encoding = contentEncoding(response);
  const total = encoding ? null : (parseContentLength(response) ?? totalSizeHint ?? null);
  const reader = response.body?.getReader();
  let downloaded = 0;
  let lastReportAt = 0;
  let lastSampleAt = performance.now();
  let lastSampleBytes = 0;
  try {
    if (!reader) {
      const buffer = new Uint8Array(await response.arrayBuffer());
      if (buffer.byteLength > 0) await sink.write(0, buffer);
      downloaded = buffer.byteLength;
    } else {
      while (true) {
        const { done, value } = await readWithTimeout(reader, EngineConfig.readTimeoutMs, signal);
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        await sink.write(downloaded, value);
        downloaded += value.byteLength;
        const now = performance.now();
        if (now - lastReportAt >= EngineConfig.progressIntervalMs) {
          const elapsed = Math.max(0.001, (now - lastSampleAt) / 1000);
          const speed = Math.max(0, (downloaded - lastSampleBytes) / elapsed);
          lastReportAt = now;
          lastSampleAt = now;
          lastSampleBytes = downloaded;
          safeCall(onProgress, {
            phase: 'sequential',
            downloaded,
            total,
            speed,
            active: 1,
            done: false,
          });
        }
      }
    }
    if (total !== null && total >= 0 && downloaded !== total) {
      throw new DownloadError(`下载不完整：已接收 ${downloaded} 字节，应为 ${total} 字节`);
    }
    await sink.close(downloaded);
    safeCall(onProgress, { phase: 'done', downloaded, total: total ?? downloaded, speed: 0, active: 0, done: true });
  } finally {
    if (reader) {
      try {
        await reader.cancel();
      } catch {
        // 忽略
      }
    }
  }
}

class SegmentChannel {
  constructor() {
    this._items = [];
    this._waiters = [];
    this._closed = false;
  }

  push(item) {
    if (this._closed) return false;
    if (this._waiters.length > 0) {
      const waiter = this._waiters.shift();
      waiter(item);
    } else {
      this._items.push(item);
    }
    return true;
  }

  close() {
    if (this._closed) return;
    this._closed = true;
    const waiters = this._waiters.splice(0);
    for (const waiter of waiters) waiter(null);
  }

  take(signal) {
    if (this._items.length > 0) return Promise.resolve(this._items.shift());
    if (this._closed || signal?.aborted) return Promise.resolve(null);
    return new Promise((resolve) => {
      const waiter = (value) => {
        signal?.removeEventListener('abort', onAbort);
        resolve(value);
      };
      const onAbort = () => {
        this._waiters = this._waiters.filter((item) => item !== waiter);
        resolve(null);
      };
      this._waiters.push(waiter);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }
}

class DownloadSegment {
  constructor(id, start, end) {
    this.id = id;
    this.start = start;
    this.end = end;
    this.downloaded = 0;
    this.failureCount = 0;
    this.lastRateSampleAt = 0;
  }

  get remaining() {
    return this.end - this.start - this.downloaded + 1;
  }

  get currentOffset() {
    return this.start + this.downloaded;
  }
}

async function downloadAdaptive(url, { totalSize, maxThreads, sink, signal, onProgress, onLog }) {
  const internalAbort = new AbortController();
  const linkedSignal = signal
    ? AbortSignal.any([signal, internalAbort.signal])
    : internalAbort.signal;

  const channel = new SegmentChannel();
  const segmentCount = (() => {
    const count = clamp(
      Math.ceil(totalSize / EngineConfig.targetSegmentSize),
      1,
      EngineConfig.maxSegmentCount,
    );
    const segmentSize = Math.ceil(totalSize / count);
    let id = 0;
    for (let start = 0; start < totalSize; start += segmentSize) {
      const end = Math.min(totalSize - 1, start + segmentSize - 1);
      channel.push(new DownloadSegment(++id, start, end));
    }
    return id;
  })();

  let outstanding = segmentCount;
  let nextSegmentId = segmentCount;
  let downloaded = 0;
  let activeConnections = 0;
  let lastProgressAt = performance.now();
  let lastProgressBytes = 0;
  let lastReportAt = 0;
  let lastSpeed = 0;
  let firstFailure = null;

  const activeRates = new Map();
  const completedRates = [];

  const workerCount = clamp(Math.min(segmentCount, maxThreads), 1, EngineConfig.maxThreads);
  safeCall(onLog, `分段计划：${segmentCount} 段，每段约 ${formatBytes(Math.ceil(totalSize / segmentCount))}，${workerCount} 个并发连接`);

  const workerIds = Array.from({ length: workerCount }, (_, i) => i + 1);

  const reportProgress = (force = false) => {
    if (signal?.aborted) return;
    const now = performance.now();
    if (!force && now - lastReportAt < EngineConfig.progressIntervalMs) return;
    const elapsed = Math.max(0.001, (now - lastProgressAt) / 1000);
    const speed = Math.max(0, (downloaded - lastProgressBytes) / elapsed);
    if (elapsed >= 0.05) {
      lastSpeed = speed;
      lastProgressAt = now;
      lastProgressBytes = downloaded;
    }
    lastReportAt = now;
    safeCall(onProgress, {
      phase: 'adaptive',
      downloaded,
      total: totalSize,
      speed: lastSpeed,
      active: activeConnections,
      segmentCount,
      expandedSegmentCount: nextSegmentId,
      done: false,
    });
  };

  const isSignificantlySlow = (segment, attemptBytes, elapsedSeconds, now) => {
    if (segment.remaining < EngineConfig.minimumRestartRemaining) return false;
    if (elapsedSeconds * 1000 < EngineConfig.slowCheckMs) return false;

    let rates = [];
    for (const [id, sample] of activeRates) {
      if (id !== segment.id && now - sample.updatedAt <= 2000 && sample.rate > 0) {
        rates.push(sample.rate);
      }
    }
    if (rates.length === 0) rates = completedRates.filter((rate) => rate > 0);
    if (rates.length === 0) return false;

    rates.sort((a, b) => a - b);
    const median = rates[rates.length >> 1];
    const fastest = rates[rates.length - 1];
    const ownRate = attemptBytes / elapsedSeconds;

    const hasClearlyFaster =
      fastest >= EngineConfig.clearlyFastBytesPerSecond && ownRate * 4 < fastest;
    const relativelySlow =
      median >= EngineConfig.clearlyFastBytesPerSecond && ownRate * 4 < median;
    const absolutelySlow =
      ownRate < EngineConfig.slowSpeedBytesPerSecond && hasClearlyFaster;
    return relativelySlow || absolutelySlow;
  };

  const reportRateAndProgress = (segment, attemptBytes, attemptStartAt) => {
    const now = performance.now();
    const elapsedSeconds = Math.max(0.001, (now - attemptStartAt) / 1000);
    if (now - segment.lastRateSampleAt >= 500) {
      segment.lastRateSampleAt = now;
      const rate = attemptBytes / elapsedSeconds;
      activeRates.set(segment.id, { rate, updatedAt: now });
      if (isSignificantlySlow(segment, attemptBytes, elapsedSeconds, now)) {
        throw new SlowSegmentError('分段速度明显低于其他连接');
      }
    }
    reportProgress(false);
  };

  const recoverSegment = (segment, error) => {
    const retryable =
      error instanceof SlowSegmentError ||
      error instanceof RetryableError ||
      error instanceof TypeError ||
      (error instanceof Error && !(error instanceof RangeUnsupportedError) && !isAbortError(error));
    if (!retryable) return false;
    segment.failureCount += 1;
    if (segment.failureCount > EngineConfig.maxSegmentRetries || segment.remaining <= 0) return false;

    if (
      segment.remaining >= EngineConfig.slowSplitThreshold &&
      nextSegmentId < EngineConfig.maxExpandedSegmentCount
    ) {
      const splitStart = segment.currentOffset + Math.floor(segment.remaining / 2);
      const split = new DownloadSegment(nextSegmentId + 1, splitStart, segment.end);
      nextSegmentId += 1;
      segment.end = splitStart - 1;
      outstanding += 1;
      channel.push(segment);
      channel.push(split);
      safeCall(onLog, `分段 ${segment.id} 重试并拆分为 ${segment.id} 与 ${split.id}`);
    } else {
      channel.push(segment);
    }
    return true;
  };

  const downloadSegment = async (segment) => {
    const attemptStartAt = performance.now();
    let attemptBytes = 0;
    activeConnections += 1;
    let reader;
    try {
      let response;
      try {
        response = await fetch(url, {
          method: 'GET',
          headers: { Range: `bytes=${segment.currentOffset}-${segment.end}` },
          signal: linkedSignal,
          credentials: 'omit',
          cache: 'no-store',
          redirect: 'follow',
        });
      } catch (error) {
        if (isAbortError(error)) throw error;
        throw new RetryableError(`分段请求失败：${error?.message || error}`);
      }

      if (response.status !== 206) {
        await cancelResponse(response);
        if (response.status === 200) {
          throw new RangeUnsupportedError('服务器未按 Range 返回分段（HTTP 200）');
        }
        throw new DownloadError(`分段请求失败：HTTP ${response.status} ${response.statusText || ''}`.trim());
      }
      const contentRange = parseContentRange(response.headers.get('content-range'));
      if (
        !contentRange ||
        contentRange.from !== segment.currentOffset ||
        contentRange.to !== segment.end ||
        contentRange.total !== totalSize
      ) {
        await cancelResponse(response);
        throw new RangeUnsupportedError('服务器返回的 Content-Range 与请求分段不一致');
      }
      if (contentEncoding(response)) {
        await cancelResponse(response);
        throw new RangeUnsupportedError('分段响应包含 Content-Encoding，无法按字节位置写入');
      }

      reader = response.body?.getReader();
      if (!reader) throw new RetryableError('响应没有可读数据流');

      while (segment.remaining > 0) {
        const { done, value } = await readWithTimeout(reader, EngineConfig.readTimeoutMs, linkedSignal);
        if (done) break;
        if (!value || value.byteLength === 0) continue;

        const length = Math.min(value.byteLength, segment.remaining);
        const chunk = length === value.byteLength ? value : value.subarray(0, length);
        await sink.write(segment.currentOffset, chunk);

        segment.downloaded += length;
        attemptBytes += length;
        downloaded += length;
        reportRateAndProgress(segment, attemptBytes, attemptStartAt);
      }

      if (segment.remaining > 0) {
        throw new RetryableError(`分段 ${segment.id} 提前结束，剩余 ${segment.remaining} 字节`);
      }
      const rate = attemptBytes / Math.max(0.001, (performance.now() - attemptStartAt) / 1000);
      completedRates.push(rate);
      if (completedRates.length > 8) completedRates.shift();
    } finally {
      activeRates.delete(segment.id);
      if (reader) {
        try {
          await reader.cancel();
        } catch {
          // 忽略
        }
      }
      activeConnections -= 1;
      reportProgress(true);
    }
  };

  const worker = async () => {
    while (true) {
      const segment = await channel.take(linkedSignal);
      if (!segment) return;
      try {
        await downloadSegment(segment);
        outstanding -= 1;
        if (outstanding === 0) channel.close();
      } catch (error) {
        if (firstFailure) return;
        if (signal?.aborted) return;
        if (error instanceof RangeUnsupportedError) {
          firstFailure = error;
          channel.close();
          internalAbort.abort(error);
          return;
        }
        if (recoverSegment(segment, error)) {
          try {
            await sleep(Math.floor(250 + Math.random() * 750), linkedSignal);
          } catch {
            return;
          }
          continue;
        }
        firstFailure = error instanceof Error ? error : new DownloadError(String(error));
        channel.close();
        internalAbort.abort(firstFailure);
        return;
      }
    }
  };

  try {
    await Promise.all(workerIds.map(() => worker()));
  } catch (error) {
    if (!firstFailure) firstFailure = error;
  }

  if (signal?.aborted) throw makeAbortError(signal.reason);
  if (firstFailure) throw firstFailure;
  if (downloaded !== totalSize) {
    throw new DownloadError(`分段下载不完整：已写入 ${downloaded} 字节，应为 ${totalSize} 字节`);
  }

  await sink.close(totalSize);
  safeCall(onProgress, {
    phase: 'done',
    downloaded,
    total: totalSize,
    speed: 0,
    active: 0,
    segmentCount,
    expandedSegmentCount: nextSegmentId,
    done: true,
  });
}
