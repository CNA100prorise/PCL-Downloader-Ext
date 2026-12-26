import { filenameFromUrl, sanitizeFilename } from './downloader-core.js';

/** 1.0–1.3.x 的旧开关（布尔值），仅用于把旧用户的设置迁移到三态模式。 */
export const SLOW_PROMPT_SETTING_KEY = 'pcl-downloader-ext.slow-prompt-enabled';

/** 保存在 chrome.storage.local 的三态设置：每次询问 / 永不提醒 / 自动接管。 */
export const SLOW_MODE_SETTING_KEY = 'pcl-downloader-ext.slow-download-mode';
export const SLOW_DOWNLOAD_MODES = Object.freeze({
  ask: 'ask',
  never: 'never',
  auto: 'auto',
});
export const SLOW_DOWNLOAD_MODE_DEFAULT = SLOW_DOWNLOAD_MODES.ask;

export function isSlowDownloadMode(value) {
  return value === SLOW_DOWNLOAD_MODES.ask
    || value === SLOW_DOWNLOAD_MODES.never
    || value === SLOW_DOWNLOAD_MODES.auto;
}

/**
 * 解析三态设置：新 key 优先；没有新 key 时兼容旧的布尔开关
 * （旧开关显式 false → 永不提醒，否则按默认的每次询问）。
 */
export function resolveSlowDownloadMode(stored) {
  const mode = stored?.[SLOW_MODE_SETTING_KEY];
  if (isSlowDownloadMode(mode)) return mode;
  if (stored?.[SLOW_PROMPT_SETTING_KEY] === false) return SLOW_DOWNLOAD_MODES.never;
  return SLOW_DOWNLOAD_MODE_DEFAULT;
}

/**
 * 浏览器自带下载的慢速判定参数（全部使用二进制单位）。
 *
 * - 只观察已知总大小 ≥ 4 MiB 的下载；未知大小时至少收到 1 MiB 才可能提示。
 * - 前 10 秒为预热期；之后用最近至少 8 秒的滚动窗口计算平均速度。
 * - 平均速度低于 128 KiB/s 且下载仍在进行时询问一次，每个下载只询问一次。
 */
export const SLOW_DOWNLOAD_DEFAULTS = Object.freeze({
  minTotalBytes: 4 * 1024 * 1024,
  minUnknownBytes: 1 * 1024 * 1024,
  warmupMs: 10_000,
  windowMs: 8_000,
  slowBytesPerSecond: 128 * 1024,
  sampleTtlMs: 60_000,
});

function toBytes(value) {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? number : 0;
}

/** 返回可用于 HTTP Range 重下的 URL；blob:/data: 等地址返回空字符串。 */
export function pickDownloadUrl(item) {
  if (!item || typeof item !== 'object') return '';
  for (const raw of [item.finalUrl, item.url]) {
    if (typeof raw !== 'string' || !raw) continue;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return raw;
    } catch {
      // 忽略非法 URL，继续看下一个候选。
    }
  }
  return '';
}

/** Chrome 的 filename 是磁盘路径，通知和转交下载器时只使用最后一段文件名。 */
export function downloadDisplayName(item) {
  const rawPath = typeof item?.filename === 'string' ? item.filename : '';
  const leaf = rawPath
    .split(/[\\/]/)
    .filter(Boolean)
    .pop();
  if (leaf) return sanitizeFilename(leaf, 'download.bin');
  return filenameFromUrl(pickDownloadUrl(item), 'download.bin');
}

/**
 * 是否值得为该浏览器下载建立跟踪器。
 * 已暂停的下载不建立跟踪（恢复时 onChanged 会重新进入这里）。
 * 已知小于 4 MiB 的下载直接跳过；总大小未知（Chrome 里通常是 -1）先跟踪，评估时再判断。
 * 其他扩展（例如 Xget Now 重定向、FetchV）发起的 HTTP(S) 下载也要正常监控；
 * 只跳过本扩展自己的保存任务，避免 PCL 产出再次触发接管。
 */
export function isEligibleBrowserDownload(
  item,
  options = SLOW_DOWNLOAD_DEFAULTS,
  ownExtensionId = '',
) {
  if (!item || !Number.isFinite(item.id)) return false;
  if (item.state !== 'in_progress' || item.paused === true) return false;
  if (!pickDownloadUrl(item)) return false;
  if (
    ownExtensionId &&
    typeof item.byExtensionId === 'string' &&
    item.byExtensionId === ownExtensionId
  ) {
    return false;
  }
  const totalBytes = Number(item.totalBytes);
  if (Number.isFinite(totalBytes) && totalBytes > 0 && totalBytes < options.minTotalBytes) {
    return false;
  }
  return true;
}

export function createSlowDownloadTracker(item, now = Date.now(), options = SLOW_DOWNLOAD_DEFAULTS) {
  const totalBytes = Number(item.totalBytes);
  const bytes = toBytes(item.bytesReceived);
  return {
    id: item.id,
    url: pickDownloadUrl(item),
    filename: downloadDisplayName(item),
    totalBytes: Number.isFinite(totalBytes) && totalBytes > 0 ? totalBytes : -1,
    createdAt: now,
    bytes,
    samples: [{ at: now, bytes }],
    paused: false,
    prompted: false,
    speedBytesPerSecond: null,
  };
}

/**
 * 用本次 onChanged / 定时扫描带来的最新 item 更新跟踪器。
 *
 * 返回：
 * - `status`：finished / paused / warming-up / fast / slow / already-prompted
 *   / too-small / unknown-size / complete-enough
 * - `shouldPrompt`：本次是否应该弹出询问（同一下载只会为 true 一次）
 * - `speedBytesPerSecond`：滚动窗口平均速度；尚不够时间时为 null
 * - `finished`：下载已离开 in_progress，调用方可以删除跟踪器
 *
 * 该函数不接触任何 Chrome API，便于在 Node 里做确定性测试。
 */
export function evaluateSlowDownload(tracker, item, now = Date.now(), options = SLOW_DOWNLOAD_DEFAULTS) {
  const next = {
    ...tracker,
    samples: Array.isArray(tracker.samples) ? tracker.samples.map((sample) => ({ ...sample })) : [],
  };

  if (!item || item.state !== 'in_progress') {
    return { tracker: next, speedBytesPerSecond: null, shouldPrompt: false, finished: true, status: 'finished' };
  }

  const freshUrl = pickDownloadUrl(item);
  if (freshUrl) next.url = freshUrl;
  const freshName = downloadDisplayName(item);
  if (freshName) next.filename = freshName;
  const totalBytes = Number(item.totalBytes);
  if (Number.isFinite(totalBytes) && totalBytes > 0) next.totalBytes = totalBytes;

  const bytes = toBytes(item.bytesReceived);
  const wasPaused = tracker.paused === true;
  next.bytes = bytes;
  next.paused = item.paused === true;
  if (next.paused) {
    // 暂停期间速度是 0，不应触发慢速提醒。恢复后重新预热一个测量窗口。
    next.samples = [{ at: now, bytes }];
    next.speedBytesPerSecond = null;
    return { tracker: next, speedBytesPerSecond: null, shouldPrompt: false, finished: false, status: 'paused' };
  }
  if (wasPaused) {
    // 刚恢复：从这一秒开始重新计时，暂停时长不计入速度测量窗口。
    next.samples = [{ at: now, bytes }];
    next.createdAt = now;
    next.speedBytesPerSecond = null;
    return { tracker: next, speedBytesPerSecond: null, shouldPrompt: false, finished: false, status: 'warming-up' };
  }

  let sampleAt = now;
  const lastSample = next.samples.at(-1);
  if (lastSample && lastSample.at > sampleAt) sampleAt = lastSample.at;
  if (lastSample && lastSample.at === sampleAt) {
    lastSample.bytes = bytes;
  } else {
    next.samples.push({ at: sampleAt, bytes });
  }
  next.samples = next.samples.filter((sample) => sampleAt - sample.at <= options.sampleTtlMs);
  if (next.samples.length === 0) next.samples.push({ at: sampleAt, bytes });

  // 取“至少 windowMs 之前”的最新样本作为基线，得到近似滑动窗口的平均速度。
  let baseline = null;
  const cutoff = sampleAt - options.windowMs;
  for (let index = next.samples.length - 1; index >= 0; index -= 1) {
    if (next.samples[index].at <= cutoff) {
      baseline = next.samples[index];
      break;
    }
  }

  if (!baseline || sampleAt - next.createdAt < options.warmupMs) {
    next.speedBytesPerSecond = null;
    return { tracker: next, speedBytesPerSecond: null, shouldPrompt: false, finished: false, status: 'warming-up' };
  }

  const elapsedMs = sampleAt - baseline.at;
  const speed = Math.max(0, ((bytes - baseline.bytes) * 1000) / elapsedMs);
  next.speedBytesPerSecond = speed;

  if (next.prompted) {
    return { tracker: next, speedBytesPerSecond: speed, shouldPrompt: false, finished: false, status: 'already-prompted' };
  }
  if (next.totalBytes > 0 && next.totalBytes < options.minTotalBytes) {
    return { tracker: next, speedBytesPerSecond: speed, shouldPrompt: false, finished: false, status: 'too-small' };
  }
  if (next.totalBytes <= 0 && bytes < options.minUnknownBytes) {
    return { tracker: next, speedBytesPerSecond: speed, shouldPrompt: false, finished: false, status: 'unknown-size' };
  }
  if (next.totalBytes > 0 && bytes >= next.totalBytes) {
    return { tracker: next, speedBytesPerSecond: speed, shouldPrompt: false, finished: false, status: 'complete-enough' };
  }
  if (speed < options.slowBytesPerSecond) {
    next.prompted = true;
    return { tracker: next, speedBytesPerSecond: speed, shouldPrompt: true, finished: false, status: 'slow' };
  }
  return { tracker: next, speedBytesPerSecond: speed, shouldPrompt: false, finished: false, status: 'fast' };
}

/** 把浏览器的慢速下载转为扩展下载页的预填参数；页面会要求在用户手势中点击“开始下载”。 */
export function buildDownloaderHandoffUrl(baseUrl, { url, filename } = {}) {
  let target;
  try {
    target = new URL(baseUrl);
  } catch {
    throw new TypeError('无效的下载器页面地址');
  }
  target.search = '';
  target.hash = '';
  target.searchParams.set('source', 'slow-download');
  if (url) target.searchParams.set('url', url);
  if (filename) target.searchParams.set('filename', filename);
  return target.toString();
}
