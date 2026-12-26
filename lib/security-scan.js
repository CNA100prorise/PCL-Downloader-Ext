// 下载完成后的安全扫描核心逻辑（纯函数，不直接依赖 Chrome API，便于单元测试）。
// 扫描分两层：
// 1. 扩展内置：Magika 文件类型识别（只读文件头尾各 4 KiB）+ 文件名伪装启发式；
// 2. 本地扫描助手（127.0.0.1，可选）：YARA-X 规则 + pefile + LnkParse3 + oletools；
// 3. 高级设置可选：360 云查 V2（MD5/SHA1 签名查询）+ 自定义安全服务（原始文件上传 + JSON 判定规则）。

import { hashFile, md5Hex } from './hash.js';

export const SECURITY_MODES = Object.freeze({
  auto: 'auto',
  ask: 'ask',
  off: 'off',
});

export const SECURITY_MODE_SETTING_KEY = 'pcl-downloader-ext.security-mode';
export const SECURITY_HELPER_URL_KEY = 'pcl-downloader-ext.security-helper-url';
export const SECURITY_ADVANCED_KEY = 'pcl-downloader-ext.security-advanced.v1';
export const SECURITY_MODE_DEFAULT = SECURITY_MODES.ask;
export const SECURITY_HELPER_URL_DEFAULT = 'http://127.0.0.1:47821/scan';
export const SECURITY_SCAN_TIMEOUT_MS = 45_000;
export const CLOUD_360_DEFAULT_ENDPOINT = 'https://api.f.360.cn/files/std/v2/cloud_safe_info';

/** 送给本地助手的最大采样体积：超过时只取头 48 MiB + 尾 16 MiB。 */
export const HELPER_SAMPLE_MAX_BYTES = 64 * 1024 * 1024;
export const HELPER_SAMPLE_HEAD_BYTES = 48 * 1024 * 1024;
export const HELPER_SAMPLE_TAIL_BYTES = 16 * 1024 * 1024;

/** Magika 模型只看开头/结尾各 4 KiB；块大小与模型配置一致。 */
export const MAGIKA_BLOCK_BYTES = 4096;

export const VERDICTS = Object.freeze({
  clean: 'clean',
  suspicious: 'suspicious',
  malicious: 'malicious',
  unknown: 'unknown',
});

/** 下载后需要重点留意的高风险扩展名（不自动等于恶意，交给扫描与用户判断）。 */
export const RISKY_EXTENSIONS = new Set([
  'exe', 'dll', 'sys', 'scr', 'com', 'pif', 'cpl', 'ocx', 'drv',
  'msi', 'msp', 'mst', 'msc', 'hta', 'hha', 'hhc',
  'bat', 'cmd', 'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'js', 'jse',
  'wsf', 'wsh', 'ws', 'wsc', 'vxd', 'lnk', 'url', 'reg', 'inf', 'scf',
  'jar', 'apk', 'iso', 'img', 'vhd', 'vhdx', 'chm', 'iqy', 'slk', 'xll',
]);

const SAFE_EXT_RE = /^(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|bmp|webp|txt|md|csv|mp3|mp4|mkv|avi|mov|zip|rar|7z|tar|gz|json|xml|html?|css)$/i;
const DOUBLE_EXT_RE = /\.([a-z0-9]{1,8})\s*\.(exe|dll|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|msi|reg|jar|cpl|msc)$/i;
const RISKY_EXT_TAIL_RE = /\.(exe|dll|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|msi|reg|jar|cpl|msc)[\s\u00a0\u200b-\u200f]+$/i;

/** 常见扩展名对应的 Magika 标签（只覆盖便于可靠判定的类别）。 */
export const EXT_EXPECTED_MAGIKA = Object.freeze({
  png: ['png'],
  jpg: ['jpeg'],
  jpeg: ['jpeg'],
  gif: ['gif'],
  bmp: ['bmp'],
  webp: ['webp'],
  pdf: ['pdf'],
  zip: ['zip'],
  rar: ['rar'],
  '7z': ['sevenzip'],
  gz: ['gzip'],
  tar: ['tar'],
  doc: ['ole', 'doc'],
  docx: ['docx', 'zip'],
  xls: ['ole', 'xls'],
  xlsx: ['xlsx', 'zip'],
  ppt: ['ole', 'ppt'],
  pptx: ['pptx', 'zip'],
  exe: ['pebin'],
  dll: ['pebin'],
  sys: ['pebin'],
  scr: ['pebin'],
  cpl: ['pebin'],
  ocx: ['pebin'],
  msi: ['msi'],
  lnk: ['lnk'],
  bat: ['batch'],
  cmd: ['batch'],
  ps1: ['powershell'],
  sh: ['shell'],
  js: ['javascript'],
  apk: ['apk'],
  jar: ['jar'],
  iso: ['iso'],
});

const MAGIKA_GENERIC_LABELS = new Set(['unknown', 'txt', 'text', 'empty']);

export const MAGIKA_LABEL_NAMES = Object.freeze({
  txt: '纯文本',
  pebin: 'Windows 可执行文件 (PE)',
  elf: 'Linux 可执行文件 (ELF)',
  lnk: 'Windows 快捷方式 (LNK)',
  msi: 'Windows 安装包 (MSI)',
  batch: '批处理脚本',
  powershell: 'PowerShell 脚本',
  shell: 'Shell 脚本',
  javascript: 'JavaScript 脚本',
  pdf: 'PDF 文档',
  png: 'PNG 图片',
  jpeg: 'JPEG 图片',
  zip: 'ZIP 压缩包',
  rar: 'RAR 压缩包',
  sevenzip: '7z 压缩包',
  docx: 'Word 文档',
  xlsx: 'Excel 表格',
  pptx: 'PowerPoint 演示文稿',
  iso: '光盘镜像 (ISO)',
  apk: 'Android 安装包 (APK)',
  jar: 'Java 归档 (JAR)',
});

/** 高级设置默认值：保持原有默认行为（不改任何内置阈值）。 */
export function defaultAdvancedSecurityConfig() {
  return {
    magikaEnabled: true,
    magikaThreshold: 50, // 百分比 0–100，与置信度 score*100 比较
    magikaMismatchSeverity: 'suspicious', // suspicious | malicious
    filenameCheckEnabled: true,
    filenameSeverity: 'suspicious',
    helperEnabled: true,
    helperTimeoutSec: 45,
    helperFailAction: 'ignore', // ignore | suspicious | malicious
    unknownAction: 'save', // save | suspicious | malicious
    externalFailAction: 'ignore', // ignore | suspicious | malicious
    cloud360: {
      enabled: false,
      appid: '',
      secret: '',
      endpoint: CLOUD_360_DEFAULT_ENDPOINT,
      maliciousLevel: 70,
      suspiciousLevel: 50,
      timeoutSec: 15,
    },
    custom: {
      enabled: false,
      label: '自定义安全服务',
      endpoint: '',
      verdictPath: 'verdict',
      maliciousRules: 'malicious',
      suspiciousRules: 'suspicious',
      unmatchedAction: 'clean', // clean | suspicious | malicious
      timeoutSec: 15,
    },
  };
}

function pickEnum(value, options, fallback) {
  return typeof value === 'string' && options.includes(value) ? value : fallback;
}

function clampNumber(value, min, max, fallback) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

export function normalizeAdvancedSecurityConfig(raw) {
  const defaults = defaultAdvancedSecurityConfig();
  const src = raw && typeof raw === 'object' ? raw : {};
  const a = (key, fallback) => (typeof src[key] === 'boolean' ? src[key] : fallback);
  const c360 = src.cloud360 && typeof src.cloud360 === 'object' ? src.cloud360 : {};
  const customRaw = src.custom && typeof src.custom === 'object' ? src.custom : {};
  const customLabel = typeof customRaw.label === 'string' && customRaw.label.trim()
    ? customRaw.label.trim().slice(0, 40)
    : defaults.custom.label;
  return {
    magikaEnabled: a('magikaEnabled', defaults.magikaEnabled),
    magikaThreshold: clampNumber(src.magikaThreshold, 0, 100, defaults.magikaThreshold),
    magikaMismatchSeverity: pickEnum(src.magikaMismatchSeverity, ['suspicious', 'malicious'], defaults.magikaMismatchSeverity),
    filenameCheckEnabled: a('filenameCheckEnabled', defaults.filenameCheckEnabled),
    filenameSeverity: pickEnum(src.filenameSeverity, ['suspicious', 'malicious'], defaults.filenameSeverity),
    helperEnabled: a('helperEnabled', defaults.helperEnabled),
    helperTimeoutSec: clampNumber(src.helperTimeoutSec, 3, 180, defaults.helperTimeoutSec),
    helperFailAction: pickEnum(src.helperFailAction, ['ignore', 'suspicious', 'malicious'], defaults.helperFailAction),
    unknownAction: pickEnum(src.unknownAction, ['save', 'suspicious', 'malicious'], defaults.unknownAction),
    externalFailAction: pickEnum(src.externalFailAction, ['ignore', 'suspicious', 'malicious'], defaults.externalFailAction),
    cloud360: {
      enabled: typeof c360.enabled === 'boolean' ? c360.enabled : false,
      appid: typeof c360.appid === 'string' ? c360.appid.trim() : '',
      secret: typeof c360.secret === 'string' ? c360.secret.trim() : '',
      endpoint: typeof c360.endpoint === 'string' && c360.endpoint.trim()
        ? c360.endpoint.trim()
        : CLOUD_360_DEFAULT_ENDPOINT,
      maliciousLevel: clampNumber(c360.maliciousLevel, 0, 100, defaults.cloud360.maliciousLevel),
      suspiciousLevel: clampNumber(c360.suspiciousLevel, 0, 100, defaults.cloud360.suspiciousLevel),
      timeoutSec: clampNumber(c360.timeoutSec, 1, 120, defaults.cloud360.timeoutSec),
    },
    custom: {
      enabled: typeof customRaw.enabled === 'boolean' ? customRaw.enabled : false,
      label: customLabel,
      endpoint: typeof customRaw.endpoint === 'string' ? customRaw.endpoint.trim() : '',
      verdictPath: typeof customRaw.verdictPath === 'string' && customRaw.verdictPath.trim()
        ? customRaw.verdictPath.trim()
        : defaults.custom.verdictPath,
      maliciousRules: typeof customRaw.maliciousRules === 'string' && customRaw.maliciousRules.trim()
        ? customRaw.maliciousRules.trim()
        : defaults.custom.maliciousRules,
      suspiciousRules: typeof customRaw.suspiciousRules === 'string' && customRaw.suspiciousRules.trim()
        ? customRaw.suspiciousRules.trim()
        : defaults.custom.suspiciousRules,
      unmatchedAction: pickEnum(customRaw.unmatchedAction, ['clean', 'suspicious', 'malicious'], defaults.custom.unmatchedAction),
      timeoutSec: clampNumber(customRaw.timeoutSec, 1, 120, defaults.custom.timeoutSec),
    },
  };
}

/** 读取 JSON 路径，如 "verdict"、"result.risk"、"data.results[0].info.level"。 */
export function readJsonPath(root, pathText) {
  if (!pathText || typeof pathText !== 'string') return undefined;
  const text = pathText.trim().replace(/^\$\.?/, '');
  if (!text) return undefined;
  const tokens = [];
  const re = /([^.[\]]+)|\[(\d+)\]/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m[1] !== undefined) tokens.push(m[1]);
    else tokens.push(Number(m[2]));
  }
  let cur = root;
  for (const token of tokens) {
    if (cur === null || cur === undefined) return undefined;
    if (typeof cur !== 'object') return undefined;
    cur = cur[token];
  }
  return cur;
}

export function splitRuleList(rulesText) {
  return String(rulesText || '')
    .split(/[,，]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function matchSingleRule(value, ruleRaw) {
  const rule = ruleRaw.trim();
  if (!rule) return false;
  if (rule === '*') return true;
  const numeric = /^(>=|<=|>|<|==|=)\s*(-?\d+(?:\.\d+)?)$/.exec(rule);
  if (numeric && Number.isFinite(Number(value)) && String(value).trim() !== '') {
    const target = Number(numeric[2]);
    const num = Number(value);
    switch (numeric[1]) {
      case '>=': return num >= target;
      case '<=': return num <= target;
      case '>': return num > target;
      case '<': return num < target;
      default: return num === target;
    }
  }
  const lowerRule = rule.toLowerCase();
  if (lowerRule.startsWith('contains:')) {
    return String(value).toLowerCase().includes(lowerRule.slice('contains:'.length));
  }
  const expected = lowerRule.startsWith('=') ? lowerRule.slice(1) : lowerRule;
  return String(value).trim().toLowerCase() === expected.trim();
}

/** 判断字段值是否命中任一规则（支持字符串、数值比较、contains: 与通配符 *）。 */
export function matchesAnyRule(value, rulesText) {
  if (Array.isArray(value)) return value.some((item) => matchesAnyRule(item, rulesText));
  const rules = splitRuleList(rulesText);
  return rules.some((rule) => matchSingleRule(value, rule));
}

export function isSecurityMode(value) {
  return value === SECURITY_MODES.auto
    || value === SECURITY_MODES.ask
    || value === SECURITY_MODES.off;
}

export function resolveSecurityMode(stored) {
  const mode = stored?.[SECURITY_MODE_SETTING_KEY];
  return isSecurityMode(mode) ? mode : SECURITY_MODE_DEFAULT;
}

/** 把用户/默认值整理成 http(s) URL；根路径自动补 /scan。 */
export function normalizeHelperEndpoint(raw) {
  const text = typeof raw === 'string' ? raw.trim() : '';
  if (!text) return SECURITY_HELPER_URL_DEFAULT;
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    return SECURITY_HELPER_URL_DEFAULT;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return SECURITY_HELPER_URL_DEFAULT;
  }
  if (!parsed.pathname || parsed.pathname === '/') parsed.pathname = '/scan';
  return parsed.href;
}

export function helperHealthUrl(endpoint) {
  try {
    const url = new URL(normalizeHelperEndpoint(endpoint));
    url.pathname = '/health';
    url.search = '';
    return url.href;
  } catch {
    return 'http://127.0.0.1:47821/health';
  }
}

export function basenameOf(name) {
  return String(name || '').split(/[\\/]/).filter(Boolean).pop() || '';
}

export function getExtension(name) {
  const leaf = basenameOf(name);
  const idx = leaf.lastIndexOf('.');
  if (idx <= 0 || idx === leaf.length - 1) return '';
  return leaf.slice(idx + 1).toLowerCase();
}

export function magikaLabelName(label) {
  const key = String(label || '').toLowerCase();
  return MAGIKA_LABEL_NAMES[key] || key || '未知类型';
}

/** 仅靠文件名就能看出的高风险信号：双重扩展名、RLO 方向控制字符。 */
export function inspectFilename(fileName, options = {}) {
  const enabled = options?.enabled !== false;
  const severity = options?.severity === 'malicious' ? 'malicious' : 'suspicious';
  const threats = [];
  if (!enabled) return threats;
  const leaf = basenameOf(fileName);
  if (!leaf) return threats;

  const double = DOUBLE_EXT_RE.exec(leaf);
  if (double && SAFE_EXT_RE.test(double[1])) {
    threats.push({
      engine: 'filename',
      severity,
      name: 'double-extension',
      title: '文件名带双重扩展名',
      detail: `“${leaf}”看起来像 .${double[1]} 文件，但实际会按 .${double[2]} 打开，可能是伪装文件。`,
    });
  }

  if (/[\u202A-\u202E\u2066-\u2069]/.test(leaf)) {
    threats.push({
      engine: 'filename',
      severity,
      name: 'rtl-override',
      title: '文件名包含隐藏的方向控制字符',
      detail: '文件名里有 Unicode 双向控制字符，可能被用来伪装真实扩展名。',
    });
  }

  // 可执行扩展名后带空白，例如 "invoice.exe "（尾随空格绕过扩展名判断）
  if (RISKY_EXT_TAIL_RE.test(leaf)) {
    threats.push({
      engine: 'filename',
      severity,
      name: 'trailing-space-extension',
      title: '扩展名带尾随空白',
      detail: `“${leaf}”在可执行扩展名前带有空白，可能是绕过检查的伪装。`,
    });
  }
  return threats;
}

/**
 * 构造送给 Magika 的 8 KiB 样本：前 4 KiB + 后 4 KiB。
 * Magika 只会读取开头 4 KiB 和结尾 4 KiB，这样无需把整个大文件读进内存。
 */
export function buildMagikaSample(head, tail, fileSize) {
  const size = Number(fileSize) || 0;
  if (size <= MAGIKA_BLOCK_BYTES * 2) {
    return head instanceof Uint8Array ? head : new Uint8Array(0);
  }
  const out = new Uint8Array(MAGIKA_BLOCK_BYTES * 2);
  out.set(head.subarray(0, MAGIKA_BLOCK_BYTES), 0);
  out.set(tail.subarray(Math.max(0, tail.length - MAGIKA_BLOCK_BYTES)), MAGIKA_BLOCK_BYTES);
  return out;
}

/**
 * 根据 Magika 结果判断文件“真实类型”和扩展名是否矛盾。
 * options.threshold 为 0–1 的置信度阈值（默认 0.5）；options.severity 可选 suspicious / malicious。
 */
export function analyzeMagika(magika, fileName, options = {}) {
  const threshold = clampNumber(options?.threshold, 0, 1, 0.5);
  const severity = options?.severity === 'malicious' ? 'malicious' : 'suspicious';
  const threats = [];
  const notes = [];
  if (!magika || typeof magika.label !== 'string' || !magika.label) return { threats, notes };
  const label = magika.label.toLowerCase();
  const score = Number(magika.score) || 0;
  const ext = getExtension(fileName);
  const typeName = magikaLabelName(label);
  if (score > 0) notes.push(`内置识别：${typeName}（置信度 ${Math.round(score * 100)}%）`);

  // 常见可执行/脚本扩展名却识别为纯文本 → 可能只是改了扩展名的脚本/文档。
  if (['exe', 'dll', 'scr', 'msi', 'cpl', 'ocx', 'sys'].includes(ext) && label === 'txt') {
    threats.push({
      engine: 'magika',
      severity,
      name: 'fake-binary',
      title: '可执行扩展名实际是文本',
      detail: `文件扩展名是 .${ext}，但内容是纯文本，可能被篡改或伪装。`,
    });
    return { threats, notes };
  }

  if (MAGIKA_GENERIC_LABELS.has(label)) return { threats, notes };

  const expected = ext ? EXT_EXPECTED_MAGIKA[ext] : null;
  if (expected && !expected.includes(label)) {
    // 置信度低于阈值时不相信类型判断，避免误报。
    const ignoreForBinary = expected.includes('pebin') && (label === 'iso' || label === 'data');
    if (!ignoreForBinary && score >= threshold) {
      if (RISKY_EXTENSIONS.has(ext)) {
        threats.push({
          engine: 'magika',
          severity,
          name: 'type-mismatch',
          title: '扩展名与实际内容不符',
          detail: `扩展名是 .${ext}，实际内容更像 ${typeName}，可能被重命名或伪装。`,
        });
      } else {
        threats.push({
          engine: 'magika',
          severity,
          name: 'type-mismatch',
          title: '扩展名与实际内容不符',
          detail: `扩展名是 .${ext}，实际内容更像 ${typeName}，可能不是所声称的文件类型。`,
        });
      }
    }
  } else if (RISKY_EXTENSIONS.has(ext) && !expected && ['pdf', 'png', 'jpeg', 'zip', 'docx', 'xlsx', 'pptx'].includes(label)) {
    if (score >= threshold) {
      threats.push({
        engine: 'magika',
        severity,
        name: 'type-mismatch',
        title: '扩展名与实际内容不符',
        detail: `扩展名是 .${ext}，但内容更像 ${typeName}，可能被伪装。`,
      });
    }
  }
  return { threats, notes };
}

function normalizeSeverity(value) {
  if (value === 'malicious' || value === 'suspicious') return value;
  return 'suspicious';
}

/** 把本地助手返回的 JSON 统一成扩展内部结构。 */
export function normalizeHelperResult(raw) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('本地扫描助手返回了无效结果。');
  }
  if (raw.ok === false) {
    throw new Error(raw.error || '本地扫描助手返回失败。');
  }
  const threats = Array.isArray(raw.threats)
    ? raw.threats
        .filter((item) => item && typeof item === 'object')
        .map((item) => ({
          engine: String(item.engine || 'helper'),
          severity: normalizeSeverity(item.severity),
          name: String(item.name || item.title || 'threat'),
          title: String(item.title || item.name || '发现威胁'),
          detail: String(item.detail || ''),
        }))
    : [];
  const notes = Array.isArray(raw.notes)
    ? raw.notes.filter((n) => typeof n === 'string' && n).map(String)
    : [];
  const rawVerdict = raw.verdict;
  let verdict = VERDICTS.clean;
  if (threats.some((t) => t.severity === 'malicious') || rawVerdict === 'malicious') verdict = VERDICTS.malicious;
  else if (threats.some((t) => t.severity === 'suspicious') || rawVerdict === 'suspicious') verdict = VERDICTS.suspicious;
  return {
    ok: true,
    verdict,
    threats,
    notes,
    summary: typeof raw.summary === 'string' ? raw.summary : '',
    details: raw.details && typeof raw.details === 'object' ? raw.details : null,
    partial: Boolean(raw.partial),
  };
}

function dedupeThreats(threats) {
  const seen = new Set();
  const out = [];
  for (const threat of threats) {
    // 同一结论只保留一条（例如文件名检查与 YARA 都报“扩展名伪装”）。
    const key = `${threat.severity}|${threat.title}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(threat);
  }
  return out;
}

/**
 * 汇总扫描结果。
 * @param {object} input
 * @param {string} input.mode auto | ask | off
 * @param {string} input.fileName
 * @param {number} [input.size]
 * @param {object|null} [input.magika] 扩展内 Magika 结果（label/score/isText）
 * @param {object|null} [input.helper] normalizeHelperResult 之后的对象
 * @param {string|null} [input.magikaError]
 * @param {string|null} [input.helperError]
 * @param {object} [input.advanced] 高级设置（normalizeAdvancedSecurityConfig 或原始对象）
 * @param {object|null} [input.cloud360] scanWith360Cloud 结果或 {configured, ok:false, error}
 * @param {object|null} [input.custom] scanWithCustomService 结果或 {configured, ok:false, error}
 * @param {number} [input.durationMs]
 */
export function buildScanResult({
  mode = SECURITY_MODE_DEFAULT,
  fileName = '',
  size = 0,
  magika = null,
  helper = null,
  magikaError = null,
  helperError = null,
  advanced = undefined,
  cloud360 = null,
  custom = null,
  durationMs = 0,
  now = Date.now(),
} = {}) {
  if (mode === SECURITY_MODES.off) {
    return {
      mode,
      skipped: true,
      verdict: VERDICTS.unknown,
      summary: '未扫描（安全设置为“不处理”）',
      threats: [],
      notes: ['安全扫描已关闭，文件直接保存。'],
      engines: { magika: null, helper: null, helperOnline: false, cloud360: null, custom: null },
      fileName,
      size,
      durationMs: 0,
      scannedAt: now,
    };
  }

  const config = normalizeAdvancedSecurityConfig(advanced);
  const threats = [];
  const notes = [];

  if (!config.filenameCheckEnabled) {
    notes.push('文件名伪装检查已关闭（高级设置）。');
  } else {
    const filenameCheck = inspectFilename(fileName, { severity: config.filenameSeverity });
    threats.push(...filenameCheck);
    if (filenameCheck.length) notes.push('文件名检查发现可疑特征。');
  }

  const magikaUsed = Boolean(config.magikaEnabled && magika);
  if (!config.magikaEnabled) {
    notes.push('内置 Magika 类型识别已关闭（高级设置）。');
  } else if (magika) {
    const m = analyzeMagika(magika, fileName, {
      threshold: config.magikaThreshold / 100,
      severity: config.magikaMismatchSeverity,
    });
    threats.push(...m.threats);
    notes.push(...m.notes);
  } else if (magikaError) {
    notes.push(`内置类型识别失败：${magikaError}`);
  }

  const helperUsed = Boolean(config.helperEnabled && helper);
  if (!config.helperEnabled) {
    notes.push('本地扫描助手已关闭（高级设置）。');
  } else if (helper) {
    threats.push(...helper.threats);
    notes.push(`本地扫描助手已扫描${helper.partial ? '（大文件采样）' : ''}。`);
    notes.push(...helper.notes);
  } else if (helperError) {
    notes.push(`本地扫描助手不可用：${helperError}`);
    if (config.helperFailAction !== 'ignore') {
      const severity = config.helperFailAction === 'malicious' ? 'malicious' : 'suspicious';
      threats.push({
        engine: 'policy',
        severity,
        name: 'helper-unavailable',
        title: severity === 'malicious' ? '本地扫描助手不可用（判为危险）' : '本地扫描助手不可用（判为可疑）',
        detail: `高级设置要求助手不可用时判为${severity === 'malicious' ? '危险' : '可疑'}：${helperError}`,
      });
    }
  }

  function applyExternalResult(svc, label, engineKey) {
    if (!svc || !svc.configured) return false;
    if (svc.ok) {
      threats.push(...(svc.threats || []));
      notes.push(...(svc.notes || []));
      return true;
    }
    const reason = svc.error || '未知错误';
    notes.push(`${label}不可用：${reason}`);
    if (config.externalFailAction !== 'ignore') {
      const severity = config.externalFailAction === 'malicious' ? 'malicious' : 'suspicious';
      threats.push({
        engine: 'policy',
        severity,
        name: `${engineKey}-unavailable`,
        title: severity === 'malicious' ? `${label}不可用（判为危险）` : `${label}不可用（判为可疑）`,
        detail: `高级设置要求外部服务失败时判为${severity === 'malicious' ? '危险' : '可疑'}：${reason}`,
      });
    }
    return false;
  }

  const cloudUsed = applyExternalResult(cloud360, '360 云查', 'cloud360');
  const customUsed = applyExternalResult(custom, '自定义安全服务', 'custom');

  let merged = dedupeThreats(threats);
  let verdict = VERDICTS.unknown;
  if (merged.some((t) => t.severity === 'malicious')) verdict = VERDICTS.malicious;
  else if (merged.some((t) => t.severity === 'suspicious')) verdict = VERDICTS.suspicious;
  else if (magikaUsed || helperUsed || cloudUsed || customUsed) verdict = VERDICTS.clean;

  if (verdict === VERDICTS.unknown && config.unknownAction !== 'save') {
    const severity = config.unknownAction === 'malicious' ? 'malicious' : 'suspicious';
    merged = dedupeThreats([
      ...merged,
      {
        engine: 'policy',
        severity,
        name: 'scan-incomplete',
        title: severity === 'malicious' ? '扫描未完成（按高级设置判为危险）' : '扫描未完成（按高级设置判为可疑）',
        detail: '没有任何扫描引擎完成检查，高级设置要求将未完成视为风险。',
      },
    ]);
    verdict = severity;
  }

  let summary;
  if (verdict === VERDICTS.malicious) {
    const names = merged.filter((t) => t.severity === 'malicious').map((t) => t.title);
    summary = `发现危险：${names.slice(0, 2).join('；')}${names.length > 2 ? ` 等 ${names.length} 项` : ''}`;
  } else if (verdict === VERDICTS.suspicious) {
    const names = merged.filter((t) => t.severity === 'suspicious').map((t) => t.title);
    summary = `发现可疑：${names.slice(0, 2).join('；')}${names.length > 2 ? ` 等 ${names.length} 项` : ''}`;
  } else if (verdict === VERDICTS.clean) {
    const parts = [];
    if (magikaUsed) parts.push('内置类型识别');
    if (helperUsed) parts.push('本地扫描助手');
    if (cloudUsed) parts.push('360 云查');
    if (customUsed) parts.push(custom?.appLabel || config.custom.label);
    if (parts.length === 1 && parts[0] === '内置类型识别' && helperError && !helper) {
      summary = '未发现已知威胁（仅完成内置类型识别，本地助手未连接）';
    } else if (parts.length) {
      summary = `未发现已知威胁（${parts.join(' + ')}）`;
    } else {
      summary = '未发现已知威胁';
    }
  } else {
    summary = '扫描未完成，无法判断文件是否安全';
  }

  return {
    mode,
    skipped: false,
    verdict,
    summary,
    threats: merged,
    notes,
    engines: {
      magika: magikaUsed
        ? {
            label: magika.label,
            typeName: magikaLabelName(magika.label),
            score: Number(magika.score) || 0,
          }
        : null,
      helper: helperUsed
        ? { verdict: helper.verdict, threatCount: helper.threats.length, partial: helper.partial }
        : null,
      helperOnline: Boolean(helperUsed),
      cloud360: cloud360 && cloud360.configured
        ? (cloud360.ok
            ? { verdict: cloud360.verdict, level: cloud360.details?.level ?? null }
            : { error: cloud360.error || '不可用' })
        : null,
      custom: custom && custom.configured
        ? (custom.ok
            ? { verdict: custom.verdict, appLabel: custom.appLabel || config.custom.label }
            : { error: custom.error || '不可用' })
        : null,
    },
    advanced: {
      magikaThreshold: config.magikaThreshold,
      magikaMismatchSeverity: config.magikaMismatchSeverity,
      filenameSeverity: config.filenameSeverity,
      helperFailAction: config.helperFailAction,
      unknownAction: config.unknownAction,
      externalFailAction: config.externalFailAction,
      cloud360Enabled: config.cloud360.enabled,
      customEnabled: config.custom.enabled,
    },
    fileName,
    size,
    durationMs,
    scannedAt: now,
  };
}

/** 根据设置和扫描结论决定后续动作：skip / save / ask / block。 */
export function decideScanAction(mode, verdict) {
  if (mode === SECURITY_MODES.off) return 'skip';
  if (verdict === VERDICTS.malicious || verdict === VERDICTS.suspicious) {
    return mode === SECURITY_MODES.auto ? 'block' : 'ask';
  }
  return 'save';
}

export function formatBytesShort(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n < 0) return '未知';
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = n / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

/**
 * 调用本地扫描助手。大文件只上传头 48 MiB + 尾 16 MiB，并带上 partial 标记。
 * @returns {Promise<object>} normalizeHelperResult 结构
 */
export async function requestHelperScan({
  file,
  fileName,
  endpoint = SECURITY_HELPER_URL_DEFAULT,
  signal = undefined,
  fetchImpl = fetch,
  timeoutMs = SECURITY_SCAN_TIMEOUT_MS,
}) {
  if (!file) throw new Error('没有可扫描的文件。');
  const url = normalizeHelperEndpoint(endpoint);
  const controller = new AbortController();
  let timedOut = false;
  let settled = false;
  let rejectAbort;
  const abortPromise = new Promise((_, reject) => {
    rejectAbort = reject;
  });
  abortPromise.catch(() => {});
  const onAbort = () => {
    if (settled) return;
    if (timedOut) {
      const error = new Error(`本地扫描助手响应超时（${Math.round(timeoutMs / 1000)} 秒）`);
      error.code = 'SCAN_TIMEOUT';
      rejectAbort(error);
    } else {
      const error = new Error('下载已取消');
      error.name = 'AbortError';
      rejectAbort(error);
    }
  };
  if (signal) {
    if (signal.aborted) {
      controller.abort();
      onAbort();
    } else {
      signal.addEventListener('abort', onAbort, { once: true });
    }
  }
  controller.signal.addEventListener('abort', onAbort, { once: true });
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    const size = Number(file.size) || 0;
    const partial = size > HELPER_SAMPLE_MAX_BYTES;
    const body = partial
      ? new Blob([file.slice(0, HELPER_SAMPLE_HEAD_BYTES), file.slice(size - HELPER_SAMPLE_TAIL_BYTES, size)])
      : file;
    const headers = {
      'Content-Type': 'application/octet-stream',
      'X-Filename': encodeURIComponent(String(fileName || 'download.bin')),
      'X-Partial': partial ? '1' : '0',
      'X-Original-Size': String(size),
    };
    // Promise.race 保证即使底层 fetch 实现不响应 abort，超时/取消也会及时返回。
    const fetchTask = Promise.resolve().then(() =>
      fetchImpl(url, {
        method: 'POST',
        headers,
        body,
        signal: controller.signal,
      }),
    );
    fetchTask.catch(() => {});
    const response = await Promise.race([fetchTask, abortPromise]);
    if (!response.ok) {
      let detail = '';
      try {
        detail = (await Promise.race([response.text(), abortPromise])).slice(0, 200);
      } catch {
        // 忽略读取错误正文失败。
      }
      throw new Error(`本地扫描助手返回 HTTP ${response.status}${detail ? `：${detail}` : ''}`);
    }
    let raw;
    try {
      raw = await Promise.race([response.json(), abortPromise]);
    } catch (error) {
      if (error?.code === 'SCAN_TIMEOUT' || error?.name === 'AbortError') throw error;
      throw new Error('本地扫描助手返回的不是合法 JSON。');
    }
    const normalized = normalizeHelperResult(raw);
    if (partial) normalized.partial = true;
    return normalized;
  } catch (error) {
    if (error?.code === 'SCAN_TIMEOUT') throw new Error(error.message);
    if (timedOut) throw new Error(`本地扫描助手响应超时（${Math.round(timeoutMs / 1000)} 秒）`);
    if (error?.name === 'AbortError') throw error;
    const message = error instanceof Error ? error.message : String(error);
    if (/failed to fetch|networkerror|fetch failed|connection|ECONNREFUSED|Load failed/i.test(message)) {
      throw new Error('本地扫描助手未连接（127.0.0.1:47821）');
    }
    throw error;
  } finally {
    settled = true;
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onAbort);
    controller.signal.removeEventListener('abort', onAbort);
  }
}

/** 读取 /health 判断本地助手是否在线。 */
export async function fetchHelperHealth({ endpoint = SECURITY_HELPER_URL_DEFAULT, fetchImpl = fetch, timeoutMs = 3000 } = {}) {
  const url = helperHealthUrl(endpoint);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, { signal: controller.signal, cache: 'no-store' });
    if (!response.ok) return { online: false, error: `HTTP ${response.status}` };
    const json = await response.json();
    if (!json?.ok) return { online: false, error: '返回格式不匹配' };
    return { online: true, info: json };
  } catch (error) {
    return { online: false, error: error?.message || String(error) };
  } finally {
    clearTimeout(timer);
  }
}

/** Native messaging 主机名；由 scanner-helper/register-native-host.ps1 注册。 */
export const NATIVE_HOST_NAME = 'com.pcl.scan_helper';

function helperPortOf(endpoint) {
  try {
    const port = Number(new URL(normalizeHelperEndpoint(endpoint)).port);
    return Number.isInteger(port) && port >= 1024 && port <= 65535 ? port : 47821;
  } catch {
    return 47821;
  }
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function friendlyNativeError(message) {
  const text = String(message || '');
  if (/not found|not registered|Specified native messaging host/i.test(text)) {
    return '未注册本地助手启动器（com.pcl.scan_helper）';
  }
  if (/forbidden|not allowed|Access/i.test(text)) {
    return '浏览器不允许当前扩展调用本地助手启动器';
  }
  if (/communicating|exited|crash|closed/i.test(text)) {
    return '本地助手启动器运行失败';
  }
  return text || '无法调用本地助手启动器';
}

/**
 * 点击「启动本地助手」：先查 /health，在线则直接返回；离线时通过 native messaging
 * 启动器（native-host-launcher.cmd → native_host.py）在后台拉起便携助手并等待端口就绪。
 */
export async function startLocalHelper({
  chromeApi,
  endpoint = SECURITY_HELPER_URL_DEFAULT,
  fetchImpl = fetch,
  waitMs = 12000,
  pollMs = 300,
} = {}) {
  const url = normalizeHelperEndpoint(endpoint);
  const port = helperPortOf(url);
  let health = await fetchHelperHealth({ endpoint: url, fetchImpl, timeoutMs: 2500 });
  if (health.online) return { ok: true, alreadyOnline: true, online: true, port };

  if (!chromeApi?.runtime?.sendNativeMessage) {
    return {
      ok: false,
      error: '当前浏览器环境不支持启动本地助手',
      hint: '请手动双击 scanner-helper\\start-helper.cmd。',
    };
  }

  let nativeReply = null;
  let nativeError = null;
  try {
    nativeReply = await new Promise((resolve, reject) => {
      let settled = false;
      const done = (fn, value) => {
        if (settled) return;
        settled = true;
        fn(value);
      };
      try {
        const maybe = chromeApi.runtime.sendNativeMessage(
          NATIVE_HOST_NAME,
          { action: 'start', port },
          (response) => {
            const lastError = chromeApi.runtime.lastError;
            if (lastError) done(reject, new Error(lastError.message || String(lastError)));
            else done(resolve, response);
          },
        );
        if (maybe && typeof maybe.then === 'function') {
          maybe.then((value) => done(resolve, value), (error) => done(reject, error));
        }
      } catch (error) {
        done(reject, error);
      }
    });
  } catch (error) {
    nativeError = friendlyNativeError(error instanceof Error ? error.message : String(error));
  }
  if (nativeReply && nativeReply.ok === false) {
    const detail = nativeReply.status || nativeReply.error || 'unknown';
    nativeError = `启动器返回失败：${detail}`;
  }

  const effectiveWait = nativeError ? Math.min(waitMs, 1500) : waitMs;
  const deadline = Date.now() + Math.max(300, effectiveWait);
  do {
    await sleep(pollMs);
    health = await fetchHelperHealth({ endpoint: url, fetchImpl, timeoutMs: 1500 });
    if (health.online) {
      return {
        ok: true,
        alreadyOnline: false,
        viaNative: Boolean(nativeReply && nativeReply.ok !== false),
        online: true,
        port,
      };
    }
  } while (Date.now() < deadline);

  return {
    ok: false,
    error: nativeError || '本地助手没有在预期时间内就绪',
    hint: '请运行包内「复制到本机并打开Edge.cmd」或 scanner-helper\\register-native-host.ps1 注册启动器，也可手动双击 scanner-helper\\start-helper.cmd。',
  };
}

/* ---------- 高级设置：自定义安全服务 / 360 云查 V2 ---------- */

function makeCancelledError() {
  try {
    return new DOMException('下载已取消', 'AbortError');
  } catch {
    const error = new Error('下载已取消');
    error.name = 'AbortError';
    return error;
  }
}

function parseHttpEndpoint(raw, errorMessage) {
  const text = String(raw || '').trim();
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    throw new Error(errorMessage);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new Error(errorMessage);
  return parsed.href;
}

async function fetchWithTimeout(fetchImpl, url, init, { signal, timeoutMs, label }) {
  const controller = new AbortController();
  let timedOut = false;
  const onAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) controller.abort();
    else signal.addEventListener('abort', onAbort, { once: true });
  }
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  try {
    const response = await fetchImpl(url, { ...init, signal: controller.signal });
    return response;
  } catch (error) {
    if (timedOut) throw new Error(`${label} 请求超时（${Math.round(timeoutMs / 1000)} 秒）`);
    if (signal?.aborted || error?.name === 'AbortError') throw makeCancelledError();
    const message = error instanceof Error ? error.message : String(error);
    throw new Error(`${label} 请求失败：${message}`);
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onAbort);
  }
}

/**
 * 自定义安全服务：把文件（>64 MiB 只传头 48 MiB + 尾 16 MiB）POST 给用户提供的 HTTP 服务，
 * 按「判定字段路径 + 规则列表」自由判定。
 * 规则文本支持逗号分隔：malicious、=danger、>=70、<50、contains:木马、*。
 */
export async function scanWithCustomService({
  file,
  fileName,
  config,
  signal = undefined,
  fetchImpl = fetch,
} = {}) {
  const cfg = config && typeof config === 'object' ? config : {};
  const label = String(cfg.label || '').trim() || '自定义安全服务';
  const endpoint = parseHttpEndpoint(cfg.endpoint, '自定义安全服务地址无效（需 http:// 或 https://）');
  const verdictPath = String(cfg.verdictPath || 'verdict').trim() || 'verdict';
  const timeoutSec = clampNumber(cfg.timeoutSec, 1, 120, 15);
  const size = Number(file?.size) || 0;
  const partial = size > HELPER_SAMPLE_MAX_BYTES;
  const body = partial
    ? new Blob([file.slice(0, HELPER_SAMPLE_HEAD_BYTES), file.slice(size - HELPER_SAMPLE_TAIL_BYTES, size)])
    : file;

  const response = await fetchWithTimeout(
    fetchImpl,
    endpoint,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Filename': encodeURIComponent(String(fileName || 'download.bin')),
        'X-Partial': partial ? '1' : '0',
        'X-Original-Size': String(size),
      },
      body,
    },
    { signal, timeoutMs: timeoutSec * 1000, label },
  );
  if (!response.ok) {
    let detail = '';
    try {
      detail = (await response.text()).slice(0, 160);
    } catch {
      // 忽略。
    }
    throw new Error(`${label} 返回 HTTP ${response.status}${detail ? `：${detail}` : ''}`);
  }
  let raw;
  try {
    raw = await response.json();
  } catch {
    throw new Error(`${label} 返回的不是合法 JSON`);
  }
  const value = readJsonPath(raw, verdictPath);
  if (value === undefined) {
    throw new Error(`${label} 的 JSON 中找不到判定字段「${verdictPath}」`);
  }
  const maliciousHit = matchesAnyRule(value, cfg.maliciousRules);
  const suspiciousHit = !maliciousHit && matchesAnyRule(value, cfg.suspiciousRules);
  let verdict = VERDICTS.clean;
  if (maliciousHit) verdict = VERDICTS.malicious;
  else if (suspiciousHit) verdict = VERDICTS.suspicious;
  else if (cfg.unmatchedAction === 'malicious') verdict = VERDICTS.malicious;
  else if (cfg.unmatchedAction === 'suspicious') verdict = VERDICTS.suspicious;

  const valueText = typeof value === 'object'
    ? JSON.stringify(value).slice(0, 200)
    : String(value).slice(0, 200);
  let message = '';
  if (raw && typeof raw === 'object') {
    for (const key of ['message', 'reason', 'detail', 'msg']) {
      if (typeof raw[key] === 'string' && raw[key].trim()) {
        message = raw[key].trim().slice(0, 240);
        break;
      }
    }
  }
  const detailText = `${verdictPath} = ${valueText}${message ? `；${message}` : ''}`;
  const threats = [];
  const notes = [];
  if (verdict === VERDICTS.malicious) {
    threats.push({
      engine: 'custom',
      severity: 'malicious',
      name: 'custom-service-malicious',
      title: `${label}：判定为危险`,
      detail: detailText,
    });
  } else if (verdict === VERDICTS.suspicious) {
    threats.push({
      engine: 'custom',
      severity: 'suspicious',
      name: 'custom-service-suspicious',
      title: `${label}：判定为可疑`,
      detail: detailText,
    });
  } else {
    notes.push(`${label}：未报毒（${detailText}）`);
  }
  return {
    configured: true,
    ok: true,
    engine: 'custom',
    appLabel: label,
    verdict,
    threats,
    notes,
    details: { path: verdictPath, value, partial },
  };
}

export function level360Name(level) {
  const map = {
    10: '纯白（白名单收集）',
    20: '白',
    30: '灰白',
    40: '灰（未知）',
    50: '低疑似',
    60: '高疑似',
    70: '确认黑（病毒/木马）',
  };
  return map[level] || `level ${level}`;
}

/**
 * 360 文件安全信息云查服务 V2（https://ti.360.cn/doc/api/api-file/file-security-cloud-scan-v2/）。
 * 计算整文件 MD5 + SHA1，按官方签名规则调用并依据 level（10–70）按用户阈值判定。
 */
export async function scanWith360Cloud({
  file,
  fileName = '',
  config,
  signal = undefined,
  fetchImpl = fetch,
  now = Date.now,
  random = Math.random,
  chunkSize = 4 * 1024 * 1024,
} = {}) {
  const cfg = config && typeof config === 'object' ? config : {};
  const appid = String(cfg.appid || '').trim();
  const secret = String(cfg.secret || '').trim();
  if (!appid || !secret) throw new Error('360 云查未填写 APPID 或 Secret');
  const endpoint = parseHttpEndpoint(cfg.endpoint || CLOUD_360_DEFAULT_ENDPOINT, '360 云查地址无效（需 http:// 或 https://）');
  const timeoutSec = clampNumber(cfg.timeoutSec, 1, 120, 15);
  const maliciousLevel = clampNumber(cfg.maliciousLevel, 0, 100, 70);
  const suspiciousLevel = clampNumber(cfg.suspiciousLevel, 0, 100, 50);

  const { md5, sha1 } = await hashFile(file, { chunkSize, signal });
  if (signal?.aborted) throw makeCancelledError();

  const body = JSON.stringify({ data: [{ md5, sha1 }] });
  const bodyMd5 = md5Hex(body);
  const nonce = String(Math.floor((Number(random()) || 0) * 100000000) % 100000000).padStart(8, '0');
  const timestamp = String(Math.floor(Number(now()) / 1000));
  const signature = md5Hex(`${bodyMd5}${appid}${nonce}${timestamp}${secret}`).slice(16);

  const response = await fetchWithTimeout(
    fetchImpl,
    endpoint,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-360-Key': appid,
        'X-360-Nonce': nonce,
        'X-360-Timestamp': timestamp,
        'X-360-Signature': signature,
      },
      body,
    },
    { signal, timeoutMs: timeoutSec * 1000, label: '360 云查' },
  );
  if (!response.ok) {
    let detail = '';
    try {
      detail = (await response.text()).slice(0, 160);
    } catch {
      // 忽略。
    }
    throw new Error(`360 云查返回 HTTP ${response.status}${detail ? `：${detail}` : ''}`);
  }
  let raw;
  try {
    raw = await response.json();
  } catch {
    throw new Error('360 云查返回的不是合法 JSON');
  }
  if (String(raw?.code) !== '0') {
    throw new Error(`360 云查返回错误：${raw?.msg || raw?.message || `code=${raw?.code}`}`);
  }
  const results = Array.isArray(raw?.data?.results) ? raw.data.results : [];
  const hit = results.find((item) => String(item?.md5 || '').toLowerCase() === md5)
    || results.find((item) => String(item?.sha1 || '').toLowerCase() === sha1)
    || null;
  if (!hit) {
    return {
      configured: true,
      ok: true,
      engine: '360-cloud',
      verdict: VERDICTS.clean,
      threats: [],
      notes: ['360 云查未返回该文件的查询结果（可能尚未收录）。'],
      details: { md5, sha1 },
    };
  }
  const info = hit.info && typeof hit.info === 'object' ? hit.info : {};
  const level = Number(info.level);
  if (!Number.isFinite(level)) throw new Error('360 云查响应缺少 level 字段');
  const malware = typeof info.malware === 'string' ? info.malware : '';
  let typeDesc = '';
  if (Array.isArray(info.exts)) {
    const found = info.exts.find((item) => String(item?.key) === 'type_desc');
    if (found && typeof found.value === 'string') typeDesc = found.value;
  }
  const levelName = level360Name(level);
  const detail = `level ${level}（${levelName}）${malware ? `；木马名：${malware}` : ''}${typeDesc ? `；分类：${typeDesc}` : ''}`;
  const threats = [];
  const notes = [];
  let verdict = VERDICTS.clean;
  if (level >= maliciousLevel) {
    verdict = VERDICTS.malicious;
    threats.push({
      engine: '360-cloud',
      severity: 'malicious',
      name: '360-cloud-malicious',
      title: `360 云查：确认恶意（level ${level}）`,
      detail,
    });
  } else if (level >= suspiciousLevel) {
    verdict = VERDICTS.suspicious;
    threats.push({
      engine: '360-cloud',
      severity: 'suspicious',
      name: '360-cloud-suspicious',
      title: `360 云查：疑似威胁（level ${level}）`,
      detail,
    });
  } else {
    notes.push(`360 云查：${detail}`);
  }
  return {
    configured: true,
    ok: true,
    engine: '360-cloud',
    verdict,
    threats,
    notes,
    details: { md5, sha1, level, levelName, malware, typeDesc },
  };
}
