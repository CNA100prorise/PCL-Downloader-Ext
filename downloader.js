import {
  EngineConfig,
  formatBytes,
  filenameFromUrl,
  sanitizeFilename,
} from './lib/downloader-core.js';
import {
  SLOW_DOWNLOAD_MODES,
  SLOW_MODE_SETTING_KEY,
  SLOW_PROMPT_SETTING_KEY,
  resolveSlowDownloadMode,
} from './lib/slow-download-watcher.js';
import { sendBackgroundMessage } from './lib/background-client.js';
import {
  SECURITY_ADVANCED_KEY,
  SECURITY_HELPER_URL_DEFAULT,
  SECURITY_HELPER_URL_KEY,
  SECURITY_MODE_SETTING_KEY,
  fetchHelperHealth,
  normalizeAdvancedSecurityConfig,
  normalizeHelperEndpoint,
  resolveSecurityMode,
} from './lib/security-scan.js';

const BACKGROUND_TARGET = 'pcl-background';
const POPUP_TARGET = 'pcl-popup';
const THREADS_STORAGE_KEY = 'pcl-downloader-ext.threads';
const DEFAULT_THREADS = 8;
const TAB_NAMES = ['download', 'progress', 'logs', 'security'];

function byId(id) {
  return document.getElementById(id);
}

const els = {
  form: byId('download-form'),
  url: byId('url'),
  filename: byId('filename'),
  threads: byId('threads'),
  threadsValue: byId('threads-value'),
  startBtn: byId('start-btn'),
  cancelBtn: byId('cancel-btn'),
  formHint: byId('form-hint'),
  phaseBadge: byId('phase-badge'),
  percent: byId('percent'),
  progressTrack: byId('progress-track'),
  progressFill: byId('progress-fill'),
  statProgress: byId('stat-progress'),
  statSpeed: byId('stat-speed'),
  statActive: byId('stat-active'),
  statSegments: byId('stat-segments'),
  result: byId('result'),
  log: byId('log'),
  handoffNotice: byId('handoff-notice'),
  slowModeOptions: byId('slow-mode-options'),
  slowModeInputs: Array.from(document.querySelectorAll('input[name="slow-mode"]')),
  securityInputs: Array.from(document.querySelectorAll('input[name="security-mode"]')),
  startHelperBtn: byId('start-helper-btn'),
  helperStatus: byId('helper-status'),
  helperActionMsg: byId('helper-action-msg'),
  securityMainView: byId('security-main-view'),
  securityAdvancedView: byId('security-advanced-view'),
  openSecurityAdvanced: byId('open-security-advanced'),
  closeSecurityAdvanced: byId('close-security-advanced'),
  saveAdvancedBtn: byId('save-advanced-btn'),
  resetAdvancedBtn: byId('reset-advanced-btn'),
  advancedStatus: byId('advanced-status'),
  advHelperEndpoint: byId('adv-helper-endpoint'),
  securityBox: byId('security-box'),
  securityBadge: byId('security-badge'),
  securitySummary: byId('security-summary'),
  securityThreats: byId('security-threats'),
  securityNotes: byId('security-notes'),
  version: byId('app-version'),
  tabButtons: Array.from(document.querySelectorAll('.pcl-tab')),
  tabPanels: Array.from(document.querySelectorAll('.tab-panel')),
  progressPanel: byId('panel-progress'),
  logPanel: byId('panel-logs'),
};

let latestState = null;
let lastStateKey = '';
let autoName = '';
let localResult = null;
let activeTab = 'download';

function isBusyState(state) {
  return state && (state.status === 'running' || state.status === 'saving');
}

function clampThreads(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return DEFAULT_THREADS;
  return Math.max(1, Math.min(EngineConfig.maxThreads, Math.round(number)));
}

function sendBackground(message) {
  return sendBackgroundMessage(
    (payload) => chrome.runtime.sendMessage(payload),
    { target: BACKGROUND_TARGET, ...message },
  );
}

function backgroundUnavailableMessage(error) {
  return `无法连接扩展后台：${readableError(error)}。请关闭弹窗后重新打开；若仍失败，请到 edge://extensions 重新加载扩展。`;
}

function stateKeyOf(state) {
  return `${state?.status || ''}|${state?.jobId || ''}|${state?.resultMessage || ''}|${state?.phase || ''}`;
}

/* ---------- 控件值 ---------- */

function syncThreadsDisplay() {
  const min = Number(els.threads.min) || 1;
  const max = Number(els.threads.max) || EngineConfig.maxThreads;
  const value = clampThreads(els.threads.value);
  els.threads.value = String(value);
  els.threadsValue.textContent = String(value);
  const ratio = max > min ? (value - min) / (max - min) : 0;
  els.threads.style.setProperty('--slider-fill', `${(ratio * 100).toFixed(2)}%`);
  els.threads.setAttribute('aria-valuetext', `${value} 个线程`);
  return value;
}

function activateTab(name, { focus = false } = {}) {
  const next = TAB_NAMES.includes(name) ? name : 'download';
  activeTab = next;
  for (const button of els.tabButtons) {
    const selected = button.dataset.tab === next;
    button.setAttribute('aria-selected', String(selected));
    button.tabIndex = selected ? 0 : -1;
    if (selected && focus) button.focus();
  }
  const panelId = `panel-${next}`;
  for (const panel of els.tabPanels) {
    panel.hidden = panel.id !== panelId;
  }
  if (next === 'logs') els.log.scrollTop = els.log.scrollHeight;
  if (next === 'security') refreshHelperStatus();
}

function initTabs() {
  els.tabButtons.forEach((button, index) => {
    button.addEventListener('click', () => activateTab(button.dataset.tab));
    button.addEventListener('keydown', (event) => {
      const count = els.tabButtons.length;
      let nextIndex = null;
      if (event.key === 'ArrowRight') nextIndex = (index + 1) % count;
      else if (event.key === 'ArrowLeft') nextIndex = (index - 1 + count) % count;
      else if (event.key === 'Home') nextIndex = 0;
      else if (event.key === 'End') nextIndex = count - 1;
      if (nextIndex === null) return;
      event.preventDefault();
      activateTab(els.tabButtons[nextIndex].dataset.tab, { focus: true });
    });
  });
  activateTab('download');
}

function syncAutoFileName() {
  const rawUrl = els.url.value.trim();
  const fallback = filenameFromUrl(rawUrl, '');
  const current = els.filename.value.trim();
  if (fallback) {
    if (!current || current === autoName) els.filename.value = fallback;
  }
  autoName = fallback;
}

function hydrateFromState(state) {
  const request = state?.request;
  if (!request || typeof request !== 'object') return;
  if (typeof request.url === 'string') els.url.value = request.url;
  if (typeof request.fileName === 'string') els.filename.value = request.fileName;
  const threads = clampThreads(request.threads);
  els.threads.value = String(threads);
  syncThreadsDisplay();
  autoName = filenameFromUrl(els.url.value.trim(), '');
}

function clearLocalResult() {
  if (!localResult) return;
  localResult = null;
  renderResult(latestState);
}

function setLocalResult(message, tone = 'error') {
  localResult = { message, tone };
  renderResult(latestState);
}

function readableError(error) {
  return error instanceof Error ? error.message : String(error);
}

/* ---------- 渲染 ---------- */

function setPercent(value) {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) {
    els.percent.textContent = '—';
    return;
  }
  const clamped = Math.max(0, Math.min(100, Number(value)));
  if (clamped >= 99.95) els.percent.textContent = '100%';
  else if (clamped <= 0.05) els.percent.textContent = '0%';
  else els.percent.textContent = `${clamped.toFixed(1)}%`;
}

function setProgressBar(percent) {
  if (percent === null || percent === undefined || !Number.isFinite(Number(percent))) {
    els.progressTrack.classList.add('indeterminate');
    els.progressFill.style.width = '';
    els.progressTrack.removeAttribute('aria-valuenow');
    return;
  }
  const clamped = Math.max(0, Math.min(100, Number(percent)));
  els.progressTrack.classList.remove('indeterminate');
  els.progressFill.style.width = `${clamped}%`;
  els.progressTrack.setAttribute('aria-valuenow', String(Math.round(clamped)));
}

function renderStats(state) {
  const progress = state?.progress && typeof state.progress === 'object' ? state.progress : null;
  const downloaded = Number(progress?.downloaded);
  const total = Number(progress?.total);

  let progressText = '0 B / 未知';
  if (Number.isFinite(downloaded) && downloaded > 0) {
    progressText =
      Number.isFinite(total) && total > 0
        ? `${formatBytes(downloaded)} / ${formatBytes(total)}`
        : formatBytes(downloaded);
  } else if (Number.isFinite(total) && total > 0) {
    progressText = `0 B / ${formatBytes(total)}`;
  }

  const speed = Math.max(0, Number(progress?.speed) || 0);
  els.statProgress.textContent = progressText;
  els.statSpeed.textContent = `${formatBytes(speed)}/s`;
  els.statActive.textContent = String(
    progress && Number.isFinite(Number(progress.active)) ? Number(progress.active) : 0,
  );

  let segmentsText = '—';
  if (progress) {
    if (Number.isFinite(Number(progress.segmentCount))) {
      const expanded = progress.expandedSegmentCount ?? progress.segmentCount;
      segmentsText = `${expanded} 段（计划 ${progress.segmentCount}）`;
    } else if (progress.phase === 'sequential' || (progress.done && !progress.segmentCount)) {
      segmentsText = '单线程';
    }
  }
  els.statSegments.textContent = segmentsText;
}

function renderResult(state) {
  let message = '';
  let tone = '';
  if (localResult) {
    message = localResult.message;
    tone = localResult.tone;
  } else if (state?.resultMessage) {
    message = state.resultMessage;
    tone = state.resultTone || '';
  }

  els.result.hidden = !message;
  if (message) {
    els.result.textContent = message;
    els.result.dataset.tone = tone;
  } else {
    els.result.textContent = '';
    delete els.result.dataset.tone;
  }
}

function renderLog(state) {
  const text = Array.isArray(state?.logs) ? state.logs.join('\n') : '';
  if (els.log.textContent === text) return;
  els.log.textContent = text;
  if (!els.logPanel.hidden) els.log.scrollTop = els.log.scrollHeight;
}

function renderState(state) {
  if (!state || typeof state !== 'object') return;
  latestState = state;

  const key = stateKeyOf(state);
  if (key !== lastStateKey) {
    localResult = null;
    lastStateKey = key;
  }

  els.phaseBadge.textContent = state.phase || '等待开始';
  els.phaseBadge.className = `badge ${state.phaseTone || 'idle'}`;

  const progress = state.progress && typeof state.progress === 'object' ? state.progress : null;
  const total = Number(progress?.total);
  let shownPercent = Number.isFinite(Number(state.percent)) ? Number(state.percent) : 0;
  if (state.status === 'running' && (!progress || !Number.isFinite(total) || total <= 0)) {
    shownPercent = null;
  }
  setPercent(shownPercent);
  setProgressBar(shownPercent);

  renderStats(state);
  renderResult(state);
  renderSecurity(state);
  renderLog(state);

  const busy = isBusyState(state);
  els.url.disabled = busy;
  els.filename.disabled = busy;
  els.threads.disabled = busy;
  els.startBtn.disabled = busy;
  els.cancelBtn.disabled = state.status !== 'running' || state.phase === '正在取消…';
  els.form.setAttribute('aria-busy', busy ? 'true' : 'false');
}

/* ---------- 慢速下载三态设置 & 交接 ---------- */

function renderSlowMode(stored) {
  const mode = resolveSlowDownloadMode(stored);
  for (const input of els.slowModeInputs) input.checked = input.value === mode;
}

async function initSlowModeSetting() {
  try {
    renderSlowMode(await chrome.storage.local.get([SLOW_MODE_SETTING_KEY, SLOW_PROMPT_SETTING_KEY]));
  } catch {
    // 读取失败时保留 HTML 里的默认值（每次询问我）。
  }

  for (const input of els.slowModeInputs) {
    input.addEventListener('change', () => {
      if (!input.checked) return;
      chrome.storage.local
        .set({
          [SLOW_MODE_SETTING_KEY]: input.value,
          [SLOW_PROMPT_SETTING_KEY]: input.value !== SLOW_DOWNLOAD_MODES.never,
        })
        .catch(() => {});
    });
  }

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== 'local') return;
    if (!changes?.[SLOW_MODE_SETTING_KEY] && !changes?.[SLOW_PROMPT_SETTING_KEY]) return;
    chrome.storage.local
      .get([SLOW_MODE_SETTING_KEY, SLOW_PROMPT_SETTING_KEY])
      .then(renderSlowMode)
      .catch(() => {});
  });
}

/* ---------- 安全扫描三态设置 & 结果展示 ---------- */

function renderSecurity(state) {
  const box = els.securityBox;
  if (!box) return;
  const security = state?.security;
  if (!security || typeof security !== 'object') {
    box.hidden = true;
    return;
  }
  box.hidden = false;

  let label = '未扫描';
  let tone = 'idle';
  let summary = '';
  let threats = [];

  if (security.status === 'scanning') {
    label = '扫描中…';
    tone = 'busy';
    summary = '正在识别文件真实类型并检查已知风险，完成后才会保存。';
  } else if (security.skipped) {
    label = '已关闭';
    tone = 'idle';
    summary = '安全设置为“不处理”，未进行扫描，文件直接保存。';
  } else {
    switch (security.verdict) {
      case 'clean':
        label = '未发现威胁';
        tone = 'ok';
        break;
      case 'suspicious':
        label = '发现可疑';
        tone = 'warn';
        break;
      case 'malicious':
        label = '发现危险';
        tone = 'danger';
        break;
      case 'unknown':
        label = '未完成';
        tone = 'warn';
        break;
      default:
        label = '已扫描';
        tone = 'idle';
    }
    if (state.status === 'blocked' || security.status === 'blocked') {
      label = '已阻止保存';
      tone = 'danger';
    }
    summary = security.summary || '';
    threats = Array.isArray(security.threats) ? security.threats : [];
  }

  els.securityBadge.textContent = label;
  els.securityBadge.className = `badge ${tone}`;
  els.securitySummary.textContent = summary;

  els.securityThreats.textContent = '';
  for (const threat of threats.slice(0, 8)) {
    const item = document.createElement('li');
    item.dataset.severity = threat.severity === 'malicious' ? 'malicious' : 'suspicious';
    const title = document.createElement('strong');
    title.textContent = threat.title || threat.name || '发现风险';
    const engine = document.createElement('span');
    engine.className = 'threat-engine';
    engine.textContent = `[${threat.engine || 'scan'}]`;
    item.append(title, engine);
    if (threat.detail) {
      const detail = document.createElement('div');
      detail.className = 'threat-detail';
      detail.textContent = threat.detail;
      item.append(detail);
    }
    els.securityThreats.append(item);
  }
  els.securityThreats.hidden = threats.length === 0;

  const notes = Array.isArray(security.notes) ? security.notes.filter(Boolean) : [];
  if (notes.length) {
    els.securityNotes.textContent = notes.slice(0, 6).join(' · ');
    els.securityNotes.hidden = false;
  } else {
    els.securityNotes.textContent = '';
    els.securityNotes.hidden = true;
  }
}

function renderSecurityMode(stored) {
  const mode = resolveSecurityMode(stored);
  for (const input of els.securityInputs) input.checked = input.value === mode;
}

async function refreshHelperStatus() {
  if (!els.helperStatus) return;
  els.helperStatus.textContent = '本地助手：检测中…';
  els.helperStatus.dataset.state = 'checking';
  let endpoint = SECURITY_HELPER_URL_DEFAULT;
  try {
    const stored = await chrome.storage.local.get([SECURITY_HELPER_URL_KEY]);
    endpoint = normalizeHelperEndpoint(stored?.[SECURITY_HELPER_URL_KEY]);
  } catch {
    // 读取失败时用默认地址。
  }
  const health = await fetchHelperHealth({ endpoint });
  if (health.online) {
    const info = health.info || {};
    let port = '';
    try {
      port = new URL(endpoint).port || '80';
    } catch {
      port = '';
    }
    els.helperStatus.textContent = `本地助手：在线（127.0.0.1:${port} · YARA 规则 ${info.rules ?? '?'} 条）`;
    els.helperStatus.dataset.state = 'online';
  } else {
    els.helperStatus.textContent = '本地助手：未连接（点上方「启动本地助手」，或双击 scanner-helper\\start-helper.cmd）';
    els.helperStatus.dataset.state = 'offline';
  }
}

let helperStarting = false;

async function handleStartHelper() {
  if (helperStarting) return;
  helperStarting = true;
  if (els.startHelperBtn) els.startHelperBtn.disabled = true;
  if (els.helperActionMsg) {
    els.helperActionMsg.hidden = false;
    els.helperActionMsg.dataset.tone = 'busy';
    els.helperActionMsg.textContent = '正在启动本地助手（首次启动可能需要几秒）…';
  }
  try {
    const answer = await sendBackground({ type: 'pcl:start-helper' });
    if (answer?.ok) {
      if (els.helperActionMsg) {
        els.helperActionMsg.dataset.tone = 'ok';
        els.helperActionMsg.textContent = answer.alreadyOnline
          ? '本地助手已经在线，无需重复启动。'
          : `本地助手已在后台启动${answer.port ? `（端口 ${answer.port}）` : ''}，关闭此弹窗后仍会继续运行。`;
      }
    } else if (els.helperActionMsg) {
      els.helperActionMsg.dataset.tone = 'error';
      els.helperActionMsg.textContent = `启动失败：${answer?.error || '未知原因'}${answer?.hint ? ` ${answer.hint}` : ''}`;
    }
  } catch (error) {
    if (els.helperActionMsg) {
      els.helperActionMsg.dataset.tone = 'error';
      els.helperActionMsg.textContent = backgroundUnavailableMessage(error);
    }
  } finally {
    helperStarting = false;
    if (els.startHelperBtn) els.startHelperBtn.disabled = false;
    await refreshHelperStatus();
  }
}

function showAdvancedStatus(message, tone = 'busy') {
  if (!els.advancedStatus) return;
  els.advancedStatus.hidden = !message;
  els.advancedStatus.dataset.tone = tone;
  els.advancedStatus.textContent = message || '';
}

function fillAdvancedForm(config) {
  const cfg = normalizeAdvancedSecurityConfig(config);
  const setCheck = (id, value) => {
    const el = byId(id);
    if (el) el.checked = Boolean(value);
  };
  const setVal = (id, value) => {
    const el = byId(id);
    if (el) el.value = String(value ?? '');
  };
  setCheck('adv-magika-enabled', cfg.magikaEnabled);
  setVal('adv-magika-threshold', cfg.magikaThreshold);
  setVal('adv-magika-severity', cfg.magikaMismatchSeverity);
  setCheck('adv-filename-enabled', cfg.filenameCheckEnabled);
  setVal('adv-filename-severity', cfg.filenameSeverity);
  setCheck('adv-helper-enabled', cfg.helperEnabled);
  setVal('adv-helper-timeout', cfg.helperTimeoutSec);
  setVal('adv-helper-fail', cfg.helperFailAction);
  setVal('adv-unknown-action', cfg.unknownAction);
  setVal('adv-external-fail', cfg.externalFailAction);
  setCheck('adv-360-enabled', cfg.cloud360.enabled);
  setVal('adv-360-appid', cfg.cloud360.appid);
  setVal('adv-360-secret', cfg.cloud360.secret);
  setVal('adv-360-endpoint', cfg.cloud360.endpoint);
  setVal('adv-360-mal-level', cfg.cloud360.maliciousLevel);
  setVal('adv-360-sus-level', cfg.cloud360.suspiciousLevel);
  setVal('adv-360-timeout', cfg.cloud360.timeoutSec);
  setCheck('adv-custom-enabled', cfg.custom.enabled);
  setVal('adv-custom-label', cfg.custom.label);
  setVal('adv-custom-endpoint', cfg.custom.endpoint);
  setVal('adv-custom-path', cfg.custom.verdictPath);
  setVal('adv-custom-malicious', cfg.custom.maliciousRules);
  setVal('adv-custom-suspicious', cfg.custom.suspiciousRules);
  setVal('adv-custom-unmatched', cfg.custom.unmatchedAction);
  setVal('adv-custom-timeout', cfg.custom.timeoutSec);
}

function readAdvancedForm() {
  const valueOf = (id) => byId(id)?.value ?? '';
  const numOf = (id, fallback) => {
    const n = Number(valueOf(id));
    return Number.isFinite(n) ? n : fallback;
  };
  const checked = (id) => Boolean(byId(id)?.checked);
  return normalizeAdvancedSecurityConfig({
    magikaEnabled: checked('adv-magika-enabled'),
    magikaThreshold: numOf('adv-magika-threshold', 50),
    magikaMismatchSeverity: valueOf('adv-magika-severity'),
    filenameCheckEnabled: checked('adv-filename-enabled'),
    filenameSeverity: valueOf('adv-filename-severity'),
    helperEnabled: checked('adv-helper-enabled'),
    helperTimeoutSec: numOf('adv-helper-timeout', 45),
    helperFailAction: valueOf('adv-helper-fail'),
    unknownAction: valueOf('adv-unknown-action'),
    externalFailAction: valueOf('adv-external-fail'),
    cloud360: {
      enabled: checked('adv-360-enabled'),
      appid: valueOf('adv-360-appid').trim(),
      secret: valueOf('adv-360-secret').trim(),
      endpoint: valueOf('adv-360-endpoint').trim(),
      maliciousLevel: numOf('adv-360-mal-level', 70),
      suspiciousLevel: numOf('adv-360-sus-level', 50),
      timeoutSec: numOf('adv-360-timeout', 15),
    },
    custom: {
      enabled: checked('adv-custom-enabled'),
      label: valueOf('adv-custom-label').trim(),
      endpoint: valueOf('adv-custom-endpoint').trim(),
      verdictPath: valueOf('adv-custom-path').trim(),
      maliciousRules: valueOf('adv-custom-malicious').trim(),
      suspiciousRules: valueOf('adv-custom-suspicious').trim(),
      unmatchedAction: valueOf('adv-custom-unmatched'),
      timeoutSec: numOf('adv-custom-timeout', 15),
    },
  });
}

function isHttpUrl(text) {
  try {
    const u = new URL(text);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

async function loadAdvancedForm() {
  try {
    const stored = (await chrome.storage.local.get([SECURITY_ADVANCED_KEY, SECURITY_HELPER_URL_KEY])) || {};
    fillAdvancedForm(stored[SECURITY_ADVANCED_KEY]);
    els.advHelperEndpoint.value = normalizeHelperEndpoint(stored[SECURITY_HELPER_URL_KEY]);
  } catch {
    fillAdvancedForm(undefined);
    els.advHelperEndpoint.value = SECURITY_HELPER_URL_DEFAULT;
  }
}

async function saveAdvancedForm({ message = '高级设置已保存，将在下一次新建下载任务时生效。', tone = 'ok' } = {}) {
  const helperEndpoint = normalizeHelperEndpoint(els.advHelperEndpoint?.value);
  const cfg = readAdvancedForm();
  if (cfg.cloud360.enabled) {
    if (!cfg.cloud360.appid || !cfg.cloud360.secret) {
      showAdvancedStatus('启用 360 云查需要填写 APPID 和 Secret。', 'error');
      return;
    }
    if (!isHttpUrl(cfg.cloud360.endpoint)) {
      showAdvancedStatus('360 云查地址无效（需 http:// 或 https://）。', 'error');
      return;
    }
  }
  if (cfg.custom.enabled) {
    if (!cfg.custom.endpoint) {
      showAdvancedStatus('启用自定义安全服务需要填写服务地址。', 'error');
      return;
    }
    if (!isHttpUrl(cfg.custom.endpoint)) {
      showAdvancedStatus('自定义安全服务地址无效（需 http:// 或 https://）。', 'error');
      return;
    }
  }
  try {
    await chrome.storage.local.set({
      [SECURITY_ADVANCED_KEY]: cfg,
      [SECURITY_HELPER_URL_KEY]: helperEndpoint,
    });
    fillAdvancedForm(cfg);
    els.advHelperEndpoint.value = helperEndpoint;
    showAdvancedStatus(message, tone);
    refreshHelperStatus();
  } catch (error) {
    showAdvancedStatus(`保存失败：${readableError(error)}`, 'error');
  }
}

async function resetAdvancedForm() {
  fillAdvancedForm(undefined);
  els.advHelperEndpoint.value = SECURITY_HELPER_URL_DEFAULT;
  showAdvancedStatus('已恢复默认值。', 'busy');
  await saveAdvancedForm({ message: '已恢复默认并保存，将在下一次新建下载任务时生效。' });
}

function openSecurityAdvancedView() {
  showAdvancedStatus('');
  loadAdvancedForm().finally(() => {
    if (els.securityMainView) els.securityMainView.hidden = true;
    if (els.securityAdvancedView) els.securityAdvancedView.hidden = false;
    els.closeSecurityAdvanced?.focus();
  });
}

function closeSecurityAdvancedView() {
  if (els.securityAdvancedView) els.securityAdvancedView.hidden = true;
  if (els.securityMainView) els.securityMainView.hidden = false;
  els.openSecurityAdvanced?.focus();
}

async function initSecuritySetting() {
  try {
    renderSecurityMode(await chrome.storage.local.get([SECURITY_MODE_SETTING_KEY]));
  } catch {
    // 读取失败时保留 HTML 默认值（提醒我）。
  }

  for (const input of els.securityInputs) {
    input.addEventListener('change', () => {
      if (!input.checked) return;
      chrome.storage.local
        .set({ [SECURITY_MODE_SETTING_KEY]: input.value })
        .catch(() => {});
    });
  }

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== 'local') return;
    if (!changes?.[SECURITY_MODE_SETTING_KEY]) return;
    chrome.storage.local
      .get([SECURITY_MODE_SETTING_KEY])
      .then(renderSecurityMode)
      .catch(() => {});
  });

  await refreshHelperStatus();
  els.startHelperBtn?.addEventListener('click', handleStartHelper);
  els.openSecurityAdvanced?.addEventListener('click', openSecurityAdvancedView);
  els.closeSecurityAdvanced?.addEventListener('click', closeSecurityAdvancedView);
  els.saveAdvancedBtn?.addEventListener('click', () => saveAdvancedForm());
  els.resetAdvancedBtn?.addEventListener('click', resetAdvancedForm);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) refreshHelperStatus();
  });
}

let handoffOriginalDownloadId = null;

function showHandoffNotice() {
  els.handoffNotice.textContent =
    '已从浏览器慢速下载转入：确认下载地址与文件名后点击「开始下载」，PCL 保存成功后会自动取消原浏览器下载。';
  els.handoffNotice.hidden = false;
}

function applyHandoffFromQuery() {
  const params = new URLSearchParams(location.search);
  if (params.get('source') !== 'slow-download') return;
  const url = params.get('url') || '';
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;
  } catch {
    return;
  }
  els.url.value = url;
  const filename = params.get('filename');
  if (filename) els.filename.value = filename;
  const originalId = Number(params.get('originalDownloadId'));
  handoffOriginalDownloadId =
    Number.isInteger(originalId) && originalId > 0 ? originalId : null;
  autoName = filenameFromUrl(url, '');
  showHandoffNotice();
}

/* ---------- 用户操作 ---------- */

async function handleSubmit(event) {
  event.preventDefault();
  if (isBusyState(latestState)) return;

  const rawUrl = els.url.value.trim();
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    setLocalResult('请输入有效的下载地址（http:// 或 https://）。');
    activateTab('progress');
    els.progressPanel.focus();
    return;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    setLocalResult('只支持 http:// 或 https:// 下载地址。');
    activateTab('progress');
    els.progressPanel.focus();
    return;
  }

  let fileName = els.filename.value.trim();
  if (!fileName) fileName = filenameFromUrl(rawUrl, 'download.bin');
  fileName = sanitizeFilename(fileName, 'download.bin');
  els.filename.value = fileName;

  const threads = clampThreads(els.threads.value || DEFAULT_THREADS);
  els.threads.value = String(threads);
  syncThreadsDisplay();

  activateTab('progress');
  clearLocalResult();
  els.handoffNotice.hidden = true;
  els.startBtn.disabled = true;

  let answer;
  try {
    answer = await sendBackground({
      type: 'pcl:start',
      request: {
        url: rawUrl,
        fileName,
        threads,
        ...(handoffOriginalDownloadId ? { originalDownloadId: handoffOriginalDownloadId } : {}),
      },
    });
  } catch (error) {
    els.startBtn.disabled = false;
    setLocalResult(backgroundUnavailableMessage(error));
    activateTab('progress');
    return;
  }

  if (answer?.state) renderState(answer.state);
  if (!answer?.ok) setLocalResult(answer?.error || '启动下载失败。');
}

async function handleCancel() {
  els.cancelBtn.disabled = true;
  activateTab('progress');
  try {
    const answer = await sendBackground({ type: 'pcl:cancel' });
    if (!answer?.ok) {
      setLocalResult(answer?.error || '取消下载失败。');
      if (latestState) renderState(latestState);
    }
  } catch (error) {
    setLocalResult(`取消下载失败：${readableError(error)}`);
    if (latestState) renderState(latestState);
  }
}

async function refreshState() {
  try {
    const answer = await sendBackground({ type: 'pcl:get-state' });
    if (answer?.state) renderState(answer.state);
  } catch {
    // 后台暂时休眠时忽略；下一次轮询会重试。
  }
}

async function init() {
  els.threads.min = '1';
  els.threads.max = String(EngineConfig.maxThreads);
  initTabs();

  try {
    const saved = Number(localStorage.getItem(THREADS_STORAGE_KEY));
    if (Number.isFinite(saved) && saved >= 1 && saved <= EngineConfig.maxThreads) {
      els.threads.value = String(Math.round(saved));
    }
  } catch {
    // localStorage 不可用时使用默认值。
  }
  syncThreadsDisplay();

  try {
    const manifest = chrome.runtime.getManifest();
    if (manifest?.version && els.version) els.version.textContent = manifest.version;
  } catch {
    // 保留静态版本号。
  }

  els.form.addEventListener('submit', handleSubmit);
  els.cancelBtn.addEventListener('click', handleCancel);
  els.url.addEventListener('input', () => {
    clearLocalResult();
    syncAutoFileName();
  });
  els.filename.addEventListener('input', clearLocalResult);
  els.threads.addEventListener('input', () => {
    const value = syncThreadsDisplay();
    clearLocalResult();
    try {
      localStorage.setItem(THREADS_STORAGE_KEY, String(value));
    } catch {
      // 忽略存储失败。
    }
  });

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.target === POPUP_TARGET && message.type === 'pcl:state-changed') {
      renderState(message.state);
    }
    return false;
  });

  await initSlowModeSetting();
  await initSecuritySetting();

  try {
    const answer = await sendBackground({ type: 'pcl:get-state' });
    if (answer?.state) {
      hydrateFromState(answer.state);
      renderState(answer.state);
    }
  } catch (error) {
    setLocalResult(backgroundUnavailableMessage(error));
    activateTab('progress');
  }

  applyHandoffFromQuery();
  document.body.dataset.ready = '1';

  setInterval(() => {
    if (!document.hidden) refreshState();
  }, 900);
}

init().catch((error) => {
  setLocalResult(`初始化失败：${readableError(error)}`);
  activateTab('progress');
  document.body.dataset.ready = '1';
});
