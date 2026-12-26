const root = document.getElementById('prompt-root');
const fileNameEl = document.getElementById('file-name');
const fileSpeedEl = document.getElementById('file-speed');
const statusEl = document.getElementById('status-msg');
const usePclBtn = document.getElementById('use-pcl-btn');
const keepBtn = document.getElementById('keep-btn');

const promptKey = new URLSearchParams(location.search).get('key') || '';
let busy = false;

function formatSpeed(bytesPerSecond) {
  const value = Math.max(0, Number(bytesPerSecond) || 0);
  if (value < 1024) return `${Math.round(value)} B/s`;
  return `${(value / 1024).toFixed(1)} KiB/s`;
}

async function sendPromptMessage(payload) {
  return chrome.runtime.sendMessage({ target: 'pcl-slow-prompt', key: promptKey, ...payload });
}

function setBusy(next) {
  busy = next;
  usePclBtn.disabled = next;
  keepBtn.disabled = next;
}

async function handleUsePcl() {
  if (busy) return;
  setBusy(true);
  statusEl.textContent = '正在启动 PCL 下载任务…';
  statusEl.style.color = '#5a6b8c';
  try {
    const answer = await sendPromptMessage({ type: 'action', action: 'use-pcl' });
    if (answer?.ok) {
      statusEl.textContent = '已交给 PCL，正在打开下载进度页…';
      window.close();
      return;
    }
    statusEl.style.color = '';
    statusEl.textContent = answer?.error || '启动失败，原浏览器下载未受影响，请稍后重试。';
  } catch (error) {
    // 若后台已关闭窗口，这里不会再被看到；否则给出可读提示。
    statusEl.style.color = '';
    statusEl.textContent = `通信失败：${error?.message || error}`;
  }
  setBusy(false);
}

async function handleKeep() {
  if (busy) return;
  setBusy(true);
  try {
    await sendPromptMessage({ type: 'action', action: 'keep-browser' });
  } catch {
    // 忽略关闭前最后一次通信异常。
  }
  window.close();
}

usePclBtn.addEventListener('click', handleUsePcl);
keepBtn.addEventListener('click', handleKeep);
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') handleKeep();
});

async function init() {
  if (!promptKey) {
    fileNameEl.textContent = '缺少询问参数。';
    setBusy(true);
    document.body.dataset.ready = '1';
    return;
  }
  try {
    const answer = await sendPromptMessage({ type: 'get' });
    const prompt = answer?.prompt;
    if (!prompt) {
      fileNameEl.textContent = '原浏览器下载已结束，这条询问已失效。';
      statusEl.textContent = '可以直接关闭此窗口。';
      keepBtn.textContent = '关闭窗口';
      usePclBtn.disabled = true;
      keepBtn.disabled = false;
      busy = false;
      document.body.dataset.ready = '1';
      return;
    }
    fileNameEl.textContent = prompt.filename || '未知文件';
    fileSpeedEl.textContent = `当前速度约 ${formatSpeed(prompt.speedBytesPerSecond)}（低于 128 KiB/s）`;
    document.body.dataset.promptId = String(prompt.downloadId || '');
    document.body.dataset.ready = '1';
  } catch (error) {
    fileNameEl.textContent = '无法连接扩展后台';
    statusEl.textContent = error?.message || String(error);
    document.body.dataset.ready = '1';
  }
}

init();
