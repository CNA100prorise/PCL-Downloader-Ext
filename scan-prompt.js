const promptKey = new URLSearchParams(location.search).get('key') || '';
const els = {
  title: document.getElementById('prompt-title'),
  fileName: document.getElementById('file-name'),
  verdict: document.getElementById('verdict-text'),
  threats: document.getElementById('threat-list'),
  saveBtn: document.getElementById('save-btn'),
  blockBtn: document.getElementById('block-btn'),
  status: document.getElementById('status-msg'),
};
let busy = false;
let active = false;

function setBusy(next) {
  busy = next;
  els.saveBtn.disabled = next || !active;
  els.blockBtn.disabled = next || !active;
}

function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

async function sendPromptMessage(payload) {
  return chrome.runtime.sendMessage({ target: 'pcl-scan-prompt', key: promptKey, ...payload });
}

async function choose(action) {
  if (busy || !active) return;
  setBusy(true);
  els.status.textContent = action === 'save' ? '正在允许保存…' : '正在阻止并清理…';
  els.status.style.color = '#5a6b8c';
  try {
    const answer = await sendPromptMessage({ type: 'action', action });
    if (answer?.ok) {
      window.close();
      return;
    }
    els.status.style.color = '';
    els.status.textContent = answer?.error || '操作失败，请重试。';
  } catch (error) {
    els.status.style.color = '';
    els.status.textContent = `通信失败：${error?.message || error}`;
  }
  setBusy(false);
}

els.saveBtn.addEventListener('click', () => choose('save'));
els.blockBtn.addEventListener('click', () => choose('block'));
document.addEventListener('keydown', (event) => {
  // Escape 等同默认最安全的选择：阻止保存。
  if (event.key === 'Escape') {
    event.preventDefault();
    choose('block');
  }
});

async function init() {
  if (!promptKey) {
    els.fileName.textContent = '缺少扫描确认参数。';
    els.status.textContent = '请关闭窗口后重新下载。';
    document.body.dataset.ready = '1';
    return;
  }
  try {
    const answer = await sendPromptMessage({ type: 'get' });
    const prompt = answer?.prompt;
    if (!prompt) {
      els.fileName.textContent = '这条扫描确认已失效（任务可能已结束或被取消）。';
      els.status.textContent = '可以直接关闭此窗口。';
      els.saveBtn.disabled = true;
      els.blockBtn.disabled = false;
      els.blockBtn.textContent = '关闭窗口';
      document.body.dataset.ready = '1';
      return;
    }
    active = true;
    const malicious = prompt.verdict === 'malicious';
    els.title.textContent = malicious ? '检测到危险文件，要保存吗？' : '文件存在可疑特征，要保存吗？';
    els.fileName.textContent = `${prompt.fileName || '未知文件'}${prompt.size ? `（${formatBytes(prompt.size)}）` : ''}`;
    els.verdict.dataset.verdict = malicious ? 'malicious' : 'suspicious';
    els.verdict.textContent = prompt.summary || (malicious ? '发现危险特征' : '发现可疑特征');
    els.threats.textContent = '';
    for (const threat of (prompt.threats || []).slice(0, 8)) {
      const li = document.createElement('li');
      li.dataset.severity = threat.severity === 'malicious' ? 'malicious' : 'suspicious';
      const strong = document.createElement('strong');
      strong.textContent = `${threat.title || '发现风险'} [${threat.engine || 'scan'}]`;
      li.append(strong);
      if (threat.detail) {
        const detail = document.createElement('span');
        detail.textContent = threat.detail;
        li.append(detail);
      }
      els.threats.append(li);
    }
    els.threats.hidden = !(prompt.threats || []).length;
    els.blockBtn.focus();
    document.body.dataset.ready = '1';
  } catch (error) {
    active = false;
    els.fileName.textContent = '无法连接扩展后台';
    els.status.textContent = error?.message || String(error);
    els.saveBtn.disabled = true;
    els.blockBtn.disabled = true;
    document.body.dataset.ready = '1';
  }
}

init();
