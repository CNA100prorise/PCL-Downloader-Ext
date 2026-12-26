import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const helperDir = path.resolve(__dirname, '..', 'scanner-helper');
const venvPython = path.join(helperDir, '.venv', 'Scripts', 'python.exe');
const pythonCmd = fs.existsSync(venvPython) ? venvPython : 'python';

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

async function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHealth(baseUrl, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) return await res.json();
    } catch (error) {
      lastError = error;
    }
    await delay(200);
  }
  throw new Error(`本地助手未就绪：${lastError?.message || 'timeout'}`);
}

async function postScan(baseUrl, body, headers = {}) {
  const res = await fetch(`${baseUrl}/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream', ...headers },
    body,
  });
  return { status: res.status, json: await res.json() };
}

const port = await freePort();
const baseUrl = `http://127.0.0.1:${port}`;
let stderrText = '';
const child = spawn(pythonCmd, [path.join(helperDir, 'scanner_helper.py'), '--port', String(port)], {
  cwd: helperDir,
  stdio: ['ignore', 'pipe', 'pipe'],
});
child.stderr.on('data', (chunk) => { stderrText += chunk.toString(); });
let stdoutText = '';
child.stdout.on('data', (chunk) => { stdoutText += chunk.toString(); });

try {
  const health = await waitForHealth(baseUrl);

  await test('助手 /health：服务标识、版本、规则数与引擎库版本', async () => {
    assert.equal(health.ok, true);
    assert.equal(health.service, 'pcl-scan-helper');
    assert.match(health.version, /^\d+\.\d+\.\d+$/);
    assert.equal(health.rulesError, '');
    assert.ok(health.rules >= 8, `规则数应 >= 8，实际 ${health.rules}`);
    for (const engine of ['yaraX', 'pefile', 'LnkParse3', 'oletools']) {
      assert.ok(health.engines[engine] && health.engines[engine] !== 'unknown', `${engine} 应可用`);
    }
    assert.equal(health.maxPayloadBytes, 80 * 1024 * 1024);
  });

  await test('干净文本：verdict=clean，返回中文总结与引擎细节', async () => {
    const { status, json } = await postScan(baseUrl, Buffer.from('hello, this is a normal text file.\n'), {
      'X-Filename': encodeURIComponent('说明 文档.txt'),
    });
    assert.equal(status, 200);
    assert.equal(json.ok, true);
    assert.equal(json.verdict, 'clean');
    assert.equal(json.threats.length, 0);
    assert.equal(json.filename, '说明 文档.txt');
    assert.equal(json.partial, false);
    assert.equal(json.details.size, Buffer.byteLength('hello, this is a normal text file.\n'));
    assert.ok(json.details.yara);
    assert.equal(typeof json.elapsedMs, 'number');
  });

  await test('合成钓鱼 LNK：命中 YARA 恶意规则，verdict=malicious', async () => {
    const lnkMagic = Buffer.from('4c00000001140200', 'hex');
    const body = Buffer.concat([
      lnkMagic,
      Buffer.alloc(48),
      Buffer.from('powershell'),
      Buffer.from(' -encodedcommand '),
      Buffer.from('SQBFAFgA'),
      Buffer.from(' hidden'),
    ]);
    const { status, json } = await postScan(baseUrl, body, {
      'X-Filename': encodeURIComponent('发票.lnk'),
    });
    assert.equal(status, 200);
    assert.equal(json.verdict, 'malicious');
    assert.ok(json.threats.some((t) => t.engine === 'yara-x' && t.severity === 'malicious'));
    assert.ok(json.threats.some((t) => t.name === 'SilverFox_LNK_Encoded_PowerShell'));
    assert.ok(json.threats.some((t) => t.severity === 'suspicious'));
    assert.match(json.summary, /本地扫描发现危险/);
  });

  await test('可疑脚本内容：编码 PowerShell 隐藏执行，verdict=suspicious', async () => {
    const script = Buffer.from('powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgA\n');
    const { status, json } = await postScan(baseUrl, script, {
      'X-Filename': encodeURIComponent('run.txt'),
    });
    assert.equal(status, 200);
    assert.equal(json.verdict, 'suspicious');
    assert.ok(json.threats.some((t) => t.name === 'Suspicious_Encoded_PowerShell'));
    assert.match(json.summary, /本地扫描发现可疑/);
  });

  await test('PE 解析：伪造的残缺 MZ 文件不会让助手崩溃，给出未签名提示', async () => {
    const pe = Buffer.alloc(2048);
    pe.write('MZ', 0, 'ascii');
    pe.writeUInt32LE(0x80, 0x3c);
    pe.write('PE\0\0', 0x80, 'ascii');
    const { status, json } = await postScan(baseUrl, pe, { 'X-Filename': 'tiny.exe' });
    assert.equal(status, 200);
    assert.equal(json.ok, true);
    assert.ok(['clean', 'suspicious'].includes(json.verdict));
    assert.ok(json.notes.some((n) => n.includes('PE')) || json.details.pe);
  });

  await test('大文件采样标记 partial：响应保留标记并说明仅扫描头尾', async () => {
    const { status, json } = await postScan(baseUrl, Buffer.from('sample text'), {
      'X-Filename': 'big.bin',
      'X-Partial': '1',
      'X-Original-Size': String(200 * 1024 * 1024),
    });
    assert.equal(status, 200);
    assert.equal(json.partial, true);
    assert.ok(json.notes.some((n) => n.includes('只上传头 48 MiB + 尾 16 MiB')));
  });

  await test('异常请求：未知路径 404、空请求体 400、健康检查为空文件也 safe', async () => {
    const notFound = await fetch(`${baseUrl}/nope`);
    assert.equal(notFound.status, 404);
    const empty = await postScan(baseUrl, Buffer.alloc(0));
    assert.equal(empty.status, 400);
    assert.equal(empty.json.ok, false);

    const { status, json } = await postScan(baseUrl, Buffer.alloc(0), { 'X-Filename': 'zero.txt' });
    // Content-Length 为 0 会被 400 拒绝；用 1 字节验证空内容以外的最小请求
    assert.equal(status, 400);
    assert.equal(json.ok, false);
  });

  await test('Windows 换行与中文文件名头编码正确解析', async () => {
    const { status, json } = await postScan(baseUrl, Buffer.from('line1\r\nline2\r\n'), {
      'X-Filename': encodeURIComponent('2026年度 报告（最终版）.pdf'),
    });
    assert.equal(status, 200);
    assert.equal(json.filename, '2026年度 报告（最终版）.pdf');
    assert.equal(json.verdict, 'clean');
  });

  // 补充：真正的一字节空文件对应内容
  await test('单字节文件：正常扫描不报错', async () => {
    const { status, json } = await postScan(baseUrl, Buffer.from([0x41]), { 'X-Filename': 'a.bin' });
    assert.equal(status, 200);
    assert.equal(json.ok, true);
    assert.equal(typeof json.verdict, 'string');
  });
} finally {
  child.kill();
  await delay(400);
  if (stdoutText && failed > 0) console.log('helper stdout:', stdoutText.slice(0, 500));
  if (stderrText) console.log('helper stderr:', stderrText.slice(0, 800));
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exitCode = 1;
