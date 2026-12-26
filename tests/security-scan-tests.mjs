import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  CLOUD_360_DEFAULT_ENDPOINT,
  EXT_EXPECTED_MAGIKA,
  HELPER_SAMPLE_HEAD_BYTES,
  HELPER_SAMPLE_MAX_BYTES,
  HELPER_SAMPLE_TAIL_BYTES,
  MAGIKA_BLOCK_BYTES,
  NATIVE_HOST_NAME,
  SECURITY_ADVANCED_KEY,
  SECURITY_HELPER_URL_DEFAULT,
  SECURITY_HELPER_URL_KEY,
  SECURITY_MODE_DEFAULT,
  SECURITY_MODE_SETTING_KEY,
  SECURITY_MODES,
  VERDICTS,
  analyzeMagika,
  buildMagikaSample,
  buildScanResult,
  decideScanAction,
  defaultAdvancedSecurityConfig,
  fetchHelperHealth,
  getExtension,
  helperHealthUrl,
  inspectFilename,
  isSecurityMode,
  level360Name,
  matchesAnyRule,
  normalizeAdvancedSecurityConfig,
  normalizeHelperEndpoint,
  normalizeHelperResult,
  readJsonPath,
  requestHelperScan,
  resolveSecurityMode,
  scanWith360Cloud,
  scanWithCustomService,
  startLocalHelper,
} from '../lib/security-scan.js';
import { Md5, Sha1, hashFile, md5Hex, sha1Hex } from '../lib/hash.js';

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

await test('安全模式设置：默认提醒我，非法值回退默认', () => {
  assert.equal(SECURITY_MODE_DEFAULT, 'ask');
  assert.equal(isSecurityMode('auto'), true);
  assert.equal(isSecurityMode('ask'), true);
  assert.equal(isSecurityMode('off'), true);
  assert.equal(isSecurityMode('never'), false);
  assert.equal(resolveSecurityMode({}), 'ask');
  assert.equal(resolveSecurityMode({ [SECURITY_MODE_SETTING_KEY]: 'auto' }), 'auto');
  assert.equal(resolveSecurityMode({ [SECURITY_MODE_SETTING_KEY]: 'off' }), 'off');
  assert.equal(resolveSecurityMode({ [SECURITY_MODE_SETTING_KEY]: 'bad' }), 'ask');
});

await test('本地助手地址规范化与健康检查地址派生', () => {
  assert.equal(normalizeHelperEndpoint(''), SECURITY_HELPER_URL_DEFAULT);
  assert.equal(normalizeHelperEndpoint('not a url'), SECURITY_HELPER_URL_DEFAULT);
  assert.equal(normalizeHelperEndpoint('ftp://127.0.0.1/scan'), SECURITY_HELPER_URL_DEFAULT);
  assert.equal(normalizeHelperEndpoint('http://127.0.0.1:47821'), 'http://127.0.0.1:47821/scan');
  assert.equal(normalizeHelperEndpoint('http://127.0.0.1:47821/'), 'http://127.0.0.1:47821/scan');
  assert.equal(normalizeHelperEndpoint('http://127.0.0.1:47821/custom'), 'http://127.0.0.1:47821/custom');
  assert.equal(helperHealthUrl('http://127.0.0.1:47821/scan'), 'http://127.0.0.1:47821/health');
  assert.equal(helperHealthUrl('http://127.0.0.1:5000/custom/x'), 'http://127.0.0.1:5000/health');
  assert.equal(SECURITY_HELPER_URL_KEY, 'pcl-downloader-ext.security-helper-url');
});

await test('扩展名解析与文件名伪装检查', () => {
  assert.equal(getExtension('C:\\Downloads\\photo.JPG'), 'jpg');
  assert.equal(getExtension('.hidden'), '');
  assert.equal(getExtension('noext'), '');

  assert.equal(inspectFilename('normal.pdf').length, 0);
  assert.equal(inspectFilename('setup.exe').length, 0);
  assert.equal(inspectFilename('archive.tar.gz').length, 0);

  const double = inspectFilename('invoice.pdf.exe');
  assert.equal(double.length, 1);
  assert.equal(double[0].severity, 'suspicious');
  assert.equal(double[0].name, 'double-extension');

  const spaced = inspectFilename('photo.jpg .scr');
  assert.equal(spaced.some((t) => t.name === 'double-extension'), true);

  const rlo = inspectFilename('photo\u202Eexe.jpg');
  assert.equal(rlo.some((t) => t.name === 'rtl-override'), true);

  const trailing = inspectFilename('report.exe ');
  assert.equal(trailing.some((t) => t.name === 'trailing-space-extension'), true);
});

await test('Magika 采样：小文件用全量，大文件只取头尾各 4 KiB', () => {
  const smallHead = new Uint8Array(100).fill(1);
  assert.equal(buildMagikaSample(smallHead, new Uint8Array(0), 100), smallHead);

  const head = new Uint8Array(8192);
  for (let i = 0; i < head.length; i += 1) head[i] = i % 251;
  const tail = new Uint8Array(8192);
  for (let i = 0; i < tail.length; i += 1) tail[i] = (i * 3) % 253;
  const sample = buildMagikaSample(head, tail, 10 * 1024 * 1024);
  assert.equal(sample.length, MAGIKA_BLOCK_BYTES * 2);
  assert.deepEqual(sample.subarray(0, MAGIKA_BLOCK_BYTES), head.subarray(0, MAGIKA_BLOCK_BYTES));
  assert.deepEqual(sample.subarray(MAGIKA_BLOCK_BYTES), tail.subarray(tail.length - MAGIKA_BLOCK_BYTES));
});

await test('Magika 类型识别：伪装成图片的可执行文件判可疑，正常类型不报', () => {
  const disguised = analyzeMagika({ label: 'pebin', score: 0.97, isText: false }, 'photo.jpg');
  assert.equal(disguised.threats.length, 1);
  assert.equal(disguised.threats[0].severity, 'suspicious');
  assert.equal(disguised.threats[0].name, 'type-mismatch');
  assert.match(disguised.threats[0].detail, /pebin|PE/);

  assert.equal(analyzeMagika({ label: 'png', score: 0.8, isText: false }, 'photo.png').threats.length, 0);
  assert.equal(analyzeMagika({ label: 'pebin', score: 0.99, isText: false }, 'setup.exe').threats.length, 0);
  assert.equal(analyzeMagika({ label: 'jpeg', score: 0.99, isText: false }, 'IMG_001.JPG').threats.length, 0);
  assert.equal(analyzeMagika({ label: 'docx', score: 0.9, isText: false }, 'report.docx').threats.length, 0);

  const fakeBinary = analyzeMagika({ label: 'txt', score: 0.9, isText: true }, 'tool.exe');
  assert.equal(fakeBinary.threats[0].name, 'fake-binary');

  // 低置信度且非 PE 的类型不判可疑，避免误报
  assert.equal(analyzeMagika({ label: 'pdf', score: 0.3, isText: false }, 'photo.jpg').threats.length, 0);
  // 通用标签不参与不匹配判断
  assert.equal(analyzeMagika({ label: 'txt', score: 0.8, isText: true }, 'readme.pdf').threats.length, 0);
  assert.equal(analyzeMagika({ label: 'unknown', score: 0.1, isText: false }, 'a.png').threats.length, 0);
});

await test('本地助手结果规范化与求和', () => {
  const clean = normalizeHelperResult({ ok: true, verdict: 'clean', threats: [], notes: ['PE 未带数字签名'], summary: '本地扫描未发现已知威胁' });
  assert.equal(clean.verdict, 'clean');
  assert.deepEqual(clean.notes, ['PE 未带数字签名']);

  const malicious = normalizeHelperResult({
    ok: true,
    threats: [
      { engine: 'yara-x', severity: 'malicious', name: 'R1', title: '危险规则', detail: 'd1' },
      { engine: 'pefile', severity: 'suspicious', name: 'R2', title: '可疑规则' },
    ],
  });
  assert.equal(malicious.verdict, 'malicious');
  assert.equal(malicious.threats.length, 2);
  assert.equal(malicious.threats[1].detail, '');

  const suspicious = normalizeHelperResult({ ok: true, verdict: 'clean', threats: [{ severity: 'weird', title: '可疑项' }] });
  assert.equal(suspicious.verdict, 'suspicious');
  assert.equal(suspicious.threats[0].severity, 'suspicious');

  assert.throws(() => normalizeHelperResult({ ok: false, error: '炸了' }), /炸了/);
  assert.throws(() => normalizeHelperResult(null), /无效结果/);
});

await test('扫描结果汇总：不处理跳过、干净、可疑、异常不可用', () => {
  const off = buildScanResult({ mode: SECURITY_MODES.off, fileName: 'a.exe' });
  assert.equal(off.skipped, true);
  assert.equal(off.verdict, VERDICTS.unknown);
  assert.match(off.summary, /不处理/);
  assert.equal(decideScanAction(SECURITY_MODES.off, off.verdict), 'skip');

  const clean = buildScanResult({
    mode: SECURITY_MODES.ask,
    fileName: 'report.pdf',
    size: 1234,
    magika: { label: 'pdf', score: 0.98, isText: false },
    helper: normalizeHelperResult({ ok: true, verdict: 'clean', threats: [] }),
    durationMs: 42,
  });
  assert.equal(clean.verdict, 'clean');
  assert.equal(clean.threats.length, 0);
  assert.equal(clean.engines.helperOnline, true);
  assert.equal(clean.engines.magika.typeName, 'PDF 文档');
  assert.match(clean.summary, /未发现已知威胁/);

  const offlineClean = buildScanResult({
    mode: SECURITY_MODES.auto,
    fileName: 'notes.txt',
    magika: { label: 'txt', score: 0.9, isText: true },
    helperError: '本地扫描助手未连接（127.0.0.1:47821）',
  });
  assert.equal(offlineClean.verdict, 'clean');
  assert.equal(offlineClean.engines.helperOnline, false);
  assert.equal(offlineClean.notes.some((n) => n.includes('不可用')), true);

  const suspicious = buildScanResult({
    mode: SECURITY_MODES.auto,
    fileName: 'photo.jpg',
    magika: { label: 'pebin', score: 0.99, isText: false },
    helper: normalizeHelperResult({ ok: true, threats: [{ engine: 'pefile', severity: 'suspicious', name: 'pe-packed', title: '加壳' }] }),
  });
  assert.equal(suspicious.verdict, 'suspicious');
  assert.equal(suspicious.threats.length, 2);
  assert.match(suspicious.summary, /发现可疑/);

  const malicious = buildScanResult({
    mode: SECURITY_MODES.auto,
    fileName: 'a.lnk',
    helper: normalizeHelperResult({ ok: true, threats: [{ engine: 'yara-x', severity: 'malicious', name: 'LNK', title: '钓鱼快捷方式' }] }),
  });
  assert.equal(malicious.verdict, 'malicious');
  assert.match(malicious.summary, /发现危险/);

  const unknown = buildScanResult({
    mode: SECURITY_MODES.ask,
    fileName: 'x.bin',
    magikaError: 'magika failed',
    helperError: 'helper failed',
  });
  assert.equal(unknown.verdict, 'unknown');
  assert.equal(unknown.notes.some((n) => n.includes('magika failed')), true);
  assert.equal(unknown.notes.some((n) => n.includes('helper failed')), true);

  // 同一个威胁只保留一次
  const deduped = buildScanResult({
    mode: SECURITY_MODES.ask,
    fileName: 'report.exe ',
    helper: normalizeHelperResult({ ok: true, threats: [{ severity: 'suspicious', name: 'trailing-space-extension', title: '扩展名带尾随空白' }] }),
  });
  assert.equal(deduped.threats.length, 1);
});

await test('三态动作矩阵：auto 拦截、ask 询问、不处理跳过；干净放行', () => {
  assert.equal(decideScanAction('auto', 'malicious'), 'block');
  assert.equal(decideScanAction('auto', 'suspicious'), 'block');
  assert.equal(decideScanAction('auto', 'clean'), 'save');
  assert.equal(decideScanAction('auto', 'unknown'), 'save');

  assert.equal(decideScanAction('ask', 'malicious'), 'ask');
  assert.equal(decideScanAction('ask', 'suspicious'), 'ask');
  assert.equal(decideScanAction('ask', 'clean'), 'save');
  assert.equal(decideScanAction('ask', 'unknown'), 'save');

  assert.equal(decideScanAction('off', 'malicious'), 'skip');
  assert.equal(decideScanAction('off', 'clean'), 'skip');
});

await test('本地助手请求：发送文件名/采样头，大文件标记 partial 并只上传头尾', async () => {
  assert.equal(HELPER_SAMPLE_MAX_BYTES, 64 * 1024 * 1024);
  assert.equal(HELPER_SAMPLE_HEAD_BYTES + HELPER_SAMPLE_TAIL_BYTES, HELPER_SAMPLE_MAX_BYTES);

  const requests = [];
  const fakeFetch = async (url, init) => {
    requests.push({ url, init });
    return new Response(JSON.stringify({ ok: true, verdict: 'clean', threats: [], notes: [] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const small = new Blob(['hello']);
  small.name = 'x.txt';
  const res1 = await requestHelperScan({
    file: small,
    fileName: '测试 文件.txt',
    endpoint: 'http://127.0.0.1:47821',
    fetchImpl: fakeFetch,
  });
  assert.equal(res1.verdict, 'clean');
  assert.equal(requests[0].url, 'http://127.0.0.1:47821/scan');
  assert.equal(requests[0].init.method, 'POST');
  assert.equal(requests[0].init.headers['X-Filename'], encodeURIComponent('测试 文件.txt'));
  assert.equal(requests[0].init.headers['X-Partial'], '0');
  assert.equal(requests[0].init.headers['X-Original-Size'], '5');
  assert.equal(requests[0].init.body, small);

  const slices = [];
  const fakeBig = {
    size: 70 * 1024 * 1024,
    slice(start, end) {
      slices.push([start, end]);
      return new Blob(['x']);
    },
  };
  const res2 = await requestHelperScan({
    file: fakeBig,
    fileName: 'big.bin',
    endpoint: 'http://127.0.0.1:47821/scan',
    fetchImpl: fakeFetch,
  });
  assert.equal(res2.partial, true);
  assert.deepEqual(slices, [
    [0, HELPER_SAMPLE_HEAD_BYTES],
    [70 * 1024 * 1024 - HELPER_SAMPLE_TAIL_BYTES, 70 * 1024 * 1024],
  ]);
  assert.equal(requests[1].init.headers['X-Partial'], '1');
  assert.equal(requests[1].init.headers['X-Original-Size'], String(70 * 1024 * 1024));
});

await test('本地助手请求：不可用、失败状态与超时给出可读错误', async () => {
  const file = new Blob(['abc']);
  await assert.rejects(
    () => requestHelperScan({
      file,
      fileName: 'a.txt',
      fetchImpl: async () => { throw new TypeError('Failed to fetch'); },
    }),
    /本地扫描助手未连接/,
  );

  await assert.rejects(
    () => requestHelperScan({
      file,
      fileName: 'a.txt',
      fetchImpl: async () => new Response('bad gateway', { status: 502 }),
    }),
    /HTTP 502/,
  );

  await assert.rejects(
    () => requestHelperScan({
      file,
      fileName: 'a.txt',
      fetchImpl: async () => new Response('not json', { status: 200 }),
    }),
    /不是合法 JSON/,
  );

  await assert.rejects(
    () => requestHelperScan({
      file,
      fileName: 'a.txt',
      timeoutMs: 30,
      fetchImpl: () => new Promise(() => {}),
    }),
    /响应超时/,
  );
});

await test('健康检查：在线/离线/错误状态', async () => {
  const online = await fetchHelperHealth({
    endpoint: 'http://127.0.0.1:47821/scan',
    fetchImpl: async (url) => new Response(JSON.stringify({ ok: true, rules: 8 }), { status: 200 }),
  });
  assert.equal(online.online, true);
  assert.equal(online.info.rules, 8);

  const offline = await fetchHelperHealth({
    endpoint: 'http://127.0.0.1:47821/scan',
    fetchImpl: async () => { throw new Error('connect refused'); },
  });
  assert.equal(offline.online, false);

  const badStatus = await fetchHelperHealth({
    endpoint: 'http://127.0.0.1:47821/scan',
    fetchImpl: async () => new Response('oops', { status: 500 }),
  });
  assert.equal(badStatus.online, false);
  assert.match(badStatus.error, /HTTP 500/);
});

await test('启动本地助手：已在线时直接返回，不调用 native host', async () => {
  const nativeCalls = [];
  const urls = [];
  const result = await startLocalHelper({
    chromeApi: {
      runtime: {
        sendNativeMessage(...args) {
          nativeCalls.push(args);
        },
      },
    },
    fetchImpl: async (url) => {
      urls.push(String(url));
      return new Response(JSON.stringify({ ok: true, rules: 8 }), { status: 200 });
    },
  });
  assert.equal(result.ok, true);
  assert.equal(result.alreadyOnline, true);
  assert.equal(result.online, true);
  assert.equal(result.port, 47821);
  assert.equal(nativeCalls.length, 0);
  assert.deepEqual(urls, ['http://127.0.0.1:47821/health']);
  assert.equal(NATIVE_HOST_NAME, 'com.pcl.scan_helper');
});

await test('启动本地助手：离线时通过 native host 拉起，并在健康检查通过后返回', async () => {
  const nativeCalls = [];
  let healthCount = 0;
  const chromeApi = {
    runtime: {
      lastError: null,
      sendNativeMessage(name, message, callback) {
        nativeCalls.push({ name, message });
        callback({ ok: true, status: 'started', port: message.port });
      },
    },
  };
  const result = await startLocalHelper({
    chromeApi,
    endpoint: 'http://127.0.0.1:47999/scan',
    pollMs: 5,
    waitMs: 800,
    fetchImpl: async (url) => {
      assert.match(String(url), /:47999\/health$/);
      healthCount += 1;
      if (healthCount === 1) return new Response('down', { status: 503 });
      return new Response(JSON.stringify({ ok: true, rules: 8 }), { status: 200 });
    },
  });
  assert.equal(result.ok, true);
  assert.equal(result.alreadyOnline, false);
  assert.equal(result.viaNative, true);
  assert.equal(result.port, 47999);
  assert.deepEqual(nativeCalls, [{ name: 'com.pcl.scan_helper', message: { action: 'start', port: 47999 } }]);
});

await test('启动本地助手：未注册 native host 给出中文原因与手动提示', async () => {
  const chromeApi = {
    runtime: {
      lastError: null,
      sendNativeMessage(name, message, callback) {
        chromeApi.runtime.lastError = { message: 'Specified native messaging host not found.' };
        callback(undefined);
        chromeApi.runtime.lastError = null;
      },
    },
  };
  const result = await startLocalHelper({
    chromeApi,
    pollMs: 5,
    waitMs: 50,
    fetchImpl: async () => { throw new Error('Failed to fetch'); },
  });
  assert.equal(result.ok, false);
  assert.match(result.error, /未注册本地助手启动器/);
  assert.match(result.hint, /register-native-host\.ps1|start-helper\.cmd/);
});

await test('启动本地助手：启动器返回失败或长时间不就绪都返回失败结果', async () => {
  const chromeApi = {
    runtime: {
      lastError: null,
      sendNativeMessage(name, message, callback) {
        callback({ ok: false, status: 'start_timeout', port: 47821 });
      },
    },
  };
  const failed = await startLocalHelper({
    chromeApi,
    pollMs: 5,
    waitMs: 40,
    fetchImpl: async () => new Response('down', { status: 503 }),
  });
  assert.equal(failed.ok, false);
  assert.match(failed.error, /启动器返回失败/);

  const slow = await startLocalHelper({
    chromeApi: {
      runtime: {
        lastError: null,
        sendNativeMessage(name, message, callback) {
          callback({ ok: true, status: 'started', port: 47821 });
        },
      },
    },
    pollMs: 5,
    waitMs: 30,
    fetchImpl: async () => new Response('down', { status: 503 }),
  });
  assert.equal(slow.ok, false);
  assert.match(slow.error, /预期时间/);

  const unsupported = await startLocalHelper({
    chromeApi: {},
    fetchImpl: async () => { throw new Error('Failed to fetch'); },
  });
  assert.equal(unsupported.ok, false);
  assert.match(unsupported.error, /不支持/);
});

await test('增量 MD5 / SHA1 与 hashFile 对照 Node crypto 一致', async () => {
  for (const len of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000, 70000]) {
    const buf = crypto.randomBytes(len);
    const md5 = crypto.createHash('md5').update(buf).digest('hex');
    const sha1 = crypto.createHash('sha1').update(buf).digest('hex');
    const m = new Md5();
    const s = new Sha1();
    for (let i = 0; i < len; i += 37) {
      const part = buf.subarray(i, i + 37);
      m.update(part);
      s.update(part);
    }
    assert.equal(m.digestHex(), md5, `MD5 len=${len}`);
    assert.equal(s.digestHex(), sha1, `SHA1 len=${len}`);
    assert.equal(md5Hex(buf), md5);
    assert.equal(sha1Hex(buf), sha1);
  }
  const big = crypto.randomBytes(123456);
  const hashed = await hashFile(new Blob([big]), { chunkSize: 5000 });
  assert.equal(hashed.md5, crypto.createHash('md5').update(big).digest('hex'));
  assert.equal(hashed.sha1, crypto.createHash('sha1').update(big).digest('hex'));
  const empty = await hashFile(new Blob([]));
  assert.equal(empty.md5, 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(empty.sha1, 'da39a3ee5e6b4b0d3255bfef95601890afd80709');
});

await test('高级设置默认值与规范化（越界/非法值回退）', () => {
  const defaults = defaultAdvancedSecurityConfig();
  assert.equal(SECURITY_ADVANCED_KEY, 'pcl-downloader-ext.security-advanced.v1');
  assert.equal(CLOUD_360_DEFAULT_ENDPOINT, 'https://api.f.360.cn/files/std/v2/cloud_safe_info');
  assert.equal(defaults.magikaEnabled, true);
  assert.equal(defaults.magikaThreshold, 50);
  assert.equal(defaults.helperTimeoutSec, 45);
  assert.equal(defaults.unknownAction, 'save');
  assert.equal(defaults.cloud360.enabled, false);
  assert.equal(defaults.cloud360.maliciousLevel, 70);
  assert.equal(defaults.cloud360.suspiciousLevel, 50);

  const norm = normalizeAdvancedSecurityConfig({
    magikaEnabled: false,
    magikaThreshold: 999,
    magikaMismatchSeverity: 'boom',
    helperTimeoutSec: -5,
    helperFailAction: 'malicious',
    unknownAction: 'suspicious',
    externalFailAction: 'xx',
    cloud360: { enabled: true, appid: '  a  ', secret: ' s ', endpoint: '', maliciousLevel: 500, suspiciousLevel: -1, timeoutSec: 0 },
    custom: { enabled: true, label: '  我的服务 ', endpoint: ' http://127.0.0.1:9/scan ', verdictPath: '', maliciousRules: '', unmatchedAction: 'bad', timeoutSec: 999 },
  });
  assert.equal(norm.magikaEnabled, false);
  assert.equal(norm.magikaThreshold, 100);
  assert.equal(norm.magikaMismatchSeverity, 'suspicious');
  assert.equal(norm.helperTimeoutSec, 3);
  assert.equal(norm.helperFailAction, 'malicious');
  assert.equal(norm.unknownAction, 'suspicious');
  assert.equal(norm.externalFailAction, 'ignore');
  assert.equal(norm.cloud360.appid, 'a');
  assert.equal(norm.cloud360.secret, 's');
  assert.equal(norm.cloud360.endpoint, CLOUD_360_DEFAULT_ENDPOINT);
  assert.equal(norm.cloud360.maliciousLevel, 100);
  assert.equal(norm.cloud360.suspiciousLevel, 0);
  assert.equal(norm.cloud360.timeoutSec, 1);
  assert.equal(norm.custom.label, '我的服务');
  assert.equal(norm.custom.endpoint, 'http://127.0.0.1:9/scan');
  assert.equal(norm.custom.verdictPath, 'verdict');
  assert.equal(norm.custom.maliciousRules, 'malicious');
  assert.equal(norm.custom.unmatchedAction, 'clean');
  assert.equal(norm.custom.timeoutSec, 120);
});

await test('JSON 路径与自定义规则表达式', () => {
  assert.equal(readJsonPath({ verdict: 'malicious' }, 'verdict'), 'malicious');
  assert.equal(readJsonPath({ result: { risk: 75 } }, 'result.risk'), 75);
  assert.equal(readJsonPath({ data: { results: [{ info: { level: 70 } }] } }, 'data.results[0].info.level'), 70);
  assert.equal(readJsonPath({ a: 1 }, '$.a'), 1);
  assert.equal(readJsonPath({ a: 1 }, 'b.c'), undefined);
  assert.equal(readJsonPath(null, 'a'), undefined);

  assert.equal(matchesAnyRule('malicious', 'malicious,danger'), true);
  assert.equal(matchesAnyRule('safe', 'malicious,danger'), false);
  assert.equal(matchesAnyRule(75, '>=70'), true);
  assert.equal(matchesAnyRule(69, '>=70'), false);
  assert.equal(matchesAnyRule(50, '<=50'), true);
  assert.equal(matchesAnyRule(5, '<5'), false);
  assert.equal(matchesAnyRule('High-Risk', 'contains:risk'), true);
  assert.equal(matchesAnyRule(['safe', 'warn'], 'warn'), true);
  assert.equal(matchesAnyRule('anything', '*'), true);
  assert.equal(matchesAnyRule(true, 'true'), true);
  assert.equal(matchesAnyRule('', ''), false);
});

await test('自定义阈值/严重级别：Magika 与文件名检查可按高级设置调整', () => {
  // 置信度阈值 99%：score 0.9 不触发不匹配
  const high = analyzeMagika({ label: 'pebin', score: 0.9 }, 'photo.jpg', { threshold: 0.99 });
  assert.equal(high.threats.length, 0);
  const low = analyzeMagika({ label: 'pebin', score: 0.9 }, 'photo.jpg', { threshold: 0.5 });
  assert.equal(low.threats.length, 1);
  const severe = analyzeMagika({ label: 'pebin', score: 0.9 }, 'photo.jpg', { severity: 'malicious' });
  assert.equal(severe.threats[0].severity, 'malicious');

  assert.equal(inspectFilename('invoice.pdf.exe', { enabled: false }).length, 0);
  const sev = inspectFilename('invoice.pdf.exe', { severity: 'malicious' });
  assert.equal(sev.length, 1);
  assert.equal(sev[0].severity, 'malicious');
});

await test('高级策略汇总：关闭引擎、助手失败判危险/可疑、未完成判风险', () => {
  const magika = { label: 'pebin', score: 0.95, isText: false };
  const helperClean = normalizeHelperResult({ ok: true, verdict: 'clean', threats: [] });

  const magikaOff = buildScanResult({
    mode: 'auto', fileName: 'photo.jpg', magika, helper: helperClean,
    advanced: { magikaEnabled: false },
  });
  assert.equal(magikaOff.verdict, 'clean');
  assert.equal(magikaOff.threats.length, 0);
  assert.ok(magikaOff.notes.some((n) => n.includes('Magika 类型识别已关闭')));
  assert.equal(magikaOff.engines.magika, null);

  const helperOff = buildScanResult({
    mode: 'auto', fileName: 'clean.txt', magika: { label: 'txt', score: 0.99 }, helper: null, helperError: 'unused',
    advanced: { helperEnabled: false },
  });
  assert.equal(helperOff.verdict, 'clean');
  assert.ok(helperOff.notes.some((n) => n.includes('本地扫描助手已关闭')));
  assert.ok(!helperOff.notes.some((n) => n.includes('本地扫描助手不可用')));
  assert.equal(helperOff.engines.helperOnline, false);

  const helperFailMal = buildScanResult({
    mode: 'auto', fileName: 'clean.txt',
    magika: { label: 'txt', score: 0.99 },
    helperError: '连接超时',
    advanced: { helperFailAction: 'malicious' },
  });
  assert.equal(helperFailMal.verdict, 'malicious');
  assert.ok(helperFailMal.threats.some((t) => t.engine === 'policy' && t.name === 'helper-unavailable' && t.severity === 'malicious'));
  assert.match(helperFailMal.summary, /发现危险/);

  const helperFailSus = buildScanResult({
    mode: 'ask', fileName: 'clean.txt',
    magika: { label: 'txt', score: 0.99 },
    helperError: '连接超时',
    advanced: { helperFailAction: 'suspicious' },
  });
  assert.equal(helperFailSus.verdict, 'suspicious');

  const unknownDefault = buildScanResult({
    mode: 'ask', fileName: 'x.bin', magikaError: 'magika failed', helperError: 'helper failed',
  });
  assert.equal(unknownDefault.verdict, 'unknown');
  const unknownRisk = buildScanResult({
    mode: 'ask', fileName: 'x.bin', magikaError: 'magika failed', helperError: 'helper failed',
    advanced: { unknownAction: 'suspicious' },
  });
  assert.equal(unknownRisk.verdict, 'suspicious');
  assert.ok(unknownRisk.threats.some((t) => t.name === 'scan-incomplete'));
  assert.match(unknownRisk.summary, /发现可疑/);
});

await test('高级策略汇总：外部服务失败策略与 360 / 自定义结果合并', () => {
  const externalFail = buildScanResult({
    mode: 'auto', fileName: 'clean.txt',
    magika: { label: 'txt', score: 0.99 },
    advanced: { externalFailAction: 'suspicious' },
    cloud360: { configured: true, ok: false, error: '360 云查请求超时（15 秒）' },
  });
  assert.equal(externalFail.verdict, 'suspicious');
  assert.ok(externalFail.threats.some((t) => t.engine === 'policy' && t.name === 'cloud360-unavailable'));
  assert.ok(externalFail.notes.some((n) => n.includes('360 云查不可用')));

  const combined = buildScanResult({
    mode: 'auto', fileName: 'clean.txt',
    magika: { label: 'txt', score: 0.99 },
    helper: normalizeHelperResult({ ok: true, verdict: 'clean', threats: [] }),
    cloud360: {
      configured: true, ok: true, verdict: 'clean', threats: [], notes: ['360 云查：level 20（白）'], details: { level: 20 },
    },
    custom: {
      configured: true, ok: true, appLabel: '自建引擎', verdict: 'clean', threats: [], notes: ['自建引擎：未报毒'], details: {},
    },
  });
  assert.equal(combined.verdict, 'clean');
  assert.ok(combined.summary.includes('360 云查'));
  assert.ok(combined.summary.includes('自建引擎'));
  assert.equal(combined.engines.cloud360.level, 20);
  assert.equal(combined.engines.custom.appLabel, '自建引擎');

  const externalThreat = buildScanResult({
    mode: 'auto', fileName: 'evil.bin',
    advanced: { helperEnabled: false, magikaEnabled: false, externalFailAction: 'ignore' },
    cloud360: {
      configured: true, ok: true, verdict: 'malicious',
      threats: [{ engine: '360-cloud', severity: 'malicious', name: '360-cloud-malicious', title: '360 云查：确认恶意（level 70）', detail: '木马' }],
      notes: [],
    },
  });
  assert.equal(externalThreat.verdict, 'malicious');
  assert.equal(externalThreat.threats.length, 1);
});

await test('360 云查 V2：签名头、请求体与 level 判定（恶意/可疑/干净/未收录）', async () => {
  const content = Buffer.from('hello 360 cloud scan');
  const file = new Blob([content]);
  const md5 = crypto.createHash('md5').update(content).digest('hex');
  const sha1 = crypto.createHash('sha1').update(content).digest('hex');
  const captures = [];
  let replyLevel = 70;
  const fetchImpl = async (url, init) => {
    captures.push({ url, init });
    return new Response(JSON.stringify({
      code: 0,
      msg: 'success',
      data: {
        results: replyLevel === null ? [] : [{
          md5,
          sha1,
          info: {
            level: replyLevel,
            malware: replyLevel >= 70 ? 'Win32/Trojan.Test' : '',
            exts: [{ key: 'type_desc', value: '木马程序' }],
          },
        }],
      },
    }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  const baseCfg = normalizeAdvancedSecurityConfig({
    cloud360: { enabled: true, appid: 'app-1', secret: 'sec-1' },
  }).cloud360;

  const mal = await scanWith360Cloud({
    file, config: baseCfg, fetchImpl, now: () => 1700000000000, random: () => 0.12345678,
  });
  assert.equal(mal.verdict, 'malicious');
  assert.equal(mal.threats[0].engine, '360-cloud');
  assert.match(mal.threats[0].title, /确认恶意（level 70）/);
  assert.match(mal.threats[0].detail, /Win32\/Trojan\.Test/);
  assert.match(mal.threats[0].detail, /木马程序/);
  assert.equal(mal.details.level, 70);
  assert.equal(level360Name(70), '确认黑（病毒/木马）');

  const cap = captures[0];
  assert.equal(cap.url, 'https://api.f.360.cn/files/std/v2/cloud_safe_info');
  assert.equal(cap.init.method, 'POST');
  const body = cap.init.body;
  assert.deepEqual(JSON.parse(body), { data: [{ md5, sha1 }] });
  const bodyMd5 = crypto.createHash('md5').update(body).digest('hex');
  const nonce = '12345678';
  const timestamp = '1700000000';
  const expectedSig = crypto.createHash('md5')
    .update(`${bodyMd5}app-1${nonce}${timestamp}sec-1`).digest('hex').slice(16);
  assert.equal(cap.init.headers['X-360-Key'], 'app-1');
  assert.equal(cap.init.headers['X-360-Nonce'], nonce);
  assert.equal(cap.init.headers['X-360-Timestamp'], timestamp);
  assert.equal(cap.init.headers['X-360-Signature'], expectedSig);
  assert.equal(cap.init.headers['Content-Type'], 'application/json');

  replyLevel = 60;
  const sus = await scanWith360Cloud({ file, config: baseCfg, fetchImpl, now: () => 1700000000000, random: () => 0.5 });
  assert.equal(sus.verdict, 'suspicious');
  assert.match(sus.threats[0].title, /疑似威胁（level 60）/);

  // 自定义阈值：maliciousLevel 80 时 level 70 降为可疑
  const customCfg = normalizeAdvancedSecurityConfig({
    cloud360: { enabled: true, appid: 'app-1', secret: 'sec-1', maliciousLevel: 80, suspiciousLevel: 60 },
  }).cloud360;
  replyLevel = 70;
  const susByThreshold = await scanWith360Cloud({ file, config: customCfg, fetchImpl });
  assert.equal(susByThreshold.verdict, 'suspicious');

  replyLevel = 20;
  const clean = await scanWith360Cloud({ file, config: baseCfg, fetchImpl });
  assert.equal(clean.verdict, 'clean');
  assert.equal(clean.threats.length, 0);
  assert.match(clean.notes[0], /level 20（白）/);

  replyLevel = null;
  const missing = await scanWith360Cloud({ file, config: baseCfg, fetchImpl });
  assert.equal(missing.verdict, 'clean');
  assert.match(missing.notes[0], /未返回该文件/);
});

await test('360 云查 V2：缺凭据、错误码与缺少 level 的异常处理', async () => {
  const file = new Blob(['x']);
  const cfg = normalizeAdvancedSecurityConfig({ cloud360: { enabled: true, appid: '', secret: '' } }).cloud360;
  await assert.rejects(() => scanWith360Cloud({ file, config: cfg, fetchImpl: async () => new Response('{}') }), /未填写 APPID 或 Secret/);
  const okCfg = normalizeAdvancedSecurityConfig({ cloud360: { enabled: true, appid: 'a', secret: 's' } }).cloud360;
  await assert.rejects(
    () => scanWith360Cloud({ file, config: okCfg, fetchImpl: async () => new Response(JSON.stringify({ code: 500, msg: 'bad sign' }), { status: 200 }) }),
    /360 云查返回错误：bad sign/,
  );
  await assert.rejects(
    () => scanWith360Cloud({ file, config: okCfg, fetchImpl: async () => new Response('not json', { status: 200 }) }),
    /不是合法 JSON/,
  );
  const xMd5 = crypto.createHash('md5').update('x').digest('hex');
  await assert.rejects(
    () => scanWith360Cloud({ file, config: okCfg, fetchImpl: async () => new Response(JSON.stringify({ code: 0, data: { results: [{ md5: xMd5, info: {} }] } }), { status: 200 }) }),
    /缺少 level/,
  );
});

await test('自定义安全服务：POST 原始文件、JSON 路径与规则判定', async () => {
  const calls = [];
  let responseBody = { result: { risk: 75 }, message: '命中自建规则' };
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return new Response(JSON.stringify(responseBody), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  const cfg = normalizeAdvancedSecurityConfig({
    custom: {
      enabled: true, label: '我的引擎', endpoint: 'http://127.0.0.1:9999/scan',
      verdictPath: 'result.risk', maliciousRules: '>=70', suspiciousRules: 'contains:risk',
      unmatchedAction: 'clean', timeoutSec: 12,
    },
  }).custom;

  const mal = await scanWithCustomService({ file: new Blob(['abcdef']), fileName: '测试 文件.bin', config: cfg, fetchImpl });
  assert.equal(mal.verdict, 'malicious');
  assert.equal(mal.appLabel, '我的引擎');
  assert.match(mal.threats[0].title, /我的引擎：判定为危险/);
  assert.match(mal.threats[0].detail, /result\.risk = 75/);
  assert.match(mal.threats[0].detail, /命中自建规则/);
  assert.equal(calls[0].url, 'http://127.0.0.1:9999/scan');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers['Content-Type'], 'application/octet-stream');
  assert.equal(calls[0].init.headers['X-Filename'], encodeURIComponent('测试 文件.bin'));
  assert.equal(calls[0].init.headers['X-Partial'], '0');
  assert.equal(calls[0].init.headers['X-Original-Size'], '6');

  responseBody = { result: { risk: 'high-risk' } };
  const sus = await scanWithCustomService({ file: new Blob(['x']), fileName: 'x.bin', config: cfg, fetchImpl });
  assert.equal(sus.verdict, 'suspicious');

  responseBody = { result: { risk: 'safe' } };
  const clean = await scanWithCustomService({ file: new Blob(['x']), fileName: 'x.bin', config: cfg, fetchImpl });
  assert.equal(clean.verdict, 'clean');
  assert.equal(clean.threats.length, 0);
  assert.match(clean.notes[0], /未报毒/);

  const unmatchedSusCfg = { ...cfg, unmatchedAction: 'suspicious' };
  const unmatchedSus = await scanWithCustomService({ file: new Blob(['x']), fileName: 'x.bin', config: unmatchedSusCfg, fetchImpl });
  assert.equal(unmatchedSus.verdict, 'suspicious');

  responseBody = { other: 1 };
  await assert.rejects(
    () => scanWithCustomService({ file: new Blob(['x']), fileName: 'x.bin', config: cfg, fetchImpl }),
    /找不到判定字段/,
  );
  await assert.rejects(
    () => scanWithCustomService({ file: new Blob(['x']), fileName: 'x.bin', config: { ...cfg, endpoint: 'ftp://x' }, fetchImpl }),
    /地址无效/,
  );
  await assert.rejects(
    () => scanWithCustomService({ file: new Blob(['x']), fileName: 'x.bin', config: cfg, fetchImpl: async () => new Response('bad', { status: 500 }) }),
    /返回 HTTP 500/,
  );
});

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exitCode = 1;
