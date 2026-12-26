import http from 'node:http';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import {
  downloadFile,
  probeSource,
  parseContentRange,
  parseContentDispositionFilename,
  sanitizeFilename,
  filenameFromUrl,
  formatBytes,
  EngineConfig,
} from '../lib/downloader-core.js';

const MiB = 1024 * 1024;

const datasets = {
  main: crypto.randomBytes(20 * MiB),
  small: crypto.randomBytes(1 * MiB),
  norange: crypto.randomBytes(9 * MiB),
  slow: crypto.randomBytes(8 * MiB),
  empty: Buffer.alloc(0),
};

const routes = {
  '/main': { key: 'main', delayMs: 1 },
  '/small': { key: 'small' },
  '/norange': { key: 'norange', ignoreRange: true },
  '/slow': { key: 'slow', delayMs: 25 },
  '/empty': { key: 'empty' },
};

const stats = Object.fromEntries(
  Object.keys(routes).map((route) => [route, { requests: [], active: 0, maxActive: 0 }]),
);

function resetStats() {
  for (const stat of Object.values(stats)) {
    stat.requests.length = 0;
    stat.active = 0;
    stat.maxActive = 0;
  }
}

function createServer() {
  return http.createServer((req, res) => {
    const pathname = new URL(req.url, 'http://localhost').pathname;
    const route = routes[pathname];
    if (!route) {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    const data = datasets[route.key];
    const stat = stats[pathname];
    stat.requests.push({ method: req.method, range: req.headers.range ?? null });
    stat.active += 1;
    stat.maxActive = Math.max(stat.maxActive, stat.active);
    res.once('close', () => {
      stat.active -= 1;
    });

    const size = data.length;
    let status = 200;
    let start = 0;
    let end = size - 1;
    const headers = {
      'Content-Type': 'application/octet-stream',
      'Accept-Ranges': route.ignoreRange ? 'none' : 'bytes',
    };

    const rangeHeader = req.headers.range;
    if (rangeHeader && !route.ignoreRange) {
      const match = /^bytes=(\d+)-(\d*)$/.exec(rangeHeader);
      if (!match) {
        res.writeHead(416, { 'Content-Range': `bytes */${size}` });
        res.end();
        return;
      }
      start = Number(match[1]);
      end = match[2] === '' ? size - 1 : Math.min(Number(match[2]), size - 1);
      if (start >= size || start > end) {
        res.writeHead(416, { 'Content-Range': `bytes */${size}` });
        res.end();
        return;
      }
      status = 206;
      headers['Content-Range'] = `bytes ${start}-${end}/${size}`;
    }

    headers['Content-Length'] = end >= start ? end - start + 1 : 0;
    res.writeHead(status, headers);
    if (req.method === 'HEAD' || end < start) {
      res.end();
      return;
    }

    const chunkSize = 64 * 1024;
    let position = start;
    (async () => {
      try {
        while (position <= end) {
          if (res.destroyed || res.writableEnded) return;
          const next = Math.min(end + 1, position + chunkSize);
          const ok = res.write(data.subarray(position, next));
          position = next;
          if (route.delayMs) {
            await new Promise((resolve) => setTimeout(resolve, route.delayMs));
          } else if (!ok) {
            await new Promise((resolve) => {
              const onDrain = () => {
                res.off('close', onClose);
                resolve();
              };
              const onClose = () => {
                res.off('drain', onDrain);
                resolve();
              };
              res.once('drain', onDrain);
              res.once('close', onClose);
            });
          }
        }
        if (!res.writableEnded) res.end();
      } catch {
        try {
          res.destroy();
        } catch {
          // ignore
        }
      }
    })();
  });
}

class TestSink {
  constructor(expectedSize) {
    this.buffer = new Uint8Array(expectedSize);
    this.bytesWritten = 0;
    this.writes = 0;
    this.closedWith = undefined;
    this.aborted = false;
  }

  async write(position, data) {
    if (position + data.byteLength > this.buffer.length) {
      throw new Error(`write out of bounds: ${position}+${data.byteLength}`);
    }
    this.buffer.set(data, position);
    this.bytesWritten += data.byteLength;
    this.writes += 1;
  }

  async close(size) {
    this.closedWith = size;
  }

  async abort() {
    this.aborted = true;
  }
}

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    resetStats();
    await fn();
    passed += 1;
    console.log(`PASS  ${name}`);
  } catch (error) {
    failed += 1;
    console.error(`FAIL  ${name}`);
    console.error(error);
  }
}

const server = createServer();
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${server.address().port}`;

try {
  await test('解析 Header 与文件名工具函数', async () => {
    assert.deepEqual(parseContentRange('bytes 0-0/12345'), { from: 0, to: 0, total: 12345 });
    assert.equal(parseContentRange('bytes 0-0/*').total, null);
    assert.equal(parseContentRange('bytes 0-99/100').to, 99);
    assert.equal(parseContentRange('nonsense'), null);
    assert.equal(parseContentDispositionFilename('attachment; filename="a b.txt"'), 'a b.txt');
    assert.equal(
      parseContentDispositionFilename("attachment; filename*=UTF-8''%E4%B8%AD%E6%96%87.zip"),
      '中文.zip',
    );
    assert.equal(sanitizeFilename('a/b:c?.zip'), 'a_b_c_.zip');
    assert.equal(filenameFromUrl('https://example.com/files/hello%20world.zip?x=1'), 'hello world.zip');
    assert.equal(formatBytes(1024), '1.00 KB');
    assert.equal(EngineConfig.targetSegmentSize, 8 * MiB);
    assert.equal(EngineConfig.smallFileThreshold, 4 * MiB);
  });

  await test('probeSource 识别 Range 支持与总大小', async () => {
    const ranged = await probeSource(`${base}/main`);
    assert.deepEqual(ranged, {
      rangeSupported: true,
      totalSize: datasets.main.length,
      fileName: null,
    });
    const ignored = await probeSource(`${base}/norange`);
    assert.equal(ignored.rangeSupported, false);
    assert.equal(ignored.totalSize, datasets.norange.length);
    const empty = await probeSource(`${base}/empty`);
    assert.equal(empty.rangeSupported, true);
    assert.equal(empty.totalSize, 0);
  });

  await test('多线程分段下载（20 MiB）产生并发连接且字节一致', async () => {
    const sink = new TestSink(datasets.main.length);
    const phases = new Set();
    const logs = [];
    let maxActive = 0;
    let lastProgress = null;
    const result = await downloadFile({
      url: `${base}/main`,
      sink,
      threads: 4,
      onProgress(progress) {
        phases.add(progress.phase);
        if (progress.active) maxActive = Math.max(maxActive, progress.active);
        lastProgress = progress;
      },
      onLog(message) {
        logs.push(message);
      },
    });
    assert.equal(result.mode, 'adaptive');
    assert.equal(sink.closedWith, datasets.main.length);
    assert.equal(sink.bytesWritten, datasets.main.length);
    assert.ok(Buffer.from(sink.buffer).equals(datasets.main), '下载内容应与源文件一致');
    assert.ok(phases.has('adaptive'));
    assert.ok(maxActive >= 2, `应观察到并发连接，实际最大 ${maxActive}`);
    assert.ok(stats['/main'].maxActive >= 2, `服务器并发应为多连接，实际 ${stats['/main'].maxActive}`);
    assert.equal(lastProgress.done, true);
    assert.equal(lastProgress.downloaded, datasets.main.length);
    assert.ok(logs.some((line) => line.includes('分段计划')));
    // 分段数：ceil(20MiB / 8MiB) = 3
    const rangedRequests = stats['/main'].requests.filter((request) => request.range);
    assert.ok(rangedRequests.length >= 4, '应包含 1 次探测 + 至少 3 个分段请求');
  });

  await test('小于 4 MiB 的文件回退为单线程顺序下载', async () => {
    const sink = new TestSink(datasets.small.length);
    const result = await downloadFile({
      url: `${base}/small`,
      sink,
      threads: 8,
      onProgress() {},
      onLog() {},
    });
    assert.equal(result.mode, 'sequential');
    assert.equal(sink.closedWith, datasets.small.length);
    assert.ok(Buffer.from(sink.buffer).equals(datasets.small));
    assert.ok(
      stats['/small'].requests.some((request) => request.range === null),
      '应回退到不带 Range 的完整 GET',
    );
  });

  await test('服务器忽略 Range 时回退为单线程顺序下载（9 MiB）', async () => {
    const sink = new TestSink(datasets.norange.length);
    const result = await downloadFile({
      url: `${base}/norange`,
      sink,
      threads: 8,
      onProgress() {},
      onLog() {},
    });
    assert.equal(result.mode, 'sequential');
    assert.equal(sink.closedWith, datasets.norange.length);
    assert.ok(Buffer.from(sink.buffer).equals(datasets.norange));
  });

  await test('空文件（0 字节）直接完成', async () => {
    const sink = new TestSink(0);
    const result = await downloadFile({
      url: `${base}/empty`,
      sink,
      threads: 8,
      onProgress() {},
      onLog() {},
    });
    assert.equal(result.mode, 'empty');
    assert.equal(sink.closedWith, 0);
    assert.equal(sink.bytesWritten, 0);
  });

  await test('取消下载会抛出 AbortError 且不关闭 Sink', async () => {
    const sink = new TestSink(datasets.slow.length);
    const controller = new AbortController();
    let aborted = false;
    let progressAfterAbort = false;
    const job = downloadFile({
      url: `${base}/slow`,
      sink,
      threads: 2,
      signal: controller.signal,
      onProgress(progress) {
        if (aborted) progressAfterAbort = true;
        if (!aborted && progress.phase === 'adaptive' && progress.downloaded > 0) {
          aborted = true;
          controller.abort();
        }
      },
      onLog() {},
    });
    await assert.rejects(job, (error) => error?.name === 'AbortError');
    assert.equal(aborted, true);
    assert.equal(sink.closedWith, undefined, '取消时不应提交关闭文件');
    assert.equal(progressAfterAbort, false);
  });

  await test('无法连接或 HTTP 错误时给出可读错误', async () => {
    await assert.rejects(
      probeSource(`${base}/missing`),
      /HTTP 404/,
    );
    await assert.rejects(
      probeSource('http://127.0.0.1:1/nope'),
      /无法连接下载地址/,
    );
  });

  console.log(`\n${passed} passed, ${failed} failed`);
} finally {
  await new Promise((resolve) => server.close(resolve));
}

if (failed > 0) process.exitCode = 1;
