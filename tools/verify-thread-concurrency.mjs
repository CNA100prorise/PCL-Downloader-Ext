// PCL 多线程下载器 · 线程数真实并发验证工具（CDP + 本地可控 Range 服务器）
//
// 用法：
//   node tools/verify-thread-concurrency.mjs [--cdp=9411] [--threads=4,8,16,12] [--h2=16] [--json=<path>] [--keep]
//
// 设计要点：
// 1. 本地 HTTP/1.1 服务器支持 Range / 206 / Content-Range / Accept-Ranges / Content-Disposition，
//    对每个 Range 响应按“每连接固定速率”做严格令牌桶限速（PER_CONN_RATE），使并发重叠可被精确观测。
// 2. 服务端按 socket 维度记录 TCP 连接生命周期，按请求维度记录每个分段 Range 请求的
//    [到达, 响应结束] 区间；用扫描线计算“最大同时活跃分段请求数”“最大同时在线 TCP 连接数”
//    以及并发直方图（各并发级别持续了多久）。同时保留 25ms 采样做交叉校验。
// 3. 在真实 Edge（独立临时 profile + 独立下载目录）中打开 chrome-extension://<id>/downloader.html，
//    真实操作 #threads 滑块（input 事件 + 校验 localStorage）、#url、#filename，点击开始下载；
//    轮询 chrome.storage.session 的 pclDownloaderJob.v1，采集引擎自报的 active / segmentCount /
//    expandedSegmentCount / 日志，并与服务端观测对比；最后校验落盘文件名、大小、SHA-256。
// 4. 可选 --h2=<threads,...>：用自签证书的 HTTPS + HTTP/2 服务器再跑一遍（Edge 以
//    --ignore-certificate-errors 启动），验证 HTTP/2 多路复用下的并发流数，用于对照
//    HTTP/1.1 每主机连接数上限（Chromium 约 6 条）。
//
// 注意：本工具只读取库里的 EngineConfig 常量，不修改任何生产代码。
import http from 'node:http';
import http2 from 'node:http2';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, execFileSync } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { EngineConfig } from '../lib/downloader-core.js';

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EDGE = 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const EXTENSION_NAME = 'PCL 多线程下载器';
const JOB_KEY = 'pclDownloaderJob.v1';
const THREADS_STORAGE_KEY = 'pcl-downloader-ext.threads';

const args = {};
for (const raw of process.argv.slice(2)) {
  const m = /^--([^=]+)(?:=(.*))?$/.exec(raw);
  if (m) args[m[1]] = m[2] ?? '1';
}
const cdpPort = Number(args.cdp || 9411);
const threadPlan = String(args.threads || '4,8,16,12')
  .split(',')
  .map((v) => Number(v.trim()))
  .filter((v) => Number.isFinite(v) && v >= 1);
const h2Threads = args.h2
  ? String(args.h2)
      .split(',')
      .map((v) => Number(v.trim()))
      .filter((v) => Number.isFinite(v) && v >= 1)
  : [];
const jsonOut = args.json || '';
const keepProfile = Boolean(args.keep);

// 128 MiB = 16 × targetSegmentSize(8 MiB)，保证 8/12/16 线程时都有足够分段（workerCount = min(段数, threads)）。
const FILE_SIZE = 128 * 1024 * 1024;
const CHUNK = 64 * 1024;
const PER_CONN_RATE = 4 * 1024 * 1024; // 每连接 4 MiB/s：单连接 8 MiB 分段约 2s，便于并发重叠与观测
const EXPECTED_SEGMENTS = Math.min(
  EngineConfig.maxSegmentCount,
  Math.ceil(FILE_SIZE / EngineConfig.targetSegmentSize),
);

// 确定性测试内容
const content = Buffer.allocUnsafe(FILE_SIZE);
for (let off = 0; off < FILE_SIZE; off += 4) {
  content.writeUInt32LE(Math.imul(off >>> 2, 2654435761) >>> 0, off);
}
const expectedSha256 = crypto.createHash('sha256').update(content).digest('hex');

let profileDir = '';
let downloadDir = '';
let edgeProc = null;
let h1 = null;
let h2 = null;
let h2CertDir = '';

/* ------------------------------------------------------------------ */
/* 扫描线：给定若干 [start, end] 区间，计算最大重叠数 + 各并发级别持续时间 */
/* ------------------------------------------------------------------ */
function analyzeOverlap(intervals) {
  const points = [];
  for (const iv of intervals) {
    points.push(iv.start, iv.end);
  }
  const times = [...new Set(points)].sort((a, b) => a - b);
  const hist = new Map();
  let max = 0;
  let span = 0;
  for (let i = 0; i + 1 < times.length; i += 1) {
    const a = times[i];
    const b = times[i + 1];
    if (!(b > a)) continue;
    const mid = (a + b) / 2;
    let count = 0;
    for (const iv of intervals) {
      if (iv.start <= mid && mid <= iv.end) count += 1;
    }
    hist.set(count, (hist.get(count) || 0) + (b - a));
    if (count > max) max = count;
    span += b - a;
  }
  const histogram = [...hist.entries()]
    .filter(([, ms]) => ms > 0)
    .sort((x, y) => x[0] - y[0])
    .map(([level, ms]) => ({ level, ms: Math.round(ms) }));
  return { max, histogram, spanMs: Math.round(span), intervals: intervals.length };
}

/* ------------------------------------------------------------------ */
/* HTTP/1.1 可控 Range 服务器                                          */
/* ------------------------------------------------------------------ */
function createH1Server(fileContent, fileSize, perConnRate) {
  const state = {
    t0: performance.now(),
    requests: [],
    sockets: new Map(),
    socketLog: [],
    liveSockets: 0,
    activeSegment: 0,
    maxActiveSegment: 0,
    samples: [],
    reqSeq: 0,
    sockSeq: 0,
  };
  const now = () => performance.now() - state.t0;
  let sampleTimer = null;

  function pumpBody(res, record, offset, length) {
    const startedAt = now();
    let sent = 0;
    let timer = null;
    const pump = () => {
      timer = null;
      if (res.destroyed || res.writableEnded) return;
      const elapsed = (now() - startedAt) / 1000;
      const allowed = Math.min(length, Math.floor(elapsed * perConnRate));
      while (sent < allowed) {
        const n = Math.min(CHUNK, allowed - sent, length - sent);
        if (n <= 0) break;
        res.write(fileContent.subarray(offset + sent, offset + sent + n));
        sent += n;
        record.bytesSent = sent;
        if (record.firstByteAt === null) record.firstByteAt = now();
      }
      if (sent >= length) {
        res.end();
        return;
      }
      timer = setTimeout(pump, 15);
      record._timer = timer;
    };
    pump();
  }

  const server = http.createServer((req, res) => {
    const t = now();
    const url = new URL(req.url, 'http://127.0.0.1');
    const name = decodeURIComponent(url.pathname.replace(/^\/+/, '')) || 'index.html';
    const run = url.searchParams.get('run') || name.replace(/\.[^.]+$/, '');
    const rangeRaw = typeof req.headers.range === 'string' ? req.headers.range.trim() : '';
    const sockRec = state.sockets.get(req.socket);
    if (sockRec) sockRec.requestCount += 1;

    const record = {
      id: ++state.reqSeq,
      run,
      name,
      method: req.method,
      range: rangeRaw || null,
      remotePort: req.socket.remotePort,
      kind: 'other',
      status: 0,
      rangeFrom: null,
      rangeTo: null,
      declaredBytes: 0,
      bytesSent: 0,
      startAt: t,
      headersSentAt: null,
      firstByteAt: null,
      endAt: null,
      aborted: false,
      _done: false,
      _counted: false,
      _timer: null,
    };
    state.requests.push(record);

    const finish = (aborted) => {
      if (record._done) return;
      record._done = true;
      if (record._timer) {
        clearTimeout(record._timer);
        record._timer = null;
      }
      record.endAt = now();
      record.aborted = aborted;
      if (record._counted) {
        record._counted = false;
        state.activeSegment = Math.max(0, state.activeSegment - 1);
      }
    };
    res.on('finish', () => finish(false));
    res.on('close', () => {
      if (!res.writableFinished) finish(true);
      else finish(false);
    });
    res.on('error', () => finish(true));

    const baseHeaders = {
      'Content-Type': 'application/octet-stream',
      'Accept-Ranges': 'bytes',
      'Content-Disposition': `attachment; filename="${name.replace(/"/g, '')}"`,
      'Cache-Control': 'no-store',
    };

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      record.kind = 'other';
      res.writeHead(405, { 'Content-Length': '0' });
      res.end();
      return;
    }

    if (rangeRaw) {
      const m = /^bytes=(\d+)-(\d*)$/.exec(rangeRaw);
      if (!m) {
        record.kind = 'invalid-range';
        res.writeHead(416, { 'Content-Range': `bytes */${fileSize}`, 'Content-Length': '0' });
        res.end();
        return;
      }
      const from = Number(m[1]);
      const to = m[2] === '' ? fileSize - 1 : Math.min(Number(m[2]), fileSize - 1);
      if (from >= fileSize || from > to) {
        record.kind = 'invalid-range';
        res.writeHead(416, { 'Content-Range': `bytes */${fileSize}`, 'Content-Length': '0' });
        res.end();
        return;
      }
      const length = to - from + 1;
      record.rangeFrom = from;
      record.rangeTo = to;
      record.declaredBytes = length;
      record.kind = length <= 1 ? 'probe' : 'segment';
      record.status = 206;
      res.writeHead(206, {
        ...baseHeaders,
        'Content-Length': String(length),
        'Content-Range': `bytes ${from}-${to}/${fileSize}`,
      });
      record.headersSentAt = now();
      if (record.kind === 'segment') {
        state.activeSegment += 1;
        record._counted = true;
        if (state.activeSegment > state.maxActiveSegment) state.maxActiveSegment = state.activeSegment;
      }
      if (req.method === 'HEAD') {
        res.end();
        return;
      }
      if (length <= 1) {
        record.bytesSent = length;
        record.firstByteAt = now();
        res.end(fileContent.subarray(from, from + length));
        return;
      }
      pumpBody(res, record, from, length);
      return;
    }

    // 非 Range 请求：整文件 200（自适应模式下 PCL 不会走这里，保留作兜底/对照）
    record.kind = 'full';
    record.status = 200;
    record.declaredBytes = fileSize;
    res.writeHead(200, { ...baseHeaders, 'Content-Length': String(fileSize) });
    record.headersSentAt = now();
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    pumpBody(res, record, 0, fileSize);
  });

  server.keepAliveTimeout = 120_000;
  server.headersTimeout = 125_000;
  server.on('connection', (socket) => {
    const rec = {
      id: ++state.sockSeq,
      remotePort: socket.remotePort,
      openedAt: now(),
      closedAt: null,
      requestCount: 0,
    };
    state.sockets.set(socket, rec);
    state.socketLog.push(rec);
    state.liveSockets += 1;
    socket.on('close', () => {
      if (rec.closedAt === null) rec.closedAt = now();
      if (state.sockets.delete(socket)) state.liveSockets = Math.max(0, state.liveSockets - 1);
    });
    socket.on('error', () => {});
  });

  return {
    state,
    server,
    listen: (port) =>
      new Promise((resolve) => {
        server.listen(port, '127.0.0.1', () => {
          sampleTimer = setInterval(() => {
            state.samples.push({
              t: now(),
              activeSegment: state.activeSegment,
              liveSockets: state.liveSockets,
            });
          }, 25);
          resolve();
        });
      }),
    close: () => {
      if (sampleTimer) clearInterval(sampleTimer);
      try {
        server.close();
        server.closeAllConnections?.();
      } catch {
        /* ignore */
      }
    },
  };
}

function summarizeH1(state, runName) {
  const reqs = state.requests.filter((r) => r.run === runName);
  const probes = reqs.filter((r) => r.kind === 'probe');
  const segments = reqs.filter((r) => r.kind === 'segment');
  const fulls = reqs.filter((r) => r.kind === 'full');
  const invalid = reqs.filter((r) => r.kind === 'invalid-range' || r.kind === 'other' || r.kind === 'invalid-range');

  if (reqs.length === 0) {
    return {
      protocol: 'HTTP/1.1',
      run: runName,
      probeRequests: 0,
      segmentRequests: 0,
      fullRequests: 0,
      invalidRequests: 0,
      totalRangeRequests: 0,
      totalSegmentBytes: 0,
      declaredSegmentBytes: 0,
      abortedSegmentRequests: 0,
      maxConcurrentSegmentRequests: 0,
      concurrencyHistogram: [],
      sampledMaxActiveSegment: 0,
      maxConcurrentTcpConnections: 0,
      tcpConcurrencyHistogram: [],
      sampledMaxLiveSockets: 0,
      tcpConnectionsUsedForSegments: 0,
      connections: [],
      spanMs: 0,
      throughputMiBps: 0,
      timeline: [],
    };
  }

  const windowStart = Math.min(...reqs.map((r) => r.startAt));
  const windowEnd = Math.max(...reqs.map((r) => r.endAt ?? r.startAt));
  const origin = windowStart;

  const segOverlap = analyzeOverlap(
    segments.map((r) => ({ start: r.startAt, end: r.endAt ?? r.startAt, id: r.id })),
  );

  const sockIntervals = state.socketLog
    .filter((s) => (s.closedAt === null || s.closedAt > windowStart) && s.openedAt < windowEnd)
    .map((s) => ({
      start: Math.max(s.openedAt, windowStart),
      end: Math.min(s.closedAt ?? windowEnd, windowEnd),
      port: s.remotePort,
      id: s.id,
    }));
  const sockOverlap = analyzeOverlap(sockIntervals);

  const windowSamples = state.samples.filter((s) => s.t >= windowStart && s.t <= windowEnd);
  const sampledMaxActive = windowSamples.reduce((m, s) => Math.max(m, s.activeSegment), 0);
  const sampledMaxSockets = windowSamples.reduce((m, s) => Math.max(m, s.liveSockets), 0);

  const perConnection = new Map();
  for (const r of segments) {
    const entry = perConnection.get(r.remotePort) || {
      remotePort: r.remotePort,
      segmentRequests: 0,
      bytes: 0,
    };
    entry.segmentRequests += 1;
    entry.bytes += r.bytesSent;
    perConnection.set(r.remotePort, entry);
  }
  const connections = [...perConnection.values()].sort((a, b) => a.remotePort - b.remotePort);

  const timeline = segments
    .slice()
    .sort((a, b) => a.startAt - b.startAt)
    .map((r, i) => ({
      seq: i + 1,
      reqId: r.id,
      remotePort: r.remotePort,
      range: `${r.rangeFrom}-${r.rangeTo}`,
      startMs: Math.round(r.startAt - origin),
      firstByteMs: r.firstByteAt === null ? null : Math.round(r.firstByteAt - origin),
      endMs: r.endAt === null ? null : Math.round(r.endAt - origin),
      durationMs: r.endAt === null ? null : Math.round(r.endAt - r.startAt),
      declaredBytes: r.declaredBytes,
      bytesSent: r.bytesSent,
      aborted: r.aborted,
    }));

  const totalSegmentBytes = segments.reduce((sum, r) => sum + r.bytesSent, 0);
  const spanMs = windowEnd - windowStart;

  return {
    protocol: 'HTTP/1.1',
    run: runName,
    probeRequests: probes.length,
    segmentRequests: segments.length,
    fullRequests: fulls.length,
    invalidRequests: invalid.length,
    totalRangeRequests: probes.length + segments.length,
    totalSegmentBytes,
    declaredSegmentBytes: segments.reduce((sum, r) => sum + r.declaredBytes, 0),
    abortedSegmentRequests: segments.filter((r) => r.aborted).length,
    maxConcurrentSegmentRequests: segOverlap.max,
    concurrencyHistogram: segOverlap.histogram,
    sampledMaxActiveSegment: sampledMaxActive,
    maxConcurrentTcpConnections: sockOverlap.max,
    tcpConcurrencyHistogram: sockOverlap.histogram,
    sampledMaxLiveSockets: sampledMaxSockets,
    tcpConnectionsUsedForSegments: connections.length,
    connections,
    spanMs: Math.round(spanMs),
    throughputMiBps:
      spanMs > 0 ? Number(((totalSegmentBytes / (1024 * 1024)) / (spanMs / 1000)).toFixed(2)) : 0,
    timeline,
  };
}

/* ------------------------------------------------------------------ */
/* HTTPS + HTTP/2 对照服务器（可选）                                    */
/* ------------------------------------------------------------------ */
function createH2Server(fileContent, fileSize, perConnRate, tls) {
  const state = {
    t0: performance.now(),
    streams: [],
    sessions: [],
    active: 0,
    maxActive: 0,
  };
  const now = () => performance.now() - state.t0;

  const server = http2.createSecureServer({
    key: tls.key,
    cert: tls.cert,
    allowHTTP1: false,
    settings: { maxConcurrentStreams: 128 },
  });

  server.on('session', (session) => {
    const rec = {
      id: state.sessions.length + 1,
      remotePort: session.socket?.remotePort ?? null,
      openedAt: now(),
      closedAt: null,
      streams: 0,
    };
    state.sessions.push(rec);
    session.on('close', () => {
      if (rec.closedAt === null) rec.closedAt = now();
    });
    session.on('error', () => {});
  });

  function pump(stream, record, offset, length) {
    const startedAt = now();
    let sent = 0;
    let timer = null;
    const tick = () => {
      timer = null;
      if (record.closed || stream.destroyed || stream.writableEnded) return;
      const elapsed = (now() - startedAt) / 1000;
      const allowed = Math.min(length, Math.floor(elapsed * perConnRate));
      while (sent < allowed) {
        const n = Math.min(CHUNK, allowed - sent, length - sent);
        if (n <= 0) break;
        stream.write(fileContent.subarray(offset + sent, offset + sent + n));
        sent += n;
        record.bytesSent = sent;
        if (record.firstByteAt === null) record.firstByteAt = now();
      }
      if (sent >= length) {
        record.ended = true;
        stream.end();
        return;
      }
      timer = setTimeout(tick, 15);
      record._timer = timer;
    };
    tick();
  }

  server.on('stream', (stream, headers) => {
    const t = now();
    const method = headers[':method'] || 'GET';
    const rawPath = headers[':path'] || '/';
    const url = new URL(rawPath, 'https://127.0.0.1');
    const name = decodeURIComponent(url.pathname.replace(/^\/+/, '')) || 'index.html';
    const run = url.searchParams.get('run') || name.replace(/\.[^.]+$/, '');
    const rangeRaw = typeof headers.range === 'string' ? headers.range.trim() : '';
    const sessionPort = stream.session?.socket?.remotePort ?? null;
    const sessionRec = state.sessions.find((s) => s.remotePort === sessionPort);
    if (sessionRec) sessionRec.streams += 1;

    const record = {
      id: state.streams.length + 1,
      run,
      name,
      method,
      range: rangeRaw || null,
      streamId: stream.id ?? null,
      remotePort: sessionPort,
      kind: 'other',
      status: 0,
      rangeFrom: null,
      rangeTo: null,
      declaredBytes: 0,
      bytesSent: 0,
      startAt: t,
      headersSentAt: null,
      firstByteAt: null,
      endAt: null,
      aborted: false,
      closed: false,
      ended: false,
      _counted: false,
      _timer: null,
    };
    state.streams.push(record);

    const finish = (aborted) => {
      if (record.closed) return;
      record.closed = true;
      if (record._timer) {
        clearTimeout(record._timer);
        record._timer = null;
      }
      record.endAt = now();
      record.aborted = aborted;
      if (record._counted) {
        record._counted = false;
        state.active = Math.max(0, state.active - 1);
      }
    };
    stream.on('close', () => finish(!record.ended));
    stream.on('error', () => finish(true));

    const base = {
      'content-type': 'application/octet-stream',
      'accept-ranges': 'bytes',
      'content-disposition': `attachment; filename="${name.replace(/"/g, '')}"`,
      'cache-control': 'no-store',
    };

    if (method !== 'GET' && method !== 'HEAD') {
      record.kind = 'other';
      record.status = 405;
      stream.respond({ ':status': 405, 'content-length': 0 });
      record.ended = true;
      stream.end();
      return;
    }

    if (rangeRaw) {
      const m = /^bytes=(\d+)-(\d*)$/.exec(rangeRaw);
      if (!m) {
        record.kind = 'invalid-range';
        record.status = 416;
        stream.respond({ ':status': 416, 'content-range': `bytes */${fileSize}`, 'content-length': 0 });
        record.ended = true;
        stream.end();
        return;
      }
      const from = Number(m[1]);
      const to = m[2] === '' ? fileSize - 1 : Math.min(Number(m[2]), fileSize - 1);
      if (from >= fileSize || from > to) {
        record.kind = 'invalid-range';
        record.status = 416;
        stream.respond({ ':status': 416, 'content-range': `bytes */${fileSize}`, 'content-length': 0 });
        record.ended = true;
        stream.end();
        return;
      }
      const length = to - from + 1;
      record.rangeFrom = from;
      record.rangeTo = to;
      record.declaredBytes = length;
      record.kind = length <= 1 ? 'probe' : 'segment';
      record.status = 206;
      stream.respond({
        ':status': 206,
        ...base,
        'content-length': length,
        'content-range': `bytes ${from}-${to}/${fileSize}`,
      });
      record.headersSentAt = now();
      if (record.kind === 'segment') {
        state.active += 1;
        record._counted = true;
        if (state.active > state.maxActive) state.maxActive = state.active;
      }
      if (method === 'HEAD') {
        record.ended = true;
        stream.end();
        return;
      }
      if (length <= 1) {
        record.bytesSent = length;
        record.firstByteAt = now();
        record.ended = true;
        stream.end(fileContent.subarray(from, from + length));
        return;
      }
      pump(stream, record, from, length);
      return;
    }

    record.kind = 'full';
    record.status = 200;
    record.declaredBytes = fileSize;
    stream.respond({ ':status': 200, ...base, 'content-length': fileSize });
    record.headersSentAt = now();
    if (method === 'HEAD') {
      record.ended = true;
      stream.end();
      return;
    }
    pump(stream, record, 0, fileSize);
  });

  return {
    state,
    server,
    listen: (port) => new Promise((resolve) => server.listen(port, '127.0.0.1', resolve)),
    close: () => {
      try {
        server.close();
      } catch {
        /* ignore */
      }
    },
  };
}

function summarizeH2(state, runName) {
  const reqs = state.streams.filter((r) => r.run === runName);
  const probes = reqs.filter((r) => r.kind === 'probe');
  const segments = reqs.filter((r) => r.kind === 'segment');
  const fulls = reqs.filter((r) => r.kind === 'full');
  if (reqs.length === 0) {
    return {
      protocol: 'HTTP/2',
      run: runName,
      probeRequests: 0,
      segmentRequests: 0,
      fullRequests: 0,
      invalidRequests: 0,
      totalRangeRequests: 0,
      totalSegmentBytes: 0,
      declaredSegmentBytes: 0,
      abortedSegmentRequests: 0,
      maxConcurrentSegmentRequests: 0,
      concurrencyHistogram: [],
      maxConcurrentTcpConnections: 0,
      tcpConcurrencyHistogram: [],
      tcpConnectionsUsedForSegments: 0,
      connections: [],
      spanMs: 0,
      throughputMiBps: 0,
      timeline: [],
    };
  }
  const windowStart = Math.min(...reqs.map((r) => r.startAt));
  const windowEnd = Math.max(...reqs.map((r) => r.endAt ?? r.startAt));
  const origin = windowStart;

  const segOverlap = analyzeOverlap(
    segments.map((r) => ({ start: r.startAt, end: r.endAt ?? r.startAt, id: r.id })),
  );
  const sessIntervals = state.sessions
    .filter((s) => (s.closedAt === null || s.closedAt > windowStart) && s.openedAt < windowEnd)
    .map((s) => ({
      start: Math.max(s.openedAt, windowStart),
      end: Math.min(s.closedAt ?? windowEnd, windowEnd),
      id: s.id,
    }));
  const sessOverlap = analyzeOverlap(sessIntervals);

  const perSession = new Map();
  for (const r of segments) {
    const entry = perSession.get(r.remotePort) || { remotePort: r.remotePort, segmentRequests: 0, bytes: 0 };
    entry.segmentRequests += 1;
    entry.bytes += r.bytesSent;
    perSession.set(r.remotePort, entry);
  }
  const connections = [...perSession.values()];

  const timeline = segments
    .slice()
    .sort((a, b) => a.startAt - b.startAt)
    .map((r, i) => ({
      seq: i + 1,
      reqId: r.id,
      remotePort: r.remotePort,
      streamId: r.streamId,
      range: `${r.rangeFrom}-${r.rangeTo}`,
      startMs: Math.round(r.startAt - origin),
      firstByteMs: r.firstByteAt === null ? null : Math.round(r.firstByteAt - origin),
      endMs: r.endAt === null ? null : Math.round(r.endAt - origin),
      durationMs: r.endAt === null ? null : Math.round(r.endAt - r.startAt),
      declaredBytes: r.declaredBytes,
      bytesSent: r.bytesSent,
      aborted: r.aborted,
    }));

  const totalSegmentBytes = segments.reduce((sum, r) => sum + r.bytesSent, 0);
  const spanMs = windowEnd - windowStart;

  return {
    protocol: 'HTTP/2',
    run: runName,
    probeRequests: probes.length,
    segmentRequests: segments.length,
    fullRequests: fulls.length,
    invalidRequests: reqs.filter((r) => r.kind === 'invalid-range' || r.kind === 'other').length,
    totalRangeRequests: probes.length + segments.length,
    totalSegmentBytes,
    declaredSegmentBytes: segments.reduce((sum, r) => sum + r.declaredBytes, 0),
    abortedSegmentRequests: segments.filter((r) => r.aborted).length,
    maxConcurrentSegmentRequests: segOverlap.max,
    concurrencyHistogram: segOverlap.histogram,
    maxConcurrentTcpConnections: sessOverlap.max,
    tcpConcurrencyHistogram: sessOverlap.histogram,
    tcpConnectionsUsedForSegments: perSession.size,
    connections,
    spanMs: Math.round(spanMs),
    throughputMiBps:
      spanMs > 0 ? Number(((totalSegmentBytes / (1024 * 1024)) / (spanMs / 1000)).toFixed(2)) : 0,
    timeline,
  };
}

function createSelfSignedCert(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const keyPath = path.join(dir, 'h2-key.pem');
  const certPath = path.join(dir, 'h2-cert.pem');
  execFileSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', keyPath, '-out', certPath,
      '-days', '2',
      '-subj', '/CN=127.0.0.1',
      '-addext', 'subjectAltName=IP:127.0.0.1',
    ],
    { stdio: 'ignore' },
  );
  return { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath) };
}

/* ------------------------------------------------------------------ */
/* 最小 CDP 客户端                                                     */
/* ------------------------------------------------------------------ */
const cdpBase = () => `http://127.0.0.1:${cdpPort}`;

function cdpConnect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 0;
    const pending = new Map();
    const api = {
      send(method, params = {}) {
        return new Promise((res, rej) => {
          const id = ++nextId;
          pending.set(id, { res, rej });
          ws.send(JSON.stringify({ id, method, params }));
        });
      },
      close() {
        try {
          ws.close();
        } catch {
          /* ignore */
        }
      },
    };
    ws.onopen = () => resolve(api);
    ws.onerror = (e) => reject(new Error(`WS error: ${e.message || 'unknown'}`));
    ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.id && pending.has(msg.id)) {
        const { res, rej } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) rej(new Error(msg.error.message));
        else res(msg.result);
      }
    };
  });
}

async function evaluate(client, expression) {
  const r = await client.send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (r.exceptionDetails) {
    throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  }
  return r.result.value;
}

async function listTargets() {
  return (await fetch(`${cdpBase()}/json/list`)).json();
}

async function openTarget(url) {
  const r = await fetch(`${cdpBase()}/json/new?${encodeURIComponent(url)}`, { method: 'PUT' });
  if (!r.ok) throw new Error(`openTarget failed ${url}: ${r.status}`);
  return r.json();
}

async function closeTarget(id) {
  try {
    await fetch(`${cdpBase()}/json/close/${id}`);
  } catch {
    /* ignore */
  }
}

async function findExtensionId() {
  for (let i = 0; i < 80; i += 1) {
    const targets = await listTargets().catch(() => []);
    for (const t of targets.filter((x) => x.type === 'service_worker' && x.url.endsWith('/background.js'))) {
      try {
        const c = await cdpConnect(t.webSocketDebuggerUrl);
        const name = await evaluate(c, 'chrome.runtime.getManifest().name');
        c.close();
        if (name === EXTENSION_NAME) return new URL(t.url).hostname;
      } catch {
        /* 可能正在启动 */
      }
    }
    await delay(250);
  }
  throw new Error('未找到 PCL 扩展 service worker');
}

async function getJob(client) {
  const raw = await evaluate(
    client,
    `(async () => JSON.stringify((await chrome.storage.session.get(${JSON.stringify(JOB_KEY)}))[${JSON.stringify(JOB_KEY)}] || null))()`,
  );
  return JSON.parse(raw);
}

async function getDownloadItem(client, id) {
  const raw = await evaluate(
    client,
    `(async () => JSON.stringify((await chrome.downloads.search({ id: ${Number(id)} }))[0] || null))()`,
  );
  return JSON.parse(raw);
}

async function waitUntilIdleUi(client, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const raw = await evaluate(
      client,
      `JSON.stringify({ disabled: document.getElementById('start-btn').disabled, badge: document.getElementById('phase-badge').textContent })`,
    );
    const st = JSON.parse(raw);
    if (!st.disabled) return st;
    await delay(150);
  }
  return null;
}

/* ------------------------------------------------------------------ */
/* 单个测试用例                                                        */
/* ------------------------------------------------------------------ */
async function runCase({ client, threads, url, fileName, runName, protocol, summarize }) {
  const problems = [];
  const idle = await waitUntilIdleUi(client);
  if (!idle) problems.push('popup 开始按钮 10 秒内仍为禁用状态');

  const before = await getJob(client);
  const previousJobId = before?.jobId || null;

  const prepRaw = await evaluate(
    client,
    `(() => {
      const slider = document.getElementById('threads');
      slider.value = ${JSON.stringify(String(threads))};
      slider.dispatchEvent(new Event('input', { bubbles: true }));
      const urlInput = document.getElementById('url');
      urlInput.value = ${JSON.stringify(url)};
      urlInput.dispatchEvent(new Event('input', { bubbles: true }));
      const filenameInput = document.getElementById('filename');
      filenameInput.value = ${JSON.stringify(fileName)};
      filenameInput.dispatchEvent(new Event('input', { bubbles: true }));
      return JSON.stringify({
        threadsInput: slider.value,
        threadsReadout: document.getElementById('threads-value').textContent,
        localStorage: localStorage.getItem(${JSON.stringify(THREADS_STORAGE_KEY)}),
        urlValue: urlInput.value,
        filenameValue: filenameInput.value,
        startDisabled: document.getElementById('start-btn').disabled,
        manifestVersion: chrome.runtime.getManifest().version,
        userAgent: navigator.userAgent,
      });
    })()`,
  );
  const prep = JSON.parse(prepRaw);
  if (prep.threadsInput !== String(threads) || prep.threadsReadout !== String(threads)) {
    problems.push(`滑块 UI 未生效: input=${prep.threadsInput} readout=${prep.threadsReadout}`);
  }
  if (prep.localStorage !== String(threads)) {
    problems.push(`localStorage(${THREADS_STORAGE_KEY}) 未写入 ${threads}，实际 ${prep.localStorage}`);
  }
  if (prep.startDisabled) problems.push('点击前开始按钮处于禁用状态');

  const clickAt = Date.now();
  await evaluate(client, `document.getElementById('start-btn').click(); true`);

  const samples = [];
  let job = null;
  let sawJob = false;
  const startDeadline = Date.now() + 25_000;
  const hardDeadline = Date.now() + 180_000;
  while (Date.now() < hardDeadline) {
    const current = await getJob(client);
    const tMs = Date.now() - clickAt;
    if (current && current.jobId && current.jobId !== previousJobId) {
      sawJob = true;
      const p = current.progress && typeof current.progress === 'object' ? current.progress : null;
      samples.push({
        tMs,
        status: current.status,
        phase: current.phase || '',
        active: p && Number.isFinite(Number(p.active)) ? Number(p.active) : null,
        downloaded: p && Number.isFinite(Number(p.downloaded)) ? Number(p.downloaded) : null,
        total: p && Number.isFinite(Number(p.total)) ? Number(p.total) : null,
        segmentCount: p && Number.isFinite(Number(p.segmentCount)) ? Number(p.segmentCount) : null,
        expandedSegmentCount:
          p && Number.isFinite(Number(p.expandedSegmentCount)) ? Number(p.expandedSegmentCount) : null,
        speed: p && Number.isFinite(Number(p.speed)) ? Number(p.speed) : null,
      });
      job = current;
      if (['done', 'error', 'canceled'].includes(current.status)) break;
    } else if (!sawJob && Date.now() > startDeadline) {
      break;
    }
    await delay(100);
  }
  const submitToDoneMs = Date.now() - clickAt;

  if (!sawJob || !job) {
    problems.push(`提交后 25s 内未观察到新的 job 状态（popup 可能未真正提交）`);
  } else if (job.status !== 'done') {
    problems.push(`任务未成功: status=${job.status} result=${job.resultMessage}`);
  }
  await delay(250);

  // ---- 引擎侧观测 ----
  const logs = Array.isArray(job?.logs) ? job.logs : [];
  const planLog = logs.find((l) => l.includes('分段计划')) || null;
  const probeLog = logs.find((l) => l.includes('探测结果')) || null;
  const splitLogs = logs.filter((l) => l.includes('拆分') || l.includes('重试'));
  const failureLogs = logs.filter((l) => l.includes('失败'));
  const planMatch = planLog ? /分段计划：(\d+) 段，每段约 ([^，]+)，(\d+) 个并发连接/.exec(planLog) : null;

  const adaptiveSamples = samples.filter(
    (s) => s.segmentCount !== null && s.total === FILE_SIZE && s.status === 'running',
  );
  const engineMaxActive = samples.reduce((m, s) => Math.max(m, s.active ?? 0), 0);
  const enginePlannedSegmentCount = adaptiveSamples.length
    ? adaptiveSamples[0].segmentCount
    : planMatch
      ? Number(planMatch[1])
      : null;
  const engineMaxExpanded = samples.reduce((m, s) => Math.max(m, s.expandedSegmentCount ?? 0), 0);
  const activeTimeline = adaptiveSamples.map((s) => s.active).filter((v) => v !== null);

  // ---- 浏览器下载条目 & 落盘校验 ----
  let downloadItem = null;
  if (job?.downloadId != null) {
    downloadItem = await getDownloadItem(client, job.downloadId).catch(() => null);
  }
  const expectedPath = path.join(downloadDir, fileName);
  for (let i = 0; i < 40; i += 1) {
    try {
      if (fs.statSync(expectedPath).size === FILE_SIZE) break;
    } catch {
      /* 等落盘 */
    }
    await delay(100);
  }
  const filesInDownloadDir = fs.existsSync(downloadDir) ? fs.readdirSync(downloadDir) : [];
  let fileInfo = { exists: false, filesInDownloadDir };
  if (fs.existsSync(expectedPath)) {
    const stat = fs.statSync(expectedPath);
    const sha256 = crypto.createHash('sha256').update(fs.readFileSync(expectedPath)).digest('hex');
    fileInfo = {
      exists: true,
      path: expectedPath,
      size: stat.size,
      sizeMatches: stat.size === FILE_SIZE,
      sha256,
      shaMatches: sha256 === expectedSha256,
      filesInDownloadDir,
    };
  }
  const leaf = downloadItem?.filename ? String(downloadItem.filename).split(/[\\/]/).pop() : null;
  if (!fileInfo.exists) {
    problems.push(`落盘文件不存在: ${expectedPath}（目录内容: ${filesInDownloadDir.join(', ') || '空'}）`);
  } else {
    if (!fileInfo.sizeMatches) problems.push(`文件大小不符: ${fileInfo.size} != ${FILE_SIZE}`);
    if (!fileInfo.shaMatches) problems.push('文件 SHA-256 与源内容不一致');
  }
  if (leaf && leaf !== fileName) problems.push(`浏览器落盘文件名被改写: ${leaf} != ${fileName}`);

  // ---- 服务端观测 ----
  const serverSummary = summarize(runName);

  if (planMatch && Number(planMatch[3]) !== threads) {
    problems.push(`引擎日志“分段计划”并发连接数 ${planMatch[3]} != 设置线程数 ${threads}`);
  }
  if (serverSummary.segmentRequests !== EXPECTED_SEGMENTS) {
    problems.push(`服务端收到的分段 Range 请求数 ${serverSummary.segmentRequests} != 预期 ${EXPECTED_SEGMENTS}`);
  }
  if (serverSummary.totalSegmentBytes !== FILE_SIZE) {
    problems.push(`服务端发送的分段字节合计 ${serverSummary.totalSegmentBytes} != ${FILE_SIZE}`);
  }
  if (serverSummary.maxConcurrentSegmentRequests > threads) {
    problems.push(`服务端观测到的最大并发 ${serverSummary.maxConcurrentSegmentRequests} 超过设置线程数 ${threads}`);
  }

  return {
    label: `${protocol} · 滑块 ${threads}`,
    protocol,
    threadsSetting: threads,
    runName,
    fileName,
    url,
    manifestVersion: prep.manifestVersion,
    userAgent: prep.userAgent,
    ui: prep,
    jobId: job?.jobId ?? null,
    jobStatus: job?.status ?? null,
    resultMessage: job?.resultMessage ?? null,
    engine: {
      requestThreads: job?.request?.threads ?? null,
      requestFileName: job?.request?.fileName ?? null,
      requestUrl: job?.request?.url ?? null,
      probeLog,
      planLog,
      plannedWorkersFromLog: planMatch ? Number(planMatch[3]) : null,
      plannedSegmentsFromLog: planMatch ? Number(planMatch[1]) : null,
      plannedSegmentCount: enginePlannedSegmentCount,
      maxExpandedSegmentCount: engineMaxExpanded || null,
      maxActiveSampled: engineMaxActive,
      activeTimelineSamples: activeTimeline,
      progressSampleCount: samples.length,
      splitLogs,
      failureLogs,
      logsTail: logs.slice(-6),
    },
    timing: {
      submitToDoneMs,
      serverSpanMs: serverSummary.spanMs,
    },
    download: {
      downloadId: job?.downloadId ?? null,
      state: downloadItem?.state ?? null,
      filename: downloadItem?.filename ?? null,
      leaf,
      totalBytes: downloadItem?.totalBytes ?? null,
      fileInfo,
    },
    server: serverSummary,
    problems,
  };
}

/* ------------------------------------------------------------------ */
/* 主流程                                                             */
/* ------------------------------------------------------------------ */
async function main() {
  console.log(
    `[setup] 文件 ${FILE_SIZE / 1024 / 1024} MiB，预期分段 ${EXPECTED_SEGMENTS} 段（targetSegmentSize=${EngineConfig.targetSegmentSize / 1024 / 1024} MiB，maxThreads=${EngineConfig.maxThreads}），每连接限速 ${PER_CONN_RATE / 1024 / 1024} MiB/s`,
  );

  h1 = createH1Server(content, FILE_SIZE, PER_CONN_RATE);
  await h1.listen(0);
  const h1Port = h1.server.address().port;
  const h1Base = `http://127.0.0.1:${h1Port}`;
  console.log(`[setup] HTTP/1.1 测试服务器: ${h1Base}`);

  if (h2Threads.length > 0) {
    h2CertDir = path.join(os.tmpdir(), `pcl-thread-concurrency-cert-${process.pid}`);
    const tls = createSelfSignedCert(h2CertDir);
    h2 = createH2Server(content, FILE_SIZE, PER_CONN_RATE, tls);
    await h2.listen(0);
    const h2Port = h2.server.address().port;
    h2.base = `https://127.0.0.1:${h2Port}`;
    console.log(`[setup] HTTPS/HTTP/2 对照服务器: ${h2.base}`);
  }

  profileDir = path.join(os.tmpdir(), `pcl-thread-concurrency-${process.pid}`);
  downloadDir = path.join(profileDir, 'downloads');
  fs.rmSync(profileDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(profileDir, 'Default'), { recursive: true });
  fs.mkdirSync(downloadDir, { recursive: true });
  fs.writeFileSync(
    path.join(profileDir, 'Default', 'Preferences'),
    JSON.stringify({
      download: { default_directory: downloadDir, prompt_for_download: false, directory_upgrade: true },
    }),
  );

  const edgeArgs = [
    `--remote-debugging-port=${cdpPort}`,
    `--user-data-dir=${profileDir}`,
    `--disable-extensions-except=${projectRoot}`,
    `--load-extension=${projectRoot}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-features=msEdgeFirstRunExperience,msEdgeSidebarV2',
    '--ignore-certificate-errors',
    '--window-size=1280,900',
    'about:blank',
  ];
  edgeProc = spawn(EDGE, edgeArgs, { stdio: 'ignore' });

  for (let i = 0; i < 120; i += 1) {
    try {
      await listTargets();
      break;
    } catch {
      await delay(250);
    }
  }
  const extensionId = await findExtensionId();
  console.log(`[setup] 扩展 ID: ${extensionId}`);

  const extPageTarget = await openTarget(`chrome-extension://${extensionId}/downloader.html`);
  const client = await cdpConnect(extPageTarget.webSocketDebuggerUrl);
  for (let i = 0; i < 100; i += 1) {
    const ready = await evaluate(client, 'document.body.dataset.ready === "1"').catch(() => false);
    if (ready) break;
    await delay(100);
  }

  const results = {
    generatedAt: new Date().toISOString(),
    environment: {
      edgePath: EDGE,
      cdpPort,
      extensionId,
      manifestVersion: null,
      userAgent: null,
      fileSize: FILE_SIZE,
      expectedSegments: EXPECTED_SEGMENTS,
      perConnectionRateBytesPerSec: PER_CONN_RATE,
      engineConfig: {
        smallFileThreshold: EngineConfig.smallFileThreshold,
        targetSegmentSize: EngineConfig.targetSegmentSize,
        maxSegmentCount: EngineConfig.maxSegmentCount,
        maxExpandedSegmentCount: EngineConfig.maxExpandedSegmentCount,
        maxThreads: EngineConfig.maxThreads,
        slowCheckMs: EngineConfig.slowCheckMs,
      },
      downloadDir,
      h2Enabled: h2Threads.length > 0,
    },
    cases: [],
    h2Cases: [],
    node: process.version,
    platform: `${os.platform()} ${os.release()}`,
  };

  for (const threads of threadPlan) {
    const runName = `threads${threads}`;
    const fileName = `${runName}.bin`;
    const url = `${h1Base}/${fileName}?run=${runName}&n=${Date.now()}`;
    console.log(`[run] HTTP/1.1 设置 ${threads} 线程 -> ${url}`);
    let result;
    try {
      result = await runCase({
        client,
        threads,
        url,
        fileName,
        runName,
        protocol: 'HTTP/1.1',
        summarize: (name) => summarizeH1(h1.state, name),
      });
    } catch (error) {
      result = {
        label: `HTTP/1.1 · 滑块 ${threads}`,
        protocol: 'HTTP/1.1',
        threadsSetting: threads,
        runName,
        problems: [`用例执行异常: ${error.message}`],
      };
    }
    results.cases.push(result);
    if (!results.environment.manifestVersion) {
      results.environment.manifestVersion = result.manifestVersion || null;
      results.environment.userAgent = result.userAgent || null;
    }
    printCaseBrief(result);
  }

  for (const threads of h2Threads) {
    if (!h2) break;
    const runName = `h2threads${threads}`;
    const fileName = `${runName}.bin`;
    const url = `${h2.base}/${fileName}?run=${runName}&n=${Date.now()}`;
    console.log(`[run] HTTP/2 设置 ${threads} 线程 -> ${url}`);
    let result;
    try {
      result = await runCase({
        client,
        threads,
        url,
        fileName,
        runName,
        protocol: 'HTTP/2',
        summarize: (name) => summarizeH2(h2.state, name),
      });
    } catch (error) {
      result = {
        label: `HTTP/2 · 滑块 ${threads}`,
        protocol: 'HTTP/2',
        threadsSetting: threads,
        runName,
        problems: [`用例执行异常: ${error.message}`],
      };
    }
    results.h2Cases.push(result);
    printCaseBrief(result);
  }

  if (jsonOut) {
    fs.mkdirSync(path.dirname(jsonOut), { recursive: true });
    fs.writeFileSync(jsonOut, JSON.stringify(results, null, 2));
    console.log(`[out] 原始数据已写入 ${jsonOut}`);
  }

  client.close();
  await closeTarget(extPageTarget.id);
  return results;
}

function printCaseBrief(result) {
  const s = result.server || {};
  const e = result.engine || {};
  const f = result.download?.fileInfo || {};
  console.log(
    `[case] ${result.label} | 滑块=${result.threadsSetting} 引擎计划=${e.plannedWorkersFromLog} 引擎最大active=${e.maxActiveSampled} ` +
      `| 服务端最大并发分段=${s.maxConcurrentSegmentRequests} 最大TCP连接=${s.maxConcurrentTcpConnections} ` +
      `分段请求=${s.segmentRequests} 总Range=${s.totalRangeRequests} 服务端耗时=${s.spanMs}ms 提交到完成=${result.timing?.submitToDoneMs}ms ` +
      `| 文件大小=${f.size} shaOK=${f.shaMatches} 落盘名=${result.download?.leaf}`,
  );
  if (result.problems?.length) {
    for (const p of result.problems) console.log(`  [!] ${p}`);
  } else {
    console.log('  [ok] 无异常');
  }
}

let exitCode = 0;
main()
  .catch((error) => {
    exitCode = 1;
    console.error(error?.stack || error);
  })
  .finally(async () => {
    try {
      h1?.close();
    } catch {
      /* ignore */
    }
    try {
      h2?.close();
    } catch {
      /* ignore */
    }
    if (edgeProc) {
      try {
        edgeProc.kill();
      } catch {
        /* ignore */
      }
      await delay(1000);
    }
    if (!keepProfile) {
      try {
        fs.rmSync(profileDir, { recursive: true, force: true });
      } catch {
        /* ignore */
      }
      try {
        fs.rmSync(h2CertDir, { recursive: true, force: true });
      } catch {
        /* ignore */
      }
    }
    process.exitCode = exitCode;
  });
