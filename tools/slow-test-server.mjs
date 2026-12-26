// 手工测试用限速下载服务器（只监听本机 127.0.0.1）。
// 用法：node tools/slow-test-server.mjs [port=47123]
// 在 Edge 打开 http://127.0.0.1:47123/ 或直接访问 /slow-test.bin：
//   - 浏览器自带的普通 GET 请求：约 40 KiB/s 慢速返回 8 MiB（持续约 3 分 25 秒）；
//   - 带 Range 的请求（PCL 扩展探测、分段下载）：立即返回 206，方便测试“交给 PCL”。
import http from 'node:http';

const port = Number(process.argv[2] || 47123);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error('端口无效，用法：node tools/slow-test-server.mjs [port=47123]');
  process.exit(1);
}

const SIZE = 8 * 1024 * 1024;
const CHUNK = 16 * 1024;
const INTERVAL_MS = 400;
const RATE = Math.round((CHUNK * 1000) / INTERVAL_MS);
const content = Buffer.alloc(SIZE);
for (let i = 0; i < SIZE; i += 1) content[i] = (i * 31 + 7) & 0xff;

const page = `<!doctype html>
<html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PCL 慢速下载测试</title>
<style>
  body { font: 15px/1.7 "Microsoft YaHei", sans-serif; max-width: 720px; margin: 48px auto; padding: 0 20px; color: #343b45; }
  h1 { color: #1662b6; }
  a { display: inline-block; margin: 18px 0; padding: 12px 28px; border: 1px solid #1662b6; border-radius: 4px; color: #1662b6; text-decoration: none; font-weight: bold; }
  a:hover { background: #e1ecfa; }
  code { background: #eef4fb; padding: 2px 5px; border-radius: 3px; }
  li { margin: 6px 0; }
</style>
<h1>PCL 多线程下载器 · 慢速下载测试</h1>
<p>点击下面的链接会开始一个 <strong>8 MiB / 约 40 KiB/s</strong> 的浏览器下载（约 3 分 25 秒完成）。它低于扩展的 128 KiB/s 慢速阈值。</p>
<p><a href="/slow-test.bin">开始慢速下载</a></p>
<p>建议测试步骤：</p>
<ol>
  <li>Edge 的 <code>edge://extensions</code> 中确认 PCL 多线程下载器为 1.4.2，并已重新加载扩展。</li>
  <li>打开扩展弹窗，在「下载」页底部选择「每次询问我」或「自动取消 Edge 下载，交给 PCL 下载」。</li>
  <li>点击上方链接。等待约 10–12 秒（10 秒预热 + 约 1 秒轮询判断），询问模式应直接弹出扩展小窗口；自动模式应自动把原下载交给 PCL 并完成（原下载在 PCL 保存成功后才取消）。</li>
</ol>
<p>说明：普通 GET 请求被限速；带 <code>Range</code> 的请求会立即返回 206，所以 PCL 接管后应能很快完成，并保存为 <code>slow-test.bin</code> 或去重后的 <code>slow-test (1).bin</code>。<br>本服务只监听本机 127.0.0.1，不暴露到局域网或公网。</p>
</html>`;

function sendHtml(res, status, body) {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
  if (url.pathname === '/' || url.pathname === '/index.html') {
    sendHtml(res, 200, page);
    return;
  }
  if (url.pathname !== '/slow-test.bin') {
    sendHtml(res, 404, '<h1>404</h1><p>请访问 /slow-test.bin 或返回 <a href="/">首页</a>。</p>');
    return;
  }

  const rangeHeader = typeof req.headers.range === 'string' ? req.headers.range : '';
  const match = /^bytes=(\d+)-(\d*)$/.exec(rangeHeader);
  if (match) {
    const from = Number(match[1]);
    const to = match[2] === '' ? SIZE - 1 : Math.min(Number(match[2]), SIZE - 1);
    if (!Number.isInteger(from) || !Number.isInteger(to) || from < 0 || from >= SIZE || from > to) {
      res.writeHead(416, { 'Content-Range': `bytes */${SIZE}`, 'Cache-Control': 'no-store' });
      res.end();
      return;
    }
    const slice = content.subarray(from, to + 1);
    res.writeHead(206, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': slice.length,
      'Content-Range': `bytes ${from}-${to}/${SIZE}`,
      'Accept-Ranges': 'bytes',
      'Content-Disposition': 'attachment; filename="slow-test.bin"',
      'Cache-Control': 'no-store',
    });
    res.end(slice);
    console.log(`[Range] ${from}-${to} → 206（立即返回 ${slice.length} 字节）`);
    return;
  }

  // 浏览器普通下载：故意限速，每 400ms 写 16 KiB，约 40 KiB/s。
  res.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': SIZE,
    'Accept-Ranges': 'bytes',
    'Content-Disposition': 'attachment; filename="slow-test.bin"',
    'Cache-Control': 'no-store',
  });
  const chunk = Buffer.alloc(CHUNK, 0x5a);
  let sent = 0;
  let finished = false;
  let timer = null;
  const cleanup = (reason) => {
    if (timer) clearInterval(timer);
    timer = null;
    if (!finished) {
      finished = true;
      console.log(`[慢速下载] 连接已中断（${reason}，已发送 ${sent} / ${SIZE} 字节）`);
    }
  };
  res.on('close', () => cleanup('客户端取消或断开'));
  res.on('error', () => cleanup('连接错误'));
  timer = setInterval(() => {
    if (res.destroyed) {
      cleanup('连接已关闭');
      return;
    }
    const count = Math.min(CHUNK, SIZE - sent);
    res.write(chunk.subarray(0, count));
    sent += count;
    if (sent >= SIZE) {
      finished = true;
      clearInterval(timer);
      timer = null;
      res.end();
      console.log(`[慢速下载] 已发送完 ${SIZE} 字节（约 ${RATE} B/s）`);
    }
  }, INTERVAL_MS);
  console.log(`[慢速下载] 开始：${SIZE} 字节，16 KiB / ${INTERVAL_MS}ms（约 ${RATE} B/s）`);
});

server.listen(port, '127.0.0.1', () => {
  console.log(`慢速测试服务已启动：http://127.0.0.1:${port}/`);
  console.log(`直接下载链接：http://127.0.0.1:${port}/slow-test.bin`);
  console.log('普通请求约 40 KiB/s；Range 请求立即返回，方便验证 PCL 接管。按 Ctrl+C 结束。');
});
