// 从已加载扩展的无头 Edge（远程调试端口）截取 downloader.html 的界面图。
// 默认按真实弹窗宽度（460 CSS px）截图，高度取页面内容高度；2x 像素密度便于阅读。
// 用法：node tools/capture-screenshot.mjs [cdpPort=9333] [outFile=docs/screenshot.png] [width=460] [height=auto]
import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const cdpPort = process.argv[2] || '9333';
const outFile = path.resolve(process.argv[3] || 'docs/screenshot.png');
const width = Number(process.argv[4] || 460);
const requestedHeight = Number(process.argv[5] || 0);
const projectRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');

function connect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 0;
    const pending = new Map();
    ws.onopen = () =>
      resolve({
        send(method, params = {}) {
          return new Promise((res, rej) => {
            const id = ++nextId;
            pending.set(id, { res, rej });
            ws.send(JSON.stringify({ id, method, params }));
          });
        },
        close() {
          ws.close();
        },
      });
    ws.onerror = (event) => reject(new Error(`CDP error: ${event.message || 'unknown'}`));
    ws.onmessage = (event) => {
      const message = JSON.parse(event.data);
      if (message.id && pending.has(message.id)) {
        const { res, rej } = pending.get(message.id);
        pending.delete(message.id);
        if (message.error) rej(new Error(message.error.message));
        else res(message.result);
      }
    };
  });
}

const targets = await (await fetch(`http://127.0.0.1:${cdpPort}/json/list`)).json();
const page = targets.find((t) => t.type === 'page' && t.url.endsWith('/downloader.html'));
if (!page) {
  console.error('未找到已打开的 downloader.html 页面；请先启动已加载扩展的 Edge，再打开一次扩展弹窗页面（或 /json/new 该地址）。');
  process.exit(1);
}
const client = await connect(page.webSocketDebuggerUrl);
await client.send('Page.enable');
await client.send('Runtime.enable');
await client.send('Emulation.setDeviceMetricsOverride', {
  width,
  height: requestedHeight || 900,
  deviceScaleFactor: 2,
  mobile: false,
});
await client.send('Page.reload', { ignoreCache: true });
await delay(900);

let height = requestedHeight;
if (!height) {
  const measured = await client.send('Runtime.evaluate', {
    expression: "Math.ceil(document.querySelector('.pcl-app').getBoundingClientRect().bottom + window.scrollY)",
    returnByValue: true,
  });
  height = Math.max(200, Number(measured.result.value) || 700);
  await client.send('Emulation.setDeviceMetricsOverride', {
    width,
    height,
    deviceScaleFactor: 2,
    mobile: false,
  });
  await delay(250);
}

const screenshot = await client.send('Page.captureScreenshot', {
  format: 'png',
  captureBeyondViewport: true,
});
fs.mkdirSync(path.dirname(outFile), { recursive: true });
fs.writeFileSync(outFile, Buffer.from(screenshot.data, 'base64'));
console.log(`saved screenshot -> ${path.relative(projectRoot, outFile)} (${fs.statSync(outFile).size} bytes, ${width}x${height} CSS px @2x)`);
client.close();
