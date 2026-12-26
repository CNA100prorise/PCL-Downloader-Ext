import assert from 'node:assert/strict';
import {
  BACKGROUND_RETRY_DELAYS_MS,
  isBackgroundUnreachableError,
  sendBackgroundMessage,
} from '../lib/background-client.js';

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

const unreachable = () => new Error('Could not establish connection. Receiving end does not exist.');

await test('首次就成功时只发送一次，不等待', async () => {
  const waits = [];
  let calls = 0;
  const answer = await sendBackgroundMessage(
    async () => {
      calls += 1;
      return { ok: true, state: { status: 'idle' } };
    },
    { target: 'pcl-background', type: 'pcl:get-state' },
    { delays: [80, 160], wait: async (ms) => waits.push(ms) },
  );
  assert.equal(answer.ok, true);
  assert.equal(calls, 1);
  assert.deepEqual(waits, []);
});

await test('收件端不存在时按延迟重试，成功后返回响应', async () => {
  const waits = [];
  const payload = { target: 'pcl-background', type: 'pcl:get-state' };
  let calls = 0;
  const answer = await sendBackgroundMessage(
    async (message) => {
      calls += 1;
      assert.equal(message, payload);
      if (calls < 3) throw unreachable();
      return { ok: true, state: { status: 'idle' } };
    },
    payload,
    { delays: [80, 160, 320], wait: async (ms) => waits.push(ms) },
  );
  assert.equal(answer.ok, true);
  assert.equal(calls, 3);
  assert.deepEqual(waits, [80, 160]);
});

await test('也可以识别单独的 Receiving end does not exist 错误文本', async () => {
  assert.equal(isBackgroundUnreachableError(new Error('Receiving end does not exist.')), true);
  assert.equal(isBackgroundUnreachableError('Could not establish connection'), true);
  assert.equal(isBackgroundUnreachableError(new Error('message port closed before a response was received')), false);
  assert.equal(isBackgroundUnreachableError(new Error('下载地址无效')), false);
});

await test('业务错误（非连接错误）不重试，直接抛出', async () => {
  const waits = [];
  let calls = 0;
  await assert.rejects(
    sendBackgroundMessage(
      async () => {
        calls += 1;
        throw new Error('message port closed before a response was received');
      },
      { type: 'pcl:start' },
      { delays: [80, 160], wait: async (ms) => waits.push(ms) },
    ),
    /message port closed/,
  );
  assert.equal(calls, 1);
  assert.deepEqual(waits, []);
});

await test('重试耗尽后抛出最后一次连接错误', async () => {
  const waits = [];
  let calls = 0;
  let last = null;
  await assert.rejects(
    sendBackgroundMessage(
      async () => {
        calls += 1;
        last = new Error(`Could not establish connection. Receiving end does not exist. (#${calls})`);
        throw last;
      },
      { type: 'pcl:get-state' },
      { delays: [10, 20], wait: async (ms) => waits.push(ms) },
    ),
    (error) => error === last,
  );
  assert.equal(calls, 3);
  assert.deepEqual(waits, [10, 20]);
});

await test('默认重试预算覆盖后台唤醒的数秒窗口', () => {
  assert.ok(Array.isArray(BACKGROUND_RETRY_DELAYS_MS) || Array.isArray([...BACKGROUND_RETRY_DELAYS_MS]));
  const total = BACKGROUND_RETRY_DELAYS_MS.reduce((sum, ms) => sum + ms, 0);
  assert.ok(BACKGROUND_RETRY_DELAYS_MS.length >= 5);
  assert.ok(total >= 2000);
  assert.ok(BACKGROUND_RETRY_DELAYS_MS.every((ms) => ms > 0));
});

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exitCode = 1;
