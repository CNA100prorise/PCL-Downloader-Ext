/**
 * 弹窗 → MV3 后台 Service Worker 的消息辅助函数。
 *
 * 刚重载扩展、Edge 刚从休眠恢复或后台 worker 刚被回收时，第一条消息可能正好
 * 落在 worker 注册 onMessage 之前，Chrome 会以
 * "Could not establish connection. Receiving end does not exist." 拒绝发送。
 * 这类失败说明消息没有被投递，可以短间隔重试；真正收到消息后的业务错误
 * 不在此列，绝不应该重试（否则可能重复启动下载）。
 */
export const BACKGROUND_RETRY_DELAYS_MS = Object.freeze([80, 160, 320, 640, 1000, 1200, 1500]);

export function isBackgroundUnreachableError(error) {
  const message = error instanceof Error ? error.message : String(error);
  return /Could not establish connection|Receiving end does not exist/i.test(message);
}

/**
 * @param {(message: any) => Promise<any>} send
 * @param {any} message
 * @param {{ delays?: readonly number[], wait?: (ms: number) => Promise<void> }} [options]
 */
export async function sendBackgroundMessage(send, message, options = {}) {
  const delays = Array.isArray(options.delays) ? options.delays : BACKGROUND_RETRY_DELAYS_MS;
  const wait =
    typeof options.wait === 'function'
      ? options.wait
      : (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  let lastError;
  for (let attempt = 0; attempt <= delays.length; attempt += 1) {
    try {
      return await send(message);
    } catch (error) {
      lastError = error;
      if (!isBackgroundUnreachableError(error) || attempt === delays.length) throw error;
      await wait(delays[attempt]);
    }
  }
  throw lastError;
}
