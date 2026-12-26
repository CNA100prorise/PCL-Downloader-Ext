// 扩展内 Magika 封装：离线加载 models/magika 下的 TensorFlow.js 图模型并识别文件头。
import * as tf from '@tensorflow/tfjs';
import { Magika } from 'magika';

let enginePromise = null;

export async function createMagikaEngine({ modelURL, modelConfigURL }) {
  if (!enginePromise) {
    enginePromise = (async () => {
      try {
        await tf.setBackend('cpu');
        await tf.ready();
      } catch {
        // 后端设置失败时由 Magika 自行选择可用后端。
      }
      return Magika.create({ modelURL, modelConfigURL });
    })();
  }
  return enginePromise;
}

export async function identifyWithMagika(engine, bytes) {
  const result = await engine.identifyBytes(bytes);
  const out = result?.prediction?.output || {};
  const dl = result?.prediction?.dl || {};
  return {
    label: out.label || 'unknown',
    dlLabel: dl.label || '',
    score: Number(result?.prediction?.score) || 0,
    mime: out.mime_type || '',
    isText: Boolean(out.is_text),
    description: out.description || '',
    extensions: Array.isArray(out.extensions) ? out.extensions : [],
    overwriteReason: result?.prediction?.overwrite_reason || '',
  };
}
