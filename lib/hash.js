// 纯 JavaScript 增量 MD5 / SHA1（用于 360 云查 V2 的 MD5、可选 SHA1 计算）。
// 不依赖 Node/WebCrypto，可在扩展 offscreen 文档与 Node 测试中运行。

const encoder = new TextEncoder();

const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = new Int32Array(64);
for (let i = 0; i < 64; i += 1) {
  MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
}

export class Md5 {
  constructor() {
    this.h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    this.buffer = new Uint8Array(64);
    this.bufLen = 0;
    this.bytes = 0;
    this.done = false;
  }

  update(data) {
    if (this.done) throw new Error('MD5 已经结束');
    let offset = 0;
    const len = data.length;
    this.bytes += len;
    if (this.bufLen > 0) {
      const take = Math.min(64 - this.bufLen, len);
      this.buffer.set(data.subarray(0, take), this.bufLen);
      this.bufLen += take;
      offset += take;
      if (this.bufLen === 64) {
        this.#block(this.buffer, 0);
        this.bufLen = 0;
      }
    }
    while (offset + 64 <= len) {
      this.#block(data, offset);
      offset += 64;
    }
    if (offset < len) {
      this.buffer.set(data.subarray(offset), 0);
      this.bufLen = len - offset;
    }
    return this;
  }

  #block(view, offset) {
    const m = new Int32Array(16);
    for (let i = 0; i < 16; i += 1) {
      const j = offset + i * 4;
      m[i] = view[j] | (view[j + 1] << 8) | (view[j + 2] << 16) | (view[j + 3] << 24);
    }
    let a = this.h[0];
    let b = this.h[1];
    let c = this.h[2];
    let d = this.h[3];
    for (let i = 0; i < 64; i += 1) {
      let f;
      let g;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) % 16;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) % 16;
      }
      const sum = (a + f + MD5_K[i] + m[g]) | 0;
      const s = MD5_S[i];
      const rot = ((sum << s) | (sum >>> (32 - s))) | 0;
      const next = (b + rot) | 0;
      a = d;
      d = c;
      c = b;
      b = next;
    }
    this.h[0] = (this.h[0] + a) | 0;
    this.h[1] = (this.h[1] + b) | 0;
    this.h[2] = (this.h[2] + c) | 0;
    this.h[3] = (this.h[3] + d) | 0;
  }

  digestHex() {
    if (this.done) throw new Error('MD5 已经结束');
    this.done = true;
    const bits = BigInt(this.bytes) * 8n;
    const lo = Number(bits & 0xffffffffn);
    const hi = Number((bits >> 32n) & 0xffffffffn);
    const total = ((this.bufLen + 1 + 8 + 63) >> 6) << 6;
    const tail = new Uint8Array(total);
    tail.set(this.buffer.subarray(0, this.bufLen), 0);
    tail[this.bufLen] = 0x80;
    const p = total - 8;
    tail[p] = lo & 0xff;
    tail[p + 1] = (lo >>> 8) & 0xff;
    tail[p + 2] = (lo >>> 16) & 0xff;
    tail[p + 3] = (lo >>> 24) & 0xff;
    tail[p + 4] = hi & 0xff;
    tail[p + 5] = (hi >>> 8) & 0xff;
    tail[p + 6] = (hi >>> 16) & 0xff;
    tail[p + 7] = (hi >>> 24) & 0xff;
    for (let off = 0; off < total; off += 64) this.#block(tail, off);
    let hex = '';
    for (let i = 0; i < 4; i += 1) {
      const v = this.h[i] >>> 0;
      for (let j = 0; j < 4; j += 1) {
        hex += ((v >>> (j * 8)) & 0xff).toString(16).padStart(2, '0');
      }
    }
    return hex;
  }
}

export class Sha1 {
  constructor() {
    this.h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    this.buffer = new Uint8Array(64);
    this.bufLen = 0;
    this.bytes = 0;
    this.done = false;
    this.w = new Int32Array(80);
  }

  update(data) {
    if (this.done) throw new Error('SHA1 已经结束');
    let offset = 0;
    const len = data.length;
    this.bytes += len;
    if (this.bufLen > 0) {
      const take = Math.min(64 - this.bufLen, len);
      this.buffer.set(data.subarray(0, take), this.bufLen);
      this.bufLen += take;
      offset += take;
      if (this.bufLen === 64) {
        this.#block(this.buffer, 0);
        this.bufLen = 0;
      }
    }
    while (offset + 64 <= len) {
      this.#block(data, offset);
      offset += 64;
    }
    if (offset < len) {
      this.buffer.set(data.subarray(offset), 0);
      this.bufLen = len - offset;
    }
    return this;
  }

  #block(view, offset) {
    const w = this.w;
    for (let i = 0; i < 16; i += 1) {
      const j = offset + i * 4;
      w[i] = (view[j] << 24) | (view[j + 1] << 16) | (view[j + 2] << 8) | view[j + 3];
    }
    for (let i = 16; i < 80; i += 1) {
      const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = (x << 1) | (x >>> 31);
    }
    let a = this.h[0];
    let b = this.h[1];
    let c = this.h[2];
    let d = this.h[3];
    let e = this.h[4];
    for (let i = 0; i < 80; i += 1) {
      let f;
      let k;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }
      const temp = ((((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0);
      e = d;
      d = c;
      c = (b << 30) | (b >>> 2);
      b = a;
      a = temp;
    }
    this.h[0] = (this.h[0] + a) | 0;
    this.h[1] = (this.h[1] + b) | 0;
    this.h[2] = (this.h[2] + c) | 0;
    this.h[3] = (this.h[3] + d) | 0;
    this.h[4] = (this.h[4] + e) | 0;
  }

  digestHex() {
    if (this.done) throw new Error('SHA1 已经结束');
    this.done = true;
    const bits = BigInt(this.bytes) * 8n;
    const lo = Number(bits & 0xffffffffn);
    const hi = Number((bits >> 32n) & 0xffffffffn);
    const total = ((this.bufLen + 1 + 8 + 63) >> 6) << 6;
    const tail = new Uint8Array(total);
    tail.set(this.buffer.subarray(0, this.bufLen), 0);
    tail[this.bufLen] = 0x80;
    const p = total - 8;
    tail[p] = (hi >>> 24) & 0xff;
    tail[p + 1] = (hi >>> 16) & 0xff;
    tail[p + 2] = (hi >>> 8) & 0xff;
    tail[p + 3] = hi & 0xff;
    tail[p + 4] = (lo >>> 24) & 0xff;
    tail[p + 5] = (lo >>> 16) & 0xff;
    tail[p + 6] = (lo >>> 8) & 0xff;
    tail[p + 7] = lo & 0xff;
    for (let off = 0; off < total; off += 64) this.#block(tail, off);
    let hex = '';
    for (let i = 0; i < 5; i += 1) {
      hex += (this.h[i] >>> 0).toString(16).padStart(8, '0');
    }
    return hex;
  }
}

export function toBytes(input) {
  if (typeof input === 'string') return encoder.encode(input);
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  throw new TypeError('不支持的哈希输入类型');
}

export function md5Hex(input) {
  const h = new Md5();
  h.update(toBytes(input));
  return h.digestHex();
}

export function sha1Hex(input) {
  const h = new Sha1();
  h.update(toBytes(input));
  return h.digestHex();
}

function makeAbortError() {
  try {
    return new DOMException('下载已取消', 'AbortError');
  } catch {
    const error = new Error('下载已取消');
    error.name = 'AbortError';
    return error;
  }
}

/**
 * 分块读取 Blob/File 并同时计算 MD5 与 SHA1，避免把整个大文件读进内存。
 */
export async function hashFile(file, { chunkSize = 4 * 1024 * 1024, signal = null } = {}) {
  const md5 = new Md5();
  const sha1 = new Sha1();
  const size = Number(file?.size) || 0;
  for (let offset = 0; offset < size; offset += chunkSize) {
    if (signal?.aborted) throw makeAbortError();
    const end = Math.min(size, offset + chunkSize);
    const buffer = await file.slice(offset, end).arrayBuffer();
    const bytes = new Uint8Array(buffer);
    md5.update(bytes);
    sha1.update(bytes);
  }
  return { md5: md5.digestHex(), sha1: sha1.digestHex() };
}
