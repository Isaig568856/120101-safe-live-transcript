'use strict';

// 字节级 UTF-8 与 ASCII 字面量工具。全部在 Buffer 上操作，
// 不依赖字符串解码，保证多字节字符被网络块切开时仍可逐字节判定。

/**
 * 在 buf[start..] 处比较 ASCII 字面量（标签前缀/闭合符均为 ASCII）。
 * @returns 2 完整匹配；1 仅部分匹配（字面量是已给字节的前缀，等后续字节）；0 不匹配
 */
function matchAscii(buf, start, literalBytes) {
  const available = buf.length - start;
  if (available >= literalBytes.length) {
    for (let i = 0; i < literalBytes.length; i += 1) {
      if (buf[start + i] !== literalBytes[i]) return 0;
    }
    return 2;
  }
  for (let i = 0; i < available; i += 1) {
    if (buf[start + i] !== literalBytes[i]) return 0;
  }
  return 1;
}

// UTF-8 首字节 -> 该字符的尾字节数（0 表示 ASCII 或非法首字节）
const TAIL_LENGTH = new Array(256).fill(0);
for (let b = 0xc0; b <= 0xdf; b += 1) TAIL_LENGTH[b] = 1; // 两字节
for (let b = 0xe0; b <= 0xef; b += 1) TAIL_LENGTH[b] = 2; // 三字节
for (let b = 0xf0; b <= 0xf7; b += 1) TAIL_LENGTH[b] = 3; // 四字节
// 0xF8 以上按 RFC 3629 已非法，保持 0（inspectUtf8 会判 invalid）

/**
 * 检查 buf[start] 起的一个 UTF-8 字符。
 * @returns {{kind:'ascii'|'complete'|'incomplete'|'invalid', length:number}}
 *  - ascii/complete：length 为字符总字节数
 *  - incomplete：首字节合法但尾字节未到齐，length 为已给字节数
 *  - invalid：首字节非法（孤立续字节/过长编码/超 4 字节等），length=1
 */
function inspectUtf8(buf, start) {
  const byte = buf[start];
  if (byte < 0x80) return { kind: 'ascii', length: 1 };
  const tails = TAIL_LENGTH[byte];
  if (tails === 0) return { kind: 'invalid', length: 1 };
  const total = tails + 1;
  if (total > 4) return { kind: 'invalid', length: 1 };
  const available = buf.length - start;
  if (available < total) {
    // 可能合法但未到齐：先确认已到的续字节都合法
    for (let i = 1; i < available; i += 1) {
      if ((buf[start + i] & 0xc0) !== 0x80) return { kind: 'invalid', length: 1 };
    }
    return { kind: 'incomplete', length: available };
  }
  for (let i = 1; i < total; i += 1) {
    if ((buf[start + i] & 0xc0) !== 0x80) return { kind: 'invalid', length: 1 };
  }
  // 拒绝超长编码与超 Unicode 范围（代理区 U+D800..U+DFFF 等）
  const codePoint = decodeCodePoint(buf, start, total);
  if (codePoint === null || codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff)) {
    return { kind: 'invalid', length: 1 };
  }
  if (total === 2 && codePoint < 0x80) return { kind: 'invalid', length: 1 };
  if (total === 3 && codePoint < 0x800) return { kind: 'invalid', length: 1 };
  if (total === 4 && codePoint < 0x10000) return { kind: 'invalid', length: 1 };
  return { kind: 'complete', length: total };
}

function decodeCodePoint(buf, start, total) {
  if (total === 2) return ((buf[start] & 0x1f) << 6) | (buf[start + 1] & 0x3f);
  if (total === 3) {
    return ((buf[start] & 0x0f) << 12)
      | ((buf[start + 1] & 0x3f) << 6)
      | (buf[start + 2] & 0x3f);
  }
  if (total === 4) {
    return ((buf[start] & 0x07) << 18)
      | ((buf[start + 1] & 0x3f) << 12)
      | ((buf[start + 2] & 0x3f) << 6)
      | (buf[start + 3] & 0x3f);
  }
  return null;
}

/**
 * 从 start 起逐字符推进，返回第一个不能作为完整 UTF-8 字符越过的位置。
 * 该位置即安全扫描边界：边界之前保证可整体解码。
 */
function utf8SafeEnd(buf, start) {
  let pos = start;
  while (pos < buf.length) {
    const info = inspectUtf8(buf, pos);
    if (info.kind === 'ascii' || info.kind === 'complete') {
      pos += info.length;
    } else {
      break; // incomplete 或 invalid 都停在该字节
    }
  }
  return pos;
}

/** 把一段已确认完整的字节严格解码为字符串（理论上不会抛错）。 */
function decodeStrict(bytes) {
  return Buffer.from(bytes).toString('utf8');
}

module.exports = { matchAscii, inspectUtf8, utf8SafeEnd, decodeStrict };
