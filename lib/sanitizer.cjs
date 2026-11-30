'use strict';

// 脱敏状态机：在原始字节流上按规则前缀/闭合符切分。
// 设计要点：
//  - 不按整行处理，也不按网络块处理；跨块的标签、跨块的多字节字符
//    都留在 pending 缓冲里，等后继字节到齐再判定。
//  - 普通文本只在“确认不含半个标签、不含半个 UTF-8 字符”时发布。
//  - 敏感值在闭合前完全不进入公开视图；超长则整个区间（含替代符）
//    都不公开，仅在审查台账留痕。
//  - 非法编码、缺块、未闭合分别产出可区分的 anomaly 事件。

const { inspectUtf8, utf8SafeEnd, matchAscii, decodeStrict } = require('./codec.cjs');

class Sanitizer {
  constructor(policy) {
    this.policy = policy;
    this.mode = 'normal';
    this.pending = Buffer.alloc(0);
    this.pendingStart = 0; // pending 首字节的原始偏移
    this.sensitiveStart = 0;
    this.prefixUsed = null; // 命中的前缀字节
    this.valueAsciiBytes = 0;
    this.events = [];
  }

  /** 当前仍在等待后继字节、未完成判定的原始范围。 */
  pendingRange() {
    if (this.mode === 'sensitive') {
      return [this.sensitiveStart, this.pendingStart + this.pending.length];
    }
    if (this.pending.length === 0 || this.pendingStart === null) return null;
    return [this.pendingStart, this.pendingStart + this.pending.length];
  }

  feed(bytes, startAbs) {
    const chunk = Buffer.from(bytes);
    if (chunk.length === 0) return this.events.splice(0);
    const wasEmpty = this.pending.length === 0;
    this.pending = wasEmpty ? chunk : Buffer.concat([this.pending, chunk]);
    if (wasEmpty) this.pendingStart = startAbs;
    // 注意：续块的起点必须紧接 pending 末端，偏移由 Reassembler 保证连续。
    let guard = 0;
    while (this.pending.length > 0 && guard < 1e6) {
      guard += 1;
      if (this.mode === 'normal') this.stepNormal();
      else this.stepSensitive();
    }
    return this.events.splice(0);
  }

  /**
   * 明确的缺块：[startAbs, endAbs) 永远不会到达。
   * 调用契约：缺块按原始顺序交付，pending（若有）全部位于缺口之前。
   */
  hole(startAbs, endAbs) {
    if (this.mode === 'normal') {
      if (this.pending.length > 0) {
        // 等不到后继了：可解码部分照常发布；末尾非法/不完整字节按非法编码隔离。
        const boundary = utf8SafeEnd(this.pending, 0);
        if (boundary > 0) {
          this.pushText(0, boundary);
          this.consume(boundary);
        }
        if (this.pending.length > 0) {
          this.pushAnomaly('invalid_encoding', [
            this.pendingStart, this.pendingStart + this.pending.length,
          ], true);
        }
      }
    } else {
      // 敏感区间被缺块打断：闭合符永远等不到，记未闭合（缺块型）。
      this.pushAnomaly('unclosed_gap', [this.sensitiveStart, startAbs], true);
      this.mode = 'normal';
      this.prefixUsed = null;
      this.valueAsciiBytes = 0;
    }
    // 无论哪种模式，缺口之后是全新的字节序列，旧 pending 必须清空，
    // 否则断线重放会把缺口前的半截内容与缺口后的字节拼接。
    // 起点不在这里预设：下一空缓冲的 feed 会按该字节自己的偏移建档。
    this.pending = Buffer.alloc(0);
    this.pendingStart = null;
    this.pushAnomaly('gap', [startAbs, endAbs], true);
    return this.events.splice(0);
  }

  /** 明确的流结束，streamEnd 为已声明的末端偏移。 */
  end(streamEnd) {
    if (this.mode === 'sensitive') {
      this.pushAnomaly('unclosed', [this.sensitiveStart, streamEnd], true);
      this.pending = Buffer.alloc(0);
      this.mode = 'normal';
    } else if (this.pending.length > 0 && this.pendingStart !== null) {
      const boundary = utf8SafeEnd(this.pending, 0);
      if (boundary > 0) {
        this.pushText(0, boundary);
        this.consume(boundary);
      }
      if (this.pending.length > 0) {
        this.pushAnomaly('invalid_encoding', [
          this.pendingStart, this.pendingStart + this.pending.length,
        ], true);
        this.pending = Buffer.alloc(0);
      }
    }
    this.ended = true;
    return this.events.splice(0);
  }

  stepNormal() {
    const boundary = utf8SafeEnd(this.pending, 0);
    if (boundary === 0) {
      const info = inspectUtf8(this.pending, 0);
      if (info.kind === 'invalid') {
        // 非法首字节：隔离这一字节并继续，绝不跨字符拼接猜测。
        this.pushAnomaly('invalid_encoding', [this.pendingStart, this.pendingStart + 1], true);
        this.consume(1);
        return;
      }
      return; // incomplete：等待后继字节
    }

    const hit = this.scanLabel(0, boundary);
    if (hit?.full) {
      const { at, prefixBytes } = hit;
      if (at > 0) this.pushText(0, at);
      const labelEnd = at + prefixBytes.length;
      this.mode = 'sensitive';
      this.sensitiveStart = this.pendingStart + at;
      this.prefixUsed = prefixBytes;
      this.valueAsciiBytes = 0;
      this.consume(labelEnd);
      return;
    }
    if (hit?.partialAt !== undefined) {
      // 前缀的若干字节落在末尾：先发布此前的普通文本，余下部分继续等待。
      if (hit.partialAt > 0) this.pushText(0, hit.partialAt);
      this.consume(hit.partialAt);
      return;
    }
    // 边界内没有任何标签迹象：全部可发布，尾部半个 UTF-8 留在 pending。
    this.pushText(0, boundary);
    this.consume(boundary);
  }

  stepSensitive() {
    const boundary = utf8SafeEnd(this.pending, 0);
    if (boundary === 0) {
      const info = inspectUtf8(this.pending, 0);
      if (info.kind === 'invalid') {
        this.pushAnomaly('invalid_encoding', [this.pendingStart, this.pendingStart + 1], true);
        this.consume(1);
        return;
      }
      return; // 半个多字节字符，等待
    }

    const hit = this.scanTerminator(boundary);
    if (hit === null) {
      // 本批没有闭合符迹象：安全部分继续计入值长度并隔离，尾部留待后继。
      this.valueAsciiBytes += countAscii(this.pending, 0, boundary);
      this.consume(boundary);
      return;
    }
    if (typeof hit === 'object') {
      // 闭合符的前半截落在边界：此前内容计入值长度，半截留在 pending 等待。
      this.valueAsciiBytes += countAscii(this.pending, 0, hit.partialAt);
      this.consume(hit.partialAt);
      return;
    }
    const termAt = hit;
    const termLen = this.policy.terminatorBytes.length;
    this.valueAsciiBytes += countAscii(this.pending, 0, termAt);
    const overflow = this.policy.maxValueAsciiBytes !== null
      && this.valueAsciiBytes > this.policy.maxValueAsciiBytes;
    this.events.push({
      type: 'redaction',
      range: [this.sensitiveStart, this.pendingStart + termAt + termLen],
      prefix: this.prefixUsed.toString('ascii'),
      valueAsciiBytes: this.valueAsciiBytes,
      overflow,
    });
    this.consume(termAt + termLen);
    this.mode = 'normal';
    this.prefixUsed = null;
  }

  scanLabel(start, limit) {
    let pos = start;
    while (pos < limit) {
      const info = inspectUtf8(this.pending, pos);
      if (info.kind === 'ascii') {
        for (const prefixBytes of this.policy.prefixBytes) {
          const matched = matchAscii(this.pending, pos, prefixBytes);
          if (matched === 2) return { full: true, at: pos, prefixBytes };
          if (matched === 1) return { partialAt: pos };
        }
        pos += 1;
      } else {
        pos += info.length; // complete 的多字节字符整体跳过
      }
    }
    return null;
  }

  scanTerminator(limit) {
    let pos = 0;
    while (pos < limit) {
      const info = inspectUtf8(this.pending, pos);
      if (info.kind === 'ascii') {
        const matched = matchAscii(this.pending, pos, this.policy.terminatorBytes);
        if (matched === 2) return pos;
        if (matched === 1) return { partialAt: pos }; // 闭合符半截落在边界
        pos += 1;
      } else {
        pos += info.length;
      }
    }
    return null;
  }

  pushText(relStart, relEnd) {
    const bytes = this.pending.subarray(relStart, relEnd);
    this.events.push({
      type: 'text',
      bytes: Buffer.from(bytes),
      text: decodeStrict(bytes),
      range: [this.pendingStart + relStart, this.pendingStart + relEnd],
    });
  }

  pushAnomaly(category, range, sealed) {
    this.events.push({ type: 'anomaly', category, range, sealed });
  }

  consume(count) {
    this.pendingStart += count;
    this.pending = this.pending.subarray(count);
  }
}

function countAscii(buf, start, end) {
  let n = 0;
  for (let i = start; i < end; i += 1) {
    if (buf[i] < 0x80) n += 1;
  }
  return n;
}

module.exports = { Sanitizer };
