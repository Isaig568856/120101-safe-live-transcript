'use strict';

// 字节重组器：按执行器声称的偏移归档原始字节，处理重传、冲突与缺块。
// 已确认连续的区间才会交给脱敏状态机；parked 区间等待缺口补齐。
// 同一偏移重发：字节一致按重传幂等处理；字节不同立即进入冲突锁定，
// 之后不再拼接任何新内容，直到保密员显式重置。

class ConflictError extends Error {
  constructor(streamId, offset, existing, incoming) {
    super(`流 ${streamId} 偏移 ${offset} 出现内容不一致的重传，已停止拼接`);
    this.code = 'CONFLICT';
    this.streamId = streamId;
    this.offset = offset;
    this.existing = Buffer.from(existing);
    this.incoming = Buffer.from(incoming);
  }
}

class Reassembler {
  constructor(streamId) {
    this.streamId = streamId;
    this.spans = []; // [{start,end,bytes}]，按 start 排序、互不重叠
    this.parked = []; // 因前方有缺口暂存的块 [{start,bytes}]
    this.frontier = 0; // 下一个需要的原始偏移（已确认连续至此）
    this.locked = null; // 冲突信息
    this.skipped = []; // 已声明缺块 [start,end]
    this.deliveredThrough = 0; // 已交给脱敏机的连续末端
  }

  /**
   * 送入一块实际字节。
   * @returns {{status:'accepted'|'duplicate'|'rejected', reason?:string,
   *            duplicate?:boolean, parked?:boolean, conflict?:ConflictError}}
   */
  ingest(offset, bytes) {
    const chunk = Buffer.from(bytes);
    if (this.locked) return { status: 'rejected', reason: 'locked', conflict: this.locked };
    if (offset < this.frontier) {
      // 重传：必须与已归档内容逐字节一致
      const existing = this.bytesAt(offset, chunk.length);
      if (existing && existing.equals(chunk)) return { status: 'duplicate', duplicate: true };
      this.locked = new ConflictError(this.streamId, offset, existing ?? Buffer.alloc(0), chunk);
      return { status: 'rejected', reason: 'conflict', conflict: this.locked };
    }
    if (offset === this.frontier) {
      this.appendSpan(chunk, offset);
      this.frontier += chunk.length;
      this.advance();
      return { status: 'accepted' };
    }
    // offset > frontier：先与 parked 块核对重叠
    for (const span of this.parked) {
      const overlapStart = Math.max(offset, span.start);
      const overlapEnd = Math.min(offset + chunk.length, span.start + span.bytes.length);
      if (overlapStart < overlapEnd && !this.overlapEqual(chunk, offset, span.bytes, span.start)) {
        this.locked = new ConflictError(this.streamId, overlapStart, span.bytes, chunk);
        return { status: 'rejected', reason: 'conflict', conflict: this.locked };
      }
    }
    if (this.parked.some((s) => s.start === offset && s.bytes.equals(chunk))) {
      return { status: 'duplicate', duplicate: true };
    }
    this.parked.push({ start: offset, bytes: chunk });
    this.parked.sort((a, b) => a.start - b.start);
    return { status: 'accepted', parked: true };
  }

  /** 明确声明 [start,end) 缺块；缺块不得与已到达字节重叠。 */
  declareGap(start, end) {
    if (!(end > start)) throw new Error('缺块范围必须为正长度');
    if (start < this.frontier) {
      throw new Error(`缺块起点 ${start} 已越过已确认前沿 ${this.frontier}`);
    }
    if (this.skipped.some(([s, e]) => start < e && s < end)) {
      throw new Error('缺块与既有缺块声明重叠');
    }
    for (const span of this.parked) {
      if (start < span.start + span.bytes.length && span.start < end) {
        throw new Error('缺块与已暂存的到达块重叠');
      }
    }
    this.skipped.push([start, end]);
    this.skipped.sort((a, b) => a[0] - b[0]);
    this.advance();
  }

  /** 缺块或字节到齐后，尽量把前沿向前推进。 */
  advance() {
    let moved = true;
    while (moved) {
      moved = false;
      const spanIdx = this.parked.findIndex((s) => s.start === this.frontier);
      if (spanIdx >= 0) {
        const [span] = this.parked.splice(spanIdx, 1);
        this.appendSpan(span.bytes, span.start);
        this.frontier += span.bytes.length;
        moved = true;
        continue;
      }
      const gapIdx = this.skipped.findIndex(([s]) => s === this.frontier);
      if (gapIdx >= 0) {
        this.frontier = this.skipped[gapIdx][1];
        moved = true;
      }
    }
  }

  /**
   * 取自上次以来新确认的连续交付项，按原始顺序。
   * {kind:'bytes',start,end,bytes} 或 {kind:'gap',start,end}
   */
  takeDeliveries() {
    const out = [];
    let pos = this.deliveredThrough;
    while (pos < this.frontier) {
      // 缺块与字节段可能交错，按当前 pos 精确匹配；span 带真实偏移。
      const span = this.spans.find((s) => s.start === pos);
      const gap = this.skipped.find(([s]) => s === pos);
      if (span) {
        out.push({ kind: 'bytes', start: pos, end: span.end, bytes: span.bytes });
        pos = span.end;
      } else if (gap) {
        out.push({ kind: 'gap', start: pos, end: gap[1] });
        pos = gap[1];
      } else {
        break; // 前沿内不连续（不应发生）
      }
    }
    this.deliveredThrough = pos;
    return out;
  }

  appendSpan(bytes, start = null) {
    const last = this.spans[this.spans.length - 1];
    const spanStart = start ?? (last ? last.end : 0);
    this.spans.push({ start: spanStart, end: spanStart + bytes.length, bytes: Buffer.from(bytes) });
  }

  bytesAt(offset, length) {
    const span = this.spans.find((s) => offset >= s.start && offset + length <= s.end);
    if (!span) return null;
    return span.bytes.subarray(offset - span.start, offset - span.start + length);
  }

  overlapEqual(a, aOffset, b, bOffset) {
    const start = Math.max(aOffset, bOffset);
    const end = Math.min(aOffset + a.length, bOffset + b.length);
    for (let i = start; i < end; i += 1) {
      if (a[i - aOffset] !== b[i - bOffset]) return false;
    }
    return true;
  }

  /** 重放用：完整连续交付序列（字节 + 缺块），按原始顺序，不改变交付游标。 */
  replayDeliveries() {
    const out = [];
    let pos = 0;
    // 只在已确认连续的 frontier 范围内重放
    while (pos < this.frontier) {
      const span = this.spans.find((s) => s.start === pos);
      const gap = this.skipped.find(([s]) => s === pos);
      if (span) {
        out.push({ kind: 'bytes', start: pos, end: span.end, bytes: span.bytes });
        pos = span.end;
      } else if (gap) {
        out.push({ kind: 'gap', start: pos, end: gap[1] });
        pos = gap[1];
      } else {
        break;
      }
    }
    return out;
  }
}

module.exports = { Reassembler, ConflictError };
