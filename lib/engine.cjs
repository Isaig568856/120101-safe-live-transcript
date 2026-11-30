'use strict';

// 单条作业流的本地转录引擎。
// 公开视图只含替代文本与公开序号；审查台账保留真实偏移、原字节范围与
// 遮蔽映射。两套数据分开存放，公开游标与异常摘要不含任何原始偏移，
// 也不含被遮部分的长度。

const { Sanitizer } = require('./sanitizer.cjs');
const { Reassembler, ConflictError } = require('./reassembler.cjs');

function randomId(prefix) {
  return `${prefix}_${Math.random().toString(36).slice(2, 10)}${Date.now().toString(36).slice(-4)}`;
}

/** 把脱敏事件投影为公开条目；纯敏感片段（被遮蔽/溢出）不产生公开记录。 */
function projectEvent(event, policy, ids) {
  if (event.type === 'text') {
    return { kind: 'text', text: event.text };
  }
  if (event.type === 'redaction') {
    if (event.overflow) return null; // 超长区间：起至闭合符一律不公开
    return { kind: 'placeholder', text: policy.placeholder, redactionId: ids.redactionId };
  }
  // anomaly：公开侧只给不透明编号与类别，不含位置与长度
  return {
    kind: 'marker',
    text: `[${event.category}]`,
    anomalyId: ids.anomalyId,
    category: event.category,
    sealed: event.sealed,
  };
}

class StreamEngine {
  constructor(streamId, policy, { nowMinute = 0 } = {}) {
    this.streamId = streamId;
    this.reassembler = new Reassembler(streamId);
    this.policy = policy;
    this.sanitizer = new Sanitizer(policy);
    this.nowMinute = nowMinute;
    this.ended = false;
    this.views = [];
    this.ledger = []; // 审查台账：真实偏移的事件
    this.anomalies = new Map(); // anomalyId -> 公开摘要（无偏移）
    this.redactions = new Map(); // redactionId -> 原始范围与元数据
    this.rawBytes = 0;
    this.createView(policy, 1, null);
  }

  createView(policy, version, supersededFrom) {
    const view = {
      version,
      policyId: policy.id,
      createdAtMinute: this.nowMinute,
      status: 'active',
      supersededFrom,
      entries: [], // {seq, kind, text, redactionId?, anomalyId?, category?, sealed?}
      events: [], // 生成该视图的脱敏事件（含真实 range，仅引擎内部使用）
    };
    this.views.push(view);
    return view;
  }

  get activeView() {
    return this.views.find((v) => v.status === 'active');
  }

  /** 追加一批执行器实际送入的字节。 */
  pushBytes(offset, bytes) {
    if (this.ended) throw new Error('流已声明结束，不能再追加字节');
    const result = this.reassembler.ingest(offset, bytes);
    if (result.status === 'rejected') {
      return { ...result, published: [], viewVersion: this.activeView.version };
    }
    const events = this.deliver();
    return {
      status: result.status,
      duplicate: result.duplicate === true,
      parked: result.parked === true,
      published: events.published,
      viewVersion: this.activeView.version,
    };
  }

  /** 明确跳段：声明 [start,end) 为已知缺块。 */
  pushGap(start, end) {
    if (this.ended) throw new Error('流已声明结束，不能再声明缺块');
    this.reassembler.declareGap(start, end);
    const events = this.deliver();
    return { status: 'gap', published: events.published, viewVersion: this.activeView.version };
  }

  /** 明确结束；未收到结束时等待中的半截内容继续保留，不会被强行送出。 */
  pushEnd() {
    const streamEnd = this.reassembler.frontier;
    const events = this.sanitizer.end(streamEnd);
    this.ended = true;
    const published = this.recordEvents(events);
    return { status: 'end', published, viewVersion: this.activeView.version };
  }

  deliver() {
    const all = [];
    for (const item of this.reassembler.takeDeliveries()) {
      if (item.kind === 'bytes') {
        all.push(...this.sanitizer.feed(item.bytes, item.start));
      } else {
        all.push(...this.sanitizer.hole(item.start, item.end));
      }
    }
    return { published: this.recordEvents(all) };
  }

  recordEvents(events) {
    if (events.length === 0) return [];
    const view = this.activeView;
    const published = [];
    for (const event of events) {
      const ids = {};
      event.eventId = `ev_${view.version}_${view.events.length}`;
      this.ledger.push({ ...event, viewVersion: view.version });
      if (event.type === 'anomaly') {
        ids.anomalyId = randomId('an');
        event.anomalyId = ids.anomalyId;
        this.anomalies.set(ids.anomalyId, {
          anomalyId: ids.anomalyId,
          category: event.category,
          sealed: event.sealed,
          viewVersion: view.version,
        });
      } else if (event.type === 'redaction') {
        if (!event.overflow) {
          ids.redactionId = randomId('rd');
          event.redactionId = ids.redactionId;
          this.redactions.set(ids.redactionId, {
            redactionId: ids.redactionId,
            range: event.range,
            prefix: event.prefix,
            valueAsciiBytes: event.valueAsciiBytes,
            overflow: false,
            viewVersion: view.version,
          });
        } else {
          this.ledger.push({
            type: 'overflow_suppression',
            range: event.range,
            prefix: event.prefix,
            valueAsciiBytes: event.valueAsciiBytes,
            viewVersion: view.version,
          });
        }
      }
      view.events.push(event);

      const entry = projectEvent(event, this.policy, ids);
      if (entry) {
        const seq = view.entries.length;
        const numbered = { seq, ...entry, sourceEventId: event.eventId };
        view.entries.push(numbered);
        published.push(numbered);
      }
    }
    return published;
  }

  /** 公开视图续读：只按视图版本与公开序号。 */
  readPublic(viewVersion, afterSeq) {
    const view = this.views.find((v) => v.version === viewVersion);
    if (!view) throw Object.assign(new Error('视图不存在'), { code: 'UNKNOWN_VIEW' });
    if (view.status !== 'active') {
      const active = this.activeView;
      throw Object.assign(new Error('该视图已停用，请从当前安全版本起始处重读'), {
        code: 'VIEW_SUPERSEDED',
        activeVersion: active.version,
        affectedSeqs: view.affectedSeqs ?? [],
      });
    }
    const entries = view.entries
      .filter((e) => e.seq > (afterSeq ?? -1))
      .map(({ seq, kind, text, redactionId, anomalyId, category, sealed }) => {
        const out = { seq, kind, text };
        if (redactionId !== undefined) out.redactionId = redactionId;
        if (anomalyId !== undefined) out.anomalyId = anomalyId;
        if (category !== undefined) out.category = category;
        if (sealed !== undefined) out.sealed = sealed;
        return out;
      });
    return {
      viewVersion: view.version,
      policyId: view.policyId,
      endSeq: view.entries.length - 1,
      ended: this.ended,
      held: this.sanitizer.pendingRange() !== null,
      entries,
    };
  }

  /** 公开异常摘要：只有类别与封存状态，无偏移、无长度。 */
  publicAnomalySummary(viewVersion) {
    const view = this.views.find((v) => v.version === viewVersion);
    if (!view) throw new Error('视图不存在');
    return view.entries
      .filter((e) => e.kind === 'marker')
      .map((e) => ({ anomalyId: e.anomalyId, category: e.category, sealed: e.sealed }));
  }

  /** 审查端：按替代位置（redactionId）定位原字节范围。 */
  resolveRedaction(redactionId) {
    const record = this.redactions.get(redactionId);
    if (!record) throw Object.assign(new Error('替代位置不存在或为超长抑制区间'), {
      code: 'NOT_FOUND',
    });
    return { ...record };
  }

  /** 审查端：读取原始连续字节（含缺块标注），按真实偏移。 */
  readRaw(fromOffset, toOffset) {
    const pieces = [];
    for (const item of this.reassembler.replayDeliveries()) {
      if (item.kind === 'bytes') {
        if (item.end <= fromOffset || item.start >= toOffset) continue;
        // item.start/end 为真实偏移；subarray 两个参数都是 span 内下标，
        // 因此窗口绝对边界要减去 span 起点。
        const absStart = Math.max(fromOffset, item.start);
        const absEnd = Math.min(toOffset, item.end);
        pieces.push({
          kind: 'bytes',
          start: absStart,
          end: absEnd,
          hex: item.bytes
            .subarray(absStart - item.start, absEnd - item.start)
            .toString('hex'),
        });
      } else if (item.kind === 'gap') {
        if (item.end <= fromOffset || item.start >= toOffset) continue;
        pieces.push({ kind: 'gap', range: [Math.max(item.start, fromOffset), Math.min(item.end, toOffset)] });
      }
    }
    return { streamId: this.streamId, range: [fromOffset, toOffset], pieces };
  }

  /** 审查端：台账（含真实偏移）。 */
  auditLedger() {
    return this.ledger.map((e) => ({ ...e }));
  }

  /** 仍待确认的原始位置（只供审查端）。 */
  pendingRawRanges() {
    const range = this.sanitizer.pendingRange();
    const parked = this.reassembler.parked.map((s) => [s.start, s.start + s.bytes.length]);
    return { held: range, parked, frontier: this.reassembler.frontier };
  }

  /**
   * 保密员换版：用新规则对有权限保留的历史字节重新判定。
   * 旧视图立即停用；正在续读者的旧游标不能跳过重判，也不能从
   * 重制前文字的中间接入。已送出历史标注受影响序号。
   */
  rework(newPolicy) {
    const oldView = this.activeView;
    oldView.status = 'superseded';

    const reSanitizer = new Sanitizer(newPolicy);
    const replayEvents = [];
    for (const item of this.reassembler.replayDeliveries()) {
      if (item.kind === 'bytes') replayEvents.push(...reSanitizer.feed(item.bytes, item.start));
      else replayEvents.push(...reSanitizer.hole(item.start, item.end));
    }
    if (this.ended) replayEvents.push(...reSanitizer.end(this.reassembler.frontier));

    const newVersion = oldView.version + 1;
    const newView = this.createView(newPolicy, newVersion, oldView.version);

    // 重新登记遮蔽映射与异常；旧 id 保留在台账里可追溯
    for (const event of replayEvents) {
      event.eventId = `ev_${newVersion}_${newView.events.length}`;
      if (event.type === 'redaction' && !event.overflow) {
        const redactionId = randomId('rd');
        event.redactionId = redactionId;
        this.redactions.set(redactionId, {
          redactionId,
          range: event.range,
          prefix: event.prefix,
          valueAsciiBytes: event.valueAsciiBytes,
          overflow: false,
          viewVersion: newVersion,
        });
      }
      if (event.type === 'anomaly') {
        const anomalyId = randomId('an');
        event.anomalyId = anomalyId;
        this.anomalies.set(anomalyId, {
          anomalyId,
          category: event.category,
          sealed: event.sealed,
          viewVersion: newVersion,
        });
      }
      newView.events.push(event);
      const ids = { redactionId: event.redactionId, anomalyId: event.anomalyId };
      const entry = projectEvent(event, newPolicy, ids);
      if (entry) {
        newView.entries.push({
          seq: newView.entries.length, ...entry, sourceEventId: event.eventId,
        });
      }
    }

    // 标注旧视图中受影响的公开序号（同一原始范围的分类/公开结果发生变化）
    oldView.affectedSeqs = this.diffAffectedSeqs(oldView, newView);
    oldView.activeVersion = newVersion;

    // 后续来件走新规则
    this.policy = newPolicy;
    this.sanitizer = reSanitizer;
    return {
      oldVersion: oldView.version,
      newVersion,
      affectedSeqs: oldView.affectedSeqs,
      newEntries: newView.entries.length,
    };
  }

  /**
   * 比较新旧视图在原始范围上的分类，找出受影响的旧序号。
   * 同一原始范围在新视图中的分类键（text/redaction/overflow/异常类别）
   * 与旧视图不同，即视为受影响。
   */
  diffAffectedSeqs(oldView, newView) {
    const newByRange = new Map();
    for (const event of newView.events) {
      newByRange.set(`${event.range[0]}:${event.range[1]}`, classificationKey(event));
    }
    const affected = [];
    for (const entry of oldView.entries) {
      const sourceEvent = oldView.events.find((e) => e.eventId === entry.sourceEventId);
      if (!sourceEvent) continue;
      const newKey = newByRange.get(`${sourceEvent.range[0]}:${sourceEvent.range[1]}`);
      if (newKey !== classificationKey(sourceEvent)) affected.push(entry.seq);
    }
    return affected;
  }

  /** 持久化：可重建全部工作状态（字节以 hex 保存，全部为合成数据）。 */
  toJSON() {
    return {
      streamId: this.streamId,
      policyId: this.policy.id,
      nowMinute: this.nowMinute,
      ended: this.ended,
      rawBytes: this.rawBytes,
      reassembler: {
        spans: this.reassembler.spans.map((s) => ({
          start: s.start, end: s.end, hex: s.bytes.toString('hex'),
        })),
        parked: this.reassembler.parked.map((s) => ({
          start: s.start, hex: s.bytes.toString('hex'),
        })),
        skipped: this.reassembler.skipped,
        frontier: this.reassembler.frontier,
        deliveredThrough: this.reassembler.deliveredThrough,
        locked: this.reassembler.locked
          ? { offset: this.reassembler.locked.offset } : null,
      },
      views: this.views.map((v) => ({
        version: v.version,
        policyId: v.policyId,
        createdAtMinute: v.createdAtMinute,
        status: v.status,
        supersededFrom: v.supersededFrom,
        affectedSeqs: v.affectedSeqs ?? [],
        activeVersion: v.activeVersion ?? null,
        entries: v.entries,
        events: v.events.map((e) => ('bytes' in e
          ? { ...e, bytes: e.bytes.toString('hex') } : e)),
      })),
      redactions: [...this.redactions.values()],
      anomalies: [...this.anomalies.values()],
      ledger: this.ledger.map((e) => ('bytes' in e
        ? { ...e, bytes: e.bytes.toString('hex') } : e)),
    };
  }
}

function classificationKey(event) {
  if (event.type === 'text') return 'text';
  if (event.type === 'redaction') return event.overflow ? 'overflow' : 'redaction';
  return `anomaly:${event.category}`;
}

module.exports = { StreamEngine, ConflictError, projectEvent, classificationKey };
