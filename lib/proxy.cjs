'use strict';

// 本地转录代理：管理一个作业的多条执行器流，区分公共视图受众与
// 按案获准的审查受众。代理本身不监听网络端口，由本地客户端/演示
// 驱动调用，保证所有数据留在本机。

const { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync } = require('node:fs');
const { join } = require('node:path');
const { StreamEngine, ConflictError } = require('./engine.cjs');
const { buildPolicies, buildAudiences, Policy } = require('./policy.cjs');
const { Reassembler } = require('./reassembler.cjs');
const { Sanitizer } = require('./sanitizer.cjs');

class AccessDeniedError extends Error {
  constructor(message) {
    super(message);
    this.code = 'ACCESS_DENIED';
  }
}

class TranscriptProxy {
  constructor(ruleRecords, { stateDir = null, nowMinute = 0, appliedRules = [] } = {}) {
    this.policies = buildPolicies(ruleRecords);
    this.audiences = buildAudiences(ruleRecords);
    this.engines = new Map();
    this.stateDir = stateDir;
    this.nowMinute = nowMinute;
    this.appliedRules = [...appliedRules]; // 运行期保密员下发的原始规则记录
    for (const record of this.appliedRules) {
      this.policies.push(new Policy(record, this.policies[this.policies.length - 1]));
    }
    if (stateDir && !existsSync(stateDir)) mkdirSync(stateDir, { recursive: true });
  }

  get activePolicy() {
    return this.policies[this.policies.length - 1];
  }

  engine(streamId) {
    let engine = this.engines.get(streamId);
    if (!engine) {
      engine = new StreamEngine(streamId, this.activePolicy, { nowMinute: this.nowMinute });
      this.engines.set(streamId, engine);
    }
    return engine;
  }

  requireAudience(credential, audience) {
    const label = credential?.audience ?? credential?.label;
    if (label !== audience) {
      throw new AccessDeniedError(`该凭据不具备 ${audience} 受众权限`);
    }
  }

  // ---- 执行器侧：写入 ----

  /** 接收执行器实际送入的一块字节（offset 为流内原字节偏移）。 */
  ingest(streamId, offset, bytes) {
    return this.engine(streamId).pushBytes(offset, bytes);
  }

  /** 明确跳段：[start,end) 为已知缺失范围。 */
  skipRange(streamId, start, end) {
    return this.engine(streamId).pushGap(start, end);
  }

  /** 明确结束；未结束前半截内容保持等待，不会被提前发布。 */
  finish(streamId) {
    return this.engine(streamId).pushEnd();
  }

  // ---- 公共视图 ----

  readPublic(streamId, credential, afterSeq, viewVersion) {
    this.requireAudience(credential, this.audiences.public);
    const engine = this.engine(streamId);
    const version = viewVersion ?? engine.activeView.version;
    return engine.readPublic(version, afterSeq);
  }

  anomalySummary(streamId, credential, viewVersion) {
    this.requireAudience(credential, this.audiences.public);
    const engine = this.engine(streamId);
    return engine.publicAnomalySummary(viewVersion ?? engine.activeView.version);
  }

  // ---- 审查视图（按案获准）----

  readRaw(streamId, credential, fromOffset, toOffset) {
    this.requireAudience(credential, this.audiences.forensic);
    return this.engine(streamId).readRaw(fromOffset, toOffset);
  }

  resolveRedaction(streamId, credential, redactionId) {
    this.requireAudience(credential, this.audiences.forensic);
    return this.engine(streamId).resolveRedaction(redactionId);
  }

  auditLedger(streamId, credential) {
    this.requireAudience(credential, this.audiences.forensic);
    return this.engine(streamId).auditLedger();
  }

  pendingRawRanges(streamId, credential) {
    this.requireAudience(credential, this.audiences.forensic);
    return this.engine(streamId).pendingRawRanges();
  }

  // ---- 保密员：换版重制 ----

  /**
   * 应用新范围规则。旧视图立即停用，已交付历史标注受影响序号，
   * 未交付片段按新规则判定；原始字节仅保留在审查侧。
   */
  applyRule(streamId, ruleRecord, credential) {
    // 保密员操作复用审查受众门禁（本地演示中由保密员凭据承担）
    this.requireAudience(credential, this.audiences.forensic);
    const newPolicy = new Policy(ruleRecord, this.activePolicy);
    this.policies.push(newPolicy);
    this.appliedRules.push(ruleRecord); // 随状态持久化，恢复时可重建
    const result = this.engine(streamId).rework(newPolicy);
    this.persist();
    return result;
  }

  conflictState(streamId) {
    const engine = this.engines.get(streamId);
    const locked = engine?.reassembler.locked ?? null;
    return locked ? {
      streamId,
      offset: locked.offset,
      code: 'CONFLICT',
      message: locked.message,
    } : null;
  }

  // ---- 持久化（断线刷新后续读）----

  persist() {
    if (!this.stateDir) return;
    const payload = {
      nowMinute: this.nowMinute,
      audiences: this.audiences,
      policyIds: this.policies.map((p) => p.id),
      appliedRules: this.appliedRules,
      streams: Object.fromEntries([...this.engines].map(([id, e]) => [id, e.toJSON()])),
    };
    const target = join(this.stateDir, 'proxy-state.json');
    const tmp = `${target}.tmp`;
    writeFileSync(tmp, JSON.stringify(payload, null, 2));
    renameSync(tmp, target); // 原子替换，避免刷新读到半写文件
  }

  static restore(ruleRecords, stateDir, { nowMinute = 0 } = {}) {
    const path = join(stateDir, 'proxy-state.json');
    if (!existsSync(path)) return new TranscriptProxy(ruleRecords, { stateDir, nowMinute });
    const payload = JSON.parse(readFileSync(path, 'utf8'));
    const proxy = new TranscriptProxy(ruleRecords, {
      stateDir,
      nowMinute: payload.nowMinute ?? nowMinute,
      appliedRules: payload.appliedRules ?? [],
    });
    for (const [streamId, saved] of Object.entries(payload.streams)) {
      const policy = proxy.policies.find((p) => p.id === saved.policyId) ?? proxy.activePolicy;
      const engine = new StreamEngine(streamId, policy, { nowMinute: saved.nowMinute });
      engine.ended = saved.ended;
      engine.rawBytes = saved.rawBytes;
      restoreReassembler(engine.reassembler, saved.reassembler);
      engine.views = saved.views.map(restoreView);
      engine.ledger = saved.ledger.map((e) => ('hex' in e
        ? { ...e, bytes: Buffer.from(e.hex, 'hex') } : e));
      for (const r of saved.redactions) engine.redactions.set(r.redactionId, r);
      for (const a of saved.anomalies) engine.anomalies.set(a.anomalyId, a);
      // 重建工作中的脱敏机：重放已交付字节与缺块
      const replay = new Sanitizer(engine.policy);
      for (const item of engine.reassembler.replayDeliveries()) {
        if (item.kind === 'bytes') replay.feed(item.bytes, item.start);
        else replay.hole(item.start, item.end);
      }
      if (engine.ended) replay.end(engine.reassembler.frontier);
      engine.sanitizer = replay;
      proxy.engines.set(streamId, engine);
    }
    return proxy;
  }
}

function restoreReassembler(reassembler, saved) {
  reassembler.spans = saved.spans.map((s) => ({
    start: s.start, end: s.end, bytes: Buffer.from(s.hex, 'hex'),
  }));
  reassembler.parked = saved.parked.map((s) => ({
    start: s.start, bytes: Buffer.from(s.hex, 'hex'),
  }));
  reassembler.skipped = saved.skipped;
  reassembler.frontier = saved.frontier;
  reassembler.deliveredThrough = saved.deliveredThrough;
  if (saved.locked) {
    reassembler.locked = new ConflictError('restored', saved.locked.offset,
      Buffer.alloc(0), Buffer.alloc(0));
  }
}

function restoreView(v) {
  return {
    ...v,
    events: [], // 已发布条目已足够续读；内部事件无需跨进程保留
  };
}

module.exports = { TranscriptProxy, AccessDeniedError };
