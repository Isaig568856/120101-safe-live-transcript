'use strict';

// 本地客户端：成员（公共视图）与分析员（按案获准的原记录）共用。
// 游标保存在本机文件里，刷新/断线后凭视图版本与公开序号续读；
// 旧视图被停用时不能用旧游标跳过重判，必须从安全版本开头重读。

const { existsSync, readFileSync, writeFileSync, mkdirSync } = require('node:fs');
const { dirname } = require('node:path');

class CursorStore {
  constructor(path) {
    this.path = path;
    this.state = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {};
  }

  get(readerId, streamId) {
    return this.state[`${readerId}:${streamId}`] ?? null;
  }

  save(readerId, streamId, cursor) {
    this.state[`${readerId}:${streamId}`] = cursor;
    mkdirSync(dirname(this.path), { recursive: true });
    writeFileSync(this.path, JSON.stringify(this.state, null, 2));
  }
}

class PublicReader {
  constructor(proxy, streamId, credential, readerId, store) {
    this.proxy = proxy;
    this.streamId = streamId;
    this.credential = credential;
    this.readerId = readerId;
    this.store = store;
    const saved = store.get(readerId, streamId);
    this.viewVersion = saved?.viewVersion ?? null;
    this.afterSeq = saved?.afterSeq ?? -1;
  }

  /** 续读：返回自游标以来确认可发送的新条目，并推进本地游标。 */
  pull() {
    const wantedVersion = this.viewVersion ?? this.proxy.engine(this.streamId).activeView.version;
    try {
      const page = this.proxy.readPublic(
        this.streamId, this.credential, this.afterSeq, wantedVersion,
      );
      if (this.viewVersion === null) this.viewVersion = page.viewVersion;
      if (page.entries.length > 0) {
        this.afterSeq = page.entries[page.entries.length - 1].seq;
        this.store.save(this.readerId, this.streamId, {
          viewVersion: this.viewVersion,
          afterSeq: this.afterSeq,
        });
      }
      return page;
    } catch (error) {
      if (error.code === 'VIEW_SUPERSEDED') return this.handleSuperseded(error);
      throw error;
    }
  }

  /**
   * 旧视图已停用：不能从旧文字中间接入，切换到当前安全版本并从头读。
   * 返回的 affected 标明旧视图里受影响的序号。
   */
  handleSuperseded(error) {
    const oldVersion = this.viewVersion;
    const restart = this.proxy.readPublic(
      this.streamId, this.credential, -1, error.activeVersion,
    );
    this.viewVersion = restart.viewVersion;
    this.afterSeq = restart.entries.length > 0
      ? restart.entries[restart.entries.length - 1].seq : -1;
    this.store.save(this.readerId, this.streamId, {
      viewVersion: this.viewVersion,
      afterSeq: this.afterSeq,
    });
    return {
      ...restart,
      restartedFromVersion: oldVersion,
      affectedSeqs: error.affectedSeqs,
    };
  }

  anomalies() {
    const engine = this.proxy.engine(this.streamId);
    const version = this.viewVersion ?? engine.activeView.version;
    const view = engine.views.find((v) => v.version === version);
    if (view && view.status !== 'active') {
      return this.proxy.anomalySummary(this.streamId, this.credential, engine.activeView.version);
    }
    return this.proxy.anomalySummary(this.streamId, this.credential, version);
  }
}

class ForensicReader {
  constructor(proxy, streamId, credential) {
    this.proxy = proxy;
    this.streamId = streamId;
    this.credential = credential;
  }

  /** 从安全文本里的替代位置反查原字节范围。 */
  locate(redactionId) {
    return this.proxy.resolveRedaction(this.streamId, this.credential, redactionId);
  }

  /** 按真实偏移读取原记录（缺块以 gap 标注，不拼接猜测）。 */
  raw(fromOffset, toOffset) {
    return this.proxy.readRaw(this.streamId, this.credential, fromOffset, toOffset);
  }

  ledger() {
    return this.proxy.auditLedger(this.streamId, this.credential);
  }

  /** 解释哪些原始位置仍待确认（半截标签、未闭合值、暂存块、前沿）。 */
  pending() {
    return this.proxy.pendingRawRanges(this.streamId, this.credential);
  }
}

/** 执行器侧的写入客户端：实际追加字节、声明跳段、声明结束。 */
class IngestClient {
  constructor(proxy, streamId) {
    this.proxy = proxy;
    this.streamId = streamId;
  }

  append(offset, bytes) {
    const result = this.proxy.ingest(this.streamId, offset, Buffer.from(bytes));
    this.proxy.persist();
    return result;
  }

  skip(start, end) {
    const result = this.proxy.skipRange(this.streamId, start, end);
    this.proxy.persist();
    return result;
  }

  finish() {
    const result = this.proxy.finish(this.streamId);
    this.proxy.persist();
    return result;
  }
}

module.exports = { CursorStore, PublicReader, ForensicReader, IngestClient };
