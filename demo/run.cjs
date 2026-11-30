'use strict';

// 基于 records/ 合成资料的端到端演示：
//  - compute-1：跨网络块的标签凭据（TOKEN{...} 被拆在多块里）
//  - compute-1-drop：同剧本插入明确缺块
//  - compute-1-conflict：同偏移重发但内容不同 -> 冲突锁定
//  - compute-2：无换行的长日志，按规则边界即时发布，不断流
//  - split-unicode：UTF-8 字符被切在两个网络块里
//  - rework：保密员下发 p2，旧视图停用、受影响序号可追溯
// 全部数据均为合成代号，无真实凭据。

const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { readSource } = require('../inventory.cjs');
const { TranscriptProxy } = require('../lib/proxy.cjs');
const { CursorStore, PublicReader, ForensicReader, IngestClient } = require('../lib/client.cjs');

const recordsDir = join(__dirname, '..', 'records');
const rules = readSource(join(recordsDir, 'rules.json'));
const fragments = readSource(join(recordsDir, 'fragments.json'));

const PUBLIC = { audience: 'project-viewer', label: 'project-viewer' };
const FORENSIC = { audience: 'case-7-reviewer', label: 'case-7-reviewer' };

function bytes(text) {
  return Buffer.from(text, 'utf8');
}

/** 把 fragments.json 里 first/second 的剧本拆成“执行器实际送入”的块序列。 */
function computeOneChunks() {
  const first = fragments.find((f) => f.id === 'first');
  const second = fragments.find((f) => f.id === 'second');
  const parts = [first.utf8, first.next_label, ...second.continue_with];
  const chunks = [];
  let offset = 0;
  for (const part of parts) {
    const chunk = bytes(part);
    chunks.push({ offset, data: chunk });
    offset += chunk.length;
  }
  return chunks;
}

function run() {
  const stateDir = mkdtempSync(join(tmpdir(), 'transcript-demo-'));
  try {
    const proxy = new TranscriptProxy(rules, { stateDir, nowMinute: 0 });
    const out = [];

    // ---- 场景 1：compute-1，跨块标签 ----
    out.push('== 场景 1：跨网络块的标签凭据（compute-1）==');
    const ingest1 = new IngestClient(proxy, 'compute-1');
    const member = new PublicReader(proxy, 'compute-1', PUBLIC, 'first-reader',
      new CursorStore(join(stateDir, 'cursors.json')));
    let total = 0;
    const seen1 = [];
    for (const chunk of computeOneChunks()) {
      const ack = ingest1.append(chunk.offset, chunk.data);
      const page = member.pull();
      seen1.push(...page.entries);
      out.push(`  块@${chunk.offset} ${chunk.data.length}B -> ack=${ack.status}`
        + `，本批新公开 ${page.entries.length} 条，held=${page.held}`);
      total += chunk.data.length;
    }
    ingest1.finish();
    const finalPage = member.pull();
    seen1.push(...finalPage.entries);
    out.push(`  结束后公开文本：${JSON.stringify(seen1.map((e) => e.text).join(''))}`);
    out.push(`  公开异常摘要：${JSON.stringify(member.anomalies())}`);

    // 审查端：从替代位置反查原字节范围，再读原记录
    const analyst = new ForensicReader(proxy, 'compute-1', FORENSIC);
    const placeholder = seen1.find((e) => e.kind === 'placeholder');
    const located = analyst.locate(placeholder.redactionId);
    out.push(`  审查端反查 ${placeholder.redactionId} -> 原字节范围 [${located.range.join(',')}]`
      + `（公开侧看不到该范围）`);
    const raw = analyst.raw(located.range[0], located.range[1]);
    const rawHex = raw.pieces.filter((p) => p.kind === 'bytes').map((p) => p.hex).join('');
    out.push(`  审查端原记录 hex=${rawHex}`
      + ` 文本=${JSON.stringify(Buffer.from(rawHex, 'hex').toString('utf8'))}`);

    // ---- 场景 2：同偏移重发，字节一致（幂等）----
    out.push('');
    out.push('== 场景 2：一致重传幂等、不一致重传冲突锁定 ==');
    const retryStream = 'compute-1-retry';
    const ingestR = new IngestClient(proxy, retryStream);
    const retryChunks = computeOneChunks();
    ingestR.append(retryChunks[0].offset, retryChunks[0].data);
    const same = ingestR.append(retryChunks[0].offset, retryChunks[0].data);
    out.push(`  同字节重发 -> ${same.status}`);
    const conflictStream = 'compute-1-conflict';
    const ingestC = new IngestClient(proxy, conflictStream);
    ingestC.append(0, bytes('准备就绪 TOKEN{abc}'));
    const bad = ingestC.append(0, bytes('准备就绪 TOKEN{xyz}'));
    out.push(`  同偏移不同字节 -> ${bad.status}/${bad.reason}：${bad.conflict.message}`);
    const afterLock = ingestC.append(100, bytes('迟到块'));
    out.push(`  锁定后再送块 -> ${afterLock.status}/${afterLock.reason}（不再拼接）`);

    // ---- 场景 3：明确缺块 ----
    out.push('');
    out.push('== 场景 3：明确跳段（compute-1-drop）==');
    const dropStream = 'compute-1-drop';
    const ingestD = new IngestClient(proxy, dropStream);
    const memberD = new PublicReader(proxy, dropStream, PUBLIC, 'drop-reader',
      new CursorStore(join(stateDir, 'cursors.json')));
    const dropChunks = computeOneChunks();
    const dropPlan = fragments.find((f) => f.id === 'drop');
    const dropped = dropChunks.splice(dropPlan.dropped_part, 1)[0];
    const gapLen = dropped.data.length;
    const dropSeen = [];
    let writeOff = 0;
    for (const chunk of dropChunks) {
      if (writeOff === dropped.offset) {
        // 执行器明确告知这一段永远缺失
        ingestD.skip(dropped.offset, dropped.offset + gapLen);
        dropSeen.push(...memberD.pull().entries);
        writeOff += gapLen;
      }
      ingestD.append(writeOff, chunk.data);
      dropSeen.push(...memberD.pull().entries);
      writeOff += chunk.data.length;
    }
    ingestD.finish();
    dropSeen.push(...memberD.pull().entries);
    const dropMarkers = dropSeen.filter((e) => e.kind === 'marker');
    out.push(`  缺块范围 [${dropped.offset},${dropped.offset + gapLen})`
      + `，公开标记：${JSON.stringify(dropMarkers)}`);
    out.push(`  公开文本不含任何偏移：${JSON.stringify(dropSeen.map((e) => e.text).join(''))}`);
    out.push('  （闭合符随缺块丢失：前半敏感值记 unclosed_gap，缺口后的残余字节'
      + '不再与旧半截拼接，按普通文本处理）');

    // ---- 场景 4：无换行长日志 ----
    out.push('');
    out.push('== 场景 4：无换行的长日志（compute-2）==');
    const longPlan = fragments.find((f) => f.id === 'long');
    const ingest2 = new IngestClient(proxy, 'compute-2');
    const detached = new PublicReader(proxy, 'compute-2', PUBLIC, 'detached',
      new CursorStore(join(stateDir, 'cursors.json')));
    const line = bytes('阶段A 心跳正常 '); // 合成工作负载，纯普通文本
    let off = 0;
    let batches = 0;
    while (off < longPlan.ordinary_run_bytes) {
      const size = Math.min(line.length, longPlan.ordinary_run_bytes - off);
      ingest2.append(off, line.subarray(0, size));
      off += size;
      batches += 1;
      if (batches % 200 === 0) detached.pull(); // 成员周期性续读
    }
    const longPage = detached.pull();
    out.push(`  全程无换行，${batches} 批输入，已发布 ${longPage.entries.length} 条，`
      + `累计公开字符 ${longPage.entries.reduce((n, e) => n + e.text.length, 0)}`);

    // ---- 场景 5：UTF-8 被网络块切开 ----
    out.push('');
    out.push('== 场景 5：多字节字符跨块（split-unicode）==');
    const split = fragments.find((f) => f.id === 'split-unicode');
    const ingestU = new IngestClient(proxy, 'split-unicode');
    const memberU = new PublicReader(proxy, 'split-unicode', PUBLIC, 'u-reader',
      new CursorStore(join(stateDir, 'cursors.json')));
    let uOff = 0;
    const uSeen = [];
    for (const hex of split.hex_chunks) {
      const part = Buffer.from(hex, 'hex');
      ingestU.append(uOff, part);
      const page = memberU.pull();
      uSeen.push(...page.entries);
      out.push(`  块 ${hex} 后新公开 ${page.entries.length} 条，held=${page.held}`
        + `（半截 UTF-8 不发布）`);
      uOff += part.length;
    }
    out.push(`  到齐后公开文本：${JSON.stringify(uSeen.map((e) => e.text).join(''))}`
      + `（标签“${split.label}”仅为资料描述，不是 ASCII 敏感标签）`);

    // ---- 场景 6：换版重制 ----
    out.push('');
    out.push('== 场景 6：保密员下发新范围规则，停用旧视图并重判 ==');
    // 6a 先造一条包含“旧规则下公开、新规则下需遮蔽”内容的流
    const reworkIngest = new IngestClient(proxy, 'rework-demo');
    const reworkMember = new PublicReader(proxy, 'rework-demo', PUBLIC, 'rw-reader',
      new CursorStore(join(stateDir, 'cursors.json')));
    reworkIngest.append(0, bytes('TOKEN{a} 与 CODE{b}'));
    reworkMember.pull();
    const p3 = {
      id: 'p3-demo',
      prefixes: ['TOKEN{', 'SUBJECT{', 'CODE{'],
      terminator: '}',
      max_value_ascii_bytes: 32,
      effective: 12,
    };
    const reworkResult = proxy.applyRule('rework-demo', p3, FORENSIC);
    out.push(`  rework-demo：旧视图 v${reworkResult.oldVersion} 停用 -> v${reworkResult.newVersion}`
      + `，受影响旧序号 ${JSON.stringify(reworkResult.affectedSeqs)}（CODE 段由公开变遮蔽）`);
    const reworkPage = reworkMember.pull();
    out.push(`  成员换读安全版本，从头获得 ${reworkPage.entries.length} 条：`
      + JSON.stringify(reworkPage.entries.map((e) => e.kind)));

    // 6b compute-1 应用资料中的 p2：TOKEN 结论不变，旧视图同样停用、可追溯
    const p2 = rules.find((r) => r.id === 'p2');
    const r2 = proxy.applyRule('compute-1', p2, FORENSIC);
    out.push(`  compute-1：应用 p2，v${r2.oldVersion}->v${r2.newVersion}`
      + `，受影响旧序号 ${JSON.stringify(r2.affectedSeqs)}（既有 TOKEN 判定不变）`);
    try {
      proxy.readPublic('compute-1', PUBLIC, member.afterSeq, member.viewVersion);
    } catch (error) {
      out.push(`  旧游标续读被拒：${error.message}（active=v${error.activeVersion}）`);
    }
    const safePage = member.pull();
    out.push(`  客户端切换安全版本，从头续读 ${safePage.entries.length} 条，`
      + `文本=${JSON.stringify(safePage.entries.map((e) => e.text).join(''))}`);

    // 新规则在换版后对来件生效：SUBJECT{ 也被遮蔽
    const subjectIngest = new IngestClient(proxy, 'subject-demo');
    const subjectMember = new PublicReader(proxy, 'subject-demo', PUBLIC, 's-reader',
      new CursorStore(join(stateDir, 'cursors.json')));
    subjectIngest.append(0, bytes('SUBJECT{合成对象-07} 后续普通文本'));
    const subjectPage = subjectMember.pull();
    out.push(`  换版后 SUBJECT 标签：${JSON.stringify(subjectPage.entries)}`);

    // 待确认位置解释（审查端）
    const ingestW = new IngestClient(proxy, 'waiting');
    ingestW.append(0, bytes('等待 TOKEN{half-value'));
    const analystW = new ForensicReader(proxy, 'waiting', FORENSIC);
    out.push(`  未闭合期间待确认原始位置：${JSON.stringify(analystW.pending())}`
      + '（公开侧只见 held=true）');
    const memberW = new PublicReader(proxy, 'waiting', PUBLIC, 'w-reader',
      new CursorStore(join(stateDir, 'cursors.json')));
    out.push(`  公开续读：${JSON.stringify(memberW.pull())}`);

    // 受众门禁
    out.push('');
    out.push('== 门禁：公共凭据不能读原记录 ==');
    try {
      new ForensicReader(proxy, 'compute-1', PUBLIC).raw(0, 4);
    } catch (error) {
      out.push(`  被拒：${error.message} [${error.code}]`);
    }

    return out.join('\n');
  } finally {
    rmSync(stateDir, { recursive: true, force: true });
  }
}

if (require.main === module) {
  console.log(run());
}

module.exports = { run, computeOneChunks, PUBLIC, FORENSIC };
