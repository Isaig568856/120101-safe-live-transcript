'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { readSource } = require('./inventory.cjs');
const { join } = require('node:path');
const { TranscriptProxy } = require('./lib/proxy.cjs');
const { Sanitizer } = require('./lib/sanitizer.cjs');
const { CursorStore, PublicReader, ForensicReader, IngestClient } = require('./lib/client.cjs');
const { mkdtempSync, rmSync, existsSync, readFileSync } = require('node:fs');
const { tmpdir } = require('node:os');

const rules = readSource(join(__dirname, 'records', 'rules.json'));
const PUBLIC = { audience: 'project-viewer' };
const FORENSIC = { audience: 'case-7-reviewer' };
const B = (s) => Buffer.from(s, 'utf8');

function tempDir() {
  return mkdtempSync(join(tmpdir(), 'transcript-test-'));
}

function newProxy(stateDir) {
  return new TranscriptProxy(rules, { stateDir: stateDir ?? tempDir() });
}

test('跨网络块拆分的标签在闭合前不发布，闭合后整体替代', () => {
  const dir = tempDir();
  const proxy = newProxy(dir);
  const ing = new IngestClient(proxy, 's1');
  const reader = new PublicReader(proxy, 's1', PUBLIC, 'r', new CursorStore(join(dir, 'c.json')));

  let page = reader.pull();
  ing.append(0, B('就绪 TOKEN{ab'));
  page = reader.pull();
  assert.deepEqual(page.entries.map((e) => e.text), ['就绪 ']);
  assert.equal(page.held, true); // 半截凭据留在等待中

  ing.append(Buffer.byteLength('就绪 TOKEN{ab'), B('cde} 收尾'));
  page = reader.pull();
  assert.deepEqual(page.entries.map((e) => e.text), ['[遮蔽]', ' 收尾']);
  assert.equal(page.held, false);
  // 纯敏感片段本身没有产生任何公开文本记录
  assert.ok(page.entries.every((e) => e.kind !== 'text' || !e.text.includes('abcde')));
  rmSync(dir, { recursive: true, force: true });
});

test('标签前缀本身被切开时也能跨块识别', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's2');
  ing.append(0, B('aTO'));
  ing.append(3, B('KEN{x}b'));
  const entries = proxy.engine('s2').activeView.entries;
  assert.deepEqual(entries.map((e) => e.text), ['a', '[遮蔽]', 'b']);
});

test('多字节 UTF-8 字符被网络块切开时，未到齐不发布', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's3');
  const part1 = Buffer.from('e7a094e7', 'hex'); // 研 + 研的首字节
  const part2 = Buffer.from('a9b6', 'hex'); // 完成“究”
  ing.append(0, part1);
  let entries = proxy.engine('s3').activeView.entries;
  assert.deepEqual(entries.map((e) => e.text), ['研']);
  ing.append(part1.length, part2);
  entries = proxy.engine('s3').activeView.entries;
  assert.deepEqual(entries.map((e) => e.text), ['研', '究']);
});

test('非法 UTF-8 产生可区分状态，且不跨字节拼接猜测', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's4');
  // 0xff 永远不是合法 UTF-8 首字节；其后跟正常文本
  ing.append(0, Buffer.concat([Buffer.from([0xff]), B('正常')]));
  const view = proxy.engine('s4').activeView;
  const marker = view.entries.find((e) => e.kind === 'marker');
  assert.equal(marker.category, 'invalid_encoding');
  assert.deepEqual(view.entries.filter((e) => e.kind === 'text').map((e) => e.text), ['正常']);
  // 公开摘要不含偏移与长度
  const summary = proxy.anomalySummary('s4', PUBLIC);
  assert.deepEqual(Object.keys(summary[0]).sort(), ['anomalyId', 'category', 'sealed']);
});

test('未声明结束时半截内容持续等待，声明结束后标记未闭合', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's5');
  ing.append(0, B('等待 TOKEN{没闭合'));
  // 未收到结束：半截敏感值不发布
  let view = proxy.engine('s5').activeView;
  assert.deepEqual(view.entries.map((e) => e.text), ['等待 ']);
  assert.notEqual(proxy.engine('s5').sanitizer.pendingRange(), null);
  // 后继来件补齐闭合符后正常发布
  ing.append(Buffer.byteLength('等待 TOKEN{没闭合'), B('}'));
  view = proxy.engine('s5').activeView;
  assert.deepEqual(view.entries.map((e) => e.text), ['等待 ', '[遮蔽]']);

  // 另一条流：直接结束，未闭合状态可区分
  const ing2 = new IngestClient(proxy, 's5b');
  ing2.append(0, B('TOKEN{永远敞开'));
  ing2.finish();
  const ledger = proxy.engine('s5b').auditLedger();
  assert.ok(ledger.some((e) => e.type === 'anomaly' && e.category === 'unclosed'));
  const summary = proxy.anomalySummary('s5b', PUBLIC);
  assert.equal(summary[0].category, 'unclosed');
});

test('明确缺块与未闭合缺块是可区分状态，且后续字节不与旧半截拼接', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's6');
  ing.append(0, B('开头 TOKEN{abc'));       // 0.. 敏感值进行中
  const cut = Buffer.byteLength('开头 TOKEN{abc');
  ing.skip(cut, cut + 5);                   // 闭合符随缺块丢失
  ing.append(cut + 5, B('后续'));
  const entries = proxy.engine('s6').activeView.entries;
  const cats = entries.filter((e) => e.kind === 'marker').map((e) => e.category);
  assert.deepEqual(cats, ['unclosed_gap', 'gap']);
  assert.deepEqual(entries.filter((e) => e.kind === 'text').map((e) => e.text),
    ['开头 ', '后续']);
  // 审查台账保留真实缺块范围
  const ledger = proxy.engine('s6').auditLedger();
  assert.ok(ledger.some((e) => e.type === 'anomaly' && e.category === 'gap'
    && e.range[0] === cut && e.range[1] === cut + 5));
});

test('普通文本中的缺块只产生 gap，不产生拼接', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's7');
  ing.append(0, B('abc'));
  ing.skip(3, 6);
  ing.append(6, B('def'));
  const entries = proxy.engine('s7').activeView.entries;
  assert.deepEqual(entries.map((e) => [e.kind, e.text]),
    [['text', 'abc'], ['marker', '[gap]'], ['text', 'def']]);
});

test('敏感值中间缺块后，残余字节不会被重新当作凭据拼接', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's7b');
  // 缺块带走闭合符：TOKEN{sa + [缺块] + mple-demo} 继续
  ing.append(0, B('x TOKEN{sa'));
  const cut = Buffer.byteLength('x TOKEN{sa');
  ing.skip(cut, cut + 3);
  ing.append(cut + 3, B('mple-demo} 尾'));
  const view = proxy.engine('s7b').activeView;
  const markers = view.entries.filter((e) => e.kind === 'marker').map((e) => e.category);
  assert.deepEqual(markers, ['unclosed_gap', 'gap']);
  // 残余部分作为普通文本可见，但完整凭据从未在公开侧出现
  const text = view.entries.map((e) => e.text).join('');
  assert.ok(text.includes('mple-demo}'));
  assert.ok(!text.includes('sample-demo'));
  assert.ok(!view.entries.some((e) => e.kind === 'placeholder'));
});

test('同偏移一致重传幂等，不一致重传触发冲突锁定且停止拼接', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's8');
  ing.append(0, B('AAAA'));
  assert.equal(ing.append(0, B('AAAA')).status, 'duplicate');
  const bad = ing.append(0, B('AAAB'));
  assert.equal(bad.status, 'rejected');
  assert.equal(bad.reason, 'conflict');
  // 锁定后的新字节一律不再拼接
  const after = ing.append(4, B('BBBB'));
  assert.equal(after.reason, 'locked');
  assert.deepEqual(proxy.engine('s8').activeView.entries.map((e) => e.text), ['AAAA']);
  assert.equal(proxy.conflictState('s8').offset, 0);
});

test('乱序到达先暂存，缺口补齐后按序交付', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's9');
  ing.append(6, B('世界'));          // 先到后方块
  assert.equal(proxy.engine('s9').activeView.entries.length, 0);
  ing.append(0, B('你好'));          // 前方补齐
  const entries = proxy.engine('s9').activeView.entries;
  assert.deepEqual(entries.map((e) => e.text), ['你好', '世界']);
});

test('超长敏感值整体抑制：不发替代符，仅审查台账可见', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's10');
  const longValue = 'x'.repeat(40); // 超过 32 字节上限
  ing.append(0, B(`前缀 TOKEN{${longValue}} 尾部`));
  const view = proxy.engine('s10').activeView;
  // 没有 placeholder，也没有任何值内容泄漏
  assert.ok(!view.entries.some((e) => e.kind === 'placeholder'));
  const text = view.entries.map((e) => e.text).join('');
  assert.ok(!text.includes('x'));
  assert.deepEqual(view.entries.map((e) => e.text), ['前缀 ', ' 尾部']);
  // 台账记录 overflow_suppression 与真实范围（仅审查端）
  const analyst = new ForensicReader(proxy, 's10', FORENSIC);
  assert.ok(analyst.ledger().some((e) => e.type === 'overflow_suppression'));
  // 临界值（恰好 32）仍按普通遮蔽处理
  const ing2 = new IngestClient(proxy, 's10b');
  ing2.append(0, B(`TOKEN{${'y'.repeat(32)}}`));
  assert.equal(proxy.engine('s10b').activeView.entries[0].kind, 'placeholder');
});

test('纯敏感片段的分块不产生任何公开记录', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's11');
  ing.append(0, B('TOKEN{abc'));
  ing.append(9, B('def}'));
  const view = proxy.engine('s11').activeView;
  // 整个流只有一个 placeholder 条目，没有逐块 text
  assert.equal(view.entries.length, 1);
  assert.equal(view.entries[0].kind, 'placeholder');
});

test('无换行长日志按规则边界持续发布，不按整行断流', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's12');
  const block = B('心跳正常 ');
  let off = 0;
  for (let i = 0; i < 500; i += 1) {
    ing.append(off, block);
    off += block.length;
  }
  const view = proxy.engine('s12').activeView;
  assert.equal(view.entries.length, 500);
  assert.equal(view.entries[499].text, '心跳正常 ');
});

test('公开游标与异常摘要不暴露原始偏移或被遮长度', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's13');
  ing.append(0, B('a TOKEN{secret-value} b'));
  const page = proxy.readPublic('s13', PUBLIC, -1);
  const serialized = JSON.stringify(page);
  // 公开响应里不得出现原始偏移/范围/长度类字段
  const forbiddenKeys = ['offset', 'range', 'start', 'end', 'length', 'valueAsciiBytes'];
  for (const key of forbiddenKeys) {
    assert.ok(!serialized.includes(`"${key}"`), `公开响应泄漏字段 ${key}`);
  }
  // 被遮内容本身不得出现在任何公开输出里
  assert.ok(!serialized.includes('secret-value'));
  const summary = proxy.anomalySummary('s13', PUBLIC);
  for (const item of summary) {
    assert.deepEqual(Object.keys(item).sort(), ['anomalyId', 'category', 'sealed']);
  }
});

test('审查端可从替代位置定位原字节范围并读取原记录', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's14');
  ing.append(0, B('前 TOKEN{秘密} 后'));
  const reader = new ForensicReader(proxy, 's14', FORENSIC);
  const placeholder = proxy.engine('s14').activeView.entries.find((e) => e.kind === 'placeholder');
  const located = reader.locate(placeholder.redactionId);
  assert.deepEqual(located.range, [Buffer.byteLength('前 '), Buffer.byteLength('前 TOKEN{秘密}')]);
  const raw = reader.raw(located.range[0], located.range[1]);
  const hex = raw.pieces.map((p) => p.hex).join('');
  assert.equal(Buffer.from(hex, 'hex').toString('utf8'), 'TOKEN{秘密}');
  // 公共凭据无法走审查通道
  assert.throws(() => reader.locate.call(
    new ForensicReader(proxy, 's14', PUBLIC), placeholder.redactionId), /ACCESS_DENIED|受众/);
});

test('断线刷新后凭持久化游标续读，不重复不遗漏', () => {
  const dir = tempDir();
  let proxy = newProxy(dir);
  const store = new CursorStore(join(dir, 'cursors.json'));
  let ing = new IngestClient(proxy, 's15');
  const reader = new PublicReader(proxy, 's15', PUBLIC, 'm', store);
  ing.append(0, B('第一段 '));
  reader.pull();
  ing.append(Buffer.byteLength('第一段 '), B('第二段'));

  // 模拟进程重启：从磁盘恢复
  proxy = TranscriptProxy.restore(rules, dir);
  ing = new IngestClient(proxy, 's15');
  const reader2 = new PublicReader(proxy, 's15', PUBLIC, 'm', store);
  const page = reader2.pull();
  assert.deepEqual(page.entries.map((e) => e.text), ['第二段']);
  assert.equal(page.entries[0].seq, 1);
  assert.ok(existsSync(join(dir, 'proxy-state.json')));
  rmSync(dir, { recursive: true, force: true });
});

test('换版重制：旧视图停用、受影响序号可追溯、新视图从头续读', () => {
  const dir = tempDir();
  const proxy = newProxy(dir);
  const store = new CursorStore(join(dir, 'cursors.json'));
  const ing = new IngestClient(proxy, 's16');
  const reader = new PublicReader(proxy, 's16', PUBLIC, 'm', store);
  // 初始规则只遮蔽 TOKEN；CODE 在旧规则下是普通文本
  ing.append(0, B('TOKEN{a} 与 CODE{b}'));
  reader.pull();
  const oldVersion = reader.viewVersion;
  assert.equal(reader.viewVersion, 1);
  const beforeKinds = proxy.engine('s16').activeView.entries.map((e) => e.kind);
  assert.deepEqual(beforeKinds, ['placeholder', 'text']);

  // 保密员下发新规则：在 p2 基础上把 CODE 纳入标签前缀
  const p2 = rules.find((r) => r.id === 'p2');
  const p3 = {
    id: 'p3',
    prefixes: ['TOKEN{', 'SUBJECT{', 'CODE{'],
    terminator: '}',
    max_value_ascii_bytes: 32,
    effective: 12,
  };
  const result = proxy.applyRule('s16', p3, FORENSIC);
  assert.equal(result.oldVersion, 1);
  assert.equal(result.newVersion, 2);
  assert.equal(proxy.activePolicy.id, 'p3');
  assert.ok(p2); // 规则链保留历史版本
  // CODE 部分从普通文本变为遮蔽，旧序号必须被标注受影响
  assert.ok(result.affectedSeqs.length > 0);

  // 旧游标不能在旧视图继续，也不能从文字中间接入
  assert.throws(() => proxy.readPublic('s16', PUBLIC, reader.afterSeq, oldVersion),
    /VIEW_SUPERSEDED|停用/);
  const restart = reader.pull();
  assert.equal(restart.viewVersion, 2);
  assert.equal(restart.entries[0].seq, 0); // 从头重读
  assert.deepEqual(restart.entries.map((e) => e.kind),
    ['placeholder', 'text', 'placeholder']);
  // 旧视图状态被冻结并记录受影响序号
  const oldView = proxy.engine('s16').views.find((v) => v.version === 1);
  assert.equal(oldView.status, 'superseded');
  assert.ok(Array.isArray(oldView.affectedSeqs));
  rmSync(dir, { recursive: true, force: true });
});

test('换版后未交付片段按新规则，原记录仍只有审查端可操作', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's17');
  ing.append(0, B('历史 TOKEN{a}'));
  const p3 = {
    id: 'p3',
    prefixes: ['TOKEN{', 'SUBJECT{', 'CODE{'],
    terminator: '}',
    max_value_ascii_bytes: 32,
  };
  proxy.applyRule('s17', p3, FORENSIC);
  // 换版后新到的 CODE 标签按新规则遮蔽
  ing.append(Buffer.byteLength('历史 TOKEN{a}'), B(' CODE{b}'));
  const view = proxy.engine('s17').activeView;
  assert.equal(view.policyId, 'p3');
  assert.equal(view.entries.filter((e) => e.kind === 'placeholder').length, 2);
  // 原始字节仍可被审查端读取，公共端不行
  const analyst = new ForensicReader(proxy, 's17', FORENSIC);
  // “历史 ”为 7 个 UTF-8 字节（历史=6 字节 + 空格 1 字节）
  const raw = analyst.raw(0, 7);
  assert.equal(Buffer.from(raw.pieces[0].hex, 'hex').toString('utf8'), '历史 ');
  assert.throws(() => proxy.readRaw('s17', PUBLIC, 0, 7), /受众/);
});

test('每批输入后返回的 published 仅含新确认文本，等待中内容不提前送出', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's18');
  const r1 = ing.append(0, B('普通 TOKEN{等'));
  assert.deepEqual(r1.published.map((e) => e.text), ['普通 ']);
  const r2 = ing.append(Buffer.byteLength('普通 TOKEN{等'), B('待}'));
  assert.deepEqual(r2.published.map((e) => e.text), ['[遮蔽]']);
  // 再读一次没有新内容时返回空数组，游标不变
  const page = proxy.readPublic('s18', PUBLIC, 1);
  assert.deepEqual(page.entries, []);
  assert.equal(page.held, false);
});

test('待确认原始位置仅审查端可见，公开侧只有 held 布尔值', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's19');
  ing.append(0, B('x TOKEN{半截'));
  ing.append(Buffer.byteLength('x TOKEN{半截') + 10, B('远块')); // parked
  const analyst = new ForensicReader(proxy, 's19', FORENSIC);
  const pending = analyst.pending();
  assert.ok(Array.isArray(pending.held));
  assert.ok(pending.parked.length === 1);
  assert.equal(typeof pending.frontier, 'number');
  const publicPage = proxy.readPublic('s19', PUBLIC, -1);
  assert.equal(publicPage.held, true);
  assert.equal(JSON.stringify(publicPage).includes('parked'), false);
});

test('状态机单元：敏感模式下闭合符跨块且值长度按 ASCII 计', () => {
  const policy = newProxy().activePolicy;
  const sz = new Sanitizer(policy);
  // 多字节中文不计入 ASCII 长度，长中文值不会被误判超长
  const value = '中文'.repeat(20);
  const events = [];
  events.push(...sz.feed(B(`TOKEN{${value}`), 0));
  events.push(...sz.feed(B('}'), Buffer.byteLength(`TOKEN{${value}`)));
  const redaction = events.find((e) => e.type === 'redaction');
  assert.ok(redaction);
  assert.equal(redaction.overflow, false);
  assert.equal(redaction.valueAsciiBytes, 0);
});

test('闭合符本身被切开时，最后一块到达前不发布替代符', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's21');
  ing.append(0, B('TOKEN{abc'));
  const at = Buffer.byteLength('TOKEN{abc');
  const r1 = ing.append(at, Buffer.from([0x7d])); // 单独的 '}'
  assert.equal(r1.published.filter((e) => e.kind === 'placeholder').length, 1);

  // 多字节闭合符场景（构造一个双字节 ASCII 闭合规则）
  const custom = new TranscriptProxy([
    { id: 'q1', prefixes: ['Q['], terminator: ']#', max_value_ascii_bytes: 8, placeholder: '[X]' },
    { id: 'access', public: 'project-viewer', forensic: 'case-7-reviewer' },
  ]);
  const ing2 = new IngestClient(custom, 's22');
  ing2.append(0, B('Q[abc]')); // 闭合符只到一半
  assert.equal(custom.engine('s22').activeView.entries.length, 0);
  ing2.append(Buffer.byteLength('Q[abc]'), B('# 尾'));
  assert.deepEqual(custom.engine('s22').activeView.entries.map((e) => e.text), ['[X]', ' 尾']);
});

test('超长值在闭合等待期间不泄漏任何片段，闭合后整体抑制且状态可区分', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's23');
  const longValue = 'z'.repeat(40);
  // 先送超长值但不送闭合符
  ing.append(0, B(`TOKEN{${longValue}`));
  let view = proxy.engine('s23').activeView;
  assert.deepEqual(view.entries, []); // 一个公开条目都没有
  assert.equal(proxy.readPublic('s23', PUBLIC, -1).held, true);
  // 闭合后：抑制区间无替代符，普通文本照常
  ing.append(Buffer.byteLength(`TOKEN{${longValue}`), B('} 完'));
  view = proxy.engine('s23').activeView;
  assert.deepEqual(view.entries.map((e) => e.text), [' 完']);
  const analyst = new ForensicReader(proxy, 's23', FORENSIC);
  const suppression = analyst.ledger().filter((e) => e.type === 'overflow_suppression');
  assert.equal(suppression.length, 1);
  assert.equal(suppression[0].valueAsciiBytes, 40);
});

test('敏感值中出现非法 UTF-8 时隔离该字节，闭合后仍按一条遮蔽处理', () => {
  const proxy = newProxy();
  const ing = new IngestClient(proxy, 's24');
  ing.append(0, Buffer.concat([B('TOKEN{ab'), Buffer.from([0xff]), B('c}')]));
  const view = proxy.engine('s24').activeView;
  const kinds = view.entries.map((e) => e.kind);
  assert.ok(kinds.includes('marker'));
  assert.ok(kinds.includes('placeholder'));
  assert.equal(view.entries.find((e) => e.kind === 'marker').category, 'invalid_encoding');
});

test('持久化文件为 JSON 且恢复后审计台账不丢失真实范围', () => {
  const dir = tempDir();
  const proxy = newProxy(dir);
  const ing = new IngestClient(proxy, 's20');
  ing.append(0, B('TOKEN{abc}'));
  proxy.persist();
  const onDisk = JSON.parse(readFileSync(join(dir, 'proxy-state.json'), 'utf8'));
  const restored = TranscriptProxy.restore(rules, dir);
  const analyst = new ForensicReader(restored, 's20', FORENSIC);
  const ledger = analyst.ledger();
  assert.ok(ledger.some((e) => e.type === 'redaction' && Array.isArray(e.range)));
  assert.ok(onDisk.streams['s20']);
  rmSync(dir, { recursive: true, force: true });
});
