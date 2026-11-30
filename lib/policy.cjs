'use strict';

// 范围规则（脱敏策略）。p2 沿用 p1 的替代文本与溢出约定：
// 新版本未给出的字段从所继承版本复制，规则版本之间只允许在
// 显式换版（rework）时切换，已发布视图按当时快照冻结。

class Policy {
  constructor(raw, inherited) {
    this.id = raw.id;
    const base = inherited ?? {};
    this.prefixes = [...(raw.prefixes ?? base.prefixes ?? [])];
    this.terminator = raw.terminator ?? base.terminator;
    this.maxValueAsciiBytes = raw.max_value_ascii_bytes
      ?? base.maxValueAsciiBytes
      ?? null;
    this.placeholder = raw.placeholder ?? base.placeholder ?? '[遮蔽]';
    this.overflowRule = raw.overflow ?? base.overflowRule
      ?? '不公开该标签起至下一闭合符的区间';
    this.effectiveMinute = raw.effective ?? base.effectiveMinute ?? 0;
    this.inheritsFrom = inherited?.id ?? null;

    if (this.prefixes.length === 0) throw new Error(`规则 ${this.id} 缺少标签前缀`);
    if (!this.terminator) throw new Error(`规则 ${this.id} 缺少闭合符`);
    for (const prefix of this.prefixes) {
      if (!/^[\x00-\x7f]+$/.test(prefix)) throw new Error(`规则 ${this.id} 的前缀必须为 ASCII`);
    }
    if (!/^[\x00-\x7f]+$/.test(this.terminator)) {
      throw new Error(`规则 ${this.id} 的闭合符必须为 ASCII`);
    }

    this.prefixBytes = this.prefixes.map((p) => Buffer.from(p, 'ascii'));
    this.terminatorBytes = Buffer.from(this.terminator, 'ascii');
    // 扫描用的边界长度：任一前缀的最大字节数
    this.maxPrefixLength = Math.max(...this.prefixBytes.map((b) => b.length));
  }
}

/**
 * 按 rules.json 的顺序构造规则链；带 effective 的版本继承前一版本的约定。
 * access 记录单独交给调用方作为受众映射使用。
 */
function buildPolicies(ruleRecords) {
  const policies = [];
  for (const record of ruleRecords) {
    if (!('prefixes' in record)) continue; // access 等非规则记录
    const inherited = policies.length > 0 ? policies[policies.length - 1] : null;
    policies.push(new Policy(record, inherited));
  }
  if (policies.length === 0) throw new Error('资料中没有任何范围规则');
  return policies;
}

function buildAudiences(ruleRecords) {
  const access = ruleRecords.find((r) => r.id === 'access');
  if (!access) return { public: 'project-viewer', forensic: 'case-7-reviewer' };
  return { public: access.public, forensic: access.forensic };
}

module.exports = { Policy, buildPolicies, buildAudiences };
