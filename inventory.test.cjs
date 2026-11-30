'use strict';

const assert = require('node:assert/strict');
const { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const { inventory, readSource } = require('./inventory.cjs');

const directory = join(__dirname, 'records');

test('登记索引包含各来源的原编号', () => {
  const names = readdirSync(directory).filter((name) => name.endsWith('.json'));
  assert.ok(names.length > 0);
  const expected = Object.fromEntries(names.map((name) => [
    name.slice(0, -5), JSON.parse(readFileSync(join(directory, name), 'utf8')).map(({ id }) => id),
  ]));
  assert.deepEqual(inventory(directory), expected);
});

test('按名称查看已登记来源', () => {
  const [file] = readdirSync(directory).filter((name) => name.endsWith('.json'));
  const source = file.slice(0, -5);
  assert.deepEqual(inventory(directory, source), { [source]: inventory(directory)[source] });
  assert.throws(() => inventory(directory, 'missing-source'), /没有来源/);
});

test('同来源重复编号会报错', () => {
  const temporary = mkdtempSync(join(tmpdir(), 'source-check-'));
  try {
    const path = join(temporary, 'sample.json');
    writeFileSync(path, '[{"id":"same"},{"id":"same"}]');
    assert.throws(() => readSource(path), /重复/);
  } finally {
    rmSync(temporary, { recursive: true });
  }
});
