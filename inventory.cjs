'use strict';

const { readdirSync, readFileSync } = require('node:fs');
const { join } = require('node:path');
const { parseArgs } = require('node:util');

function readSource(path) {
  const records = JSON.parse(readFileSync(path, 'utf8'));
  if (!Array.isArray(records)) throw new Error(`${path} 应包含记录数组`);
  const seen = new Set();
  for (const record of records) {
    if (typeof record?.id !== 'string' || !record.id || seen.has(record.id)) {
      throw new Error(`${path} 有无效或重复的编号`);
    }
    seen.add(record.id);
  }
  return records;
}

function inventory(directory, source) {
  const files = readdirSync(directory).filter((name) => name.endsWith('.json')).sort();
  const selected = source === undefined ? files : files.filter((name) => name === `${source}.json`);
  if (source !== undefined && selected.length === 0) throw new Error(`没有来源 ${source}`);
  return Object.fromEntries(selected.map((name) => [
    name.slice(0, -5), readSource(join(directory, name)).map((record) => record.id),
  ]));
}

if (require.main === module) {
  try {
    const { values } = parseArgs({ options: {
      directory: { type: 'string', default: join(__dirname, 'records') },
      source: { type: 'string' },
    } });
    console.log(JSON.stringify(inventory(values.directory, values.source), null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}

module.exports = { inventory, readSource };
