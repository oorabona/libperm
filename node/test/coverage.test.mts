import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { fixture } from './helpers.mts';

const checker = fileURLToPath(new URL('./check-coverage.mts', import.meta.url));
const backend = { win32: 'windows', linux: 'linux', darwin: 'macos' }[
  process.platform as 'win32' | 'linux' | 'darwin'
];
const metrics = 'LF:2\nLH:1\nFNF:1\nFNH:1\n';
const js = 'SF:index.cjs\nLF:2\nLH:2\nFNF:1\nFNH:1\nBRF:2\nBRH:2\nend_of_record\n';
const rustRecords = [
  `SF:node/src/lib.rs\n${metrics}FNDA:1,_RNvCsbwCdrBHyabl_12libperm_node14inspect_native\nend_of_record\n`,
  `SF:node/src/model.rs\n${metrics}end_of_record\n`,
  `SF:src/${backend}.rs\n${metrics}end_of_record\n`,
];
const rust = rustRecords.join('');

function check(root: string, jsReport: string | undefined, rustReport: string) {
  const jsPath = join(root, 'facade.info');
  const rustPath = join(root, 'rust.info');
  if (jsReport !== undefined) writeFileSync(jsPath, jsReport);
  writeFileSync(rustPath, rustReport);
  return spawnSync(process.execPath, [checker, jsPath, rustPath], { cwd: root, encoding: 'utf8' });
}

test('coverage checker accepts both expected reports', () => fixture(async (root) => {
  const result = check(root, js, rust);
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  if (process.platform === 'win32') {
    const path = join(root, 'node', 'index.cjs').replace(/^[A-Z]:/, (drive) => drive.toLowerCase());
    const lowerDrive = check(root, js.replace('SF:index.cjs', `SF:${path}`), rust);
    assert.ifError(lowerDrive.error);
    assert.equal(lowerDrive.status, 0, lowerDrive.stderr);
  }
}));

test('coverage checker rejects absent, incomplete and unattributed reports', async () => {
  const cases: [string | undefined, string, RegExp][] = [
    [undefined, rust, /ENOENT.+facade\.info/],
    ['', rust, /empty LCOV report/],
    ['TN:\nend_of_record\n', rust, /one source path/],
    [js.replace('index.cjs', 'different.cjs'), rust, /coverage record for .*index\.cjs/],
    [`${js}SF:partial.cjs\nbroken_end_of_record\n`, rust, /incomplete.*LCOV report/],
    [`${js}${js.replace('index.cjs', 'test.mts')}`, rust, /only the façade/],
    [js.replace('BRF:2\n', ''), rust, /invalid BRF counter/],
    [js.replace('FNF:1\n', ''), rust, /invalid FNF counter/],
    [js.replace('BRH:2', 'BRH:3'), rust, /3\/2 for BRH\/BRF/],
    [js.replace('BRH:2', 'BRH:1'), rust, /1\/2 for BRH\/BRF/],
    [js.replace('FNH:1', 'FNH:0'), rust, /0\/1 for FNH\/FNF/],
    [js.replace('LH:2', 'LH:1'), rust, /1\/2 for LH\/LF/],
    [js.replace('LF:2\nLH:2', 'LF:0\nLH:0'), rust, /0\/0 for LH\/LF/],
    [js, rust.replace('FNH:1', 'FNH:0'), /no execution of the Node inspection bridge/],
    [js, rust.replace('FNDA:1', 'FNDA:0'), /no execution of the Node inspection bridge/],
    [js, rust.replace('14inspect_native\n', '__napi_register__inspect_native___ctor\n'), /no execution of the Node inspection bridge/],
  ];
  for (const record of rustRecords) {
    cases.push(
      [js, rust.replace(record, ''), /coverage record for/],
      [js, rust.replace(record, record.replace('FNF:1\n', '')), /invalid FNF counter/],
      [js, rust.replace(record, record.replace('FNH:1\n', '')), /invalid FNH counter/],
      [js, rust.replace(record, record.replace('FNH:1', 'FNH:2')), /invalid FNH/],
      [js, rust.replace(record, record.replace('LH:1', 'LH:0')), /invalid LH/],
      [js, rust.replace(record, record.replace('LH:1', 'LH:3')), /invalid LH/],
    );
  }
  for (const [jsReport, rustReport, expected] of cases) {
    await fixture(async (root) => {
      const result = check(root, jsReport, rustReport);
      assert.ifError(result.error);
      assert.equal(result.status, 1, result.stderr);
      assert.match(result.stderr, expected);
    });
  }
});
