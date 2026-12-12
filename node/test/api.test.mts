import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { test } from 'node:test';
import libperm from '@oorabona/libperm';

import { fixture, ioError, platforms } from './helpers.mts';

test('exports exactly two functions', () => {
  const api: typeof libperm = createRequire(import.meta.url)('@oorabona/libperm');
  assert.deepEqual(Object.keys(api).sort(), ['getFilePermissions', 'inspect']);
  assert.equal(typeof api.inspect, 'function');
  assert.equal(typeof api.getFilePermissions, 'function');
});

test('inspect returns a promise and the native platform discriminant for a Unicode path', () =>
  fixture(async (root) => {
    const path = join(root, 'réglages-日本-😀-�.txt');
    writeFileSync(path, 'fixture');
    const result = libperm.inspect(path, 'followTarget');
    assert.ok(result instanceof Promise);
    assert.equal((await result).platform, platforms[process.platform as keyof typeof platforms]);
  }));

test('missing path rejects with the native I/O error', () =>
  fixture(async (root) => {
    await assert.rejects(libperm.inspect(join(root, 'missing'), 'followTarget'), ioError('NotFound', 2));
  }));

test('the TypeScript example reads a fixture and reports missing paths', () =>
  fixture(async (root) => {
    const path = join(root, 'example.txt');
    writeFileSync(path, 'fixture');
    if (process.platform !== 'win32') chmodSync(path, 0o640);

    const cwd = new URL('../', import.meta.url);
    const run = (input: string) => spawnSync(
      process.execPath, ['examples/inspect.mts', input, 'followTarget'],
      { cwd, encoding: 'utf8' },
    );

    const success = run(path);
    assert.equal(success.status, 0, success.stderr);
    const result = JSON.parse(success.stdout);
    const inspected = await libperm.inspect(path, 'followTarget');
    assert.equal(result.platform, inspected.platform);
    if (inspected.platform === 'windows') {
      assert.ok(inspected.owner !== null);
      assert.equal(result.owner.sid, inspected.owner.sid);
    } else {
      assert.equal(result.mode, 0o640);
    }

    const missing = run(join(root, 'missing'));
    assert.equal(missing.status, 1);
    assert.match(missing.stderr, /ERR_LIBPERM_IO/);
  }));
