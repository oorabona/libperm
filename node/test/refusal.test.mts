import assert from 'node:assert/strict';
import { test } from 'node:test';
import libperm from '@oorabona/libperm';

// Invoke the JS surface with values TypeScript correctly excludes.
const inspect = libperm.inspect as (...args: unknown[]) => ReturnType<typeof libperm.inspect>;
const legacy = libperm.getFilePermissions as (...args: unknown[]) => ReturnType<typeof libperm.getFilePermissions>;

function invalid(code: string): (error: unknown) => true {
  return (error) => {
    assert.ok(error instanceof TypeError && 'code' in error);
    assert.equal(error.code, code);
    return true;
  };
}

test('both APIs reject omitted, undefined, numeric and non-string paths', async () => {
  for (const [path, legacyArgs] of [
    [undefined, []], [undefined, [undefined]], [123, [123]], [Buffer.from('x'), [Buffer.from('x')]],
  ] as const) {
    assert.throws(() => legacy(...legacyArgs), invalid('ERR_INVALID_ARG_TYPE'));
    await assert.rejects(inspect(path, 'followTarget'), invalid('ERR_INVALID_ARG_TYPE'));
  }
  await assert.rejects(inspect(), invalid('ERR_INVALID_ARG_TYPE'));
});

test('both APIs reject an empty path, embedded NUL or lone surrogate', async () => {
  for (const path of ['', 'a\0b', 'x\uD800']) {
    assert.throws(() => legacy(path), invalid('ERR_INVALID_ARG_VALUE'));
    const result = inspect(path, 'followTarget');
    assert.ok(result instanceof Promise);
    await assert.rejects(result, invalid('ERR_INVALID_ARG_VALUE'));
  }
});

test('inspect requires one of the two explicit link modes', async () => {
  await assert.rejects(inspect('file'), invalid('ERR_INVALID_ARG_TYPE'));
  await assert.rejects(inspect('file', 1), invalid('ERR_INVALID_ARG_TYPE'));
  await assert.rejects(inspect('file', 'follow'), invalid('ERR_INVALID_ARG_VALUE'));
});
