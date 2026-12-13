import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, lstatSync, mkdirSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import libperm from '@oorabona/libperm';

import { fixture, ioError } from './helpers.mts';

test('owner and mode match the inspected Unix file', () => fixture(async (root) => {
  const file = join(root, '  file.txt ');
  writeFileSync(file, 'fixture');
  chmodSync(file, 0o640);
  const actual = await libperm.inspect(file, 'followTarget');
  assert.ok(actual.platform === 'linux' || actual.platform === 'macos');
  const expected = statSync(file);
  assert.deepEqual([actual.uid, actual.gid, actual.mode], [expected.uid, expected.gid, 0o640]);
}));

test('link mode selects the final object and handles a missing target', () => fixture(async (root) => {
  const file = join(root, 'target');
  const link = join(root, 'link');
  const dangling = join(root, 'dangling');
  writeFileSync(file, 'fixture');
  chmodSync(file, 0o640);
  symlinkSync('target', link);
  symlinkSync('missing', dangling);

  const followed = await libperm.inspect(link, 'followTarget');
  const linkOnly = await libperm.inspect(link, 'inspectLink');
  const danglingOnly = await libperm.inspect(dangling, 'inspectLink');
  assert.ok(followed.platform !== 'windows');
  assert.ok(linkOnly.platform !== 'windows');
  assert.ok(danglingOnly.platform !== 'windows');
  assert.notEqual(statSync(file).mode & 0o7777, lstatSync(link).mode & 0o7777);
  assert.equal(followed.mode, statSync(file).mode & 0o7777);
  assert.equal(linkOnly.mode, lstatSync(link).mode & 0o7777);
  assert.equal(danglingOnly.mode, lstatSync(dangling).mode & 0o7777);
  await assert.rejects(libperm.inspect(dangling, 'followTarget'), ioError('NotFound', 2));
  if (linkOnly.platform === 'linux') assert.deepEqual(linkOnly.acl, { type: 'unavailable' });
}));

test('an earlier link and parent segment are resolved by the native backend', () => fixture(async (root) => {
  const directory = join(root, 'directory');
  const inner = join(directory, 'inner');
  const link = join(root, 'directory-link');
  mkdirSync(inner, { recursive: true });
  writeFileSync(join(directory, 'child'), 'fixture');
  symlinkSync(inner, link);
  assert.deepEqual(
    await libperm.inspect(`${link}/../child`, 'inspectLink'),
    await libperm.inspect(join(directory, 'child'), 'followTarget'),
  );
}));

test('rejects a FIFO without waiting for a writer or reporting a raw OS code', () => fixture(async (root) => {
  const fifo = join(root, 'fifo');
  execFileSync('mkfifo', [fifo]);
  await assert.rejects(libperm.inspect(fifo, 'followTarget'), ioError('InvalidInput', null));
}));

if (process.platform === 'linux') {
  test('posix named qualifier and default ACL state', () => fixture(async (root) => {
    const file = join(root, 'file');
    const directory = join(root, 'directory');
    writeFileSync(file, 'fixture');
    mkdirSync(directory);
    execFileSync('setfacl', ['-b', file, directory]);
    execFileSync('setfacl', ['-k', directory]);
    const plain = await libperm.inspect(file, 'followTarget');
    assert.ok(plain.platform === 'linux' && plain.acl.type === 'posix');
    assert.deepEqual(plain.acl.value, { access: { type: 'absent' }, default: null });

    execFileSync('setfacl', ['-m', 'u:1234567:r,g:2345678:w', file]);
    const named = await libperm.inspect(file, 'followTarget');
    assert.ok(named.platform === 'linux' && named.acl.type === 'posix');
    assert.ok(named.acl.value.access.type === 'present');
    assert.ok(named.acl.value.access.value.some((entry) =>
      entry.qualifier.type === 'user' && entry.qualifier.value === 1234567 && entry.permissions === 4));
    assert.ok(named.acl.value.access.value.some((entry) =>
      entry.qualifier.type === 'group' && entry.qualifier.value === 2345678 && entry.permissions === 2));
    assert.equal(named.acl.value.default, null);

    const parent = await libperm.inspect(directory, 'followTarget');
    assert.ok(parent.platform === 'linux' && parent.acl.type === 'posix');
    assert.deepEqual(parent.acl.value.default, { type: 'absent' });
    execFileSync('setfacl', ['-d', '-m', 'u:1234567:r', directory]);
    const withDefault = await libperm.inspect(directory, 'followTarget');
    assert.ok(withDefault.platform === 'linux' && withDefault.acl.type === 'posix');
    assert.ok(withDefault.acl.value.default?.type === 'present');
    assert.ok(withDefault.acl.value.default.value.some((entry) =>
      entry.qualifier.type === 'user' && entry.qualifier.value === 1234567 && entry.permissions === 4));
  }));

  const nfsRoot = process.env.LIBPERM_NFS_TEST_ROOT;
  if (nfsRoot) {
    test('NFSv4 preserves the numeric principal bytes and native directory ACE fields', async () => {
      const current = await libperm.inspect(join(nfsRoot, 'directory'), 'followTarget');
      assert.ok(current.platform === 'linux' && current.acl.type === 'nfsV4');
      assert.ok(current.acl.value.type === 'present');
      assert.deepEqual(current.acl.value.value[4], {
        aceType: 0,
        flags: 0x0b,
        mask: 0x1200a1,
        principal: Uint8Array.from(Buffer.from('1234567')),
      });
    });
  }
} else {
  test('macos order, masks and native UUID', () => fixture(async (root) => {
    const file = join(root, 'file');
    writeFileSync(file, 'fixture');
    execFileSync('/bin/chmod', ['-N', file]);
    const absent = await libperm.inspect(file, 'followTarget');
    assert.ok(absent.platform === 'macos');
    assert.deepEqual(absent.acl, { type: 'absent' });

    execFileSync('/bin/chmod', ['+a#', '0', 'group:everyone allow read', file]);
    execFileSync('/bin/chmod', ['+a#', '1', 'group:everyone deny write', file]);
    const current = await libperm.inspect(file, 'followTarget');
    assert.ok(current.platform === 'macos' && current.acl.type === 'present');
    const entries = current.acl.value.entries;
    assert.deepEqual(entries.map(({ kind, mask }) => [kind.type, mask]), [['allow', 2], ['deny', 4]]);
    const uuid = Uint8Array.from(Buffer.from('abcdefabcdefabcdefabcdef0000000c', 'hex'));
    for (const entry of entries) assert.deepEqual(entry.principal, uuid);
  }));

  const noAclRoot = process.env.LIBPERM_MACOS_NO_ACL_ROOT;
  if (noAclRoot) {
    test('exFAT reports unavailable ACLs and retains BSD metadata', () => fixture(async (root) => {
      const file = join(root, 'file');
      writeFileSync(file, 'fixture');
      const actual = await libperm.inspect(file, 'followTarget');
      assert.ok(actual.platform === 'macos');
      assert.deepEqual(actual.acl, { type: 'unavailable' });
      const { uid, gid, mode } = statSync(file);
      assert.deepEqual([actual.uid, actual.gid, actual.mode], [uid, gid, mode & 0o7777]);
    }, noAclRoot));
  }
}
