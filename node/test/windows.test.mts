import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmdirSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import libperm from '@oorabona/libperm';

import { fixture, ioError, withCode } from './helpers.mts';

const aclScript = fileURLToPath(new URL('./windows-acl.ps1', import.meta.url));
const identity = execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8' });
const sid = /S-1-[\d-]+/.exec(identity)?.[0];
assert.ok(sid);

function nativeAcl(root: string, path: string, operation: 'Set' | 'Read' | 'Restore', sddl?: string): string {
  return execFileSync('powershell.exe', [
    '-NoLogo', '-NoProfile', '-NonInteractive', '-File', aclScript,
    '-Root', root, '-Path', path, '-Operation', operation,
    ...(sddl === undefined ? [] : ['-Sddl', sddl]),
  ], { encoding: 'utf8' });
}

type ObservedAcl = {
  owner: string;
  protected: boolean;
  entries: { flags: number; sid: string; account: string | null; payload: string }[];
};

async function withDacl(
  root: string, path: string, sddl: string, run: () => Promise<void>,
): Promise<void> {
  mkdirSync(path);
  try {
    nativeAcl(root, path, 'Set', sddl);
    await run();
  } finally {
    nativeAcl(root, path, 'Restore');
  }
}

test('native order and flags, unsigned masks, opaque bytes, and legacy groups', () => fixture(async (root) => {
  const path = join(root, 'acl');
  const sddl = 'D:P(A;;0x117;;;WD)(XA;;FR;;;WD;(Member_of {SID(BA)}))(D;;0x81;;;BU)(A;OICIIO;GR;;;SY)';
  await withDacl(root, path, sddl, async () => {
    const observed = JSON.parse(nativeAcl(root, path, 'Read')) as ObservedAcl;
    assert.equal(observed.protected, true);
    assert.equal(observed.entries.length, 4);
    const value = await libperm.inspect(path, 'followTarget');
    assert.ok(value.platform === 'windows' && value.dacl.type === 'entries');
    assert.equal(value.owner?.sid, observed.owner);
    assert.deepEqual(value.daclFlags, { protected: true, autoInherited: false });
    const entries = value.dacl.value;
    assert.deepEqual(entries.map(({ kind }) => kind.type), ['allow', 'other', 'deny', 'allow']);
    assert.deepEqual(entries.map(({ flags }) => flags), [0, 0, 0, 11]);

    const regular = entries.flatMap(({ kind }) => kind.type === 'other' ? [] : [kind]);
    assert.deepEqual(regular.map(({ trustee }) => trustee.sid), ['S-1-1-0', 'S-1-5-32-545', 'S-1-5-18']);
    assert.deepEqual(regular.map(({ mask }) => mask), [279, 129, 2147483648]);

    const opaque = entries[1]?.kind;
    assert.ok(opaque?.type === 'other');
    assert.equal(opaque.aceType, 9);
    const raw = observed.entries[1];
    assert.ok(raw);
    assert.deepEqual(opaque.payload, Uint8Array.from(Buffer.from(raw.payload, 'base64')));
    opaque.payload.fill(0);
    const repeated = await libperm.inspect(path, 'followTarget');
    assert.ok(repeated.platform === 'windows' && repeated.dacl.type === 'entries');
    const again = repeated.dacl.value[1]?.kind;
    assert.ok(again?.type === 'other');
    assert.deepEqual(again.payload, Uint8Array.from(Buffer.from(raw.payload, 'base64')));

    const legacy = libperm.getFilePermissions(path);
    assert.deepEqual(legacy.map((entry) => [entry.sid, entry.access_type, entry.permissions]), [
      ['S-1-5-18', 'allow', 0], ['S-1-5-32-545', 'deny', 161], ['S-1-1-0', 'allow', 22],
    ]);
    for (const entry of legacy) {
      assert.deepEqual(Object.keys(entry).sort(), ['access_type', 'domain', 'name', 'permissions', 'sid']);
      const observedEntry = observed.entries.find((candidate) => candidate.sid === entry.sid);
      assert.ok(observedEntry?.account);
      assert.equal(entry.domain ? `${entry.domain}\\${entry.name}` : entry.name, observedEntry.account);
    }
  });
}));

test('legacy refuses unusable DACLs and inspect preserves the native states', () => fixture(async (root) => {
  for (const [state, sddl] of [['entries', 'D:P'], ['null', 'D:NO_ACCESS_CONTROL']] as const) {
    const path = join(root, state);
    await withDacl(root, path, sddl, async () => {
      const value = await libperm.inspect(path, 'followTarget');
      assert.ok(value.platform === 'windows');
      assert.deepEqual(value.dacl, state === 'entries' ? { type: 'entries', value: [] } : { type: 'null' });
      assert.throws(() => libperm.getFilePermissions(path), (error) => {
        withCode('ERR_LIBPERM_NO_DACL_ENTRIES')(error);
        assert.ok(error instanceof Error && 'dacl' in error);
        assert.equal(error.dacl, state);
        return true;
      });
    });
  }
}));

test('legacy follows the target', () => fixture(async (root) => {
  const target = join(root, 'target');
  const link = join(root, 'link');
  const child = join(target, 'child');
  mkdirSync(target);
  mkdirSync(child);
  symlinkSync(target, link, 'junction');
  try {
    try {
      nativeAcl(root, target, 'Set', `D:P(A;;0x81;;;WD)(A;;FA;;;${sid})`);
      const targetAcl = await libperm.inspect(target, 'followTarget');
      const linkAcl = await libperm.inspect(link, 'inspectLink');
      assert.notDeepEqual(linkAcl, targetAcl);
      assert.deepEqual(await libperm.inspect(link, 'followTarget'), targetAcl);
      assert.deepEqual(
        await libperm.inspect(join(link, 'child'), 'inspectLink'),
        await libperm.inspect(child, 'followTarget'),
      );
      const expected = libperm.getFilePermissions(target);
      assert.ok(expected.some((entry) => entry.sid === 'S-1-1-0' && entry.permissions === 129));
      assert.deepEqual(libperm.getFilePermissions(link), expected);
    } finally {
      try {
        nativeAcl(root, child, 'Restore');
      } finally {
        nativeAcl(root, target, 'Restore');
      }
    }

    rmdirSync(child);
    rmdirSync(target);
    assert.throws(() => libperm.getFilePermissions(link), ioError('NotFound', 2));
    await assert.rejects(libperm.inspect(link, 'followTarget'), ioError('NotFound', 2));
    assert.equal((await libperm.inspect(link, 'inspectLink')).platform, 'windows');
  } finally {
    rmdirSync(link);
  }
}));
