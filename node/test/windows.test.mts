import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, renameSync, rmdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { basename, join, relative, toNamespacedPath } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import libperm from '@oorabona/libperm';

import { fixture, ioError, withCleanup } from './helpers.mts';

const aclScript = fileURLToPath(new URL('./windows-acl.ps1', import.meta.url));
const identity = execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8' });
const sid = /S-1-[\d-]+/.exec(identity)?.[0];
assert.ok(sid);

function nativeAcl(root: string, path: string, operation: 'Set' | 'Read' | 'Snapshot', sddl?: string): string {
  return execFileSync('powershell.exe', [
    '-NoLogo', '-NoProfile', '-NonInteractive', '-File', aclScript,
    '-Root', root, '-Path', path, '-Operation', operation,
    ...(sddl === undefined ? [] : ['-Sddl', sddl]),
  ], { encoding: 'utf8' });
}

type ObservedAcl = {
  owner: string;
  ownerAccount: string | null;
  protected: boolean;
  autoInherited: boolean;
  entries: { flags: number; sid: string; account: string | null; payload: string }[];
};

function account(value: string | null): { domain: string; name: string } | null {
  if (value === null) return null;
  const separator = value.indexOf('\\');
  return separator === -1
    ? { domain: '', name: value }
    : { domain: value.slice(0, separator), name: value.slice(separator + 1) };
}

async function withDacl(
  root: string, path: string, sddl: string, run: () => Promise<void>,
): Promise<void> {
  mkdirSync(path);
  await withTemporaryDacl(root, path, sddl, run);
}

async function withTemporaryDacl(root: string, path: string, sddl: string, run: () => Promise<void>): Promise<void> {
  const snapshot = nativeAcl(root, path, 'Snapshot').trim();
  await withCleanup(async () => {
    nativeAcl(root, path, 'Set', sddl);
    await run();
  }, () => nativeAcl(root, path, 'Set', snapshot), path);
}

test('native order and flags, unsigned masks, and opaque bytes', () => fixture(async (root) => {
  const path = join(root, 'acl');
  const sddl = 'D:P(A;;0x117;;;WD)(XA;;FR;;;WD;(Member_of {SID(BA)}))(D;;0x81;;;BU)(A;OICIIO;GR;;;SY)';
  await withDacl(root, path, sddl, async () => {
    const observed = JSON.parse(nativeAcl(root, path, 'Read')) as ObservedAcl;
    assert.equal(observed.protected, true);
    assert.equal(observed.entries.length, 4);
    const value = await libperm.inspect(path, 'followTarget');
    assert.ok(value.platform === 'windows' && value.dacl.type === 'entries');
    assert.deepEqual(value.owner, { sid: observed.owner, account: account(observed.ownerAccount) });
    assert.deepEqual(value.daclFlags, { protected: observed.protected, autoInherited: observed.autoInherited });
    const entries = value.dacl.value;
    assert.deepEqual(entries.map(({ kind }) => kind.type), ['allow', 'other', 'deny', 'allow']);
    assert.deepEqual(entries.map(({ flags }) => flags), [0, 0, 0, 11]);

    const regular = entries.flatMap(({ kind }) => kind.type === 'other' ? [] : [kind]);
    assert.deepEqual(regular.map(({ trustee }) => trustee.sid), ['S-1-1-0', 'S-1-5-32-545', 'S-1-5-18']);
    assert.deepEqual(regular.map(({ mask }) => mask), [279, 129, 2147483648]);
    for (const { trustee } of regular) {
      const observedEntry = observed.entries.find((candidate) => candidate.sid === trustee.sid);
      assert.ok(observedEntry?.account);
      assert.deepEqual(trustee.account, account(observedEntry.account));
    }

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

  });
}));

test('inspect preserves empty and null DACLs', () => fixture(async (root) => {
  for (const [state, sddl] of [['entries', 'D:P'], ['null', 'D:NO_ACCESS_CONTROL']] as const) {
    const path = join(root, state);
    await withDacl(root, path, sddl, async () => {
      const value = await libperm.inspect(path, 'followTarget');
      assert.ok(value.platform === 'windows');
      assert.deepEqual(value.dacl, state === 'entries' ? { type: 'entries', value: [] } : { type: 'null' });
    });
  }
}));

const noAclRoot = process.env.LIBPERM_TEST_NO_ACL_ROOT;
if (noAclRoot) {
  test('FAT reports unavailable DACLs and no DACL flags', () => fixture(async (root) => {
    const file = join(root, 'fixture.txt');
    writeFileSync(file, 'fixture');
    const result = await libperm.inspect(file, 'followTarget');
    assert.equal(result.platform, 'windows');
    assert.deepEqual(result.dacl, { type: 'unavailable' });
    assert.equal(result.daclFlags, null);
  }, noAclRoot));
}

test('inspect keeps unresolved SIDs', () => fixture(async (root) => {
  const path = join(root, 'unresolved');
  const unresolved = 'S-1-5-21-999999999-999999999-999999999-4242424';
  await withDacl(root, path, `D:P(A;;0x81;;;${unresolved})`, async () => {
    const inspection = await libperm.inspect(path, 'followTarget');
    assert.ok(inspection.platform === 'windows' && inspection.dacl.type === 'entries');
    assert.deepEqual(inspection.dacl.value, [{
      flags: 0, kind: { type: 'allow', mask: 129, trustee: { sid: unresolved, account: null } },
    }]);
  });
}));

test('inspect rejects a live named pipe as a non-file object', { timeout: 5000 }, () => fixture(async (root) => {
  const pipe = `\\\\.\\pipe\\${basename(root)}`;
  const server = createServer((socket) => socket.end());
  server.listen(pipe);
  await once(server, 'listening');
  try {
    for (const mode of ['followTarget', 'inspectLink'] as const) {
      await assert.rejects(libperm.inspect(pipe, mode), ioError('InvalidInput', null));
    }
  } finally {
    await server[Symbol.asyncDispose]();
  }
}));

test('ordinary long paths select the same file as an explicit extended-length path', () => fixture(async (root) => {
  const directory = join(root, 'a'.repeat(145), 'b'.repeat(130));
  mkdirSync(directory, { recursive: true });
  const file = join(directory, 'réglages.txt');
  writeFileSync(file, 'fixture');
  const expected = await libperm.inspect(toNamespacedPath(file), 'followTarget');
  assert.ok(expected.platform === 'windows' && expected.dacl.type === 'entries');

  const path = relative(root, file);
  assert.ok(path.length > 260);
  const facade = new URL('../index.cjs', import.meta.url).href;
  const run = spawnSync(process.execPath, ['--input-type=module', '--eval', `
    const { default: api } = await import(process.argv[1]);
    const result = await api.inspect(process.argv[2], 'followTarget');
    process.stdout.write(JSON.stringify(result));
  `, facade, path], { cwd: root, encoding: 'utf8' });
  assert.ifError(run.error);
  assert.equal(run.status, 0, run.stderr);
  assert.equal(run.stdout, JSON.stringify(expected));
  assert.deepEqual(await libperm.inspect(file, 'followTarget'), expected);

  if (process.env.LIBPERM_WINDOWS_LOOPBACK_SHARE === '1') {
    assert.match(file, /^[a-z]:\\/i);
    // Use the runner's existing SMB share for the drive containing the fixture.
    const unc = `\\\\localhost\\${file[0]}$${file.slice(2)}`;
    const short = join(root, 'short.txt');
    const marker = 'S-1-5-21-999999999-999999999-999999999-4242424';
    // Apply and restore the fixture DACL at a path the PowerShell helper can open.
    renameSync(file, short);
    await withTemporaryDacl(root, short, `D:P(A;;0x81;;;${marker})(A;;FA;;;${sid})`, async () => {
      renameSync(short, file);
      await withCleanup(async () => {
        const remote = await libperm.inspect(toNamespacedPath(unc), 'followTarget');
        assert.ok(remote.platform === 'windows' && remote.dacl.type === 'entries');
        assert.ok(remote.dacl.value.some(({ kind }) =>
          kind.type === 'allow' && kind.mask === 129 && kind.trustee.sid === marker));
        assert.deepEqual(await libperm.inspect(unc, 'followTarget'), remote);
      }, () => renameSync(file, short), file);
    });
  }

  const target = join(root, 'target');
  const link = join(directory, 'junction');
  mkdirSync(target);
  symlinkSync(target, link, 'junction');
  await withCleanup(async () => {
    assert.deepEqual(await libperm.inspect(link, 'followTarget'), await libperm.inspect(target, 'followTarget'));
    rmdirSync(target);
    const junction = await libperm.inspect(link, 'inspectLink');
    assert.ok(junction.platform === 'windows' && junction.dacl.type === 'entries');
    await assert.rejects(libperm.inspect(link, 'followTarget'), (error) => {
      assert.ok(error instanceof Error && 'kind' in error);
      assert.equal(error.kind, 'NotFound');
      return true;
    });
  }, () => rmdirSync(link), link);
}));

test('link mode selects the junction or its target', () => fixture(async (root) => {
  const target = join(root, 'target');
  const link = join(root, 'link');
  const child = join(target, 'child');
  mkdirSync(target);
  mkdirSync(child);
  symlinkSync(target, link, 'junction');
  await withCleanup(async () => {
    const childSnapshot = nativeAcl(root, child, 'Snapshot').trim();
    await withCleanup(() => withTemporaryDacl(root, target, `D:P(A;;0x81;;;WD)(A;;FA;;;${sid})`, async () => {
      const targetAcl = await libperm.inspect(target, 'followTarget');
      const linkAcl = await libperm.inspect(link, 'inspectLink');
      assert.notDeepEqual(linkAcl, targetAcl);
      assert.deepEqual(await libperm.inspect(link, 'followTarget'), targetAcl);
      assert.deepEqual(
        await libperm.inspect(join(link, 'child'), 'inspectLink'),
        await libperm.inspect(child, 'followTarget'),
      );
      assert.ok(targetAcl.platform === 'windows' && targetAcl.dacl.type === 'entries');
      assert.ok(targetAcl.dacl.value.some(({ kind }) =>
        kind.type === 'allow' && kind.trustee.sid === 'S-1-1-0' && kind.mask === 129,
      ));
    }), () => nativeAcl(root, child, 'Set', childSnapshot), child);

    const before = await libperm.inspect(link, 'inspectLink');
    rmdirSync(child);
    rmdirSync(target);
    await assert.rejects(libperm.inspect(link, 'followTarget'), (error) => {
      assert.ok(error instanceof Error && 'osError' in error);
      assert.ok(error.osError === 2 || error.osError === 3);
      return ioError('NotFound', error.osError)(error);
    });
    assert.deepEqual(await libperm.inspect(link, 'inspectLink'), before);
  }, () => rmdirSync(link), link);
}));
