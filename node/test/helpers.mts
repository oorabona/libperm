import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const platforms = { win32: 'windows', linux: 'linux', darwin: 'macos' } as const;

export async function fixture(run: (root: string) => Promise<void>, parent = tmpdir()): Promise<void> {
  const root = mkdtempSync(join(parent, 'libperm-node-'));
  await withCleanup(() => run(root), () => rmSync(root, { recursive: true, force: true }), root);
}

export async function withCleanup(run: () => Promise<void>, cleanup: () => void, path: string): Promise<void> {
  try {
    await run();
  } catch (error) {
    try {
      cleanup();
    } catch (cleanupError) {
      throw new AggregateError([error, cleanupError], `Test and cleanup failed for ${path}`, { cause: error });
    }
    throw error;
  }
  cleanup();
}

export function withCode(code: string): (error: unknown) => true {
  return (error) => {
    assert.ok(error instanceof Error && 'code' in error);
    assert.equal(error.code, code);
    return true;
  };
}

export function ioError(kind: string, osError: number | null): (error: unknown) => true {
  return (error) => {
    withCode('ERR_LIBPERM_IO')(error);
    assert.ok(error instanceof Error && 'kind' in error && 'osError' in error);
    assert.equal(error.kind, kind);
    assert.equal(error.osError, osError);
    return true;
  };
}
