import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const platforms = { win32: 'windows', linux: 'linux', darwin: 'macos' } as const;

export async function fixture(run: (root: string) => Promise<void>): Promise<void> {
  const root = mkdtempSync(join(tmpdir(), 'libperm-node-'));
  try {
    await run(root);
  } catch (error) {
    try {
      rmSync(root, { recursive: true, force: true });
    } catch (cleanup) {
      throw new AggregateError([error, cleanup], `Test and cleanup failed for ${root}`, { cause: error });
    }
    throw error;
  }
  rmSync(root, { recursive: true, force: true });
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
