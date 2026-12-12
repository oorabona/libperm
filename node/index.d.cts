import type { FilePermission, Inspection } from './native/libperm.js';

export type { FilePermission, Inspection };

/** Controls resolution of the final path component. */
export type LinkMode = 'followTarget' | 'inspectLink';

/** Inspect one object's native permissions without changing them. */
export function inspect(path: string, mode: LinkMode): Promise<Inspection>;

/** Project the target's Windows DACL into the legacy permission entries. */
export function getFilePermissions(path: string): FilePermission[];
