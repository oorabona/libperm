import type { Inspection } from './native/libperm.js';

export type { Inspection };

/** Controls resolution of the final path component. */
export type LinkMode = 'followTarget' | 'inspectLink';

/** Inspect one object's native permissions without changing them. */
export function inspect(path: string, mode: LinkMode): Promise<Inspection>;
