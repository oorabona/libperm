import type { Inspection } from './native/libperm.js';

export type {
  Inspection,
  LinuxAcl,
  LinuxNfsV4Ace,
  LinuxNfsV4State,
  LinuxPosixAcl,
  LinuxPosixEntry,
  LinuxPosixQualifier,
  LinuxPosixState,
  MacosAce,
  MacosAceKind,
  MacosAcl,
  MacosExtendedAcl,
  WindowsAccount,
  WindowsAce,
  WindowsAceKind,
  WindowsDacl,
  WindowsDaclFlags,
  WindowsIdentity,
} from './native/libperm.js';

/** Controls resolution of the final path component. */
export type LinkMode = 'followTarget' | 'inspectLink';

/**
 * Inspect one object's recorded native permissions without changing them.
 *
 * @param path - The filesystem path to inspect.
 * @param mode - How the final component is resolved if it is a link.
 * @returns The recorded metadata and ACL for the native platform.
 * @throws A TypeError for invalid arguments, or an I/O error with code ERR_LIBPERM_IO.
 */
export function inspect(path: string, mode: LinkMode): Promise<Inspection>;
