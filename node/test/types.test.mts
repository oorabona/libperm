import type { Inspection } from '@oorabona/libperm';
import type libperm from '@oorabona/libperm';
// @ts-expect-error The alpha binding no longer exposes the compatibility projection.
export type { FilePermission } from '@oorabona/libperm';
export type {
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
} from '@oorabona/libperm';

// Compile-time assertions on the same declarations imported by the example.
type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Assert<T extends true> = T;
type Linux = Extract<Inspection, { platform: 'linux' }>;
type Nfs = Extract<Linux['acl'], { type: 'nfsV4' }>['value'];
type NfsAce = Extract<Nfs, { type: 'present' }>['value'][number];

export type ResultIsTyped = Assert<Equal<ReturnType<typeof libperm.inspect>, Promise<Inspection>>>;
export type ResultIsNotAny = Assert<Equal<0 extends (1 & Awaited<ReturnType<typeof libperm.inspect>>) ? true : false, false>>;
export type SoleRuntimeExport = Assert<Equal<keyof typeof libperm, 'inspect'>>;
export type NfsPrincipalIsBytes = Assert<Equal<NfsAce['principal'], Uint8Array>>;
