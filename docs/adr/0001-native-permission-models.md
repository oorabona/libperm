# Native permission models for Windows, Linux, and macOS

Status — Accepted

Date — 2026-12-11

## Context

Libperm is intended to inspect file and directory permissions on Windows,
Linux, and macOS through one read-only entry point. The first increment
implements Windows. Linux and macOS currently return
`std::io::ErrorKind::Unsupported`.

## Observed behavior

- On Windows, `inspect` returned the link's own DACL for links to a file
  and a directory. It also succeeded on a dangling link. The probe placed an
  explicit ACE on each target and verified both direct inspections returned
  it. Inspections through the links returned no copy of that ACE.
- On Debian WSL with libacl 2.3.1, the native filesystem returned `ENODATA`
  for the POSIX access ACL attribute on a mode-only file, and libacl returned
  three entries derived from mode. The same probe on the mounted Windows
  filesystem returned `ENOTSUP` from both queries.
  [Linux acl_get_file(3), June 2026](https://man7.org/linux/man-pages/man3/acl_get_file.3.html)

## Decision

Provide one `inspect` entry point returning `io::Result<Inspection>`.
The caller selects one of two explicit modes for the final path component.

- **Follow target.** Resolve the final symbolic link and inspect its target.
  A dangling link returns `NotFound`.
- **Inspect link.** Inspect the final link object itself, including when its
  target is missing. Return the link metadata the platform can provide.

Both modes use normal platform resolution for earlier path components.
Align the one-argument Windows prototype with this contract before publishing
the public API.

Return a platform variant in the non-exhaustive `Inspection` enum. Within
that variant, preserve the native ACL model, including the distinction
between POSIX and NFSv4 on Linux. Keep public model types available on every
build target. Design new public types for extension before their first
versioned release and review the existing Windows types against the same
requirement.

An inspection reports discretionary permission metadata for one object. If a
backend makes several queries, they must refer to the same filesystem object
even if the path is replaced during inspection. Metadata read by separate
queries can reflect concurrent changes to that object. Keep stable native
identifiers whenever name resolution is unavailable.

When the filesystem or object cannot supply the platform's ACL model,
return the available metadata with an explicit ACL-unavailable state. Keep
that state distinct from a missing ACL on an object that supports it and
from a present ACL with zero entries. Report missing objects and denied
queries as errors, including when ownership or mode is readable but the ACL
query is denied. A platform without a backend returns
`io::ErrorKind::Unsupported`.

Permission changes, effective access, mandatory access controls, and file
attribute flags are outside the API. A normalized grant list would lose the
Linux mask and default ACL semantics, or require approximating Windows and
macOS entries. Separate entry points would duplicate platform dispatch for
consumers.

## Native models

- **Windows.** Report the owner SID and the DACL with its original entry
  order, access masks, ACE inheritance flags, and unmapped SIDs. Preserve
  absent, null, and empty DACLs as distinct states. Keep callback and
  object-specific ACEs in their native binary form. Add DACL protection and
  auto-inheritance flags to the existing per-entry inheritance flags before
  publishing the API. The primary group SID is outside this scope because
  Windows keeps it for POSIX compatibility.
  [Microsoft Win32 control flags](https://learn.microsoft.com/en-us/windows/win32/secauthz/security-descriptor-control)
  [Microsoft Windows authorization protocol](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-azod/ec52bde3-9c86-4484-9080-e72148a2d53b)
- **Linux POSIX ACLs.** Keep numeric ownership and mode, native entry tags
  and numeric UID or GID qualifiers, and the ACL mask. Report access and
  directory default ACLs separately. Preserve whether an ACL is stored when
  the filesystem can report that information. An ACL synthesized from mode
  by a system library cannot establish that the object has a stored ACL.
  For a symbolic link itself, report POSIX ACL unavailability.
  [Linux acl(5), June 2026](https://man7.org/linux/man-pages/man5/acl.5.html)
  [Linux acl_get_file(3), June 2026](https://man7.org/linux/man-pages/man3/acl_get_file.3.html)
- **Linux NFSv4 ACLs.** The first Linux backend covers NFSv4 as well as POSIX.
  Report the NFSv4 ACL exposed by the server through the Linux client.
  Preserve ACE order, types, masks, flags, and principal identifiers,
  including special principals such as `OWNER@`. The result describes the
  ACL visible to the client. A server may derive it from its local policy.
  Preserve ACL-level flags if the native API exposes them. Retain any audit
  or alarm entries already in the returned ACL.
  [NFSv4.1 protocol, RFC 8881 §6.2, 2020](https://www.rfc-editor.org/rfc/rfc8881.html#section-6.2)
- **macOS extended ACLs.** Keep BSD ownership and mode alongside the
  ordered allow and deny entries, UUID qualifiers, and native permissions
  and inheritance flags. Preserve ACL-level flags if the native API exposes
  them.
  [Apple archived File System Programming Guide](https://developer.apple.com/library/archive/documentation/FileManagement/Conceptual/FileSystemProgrammingGuide/FileSystemDetails/FileSystemDetails.html)

## Verification before adding a backend

- On Linux, exercise access and default ACLs, mask semantics, unresolved
  identities, and non-UTF-8 paths on a filesystem that supports POSIX ACLs.
- On a Linux client with a test-owned NFSv4 export, compare the inspected
  ACEs with the server-exposed ACL, including order, masks, inheritance,
  special principals, and unresolved identities. Verify model selection
  where the native APIs expose overlapping ACL information.
- On Windows, verify DACL protection independently of whether entries happen
  to be inherited.
- On macOS, exercise BSD mode and ownership, extended allow and deny
  entries, inheritance, unresolved UUIDs, and native Unicode path handling.
- Use test-owned files and the public entry point. Cover both link modes
  with links to a file, links to a directory, and dangling links. Exercise
  missing paths, denied reads, and filesystems with and without the
  selected ACL model. Verify that path replacement between queries cannot
  combine metadata from two objects.
