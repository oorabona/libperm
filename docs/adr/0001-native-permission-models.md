# Native permission models for Windows, Linux, and macOS

Status — Proposed

Date — 2026-12-11

## Context

Libperm is intended to inspect file and directory permissions on Windows,
Linux, and macOS through one read-only entry point. The first increment ships
the Windows backend. Linux and macOS currently return
`std::io::ErrorKind::Unsupported`.

- **Windows.** A security descriptor has an owner SID and a discretionary
  ACL. Preserve entry order, access masks, inheritance flags, and unmapped
  SIDs. Distinguish an absent, null, and empty DACL.
  [Microsoft Win32 reference, 2021](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-getsecuritydescriptordacl)
- **Linux.** POSIX ACLs describe access with user and group entries, a mask,
  and other permissions. A directory can also have a default ACL for new
  children. Preserve numeric identities and keep access and default ACLs
  distinct. [Linux acl(5), June 2026](https://man7.org/linux/man-pages/man5/acl.5.html)
- **macOS.** BSD ownership and mode coexist with extended ACLs that can have
  ordered allow and deny entries and inheritance. Preserve native trustee
  identifiers and flags alongside BSD metadata.
  [Apple archived Permissions Guide](https://developer.apple.com/library/archive/documentation/Security/Conceptual/AuthenticationAndAuthorizationGuide/Permissions/Permissions.html)

## Proposed decision

Keep the path entry point and error convention common. Return the native model
in a non-exhaustive `Inspection` enum. Add distinct Linux and macOS variants
when their backends ship. Keep account display names optional and store the
underlying identifier regardless of lookup success. Each backend reports
metadata. Effective access calculations and permission changes are outside the
API.

A single normalized grant list would lose the Linux mask and default ACL
semantics, or require Windows and macOS entries to be approximated. Three
separate public entry points would duplicate the platform dispatch that
library consumers need.

## Verification before adding a backend

- On Linux, exercise access and default ACLs, mask semantics, and unresolved
  identities with test-owned fixtures on a filesystem that supports POSIX ACLs.
- On macOS, exercise BSD mode and ownership, extended allow and deny entries,
  inheritance, and unresolved identities on native test-owned fixtures.
- On both platforms, test Unicode paths and missing files through `inspect`.
  Verify the native filesystem API and its behavior on filesystems without
  the target ACL model before selecting the backend.
