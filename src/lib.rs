//! Read-only inspection of native file and directory permissions.

use std::{ffi::OsString, io, path::Path};

#[cfg(windows)]
mod windows;

/// Inspect the native permission metadata of a file or directory.
///
/// The Windows backend reads the owner and discretionary access control list
/// (DACL) using the file security API. It does not read file contents or audit
/// policy, change permissions, or calculate effective access.
///
/// # Errors
///
/// Windows returns errors such as `NotFound` or `PermissionDenied` from the
/// operating system. On platforms without a backend, including Linux and
/// macOS, this returns `Unsupported` without accessing the path.
pub fn inspect(path: impl AsRef<Path>) -> io::Result<Inspection> {
    #[cfg(windows)]
    {
        windows::inspect(path.as_ref()).map(Inspection::Windows)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "permission inspection is unavailable on this platform",
        ))
    }
}

/// Permission metadata in the format of the operating system that supplied it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Inspection {
    Windows(WindowsInspection),
}

/// The owner and discretionary access rules returned by Windows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsInspection {
    pub owner: WindowsIdentity,
    pub dacl: WindowsDacl,
}

/// A Windows security identifier and its account name, if Windows could resolve it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsIdentity {
    /// The canonical string form of the SID, even when account lookup fails.
    pub sid: String,
    pub account: Option<WindowsAccount>,
}

/// Account names associated with a Windows SID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsAccount {
    pub name: OsString,
    pub domain: OsString,
}

/// The descriptor's DACL state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WindowsDacl {
    /// The descriptor has no DACL field.
    Absent,
    /// The descriptor has a DACL field with a null ACL.
    Null,
    /// Present ACL in its original order, including a possible empty list.
    Entries(Vec<WindowsAce>),
}

/// An access control entry (ACE) in a Windows DACL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsAce {
    /// Raw Windows ACE flags, including inheritance and propagation bits.
    pub flags: u8,
    pub kind: WindowsAceKind,
}

impl WindowsAce {
    /// Whether Windows marks this entry as inherited.
    pub fn is_inherited(&self) -> bool {
        self.flags & 0x10 != 0 // INHERITED_ACE
    }
}

/// The kind and contents of a Windows ACE.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum WindowsAceKind {
    /// A standard access-allowed ACE with its raw Windows access mask.
    Allow { mask: u32, trustee: WindowsIdentity },
    /// A standard access-denied ACE with its raw Windows access mask.
    Deny { mask: u32, trustee: WindowsIdentity },
    /// An ACE carried through as its native type and bytes after the ACE header.
    /// This includes callback and object-specific ACEs.
    Other { ace_type: u8, payload: Vec<u8> },
}
