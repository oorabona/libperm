//! Read-only inspection of native file and directory permissions.
//!
//! Call [`inspect`] with a path and a [`LinkMode`] to get the recorded
//! owner and permissions in the filesystem's native model. A filesystem can
//! report an ACL as unavailable while still supplying ownership or mode bits.
//!
//! ```no_run
//! use libperm::{LinkMode, inspect};
//!
//! let permissions = inspect("example.txt", LinkMode::FollowTarget)?;
//! println!("{permissions:#?}");
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! [Node.js API](https://oorabona.github.io/libperm/) ·
//! [Test coverage](https://oorabona.github.io/libperm/coverage/)

use std::{ffi::OsString, io, path::Path};

#[cfg(target_os = "linux")]
mod linux;
mod linux_model;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", test))]
mod macos_acl;
mod macos_model;
#[cfg(windows)]
mod windows;

pub use linux_model::{
    LinuxAcl, LinuxAclState, LinuxInspection, LinuxNfsV4Ace, LinuxPosixAcl, LinuxPosixEntry,
    LinuxPosixQualifier,
};
pub use macos_model::{MacosAce, MacosAceKind, MacosAcl, MacosExtendedAcl, MacosInspection};

/// How to handle a symbolic link in the final component of the path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkMode {
    /// Inspect the target. A dangling link returns `NotFound`.
    FollowTarget,
    /// Inspect the link itself, even when its target is missing.
    InspectLink,
}

/// Inspect the native permission metadata of a file or directory.
///
/// The link mode applies to the final component. Earlier components use normal
/// platform path resolution.
///
/// The Windows backend reads the available owner and discretionary access
/// control list (DACL). A volume without persistent ACLs is reported using
/// [`WindowsDacl::Unavailable`]. On Linux, permission metadata includes
/// numeric ownership, mode and the POSIX or NFSv4 ACL exposed by the filesystem.
/// The Linux backend uses procfs at `/proc/self/fd` to read attributes of the
/// same object throughout the inspection. macOS reports BSD ownership and
/// mode alongside the native extended ACL.
///
/// Inspection does not read file contents or audit policy, change permissions,
/// or calculate effective access.
///
/// # Errors
///
/// Errors such as `NotFound` or `PermissionDenied` are returned by the
/// operating system. On platforms without a backend, this returns
/// `Unsupported` without accessing the path.
pub fn inspect(path: impl AsRef<Path>, link_mode: LinkMode) -> io::Result<Inspection> {
    #[cfg(windows)]
    {
        windows::inspect(path.as_ref(), link_mode).map(Inspection::Windows)
    }
    #[cfg(target_os = "linux")]
    {
        linux::inspect(path.as_ref(), link_mode).map(Inspection::Linux)
    }
    #[cfg(target_os = "macos")]
    {
        macos::inspect(path.as_ref(), link_mode).map(Inspection::Macos)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (path, link_mode);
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
    Linux(LinuxInspection),
    Macos(MacosInspection),
}

/// The owner and discretionary access rules returned by Windows.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct WindowsInspection {
    /// The owner identity reported by Windows, when available.
    pub owner: Option<WindowsIdentity>,
    pub dacl: WindowsDacl,
    /// Descriptor-level DACL flags. These are unavailable on volumes without persistent ACLs.
    pub dacl_flags: Option<WindowsDaclFlags>,
}

/// Windows descriptor-level flags for the DACL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct WindowsDaclFlags {
    /// The DACL is protected from inheritance (`SE_DACL_PROTECTED`).
    pub protected: bool,
    /// Windows marks the DACL as auto-inherited (`SE_DACL_AUTO_INHERITED`).
    pub auto_inherited: bool,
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
#[non_exhaustive]
pub enum WindowsDacl {
    /// The volume cannot supply a persistent Windows DACL.
    Unavailable,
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
