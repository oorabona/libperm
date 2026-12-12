use std::ffi::OsString;

use napi::bindgen_prelude::{Error, Result, Uint8Array, Utf16String};
use napi_derive::napi;

#[napi(
    discriminant = "platform",
    discriminant_case = "lowercase",
    use_nullable = true
)]
pub enum Inspection {
    Windows {
        owner: Option<WindowsIdentity>,
        dacl: WindowsDacl,
        dacl_flags: Option<WindowsDaclFlags>,
    },
    Linux {
        uid: u32,
        gid: u32,
        mode: u32,
        acl: LinuxAcl,
    },
    Macos {
        uid: u32,
        gid: u32,
        mode: u32,
        acl: MacosAcl,
    },
}

#[napi(object, use_nullable = true)]
pub struct WindowsIdentity {
    pub sid: String,
    pub account: Option<WindowsAccount>,
}

#[napi(object)]
pub struct WindowsAccount {
    pub name: Utf16String,
    pub domain: Utf16String,
}

#[napi(object)]
pub struct WindowsDaclFlags {
    pub protected: bool,
    pub auto_inherited: bool,
}

#[napi(discriminant = "type", discriminant_case = "camelCase")]
pub enum WindowsDacl {
    Unavailable,
    Absent,
    Null,
    Entries { value: Vec<WindowsAce> },
}

#[napi(object)]
pub struct WindowsAce {
    pub flags: u8,
    pub kind: WindowsAceKind,
}

#[napi(discriminant = "type", discriminant_case = "camelCase")]
pub enum WindowsAceKind {
    Allow { mask: u32, trustee: WindowsIdentity },
    Deny { mask: u32, trustee: WindowsIdentity },
    Other { ace_type: u8, payload: Uint8Array },
}

#[napi(discriminant = "type", discriminant_case = "camelCase")]
pub enum LinuxAcl {
    Unavailable,
    Posix { value: LinuxPosixAcl },
    NfsV4 { value: LinuxNfsV4State },
}

#[napi(object, use_nullable = true)]
pub struct LinuxPosixAcl {
    pub access: LinuxPosixState,
    pub default: Option<LinuxPosixState>,
}

#[napi(discriminant = "type", discriminant_case = "camelCase")]
pub enum LinuxPosixState {
    Unavailable,
    Absent,
    Present { value: Vec<LinuxPosixEntry> },
}

#[napi(object)]
pub struct LinuxPosixEntry {
    pub qualifier: LinuxPosixQualifier,
    pub permissions: u16,
}

#[napi(discriminant = "type", discriminant_case = "camelCase")]
pub enum LinuxPosixQualifier {
    Owner,
    User { value: u32 },
    OwningGroup,
    Group { value: u32 },
    Mask,
    Other,
}

#[napi(discriminant = "type", discriminant_case = "camelCase")]
pub enum LinuxNfsV4State {
    Unavailable,
    Absent,
    Present { value: Vec<LinuxNfsV4Ace> },
}

#[napi(object)]
pub struct LinuxNfsV4Ace {
    pub ace_type: u32,
    pub flags: u32,
    pub mask: u32,
    pub principal: Uint8Array,
}

#[napi(discriminant = "type", discriminant_case = "camelCase")]
pub enum MacosAcl {
    Unavailable,
    Absent,
    Present { value: MacosExtendedAcl },
}

#[napi(object)]
pub struct MacosExtendedAcl {
    pub flags: u32,
    pub entries: Vec<MacosAce>,
}

#[napi(object)]
pub struct MacosAce {
    pub principal: Uint8Array,
    pub kind: MacosAceKind,
    pub flags: u32,
    pub mask: u32,
}

#[napi(discriminant = "type", discriminant_case = "camelCase")]
pub enum MacosAceKind {
    Allow,
    Deny,
    Other { value: u32 },
}

impl TryFrom<libperm::Inspection> for Inspection {
    type Error = Error;

    fn try_from(value: libperm::Inspection) -> Result<Self> {
        Ok(match value {
            libperm::Inspection::Windows(value) => Self::Windows {
                owner: value.owner.map(WindowsIdentity::from),
                dacl: WindowsDacl::try_from(value.dacl)?,
                dacl_flags: value.dacl_flags.map(|flags| WindowsDaclFlags {
                    protected: flags.protected,
                    auto_inherited: flags.auto_inherited,
                }),
            },
            libperm::Inspection::Linux(value) => Self::Linux {
                uid: value.uid,
                gid: value.gid,
                mode: value.mode,
                acl: LinuxAcl::try_from(value.acl)?,
            },
            libperm::Inspection::Macos(value) => Self::Macos {
                uid: value.uid,
                gid: value.gid,
                mode: value.mode,
                acl: MacosAcl::try_from(value.acl)?,
            },
            _ => return Err(unknown_model()),
        })
    }
}

impl From<libperm::WindowsIdentity> for WindowsIdentity {
    fn from(identity: libperm::WindowsIdentity) -> Self {
        Self {
            sid: identity.sid,
            account: identity.account.map(|account| WindowsAccount {
                name: account_string(account.name),
                domain: account_string(account.domain),
            }),
        }
    }
}

#[cfg(windows)]
pub(super) fn account_string(value: OsString) -> Utf16String {
    use std::os::windows::ffi::OsStrExt;

    Utf16String::from(value.encode_wide().collect::<Vec<_>>())
}

#[cfg(not(windows))]
pub(super) fn account_string(value: OsString) -> Utf16String {
    // The Rust backend returns Windows identities only on Windows.
    Utf16String::from(value.to_string_lossy().encode_utf16().collect::<Vec<_>>())
}

impl TryFrom<libperm::WindowsDacl> for WindowsDacl {
    type Error = Error;

    fn try_from(dacl: libperm::WindowsDacl) -> Result<Self> {
        use libperm::WindowsDacl as Dacl;
        Ok(match dacl {
            Dacl::Unavailable => Self::Unavailable,
            Dacl::Absent => Self::Absent,
            Dacl::Null => Self::Null,
            Dacl::Entries(entries) => Self::Entries {
                value: entries
                    .into_iter()
                    .map(|entry| {
                        Ok(WindowsAce {
                            flags: entry.flags,
                            kind: WindowsAceKind::try_from(entry.kind)?,
                        })
                    })
                    .collect::<Result<_>>()?,
            },
            _ => return Err(unknown_model()),
        })
    }
}

impl TryFrom<libperm::WindowsAceKind> for WindowsAceKind {
    type Error = Error;

    fn try_from(kind: libperm::WindowsAceKind) -> Result<Self> {
        use libperm::WindowsAceKind as Kind;
        Ok(match kind {
            Kind::Allow { mask, trustee } => Self::Allow {
                mask,
                trustee: trustee.into(),
            },
            Kind::Deny { mask, trustee } => Self::Deny {
                mask,
                trustee: trustee.into(),
            },
            Kind::Other { ace_type, payload } => Self::Other {
                ace_type,
                payload: Uint8Array::from(payload),
            },
            _ => return Err(unknown_model()),
        })
    }
}

impl TryFrom<libperm::LinuxAcl> for LinuxAcl {
    type Error = Error;

    fn try_from(acl: libperm::LinuxAcl) -> Result<Self> {
        use libperm::LinuxAcl as Acl;
        Ok(match acl {
            Acl::Unavailable => Self::Unavailable,
            Acl::Posix(acl) => Self::Posix {
                value: LinuxPosixAcl {
                    access: acl.access.into(),
                    default: acl.default.map(LinuxPosixState::from),
                },
            },
            Acl::NfsV4(acl) => Self::NfsV4 { value: acl.into() },
            _ => return Err(unknown_model()),
        })
    }
}

impl From<libperm::LinuxAclState<Vec<libperm::LinuxPosixEntry>>> for LinuxPosixState {
    fn from(acl: libperm::LinuxAclState<Vec<libperm::LinuxPosixEntry>>) -> Self {
        use libperm::LinuxAclState as State;
        match acl {
            State::Unavailable => Self::Unavailable,
            State::Absent => Self::Absent,
            State::Present(entries) => Self::Present {
                value: entries
                    .into_iter()
                    .map(|entry| LinuxPosixEntry {
                        qualifier: entry.qualifier.into(),
                        permissions: entry.permissions,
                    })
                    .collect(),
            },
        }
    }
}

impl From<libperm::LinuxPosixQualifier> for LinuxPosixQualifier {
    fn from(qualifier: libperm::LinuxPosixQualifier) -> Self {
        use libperm::LinuxPosixQualifier as Qualifier;
        match qualifier {
            Qualifier::Owner => Self::Owner,
            Qualifier::User(value) => Self::User { value },
            Qualifier::OwningGroup => Self::OwningGroup,
            Qualifier::Group(value) => Self::Group { value },
            Qualifier::Mask => Self::Mask,
            Qualifier::Other => Self::Other,
        }
    }
}

impl From<libperm::LinuxAclState<Vec<libperm::LinuxNfsV4Ace>>> for LinuxNfsV4State {
    fn from(acl: libperm::LinuxAclState<Vec<libperm::LinuxNfsV4Ace>>) -> Self {
        use libperm::LinuxAclState as State;
        match acl {
            State::Unavailable => Self::Unavailable,
            State::Absent => Self::Absent,
            State::Present(entries) => Self::Present {
                value: entries
                    .into_iter()
                    .map(|entry| LinuxNfsV4Ace {
                        ace_type: entry.ace_type,
                        flags: entry.flags,
                        mask: entry.mask,
                        principal: Uint8Array::from(entry.principal),
                    })
                    .collect(),
            },
        }
    }
}

impl TryFrom<libperm::MacosAcl> for MacosAcl {
    type Error = Error;

    fn try_from(acl: libperm::MacosAcl) -> Result<Self> {
        use libperm::MacosAcl as Acl;
        Ok(match acl {
            Acl::Unavailable => Self::Unavailable,
            Acl::Absent => Self::Absent,
            Acl::Present(acl) => Self::Present {
                value: MacosExtendedAcl {
                    flags: acl.flags,
                    entries: acl
                        .entries
                        .into_iter()
                        .map(|entry| {
                            Ok(MacosAce {
                                principal: Uint8Array::from(entry.principal.to_vec()),
                                kind: MacosAceKind::try_from(entry.kind)?,
                                flags: entry.flags,
                                mask: entry.mask,
                            })
                        })
                        .collect::<Result<_>>()?,
                },
            },
            _ => return Err(unknown_model()),
        })
    }
}

impl TryFrom<libperm::MacosAceKind> for MacosAceKind {
    type Error = Error;

    fn try_from(kind: libperm::MacosAceKind) -> Result<Self> {
        use libperm::MacosAceKind as Kind;
        Ok(match kind {
            Kind::Allow => Self::Allow,
            Kind::Deny => Self::Deny,
            Kind::Other(value) => Self::Other { value },
            _ => return Err(unknown_model()),
        })
    }
}

fn unknown_model() -> Error {
    Error::from_reason("Unsupported native permission model variant")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfs_discriminant_keeps_a_present_but_empty_acl() {
        let value = libperm::LinuxAcl::NfsV4(libperm::LinuxAclState::Present(Vec::new()));
        assert!(matches!(
            LinuxAcl::try_from(value).unwrap(),
            LinuxAcl::NfsV4 { value: LinuxNfsV4State::Present { value } } if value.is_empty()
        ));
    }
}
