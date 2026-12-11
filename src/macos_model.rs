/// BSD ownership and mode with the extended ACL reported by macOS.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct MacosInspection {
    pub uid: u32,
    pub gid: u32,
    /// The low permission and special bits of the file mode (`0o7777`).
    pub mode: u32,
    pub acl: MacosAcl,
}

/// The extended ACL state reported by macOS.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MacosAcl {
    /// The filesystem or object could not supply an extended ACL.
    Unavailable,
    /// The object has no extended ACL.
    Absent,
    /// A native extended ACL, which can contain zero entries.
    Present(MacosExtendedAcl),
}

/// The flags and ordered entries of a native extended ACL.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct MacosExtendedAcl {
    /// Raw flags for the entire ACL, including native inheritance controls.
    pub flags: u32,
    pub entries: Vec<MacosAce>,
}

/// An access control entry in a macOS extended ACL.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct MacosAce {
    /// The native principal UUID, including when there is no local mapping.
    pub principal: [u8; 16],
    pub kind: MacosAceKind,
    /// Native entry flags with the entry type bits removed.
    pub flags: u32,
    /// The native access mask.
    pub mask: u32,
}

/// The native type of a macOS extended ACL entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MacosAceKind {
    Allow,
    Deny,
    Other(u32),
}
