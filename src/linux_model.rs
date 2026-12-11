/// Numeric ownership, permission mode bits and the native ACL reported by Linux.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LinuxInspection {
    pub uid: u32,
    pub gid: u32,
    /// The low permission and special bits of the file mode (`0o7777`).
    pub mode: u32,
    pub acl: LinuxAcl,
}

/// The ACL model available for an object on Linux.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum LinuxAcl {
    /// The filesystem or object could not supply either supported ACL model.
    Unavailable,
    Posix(LinuxPosixAcl),
    /// The ACL exposed by the NFSv4 client, preserving the server's entry order.
    NfsV4(LinuxAclState<Vec<LinuxNfsV4Ace>>),
}

/// The native result of reading an ACL attribute.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LinuxAclState<T> {
    Unavailable,
    Absent,
    Present(T),
}

/// Stored POSIX ACLs, independent of any ACL implied by the file mode.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LinuxPosixAcl {
    pub access: LinuxAclState<Vec<LinuxPosixEntry>>,
    /// Only directories can have a default ACL.
    pub default: Option<LinuxAclState<Vec<LinuxPosixEntry>>>,
}

/// One POSIX ACL entry and its unmasked read, write and execute bits.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LinuxPosixEntry {
    pub qualifier: LinuxPosixQualifier,
    /// Read is `0o4`, write is `0o2` and execute or search is `0o1`.
    pub permissions: u16,
}

/// A POSIX ACL tag with a numeric identifier for named users or groups.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinuxPosixQualifier {
    Owner,
    User(u32),
    OwningGroup,
    Group(u32),
    Mask,
    Other,
}

/// One entry from the NFSv4 ACL exposed to a Linux client.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LinuxNfsV4Ace {
    /// Native ACE type, including allow, deny, audit and alarm.
    pub ace_type: u32,
    pub flags: u32,
    pub mask: u32,
    /// Original identifier bytes, including names with no local account mapping.
    pub principal: Vec<u8>,
}
