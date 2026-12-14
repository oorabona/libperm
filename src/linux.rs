use std::{
    fs::{File, FileType},
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

use file_acl::Qualifier;
use rustix::fs::{Mode, OFlags, open};

use crate::{
    LinkMode, LinuxAcl, LinuxAclState, LinuxInspection, LinuxNfsV4Ace, LinuxPosixAcl,
    LinuxPosixEntry, LinuxPosixQualifier,
};

const NFS4_ACL: &str = "system.nfs4_acl";
const POSIX_ACCESS: &str = "system.posix_acl_access";
const POSIX_DEFAULT: &str = "system.posix_acl_default";

pub(super) fn inspect(path: &Path, link_mode: LinkMode) -> io::Result<LinuxInspection> {
    let mut flags = OFlags::PATH | OFlags::CLOEXEC;
    if link_mode == LinkMode::InspectLink {
        flags |= OFlags::NOFOLLOW;
    }
    let file = File::from(open(path, flags, Mode::empty())?);
    inspect_open_object(&file)
}

fn inspect_open_object(file: &File) -> io::Result<LinuxInspection> {
    let metadata = file.metadata()?;
    let file_type = metadata.file_type();
    if !(file_type.is_file() || file_type.is_dir() || file_type.is_symlink()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "permission inspection requires a file, directory, or symbolic link",
        ));
    }
    // O_PATH avoids requesting access to contents. Procfs's magic link selects
    // the pinned object, even if it is itself a symlink or has been renamed.
    let pinned = PathBuf::from("/proc/self/fd").join(file.as_raw_fd().to_string());
    let acl = read_acl(&pinned, file_type)?;
    Ok(LinuxInspection {
        uid: metadata.uid(),
        gid: metadata.gid(),
        mode: metadata.mode() & 0o7777,
        acl,
    })
}

fn read_acl(path: &Path, file_type: FileType) -> io::Result<LinuxAcl> {
    // Prefer the server's NFSv4 ACL when exposed. A platform translation to
    // POSIX entries could otherwise hide some of its native semantics.
    match read_attribute(path, NFS4_ACL, decode_nfs4_acl)? {
        LinuxAclState::Unavailable => {}
        nfs4 => return Ok(LinuxAcl::NfsV4(nfs4)),
    }
    if file_type.is_symlink() {
        return Ok(LinuxAcl::Unavailable);
    }

    let access = read_attribute(path, POSIX_ACCESS, decode_posix_acl)?;
    let default = file_type
        .is_dir()
        .then(|| read_attribute(path, POSIX_DEFAULT, decode_posix_acl))
        .transpose()?;
    if matches!(access, LinuxAclState::Unavailable)
        && matches!(default, None | Some(LinuxAclState::Unavailable))
    {
        return Ok(LinuxAcl::Unavailable);
    }
    Ok(LinuxAcl::Posix(LinuxPosixAcl { access, default }))
}

fn read_attribute<T>(
    path: &Path,
    name: &str,
    decode: impl FnOnce(&[u8]) -> io::Result<T>,
) -> io::Result<LinuxAclState<T>> {
    match xattr::get_deref(path, name) {
        Ok(Some(bytes)) => decode(&bytes).map(LinuxAclState::Present),
        Ok(None) => Ok(LinuxAclState::Absent),
        Err(error) if error.kind() == io::ErrorKind::Unsupported => Ok(LinuxAclState::Unavailable),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(io::Error::other(format!(
            "cannot read ACL through the open object's procfs descriptor: {error}"
        ))),
        Err(error) => Err(error),
    }
}

fn decode_posix_acl(bytes: &[u8]) -> io::Result<Vec<LinuxPosixEntry>> {
    let acl = file_acl::xattr::decode(bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    Ok(acl
        .map(|acl| {
            acl.into_entries()
                .into_iter()
                .map(|entry| LinuxPosixEntry {
                    qualifier: match entry.qualifier {
                        Qualifier::UserObj => LinuxPosixQualifier::Owner,
                        Qualifier::User(uid) => LinuxPosixQualifier::User(uid),
                        Qualifier::GroupObj => LinuxPosixQualifier::OwningGroup,
                        Qualifier::Group(gid) => LinuxPosixQualifier::Group(gid),
                        Qualifier::Mask => LinuxPosixQualifier::Mask,
                        Qualifier::Other => LinuxPosixQualifier::Other,
                    },
                    permissions: entry.perm.bits(),
                })
                .collect()
        })
        .unwrap_or_default())
}

// system.nfs4_acl holds an XDR array of nfsace4 records (RFC 8881 §6.2.1).
fn decode_nfs4_acl(mut remaining: &[u8]) -> io::Result<Vec<LinuxNfsV4Ace>> {
    let count = read_xdr_word(&mut remaining)? as usize;
    // Every ACE has four words before any principal bytes.
    if count > remaining.len() / 16 {
        return Err(invalid_nfs4_acl());
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let ace_type = read_xdr_word(&mut remaining)?;
        let flags = read_xdr_word(&mut remaining)?;
        let mask = read_xdr_word(&mut remaining)?;
        let length = read_xdr_word(&mut remaining)? as usize;
        let padded = length
            .checked_next_multiple_of(4)
            .ok_or_else(invalid_nfs4_acl)?;
        let (principal, tail) = remaining
            .split_at_checked(padded)
            .ok_or_else(invalid_nfs4_acl)?;
        entries.push(LinuxNfsV4Ace {
            ace_type,
            flags,
            mask,
            principal: principal[..length].to_vec(),
        });
        remaining = tail;
    }
    if !remaining.is_empty() {
        return Err(invalid_nfs4_acl());
    }
    Ok(entries)
}

fn read_xdr_word(remaining: &mut &[u8]) -> io::Result<u32> {
    let (word, tail) = remaining
        .split_first_chunk::<4>()
        .ok_or_else(invalid_nfs4_acl)?;
    *remaining = tail;
    Ok(u32::from_be_bytes(*word))
}

fn invalid_nfs4_acl() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid NFSv4 ACL attribute")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_a_posix_acl_with_an_unknown_format_version() {
        let bytes = [
            3, 0, 0, 0, // unsupported ACL version; Linux uses version 2
            1, 0, 7, 0, 255, 255, 255, 255, // owner, rwx
            4, 0, 5, 0, 255, 255, 255, 255, // group, r-x
            32, 0, 0, 0, 255, 255, 255, 255, // other, ---
        ];
        assert_eq!(
            decode_posix_acl(&bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn decodes_audit_and_alarm_and_rejects_truncated_xdr() {
        let bytes = [
            0, 0, 0, 2, // entry count
            0, 0, 0, 2, // audit
            0, 0, 0, 0x10, // successful-access flag
            0, 0, 0, 1, // READ_DATA
            0, 0, 0, 1, b'X', 0, 0, 0, // name and padding
            0, 0, 0, 3, // alarm
            0, 0, 0, 0x20, // failed-access flag
            0, 0, 0, 2, // WRITE_DATA
            0, 0, 0, 2, b'Y', b'Z', 0, 0, // name and padding
        ];
        assert_eq!(
            decode_nfs4_acl(&bytes).unwrap(),
            [
                LinuxNfsV4Ace {
                    ace_type: 2,
                    flags: 0x10,
                    mask: 1,
                    principal: b"X".to_vec(),
                },
                LinuxNfsV4Ace {
                    ace_type: 3,
                    flags: 0x20,
                    mask: 2,
                    principal: b"YZ".to_vec(),
                },
            ]
        );
        assert_eq!(decode_nfs4_acl(&[0, 0, 0, 0]).unwrap(), []);
        assert_eq!(
            decode_nfs4_acl(&[0, 0, 0, 0, 0, 0, 0, 0])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
        assert_eq!(
            decode_nfs4_acl(&bytes[..bytes.len() - 1])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
        );
        assert_eq!(
            decode_nfs4_acl(&[255, 255, 255, 255]).unwrap_err().kind(),
            io::ErrorKind::InvalidData,
        );
    }
}
