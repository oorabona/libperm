use std::{
    fs::{File, FileType},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    ptr,
};

use crate::{LinkMode, MacosAcl, MacosInspection, macos_acl::decode_attributes};

pub(super) fn inspect(path: &Path, link_mode: LinkMode) -> io::Result<MacosInspection> {
    let mut flags = libc::O_EVTONLY | libc::O_NONBLOCK;
    if link_mode == LinkMode::InspectLink {
        flags |= libc::O_SYMLINK;
    }
    let file = File::options().read(true).custom_flags(flags).open(path)?;
    let metadata = file.metadata()?;
    let file_type = metadata.file_type();
    if !(file_type.is_file() || file_type.is_dir() || file_type.is_symlink()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "permission inspection requires a file, directory, or symbolic link",
        ));
    }

    Ok(MacosInspection {
        uid: metadata.uid(),
        gid: metadata.gid(),
        mode: metadata.mode() & 0o7777,
        acl: read_acl(&file, file_type)?,
    })
}

fn read_acl(file: &File, file_type: FileType) -> io::Result<MacosAcl> {
    let mut attributes = libc::attrlist {
        bitmapcount: libc::ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: libc::ATTR_CMN_RETURNED_ATTRS | libc::ATTR_CMN_EXTENDED_SECURITY,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    // Darwin's extended security packet holds at most 128 entries of 24 bytes
    // plus the fixed headers. The reported length is still checked.
    let mut buffer = [0u8; 4096];
    // SAFETY: the live descriptor pins the object, and the argument and output
    // buffer are both writable for the supplied sizes.
    let result = unsafe {
        libc::fgetattrlist(
            file.as_raw_fd(),
            ptr::from_mut(&mut attributes).cast(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::FSOPT_REPORT_FULLSIZE,
        )
    };
    if result != 0 {
        let error = io::Error::last_os_error();
        return if acl_not_supported(&error) || error.kind() == io::ErrorKind::PermissionDenied {
            Ok(MacosAcl::Unavailable)
        } else {
            Err(error)
        };
    }
    if let Some(acl) = decode_attributes(&buffer)? {
        return Ok(acl);
    }

    // A missing security attribute alone also occurs on unsupported volumes.
    // For links, an omitted attribute does not establish ACL support.
    if file_type.is_symlink() || !volume_supports_acl(file)? {
        Ok(MacosAcl::Unavailable)
    } else {
        Ok(MacosAcl::Absent)
    }
}

fn volume_supports_acl(file: &File) -> io::Result<bool> {
    // SAFETY: __error provides the current thread's errno, and file remains
    // open throughout the query. A -1 with unchanged errno is indeterminate.
    let supported = unsafe {
        *libc::__error() = 0;
        libc::fpathconf(file.as_raw_fd(), libc::_PC_EXTENDED_SECURITY_NP)
    };
    if supported >= 0 {
        return Ok(supported > 0);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(0) || acl_not_supported(&error) {
        Ok(false)
    } else {
        Err(error)
    }
}

fn acl_not_supported(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::ENOTSUP | libc::EOPNOTSUPP))
}
