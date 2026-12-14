use std::{
    collections::HashMap,
    ffi::{OsString, c_void},
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{self, Component, Path, Prefix},
    ptr::{null, null_mut},
    slice,
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_OPEN_REPARSE_POINT, NtOpenFile, NtQuerySecurityObject,
            RtlDosPathNameToNtPathName_U_WithStatus,
        },
    },
    Win32::{
        Foundation::{
            ERROR_FILENAME_EXCED_RANGE, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION,
            ERROR_NOT_SUPPORTED, GetLastError, LocalFree, NTSTATUS, OBJ_CASE_INSENSITIVE,
            RtlNtStatusToDosError, STATUS_BUFFER_TOO_SMALL, UNICODE_STRING,
        },
        Globalization::lstrlenW,
        Security::{
            ACE_HEADER, ACL, Authorization::ConvertSidToStringSidW, DACL_SECURITY_INFORMATION,
            GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
            GetSecurityDescriptorOwner, IsValidAcl, IsValidSid, LookupAccountSidW,
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_AUTO_INHERITED,
            SE_DACL_PROTECTED,
        },
        Storage::FileSystem::{
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, GetFileType,
            GetVolumeInformationByHandleW, READ_CONTROL,
        },
        System::{
            IO::IO_STATUS_BLOCK,
            SystemServices::{
                ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_PERSISTENT_ACLS,
            },
            WindowsProgramming::RtlFreeUnicodeString,
        },
    },
};

use crate::{
    LinkMode, WindowsAccount, WindowsAce, WindowsAceKind, WindowsDacl, WindowsDaclFlags,
    WindowsIdentity, WindowsInspection,
};

pub(super) fn inspect(path: &Path, link_mode: LinkMode) -> io::Result<WindowsInspection> {
    let file = open_for_security(path, link_mode)?;
    let handle = file.as_raw_handle();
    // SAFETY: this is a live handle owned by file.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "permission inspection requires a file or directory",
        ));
    }

    let mut volume_flags = 0;
    // SAFETY: the handle identifies the same object as the descriptor query
    // below. The only requested output is the writable flag slot.
    if unsafe {
        GetVolumeInformationByHandleW(
            handle,
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut volume_flags,
            null_mut(),
            0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let persistent_acls = volume_flags & FILE_PERSISTENT_ACLS != 0;
    let requested = if persistent_acls {
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
    } else {
        OWNER_SECURITY_INFORMATION
    };
    let mut buffer = match query_descriptor(&file, requested) {
        Ok(buffer) => buffer,
        Err(error)
            if !persistent_acls
                && matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)
                ) =>
        {
            return Ok(WindowsInspection {
                owner: None,
                dacl: WindowsDacl::Unavailable,
                dacl_flags: None,
            });
        }
        Err(error) => return Err(error),
    };
    // SAFETY: the query returned a live security descriptor in buffer.
    unsafe { decode_descriptor(buffer.as_mut_ptr().cast(), persistent_acls) }
}

// The descriptor must be live and, when persistent_acls is true, include
// the DACL state returned by the filesystem.
unsafe fn decode_descriptor(
    descriptor: PSECURITY_DESCRIPTOR,
    persistent_acls: bool,
) -> io::Result<WindowsInspection> {
    let mut owner = null_mut();
    let mut defaulted = 0;
    // SAFETY: the descriptor is live and the output slots are writable.
    if unsafe { GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut accounts = HashMap::new();
    let owner = if owner.is_null() {
        None
    } else {
        // SAFETY: the owner SID lies in the live descriptor.
        Some(unsafe { identity(owner, &mut accounts) }?)
    };
    let (dacl, dacl_flags) = if persistent_acls {
        // SAFETY: both queries read the same live security descriptor.
        unsafe {
            (
                read_dacl(descriptor, &mut accounts)?,
                Some(read_dacl_flags(descriptor)?),
            )
        }
    } else {
        (WindowsDacl::Unavailable, None)
    };
    Ok(WindowsInspection {
        owner,
        dacl,
        dacl_flags,
    })
}

// Query the stored descriptor directly to preserve native DACL and ACE flags.
fn query_descriptor(file: &OwnedHandle, requested: u32) -> io::Result<Vec<u32>> {
    let handle = file.as_raw_handle();
    let mut required = 0;
    // SAFETY: this size query supplies a live handle and a writable length slot.
    let status = unsafe { NtQuerySecurityObject(handle, requested, null_mut(), 0, &mut required) };
    if status != STATUS_BUFFER_TOO_SMALL {
        check_status(status)?;
    }
    if required == 0 {
        return Err(invalid_data(
            "Windows did not return a security descriptor size",
        ));
    }
    let mut buffer = vec![0u32; (required as usize).div_ceil(4)];
    let mut written = 0;
    // SAFETY: the aligned buffer has at least required bytes. Windows fills
    // it with a self-relative security descriptor on success.
    let status = unsafe {
        NtQuerySecurityObject(
            handle,
            requested,
            buffer.as_mut_ptr().cast(),
            required,
            &mut written,
        )
    };
    check_status(status)?;
    Ok(buffer)
}

fn open_for_security(path: &Path, link_mode: LinkMode) -> io::Result<OwnedHandle> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.is_empty() || wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "permission inspection requires a nonempty path without NUL characters",
        ));
    }
    wide.push(0);
    let mut name = match dos_to_nt_path(&wide) {
        // The DOS-to-NT conversion can enforce MAX_PATH depending on the host
        // process. Resolve the Windows spelling before applying a verbatim
        // prefix, without opening or resolving the final link.
        Err(error) if error.raw_os_error() == Some(ERROR_FILENAME_EXCED_RANGE as i32) => {
            let absolute = path::absolute(path)?;
            let extended = extended_dos_path(&absolute).ok_or(error)?;
            dos_to_nt_path(&extended)?
        }
        result => result?,
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: null_mut(),
        ObjectName: &mut name.0,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null_mut(),
        SecurityQualityOfService: null_mut(),
    };
    let options = match link_mode {
        LinkMode::FollowTarget => 0,
        LinkMode::InspectLink => FILE_OPEN_REPARSE_POINT,
    };
    let mut handle = null_mut();
    let mut io_status = IO_STATUS_BLOCK::default();
    // NtOpenFile requests exactly READ_CONTROL, including for files for which
    // CreateFileW's additional access requirements would reject inspection.
    // SAFETY: the NT path and attributes are live, and the outputs are writable.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            READ_CONTROL,
            &attributes,
            &mut io_status,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            options,
        )
    };
    check_status(status)?;
    // SAFETY: a successful NtOpenFile returns a handle owned by the caller.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn extended_dos_path(absolute: &Path) -> Option<Vec<u16>> {
    let Some(Component::Prefix(value)) = absolute.components().next() else {
        return None;
    };
    let (prefix, skip) = match value.kind() {
        Prefix::Disk(_) => (r"\\?\", 0),
        Prefix::UNC(_, _) => (r"\\?\UNC\", 2),
        _ => return None,
    };
    Some(
        prefix
            .encode_utf16()
            .chain(absolute.as_os_str().encode_wide().skip(skip))
            .chain([0])
            .collect(),
    )
}

fn dos_to_nt_path(wide: &[u16]) -> io::Result<NtPath> {
    let mut name = UNICODE_STRING::default();
    // SAFETY: callers supply an initialized NUL-terminated string. `name` is
    // a writable output slot and is freed by NtPath after a successful call.
    let status = unsafe {
        RtlDosPathNameToNtPathName_U_WithStatus(wide.as_ptr(), &mut name, null_mut(), null())
    };
    check_status(status)?;
    Ok(NtPath(name))
}

struct NtPath(UNICODE_STRING);

impl Drop for NtPath {
    fn drop(&mut self) {
        // SAFETY: the path string was allocated by the NT path conversion.
        unsafe { RtlFreeUnicodeString(&mut self.0) };
    }
}

fn check_status(status: NTSTATUS) -> io::Result<()> {
    if status < 0 {
        // SAFETY: the error is an NTSTATUS returned by an operating system call.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    Ok(())
}

// The descriptor must be a live Win32 security descriptor.
unsafe fn read_dacl_flags(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<WindowsDaclFlags> {
    let mut flags = 0;
    let mut revision = 0;
    // SAFETY: the descriptor is live and both output slots are writable.
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut flags, &mut revision) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(WindowsDaclFlags {
        protected: flags & SE_DACL_PROTECTED != 0,
        auto_inherited: flags & SE_DACL_AUTO_INHERITED != 0,
    })
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this wrapper owns allocations returned by the Win32
            // security functions that require LocalFree.
            unsafe { LocalFree(self.0) };
        }
    }
}

type AccountCache = HashMap<String, Option<WindowsAccount>>;

// The descriptor must be a live Win32 security descriptor.
unsafe fn read_dacl(
    descriptor: PSECURITY_DESCRIPTOR,
    accounts: &mut AccountCache,
) -> io::Result<WindowsDacl> {
    let mut present = 0;
    let mut dacl: *mut ACL = null_mut();
    let mut defaulted = 0;
    // SAFETY: the descriptor is live and the output slots are writable.
    if unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    if present == 0 {
        return Ok(WindowsDacl::Absent);
    }
    if dacl.is_null() {
        return Ok(WindowsDacl::Null);
    }
    // SAFETY: dacl points to the ACL in the live security descriptor. IsValidAcl
    // checks that all counted entries fit inside the ACL's declared size.
    if unsafe { IsValidAcl(dacl) } == 0 {
        return Err(invalid_data("Windows returned an invalid DACL"));
    }
    // SAFETY: the valid header belongs to the descriptor borrowed above.
    let count = u32::from(unsafe { (*dacl).AceCount });
    let mut entries = Vec::with_capacity(count as usize);
    for index in 0..count {
        let mut entry = null_mut();
        // SAFETY: dacl is valid, index is in range and entry is a writable slot.
        if unsafe { GetAce(dacl, index, &mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: GetAce returned a pointer to an ACE in the validated ACL.
        let header = unsafe { &*entry.cast::<ACE_HEADER>() };
        let header_size = size_of::<ACE_HEADER>();
        let body_size = usize::from(header.AceSize)
            .checked_sub(header_size)
            .ok_or_else(|| invalid_data("Windows returned a truncated ACE header"))?;
        // SAFETY: the DWORD-aligned body follows the header in the validated
        // ACE and remains live for the duration of decoding.
        let kind = unsafe {
            let body = slice::from_raw_parts(entry.cast::<u8>().add(header_size), body_size);
            read_ace(u32::from(header.AceType), body, accounts)
        }?;
        entries.push(WindowsAce {
            flags: header.AceFlags,
            kind,
        });
    }
    Ok(WindowsDacl::Entries(entries))
}

// The body must come from a live, DWORD-aligned Win32 ACE.
unsafe fn read_ace(
    ace_type: u32,
    body: &[u8],
    accounts: &mut AccountCache,
) -> io::Result<WindowsAceKind> {
    if !matches!(ace_type, ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE) {
        return Ok(WindowsAceKind::Other {
            ace_type: ace_type as u8,
            payload: body.to_vec(),
        });
    }

    let (mask, sid) = body
        .split_first_chunk::<4>()
        .ok_or_else(|| invalid_data("Windows returned a truncated ACE access mask"))?;
    // A SID has an eight-byte header and a four-byte value per subauthority.
    let header = sid
        .first_chunk::<8>()
        .ok_or_else(|| invalid_data("Windows returned a truncated ACE SID header"))?;
    if sid.len() < 8 + 4 * usize::from(header[1]) {
        return Err(invalid_data("Windows returned a truncated ACE SID"));
    }
    let mask = u32::from_le_bytes(*mask);
    // SAFETY: the entire aligned SID lies within the checked body.
    let trustee = unsafe { identity(sid.as_ptr().cast_mut().cast(), accounts) }?;
    Ok(if ace_type == ACCESS_ALLOWED_ACE_TYPE {
        WindowsAceKind::Allow { mask, trustee }
    } else {
        WindowsAceKind::Deny { mask, trustee }
    })
}

// The SID must be aligned with storage for its header and declared subauthorities.
unsafe fn identity(sid: PSID, accounts: &mut AccountCache) -> io::Result<WindowsIdentity> {
    // SAFETY: callers supply either the owner SID from the file or a
    // bounded SID within a DWORD-aligned ACE in the live descriptor.
    if unsafe { IsValidSid(sid) } == 0 {
        return Err(invalid_data("Windows returned an invalid SID"));
    }
    let mut wide = null_mut();
    // SAFETY: sid is valid and wide is a writable output slot.
    if unsafe { ConvertSidToStringSidW(sid, &mut wide) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _string = LocalAllocation(wide.cast());
    // SAFETY: conversion succeeded and its nul-terminated result is live.
    let sid_string = unsafe { slice::from_raw_parts(wide, lstrlenW(wide) as usize) };
    let sid_string = String::from_utf16(sid_string)
        .map_err(|_| invalid_data("Windows returned an invalid SID string"))?;
    let account = accounts
        .entry(sid_string.clone())
        // SAFETY: sid is valid and lives through this lookup.
        .or_insert_with(|| unsafe { lookup_account(sid) })
        .clone();
    Ok(WindowsIdentity {
        sid: sid_string,
        account,
    })
}

// The SID must remain valid throughout both lookup calls.
unsafe fn lookup_account(sid: PSID) -> Option<WindowsAccount> {
    let mut name_len = 0;
    let mut domain_len = 0;
    let mut use_kind = 0;
    // SAFETY: sid is valid and the length slots are writable. Both character
    // buffers are null with zero lengths to request the required sizes.
    unsafe {
        let success = LookupAccountSidW(
            null_mut(),
            sid,
            null_mut(),
            &mut name_len,
            null_mut(),
            &mut domain_len,
            &mut use_kind,
        );
        if success != 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
    }
    let mut name = vec![0; name_len as usize];
    let mut domain = vec![0; domain_len as usize];
    // SAFETY: the buffers have the supplied UTF-16 capacities and the remaining
    // arguments follow the same contract as the sizing call.
    let success = unsafe {
        LookupAccountSidW(
            null_mut(),
            sid,
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut use_kind,
        )
    };
    (success != 0).then(|| WindowsAccount {
        name: account_component(&name),
        domain: account_component(&domain),
    })
}

fn account_component(buffer: &[u16]) -> OsString {
    let end = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    OsString::from_wide(&buffer[..end])
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };

    #[test]
    fn keeps_the_dacl_when_the_native_descriptor_has_no_owner() -> io::Result<()> {
        let sddl: Vec<_> = "D:P(A;;0x00000001;;;WD)"
            .encode_utf16()
            .chain([0])
            .collect();
        let mut descriptor = null_mut();
        // SAFETY: sddl is NUL-terminated and descriptor is a writable slot.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let descriptor = LocalAllocation(descriptor);

        // SAFETY: Win32 allocated a live descriptor containing the fixture DACL.
        let inspection = unsafe { decode_descriptor(descriptor.0, true) }?;
        assert_eq!(inspection.owner, None);
        assert_eq!(
            inspection.dacl_flags,
            Some(WindowsDaclFlags {
                protected: true,
                auto_inherited: false,
            })
        );
        let WindowsDacl::Entries(entries) = inspection.dacl else {
            panic!("expected the DACL from the descriptor");
        };
        assert_eq!(entries.len(), 1);
        let WindowsAceKind::Allow { mask, trustee } = &entries[0].kind else {
            panic!("expected the allow ACE from the descriptor");
        };
        assert_eq!((*mask, trustee.sid.as_str()), (1, "S-1-1-0"));

        // SAFETY: the same descriptor is still live.
        let inspection = unsafe { decode_descriptor(descriptor.0, false) }?;
        assert_eq!(inspection.owner, None);
        assert_eq!(inspection.dacl, WindowsDacl::Unavailable);
        assert_eq!(inspection.dacl_flags, None);
        Ok(())
    }

    #[test]
    fn extended_dos_paths_keep_drive_and_unc_spelling() {
        for (original, extended) in [
            (r"C:\fixtures\réglages", r"\\?\C:\fixtures\réglages"),
            (r"\\server\share\réglages", r"\\?\UNC\server\share\réglages"),
        ] {
            assert_eq!(
                extended_dos_path(Path::new(original)).unwrap(),
                extended.encode_utf16().chain([0]).collect::<Vec<_>>()
            );
        }
        for original in [r"\\.\C:\fixtures", r"\\?\C:\fixtures", r"\fixtures"] {
            assert_eq!(extended_dos_path(Path::new(original)), None);
        }
    }
}
