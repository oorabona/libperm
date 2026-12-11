use std::{
    collections::HashMap,
    ffi::{OsString, c_void},
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::Path,
    ptr::null_mut,
    slice,
};

use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GetLastError, LocalFree},
    Globalization::lstrlenW,
    Security::{
        ACE_HEADER, ACL,
        Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT},
        DACL_SECURITY_INFORMATION, GetAce, GetSecurityDescriptorDacl, IsValidAcl, IsValidSid,
        LookupAccountSidW, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    },
    System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
};

use crate::{
    WindowsAccount, WindowsAce, WindowsAceKind, WindowsDacl, WindowsIdentity, WindowsInspection,
};

pub(super) fn inspect(path: &Path) -> io::Result<WindowsInspection> {
    let mut path: Vec<u16> = path.as_os_str().encode_wide().collect();
    if path.is_empty() || path.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "permission inspection requires a nonempty path without NUL characters",
        ));
    }
    path.push(0);

    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: path is nul-terminated and both output slots are writable.
    // Windows returns the owner pointer into the allocated descriptor.
    let status = unsafe {
        GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let descriptor = LocalAllocation(descriptor);
    if descriptor.0.is_null() || owner.is_null() {
        return Err(invalid_data("Windows did not return a file owner"));
    }

    let mut accounts = HashMap::new();
    // SAFETY: the owner SID came from Windows and lies in the live descriptor.
    let owner = unsafe { identity(owner, &mut accounts) }?;
    // SAFETY: this is the live security descriptor returned for the file.
    let dacl = unsafe { read_dacl(descriptor.0, &mut accounts) }?;
    Ok(WindowsInspection { owner, dacl })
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
