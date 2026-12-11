#[cfg(not(windows))]
#[test]
fn inspection_is_unsupported() {
    let error = libperm::inspect("unused-path").unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::{OsStr, c_void},
        fs,
        io::{self, ErrorKind},
        os::windows::ffi::OsStrExt,
        path::{Path, PathBuf},
        ptr::{null, null_mut},
        slice,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    use libperm::{
        Inspection, WindowsAce, WindowsAceKind, WindowsDacl, WindowsInspection, inspect,
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_SUCCESS, LocalFree},
        Globalization::lstrlenW,
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
            },
            DACL_SECURITY_INFORMATION, GetFileSecurityW, GetSecurityDescriptorOwner,
            OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW,
        },
    };

    const UNMAPPED: &str = "S-1-5-21-555555555-666666666-777777777-12345";

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> io::Result<Self> {
            static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);
            let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "libperm-{}-{}-{sequence}",
                std::process::id(),
                stamp.as_nanos()
            ));
            fs::create_dir(&path)?;
            Ok(Self(path))
        }

        fn file(&self, name: &str) -> io::Result<PathBuf> {
            let path = self.0.join(name);
            fs::File::create_new(&path)?;
            Ok(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Only remove the fresh directory reserved by create_dir.
            if let Err(error) = fs::remove_dir_all(&self.0) {
                if std::thread::panicking() {
                    eprintln!("Failed to clean up {}: {error}", self.0.display());
                } else {
                    panic!("Failed to clean up {}: {error}", self.0.display());
                }
            }
        }
    }

    struct LocalMemory(*mut c_void);

    impl Drop for LocalMemory {
        fn drop(&mut self) {
            // SAFETY: this fixture owns the allocation returned by Win32.
            unsafe { LocalFree(self.0) };
        }
    }

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain([0]).collect()
    }

    fn set_dacl(path: &Path, sddl: &str) -> io::Result<()> {
        let path = wide(path.as_os_str());
        let sddl = wide(OsStr::new(sddl));
        let mut descriptor = null_mut();
        // SAFETY: both UTF-16 inputs are nul-terminated, and Win32 owns the
        // descriptor until it is transferred to LocalMemory on success.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let descriptor = LocalMemory(descriptor);
            if SetFileSecurityW(
                path.as_ptr(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor.0,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn native_descriptor(path: &Path) -> io::Result<Vec<u32>> {
        let path = wide(path.as_os_str());
        let requested = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut size = 0;
        // SAFETY: a zero-length null buffer requests the descriptor size. The
        // second call receives a suitably aligned buffer of at least that size.
        unsafe {
            GetFileSecurityW(path.as_ptr(), requested, null_mut(), 0, &mut size);
            if size == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buffer = vec![0u32; (size as usize).div_ceil(4)];
            if GetFileSecurityW(
                path.as_ptr(),
                requested,
                buffer.as_mut_ptr().cast(),
                size,
                &mut size,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(buffer)
        }
    }

    fn native_owner(descriptor: &[u32]) -> io::Result<String> {
        let mut owner = null_mut();
        let mut defaulted = 0;
        let mut result = null_mut();
        // SAFETY: the aligned descriptor came from Win32 and owns its owner
        // SID. Win32 supplies a nul-terminated allocation on success.
        unsafe {
            if GetSecurityDescriptorOwner(
                descriptor.as_ptr().cast_mut().cast(),
                &mut owner,
                &mut defaulted,
            ) == 0
                || ConvertSidToStringSidW(owner, &mut result) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let _result = LocalMemory(result.cast());
            Ok(
                String::from_utf16(slice::from_raw_parts(result, lstrlenW(result) as usize))
                    .unwrap(),
            )
        }
    }

    fn inspect_windows(path: &Path) -> io::Result<WindowsInspection> {
        match inspect(path)? {
            Inspection::Windows(value) => Ok(value),
            other => panic!("expected Windows permissions, got {other:?}"),
        }
    }

    fn entries(dacl: WindowsDacl) -> Vec<WindowsAce> {
        match dacl {
            WindowsDacl::Entries(entries) => entries,
            other => panic!("expected an ACL with entries, got {other:?}"),
        }
    }

    #[test]
    fn reports_owner_and_ordered_explicit_rules_without_changing_permissions() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let path = fixture.file("réglages-漢字.txt")?;
        set_dacl(
            &path,
            &format!("D:P(D;;0x00000002;;;{UNMAPPED})(A;;0x00020000;;;OW)(A;;0x00000001;;;SY)"),
        )
        .expect("install explicit fixture DACL");
        let before = native_descriptor(&path).expect("snapshot fixture before inspection");
        assert_eq!(
            fs::read(&path).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        let inspected = inspect_windows(&path).expect("inspect file with metadata-only access");
        assert_eq!(inspected.owner.sid, native_owner(&before)?);
        assert_eq!(
            native_descriptor(&path).expect("snapshot fixture after inspection"),
            before
        );
        let entries = entries(inspected.dacl);
        assert_eq!(entries.len(), 3);
        assert!(entries.iter().all(|entry| !entry.is_inherited()));
        assert!(matches!(
            &entries[0].kind,
            WindowsAceKind::Deny { mask: 0x00000002, trustee }
                if trustee.sid == UNMAPPED && trustee.account.is_none()
        ));
        assert!(matches!(
            &entries[1].kind,
            WindowsAceKind::Allow { mask: 0x00020000, trustee } if trustee.sid == "S-1-3-4"
        ));
        assert!(matches!(
            &entries[2].kind,
            WindowsAceKind::Allow { mask: 0x00000001, trustee }
                if trustee.sid == "S-1-5-18"
                    && trustee.account.as_ref().is_some_and(|account| !account.name.is_empty())
        ));
        Ok(())
    }

    #[test]
    fn reports_rules_inherited_from_a_directory() -> io::Result<()> {
        let fixture = Fixture::new()?;
        set_dacl(
            &fixture.0,
            &format!("D:P(A;OICI;FA;;;OW)(A;OICI;0x00000001;;;{UNMAPPED})"),
        )?;
        let parent = inspect_windows(&fixture.0)?;
        let path = fixture.file("héritage.txt")?;
        let child = inspect_windows(&path)?;
        for (dacl, inherited) in [(parent.dacl, false), (child.dacl, true)] {
            let entries = entries(dacl);
            let entry = entries.iter().find(|entry| {
                matches!(
                    &entry.kind,
                    WindowsAceKind::Allow { mask: 0x00000001, trustee }
                        if trustee.sid == UNMAPPED && trustee.account.is_none()
                )
            });
            let entry = entry.expect("expected the fixture's allow ACE");
            assert_eq!(entry.is_inherited(), inherited);
            assert_eq!(entry.flags, if inherited { 0x10 } else { 0x03 });
        }
        Ok(())
    }

    #[test]
    fn keeps_conditional_aces_opaque() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let path = fixture.file("conditional.txt")?;
        set_dacl(
            &path,
            r#"D:P(A;;RC;;;OW)(XA;;0x00000001;;;WD;(@User.Department == "Engineering"))"#,
        )
        .expect("install conditional fixture DACL");
        let entries = entries(
            inspect_windows(&path)
                .expect("inspect conditional DACL")
                .dacl,
        );
        assert_eq!(entries.len(), 2);
        // Callback ACE body begins with the explicit mask and the Everyone SID.
        let expected = [1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        assert!(matches!(
            &entries[1].kind,
            WindowsAceKind::Other { ace_type: 0x09, payload }
                if payload.starts_with(&expected) && payload.len() > expected.len()
        ));
        Ok(())
    }

    #[test]
    fn distinguishes_empty_and_null_dacls() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let empty = fixture.file("empty-dacl.txt")?;
        set_dacl(&empty, "D:P").expect("install empty fixture DACL");
        assert_eq!(
            inspect_windows(&empty).expect("inspect empty DACL").dacl,
            WindowsDacl::Entries(vec![])
        );

        let no_rules = fixture.file("null-dacl.txt")?;
        let path = wide(no_rules.as_os_str());
        // SAFETY: this is a live, nul-terminated path to a fresh synthetic
        // file. With DACL_SECURITY_INFORMATION, a null ACL sets a null DACL.
        let status = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null(),
                null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        assert_eq!(
            inspect_windows(&no_rules).expect("inspect null DACL").dacl,
            WindowsDacl::Null
        );
        Ok(())
    }

    #[test]
    fn reports_a_missing_path() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let missing = fixture.0.join("absent-雪.txt");
        let error = inspect(missing).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert_eq!(error.raw_os_error(), Some(2));
        Ok(())
    }

    #[test]
    fn reports_denied_access_to_the_descriptor() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let path = fixture.file("denied-descriptor.txt")?;
        set_dacl(&path, "D:P(D;;RC;;;OW)")?;
        let error = inspect(path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(error.raw_os_error(), Some(5));
        Ok(())
    }

    #[test]
    fn rejects_a_path_with_an_embedded_nul() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let mut path = fixture.file("visible-prefix.txt")?.into_os_string();
        path.push("\0ignored-suffix");
        let error = inspect(Path::new(&path)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        Ok(())
    }
}
