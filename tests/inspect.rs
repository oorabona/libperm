#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
#[test]
fn inspection_is_unsupported() {
    for mode in [
        libperm::LinkMode::FollowTarget,
        libperm::LinkMode::InspectLink,
    ] {
        let error = libperm::inspect("unused-path", mode).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::{OsStr, c_void},
        fs,
        io::{self, ErrorKind},
        os::windows::{
            ffi::OsStrExt,
            fs::{symlink_dir, symlink_file},
        },
        path::{Path, PathBuf},
        ptr::{null, null_mut},
        slice,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    use libperm::{
        Inspection, LinkMode, WindowsAce, WindowsAceKind, WindowsDacl, WindowsInspection, inspect,
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_SUCCESS, LocalFree},
        Globalization::lstrlenW,
        Security::{
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
            },
            DACL_SECURITY_INFORMATION, GetFileSecurityW, GetSecurityDescriptorDacl,
            GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION,
            PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW,
            UNPROTECTED_DACL_SECURITY_INFORMATION,
        },
    };

    const UNMAPPED: &str = "S-1-5-21-555555555-666666666-777777777-12345";

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> io::Result<Self> {
            Self::in_directory(&std::env::temp_dir())
        }

        fn in_directory(parent: &Path) -> io::Result<Self> {
            static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);
            let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(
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
        set_dacl_with_control(path, sddl, PROTECTED_DACL_SECURITY_INFORMATION)
    }

    fn set_dacl_with_control(path: &Path, sddl: &str, control: u32) -> io::Result<()> {
        let path = wide(path.as_os_str());
        let descriptor = parse_descriptor(sddl)?;
        // SAFETY: the path names a test fixture and both inputs are live.
        if unsafe {
            SetFileSecurityW(
                path.as_ptr(),
                DACL_SECURITY_INFORMATION | control,
                descriptor.0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn parse_descriptor(sddl: &str) -> io::Result<LocalMemory> {
        let sddl = wide(OsStr::new(sddl));
        let mut descriptor = null_mut();
        // SAFETY: the UTF-16 input is nul-terminated and the output is writable.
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
        Ok(LocalMemory(descriptor))
    }

    fn native_descriptor(path: &Path) -> io::Result<Vec<u32>> {
        native_descriptor_with(path, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)
    }

    fn native_descriptor_with(path: &Path, requested: u32) -> io::Result<Vec<u32>> {
        let path = wide(path.as_os_str());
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

    fn native_owner(descriptor: &[u32]) -> io::Result<Option<String>> {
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
            {
                return Err(io::Error::last_os_error());
            }
            if owner.is_null() {
                return Ok(None);
            }
            if ConvertSidToStringSidW(owner, &mut result) == 0 {
                return Err(io::Error::last_os_error());
            }
            let _result = LocalMemory(result.cast());
            Ok(Some(
                String::from_utf16(slice::from_raw_parts(result, lstrlenW(result) as usize))
                    .unwrap(),
            ))
        }
    }

    fn inspect_windows(path: &Path) -> io::Result<WindowsInspection> {
        inspect_windows_with_mode(path, LinkMode::FollowTarget)
    }

    fn inspect_windows_with_mode(path: &Path, mode: LinkMode) -> io::Result<WindowsInspection> {
        match inspect(path, mode)? {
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
        assert_eq!(Some(inspected.owner.unwrap().sid), native_owner(&before)?);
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
        let path = fixture.file("héritage.txt")?;
        let descriptor = parse_descriptor(&format!(
            "D:P(A;OICI;FA;;;OW)(A;OICI;0x00000001;;;{UNMAPPED})"
        ))?;
        let parent_path = wide(fixture.0.as_os_str());
        let mut dacl = null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        // SAFETY: the descriptor and output slots are live.
        if unsafe {
            GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        assert_ne!(present, 0);
        assert!(!dacl.is_null());
        // SAFETY: the path names the fixture directory and the descriptor
        // owns the valid DACL. This API propagates ACEs to existing children.
        let status = unsafe {
            SetNamedSecurityInfoW(
                parent_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let parent = inspect_windows(&fixture.0)?;
        let child = inspect_windows(&path)?;
        assert!(parent.dacl_flags.unwrap().protected);
        let child_flags = child.dacl_flags.unwrap();
        assert!(!child_flags.protected);
        assert!(child_flags.auto_inherited);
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
    fn reports_dacl_protection_even_without_inherited_entries() -> io::Result<()> {
        let fixture = Fixture::new()?;
        set_dacl(&fixture.0, "D:P(A;;FA;;;OW)")?;
        let protected = fixture.file("protected.txt")?;
        let unprotected = fixture.file("unprotected.txt")?;
        set_dacl(&protected, "D:P(A;;RC;;;OW)")?;
        set_dacl_with_control(
            &unprotected,
            "D:AI(A;;RC;;;OW)",
            UNPROTECTED_DACL_SECURITY_INFORMATION,
        )?;

        let protected = inspect_windows(&protected)?;
        let unprotected = inspect_windows(&unprotected)?;
        let protected_entries = entries(protected.dacl);
        assert_eq!(protected_entries.len(), 1);
        assert!(!protected_entries[0].is_inherited());
        assert_eq!(protected_entries, entries(unprotected.dacl));
        let protected_flags = protected.dacl_flags.unwrap();
        let unprotected_flags = unprotected.dacl_flags.unwrap();
        assert!(protected_flags.protected);
        assert!(!unprotected_flags.protected);
        assert!(!protected_flags.auto_inherited);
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
        let error = inspect(missing, LinkMode::FollowTarget).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert_eq!(error.raw_os_error(), Some(2));
        Ok(())
    }

    #[test]
    fn reports_denied_access_to_the_descriptor() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let path = fixture.file("denied-descriptor.txt")?;
        set_dacl(&path, "D:P(D;;RC;;;OW)")?;
        let error = inspect(path, LinkMode::FollowTarget).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(error.raw_os_error(), Some(5));
        Ok(())
    }

    #[test]
    fn rejects_a_path_with_an_embedded_nul() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let mut path = fixture.file("visible-prefix.txt")?.into_os_string();
        path.push("\0ignored-suffix");
        let error = inspect(Path::new(&path), LinkMode::FollowTarget).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        Ok(())
    }

    #[test]
    #[ignore = "requires permission to create symbolic links on Windows"]
    fn follows_or_inspects_only_the_final_link() -> io::Result<()> {
        let fixture = Fixture::new()?;
        let target_file = fixture.file("target-file.txt")?;
        let target_directory = fixture.0.join("target-directory");
        fs::create_dir(&target_directory)?;
        let nested = target_directory.join("child.txt");
        fs::File::create_new(&nested)?;

        let file_link = fixture.0.join("file-link");
        let directory_link = fixture.0.join("directory-link");
        let dangling_link = fixture.0.join("dangling-link");
        symlink_file(&target_file, &file_link)?;
        symlink_dir(&target_directory, &directory_link)?;
        symlink_file(fixture.0.join("missing-target"), &dangling_link)?;

        let target_acl = format!("D:P(A;;FA;;;OW)(A;;0x00000001;;;{UNMAPPED})");
        let link_acl = format!("D:P(A;;FA;;;OW)(A;;0x00000002;;;{UNMAPPED})");
        for path in [&target_file, &target_directory, &nested] {
            set_dacl(path, &target_acl)?;
        }
        for path in [&file_link, &directory_link, &dangling_link] {
            set_dacl(path, &link_acl)?;
        }

        for path in [&file_link, &directory_link] {
            assert_marker(path, LinkMode::FollowTarget, 0x00000001)?;
            assert_marker(path, LinkMode::InspectLink, 0x00000002)?;
        }
        assert_marker(
            &directory_link.join("child.txt"),
            LinkMode::InspectLink,
            0x00000001,
        )?;
        assert_marker(&dangling_link, LinkMode::InspectLink, 0x00000002)?;
        let error = inspect(&dangling_link, LinkMode::FollowTarget).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);

        set_dacl(&target_file, "D:P(D;;RC;;;OW)")?;
        assert_eq!(
            inspect(&file_link, LinkMode::FollowTarget)
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert_marker(&file_link, LinkMode::InspectLink, 0x00000002)?;
        Ok(())
    }

    fn assert_marker(path: &Path, mode: LinkMode, expected_mask: u32) -> io::Result<()> {
        let entries = entries(inspect_windows_with_mode(path, mode)?.dacl);
        let markers: Vec<_> = entries
            .iter()
            .filter_map(|entry| match &entry.kind {
                WindowsAceKind::Allow { mask, trustee } if trustee.sid == UNMAPPED => Some(*mask),
                _ => None,
            })
            .collect();
        assert_eq!(markers, [expected_mask], "{path:?} in {mode:?} mode");
        Ok(())
    }

    #[test]
    #[ignore = "set LIBPERM_TEST_NO_ACL_ROOT to a writable Windows volume without persistent ACLs"]
    fn reports_unavailable_dacl_on_a_volume_without_persistent_acls() -> io::Result<()> {
        let root = std::env::var_os("LIBPERM_TEST_NO_ACL_ROOT")
            .expect("provide a writable directory on a volume without persistent ACLs");
        let fixture = Fixture::in_directory(Path::new(&root))?;
        let path = fixture.file("no-persistent-acl.txt")?;
        let inspected = inspect_windows(&path)?;
        assert_eq!(inspected.dacl, WindowsDacl::Unavailable);
        assert_eq!(inspected.dacl_flags, None);
        let expected_owner = match native_descriptor_with(&path, OWNER_SECURITY_INFORMATION) {
            Ok(descriptor) => native_owner(&descriptor)?,
            Err(error)
                if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED)
                ) =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        println!("Native FAT owner available: {}", expected_owner.is_some());
        assert_eq!(inspected.owner.map(|owner| owner.sid), expected_owner);
        Ok(())
    }
}
