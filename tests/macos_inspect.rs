#![cfg(target_os = "macos")]

use std::{
    fs,
    io::{self, ErrorKind},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use libperm::{Inspection, LinkMode, MacosAceKind, MacosAcl, MacosInspection, inspect};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> io::Result<Self> {
        Self::under(&std::env::temp_dir())
    }

    fn under(parent: &Path) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let name = format!(
            "libperm-{}-{}-{}",
            std::process::id(),
            stamp.as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        );
        let path = parent.join(name);
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // The directory was reserved by create_dir and belongs to this test.
        if let Err(error) = fs::remove_dir_all(&self.0) {
            if std::thread::panicking() {
                eprintln!("Failed to clean up {}: {error}", self.0.display());
            } else {
                panic!("Failed to clean up {}: {error}", self.0.display());
            }
        }
    }
}

fn inspect_macos(path: &Path, mode: LinkMode) -> io::Result<MacosInspection> {
    match inspect(path, mode)? {
        Inspection::Macos(value) => Ok(value),
        other => panic!("expected macOS metadata, got {other:?}"),
    }
}

fn chmod_fixture(path: &Path, arguments: &[&str]) -> io::Result<()> {
    let output = Command::new("/bin/chmod")
        .args(arguments)
        .arg(path)
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "chmod returned {} for the fixture: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

#[test]
fn reports_bsd_mode_and_a_missing_extended_acl() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let path = fixture.0.join("réglages-漢字.txt");
    fs::File::create_new(&path)?;
    chmod_fixture(&path, &["-N"])?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;

    let inspected = inspect_macos(&path, LinkMode::FollowTarget)?;
    let metadata = fs::metadata(path)?;
    assert_eq!(inspected.uid, metadata.uid());
    assert_eq!(inspected.gid, metadata.gid());
    assert_eq!(inspected.mode, 0o640);
    assert_eq!(inspected.acl, MacosAcl::Absent);
    Ok(())
}

#[test]
fn reads_ordered_allow_and_deny_entries_with_their_native_uuid() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let path = fixture.0.join("acl.txt");
    fs::File::create_new(&path)?;
    chmod_fixture(&path, &["-N"])?;
    chmod_fixture(&path, &["+a", "group:everyone allow read"])?;
    chmod_fixture(&path, &["+a#", "0", "group:everyone deny write"])?;

    let MacosAcl::Present(acl) = inspect_macos(&path, LinkMode::FollowTarget)?.acl else {
        panic!("expected an extended ACL on the test file");
    };
    assert_eq!(acl.entries.len(), 2);
    assert_eq!(acl.entries[0].kind, MacosAceKind::Deny);
    assert_eq!(acl.entries[1].kind, MacosAceKind::Allow);
    assert_eq!(acl.entries[0].principal, acl.entries[1].principal);
    assert_ne!(acl.entries[0].principal, [0; 16]);
    assert_eq!(acl.entries[0].mask, 0x0000_0004);
    assert_eq!(acl.entries[1].mask, 0x0000_0002);
    Ok(())
}

#[test]
fn reports_denied_acl_access_even_when_metadata_is_readable() -> io::Result<()> {
    // SAFETY: geteuid has no arguments or preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("This fixture requires a non-root user for ACL enforcement");
        return Ok(());
    }
    let fixture = Fixture::new()?;
    let path = fixture.0.join("acl-denied");
    fs::File::create_new(&path)?;
    chmod_fixture(&path, &["-N"])?;
    assert_eq!(
        inspect_macos(&path, LinkMode::FollowTarget)?.acl,
        MacosAcl::Absent
    );
    chmod_fixture(&path, &["+a", "group:everyone deny readsecurity"])?;
    // Confirm the inspection can read metadata using the same open flags.
    let file = fs::File::options()
        .read(true)
        .custom_flags(libc::O_EVTONLY | libc::O_NONBLOCK)
        .open(&path)?;
    assert!(file.metadata()?.is_file());
    assert_eq!(
        inspect(&path, LinkMode::FollowTarget).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    Ok(())
}

#[test]
fn reports_inheritance_on_a_new_child_file() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let parent = fixture.0.join("parent");
    fs::create_dir(&parent)?;
    chmod_fixture(&parent, &["-N"])?;
    chmod_fixture(&parent, &["+a", "group:everyone allow list,file_inherit"])?;

    let child = parent.join("child");
    fs::File::create_new(&child)?;
    let MacosAcl::Present(parent_acl) = inspect_macos(&parent, LinkMode::FollowTarget)?.acl else {
        panic!("expected an extended ACL on the parent directory");
    };
    let MacosAcl::Present(child_acl) = inspect_macos(&child, LinkMode::FollowTarget)?.acl else {
        panic!("expected an inherited ACL on the child file");
    };
    assert_eq!(parent_acl.entries.len(), 1);
    assert_eq!(child_acl.entries.len(), 1);
    let parent_entry = &parent_acl.entries[0];
    let child_entry = &child_acl.entries[0];
    assert_eq!(parent_entry.flags & 0x30, 0x20);
    assert_eq!(child_entry.flags & 0x10, 0x10);
    assert_eq!(child_entry.principal, parent_entry.principal);
    assert_eq!(child_entry.kind, MacosAceKind::Allow);
    assert_eq!(child_entry.mask, 0x0000_0002);
    Ok(())
}

#[test]
fn follows_links_or_inspects_the_final_link_itself() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let target_dir = fixture.0.join("target-dir");
    fs::create_dir(&target_dir)?;
    let target_file = target_dir.join("file");
    fs::File::create_new(&target_file)?;
    fs::set_permissions(&target_file, fs::Permissions::from_mode(0o640))?;
    chmod_fixture(&target_file, &["+a", "group:everyone allow read"])?;
    let file_link = fixture.0.join("file-link");
    let dir_link = fixture.0.join("dir-link");
    let dangling = fixture.0.join("dangling");
    symlink(&target_file, &file_link)?;
    symlink(&target_dir, &dir_link)?;
    symlink("missing", &dangling)?;

    for (link, target) in [(&file_link, &target_file), (&dir_link, &target_dir)] {
        assert_eq!(
            inspect_macos(link, LinkMode::FollowTarget)?,
            inspect_macos(target, LinkMode::FollowTarget)?,
        );
        let inspected = inspect_macos(link, LinkMode::InspectLink)?;
        let metadata = fs::symlink_metadata(link)?;
        assert_eq!(inspected.mode, metadata.mode() & 0o7777);
    }
    assert!(matches!(
        inspect_macos(&file_link, LinkMode::FollowTarget)?.acl,
        MacosAcl::Present(_)
    ));
    assert!(!matches!(
        inspect_macos(&file_link, LinkMode::InspectLink)?.acl,
        MacosAcl::Present(_)
    ));
    assert_eq!(
        inspect_macos(&dir_link.join("file"), LinkMode::InspectLink)?,
        inspect_macos(&target_file, LinkMode::FollowTarget)?,
    );
    assert_eq!(
        inspect(&dangling, LinkMode::FollowTarget)
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound,
    );
    assert_eq!(
        inspect_macos(&dangling, LinkMode::InspectLink)?.mode,
        fs::symlink_metadata(&dangling)?.mode() & 0o7777
    );
    Ok(())
}

#[test]
#[ignore = "set LIBPERM_MACOS_NO_ACL_ROOT to a writable volume without extended ACL support"]
fn reports_unavailable_acl_and_retains_bsd_metadata() -> io::Result<()> {
    let root = std::env::var_os("LIBPERM_MACOS_NO_ACL_ROOT")
        .expect("provide a writable directory on a volume without extended ACL support");
    let fixture = Fixture::under(Path::new(&root))?;
    let path = fixture.0.join("file");
    fs::File::create_new(&path)?;
    let metadata = fs::metadata(&path)?;
    let inspected = inspect_macos(&path, LinkMode::FollowTarget)?;
    assert_eq!(inspected.acl, MacosAcl::Unavailable);
    assert_eq!(inspected.uid, metadata.uid());
    assert_eq!(inspected.gid, metadata.gid());
    assert_eq!(inspected.mode, metadata.mode() & 0o7777);
    Ok(())
}
