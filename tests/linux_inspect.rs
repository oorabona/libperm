#![cfg(target_os = "linux")]

use std::{
    ffi::OsString,
    fs,
    io::{self, ErrorKind},
    os::unix::{
        ffi::OsStringExt,
        fs::{MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use libperm::{
    Inspection, LinkMode, LinuxAcl, LinuxAclState, LinuxInspection, LinuxNfsV4Ace, LinuxPosixAcl,
    LinuxPosixEntry, LinuxPosixQualifier, inspect,
};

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

fn inspect_linux(path: &Path, mode: LinkMode) -> io::Result<LinuxInspection> {
    match inspect(path, mode)? {
        Inspection::Linux(value) => Ok(value),
        other => panic!("expected Linux metadata, got {other:?}"),
    }
}

fn posix(acl: LinuxAcl) -> LinuxPosixAcl {
    match acl {
        LinuxAcl::Posix(acl) => acl,
        other => panic!("expected a POSIX ACL, got {other:?}"),
    }
}

fn posix_entries(acl: LinuxAclState<Vec<LinuxPosixEntry>>) -> Vec<(LinuxPosixQualifier, u16)> {
    match acl {
        LinuxAclState::Present(entries) => entries
            .into_iter()
            .map(|entry| (entry.qualifier, entry.permissions))
            .collect(),
        other => panic!("expected stored POSIX ACL entries, got {other:?}"),
    }
}

fn set_posix_xattr(path: &Path, name: &str, entries: &[(u16, u16, u32)]) -> io::Result<()> {
    let mut bytes = 2u32.to_le_bytes().to_vec();
    for (tag, mode, id) in entries {
        bytes.extend(tag.to_le_bytes());
        bytes.extend(mode.to_le_bytes());
        bytes.extend(id.to_le_bytes());
    }
    xattr::set(path, name, &bytes)
}

#[test]
fn preserves_posix_access_and_default_entries_and_the_raw_mask() -> io::Result<()> {
    use LinuxPosixQualifier::{Group, Mask, Other, Owner, OwningGroup, User};
    let fixture = Fixture::new()?;
    let dir = &fixture.0;
    let access = [
        (1, 7, u32::MAX),
        (2, 7, 1234567),
        (4, 4, u32::MAX),
        (8, 6, 2345678),
        (16, 5, u32::MAX),
        (32, 0, u32::MAX),
    ];
    let default = [
        (1, 7, u32::MAX),
        (2, 6, 1234567),
        (4, 0, u32::MAX),
        (16, 4, u32::MAX),
        (32, 0, u32::MAX),
    ];
    set_posix_xattr(dir, "system.posix_acl_access", &access)?;
    set_posix_xattr(dir, "system.posix_acl_default", &default)?;

    let result = inspect_linux(dir, LinkMode::FollowTarget)?;
    let metadata = fs::metadata(dir)?;
    assert_eq!(result.uid, metadata.uid());
    assert_eq!(result.gid, metadata.gid());
    assert_eq!(result.mode, 0o750);
    let acl = posix(result.acl);
    assert_eq!(
        posix_entries(acl.access),
        [
            (Owner, 0o7),
            (User(1234567), 0o7),
            (OwningGroup, 0o4),
            (Group(2345678), 0o6),
            (Mask, 0o5),
            (Other, 0),
        ]
    );
    assert_eq!(
        posix_entries(acl.default.unwrap()),
        [
            (Owner, 0o7),
            (User(1234567), 0o6),
            (OwningGroup, 0),
            (Mask, 0o4),
            (Other, 0),
        ]
    );
    Ok(())
}

#[test]
fn reports_absent_acl_without_synthesizing_entries_and_supports_non_utf8_paths() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let file = fixture.0.join(OsString::from_vec(b"test-\xff".to_vec()));
    fs::File::create_new(&file)?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640))?;

    let result = inspect_linux(&file, LinkMode::FollowTarget)?;
    assert_eq!(result.mode, 0o640);
    let acl = posix(result.acl);
    assert_eq!(acl.access, LinuxAclState::Absent);
    assert_eq!(acl.default, None);

    let directory = posix(inspect_linux(&fixture.0, LinkMode::FollowTarget)?.acl);
    assert_eq!(directory.default, Some(LinuxAclState::Absent));
    Ok(())
}

#[test]
fn follows_or_inspects_only_the_final_symbolic_link() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let target_dir = fixture.0.join("target-dir");
    fs::create_dir(&target_dir)?;
    let target_file = target_dir.join("file");
    fs::File::create_new(&target_file)?;
    let file_link = fixture.0.join("file-link");
    let dir_link = fixture.0.join("dir-link");
    let dangling = fixture.0.join("dangling");
    symlink(&target_file, &file_link)?;
    symlink(&target_dir, &dir_link)?;
    symlink("missing", &dangling)?;

    for (link, target) in [(&file_link, &target_file), (&dir_link, &target_dir)] {
        assert_eq!(
            inspect_linux(link, LinkMode::FollowTarget)?,
            inspect_linux(target, LinkMode::FollowTarget)?,
        );
        assert_eq!(
            inspect_linux(link, LinkMode::InspectLink)?.acl,
            LinuxAcl::Unavailable
        );
    }
    assert_eq!(
        inspect_linux(&dir_link.join("file"), LinkMode::InspectLink)?,
        inspect_linux(&target_file, LinkMode::FollowTarget)?,
    );
    assert_eq!(
        inspect(&dangling, LinkMode::FollowTarget)
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound,
    );
    assert_eq!(
        inspect_linux(&dangling, LinkMode::InspectLink)?.acl,
        LinuxAcl::Unavailable
    );
    Ok(())
}

#[test]
#[ignore = "requires an unprivileged user"]
fn reports_denied_path_traversal() -> io::Result<()> {
    let fixture = Fixture::new()?;
    let child = fixture.0.join("file");
    fs::File::create_new(&child)?;
    let original = fs::metadata(&fixture.0)?.permissions();
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o000))?;
    let result = inspect(child, LinkMode::FollowTarget);
    fs::set_permissions(&fixture.0, original)?;
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
    Ok(())
}

#[test]
#[ignore = "set LIBPERM_LINUX_NO_ACL_ROOT to a writable filesystem without POSIX ACLs"]
fn retains_mode_and_owner_when_persistent_acls_are_unavailable() -> io::Result<()> {
    let root = std::env::var_os("LIBPERM_LINUX_NO_ACL_ROOT")
        .expect("provide a writable directory on a filesystem without POSIX ACLs");
    let fixture = Fixture::under(Path::new(&root))?;
    let path = fixture.0.join("file");
    fs::File::create_new(&path)?;
    let metadata = fs::metadata(&path)?;
    let result = inspect_linux(&path, LinkMode::FollowTarget)?;
    assert_eq!(
        (result.uid, result.gid, result.mode, result.acl),
        (
            metadata.uid(),
            metadata.gid(),
            metadata.mode() & 0o7777,
            LinuxAcl::Unavailable,
        )
    );
    Ok(())
}

fn nfs_entries(acl: LinuxAcl) -> Vec<LinuxNfsV4Ace> {
    match acl {
        LinuxAcl::NfsV4(LinuxAclState::Present(entries)) => entries,
        other => panic!("expected a present NFSv4 ACL, got {other:?}"),
    }
}

#[test]
#[ignore = "set LIBPERM_NFS_TEST_ROOT to the prepared read-only Linux NFSv4.2 export"]
fn reads_real_nfsv4_file_directory_and_link_acls() -> io::Result<()> {
    let root = PathBuf::from(
        std::env::var_os("LIBPERM_NFS_TEST_ROOT").expect("provide the mounted NFSv4 test export"),
    );
    let file = inspect_linux(&root.join("with-acl"), LinkMode::FollowTarget)?;
    let LinuxAcl::NfsV4(LinuxAclState::Present(entries)) = &file.acl else {
        panic!("expected a present NFSv4 file ACL, got {:?}", file.acl);
    };
    let fields = |entry: &LinuxNfsV4Ace| (entry.ace_type, entry.flags, entry.mask);
    assert_eq!(entries.len(), 4);
    assert_eq!(&entries[0].principal, b"OWNER@");
    assert_eq!(fields(&entries[0]), (0, 0, 0x160187));
    assert_eq!(&entries[1].principal, b"1234567");
    assert_eq!(fields(&entries[1]), (0, 0, 0x120081));
    assert_eq!(&entries[2].principal, b"GROUP@");
    assert_eq!(fields(&entries[2]), (0, 0, 0x120080));
    assert_eq!(&entries[3].principal, b"EVERYONE@");
    assert_eq!(fields(&entries[3]), (0, 0, 0x120080));

    let dir = inspect_linux(&root.join("directory"), LinkMode::FollowTarget)?;
    let dir_entries = nfs_entries(dir.acl);
    assert_eq!(dir_entries.len(), 7);
    assert_eq!(&dir_entries[4].principal, b"1234567");
    assert_eq!(fields(&dir_entries[4]), (0, 0x0b, 0x1200a1));

    let link = root.join("link");
    assert_eq!(inspect_linux(&link, LinkMode::FollowTarget)?, file);
    let link_entries = nfs_entries(inspect_linux(&link, LinkMode::InspectLink)?.acl);
    assert_eq!(link_entries.len(), 3);
    assert_eq!(&link_entries[0].principal, b"OWNER@");
    assert_eq!(fields(&link_entries[0]), (0, 0, 0x1601a7));

    let dangling = root.join("dangling");
    assert_eq!(
        inspect(&dangling, LinkMode::FollowTarget)
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        nfs_entries(inspect_linux(&dangling, LinkMode::InspectLink)?.acl),
        link_entries
    );
    Ok(())
}
