# libperm

An alpha Rust library for read-only inspection of native file and directory
permissions. The API can change during alpha.

```rust
use libperm::{LinkMode, inspect};

fn main() -> std::io::Result<()> {
    let permissions = inspect("example.txt", LinkMode::FollowTarget)?;
    println!("{permissions:#?}");
    Ok(())
}
```

Use `LinkMode::InspectLink` to inspect the final link itself, even when its
target is missing. Earlier path components use normal platform resolution.
Inspection does not change permissions or calculate effective access.

| Platform | Metadata |
| --- | --- |
| Windows | Owner SID and discretionary ACL (DACL) |
| Linux | UID, GID, mode, and POSIX or NFSv4 ACLs. Requires `/proc/self/fd`. |
| macOS | UID, GID, mode, and extended ACLs |

An unavailable ACL is reported separately from an absent ACL and from one
that is present but empty. See the [native permission models ADR](https://github.com/oorabona/libperm/blob/main/docs/adr/0001-native-permission-models.md)
for the platform-specific details.

## Tests

From a repository checkout, run `cargo test --locked`. Tests that require a specially prepared volume,
NFSv4 export, or additional permissions are marked ignored and document their
requirements at the test site.

GitHub Actions also runs the NFSv4.2 integration test against a temporary
read-only loopback export on Ubuntu and the ACL-unavailable test on a
temporary exFAT image on macOS.

## Node.js

The Node.js addon exposes asynchronous `inspect(path, mode)` on all three
platforms. The [Node.js guide](https://github.com/oorabona/libperm/blob/main/node/README.md) includes the source build,
TypeScript example and native ACL models.

## License

Licensed under the [MIT License](LICENSE).
