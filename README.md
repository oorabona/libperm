# libperm

[![CI](https://github.com/oorabona/libperm/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/oorabona/libperm/actions/workflows/ci.yml)
[![Crates.io version](https://img.shields.io/crates/v/libperm)](https://crates.io/crates/libperm)
[![MIT license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[![Rust line coverage on Windows](https://oorabona.github.io/libperm/coverage/rust-windows.svg)](https://oorabona.github.io/libperm/coverage/)
[![Rust line coverage on Linux](https://oorabona.github.io/libperm/coverage/rust-linux.svg)](https://oorabona.github.io/libperm/coverage/)
[![Rust line coverage on macOS](https://oorabona.github.io/libperm/coverage/rust-macos.svg)](https://oorabona.github.io/libperm/coverage/)
[![JavaScript facade line coverage](https://oorabona.github.io/libperm/coverage/javascript.svg)](https://oorabona.github.io/libperm/coverage/)

An alpha Rust library for read-only inspection of native file and directory
permissions. The API can change during alpha.

Read the [Rust API reference](https://oorabona.github.io/libperm/rust/libperm/)
or the [TypeScript API reference](https://oorabona.github.io/libperm/).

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

GitHub Actions exercises a read-only NFSv4.2 loopback export and a temporary
FAT16 image on Ubuntu, a temporary FAT image on Windows, and an exFAT image
on both macOS architectures. The [coverage report](https://oorabona.github.io/libperm/coverage/)
links each result to the commit and the CI run that measured it.

## Node.js

The Node.js addon exposes asynchronous `inspect(path, mode)` on all three
platforms. The [Node.js guide](https://github.com/oorabona/libperm/blob/main/node/README.md) includes the source build,
TypeScript example and native ACL models.

## License

Licensed under the [MIT License](LICENSE).
