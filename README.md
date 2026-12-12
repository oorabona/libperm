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
that is present but empty. See the [native permission models ADR](docs/adr/0001-native-permission-models.md)
for the platform-specific details.

## Tests

Run `cargo test --locked`. Tests that require a specially prepared volume,
NFSv4 export, or additional permissions are marked ignored and document their
requirements at the test site.

GitHub Actions also runs the NFSv4.2 integration test against a temporary
read-only loopback export on Ubuntu and the ACL-unavailable test on a
temporary exFAT image on macOS.

## Node.js

Build the private package with Node.js 24.12 or newer, the pnpm version pinned
in `node/package.json`, and the Rust toolchain for your platform. The compiled
addon can be loaded on Node.js 24 or newer.

```sh
cd node
pnpm install --frozen-lockfile
pnpm build
pnpm example ../README.md followTarget
pnpm typecheck
pnpm test
```

The TypeScript example is in [`node/examples/inspect.mts`](node/examples/inspect.mts).
`inspect(path, mode)` returns a promise with the native model. Choose
`followTarget` or `inspectLink` for the final component. Filesystem errors
reject with `ERR_LIBPERM_IO`, the Rust error `kind` and `osError`. The latter
is `null` when the operating system supplies no error number.

`getFilePermissions(path)` is the synchronous Windows compatibility projection.
It returns the legacy five-field objects and follows the final link to its
target. The predecessor inspected the link itself. Use `inspect(path,
'inspectLink')` to read the link's native ACL. On Linux and macOS the legacy
function throws `ERR_LIBPERM_UNSUPPORTED`. Linux needs `setfacl` from the
distribution's ACL tools to run the Node test suite.

## License

Licensed under the [MIT License](LICENSE).
