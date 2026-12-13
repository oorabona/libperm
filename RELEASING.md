# Releasing libperm

## First crates.io upload

The first release is `libperm` `0.1.0`. crates.io requires an initial local
upload before enabling [Trusted Publishing](https://crates.io/docs/trusted-publishing).
Use a fresh checkout of the exact `main` commit whose CI run passed on Windows,
Linux, and both macOS runners.

Open a new PowerShell 7 session. Record the candidate SHA and verify the
package identity. Substitute the exact successful workflow run ID.

```powershell
$releaseRun = '<CI run ID for the candidate>'
$releaseSha = git rev-parse HEAD
$ci = gh run view $releaseRun --repo oorabona/libperm --json name,headSha,conclusion,jobs | ConvertFrom-Json
if ($LASTEXITCODE -or $ci.name -ne 'CI' -or $ci.headSha -ne $releaseSha -or $ci.conclusion -ne 'success') {
    throw 'The candidate needs a successful CI run for its exact commit.'
}
foreach ($runner in 'ubuntu-24.04','windows-2025','macos-15','macos-15-intel') {
    if (-not ($ci.jobs | Where-Object { $_.name -eq $runner -and $_.conclusion -eq 'success' })) {
        throw "Missing a successful $runner job."
    }
}
$manifest = cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
if ($LASTEXITCODE -or -not ($manifest.packages | Where-Object { $_.name -eq 'libperm' -and $_.version -eq '0.1.0' })) {
    throw 'The first release must be libperm 0.1.0.'
}
$expected = @('.cargo_vcs_info.json', 'Cargo.lock', 'Cargo.toml', 'Cargo.toml.orig', 'LICENSE', 'README.md') + @(git ls-files -- src/)
function Assert-PackageFiles {
    $listed = cargo package --locked --list --registry crates-io -p libperm | ForEach-Object { $_.Replace('\', '/') }
    if ($LASTEXITCODE -or (Compare-Object $expected $listed -CaseSensitive)) {
        throw 'The package must contain exactly the expected files and tracked sources.'
    }
}
Assert-PackageFiles
cargo package --locked --registry crates-io -p libperm
if ($LASTEXITCODE) { throw 'Cargo could not build the release archive.' }
cargo publish --dry-run --locked --no-verify --registry crates-io -p libperm
if ($LASTEXITCODE) { throw 'The publish dry run failed.' }
$archive = 'target/package/libperm-0.1.0.crate'
$releaseDigest = (Get-FileHash -Algorithm SHA256 $archive -ErrorAction Stop).Hash.ToLowerInvariant()
"$releaseSha libperm 0.1.0 SHA-256 $releaseDigest"
```

Keep the SHA and archive digest for verification. The Ubuntu CI job also builds
the README example against the extracted crate in a separate consumer. Keep the
successful job with the candidate record.

Use the `oorabona` account to create a uniquely named, short-lived
`publish-new` token at [crates.io](https://crates.io/settings/tokens). In the
same PowerShell session, check the SHA and crate name immediately before
invoking Cargo.

```powershell
$secret = Read-Host 'One-off crates.io publish token' -AsSecureString
try {
    Assert-PackageFiles
    if ($releaseDigest -notmatch '^[a-f0-9]{64}$' -or (Get-FileHash -Algorithm SHA256 $archive -ErrorAction Stop).Hash.ToLowerInvariant() -ne $releaseDigest) {
        throw 'Use the archive verified and recorded before the upload.'
    }
    $availability = Invoke-WebRequest -SkipHttpErrorCheck -UserAgent 'libperm release' -Uri 'https://crates.io/api/v1/crates/libperm'
    if ($availability.StatusCode -ne 404) { throw 'The crate name is no longer confirmed available.' }
    $currentHead = git rev-parse HEAD
    if ($LASTEXITCODE -or $currentHead -ne $releaseSha) { throw 'Use the verified release commit.' }
    $worktreeStatus = git status --porcelain
    if ($LASTEXITCODE -or $worktreeStatus) { throw 'Use a clean release checkout.' }
    $main = git ls-remote --exit-code https://github.com/oorabona/libperm.git refs/heads/main
    if ($LASTEXITCODE -or ($main -split '\s+')[0] -ne $releaseSha) { throw 'The verified commit must still be on main.' }
    $env:CARGO_REGISTRY_TOKEN = [System.Net.NetworkCredential]::new('', $secret).Password
    # The package has already been compiled without the publish token.
    cargo publish --locked --no-verify --registry crates-io -p libperm
    if ($LASTEXITCODE) { throw 'Check the registry for the outcome before taking any further action.' }
} finally {
    Remove-Item Env:CARGO_REGISTRY_TOKEN -ErrorAction SilentlyContinue
    $secret.Dispose()
}
```

Revoke the named token when finished with it, including on failure or
interruption. If you cannot identify that token or confirm its revocation,
record the cleanup as incomplete and leave the other tokens alone.

After the attempt, read `GET /api/v1/crates/libperm/0.1.0` and
`GET /api/v1/crates/libperm/owners` from crates.io. Download the corresponding
crate from `https://static.crates.io/crates/libperm/libperm-0.1.0.crate` and
compare its SHA-256 with both the registry `version.checksum` and the recorded
local digest. Confirm a complete, successful owners response lists `oorabona`
as a user. Record the outcome as **stopped before upload**, **upload rejected**,
**indeterminate**, **published with discordant proofs**, or **published and
verified**. A missing digest or uncertain upload result is indeterminate.
Repeat only the read-only checks for `0.1.0` when the result is indeterminate.
A confirmed digest or owner mismatch is discordant. Enable trust after the
upload is verified.

## Later releases with Trusted Publishing

Use the repository's deployment configuration to restrict the GitHub
environment `crates-io` to the `main` branch. Verify the branch rule before
registering the publisher. In the crate settings, register:

| Field | Value |
| --- | --- |
| GitHub owner | `oorabona` |
| Repository | `libperm` |
| Workflow | `publish.yml` |
| Environment | `crates-io` |

Enable **Trusted Publishing only** mode in the crate settings once the binding is set.
From `main`, run **Publish Rust crate** with the exact Cargo version. Omit the
publish option for CI and a credential-free package check. Select it for a new
version ready to upload. GitHub serializes upload jobs and preserves an upload
already running. A new request can replace one still queued.
