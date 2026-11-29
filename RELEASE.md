# Fork releases

The fork publishes GitHub release assets, not Hex packages. A single immutable Git tag contains the exact Elixir and Rust source used for the NIFs plus the generated checksum map. Consumers must depend on the release tag, not main or the pre-checksum source commit.

## Release procedure

1. Bump the stable version in mix.exs and native/cloaked_req_native/Cargo.toml together; refresh Cargo.lock with Cargo. Do not use a prerelease suffix: RustlerPrecompiled forces source builds for prerelease versions.
2. Run the normal source-build CI and merge to main. Enable GitHub Actions on the fork if necessary.
3. Merging a version bump to main triggers the Release workflow. Alternatively dispatch it manually on main before the version has a tag. It builds the supported platforms at the same source commit, checks linkage and the Linux glibc floor, packages NIFs, and computes SHA-256 checksums.
4. The publication job creates a release commit based on that source revision containing only the generated checksum file, tags it, and uploads the matching archives and SHA256SUMS. The tag is not a commit on main; main remains a development branch.
5. The smoke job checks out that exact tag, loads the precompiled NIF with source compilation disabled, and exercises the Elixir-to-native proxy error tests. Only use the release after the whole workflow succeeds.

Do not reuse a version or replace existing release assets. If a release was created but publication or smoke testing failed, fix the problem and increment the version. If a build failed before the tag was created, the same version can be retried.

Future releases build only Linux x86_64 and aarch64 binaries, retaining the glibc 2.34 floor. Apple Silicon is not a precompiled release target. For other platforms or for a development branch, explicitly use CLOAKED_REQ_BUILD=1 and install Rustler and the native toolchain.

There is no crates.io or Hex publishing step, no publishing token, and no workflow push to main.
