# Releasing DDNS packages

Push one annotated Git tag in the form `vX.Y.Z.N` to start the
[release workflow](.github/workflows/publish-crates.yml). By convention,
`X.Y.Z` follows `dyns` and `N` counts releases under that version, starting
at zero. Only the Git tag has four components. Each crate keeps its own
three-component version in its `Cargo.toml`.

| Git tag | dyns | dmns | doh3 | New versions to publish |
| --- | --- | --- | --- | --- |
| `v0.10.0.0` | 0.10.0 | 0.1.0 | disabled | dyns, dmns |
| `v0.11.0.0` | 0.11.0 | 0.2.0 | disabled | dyns, dmns |
| `v0.11.0.1` | 0.11.0 | 0.2.0 | 0.1.0 | doh3 |
| `v0.11.0.2` | 0.11.0 | 0.2.0 | 0.1.1 | doh3 |

## Select and publish versions

1. Update the changed packages' versions and their entries in `CHANGELOG.md`.
   Leave unchanged packages at their existing versions. `doh3` has
   `publish = false` until its migration is complete. Remove that setting
   when it is ready for its first release.
2. Push the release commit. To preview it, select the branch under
   [Actions → Publish crates.io → Run workflow](https://github.com/genmeta/ddns/actions/workflows/publish-crates.yml)
   or run `gh workflow run publish-crates.yml --ref main`. The preview checks
   pending versions without uploading them.
3. Tag the verified commit and push the tag. For example, for the first
   release with `dyns` 0.11.0, run the following commands.

```sh
git tag -a v0.11.0.0 -m "Release dyns 0.11.0 and dmns 0.2.0"
git push origin v0.11.0.0
```

The workflow reads Cargo metadata at the tagged commit and checks each
enabled package's exact version on crates.io. It skips existing versions,
stops on registry errors and verifies all pending packages before uploading
any. It publishes `dyns` before `dmns` and `doh3`. If everything is already
published, the run finishes without requesting credentials. A rerun skips
any versions already uploaded.

## Credentials

For a crate's first publication, configure the repository secret
`CARGO_REGISTRY_TOKEN` with permission to create that crate. The workflow
stops before uploading any package if this token is required and missing.
The first release of `doh3` will need this token.

For existing crates, configure [Trusted Publishing](https://forge.rust-lang.org/infra/docs/trusted-publishing.html)
on crates.io for `genmeta/ddns` and `publish-crates.yml`. Do this for each new
crate after its first publication. Both `dyns` and `dmns` now require it.

## Local checks

Pull requests and pushes to `main` check all enabled packages. From a clean
checkout with the default crates.io registry, run the current checks locally.

```sh
rustup toolchain install nightly-2026-12-28 --profile minimal --component rustfmt,clippy
cargo +nightly-2026-12-28 fmt -p dyns -p dmns -- --check
cargo +nightly-2026-12-28 clippy -p dyns -p dmns --all-targets -- -D warnings
cargo +nightly-2026-12-28 test -p dyns -p dmns --all-targets
cargo +nightly-2026-12-28 package -p dyns -p dmns
```

With local UDP multicast available, also run
`cargo +nightly-2026-12-28 test -p dmns --test mdns --test internal -- --ignored --test-threads=1`.
