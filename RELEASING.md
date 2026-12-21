# Releasing the DDNS workspace

The three packages share `workspace.package.version` in the root manifest. The
`ddns` library retains its registry name `dyns`. Update the version requirement
in `workspace.dependencies.ddns` with each breaking release.

## Verification

Run the following from the workspace root. Use a checkout without local patches
to the published transport dependencies.

```sh
cargo +nightly fmt --all -- --check
cargo +nightly clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
cargo +nightly package --workspace
```

With local multicast, UDP and OpenSSL available, also run
`cargo test --workspace -- --include-ignored --test-threads=1`. The H3 integration
test creates its own CA, identities and OCSP staples.

## Publication

Use an annotated tag matching the shared version, for example `v0.10.0`.
The [release workflow](.github/workflows/publish-crates.yml) verifies all
packages and publishes `dyns` first, then `dmns` and `doh3`. It skips versions
already present on crates.io so an interrupted release can resume. Ensure the
publishing identity has permission for all three packages, including first
publication of the backends. Pull requests and branch builds only verify packages.
