# Contributing to busbar-store-sqlite

Thanks for your interest in improving `busbar-store-sqlite`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

Every busbar plugin repo has the same skeleton. This one is a two-crate Cargo workspace: `store-sqlite/` holds the plugin's logic and `store-sqlite-plugin/` is the thin `cdylib` that packages it as a droppable `kind: store` plugin. The `busbar-plugin-sdk` crate (the only busbar dependency; conformance cases are data in `testing/conformance/cases.toml`)
is a git dependency named by the tag in `.busbar-ref` (`engine-green`, the permanent plugin pin); `Cargo.lock` records the
exact commit, and `--locked` builds hold it. The CI, release, dependency and lint configuration
are rendered by `busbar-release plugin heal` from the fleet template (example-private/busbar-release
`template/`), [busbar's plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)
and busbar's dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`
at the dependency-table provenance revisions recorded in `Cargo.toml`); change them
there, not here. Those revisions may differ from the SDK commit in `Cargo.lock`.

## This repo tests itself against busbar

Internal CI resolves the tag in `.busbar-ref` to one commit per pipeline and tests against it. It runs formatting,
strict Clippy, dependency checks and this repository's Rust tests (`cargo test --locked`). Loader
conformance cases in `testing/conformance/cases.toml` run separately in CI against the `cdylib`
built with `--features dropped-in`.

Keep product assertions in this repository and retain negative cases that distinguish a refused
input or failed operation from success. There is no shared kind script or generated host adapter.
Configure any real service backends and existing test-only features in this repository's registry
entry; test-image features do not change production builds.

The plugin keeps its own `Cargo.lock`. Heal seeds its resolution from busbar's lock at the pin;
this does not make the two complete dependency graphs or every resolved version identical.

## Before you open a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked -p busbar-store-sqlite-plugin --lib --features dropped-in
cargo test --release --workspace --locked
```

See the README's Building & Testing section for the full local test commands. Add or update
tests for any behavior change, and update the README when you change behavior or
config. Keep commits focused and describe what changed, why, and how it was verified.
