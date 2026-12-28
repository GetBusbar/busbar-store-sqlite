# busbar-store-sqlite

The SQLite governance store for Busbar 1.6.0, packaged as a signed drop-in `kind: store` plugin. It is **not** linked into the default Busbar 1.6.0 distribution. To use it, place the signed tarball in Busbar's plugins directory and set `store.module: sqlite`. Busbar then loads the library in-process at boot (`dlopen`'d, not spawned as a separate process).

| Kind | Module / Alias | Crate | Busbar | License |
|---|---|---|---|---|
| `store` | `sqlite` | `busbar-store-sqlite-plugin` (cdylib) · `busbar-store-sqlite` (logic) | 1.6.0+ | Apache-2.0 |

[Busbar](https://github.com/GetBusbar/busbar) · [Plugin Guide](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) · [Releases](https://github.com/GetBusbar/busbar-store-sqlite/releases)

## Overview

This plugin stores the records that Busbar core commits through the store kind. It stores opaque keys and values in namespaces and supports reading, scanning and committing them atomically. The meaning of each record belongs to core, and the store never decodes one. Identity, accounting, retention and token policy also belong to core. The store has no typed backend business API.

- **Primitives:** opaque reads, scans, conditional atomic commits and store-clock observations over one local SQLite file.
- **Topology:** single node, file-backed, with no external dependencies. SQLite is compiled from source (`rusqlite` `bundled`), so the plugin does not need the system `libsqlite3`.
- **Durability:** a file-backed database is durable on the local node. The plugin declares `DUR_LOCAL` statically in its ABI info response. That value is also reported for `:memory:` databases, which are **not** durable (see [Configuration](#configuration-busbar-160)).
- **Clock:** SQLite uses the local host clock. Sharing one database file across hosts with independent clocks is unsupported.
- **Execution model:** the store declares `F_BLOCKING_FILE`, so core runs every entry on its store lane. The store never needs the host for I/O.
- **Declared needs:** `filesystem`, because the store opens the SQLite database file. Declared under `[package.metadata.busbar]` in [`store-sqlite/Cargo.toml`](store-sqlite/Cargo.toml) and [`store-sqlite-plugin/Cargo.toml`](store-sqlite-plugin/Cargo.toml).
- **Exports:** the logic crate exports `PLUGIN` (from `plugin!`) and no symbol. The thin `busbar-store-sqlite-plugin` cdylib exports that same header as its one symbol, `busbar_plugin` (`export!`), and only when built with the `dropped-in` feature. Both crates forbid `unsafe` code.
- **Migration on open:** `open` converts a Busbar 1.5.5 database in place. There is no separate migrate step (see [Upgrading from 1.5.5](#upgrading-from-155)).

### Versioning

This plugin is versioned **independently of Busbar**. Plugin version `v1.6.0` does not identify a Busbar release. The plugin **requires Busbar 1.6.0+**, the release whose primitive persistence interface this crate implements. In production, pin the Busbar version and the plugin version explicitly, and do not assume they move together.

## Configuration (Busbar 1.6.0)

Enable plugin loading, put the signed tarball in the plugins directory, and select the store:

```yaml
plugins:
  enabled: true
  dir: plugins

store:
  module: sqlite
  settings:
    db_path: /var/lib/busbar/governance.db
    busy_timeout_ms: 5000
```

| Setting | Required | Default | Notes |
|---|---|---|---|
| `db_path` | no | `busbar-governance.db` | Path to the SQLite database file, or a `file:` URI that names one. A new database is created with mode `0600`, as with a plain path. An existing database file that is group- or world-accessible is set to `0600` when it opens, with its `-wal`, `-shm` and `-journal` files, and the plugin logs a WARN for each. If the mode cannot be changed (another user owns the file), the open is refused. A database file with more than one hard link (for example after `cp -l` or `rsync --link-dest`) is refused: remove the other links, or name a copy. For writable runtime access, only `mode=rw`, `mode=rwc`, `mode=memory` and `cache=private` are accepted. Locking/VFS overrides and shared-cache aliases are refused. A `mode=rw` URI whose file is missing causes an open error. `mode=ro` is refused. `:memory:` (or a `file:` URI with `mode=memory`) opens an in-process, non-durable database, and the plugin logs a WARN when it opens one. Everything in that database is lost on restart, including `op_id` dedupe receipts and redeemed single-use tokens. The ABI info response still declares the static `DUR_LOCAL` value and does not report memory stores as ephemeral. |
| `busy_timeout_ms` | no | `5000` | SQLite's `busy_timeout`, in milliseconds. `0` is accepted and means never retry: any contention fails immediately. An unsigned whole-number token above `25000` is clamped to `25000` with a WARN, which keeps it under core's 30 s store call budget. Any other non-null value (negatives, `-0`, fractions, strings) is dropped with a WARN, and the default is used. |
| `input_budget_bytes` | no | host admission only | The maximum number of input bytes that one store entry accepts. It must be a positive integer that fits the platform's `usize` and is at least the store's `max_out` (`16777216`, 16 MiB). `null`, zero and invalid types are refused. |

The settings schema is [`store-sqlite/src/settings.schema.json`](store-sqlite/src/settings.schema.json).

> **Always set `db_path` to an explicit absolute path in production.** The default `busbar-governance.db` is resolved relative to the engine process's *current working directory* when `open` runs. It is not resolved relative to the plugin, the config file or `plugins.dir`. Under systemd without an explicit `WorkingDirectory=`, or after a deploy that changes the working directory between restarts, the engine can bind to a *different* file on each boot. It then boots healthy against an empty database that has none of the records core committed before. Nothing looks wrong at boot, and the loss shows only when someone notices the missing records. The default file name is the same as in 1.5.5, so an upgraded node with no `db_path` opens the same file it used before.

### Settings settlement

Settlement runs during both `check` and `open`. `check` validates the spelling of `db_path` only and does not touch the file system. Resolving the location is `open`'s job.

- Empty input and JSON `null` are treated as an empty bag. Malformed JSON and non-object values are refused as config errors, and the error names the JSON type received.
- Unknown keys are removed, including settings that Busbar 1.5.5 accepted but never read. During `open`, each removal or conversion is logged at WARN. A typo such as `dbpath` therefore leaves `db_path` absent, and the default file is opened.
- A present `db_path` must be a nonblank string or `null`. A wrong type or a blank string is a config error. If `db_path` or `busy_timeout_ms` is missing or `null`, its default is used. In particular, a template that renders `db_path` as `null` opens the default relative path.
- `input_budget_bytes` does not accept `null`. In a canonical (current) bag, a value below `max_out` (16777216) is refused by both `open` and `check`, and the error names both numbers, because core sizes one commit up to that bound.
- `open` returns the canonical settings bag to core. A canonical bag settles to itself, so opening the returned config a second time changes nothing.

## Upgrading from 1.5.5

The store converts itself when it opens, and there is no separate migrate step.

**1. Settings bag.** `open` settles the settings first:

- `db_path` is kept.
- `busy_timeout_ms` is kept when its typed reading is an unsigned whole number. A value above `25000` ms is clamped to `25000` with a log line (1.5.x accepted values up to 2^31 ms). If the token is not an unsigned whole number (a sign, including `-0`, a fraction or a string), the key is removed with a log line, because Busbar 1.5.5 did not read it as whole milliseconds and used its default.
- Every other key is removed, with one log line that names it.
- `input_budget_bytes` is kept, with one exception. If settlement has already removed or clamped another key (the bag is a converted 1.5.x bag) **and** the budget is a valid positive integer below `max_out`, the budget is removed with a log line, so that the converted bag opens. A budget that is not a positive integer is refused before this exception applies. A canonical bag that contains no other converted or removed key, but has the same undersized budget, is refused.

**2. Database file.** `open` then reads one marker in the file:

| File found | Result |
|---|---|
| Current 1.6.0 file | Opened. Nothing is written. |
| Busbar 1.5.5 file | Converted in place in one exclusive transaction, after the host's recoverable-credential gate admits it. Details follow this table. |
| Busbar 1.5.0-1.5.4 file (schema v5) | Refused (`UNSUPPORTED`). Start Busbar 1.5.5 once on the file, stop it, then start 1.6.0. |
| File from before Busbar 1.5.0 (schema v1-v4) | Refused (`UNSUPPORTED`). **Back up the file before you start 1.5.5 on it: 1.5.5 deletes these tables when it opens the file**, and 1.6.0 cannot read them. Export what you need with your own tools, then start 1.5.5 on it, or start 1.6.0 on a new store. |
| File written by a newer build | Refused (`NEWER`). |
| Pre-release 1.6 file (physical format `1` or `2`) | Refused, with the receipt-era explanation. |
| Any other SQLite file | Refused as unknown. |
| File held by a live 1.5.5 process | Refused (`LIVE_WRITER`). |

Nothing is written to the database in any refusal.

**File mode.** Busbar 1.5.5 created its database with the process umask, usually as mode `0644`. The store holds credentials, so `open` sets a file it recognizes (current, 1.5.5 or empty) to `0600` and logs a WARN. No manual `chmod` is needed. This also covers a Kubernetes `fsGroup`, which widens the mode at each mount. A file the store does not recognize keeps its mode.

During a 1.5.5 conversion:

- Credentials, store revision, denylist and audit rows use their defined R0 column projections.
- Keys, usage windows and usage metering are copied cell for cell as opaque legacy rows, with table-role and column metadata, under the import namespace for core to read.
- `store_meta` schema bookkeeping is kept but not imported.
- Core's migration gives the imported records their meaning.
- The original 1.5.5 tables are kept as `busbar155_*`, and a stub makes a later 1.5.5 open fail.

**Rollback.** A converted file can't be opened by Busbar 1.5.5. Back up the database file before the first 1.6.0 boot if you might need to roll back.

## Building & Testing

You need a Rust toolchain ([rustup](https://rustup.rs)); the pinned version is in `rust-toolchain.toml`. You don't need a sibling Busbar checkout.

The workspace has two crates:

| Crate | Path | Role |
|---|---|---|
| `busbar-store-sqlite` | `store-sqlite/` | The logic (`rlib`) and its `PLUGIN` header. Exports no symbol. |
| `busbar-store-sqlite-plugin` | `store-sqlite-plugin/` | The thin drop-in `cdylib`. Exports `busbar_plugin` with `--features dropped-in`. |

```sh
# Drop-in library: target/release/libbusbar_store_sqlite_plugin.{so,dylib}
cargo build --release --locked -p busbar-store-sqlite-plugin --lib --features dropped-in

# Native primitive regressions, crash-cut atomicity, 1.5.5 migration and
# historical-reader tests, settings validation, wire golden
cargo test --locked

# Hot-path allocation checks (SDK allocation watch, test-only feature)
cargo test --locked -p busbar-store-sqlite --features test-alloc

cargo clippy --all-targets --locked -- -D warnings
cargo fmt --all -- --check
```

The `dropped-in` feature is off by default. Plain `cargo test` does not run loader conformance against the drop-in image. The loader conformance cases are defined in [`testing/conformance/cases.toml`](testing/conformance/cases.toml) (suites in [`testing/conformance/suites.tsv`](testing/conformance/suites.tsv)). They run against the cdylib built with `--features dropped-in`, separately from `cargo test`. `store-sqlite-plugin/Cargo.toml` declares that cdylib test artifact as `BUSBAR_PLUGIN_CDYLIB`.

The 1.5.5 upgrade fixtures are in `store-sqlite/tests/fixtures/1.5.5/`.

### Dependencies

`busbar-plugin-sdk` is the plugin's only Busbar dependency, and there is no Busbar dev-dependency. The workspace takes it as a Git dependency on a pinned Busbar source and ref, with the exact package version `=1.6.0-rc.2` in `Cargo.toml`. If you build against a mirror or an alternate source, that source must provide the same pinned SDK code. A matching version string alone does not establish compatibility.

Third-party dependency rows come from the workspace table in `Cargo.toml`, which records its own source revisions. Those provenance revisions can differ from the runtime SDK pin. The repository keeps its own `Cargo.lock`.

### Pack and sign

Pack and sign the built cdylib like any other Busbar plugin. The full reference is [`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging) in the Busbar repository. On Linux:

```sh
BUSBAR_SIGN_KEY='<signing key>' busbar-plugin-pack pack \
    --lib target/release/libbusbar_store_sqlite_plugin.so \
    --name busbar-store-sqlite-plugin --alias sqlite --kind store \
    --version 1.6.0 --publisher busbar \
    --license Apache-2.0 \
    --out busbar-store-sqlite-plugin-1.6.0-x86_64-linux.tar.gz
```

For local development without a signing key, `busbar-plugin-pack pack --allow-unsigned` produces a tarball that Busbar loads only when `plugins.trust.allow_unsigned: true` is set.

Put the resulting tarball in the configured `plugins.dir` and set `store.module: sqlite` (see [Configuration](#configuration-busbar-160)). The full store config reference is [`docs/configuration.md`](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md) in the Busbar repository.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues through [SECURITY.md](SECURITY.md), not public issues.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
