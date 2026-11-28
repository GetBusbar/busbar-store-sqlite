<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-store-sqlite

First-party signed kind:store plugin cdylib: the SQLite governance store packaged as a droppable busbar plugin exporting the store C ABI. Drop the built library into the plugins folder and set store.module: sqlite.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `store` | `sqlite` | `busbar-store-sqlite-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

**This plugin's version: v1.6.0.** (Independently versioned from busbar
itself — see [Versioning](#versioning) below.)

[![codecov](https://codecov.io/gh/GetBusbar/busbar-store-sqlite/branch/dev/graph/badge.svg)](https://codecov.io/gh/GetBusbar/busbar-store-sqlite)
[![Release](https://img.shields.io/github/v/release/GetBusbar/busbar-store-sqlite)](https://github.com/GetBusbar/busbar-store-sqlite/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

The first-party, signed `kind: store` plugin for
[busbar](https://getbusbar.com): the SQLite governance store packaged as
a droppable plugin — a `cdylib` exporting the store C ABI. Drop the
built library into busbar's plugins folder, set
`store: { module: sqlite, settings: {...} }`, and busbar loads it in-process at boot
(`dlopen`'d, not spawned as a separate process).

- A durable home for the records core commits through the store kind (the config names
  its store): opaque keys and values in namespaces, read, scanned and committed
  atomically. What a record means is core's; the store never decodes one —
  single-node, file-backed, zero external dependencies (SQLite is bundled).
- The reference `kind: store` plugin: a minimal example of adapting an
  engine-agnostic storage backend to the plugin C ABI.

### Versioning

This plugin is versioned **independently of busbar** — `v1.6.0` here says
nothing about which busbar release it is. Compatibility with busbar is
stated separately: **requires busbar 1.6.0+** — the release whose primitive persistence interface this crate implements. Pin both versions explicitly in production; do
not assume they move together.

### Persistence and upgrades

The SQLite backend implements opaque reads, scans, conditional atomic commits and
store-clock observations. Identity, accounting, retention and token policy belong
to core. SQLite uses a local host clock; sharing a file across hosts with independent
clocks is unsupported.

The store converts itself when it opens (there is no separate migrate step). `open` settles the settings
bag first: a 1.5.5 bag keeps `db_path` and a whole-number `busy_timeout_ms` (clamped to 25,000 ms, with a
log line), keeps `input_budget_bytes` (dropped with a log line when below the store's `max_out`, so an upgraded
bag always opens), and drops every other key with one log line naming it; the canonical
bag is stated back to core, and a canonical bag is a fixed point. It then reads one marker in the file: a
current file is opened with nothing written. A busbar 1.5.5 file is converted in place in one exclusive
transaction (credentials, store revision, denylist and audit rows use their defined R0 column
projections; keys, usage windows and usage metering are copied cell for cell as opaque legacy
rows with table-role and column metadata under the import namespace for core to read. The
`store_meta` schema bookkeeping is retained but is not imported. Core's migration gives the
imported records their meaning; the 1.5.5 tables are kept as `busbar155_*`, and a stub makes a 1.5.5 open fail), after the host's recoverable-credential gate admits
it. A file written by a newer build is refused (`NEWER`), a pre-release 1.6 file (physical format 1 or 2) is
refused with the receipt-era explanation, another SQLite file is refused as unknown, and a live 1.5.5 process
holding the file is refused (`LIVE_WRITER`); nothing is written in any refusal.

The logic crate exports `PLUGIN` (from `plugin!`), shared by linked installations and the thin
`store-sqlite-plugin` cdylib, which exports it as the one symbol `busbar_plugin` (`export!`, behind the
`dropped-in` feature). The store declares `F_BLOCKING_FILE` (core runs every entry on its store lane) and
never needs the host for I/O. There is no typed backend business API.

## Config

```yaml
store:
  module: sqlite
  settings:
    db_path: /var/lib/busbar/governance.db
    busy_timeout_ms: 5000
```

| Setting | Required | Default | Notes |
|---|---|---|---|
| `db_path` | no | `busbar-governance.db` | Path to the SQLite database file, or a `file:` URI naming one (created `0600` like a plain path; only `mode=rw`, `mode=rwc`, `mode=memory` and `cache=private` are accepted for writable runtime access; locking/VFS overrides and shared-cache aliases are refused; missing `mode=rw` files are an open error, and the plugin refuses `mode=ro`). `:memory:` (or a `file:` URI with `mode=memory`) opens an in-process, non-durable database: everything, including `op_id` dedupe receipts and redeemed single-use tokens, is lost on restart. The plugin logs an explicit WARN when opening a memory database. The ABI info response still declares the static `DUR_LOCAL` durability value; it does not report memory stores as ephemeral. |
| `busy_timeout_ms` | no | `5000` | SQLite's `busy_timeout`, in milliseconds. `0` is accepted (a deliberate "never retry, fail fast on any contention" setting). An unsigned whole-number token above 25000 is clamped to 25000 (under core's 30 s store call budget), with a WARN. Other non-null values, including negatives, `-0`, fractions and strings, are dropped with a WARN and use the default. |
| `input_budget_bytes` | no | host admission only | Positive integer fitting the platform's `usize`, at least the store's `max_out` (16777216); limits the input bytes accepted by one store entry. `null`, zero and invalid types are refused. |

**`db_path` must be an explicit absolute path in any real deployment.** The
`busbar-governance.db` default is resolved relative to the engine
process's *current working directory* at the moment it calls `open` —
not relative to the plugin, the config file, or `plugins.dir`. Under
systemd without an explicit `WorkingDirectory=`, or across a deploy that
changes cwd between restarts, the engine can silently bind to a
*different* file each time: it boots healthy, but against an empty
database (none of the records core committed before). This looks
like nothing is wrong at boot — it reads as data loss only once someone
notices the records are missing. The default file name is kept from
1.5.5, so an upgraded node with no `db_path` opens the same file it did. Always set `db_path` to a full
absolute path (e.g. `/var/lib/busbar/governance.db`, as in the example
below) in production.

Settings settlement runs during both `check` and `open`. Unknown keys, including the
obsolete `license_key`, are removed. During `open`, each removal or conversion is
logged at WARN; `open` returns
the canonical settings bag to core. A typo such as `dbpath` therefore leaves
`db_path` absent and opens the default file. Empty input and JSON `null` are treated
as an empty bag; malformed JSON and other non-object values are refused.

A present `db_path` must be a nonblank string or `null`; a wrong type or blank
string is a config error. Missing or explicit `null` values for `db_path` and
`busy_timeout_ms` use their defaults. In particular, a template that renders
`db_path` as `null` opens the default relative path. `input_budget_bytes`, when
present, must be a positive integer; it does not accept `null`. It may not be below the store's `max_out`
(16777216, 16 MiB): core sizes one commit up to that bound, so `open` and `check` refuse a smaller budget as config,
naming both numbers, and the settings schema states that minimum for a current bag.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs)). No sibling busbar
checkout is needed to build or run the tests (see [Dependencies](#dependencies) below).

```sh
cargo build --release -p busbar-store-sqlite-plugin --lib --features dropped-in
                          # cdylib: target/release/libbusbar_store_sqlite_plugin.{so,dylib}
cargo test                 # native persistence, historical readers and loader conformance
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

### Dependencies

The runtime SDK is `busbar-plugin-sdk`; there is no busbar dev-dependency (conformance runs in CI from
`testing/conformance/cases.toml`). It is a git dependency on [busbar](https://github.com/GetBusbar/busbar),
pinned to the revision in field 1 of `.busbar-ref`. No sibling checkout is needed.
Third-party dependency tables record their own source revisions in `Cargo.toml`;
those provenance revisions can differ from the runtime SDK pin. The plugin keeps
its own `Cargo.lock`.

Native conformance tests load the linked door and the built cdylib through the
safe test host. Build the plugin library with `--features dropped-in` before
running dropped-in tests; the feature is off by default and enables the
`busbar_plugin` export.

### Pack and sign

Once built, the cdylib is packed and signed like any other busbar plugin
— see
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging)
in busbar for the full reference. In short:

```sh
BUSBAR_SIGN_KEY='<signing key>' busbar-plugin-pack pack \
    --lib target/release/libbusbar_store_sqlite_plugin.so \
    --name busbar-store-sqlite-plugin --alias sqlite --kind store \
    --version 1.6.0 --publisher busbar \
    --license Apache-2.0 \
    --out busbar-store-sqlite-plugin-1.6.0-x86_64-linux.tar.gz
```

For local development without a signing key, `busbar-plugin-pack pack
--allow-unsigned` produces a tarball busbar loads only under
`plugins.trust.allow_unsigned: true`.

Drop the resulting tarball into busbar's configured `plugins.dir` and
set:

```yaml
store:
  module: sqlite
  settings: { db_path: /var/lib/busbar/governance.db }
```

— see [`docs/configuration.md`](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md)
for the full store config reference.

## Tests

`cargo test` runs native primitive regressions, bounded historical reader/export tests,
settings validation, and linked/dropped loader conformance. The loader tests reopen
the same dataset and independently inspect the physical schema. Build the plugin
library first with `--features dropped-in`, then set `BUSBAR_PLUGIN_CDYLIB` to the
built artifact to exercise dropped-in conformance.

## License

Licensed **Apache-2.0** ([LICENSE](LICENSE)). Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Governed by our
[Code of Conduct](CODE_OF_CONDUCT.md); security issues go through
[SECURITY.md](SECURITY.md), not public issues.
