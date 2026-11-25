// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the SQLite store on the store kind (`busbar_plugin_abi::Store`, IF §8.1). Every method hands the
//! request bytes (and, for `commit`, the candidate's fingerprint) to the [`Engine`] and returns what it wrote. The
//! store never NEEDs and blocks inside its polls by design (fsync, file locks, `busy_timeout` sleeps), so it
//! declares `F_BLOCKING_FILE` and core runs every entry of it on its store lane.
//!
//! Round 31: `open` is this store's migration. It settles the settings bag, runs the 1.5.5 data step
//! (`migrate::run_location`: one marker read when the file is current, nothing written then), asks the recoverable gate
//! (`h.migrate_admit`) before the first data, DDL or marker write, and only then opens the native file.

use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{level, Digest, Hash, Host, HostExt};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{settled, Full, Out, Reply, Writer, CEIL_OPEN};
use busbar_plugin_abi::{store, Store};

use crate::engine::Engine;
use crate::migrate::{self, Env, Hooks};
use crate::settings;

/// The settings schema describes the current timeout range. During upgrades, `open` also accepts
/// legacy timeout values, clamps or removes them, and returns the canonical bag through CONFIG.
pub(crate) const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// The answer's own bound: one `read` or `scan` page may carry up to the store ceiling (16 MiB).
const OUT_MAX: u64 = crate::engine::OUT_MAX as u64;

/// `read`, `scan`, `commit` and `clock` declare 60 s and `open` (its conversion included) 3,600 s (IF §10.6): lock
/// contention up to `busy_timeout_ms` plus an fsync never reaches the watchdog.
const METHOD_CEILING_US: u64 = 60_000_000;
const OPEN_CEILING_US: u64 = 3_600_000_000;

/// One instance: one native SQLite file.
pub struct SqliteStore {
    engine: Engine,
    /// The canonical bag `open` converted an older one to; `settled` states it back to core.
    canonical: Option<Vec<u8>>,
}

/// The refusal or failure a data-step or open error text stands for (the text's leading word names the class).
pub(crate) fn fail_of(text: String) -> Fail {
    let word = text.split([':', ' ']).next().unwrap_or_default();
    match word {
        "LIVE_WRITER" => Fail::refused_because(refused::R_CONFLICT, text),
        "NEWER" | "UNSUPPORTED" | "UNKNOWN" => Fail::refused_because(refused::R_VERSION, text),
        "CONFIG" => Fail::refused_because(refused::R_CONFIG, text),
        "VERIFY" => Fail::failed_because(failed::F_INTERNAL, text),
        _ => Fail::failed_because(failed::F_UNAVAILABLE, text),
    }
}

fn entropy(h: &Host) -> Result<[u8; 16], String> {
    loop {
        let id = h
            .random::<16>()
            .map_err(|_| "STORE: the host's random source is unavailable".to_owned())?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

impl Open for SqliteStore {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let settled = config.with(settings::settle)?;
        settings::budget_floor(settled.budget)?;
        for line in &settled.lines {
            h.log(level::WARN, line);
        }
        let mut gate = |n: u64| {
            h.migrate_admit(n)
                .map_err(|f| format!("CONFIG: {}", f.text()))
        };
        let mut mint = || entropy(h);
        let mut chain = |prev: &[u8; 32], key: &[u8], value: &[u8]| {
            let mut bytes = Vec::with_capacity(prev.len() + 16 + key.len() + value.len());
            bytes.extend_from_slice(prev);
            for part in [key, value] {
                bytes.extend_from_slice(
                    &u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes(),
                );
                bytes.extend_from_slice(part);
            }
            let mut digest = Digest::empty();
            h.digest_into(Hash::Sha256, &bytes, &mut digest)
                .map_err(|_| "STORE: the host's SHA-256 is unavailable".to_owned())?;
            <[u8; 32]>::try_from(digest.as_slice())
                .map_err(|_| "STORE: the host's SHA-256 is not 32 bytes".to_owned())
        };
        let location = settled.settings.location()?;
        migrate::run_location(
            &location,
            &mut Env {
                gate: &mut gate,
                mint: &mut mint,
                chain: &mut chain,
            },
            &Hooks::NONE,
        )
        .map_err(fail_of)?;
        let engine =
            Engine::open_location(&settled.settings, settled.budget, &mut mint, &location)?;
        if engine.memory {
            h.log(
                level::WARN,
                "SQLite store is in memory: all data will be lost when this process stops",
            );
        }
        Ok(SqliteStore {
            engine,
            canonical: settled.canonical,
        })
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => settled::config(w, bag),
            None => Ok(()),
        }
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        // No endpoint: the store dials nothing (TRANSPORT-SECURITY-POLICY §5: a local file).
        // A db_path spelling open refuses (`mode=ro`, a VFS or locking override) is refused here too, with no I/O:
        // resolving the location is open's.
        // k1: the same floor `open` runs, so `--validate` refuses the budget `open` refuses.
        let settled = settings::settle(config)?;
        settings::budget_floor(settled.budget)?;
        settled.settings.check_location()
    }

    fn describe(d: &mut Describe<'_>) {
        // `FB_ATOMIC_COMMIT` (M17): `Engine::commit` is one BEGIN IMMEDIATE transaction under the connection's
        // mutex; the slot judgement, every fence, the guard and every predicate are read before the first write, and
        // the slot row, the mutations and the generations commit together or roll back (a dropped or failed
        // transaction rolls back). `max_out` is also the per-instance commit bound core sizes a commit by (12b;
        // 16 MiB, above the 256 KiB floor).
        d.facts(store::F_BLOCKING_FILE | store::FB_ATOMIC_COMMIT)
            .schema(SETTINGS_SCHEMA)
            .max_out(OUT_MAX)
            .ref_path("/db_path")
            // A 1.5.5 bag may hold license_key as a secret reference; `open` drops the key (settings.rs).
            .secret_path("/license_key")
            .ceiling_us(store::M_READ, METHOD_CEILING_US)
            .ceiling_us(store::M_SCAN, METHOD_CEILING_US)
            .ceiling_us(store::M_COMMIT, METHOD_CEILING_US)
            .ceiling_us(store::M_CLOCK, METHOD_CEILING_US)
            .ceiling_us(CEIL_OPEN, OPEN_CEILING_US);
    }
}

impl Store for SqliteStore {
    async fn read(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let mut reply = Reply::new();
        req.with(|bytes| self.engine.read(bytes, &mut reply))?;
        Ok(reply)
    }

    async fn scan(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let mut reply = Reply::new();
        req.with(|bytes| self.engine.scan(bytes, &mut reply))?;
        Ok(reply)
    }

    async fn commit(&self, h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
        let mut reply = Reply::new();
        cand.with(|bytes| {
            // input_budget_bytes bounds the work an entry does: an over-budget candidate is refused before the host
            // hashes it (the engine admits again, for its own callers).
            self.engine.admit(bytes)?;
            // The candidate's fingerprint: the digest of exactly what core sent. A retry of the same candidate is
            // the same bytes, so an equal sequence with an equal fingerprint replays its recorded verdict.
            let mut digest = Digest::empty();
            h.digest_into(Hash::Sha256, bytes, &mut digest)?;
            let fp = <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| {
                Fail::failed_because(failed::F_INTERNAL, "the host's SHA-256 is not 32 bytes")
            })?;
            self.engine.commit(bytes, fp, &mut reply)
        })?;
        Ok(reply)
    }

    async fn clock(&self, _h: &'static Host, dataset: ChainBytes) -> Result<Reply, Fail> {
        let mut reply = Reply::new();
        dataset.with(|bytes| self.engine.clock(bytes, &mut reply))?;
        Ok(reply)
    }

    fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
        out.put_pod(store::tag::INFO, &self.engine.info_rec())?;
        Ok(())
    }
}

busbar_plugin_abi::plugin!(Store, SqliteStore, former_names: "sqlite,busbar-store-sqlite-plugin");
