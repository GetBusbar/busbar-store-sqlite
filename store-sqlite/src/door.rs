// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the SQLite store on the typed store trait (`busbar_plugin_sdk::typed::store::Store`, IF §8.1). Every
//! method hands the decoded request (and, for `commit`, the candidate's fingerprint) to the [`Engine`] and returns what
//! it wrote. The store never NEEDs and blocks inside its polls by design (fsync, file locks, `busy_timeout` sleeps), so
//! it declares `BLOCKING_FILE` and core runs every entry of it on its store lane.
//!
//! Round 31: `open` is this store's migration. It settles the settings bag, then `opened` runs the 1.5.5 data step
//! (`migrate::run_location`: one marker read when the file is current, nothing written then), asks the recoverable gate
//! (`migrate_admit`) before the first data, DDL or marker write, and only then opens the native file.

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::typed::store::{
    migrate_admit, ClockRec, CommitReq, Committed, InfoRec, ReadReq, Rows, ScanReq, Store, Values,
    DUR_LOCAL, M_CLOCK, M_COMMIT, M_READ, M_SCAN,
};
use busbar_plugin_sdk::typed::{Ctx, Describe, Endpoints, Full, Plugin, Settled};

use crate::cold;
use crate::engine::Engine;
use crate::migrate::{self, Env, Hooks};
use crate::schema::Location;
use crate::settings::{self, Settings};

/// The settings schema accepts every 1.5.x timeout value core validates before `open`; `open` clamps or
/// removes the ones outside the current range and returns the canonical bag through CONFIG.
pub(crate) const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// The answer's own bound: one `read` or `scan` page may carry up to the store ceiling (16 MiB).
const OUT_MAX: u64 = crate::engine::OUT_MAX as u64;

/// `read`, `scan`, `commit` and `clock` declare 60 s and `open` (its conversion included) 3,600 s (IF §10.6): lock
/// contention up to `busy_timeout_ms` plus an fsync never reaches the watchdog.
const METHOD_CEILING_US: u64 = 60_000_000;
const OPEN_CEILING_US: u64 = 3_600_000_000;
/// The ceiling slot of the first poll of `open` (the SDK's `CEIL_OPEN`).
const CEIL_OPEN: u64 = 1 << 57;

/// One instance: one native SQLite file.
pub struct SqliteStore {
    /// The settled settings and input budget, until `opened` has opened the file.
    pending: Option<(Settings, usize)>,
    /// The opened file.
    engine: Option<Engine>,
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

/// What `opened` runs on the settled location: the owner-only mode check on an existing file, the 1.5.5 data step,
/// then the native open. The mode check comes first, so a group- or world-accessible 1.5.5 file is refused before the
/// data step writes anything.
pub(crate) fn open_store(
    settings: &Settings,
    budget: usize,
    location: &Location,
    env: &mut Env<'_>,
    hooks: &Hooks<'_>,
) -> Result<Engine, Fail> {
    crate::engine::check_existing_private(location)?;
    migrate::run_location(location, env, hooks).map_err(fail_of)?;
    Engine::open_location(settings, budget, &mut *env.mint, location)
}

pub(crate) fn entropy(
    mut draw: impl FnMut() -> Result<[u8; 16], String>,
) -> Result<[u8; 16], String> {
    // A faulty host can report success while repeatedly returning the reserved zero identity.
    for _ in 0..8 {
        let id = draw()?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
    Err(cold::store_text("the host's random source is unavailable"))
}

impl SqliteStore {
    fn engine(&self) -> Result<&Engine, Fail> {
        self.engine
            .as_ref()
            .ok_or_else(|| Fail::failed_because(failed::F_INTERNAL, "the SQLite store is not open"))
    }
}

impl Plugin for SqliteStore {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(cx: Ctx<'static>, config: &[u8]) -> Result<Self, Fail> {
        let settled = settings::settle(config)?;
        settings::budget_floor(settled.budget)?;
        for line in &settled.lines {
            cx.services().log(level::WARN, line);
        }
        Ok(SqliteStore {
            pending: Some((settled.settings, settled.budget)),
            engine: None,
            canonical: settled.canonical,
        })
    }

    async fn opened(self, cx: Ctx<'static>) -> Result<Self, Fail> {
        let mut this = self;
        let Some((settings, budget)) = this.pending.take() else {
            return Ok(this);
        };
        let h = cx.services();
        let mut gate = |n: u64| migrate_admit(cx, n).map_err(|f| cold::config_text(f.text()));
        let mut mint = || entropy(|| cold::random16(h));
        let mut chain =
            |prev: &[u8; 32], key: &[u8], value: &[u8]| cold::chain(h, prev, key, value);
        let location = settings.location()?;
        let engine = open_store(
            &settings,
            budget,
            &location,
            &mut Env {
                gate: &mut gate,
                mint: &mut mint,
                chain: &mut chain,
            },
            &Hooks::for_open(settings.busy_timeout_ms),
        )?;
        if engine.memory {
            h.log(
                level::WARN,
                "SQLite store is in memory: all data will be lost when this process stops",
            );
        }
        this.engine = Some(engine);
        Ok(this)
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => out.config(bag),
            None => Ok(()),
        }
    }

    fn check(_cx: Ctx<'static>, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        // No endpoint: the store dials nothing (TRANSPORT-SECURITY-POLICY §5: a local file).
        // A db_path spelling open refuses (`mode=ro`, a VFS or locking override) is refused here too, with no I/O:
        // resolving the location is open's.
        // k1: the same floor `open` runs, so `--validate` refuses the budget `open` refuses.
        let settled = settings::settle(config)?;
        settings::budget_floor(settled.budget)?;
        settled.settings.check_location()
    }

    fn describe(d: &mut Describe<'_>) {
        // `ATOMIC_COMMIT` (M17): `Engine::commit_candidate` is one BEGIN IMMEDIATE transaction under the connection's
        // mutex; the slot judgement, every fence, the guard and every predicate are read before the first write, and
        // the slot row, the mutations and the generations commit together or roll back (a dropped or failed
        // transaction rolls back). `max_out` is also the per-instance commit bound core sizes a commit by (12b;
        // 16 MiB, above the 256 KiB floor).
        d.max_out(OUT_MAX)
            .ref_path("/db_path")
            .ceiling_us(M_READ, METHOD_CEILING_US)
            .ceiling_us(M_SCAN, METHOD_CEILING_US)
            .ceiling_us(M_COMMIT, METHOD_CEILING_US)
            .ceiling_us(M_CLOCK, METHOD_CEILING_US)
            .ceiling_us(CEIL_OPEN, OPEN_CEILING_US);
    }
}

impl Store for SqliteStore {
    const ATOMIC_COMMIT: bool = true;
    const BLOCKING_FILE: bool = true;

    /// `input_budget_bytes` bounds the work an entry does: an over-budget request is refused before it is decoded,
    /// and a candidate before the host hashes it.
    fn admit(&self, size: usize) -> Result<(), Fail> {
        self.engine()?.admit(size)
    }

    fn info(&self) -> InfoRec {
        match &self.engine {
            Some(engine) => engine.info_rec(),
            None => InfoRec {
                dataset: [0; 16],
                atomic_domain: [0; 16],
                clock_authority: [0; 16],
                physical_version: 0,
                durability: DUR_LOCAL,
            },
        }
    }

    async fn read(&self, _cx: Ctx<'static>, q: ReadReq, out: &mut Values) -> Result<(), Fail> {
        let engine = self.engine()?;
        q.with(|read| engine.read_values(read, out))
    }

    async fn scan(&self, _cx: Ctx<'static>, q: ScanReq, out: &mut Rows) -> Result<(), Fail> {
        let engine = self.engine()?;
        q.with(|scan| engine.scan_rows(scan, out))
    }

    async fn commit(&self, _cx: Ctx<'static>, c: CommitReq) -> Result<Committed, Fail> {
        let engine = self.engine()?;
        // The candidate's fingerprint: the digest of exactly what core sent. A retry of the same candidate is the
        // same bytes, so an equal sequence with an equal fingerprint replays its recorded verdict.
        let fp = c.fingerprint()?;
        c.with(|commit| engine.commit_candidate(commit, fp))
    }

    async fn clock(&self, _cx: Ctx<'static>, dataset: [u8; 16]) -> Result<ClockRec, Fail> {
        self.engine()?.clock_rec(dataset)
    }
}

busbar_plugin_sdk::typed_plugin!(Store, SqliteStore, former_names: "sqlite,busbar-store-sqlite-plugin");
