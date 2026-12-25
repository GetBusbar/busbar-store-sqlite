// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Typed `Store` plugin implementation backed by [`Engine`].
//! Declares `BLOCKING_FILE` so core schedules blocking SQLite I/O (fsync, locks, `busy_timeout`) on the store lane.

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::typed::store::plumbing::CommitSlot;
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

// Accepts legacy 1.5.x timeout ranges so `open` can clamp/strip them and return the canonical config.
pub(crate) const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

const OUT_MAX: u64 = crate::engine::OUT_MAX as u64;

// Ceilings leave headroom for `busy_timeout_ms` + fsync (60 s per op, 3600 s for open/migration).
const METHOD_CEILING_US: u64 = 60_000_000;
const OPEN_CEILING_US: u64 = 3_600_000_000;
const CEIL_OPEN: u64 = 1 << 57;

/// SQLite-backed store plugin instance.
pub struct SqliteStore {
    pending: Option<(Settings, usize)>,
    engine: Option<Engine>,
    canonical: Option<Vec<u8>>,
}

pub(crate) fn fail_of(text: String) -> Fail {
    let word = text.split([':', ' ']).next().unwrap_or_default();
    match word {
        "LIVE_WRITER" => Fail::refused_because(refused::R_CONFLICT, text),
        "NEWER" | "UNSUPPORTED" | "UNKNOWN" => Fail::refused_because(refused::R_VERSION, text),
        "CONFIG" => Fail::refused_because(refused::R_CONFIG, text),
        "VERIFY" | "CORRUPT" => Fail::failed_because(failed::F_INTERNAL, text),
        _ => Fail::failed_because(failed::F_UNAVAILABLE, text),
    }
}

// The data step also makes an existing file private, so it precedes the engine, which refuses a loose one.
pub(crate) fn open_store(
    settings: &Settings,
    budget: usize,
    location: &Location,
    env: &mut Env<'_>,
    hooks: &Hooks<'_>,
) -> Result<Engine, Fail> {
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
        let warn = |line: &str| h.log(level::WARN, line);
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
            &Hooks {
                warn: &warn,
                ..Hooks::for_open(settings.busy_timeout_ms)
            },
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
        // Local file only: no endpoints declared; validate db_path spelling and budget floor without filesystem I/O.
        let settled = settings::settle(config)?;
        settings::budget_floor(settled.budget)?;
        settled.settings.check_location()
    }

    fn describe(d: &mut Describe<'_>) {
        // `Engine::commit_candidate` runs all checks and writes in one `BEGIN IMMEDIATE` transaction.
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
        c.with(|commit| {
            // Fingerprint hashes raw request bytes so identical retries match their recorded slot verdict; a
            // self-fenced commit has no slot row to record it in. Hash before the engine takes its connection.
            let fp = match commit.head.slot {
                CommitSlot::Slotted { .. } => Some(c.fingerprint()?),
                CommitSlot::SelfFenced => None,
            };
            engine.commit_candidate(commit, fp)
        })
    }

    async fn clock(&self, _cx: Ctx<'static>, dataset: [u8; 16]) -> Result<ClockRec, Fail> {
        self.engine()?.clock_rec(dataset)
    }
}

busbar_plugin_sdk::typed_plugin!(Store, SqliteStore, former_names: "sqlite,busbar-store-sqlite-plugin");
