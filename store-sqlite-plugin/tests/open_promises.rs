// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Drives the linked plugin through its real entries on a host that records log lines and migration admissions and
//! can refuse digests: what `open` tells the operator, and what a commit asks of the host.

use std::cell::{Cell, RefCell};

use busbar_plugin_sdk::ffi::host::{ChainBufs, Instance, OpenAnswer, OutLease, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::host::{crypto_status, level, Ctx, Host, HostFns};
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::host_side::watch::{ENTRY_CLOSE, ENTRY_OPEN};
use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_sdk::store as wire;
use busbar_plugin_sdk::types::{Call, RawOut, Status, Str};

/// The entry owner the host serves `random` and `crypto` to.
const SLOT: u32 = 1;
/// `open` draws the dataset first, and draw `n` of this host is `n` repeated.
const DATASET: [u8; 16] = [1; 16];

std::thread_local! {
    static DRAWS: Cell<u8> = const { Cell::new(0) };
    static DIGESTS: Cell<bool> = const { Cell::new(true) };
    static ADMITS: Cell<bool> = const { Cell::new(true) };
    static ASKED: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static LOGGED: RefCell<Vec<(u32, String)>> = const { RefCell::new(Vec::new()) };
}

struct Crypto;

impl HostCrypto for Crypto {
    fn crypto(r: &Req<'_>) -> CryptoOut {
        if !DIGESTS.get() {
            // A failed crypto module, which the SDK answers as FAILED.
            return CryptoOut::status(crypto_status::RNG);
        }
        CryptoOut::written(32, |out| {
            for (i, byte) in r.data.iter().enumerate() {
                out[i % 32] = out[i % 32].wrapping_mul(31).wrapping_add(*byte);
            }
            Ok(())
        })
    }
    fn random(out: &mut [u8]) -> Result<(), u32> {
        DRAWS.set(DRAWS.get() + 1);
        out.fill(DRAWS.get());
        Ok(())
    }
    fn hmac_sha256_parts(_: &[u8], _: &[&[u8]]) -> Result<[u8; 32], u32> {
        Err(crypto_status::UNAVAILABLE)
    }
    fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Err(crypto_status::UNAVAILABLE)
    }
}

extern "C" fn log(_: Ctx<'_>, level: u32, _: u32, line: Str<'_>) {
    LOGGED.with_borrow_mut(|lines| lines.push((level, line.get().to_owned())));
}

extern "C" fn service(_: Ctx<'_>, id: u64, call: &Call<'_>, _: &mut RawOut) -> Status {
    if id == wire::SERVICE_MIGRATE_ADMIT {
        ASKED.with_borrow_mut(|asked| asked.push(call.head().to_vec()));
    }
    match id {
        wire::SERVICE_MIGRATE_ADMIT if ADMITS.get() => Status::OK,
        wire::SERVICE_MIGRATE_ADMIT => Status::REFUSED,
        _ => Status::FAULT,
    }
}

const BASE: Host = host::<Crypto>();

static HOST: Host = Host::new(
    0,
    HostFns {
        log: Some(log),
        service: Some(service),
        ..*BASE.fns()
    },
);

/// One crossing into the plugin, on this thread.
fn cross(entry_index: u8, f: impl FnOnce(&mut OutLease) -> Status) -> Status {
    let mut block = vec![0; 1 << 20];
    entry::guard_fixed(SLOT, entry_index, &mut block, f).expect("the entry ran")
}

/// An open store, closed inside an entry as core closes it.
struct Opened(Option<Instance<wire::Marker>>);

impl Drop for Opened {
    fn drop(&mut self) {
        let instance = self.0.take();
        let _ = entry::guard_fixed(SLOT, ENTRY_CLOSE, &mut [], |_| drop(instance));
    }
}

fn open(settings: &str) -> (Status, Opened) {
    let image = Admitted::linked(&busbar_store_sqlite::PLUGIN).expect("a linked image");
    let mut opened = Opened(None);
    let status = cross(ENTRY_OPEN, |lease| {
        match image.open::<wire::Marker>(&HOST, settings.as_bytes().to_vec(), 0, lease) {
            OpenAnswer::Done(status, instance) => {
                opened.0 = instance;
                status
            }
            OpenAnswer::Chain(_) => Status::NEED,
        }
    });
    (status, opened)
}

fn warned(what: &str) -> bool {
    LOGGED.with_borrow(|lines| {
        lines
            .iter()
            .any(|(at, line)| *at == level::WARN && line.contains(what))
    })
}

/// A commit of one PUT in `slot` (with `seq`), sent through the plugin's commit entry.
fn commit(store: &Opened, slot: u32, seq: u64) -> Status {
    let mut request = Reply::new();
    let head = wire::CandHead {
        id: wire::AttemptId {
            dataset: DATASET,
            writer: [0x11; 16],
            operation: [0x22; 16],
            writer_epoch: 1,
            execution_epoch: 1,
        },
        codec: wire::CODEC_VERSION,
        slot,
        seq,
        guard: wire::TimeGuard {
            flags: 0,
            _r: 0,
            not_before: 0,
            before: 0,
        },
    };
    request
        .put_pod(wire::tag::CAND_HEAD, &head)
        .expect("the head");
    let put = wire::MutationRec {
        namespace: [9; 16],
        tag: wire::MUTATION_PUT,
        key_len: 1,
        exact_length: 0,
    };
    request
        .put_pod_tail(wire::tag::MUTATION, &put, b"kv")
        .expect("the put");
    request.put(wire::tag::RESULT, b"").expect("the result");

    let instance = store.0.as_ref().expect("an open store");
    let mut bufs = ChainBufs::new();
    let at = bufs.push(request.as_bytes().to_vec());
    let method = u8::try_from(wire::slot::commit).expect("a method slot below 56");
    cross(method, |lease| {
        let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
            wire::pack::commit(0, b.get(at), |c| f(c))
        };
        match instance.start(wire::slot::commit, bufs, pack, lease) {
            Started::Done(status) => status,
            Started::Need(_) => Status::NEED,
        }
    })
}

struct Dir(std::path::PathBuf);

impl Dir {
    fn new(case: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sqlite-open-{case}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        Self(dir)
    }

    /// A copy of the 1.5.5 store that holds one recoverable credential, and the settings that name it.
    fn legacy(&self) -> (std::path::PathBuf, String) {
        let path = self.0.join("governance.db");
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../store-sqlite/tests/fixtures/v6-release-1.0.6.db"
        );
        std::fs::copy(fixture, &path).expect("the 1.5.5 fixture");
        let settings = format!(r#"{{"db_path":{:?}}}"#, path.to_str().expect("UTF-8"));
        (path, settings)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
#[test]
fn open_makes_a_loose_155_file_private_and_says_so_at_warn() {
    use std::os::unix::fs::PermissionsExt;

    let dir = Dir::new("loose");
    let (path, settings) = dir.legacy();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (status, store) = open(&settings);
    assert_eq!(
        status,
        Status::OK,
        "a 1.5.5 file with its default mode opens"
    );
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(warned("0600"), "the operator is told the mode was changed");
    drop(store);
}

#[test]
fn a_self_fenced_commit_asks_the_host_for_no_digest() {
    let (status, store) = open(r#"{"db_path":":memory:"}"#);
    assert_eq!(status, Status::OK);
    DIGESTS.set(false);
    assert_eq!(commit(&store, wire::SLOT_SELF_FENCED, 0), Status::OK);
    assert_eq!(
        commit(&store, 0, 1),
        Status::FAILED,
        "a slotted commit records its fingerprint, so it needs the digest"
    );
}

#[test]
fn a_file_the_host_does_not_admit_is_refused_and_left_as_it_was() {
    let dir = Dir::new("refused");
    let (path, settings) = dir.legacy();
    let before = std::fs::read(&path).unwrap();
    ADMITS.set(false);
    let (status, store) = open(&settings);
    assert_eq!(status, Status::REFUSED);
    assert!(store.0.is_none());
    assert_eq!(
        ASKED.take(),
        [1u64.to_le_bytes().to_vec()],
        "asked once, for the file's one recoverable credential"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing was written");
}

#[test]
fn open_warns_of_a_memory_store_and_of_each_dropped_setting() {
    let dir = Dir::new("warns");
    let path = dir.0.join("quiet.db");
    let (status, store) = open(&format!(
        r#"{{"db_path":{:?}}}"#,
        path.to_str().expect("UTF-8")
    ));
    assert_eq!(status, Status::OK);
    let lines = LOGGED.take();
    assert!(
        lines.is_empty(),
        "a new file store warns of nothing: {lines:?}"
    );
    drop(store);

    let (status, _store) = open(r#"{"db_path":":memory:","dbpath":"typo.db"}"#);
    assert_eq!(status, Status::OK);
    assert!(warned("in memory"), "the store says it is not durable");
    assert!(warned("dbpath"), "a mistyped setting is named");
}
