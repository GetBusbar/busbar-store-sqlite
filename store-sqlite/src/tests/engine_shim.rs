// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine's request-bytes entries, for the tests that build wire requests: each decodes as the SDK's store
//! adapter does, runs the engine's typed entry and writes the answer records into a `Reply`.

use super::*;
use busbar_plugin_sdk::typed::store::plumbing;
use busbar_plugin_sdk::typed::store::{Bad, Read, Rows, Scan, Values};

/// Copy each answer record of `bytes` into `out`.
fn copy(bytes: &[u8], out: &mut impl Writer) {
    let mut recs = Records::new(bytes);
    while let Some(rec) = recs.next_rec() {
        let rec = rec.expect("a well-formed answer");
        out.put(rec.tag, rec.body).expect("room");
    }
}

impl Engine {
    pub(crate) fn clock(&self, dataset: &[u8], out: &mut impl Writer) -> Result<(), Fail> {
        let dataset = <[u8; 16]>::try_from(dataset).map_err(|_| Bad::Dataset.fail())?;
        let rec = self.clock_rec(dataset)?;
        out.put_pod(wire::tag::CLOCK, &rec).expect("room");
        Ok(())
    }

    pub(crate) fn read(&self, req: &[u8], out: &mut impl Writer) -> Result<(), Fail> {
        self.admit(req.len())?;
        let read = Read::parse(req)?;
        let mut values = Values::new();
        self.read_values(&read, &mut values)?;
        copy(values.bytes(), out);
        Ok(())
    }

    pub(crate) fn scan(&self, req: &[u8], out: &mut impl Writer) -> Result<(), Fail> {
        self.admit(req.len())?;
        let scan = Scan::parse(req)?;
        let mut rows = Rows::new();
        self.scan_rows(&scan, &mut rows)?;
        copy(rows.bytes(), out);
        Ok(())
    }

    pub(crate) fn commit(
        &self,
        req: &[u8],
        fp: [u8; 32],
        out: &mut impl Writer,
    ) -> Result<(), Fail> {
        self.admit(req.len())?;
        let c = plumbing::try_decode_commit(Records::new(req)).map_err(|e| match e {
            plumbing::PrepareErr::Commit(plumbing::CommitErr::Fault(_)) => Bad::Malformed.fail(),
            plumbing::PrepareErr::Allocation => {
                Fail::failed(busbar_plugin_sdk::fail::failed::F_LIMIT)
            }
            plumbing::PrepareErr::Commit(plumbing::CommitErr::Refused) => Bad::Slot.fail(),
        })?;
        let done = self.commit_candidate(&c, fp)?;
        out.put_pod(wire::tag::COMMITTED, &done).expect("room");
        Ok(())
    }
}
