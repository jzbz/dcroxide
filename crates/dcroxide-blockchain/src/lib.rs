// SPDX-License-Identifier: ISC
//! The Decred chain engine, ported from dcrd's `internal/blockchain`
//! at the parity pin recorded in README.md and PARITY.md: the UTXO
//! serialization layer (variable-length quantities, the
//! domain-specific script and amount compression, UTXO entries and
//! their storage format, outpoint keys, and the UTXO set state), the
//! block index and chain views, the difficulty, stake version and
//! agenda threshold-state calculations, sequence locks, block and
//! transaction validation, the treasury and chain state databases, and
//! block processing with its reorganization machinery and
//! notifications.
//!
//! dcrd keeps these in an internal package the test oracle cannot
//! import, so parity is pinned by dcrd's own table-driven test vectors
//! extracted mechanically from the Go test sources, vectors generated
//! inside dcrd's package, plus round-trip property tests.

#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![forbid(unsafe_code)]
// Consensus-observable structures in this crate never depend on
// hash-iteration order: while `std` builds use keyed hash maps/sets
// (`UtxoKeyMap`, `TxHashMap`, `TxHashSet`) for O(1) point lookups and
// sort before persisting, iterating over any hashed container is denied
// here so outputs cannot depend on a per-process hash seed.  Denied here
// rather than workspace-wide because the P2P, RPC and mixing crates
// legitimately iterate over hash maps (see ADR-0008); note the lint
// fires only on `for` loops.
#![deny(clippy::iter_over_hash_type)]
// `clippy::arithmetic_side_effects` (a workspace warning, an error in
// CI) applies here in full: arithmetic that wraps in dcrd is written as
// explicit `wrapping_*` at Go's width, and every other operator carries
// an allow that states the bound it relies on (see ADR-0008).

extern crate alloc;

pub mod agendas;
pub mod blockhashes;
pub mod blockindex;
pub mod chaindb;
pub mod chainio;
pub mod chainview_nodes;
mod checkedmath;
pub mod compress;
pub mod difficulty;
mod error;
pub mod gotime;
mod journalscripts;
pub mod notifications;
mod pkscript;
pub mod preverify;
pub mod process;
mod ruleerror;
#[cfg(any(test, feature = "std"))]
mod scriptpool;
pub mod sequencelock;
pub mod stakever;
pub mod thresholdstate;
pub mod treasurydb;
mod utxoentry;
mod utxoio;
pub mod utxoview;
pub mod validate;

pub use blockhashes::{BlockTxHashes, HashedBlock};
pub use compress::CURRENT_COMPRESSION_VERSION;
pub use error::Error;
pub use pkscript::PkScript;
pub use process::retire_hashed_block;
pub use ruleerror::{RuleError, RuleErrorKind, render_multi_error};
pub use utxoentry::{
    UTXO_STATE_FRESH, UTXO_STATE_MODIFIED, UTXO_STATE_SPENT, UtxoEntry, encode_utxo_flags,
    is_ticket_submission_output,
};
pub use utxoio::{
    UTXO_PREFIX_DB_INFO, UTXO_PREFIX_UTXO_SET, UTXO_PREFIX_UTXO_STATE, UtxoSetState,
    decode_outpoint_key, deserialize_utxo_entry, deserialize_utxo_set_state, outpoint_key,
    read_deserialize_size_of_minimal_outputs, serialize_utxo_entry, serialize_utxo_set_state,
};
