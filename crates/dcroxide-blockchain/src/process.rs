// SPDX-License-Identifier: ISC

//! Headers-first chain processing from dcrd's
//! `internal/blockchain/process.go`: accepting block headers to the
//! block index with full context-free and positional validation, the
//! known-invalid short circuits, the assumed-valid and old fork
//! rejection checkpoint tracking, and the full block processing path
//! (`ProcessBlock` and the reorganization machinery it drives).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicBool, Ordering};

use dcroxide_chaincfg::{ConsensusDeployment, Params};
use dcroxide_chainhash::Hash;
use dcroxide_wire::BlockHeader;

use dcroxide_gcs::FilterV2;
use dcroxide_stake::ticketdb::UndoTicketData;
use dcroxide_stake::ticketnode::{
    MissedTickets, Node as StakeNode, ParentRestore, StakeNodeParams,
};
use dcroxide_uint256::Uint256;
use dcroxide_wire::{MsgBlock, MsgTx, OutPoint};

use crate::RuleError;
use crate::blockhashes::{
    BlockMerkleLeaves, BlockMerkleRoots, BlockSigOps, BlockTxHashes, BlockTxTypes, HashedBlock,
    SpeculativeFilter,
};
use crate::blockindex::{BlockIndex, BlockStatus, NodeId, NodeStore};
use crate::chainio::SpentTxOut;
use crate::chainview_nodes::{NodeBranchView, NodeChainView};
use crate::gotime::Stopwatch;
use crate::notifications::{
    BlockAcceptedNtfnsData, BlockConnectedNtfnsData, BlockDisconnectedNtfnsData, LogCallback,
    LogLevel, Notification, NotificationCallback, ReorganizationNtfnsData, TicketNotificationsData,
};
use crate::ruleerror::RuleErrorKind;
use crate::stakever::calc_want_height;
use crate::thresholdstate::{ThresholdStateTuple, VoteCounts, agenda_state, state_last_changed};
use crate::utxoentry::UtxoEntry;
use crate::utxoview::{OutPointKey, UtxoKey, UtxoView, count_spent_outputs};
#[cfg(feature = "std")]
use crate::utxoview::{UtxoKeyBuildHasher, UtxoKeyMap, UtxoKeyMapEntry};
use crate::validate::{
    ForkRejection, check_block_header_positional_with_hash, check_block_header_sanity_with_hashes,
};

/// Statistics on the current UTXO set (dcrd `UtxoStats`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoStats {
    /// The number of unspent outputs.
    pub utxos: i64,
    /// The number of distinct transactions with unspent outputs.
    pub transactions: i64,
    /// The serialized size of all entries.
    pub size: i64,
    /// The total amount of all unspent outputs in atoms.
    pub total: i64,
    /// The merkle root of the BLAKE-256 hashes of the serialized
    /// entries, taken in serialized-key order.
    pub serialized_hash: Hash,
}

/// One utxo of the in-memory backend reduced to just what the set
/// statistics need, sorted into serialized-key order before the fold:
/// the key it sorts by, the leaf hash of its serialized entry, that
/// entry's length, its amount, and its transaction hash.
///
/// The entry bytes themselves are hashed on sight and dropped rather
/// than carried, so the sort holds a fixed ~88 bytes per utxo instead
/// of every serialized entry at once.  The database walk needs no rows:
/// it folds each entry as the bucket hands it over, already in order.
type UtxoStatsRow = (Vec<u8>, Hash, i64, i64, [u8; 32]);

fn rule_error(kind: RuleErrorKind, description: impl Into<String>) -> RuleError {
    RuleError {
        kind,
        description: description.into(),
    }
}

/// The proof index for the filter header commitment (dcrd
/// `HeaderCmtFilterIndex`).
pub const HEADER_CMT_FILTER_INDEX: u32 = 0;

/// A merkle tree inclusion proof and associated proof index for a
/// header commitment, letting clients prove the commitment root
/// commits to specific data at the given index (dcrd `HeaderProof`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderProof {
    /// The leaf index the proof is for.
    pub proof_index: u32,
    /// The sibling hashes forming the inclusion proof.
    pub proof_hashes: Vec<Hash>,
}

/// The default maximum UTXO-cache size (450 MiB, in bytes).
const DEFAULT_UTXO_CACHE_MAX_BYTES: u64 = 450 * 1024 * 1024;

#[cfg(feature = "std")]
#[allow(
    dead_code,
    reason = "variants hold owned allocations solely to be dropped off-thread"
)]
enum RetiredDrop {
    Block(Arc<MsgBlock>),
    Bytes(Vec<u8>),
    StakeNode(Arc<StakeNode>),
    HashedBlock(HashedBlock),
}

#[cfg(feature = "std")]
fn drop_sender() -> Option<&'static std::sync::mpsc::SyncSender<RetiredDrop>> {
    static TX: std::sync::OnceLock<Option<std::sync::mpsc::SyncSender<RetiredDrop>>> =
        std::sync::OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<RetiredDrop>(4096);
        std::thread::Builder::new()
            .name("chain-drop".into())
            .spawn(move || {
                while let Ok(item) = rx.recv() {
                    drop(item);
                }
            })
            .ok()
            .map(|_| tx)
    })
    .as_ref()
}

#[cfg(feature = "std")]
#[inline]
fn retire_drop(item: RetiredDrop) {
    if let Some(tx) = drop_sender() {
        let _ = tx.try_send(item);
    }
}

/// Hand a consumed [`HashedBlock`] to the background drop thread so freeing
/// its decoded `MsgBlock` and wire buffer does not stall the block-processing
/// thread.  If the channel is full or `std` is disabled, it is dropped
/// immediately on the calling thread.
pub fn retire_hashed_block(block: HashedBlock) {
    #[cfg(feature = "std")]
    retire_drop(RetiredDrop::HashedBlock(block));
    #[cfg(not(feature = "std"))]
    drop(block);
}

/// The size of an outpoint in dcrd's cache accounting (dcrd
/// `outpointSize`, `unsafe.Sizeof(wire.OutPoint{})` on 64-bit).
const UTXO_CACHE_OUTPOINT_SIZE: u64 = 56;

/// The size of a pointer in dcrd's cache accounting (dcrd
/// `pointerSize`).
const UTXO_CACHE_POINTER_SIZE: u64 = 8;

/// The per-entry map overhead in dcrd's cache accounting (dcrd
/// `mapOverhead`).
const UTXO_CACHE_MAP_OVERHEAD: u64 = 57;

/// The base size of a utxo entry in dcrd's cache accounting (dcrd
/// `baseEntrySize`).
const UTXO_BASE_ENTRY_SIZE: u64 = 56;

/// The fraction of the eviction depth to evict when the cache reaches
/// its maximum size (dcrd `evictionPercentage`).
const UTXO_CACHE_EVICTION_PERCENTAGE: f64 = 0.15;

/// The seconds between periodic cache flushes during the initial
/// chain sync (dcrd `periodicFlushInterval` of two minutes).
const UTXO_PERIODIC_FLUSH_SECS: i64 = 120;

/// The default maximum number of entries in the signature
/// verification cache (dcrd config.go `defaultSigCacheMaxSize`; dcrd
/// sizes the cache by entry count, not bytes).
pub const DEFAULT_SIG_CACHE_MAX_ENTRIES: usize = 100000;

/// The in-memory size of a utxo entry in dcrd's cache accounting
/// (dcrd `UtxoEntry.size`): the base size plus the script and, for
/// ticket submissions, the serialized minimal-outputs data.
fn utxo_entry_size(entry: &UtxoEntry) -> u64 {
    UTXO_BASE_ENTRY_SIZE
        .saturating_add(entry.pk_script().len() as u64)
        .saturating_add(
            entry
                .ticket_minimal_outputs_data()
                .map(|d| d.len() as u64)
                .unwrap_or(0),
        )
}

/// The chain's read-through resolver over its utxo cache and backend
/// (dcrd's utxo viewpoints fetch through `UtxoCache`): single
/// lookups go through [`Chain::fetch_utxo_entry`], and the view's
/// per-block batches go through [`Chain::fetch_utxo_entries_into`],
/// which fills the view's own buffer, so all cache misses of a block
/// read the backend in one database view transaction.  A view
/// asks for a batch through `resolve_batch_into` alone; `resolve_batch`
/// is here so the trait's other form takes the same route.
struct ChainUtxoResolver<'a> {
    chain: &'a Chain,
}

impl crate::utxoview::UtxoResolver for ChainUtxoResolver<'_> {
    fn resolve(&self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        self.chain.fetch_utxo_entry(outpoint)
    }

    fn resolve_batch(&self, outpoints: &[OutPoint]) -> Vec<Option<UtxoEntry>> {
        self.chain.fetch_utxo_entries(outpoints)
    }

    fn resolve_batch_into(&self, outpoints: &[OutPoint], results: &mut Vec<Option<UtxoEntry>>) {
        self.chain.fetch_utxo_entries_into(outpoints, results);
    }
}

/// The buffers the chain fills again for each block a reorganization
/// attaches or detaches, kept from one block to the next: the ones a
/// view fills, the ones the assertion over the connected view fills,
/// and the spend journal the connect builds.  Each used to be
/// allocated anew for every block, the assertion's ticket bytes for
/// every ticket, and freed by the time the block was connected; see
/// [`crate::utxoview::ViewScratch`].
///
/// Nothing is read from a buffer that the block at hand did not put
/// there: the view's buffers and the journal are empty between
/// reorganizations, and the assertion's are emptied by their next use.
/// The buffers are kept however a reorganization returns, so a block
/// that is refused costs the next one nothing.  None of them shrinks:
/// each has room for the largest block a reorganization has worked on
/// so far, attached, detached or refused, and less than twice that
/// where it grew by doubling.
#[derive(Default)]
struct AttachScratch {
    /// The buffers of the view a reorganization works on.
    view: crate::utxoview::ViewScratch,
    /// The buffers of the assertion each attached block's view passes.
    assert: crate::utxoview::AssertScratch,
    /// The spend journal of the block being attached, empty between
    /// reorganizations.
    stxos: Vec<SpentTxOut>,
}

#[cfg(test)]
impl AttachScratch {
    /// The address and capacity of every buffer's allocation, and
    /// how much the buffer holds.
    fn allocations(&self) -> Vec<(&'static str, usize, usize, usize)> {
        let mut all = self.view.allocations().to_vec();
        all.extend(self.assert.allocations());
        all.push((
            "stxos",
            self.stxos.as_ptr().addr(),
            self.stxos.capacity(),
            self.stxos.len(),
        ));
        all
    }
}

/// Number of shards for [`UtxoCacheMap`] under `std`.
///
/// 36 (`9 * 4`) is chosen specifically so that:
/// - resizing or post-flush compaction touches one ~3–7 MiB shard at a time
///   instead of doubling a single monolithic 200–450 MiB table;
/// - at the default 150 MiB `--utxocachemaxsize` (~950k peak entries), each
///   shard holds ~26.4k entries and fits comfortably below `7/8 * 2^15`
///   (28,672), keeping total table footprint ~127 MiB instead of crossing
///   `2^20`/`2^21` power-of-two cliffs.
#[cfg(feature = "std")]
const UTXO_CACHE_SHARDS: usize = 36;

/// The entries of the UTXO cache (the map behind dcrd's
/// `UtxoCache.entries`): a 36-shard keyed `O(1)` hash map under `std`
/// (with post-flush per-shard compaction so `retain()` tombstones never
/// force unneeded table doubling) and a `BTreeMap` in `no_std` builds.
/// Flushes sort the modified entries into outpoint key order before
/// writing to the database.
pub struct UtxoCacheMap {
    #[cfg(feature = "std")]
    shards: alloc::boxed::Box<[UtxoKeyMap<Option<UtxoEntry>>; UTXO_CACHE_SHARDS]>,
    #[cfg(feature = "std")]
    shard_seed: u64,
    #[cfg(feature = "std")]
    len: usize,
    #[cfg(feature = "std")]
    removed_since_compact: [usize; UTXO_CACHE_SHARDS],
    /// Bitmask of shards that may contain modified entries since the last flush.
    #[cfg(feature = "std")]
    dirty_shards: u64,
    /// Bitmask of shards that may contain `None` tombstones, spent entries, or
    /// fresh entries needing eviction/bit clearing on a non-evicting flush.
    #[cfg(feature = "std")]
    tombstone_shards: u64,
    #[cfg(not(feature = "std"))]
    entries: BTreeMap<UtxoKey, Option<UtxoEntry>>,
    #[cfg(not(feature = "std"))]
    dirty_hint: bool,
}

#[cfg_attr(not(feature = "std"), allow(clippy::derivable_impls))]
impl Default for UtxoCacheMap {
    fn default() -> Self {
        #[cfg(feature = "std")]
        {
            use std::hash::BuildHasher;
            let base_seed =
                std::collections::hash_map::RandomState::new().hash_one(0x5554_584f_u64);
            let shard_seed = base_seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let shards_vec: Vec<UtxoKeyMap<Option<UtxoEntry>>> = (0..UTXO_CACHE_SHARDS)
                .map(|i| {
                    let seed =
                        base_seed.wrapping_add((i as u64).wrapping_mul(0x517c_c1b7_2722_0a95));
                    UtxoKeyMap::with_hasher(UtxoKeyBuildHasher::with_seed(seed))
                })
                .collect();
            let shards = shards_vec
                .into_boxed_slice()
                .try_into()
                .expect("exact UTXO cache shard count");
            Self {
                shards,
                shard_seed,
                len: 0,
                removed_since_compact: [0; UTXO_CACHE_SHARDS],
                dirty_shards: 0,
                tombstone_shards: 0,
            }
        }
        #[cfg(not(feature = "std"))]
        {
            Self {
                entries: BTreeMap::new(),
                dirty_hint: false,
            }
        }
    }
}

impl UtxoCacheMap {
    #[cfg(feature = "std")]
    #[inline]
    fn shard_index(&self, key: &OutPointKey) -> usize {
        let (hash, index, tree) = key;
        let mut h = u64::from_le_bytes([
            hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
        ]);
        h ^= u64::from_le_bytes([
            hash[8], hash[9], hash[10], hash[11], hash[12], hash[13], hash[14], hash[15],
        ]);
        h ^= (u64::from(*index) << 8) | u64::from(*tree as u8);
        h ^= self.shard_seed;
        h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        h ^= h >> 32;
        ((h >> 48) as usize).wrapping_mul(UTXO_CACHE_SHARDS) >> 16
    }

    /// The number of outpoints the cache holds a state for.
    #[inline]
    pub fn len(&self) -> usize {
        #[cfg(feature = "std")]
        {
            self.len
        }
        #[cfg(not(feature = "std"))]
        {
            self.entries.len()
        }
    }

    /// Whether the cache holds no outpoint.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the cache holds any state (entry or explicit `None`
    /// tombstone) for `key`.
    #[inline]
    pub(crate) fn contains_key(&self, key: &OutPointKey) -> bool {
        #[cfg(feature = "std")]
        {
            let idx = self.shard_index(key);
            self.shards[idx].contains_key(&UtxoKey(*key))
        }
        #[cfg(not(feature = "std"))]
        {
            self.entries.contains_key(&UtxoKey(*key))
        }
    }

    /// What the cache holds for the outpoint: nothing, an entry, or an
    /// explicit `None` for an output known to be absent from the
    /// backend.
    #[inline]
    pub fn get(&self, key: &OutPointKey) -> Option<&Option<UtxoEntry>> {
        #[cfg(feature = "std")]
        {
            let idx = self.shard_index(key);
            self.shards[idx].get(&UtxoKey(*key))
        }
        #[cfg(not(feature = "std"))]
        {
            self.entries.get(&UtxoKey(*key))
        }
    }

    /// Mutable access to what the cache holds for `key`.
    #[inline]
    pub(crate) fn get_mut(&mut self, key: &OutPointKey) -> Option<&mut Option<UtxoEntry>> {
        #[cfg(feature = "std")]
        {
            let idx = self.shard_index(key);
            let slot = self.shards[idx].get_mut(&UtxoKey(*key))?;
            self.dirty_shards |= 1u64 << idx;
            self.tombstone_shards |= 1u64 << idx;
            Some(slot)
        }
        #[cfg(not(feature = "std"))]
        {
            let slot = self.entries.get_mut(&UtxoKey(*key))?;
            self.dirty_hint = true;
            Some(slot)
        }
    }

    /// Set what the cache holds for the outpoint, returning what it
    /// held before.
    #[inline]
    pub fn insert(
        &mut self,
        key: OutPointKey,
        entry: Option<UtxoEntry>,
    ) -> Option<Option<UtxoEntry>> {
        let is_dirty = entry.as_ref().is_some_and(UtxoEntry::is_modified);
        #[cfg(feature = "std")]
        {
            let idx = self.shard_index(&key);
            if is_dirty {
                self.dirty_shards |= 1u64 << idx;
            }
            if entry.as_ref().is_none_or(|e| e.is_spent() || e.is_fresh()) {
                self.tombstone_shards |= 1u64 << idx;
            }
            let prev = self.shards[idx].insert(UtxoKey(key), entry);
            if prev.is_none() {
                self.len = self.len.saturating_add(1);
            }
            prev
        }
        #[cfg(not(feature = "std"))]
        {
            if is_dirty {
                self.dirty_hint = true;
            }
            self.entries.insert(UtxoKey(key), entry)
        }
    }

    /// Return a mutable reference to `key`'s slot, inserting `None` if
    /// absent (one map probe for lookup and store).
    #[inline]
    pub(crate) fn get_or_insert_none(&mut self, key: OutPointKey) -> &mut Option<UtxoEntry> {
        #[cfg(feature = "std")]
        {
            let idx = self.shard_index(&key);
            self.dirty_shards |= 1u64 << idx;
            self.tombstone_shards |= 1u64 << idx;
            match self.shards[idx].entry(UtxoKey(key)) {
                UtxoKeyMapEntry::Occupied(slot) => slot.into_mut(),
                UtxoKeyMapEntry::Vacant(slot) => {
                    self.len = self.len.saturating_add(1);
                    slot.insert(None)
                }
            }
        }
        #[cfg(not(feature = "std"))]
        {
            self.dirty_hint = true;
            self.entries.entry(UtxoKey(key)).or_insert(None)
        }
    }

    /// Insert `entry()` only when `key` is currently absent, returning
    /// `true` if inserted.
    #[inline]
    pub(crate) fn insert_if_vacant(
        &mut self,
        key: OutPointKey,
        entry: impl FnOnce() -> Option<UtxoEntry>,
    ) -> bool {
        #[cfg(feature = "std")]
        {
            let idx = self.shard_index(&key);
            if let UtxoKeyMapEntry::Vacant(slot) = self.shards[idx].entry(UtxoKey(key)) {
                let val = entry();
                if val.as_ref().is_some_and(UtxoEntry::is_modified) {
                    self.dirty_shards |= 1u64 << idx;
                }
                if val.as_ref().is_none_or(|e| e.is_spent() || e.is_fresh()) {
                    self.tombstone_shards |= 1u64 << idx;
                }
                self.len = self.len.saturating_add(1);
                slot.insert(val);
                true
            } else {
                false
            }
        }
        #[cfg(not(feature = "std"))]
        {
            if let alloc::collections::btree_map::Entry::Vacant(slot) =
                self.entries.entry(UtxoKey(key))
            {
                let val = entry();
                if val.as_ref().is_some_and(UtxoEntry::is_modified) {
                    self.dirty_hint = true;
                }
                slot.insert(val);
                true
            } else {
                false
            }
        }
    }

    /// Whether any shard may hold modified entries since the last flush.
    #[inline]
    pub(crate) fn has_dirty(&self) -> bool {
        #[cfg(feature = "std")]
        {
            self.dirty_shards != 0
        }
        #[cfg(not(feature = "std"))]
        {
            self.dirty_hint
        }
    }

    /// Clear all dirty-shard hints after a flush clears every entry's
    /// `UTXO_STATE_MODIFIED` bit.
    #[inline]
    pub(crate) fn clear_dirty_hints(&mut self) {
        #[cfg(feature = "std")]
        {
            self.dirty_shards = 0;
            self.tombstone_shards = 0;
        }
        #[cfg(not(feature = "std"))]
        {
            self.dirty_hint = false;
        }
    }

    /// Iterate only shards marked dirty (skipping untouched shards on
    /// frequent single-block caught-up flushes).
    pub(crate) fn iter_dirty_shards(&self) -> impl Iterator<Item = (&UtxoKey, &Option<UtxoEntry>)> {
        #[cfg(feature = "std")]
        {
            let mask = self.dirty_shards;
            self.shards
                .iter()
                .enumerate()
                .filter(move |(idx, _)| (mask & (1u64 << idx)) != 0)
                .flat_map(|(_, shard)| shard.iter())
        }
        #[cfg(not(feature = "std"))]
        {
            let dirty = self.dirty_hint;
            self.entries.iter().filter(move |_| dirty)
        }
    }

    /// Retain entries matching `keep`, compacting any shard that evicted
    /// entries under `std` so hashbrown `DELETED` tombstones cannot
    /// accumulate across flushes into an unneeded table doubling.
    pub(crate) fn retain_and_compact(
        &mut self,
        #[cfg_attr(not(feature = "std"), allow(unused_mut))] mut keep: impl FnMut(
            &UtxoKey,
            &mut Option<UtxoEntry>,
        ) -> bool,
    ) {
        #[cfg(feature = "std")]
        {
            let mut total_len = 0usize;
            for (shard, removed) in self
                .shards
                .iter_mut()
                .zip(self.removed_since_compact.iter_mut())
            {
                let before = shard.len();
                shard.retain(|k, v| keep(k, v));
                let after = shard.len();
                total_len = total_len.saturating_add(after);
                let evicted = before.saturating_sub(after);
                *removed = removed.saturating_add(evicted);
                // Rehash a shard once cumulative evictions reach 1/16 of its
                // live entries (minimum 32) or when it empties completely,
                // amortizing compaction across single-block caught-up flushes
                // while still preventing hashbrown tombstone buildup.
                if (after == 0 && before > 0) || *removed >= (after / 16).max(32) {
                    let mut fresh =
                        UtxoKeyMap::with_capacity_and_hasher(after, shard.hasher().clone());
                    fresh.extend(shard.drain());
                    *shard = fresh;
                    *removed = 0;
                }
            }
            self.len = total_len;
        }
        #[cfg(not(feature = "std"))]
        {
            self.entries.retain(keep);
        }
    }

    /// Like [`Self::retain_and_compact`], but under `std` visits only shards
    /// that may contain modified entries, fresh entries, spent entries, or
    /// `None` tombstones (`dirty_shards | tombstone_shards`).  Used when
    /// `eviction_height == 0` so steady-state single-block flushes skip
    /// untouched shards.
    pub(crate) fn retain_dirty_and_compact(
        &mut self,
        #[cfg_attr(not(feature = "std"), allow(unused_mut))] mut keep: impl FnMut(
            &UtxoKey,
            &mut Option<UtxoEntry>,
        ) -> bool,
    ) {
        #[cfg(feature = "std")]
        {
            let mut bits = self.dirty_shards | self.tombstone_shards;
            if bits == 0 {
                return;
            }
            let mut total_len = self.len;
            while bits != 0 {
                let idx = bits.trailing_zeros() as usize;
                bits &= bits.wrapping_sub(1);
                let shard = &mut self.shards[idx];
                let removed = &mut self.removed_since_compact[idx];
                let before = shard.len();
                shard.retain(|k, v| keep(k, v));
                let after = shard.len();
                let evicted = before.saturating_sub(after);
                total_len = total_len.saturating_sub(evicted);
                *removed = removed.saturating_add(evicted);
                if (after == 0 && before > 0) || *removed >= (after / 16).max(32) {
                    let mut fresh =
                        UtxoKeyMap::with_capacity_and_hasher(after, shard.hasher().clone());
                    fresh.extend(shard.drain());
                    *shard = fresh;
                    *removed = 0;
                }
            }
            self.len = total_len;
        }
        #[cfg(not(feature = "std"))]
        {
            self.entries.retain(keep);
        }
    }

    /// Iterate over all `(UtxoKey, Option<UtxoEntry>)` slots in the cache.
    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&UtxoKey, &Option<UtxoEntry>)> {
        #[cfg(feature = "std")]
        {
            self.shards.iter().flat_map(|shard| shard.iter())
        }
        #[cfg(not(feature = "std"))]
        {
            self.entries.iter()
        }
    }

    /// Iterate over all keys in the cache (tests).
    #[cfg(test)]
    pub(crate) fn keys(&self) -> impl Iterator<Item = &UtxoKey> {
        self.iter().map(|(k, _)| k)
    }

    /// Total hash-table bucket capacity across all shards (tests).
    #[cfg(all(test, feature = "std"))]
    pub(crate) fn total_capacity(&self) -> usize {
        self.shards.iter().map(|s| s.capacity()).sum()
    }
}

/// Test hooks on the UTXO cache flushes, in the place of the wrapper
/// dcrd's tests put around its cache (`testUtxoCache`,
/// `utxocache_test.go:200-235`); see [`Chain::utxo_flush_test_hooks`].
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct UtxoFlushTestHooks {
    /// Skip every cache flush, a forced one included, as dcrd's test
    /// cache does while its `disableFlush` is set
    /// (`utxocache_test.go:215-218`): after a connect, the forced ones
    /// after a disconnect, on latching to current and for the UTXO set
    /// statistics, and those of the startup catch-up.  dcrd's shutdown
    /// flush also goes through `MaybeFlush` (`utxocache.go:1083`), so
    /// its test cache skips that one too; the port's writes the block
    /// index in the same transaction and is not skipped, which no test
    /// that sets the switch reaches, since none shuts the chain down.
    pub disabled: bool,
    /// When set, the hash and height of the block every completed flush
    /// recorded as the utxo set state, in order.
    pub log: Option<Vec<(Hash, u32)>>,
}

/// How a utxo cache flush ends once its rows and the set state are
/// committed ([`Chain::maybe_flush_utxo_cache`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UtxoFlushEnd {
    /// Only the size limit tripped it: its rows wait in the database's
    /// write cache for the next durable commit.
    Commit,
    /// The periodic interval came due: the database is asked for a
    /// durable commit that may be made on a thread of its own
    /// (`Database::flush_in_background`).
    Periodic,
    /// It was forced: a durable database flush is made before it returns
    /// (`Database::flush`).
    Durable,
}

/// What a processing call files for the block it is processing
/// (`Chain::accepted_tx_hashes`): the `blocks` mirror's own `Arc` of the
/// block, its transaction hashes, the hash of its header, when it
/// arrived with them its counts of signature operations, the
/// classification of its transactions, and any pre-verified script
/// verdicts attached to that exact block allocation.
struct AcceptedHashes {
    block: Arc<MsgBlock>,
    tx_hashes: Arc<BlockTxHashes>,
    block_hash: Hash,
    lottery_iv: Option<Hash>,
    sig_ops: Option<BlockSigOps>,
    tx_types: Arc<BlockTxTypes>,
    reg_outputs_stake_op_clean: Option<(bool, bool)>,
    speculative_filter: Option<Arc<SpeculativeFilter>>,
}

/// Reusable scratch buffers for [`Chain::fetch_utxo_entries_into`].
#[derive(Default)]
struct UtxoFetchScratch {
    missing: Vec<usize>,
    miss_outpoints: Vec<OutPoint>,
    fetched: Vec<Option<UtxoEntry>>,
}

/// A committed filter as the chain's recent window shares it
/// ([`Chain::filters`]).
pub type SharedFilter = Arc<FilterV2>;

/// The growing chain state: the block tree arena and index together
/// with the chain state and configuration (the subset of dcrd's
/// `BlockChain` struct this port reads).  dcrd's locks are not
/// reproduced -- the daemon holds one mutex over the whole chain --
/// but its database flush points are.
pub struct Chain {
    /// The block tree arena.
    pub store: NodeStore,
    /// The block index over the arena.
    pub index: BlockIndex,
    /// The assumed valid block hash from configuration (dcrd
    /// `config.AssumeValid`); the zero hash disables it.
    pub assume_valid: Hash,
    /// The block node for the assumed valid block once its header is
    /// known.
    pub assume_valid_node: Option<NodeId>,
    /// The block to treat as the checkpoint for rejecting old forks,
    /// once discovered.
    pub reject_forks_checkpoint: Option<NodeId>,
    /// Whether old fork rejection semantics are disabled.
    pub allow_old_forks: bool,
    /// The expected number of blocks in two weeks, cached from the
    /// target block time.
    pub expected_blocks_in_two_weeks: i64,

    /// The view of the current best chain.
    pub best_chain: NodeChainView,
    /// Full block data by block hash: a recent-window mirror of the
    /// blocks stored in the database, standing in for dcrd's recent
    /// block cache.  Every block is stored to the database when its
    /// data is accepted; the mirror keeps only the recent ones (see
    /// [`Chain::MIN_MEMORY_STAKE_NODES`]), and older ones are read back
    /// from the database.  Without a database it is the only copy and is
    /// never evicted.  The blocks are shared as `Arc`s so the connect
    /// path hands the mirror's copy to the attach loop and to the
    /// notifications instead of copying it, like dcrd sharing one
    /// `*dcrutil.Block` from its cache.
    pub blocks: BTreeMap<[u8; 32], Arc<MsgBlock>>,
    /// Per-height ticket undo data for main chain blocks: a
    /// recent-window mirror of dcrd's ticket database undo rows, which
    /// `connect_block` writes through `WriteConnectedBestNode`; evicted
    /// with the other mirrors and read back from the database past the
    /// window.
    pub stake_undo: BTreeMap<i64, Vec<UndoTicketData>>,
    /// Per-height maturing ticket hashes for main chain blocks: the
    /// recent-window mirror of dcrd's ticket database new tickets rows,
    /// kept like [`Chain::stake_undo`].
    pub stake_new_tickets: BTreeMap<i64, Vec<dcroxide_chainhash::Hash>>,
    /// The ticket purchases of recently accepted blocks by block hash:
    /// what [`Chain::maybe_fetch_new_tickets`] takes from the block
    /// `ticket_maturity` below a node.  That block's body has left the
    /// recent window by then during initial sync (dcrd's recent block
    /// cache holds twelve), so the lookup used to read it back from the
    /// block files, checksum it and decode it whole on every connect, to
    /// list about five hashes.  An entry is that same list, computed
    /// from the block when its data is accepted -- after its merkle
    /// roots were checked, so the hash it is filed under commits to its
    /// stake transactions.  A lookup that misses reads the block as
    /// before.
    pub ticket_purchases: BTreeMap<[u8; 32], Vec<dcroxide_chainhash::Hash>>,
    /// The keys of [`Chain::ticket_purchases`] in arrival order, oldest
    /// first, so it holds the last `2 * ticket_maturity` blocks accepted.
    ticket_purchase_order: VecDeque<[u8; 32]>,
    /// How many [`Chain::maybe_fetch_new_tickets`] lookups found no
    /// entry and read the block instead.
    pub ticket_purchase_misses: u64,

    /// The flushed UTXO set by outpoint for chains WITHOUT a backing
    /// database: the in-memory utxo backend the pure differential-test
    /// chains flush into.  Database-backed chains never touch it —
    /// their backend is the utxo set bucket on disk, read through
    /// [`Self::fetch_utxo_entry`] exactly as dcrd's cache reads its
    /// leveldb backend.
    pub utxo_backend: BTreeMap<OutPointKey, UtxoEntry>,
    /// The UTXO cache with dcrd's exact `UtxoCache` semantics: a
    /// read-through cache over the backend (misses are cached, missing
    /// outputs negatively cached) and a write-back cache for the
    /// connect/disconnect paths.  Fresh entries have never been
    /// flushed, spent non-fresh entries are retained as tombstones
    /// until the next flush, and an explicit `None` marks an output
    /// known to be absent from the backend.  These distinctions decide
    /// what the cache holds and what each flush writes to the backend.
    /// Interior mutability lets `&self` reads cache their misses like
    /// dcrd's mutex-guarded cache does.
    pub utxo_cache: RefCell<UtxoCacheMap>,
    /// The transaction spend journal by block hash, in dcrd's
    /// serialized journal format: a recent-window mirror of dcrd's
    /// spend journal bucket, which `connect_block` writes; evicted with
    /// the other mirrors and read back from the database past the
    /// window.  The serialization is deliberately round tripped because
    /// dcrd reconstructs the spent entries' heights and indexes from the
    /// spending inputs' fraud proofs on load.
    pub spend_journal: BTreeMap<[u8; 32], Vec<u8>>,
    /// The version 2 GCS filters by block hash; like dcrd, filters
    /// are intentionally not removed on disconnect.  Shared, so a
    /// reader holding the chain lock takes a filter without copying it.
    pub filters: BTreeMap<[u8; 32], SharedFilter>,
    /// The header commitment merkle tree leaves by block hash.
    pub header_commitments: BTreeMap<[u8; 32], Vec<Hash>>,
    /// The best chain state snapshot.
    pub state_snapshot: BestState,
    /// Whether several validation checks are skipped for bulk imports
    /// (dcrd `bulkImportMode`).
    pub bulk_import_mode: bool,
    /// Test hooks on the UTXO cache flushes, which tests use to turn
    /// flushing off and to see where the cache flushed, as dcrd's
    /// disapproval scenarios do (`common_test.go:1044-1079`).  The
    /// node leaves them at their defaults.
    #[doc(hidden)]
    pub utxo_flush_test_hooks: UtxoFlushTestHooks,
    /// The periodic clock reading of the last prune of the in-memory
    /// state (dcrd `chainPruner.lastPruneTime`); see
    /// [`Chain::periodic_clock`].  `None` only before a chain with no
    /// monotonic clock first observes the adjusted time.
    last_prune_nanos: Option<i64>,
    /// The pruning interval in seconds — the target block time (dcrd
    /// `chainPruner.pruningInterval`).
    prune_interval_secs: i64,
    /// The maximum size in bytes the UTXO cache may reach before a
    /// flush and eviction are required (dcrd's `utxoCache.maxSize`
    /// from `--utxocachemaxsize`).
    utxo_cache_max_bytes: u64,
    /// The total size of all utxo entries in the cache in bytes (dcrd
    /// `totalEntrySize`), updated as entries enter and leave.  A cell
    /// because `&self` reads cache their misses.
    utxo_total_entry_size: Cell<u64>,
    /// The cache hit counter (dcrd `hits`).
    utxo_cache_hits: Cell<u64>,
    /// The cache miss counter (dcrd `misses`).
    utxo_cache_misses: Cell<u64>,
    /// The block hash of the last utxo cache flush (dcrd
    /// `lastFlushHash`), compared against the backend's recorded utxo
    /// set state on startup.
    utxo_last_flush_hash: Hash,
    /// The periodic clock reading at which the chain finished writing
    /// the last utxo cache flush known to be in a durable commit of the
    /// database; see [`Chain::periodic_clock`].  dcrd's `lastFlushTime`
    /// is stamped by every flush (`utxocache.go:769`), and every dcrd
    /// flush follows a durable flush of the block database
    /// (`utxocache.go:722`).  Here a flush leaves its rows in the
    /// database's write cache unless it was forced, and moves the stamp
    /// only once a durable commit has carried them
    /// ([`Chain::utxo_settle_durable`]): the forced flush's own, the
    /// commit the periodic flush asks for, or any the write cache makes
    /// on its own after a flush the size limit tripped.  So the periodic
    /// interval counts from the last flush a crash cannot lose, and
    /// still from the time that flush was written, not from the time
    /// its commit landed.  `None` only before a chain with no monotonic
    /// clock first observes the adjusted time.
    utxo_last_durable_flush_nanos: Option<i64>,
    /// The utxo cache flushes whose rows and set state are committed and
    /// not yet known durable, oldest first: for each, the database's
    /// commit mark once its transaction had committed, and the periodic
    /// clock reading at which the chain had finished writing it.
    /// [`Chain::utxo_settle_durable`] takes them off as durable commits
    /// carry them.  Emptied by every forced flush.
    utxo_awaiting_durable: VecDeque<(dcroxide_database::CommitMark, Option<i64>)>,
    /// The mark of the periodic flush whose commit the database may still
    /// be making on a thread of its own
    /// (`Database::flush_in_background`): while it is set no periodic
    /// flush is due, or every block connected meanwhile would ask for
    /// another and wait for this one's commit to end.
    utxo_periodic_awaiting: Option<dcroxide_database::CommitMark>,
    /// The block height of the last cache eviction (dcrd
    /// `lastEvictionHeight`).
    utxo_last_eviction_height: u32,
    /// The adjusted unix time of the processing call in flight, for the
    /// is-current check (and the periodic jobs' clock when there is no
    /// monotonic one).
    utxo_clock_unix: i64,
    /// Whether a processing call has handed in the adjusted time yet.
    /// Until one has, a chain with no monotonic clock has no periodic
    /// clock to read (see [`Chain::periodic_now`]).
    adjusted_time_observed: bool,
    /// Whether the chain has latched to believing it is current.
    pub is_current_latch: bool,
    /// The minimum known cumulative chain work from the parameters.
    pub min_known_work: Option<Uint256>,
    /// The backing database when the chain is persistent.
    pub db: Option<dcroxide_database::Database>,
    /// The treasury state rows by block hash: a recent-window mirror
    /// of dcrd's treasury bucket, evicted with the other mirrors and
    /// read through the database fallback beyond it (the whole bucket
    /// for chains without a database).
    pub treasury_state: BTreeMap<[u8; 32], crate::treasurydb::TreasuryState>,
    /// Bounded FIFO summary cache `(balance, net_value)` for treasury rows
    /// evicted from `treasury_state` during IBD parent pruning, keeping
    /// `calculate_treasury_balance`'s `coinbase_maturity` lookback in memory
    /// without opening two `db.view` transactions per post-DCP0006 block.
    treasury_balance_cache: BTreeMap<[u8; 32], (i64, i64)>,
    /// Insertion order for [`Self::treasury_balance_cache`] eviction.
    treasury_balance_cache_order: VecDeque<[u8; 32]>,
    /// Bounded FIFO cache of decoded treasury spend votes `(tspend_hash, vote_bits)`
    /// for blocks evicted from `blocks` during IBD so `tspend_vote_window` avoids
    /// re-reading up to `TVI * multiplier` full block bodies from disk.
    treasury_votes_cache: BTreeMap<[u8; 32], Arc<[(Hash, u8)]>>,
    /// Insertion order for [`Self::treasury_votes_cache`] eviction.
    treasury_votes_cache_order: VecDeque<[u8; 32]>,
    /// Shared empty slice for blocks containing no treasury spend votes.
    empty_treasury_votes: Arc<[(Hash, u8)]>,
    /// The blocks each treasury spend was mined in: the in-memory
    /// mirror of dcrd's tspend bucket.
    pub tspend_blocks: BTreeMap<[u8; 32], Vec<Hash>>,
    /// The floor for treasury expenditure limits per DCP0013.
    pub treasury_spend_limit_floor: i64,
    /// The chain event callback (dcrd `BlockChain.notifications`);
    /// invoked synchronously from the processing paths when installed.
    notifications: Option<crate::notifications::NotificationCallback>,
    /// The package log sink (dcrd's `internal/blockchain` package
    /// `log`, installed by its `UseLogger`).  `None` is dcrd's
    /// `slog.Disabled` default, under which the package logs nothing.
    log_sink: Option<LogCallback>,
    /// The shared signature verification cache threaded into every
    /// script engine the connect and mempool paths create (dcrd wires
    /// `s.sigCache` into `blockchain.Config.SigCache`).  Defaults to
    /// a [`DEFAULT_SIG_CACHE_MAX_ENTRIES`]-entry cache; `None`
    /// verifies every signature directly.  Shared behind an `Arc` so
    /// the daemon's mempool seams reuse the same cache.
    pub sig_cache: Option<Arc<dcroxide_txscript::SigCache>>,
    /// The blocks that recently passed the contextual checks (dcrd
    /// `recentContextChecks`).
    recent_context_checks: LruHashSet,
    /// The blocks whose header has recently been definitively proven to
    /// commit to their data (dcrd `recentMerkleChecks`).
    recent_merkle_checks: LruHashSet,
    /// The transaction hashes of the block a processing call
    /// (`process_block` or its shared or hashed form) is processing,
    /// beside the `blocks` mirror's own `Arc` of that block, from the
    /// moment its data is accepted until the call returns: the hashes
    /// the call computed from the block, or the ones the block arrived
    /// with.  The connect that follows in the same call takes them from
    /// here -- for that very allocation only (`tx_hashes_for` compares
    /// the pointers), never by block hash.  The processing call empties
    /// it on entry and again on every return, so it is empty outside
    /// that call.
    ///
    /// The third member is the hash of that block's header: the one the
    /// processing call computed from it or the block arrived with.  Two
    /// steps that follow in the same call read it for that very
    /// allocation (`accepted_block_hash`), where they would otherwise
    /// hash the header again: the contextual checks made as the block is
    /// accepted, and the filter lookup made as a block that needs no
    /// full validation is attached.
    ///
    /// The fourth member is the block's counts of signature operations
    /// when it arrived with them in a [`HashedBlock`], and `None` when
    /// it did not.  The contextual checks made as that very allocation
    /// is accepted read them (`accepted_block_sig_ops`), and count the
    /// block themselves only when the count the treasury agenda selects
    /// is over the limit.
    ///
    /// The fifth member is the stake classification of every transaction
    /// of that block (`BlockTxTypes`), made where the hashes are filed, on
    /// the thread that processes the block.  The contextual checks made as
    /// that very allocation is accepted and the connect that follows read
    /// it (`accepted_block_tx_types`, `tx_types_for`), where dcrd
    /// classifies each transaction at each step that reads its type.
    accepted_tx_hashes: Option<AcceptedHashes>,
    /// The buffers each attached block fills, kept between blocks.
    attach_scratch: AttachScratch,
    /// Reusable scratch buffers for batched UTXO cache-miss lookups.
    utxo_fetch_scratch: RefCell<UtxoFetchScratch>,
    /// Reusable scratch buffers for in-place stake-node connection.
    stake_connect_scratch: dcroxide_stake::ticketnode::ConnectScratch,
    /// How many connects hashed their block's transactions again
    /// because the block was not the one being processed: the other
    /// blocks a reorganization attaches, a block linked by a later
    /// block's data, an invalidate or reconsider.
    pub tx_hash_recomputes: u64,
    /// How many arriving blocks the chain hashed itself as it processed
    /// them: every block that passed the header checks and did not
    /// arrive with its hashes in a [`HashedBlock`].
    pub arrivals_hashed: u64,
    /// How many arriving blocks the chain made the data sanity checks of
    /// itself as it processed them: every block that reached those
    /// checks without a verdict reached, before it arrived, with the
    /// values of the parameters it was processed with
    /// ([`HashedBlock::check_data_sanity`]).
    pub arrivals_checked: u64,
    /// The shutdown interrupt (dcrd `BlockChain.interrupt`, its
    /// context's `Done` channel), set at open from
    /// [`OpenConfig::interrupt`].  The startup UTXO catch-up checks it,
    /// as dcrd's `UtxoCache.Initialize` does, and so do the
    /// reorganization loops, as dcrd's `reorganizeChain` and
    /// `reorganizeChainInternal` do.
    interrupt: Option<Arc<AtomicBool>>,
    /// The periodic clock reading of the last prune of the cached
    /// chain tips (dcrd `blockIndex.cachedTipsLastPruned`); see
    /// [`Chain::periodic_clock`].  `None` only before a chain with no
    /// monotonic clock first observes the adjusted time.
    cached_tips_last_pruned_nanos: Option<i64>,
    /// The clock the three periodic jobs are timed on: the chain
    /// pruner, the utxo cache's periodic flush and the cached-tip
    /// prune.  dcrd times each with `time.Now()` differences
    /// (`prune.go:82-84`, `utxocache.go:678`, `blockindex.go:1061`),
    /// which Go takes from the monotonic clock, so a step of the wall
    /// clock or of the median time offset neither stalls nor hastens
    /// them; this defaults to [`crate::gotime::monotonic_nanos`].  A
    /// build without `std` has no clock, and there the adjusted time of
    /// the processing call in flight stands in (see
    /// [`Chain::periodic_now`]).  Tests swap in a clock they
    /// drive, as dcrd's `UtxoCache.timeNow` lets its tests do.
    periodic_clock: fn() -> Option<i64>,
}

/// A block on its way into the chain, as the caller of
/// [`Chain::process_block`], [`Chain::process_shared_block`] or
/// [`Chain::process_hashed_block`] holds it.
///
/// dcrd's `ProcessBlock` takes a `*dcrutil.Block` and caches that very
/// pointer (`process.go:571`).  A caller here either lends the block and
/// keeps its own, in which case the `blocks` mirror gets a copy, or
/// shares the allocation, in which case the mirror holds the same one and
/// nothing is copied.  A shared block may arrive with its hashes, and
/// then also with the bytes it was decoded from, as its record for the
/// block files ([`HashedBlock::record`]).
#[derive(Clone, Copy)]
enum ArrivingBlock<'a> {
    /// The caller keeps the block.
    Borrowed(&'a MsgBlock),
    /// The caller shares the block by reference count.
    Shared(&'a Arc<MsgBlock>),
    /// The caller shares the block and has hashed it.
    Hashed(&'a HashedBlock),
}

impl<'a> ArrivingBlock<'a> {
    /// The block, to read.
    fn block(self) -> &'a MsgBlock {
        match self {
            ArrivingBlock::Borrowed(block) => block,
            ArrivingBlock::Shared(block) => block,
            ArrivingBlock::Hashed(hashed) => hashed.block(),
        }
    }

    /// The `Arc` the `blocks` mirror holds for the block: the caller's
    /// allocation when it arrived shared, and otherwise a copy made here.
    fn shared(self) -> Arc<MsgBlock> {
        match self {
            ArrivingBlock::Borrowed(block) => Arc::new(block.clone()),
            ArrivingBlock::Shared(block) => Arc::clone(block),
            ArrivingBlock::Hashed(hashed) => Arc::clone(hashed.block()),
        }
    }

    /// The hashes the block arrived with, if it arrived with any.  They
    /// are read out of the value that owns the block, so they cannot be
    /// another block's.
    fn hashed(self) -> Option<&'a HashedBlock> {
        match self {
            ArrivingBlock::Borrowed(_) | ArrivingBlock::Shared(_) => None,
            ArrivingBlock::Hashed(hashed) => Some(hashed),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// The hashes the last block data accepted on this thread was filed
    /// with (`Chain::accepted_tx_hashes`), by address; null when it was
    /// filed with none.  It exists in this crate's unit-test builds
    /// only, where a test compares the address with that of the hashes
    /// a batch of the script pool held, to tell that the pool was handed
    /// the filed hashes themselves and not an equal copy.  Nothing is
    /// ever read through it.
    static FILED_TX_HASHES: core::cell::Cell<*const BlockTxHashes> =
        const { core::cell::Cell::new(core::ptr::null()) };
}

/// Nanoseconds per second, for the periodic intervals.
const NANOS_PER_SEC: i64 = 1_000_000_000;

/// The time between prunes of the cached chain tips, in seconds (dcrd
/// `cachedTipsPruneInterval`, `blockindex.go:50-52`).
const CACHED_TIPS_PRUNE_INTERVAL_SECS: i64 = 5 * 60;

/// The number of recent successful contextual block checks tracked
/// (dcrd `contextCheckCacheSize`, `chain.go:48-50`).
const CONTEXT_CHECK_CACHE_SIZE: usize = 25;

/// The number of recent blocks whose header has definitively been
/// proven to commit to their data tracked (dcrd `merkleCheckCacheSize`,
/// `chain.go:52-55`).
const MERKLE_CHECK_CACHE_SIZE: usize = 25;

/// A bounded set of block hashes with least recently used eviction
/// (dcrd's `lru.Set[chainhash.Hash]`), the shape of both of dcrd's
/// recent block check caches (`chain.go:201-209`):
///
/// - `recentContextChecks`, the blocks that recently passed the
///   contextual checks.  It is not only an optimization.  dcrd's
///   `checkBlockContext` returns early on a hit (`validate.go:2110-2114`)
///   whatever flags it is called with, and `maybeAcceptBlocks` records
///   every block it checks, with the flags of the block being
///   processed.  A block linked by a fast-added parent is therefore
///   checked with `BFFastAdd` there and skips the full-flag context
///   checks when it is attached, although it was never marked validated
///   itself.
/// - `recentMerkleChecks`, the blocks whose header has definitively
///   been proven to commit to their data, which only spares hashing the
///   transaction trees again.
struct LruHashSet {
    /// The hashes, least recently used first.
    hashes: alloc::collections::VecDeque<[u8; 32]>,
    /// The number of hashes kept.
    limit: usize,
}

impl LruHashSet {
    /// An empty set that keeps at most `limit` hashes (lru `NewSet`).
    fn new(limit: usize) -> LruHashSet {
        LruHashSet {
            hashes: alloc::collections::VecDeque::with_capacity(limit),
            limit,
        }
    }

    /// Whether the hash is present, making it the most recently used
    /// when it is (lru `Set.Contains`).
    fn contains(&mut self, hash: &Hash) -> bool {
        let Some(pos) = self.hashes.iter().position(|h| *h == hash.0) else {
            return false;
        };
        if let Some(h) = self.hashes.remove(pos) {
            self.hashes.push_back(h);
        }
        true
    }

    /// Add the hash, or refresh it, as the most recently used, evicting
    /// the least recently used past the limit (lru `Set.Put`).
    fn put(&mut self, hash: Hash) {
        if let Some(pos) = self.hashes.iter().position(|h| *h == hash.0) {
            self.hashes.remove(pos);
        } else if self.hashes.len() >= self.limit {
            self.hashes.pop_front();
        }
        self.hashes.push_back(hash.0);
    }

    /// Remove the hash when present (lru `Set.Delete`).
    fn delete(&mut self, hash: &Hash) {
        if let Some(pos) = self.hashes.iter().position(|h| *h == hash.0) {
            self.hashes.remove(pos);
        }
    }
}

impl crate::validate::MerkleCheckCache for LruHashSet {
    fn contains(&mut self, hash: &Hash) -> bool {
        LruHashSet::contains(self, hash)
    }

    fn put(&mut self, hash: Hash) {
        LruHashSet::put(self, hash);
    }
}

/// Information about the current best chain block and related state
/// (dcrd `BestState`).
#[derive(Clone, Debug)]
pub struct BestState {
    /// The hash of the block.
    pub hash: Hash,
    /// The previous block hash.
    pub prev_hash: Hash,
    /// The height of the block.
    pub height: i64,
    /// The difficulty bits of the block.
    pub bits: u32,
    /// The next ticket pool size.
    pub next_pool_size: u32,
    /// The next stake difficulty.
    pub next_stake_diff: i64,
    /// The size of the block.
    pub block_size: u64,
    /// The number of transactions in the block.
    pub num_txns: u64,
    /// The total number of transactions in the chain.
    pub total_txns: u64,
    /// The past median time as unix seconds.
    pub median_time: i64,
    /// The total subsidy for the chain.
    pub total_subsidy: i64,
    /// The tickets set to expire next block.
    pub next_expiring_tickets: Vec<Hash>,
    /// The eligible tickets to vote on the next block.
    pub next_winning_tickets: Vec<Hash>,
    /// The missed tickets set to be revoked, held as the stake node's
    /// immutable missed treap.  dcrd builds the list for every
    /// connected block (`chain.go:654-658`), a walk of the whole treap
    /// whose only reader is template generation
    /// (`mining.go:1649-1650`); the handle costs a reference-count
    /// increment per block, and a reader builds the same list, or
    /// tests membership, from it.
    pub missed_tickets: MissedTickets,
    /// The lottery state for the next block.
    pub next_final_state: [u8; 6],
}

/// The stake node parameters for a network.
pub fn stake_node_params(params: &Params) -> StakeNodeParams {
    StakeNodeParams {
        votes_per_block: params.tickets_per_block,
        stake_validation_begin_height: params.stake_validation_height,
        stake_enable_height: params.stake_enabled_height,
        ticket_expiry_blocks: params.ticket_expiry,
    }
}

/// What [`Chain::open_with_config`] builds the chain from besides the
/// database and the network: the parts of dcrd's `blockchain.Config`
/// and `UtxoCacheConfig` that `New` reads before it returns.
///
/// The log sink and the UTXO cache size are here rather than set on the
/// opened chain because dcrd has both in place before `New` runs: the
/// package logger is installed at init (`log.go:85`) and the cache is
/// built with its `MaxSize` ahead of `blockchain.New` (`server.go:4005`).
/// So the open's own lines -- the block index load, the UTXO cache
/// initialization and its catch-up replay, the chain state -- reach the
/// sink, and the catch-up flushes at the configured size.
pub struct OpenConfig {
    /// The assumed valid block (dcrd `Config.AssumeValid`); the zero
    /// hash disables it.
    pub assume_valid: Hash,
    /// Whether old fork rejection is disabled (dcrd
    /// `Config.AllowOldForks`).
    pub allow_old_forks: bool,
    /// The creation time a fresh database records, as unix seconds.
    pub created_unix: u64,
    /// The shutdown interrupt (dcrd's `New` context; see
    /// [`Chain::open_with_interrupt`]).
    pub interrupt: Option<Arc<AtomicBool>>,
    /// The package log sink (see [`Chain::set_log_callback`]); `None`
    /// logs nothing, dcrd's `slog.Disabled` default.
    pub log: Option<LogCallback>,
    /// The maximum UTXO cache size in bytes (dcrd
    /// `UtxoCacheConfig.MaxSize`).
    pub utxo_cache_max_bytes: u64,
}

impl OpenConfig {
    /// The configuration [`Chain::open`] uses: no interrupt, no log
    /// sink, and the default 450 MiB UTXO cache.
    pub fn new(assume_valid: Hash, allow_old_forks: bool, created_unix: u64) -> OpenConfig {
        OpenConfig {
            assume_valid,
            allow_old_forks,
            created_unix,
            interrupt: None,
            log: None,
            utxo_cache_max_bytes: DEFAULT_UTXO_CACHE_MAX_BYTES,
        }
    }
}

impl Chain {
    /// Create the chain state with the genesis block node in the
    /// index, mirroring the relevant configuration derivation in dcrd
    /// `New` (the fork rejection semantics are disabled when
    /// explicitly requested or the network has no hard-coded assumed
    /// valid hash).
    ///
    /// Like `New` (`chain.go:2163-2169`), it first makes the agendas
    /// for the parameters with the network's historical activations,
    /// validating every deployment.  `New` returns that error; this
    /// constructor is infallible and panics with the error's text
    /// instead, as dcrd's own test chain constructor `newFakeChain`
    /// does.  [`Chain::open`] and its variants return it as
    /// [`crate::chaindb::ChainDbError::Rule`].
    pub fn new(params: &Params, config_assume_valid: Hash, config_allow_old_forks: bool) -> Chain {
        if let Err(err) = Self::make_agendas(params) {
            panic!("{err}");
        }
        Self::new_validated(params, config_assume_valid, config_allow_old_forks)
    }

    /// Make the agendas for the parameters with the network's
    /// historical activations, which validates the deployments (dcrd
    /// `New`, `chain.go:2163-2169`).  The map itself is not kept: each
    /// agenda query resolves its agenda with
    /// [`crate::agendas::lookup_agenda`], which builds the same entry.
    fn make_agendas(params: &Params) -> Result<(), RuleError> {
        crate::agendas::make_agendas(params, crate::agendas::historical_agendas(params.net))
            .map(|_| ())
    }

    /// [`Chain::new`] for parameters whose agendas are already
    /// validated.
    fn new_validated(
        params: &Params,
        config_assume_valid: Hash,
        config_allow_old_forks: bool,
    ) -> Chain {
        const TIME_IN_TWO_WEEKS_SECS: i64 = 14 * 24 * 60 * 60;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "target_time_per_block_secs is a positive network constant (300, 120 or 1), \
                      so the divisor is neither zero nor -1"
        )]
        let expected_blocks_in_two_weeks =
            TIME_IN_TWO_WEEKS_SECS / params.target_time_per_block_secs;
        let allow_old_forks = config_allow_old_forks || params.assume_valid == Hash::ZERO;

        let mut store = NodeStore::new();
        let mut index = BlockIndex::new();
        let genesis = store.new_node(&params.genesis_block.header, None);
        store.node_mut(genesis).status =
            BlockStatus(BlockStatus::DATA_STORED.0 | BlockStatus::VALIDATED.0);
        store.node_mut(genesis).is_fully_linked = true;
        store.node_mut(genesis).stake_node =
            Some(Arc::new(StakeNode::genesis(stake_node_params(params))));
        index.add_node(&store, genesis);
        let best_chain = NodeChainView::new(&store, Some(genesis));

        let mut blocks = BTreeMap::new();
        blocks.insert(
            params.genesis_block.header.block_hash().0,
            Arc::new(params.genesis_block.clone()),
        );

        // The initial best state uses the genesis block's own values
        // (dcrd `createChainState`).
        let genesis_block = &params.genesis_block;
        let num_txns = genesis_block.transactions.len() as u64;
        let state_snapshot = BestState {
            hash: genesis_block.header.block_hash(),
            prev_hash: Hash::ZERO,
            height: 0,
            bits: genesis_block.header.bits,
            next_pool_size: 0,
            next_stake_diff: params.minimum_stake_diff,
            block_size: genesis_block.serialize_size() as u64,
            num_txns,
            total_txns: num_txns,
            median_time: i64::from(genesis_block.header.timestamp),
            total_subsidy: 0,
            next_expiring_tickets: Vec::new(),
            next_winning_tickets: Vec::new(),
            missed_tickets: MissedTickets::default(),
            next_final_state: [0u8; 6],
        };

        // The genesis block's committed filter, mirroring dcrd's
        // createChainState which stores it so it can be served like
        // any other block's (the open path stores it too).
        let mut filters = BTreeMap::new();
        {
            struct NoScripts;
            impl dcroxide_gcs::blockcf2::PrevScripter for NoScripts {
                fn prev_script(&self, _out: &OutPoint) -> Option<(u16, &[u8])> {
                    None
                }
            }
            if let Ok(genesis_filter) =
                dcroxide_gcs::blockcf2::regular(&params.genesis_block, &NoScripts)
            {
                filters.insert(
                    params.genesis_block.header.block_hash().0,
                    Arc::new(genesis_filter),
                );
            }
        }

        let mut stake_undo = BTreeMap::new();
        stake_undo.insert(0, Vec::new());
        let mut stake_new_tickets = BTreeMap::new();
        stake_new_tickets.insert(0, Vec::new());

        Chain {
            store,
            index,
            assume_valid: config_assume_valid,
            assume_valid_node: None,
            reject_forks_checkpoint: None,
            allow_old_forks,
            expected_blocks_in_two_weeks,
            best_chain,
            blocks,
            stake_undo,
            stake_new_tickets,
            ticket_purchases: BTreeMap::new(),
            ticket_purchase_order: VecDeque::new(),
            ticket_purchase_misses: 0,
            utxo_backend: BTreeMap::new(),
            utxo_cache: RefCell::new(UtxoCacheMap::default()),
            spend_journal: BTreeMap::new(),
            filters,
            header_commitments: BTreeMap::new(),
            state_snapshot,
            bulk_import_mode: false,
            utxo_flush_test_hooks: UtxoFlushTestHooks::default(),
            // dcrd stamps the pruner and the cache at construction
            // (`prune.go:71`, `utxocache.go:236`).
            last_prune_nanos: crate::gotime::monotonic_nanos(),
            prune_interval_secs: params.target_time_per_block_secs,
            utxo_cache_max_bytes: DEFAULT_UTXO_CACHE_MAX_BYTES,
            utxo_total_entry_size: Cell::new(0),
            utxo_cache_hits: Cell::new(0),
            utxo_cache_misses: Cell::new(0),
            utxo_last_flush_hash: Hash::ZERO,
            utxo_last_durable_flush_nanos: crate::gotime::monotonic_nanos(),
            utxo_awaiting_durable: VecDeque::new(),
            utxo_periodic_awaiting: None,
            utxo_last_eviction_height: 0,
            utxo_clock_unix: 0,
            adjusted_time_observed: false,
            is_current_latch: false,
            min_known_work: params.min_known_chain_work,
            db: None,
            treasury_state: BTreeMap::new(),
            treasury_balance_cache: BTreeMap::new(),
            treasury_balance_cache_order: VecDeque::new(),
            treasury_votes_cache: BTreeMap::new(),
            treasury_votes_cache_order: VecDeque::new(),
            empty_treasury_votes: Arc::from([]),
            tspend_blocks: BTreeMap::new(),
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "network constants: at most (base subsidy / 10) * vote interval * \
                          multiplier = 311958266 * 3456, about 1.1e12, on the built-in networks"
            )]
            treasury_spend_limit_floor: (params.base_subsidy / 10)
                * (params.treasury_vote_interval * params.treasury_vote_interval_multiplier) as i64,
            notifications: None,
            log_sink: None,
            sig_cache: Some(Arc::new(dcroxide_txscript::SigCache::new(
                DEFAULT_SIG_CACHE_MAX_ENTRIES,
            ))),
            recent_context_checks: LruHashSet::new(CONTEXT_CHECK_CACHE_SIZE),
            recent_merkle_checks: LruHashSet::new(MERKLE_CHECK_CACHE_SIZE),
            accepted_tx_hashes: None,
            attach_scratch: AttachScratch::default(),
            utxo_fetch_scratch: RefCell::new(UtxoFetchScratch::default()),
            stake_connect_scratch: dcroxide_stake::ticketnode::ConnectScratch::default(),
            tx_hash_recomputes: 0,
            arrivals_hashed: 0,
            arrivals_checked: 0,
            interrupt: None,
            cached_tips_last_pruned_nanos: crate::gotime::monotonic_nanos(),
            periodic_clock: crate::gotime::monotonic_nanos,
        }
    }

    /// Replace the signature verification cache with one holding at
    /// most `max_entries` entries (the `--sigcachemaxsize` config
    /// knob; dcrd sizes the cache by entry count and passes it to
    /// `txscript.NewSigCache` at server creation).  Zero keeps a
    /// cache that never stores anything, exactly like dcrd's.
    pub fn set_sig_cache_max_entries(&mut self, max_entries: usize) {
        self.sig_cache = Some(Arc::new(dcroxide_txscript::SigCache::new(max_entries)));
    }

    /// Install the chain event callback (dcrd `Config.Notifications`).
    /// The callback runs synchronously on the processing thread and
    /// must not call back into the chain.  Installing it after the
    /// chain opens also mirrors dcrd, whose init-time reorganizations
    /// run with notifications suppressed.
    pub fn set_notification_callback(&mut self, callback: NotificationCallback) {
        self.notifications = Some(callback);
    }

    /// Time the chain's periodic jobs on `clock` from now on, and stamp
    /// each of them at its reading, as the chain stamps them when it is
    /// built (see [`Chain::periodic_clock`]).
    ///
    /// For tests outside this crate that step the clock the periodic utxo
    /// cache flush is timed on, as dcrd's tests set `UtxoCache.timeNow`.
    /// The node never calls it.
    #[doc(hidden)]
    pub fn set_periodic_clock(&mut self, clock: fn() -> Option<i64>) {
        self.periodic_clock = clock;
        self.last_prune_nanos = clock();
        self.utxo_last_durable_flush_nanos = clock();
        self.cached_tips_last_pruned_nanos = clock();
    }

    /// Invoke the notification callback when one is installed (dcrd
    /// `sendNotification`).
    fn send_ntfn(
        notifications: &mut Option<NotificationCallback>,
        notification: &Notification<'_>,
    ) {
        if let Some(callback) = notifications {
            callback(notification);
        }
    }

    /// Install the package log sink (dcrd `blockchain.UseLogger`,
    /// which dcrd's `log.go:85` calls at init with the `CHAN` logger).
    /// Until one is installed the chain logs nothing, exactly as dcrd's
    /// `slog.Disabled` package default does.
    ///
    /// Installed here, after the chain is open, it misses the open's own
    /// lines; [`OpenConfig::log`] installs it before them, which is when
    /// dcrd's init has installed its logger.
    pub fn set_log_callback(&mut self, callback: LogCallback) {
        self.log_sink = Some(callback);
    }

    /// Emit a log line when a sink is installed (dcrd's package-level
    /// `log` calls, which are no-ops under `slog.Disabled`).
    fn log(&mut self, level: LogLevel, message: &str) {
        if let Some(sink) = &mut self.log_sink {
            sink(level, message);
        }
    }

    /// Whether the node is an ancestor of (or is) the target (dcrd
    /// `blockNode.IsAncestorOf`), delegating to the block index's own
    /// ancestor walk so the reorg gate and the store never drift.
    fn is_ancestor_of(&self, node: NodeId, target: NodeId) -> bool {
        self.store.is_ancestor_of(node, target)
    }

    /// Open a persistent chain over the database, creating the
    /// initial chain state when the database is fresh and loading the
    /// block index, best chain state, stake node, and chain data
    /// otherwise (dcrd `createChainState`/`initChainState`; the
    /// legacy version migration and `upgradeDB` paths are not
    /// applicable to dcroxide's fresh-sync databases).  A database an
    /// older dcroxide wrote is refused with
    /// [`crate::chaindb::ChainDbError::OlderVersion`] where dcrd would
    /// upgrade it (see [`crate::chaindb::CURRENT_DATABASE_VERSION`]).
    ///
    /// Nor is `New`'s version 3 test network pass (`chain.go:2276-2306`),
    /// which invalidates, with notifications suppressed, every chain
    /// tip whose ancestor at `testNet3MaxDiffActivationHeight` is not
    /// `block962928Hash`.  It cleans up databases that stored the
    /// pre-reset branch before dcrd enforced that checkpoint.  No
    /// dcroxide database can hold such a branch: the only runtime
    /// insertion into the block index, in `maybe_accept_block_header`,
    /// runs `check_block_header_positional` first, and that rejects
    /// any other header at the height with `ErrBadMaxDiffCheckpoint`
    /// whether or not the block is a fast add -- a check that predates
    /// the port's first persisted chain state.
    pub fn open(
        db: dcroxide_database::Database,
        params: &Params,
        config_assume_valid: Hash,
        config_allow_old_forks: bool,
        created_unix: u64,
    ) -> Result<Chain, crate::chaindb::ChainDbError> {
        Self::open_with_interrupt(
            db,
            params,
            config_assume_valid,
            config_allow_old_forks,
            created_unix,
            None,
        )
    }

    /// [`Chain::open`] with the shutdown interrupt, which dcrd's `New`
    /// takes as its context and keeps as `interrupt: ctx.Done()`
    /// (`chain.go:2234`).  Setting it stops the startup UTXO catch-up
    /// replay at the next block with
    /// [`crate::chaindb::ChainDbError::Interrupted`], as dcrd's
    /// `UtxoCache.Initialize` returns `errInterruptRequested`, and any
    /// later reorganization before its next block (see
    /// [`Chain::reorganize_chain`]).
    pub fn open_with_interrupt(
        db: dcroxide_database::Database,
        params: &Params,
        config_assume_valid: Hash,
        config_allow_old_forks: bool,
        created_unix: u64,
        interrupt: Option<Arc<AtomicBool>>,
    ) -> Result<Chain, crate::chaindb::ChainDbError> {
        let mut config = OpenConfig::new(config_assume_valid, config_allow_old_forks, created_unix);
        config.interrupt = interrupt;
        Self::open_with_config(db, params, config)
    }

    /// [`Chain::open`] with the whole [`OpenConfig`]: the log sink and
    /// the UTXO cache size are in force from the start, as dcrd's are
    /// when `New` runs.
    ///
    /// The open logs dcrd's CHAN startup lines, at dcrd's levels and in
    /// its order: "Loading block index..." and the debug "Block index
    /// loaded in ..." around the index load (`chainio.go:1691`,
    /// `:1716`), the debug fork rejection checkpoint and assumed valid
    /// node lines (`process.go:86`, `chainio.go:1761`), "Deployment
    /// version N loaded" (`:1570`), "UTXO cache initializing (max size: N
    /// MiB)..." and "UTXO cache initialization completed" around the
    /// catch-up replay (`utxocache.go:825`, `:863`, `:1060`), and the
    /// version, best header and chain state lines that end
    /// `blockchain.New` (`chain.go:2264-2315`).  A fresh database logs
    /// them too, as dcrd's `initChainState` loads the state
    /// `createChainState` has just written.
    pub fn open_with_config(
        db: dcroxide_database::Database,
        params: &Params,
        config: OpenConfig,
    ) -> Result<Chain, crate::chaindb::ChainDbError> {
        use crate::chaindb;

        // Make the agendas for the parameters, validating the
        // deployments, before anything else (dcrd `New`,
        // `chain.go:2163-2169`).
        Self::make_agendas(params).map_err(chaindb::ChainDbError::Rule)?;
        let mut chain = Chain::new_validated(params, config.assume_valid, config.allow_old_forks);
        chain.interrupt = config.interrupt;
        chain.log_sink = config.log;
        chain.utxo_cache_max_bytes = config.utxo_cache_max_bytes;
        let created_unix = config.created_unix;

        // Determine the state of the database, propagating store read or
        // corruption errors rather than treating them as an empty DB.
        let mut db_info: Result<Option<chaindb::DatabaseInfo>, chaindb::ChainDbError> = Ok(None);
        db.view(|tx| {
            db_info = chaindb::db_fetch_database_info(tx);
            Ok(())
        })?;
        let db_info = db_info?;

        // Don't allow downgrades of the database, its compression
        // version, or its block index (dcrd `initChainState`,
        // `chainio.go:1627-1650`, with its messages).  The spend
        // journal version has no such check in dcrd either.
        if let Some(info) = &db_info {
            if info.version > chaindb::CURRENT_DATABASE_VERSION {
                return Err(chaindb::ChainDbError::Corrupt(format!(
                    "the current blockchain database is no longer compatible with this \
                     version of the software ({} > {})",
                    info.version,
                    chaindb::CURRENT_DATABASE_VERSION
                )));
            }
            if info.comp_ver > crate::CURRENT_COMPRESSION_VERSION {
                return Err(chaindb::ChainDbError::Corrupt(format!(
                    "the current database compression version is no longer compatible with \
                     this version of the software ({} > {})",
                    info.comp_ver,
                    crate::CURRENT_COMPRESSION_VERSION
                )));
            }
            if info.bidx_ver > chaindb::CURRENT_BLOCK_INDEX_VERSION {
                return Err(chaindb::ChainDbError::Corrupt(format!(
                    "the current database block index version is no longer compatible with \
                     this version of the software ({} > {})",
                    info.bidx_ver,
                    chaindb::CURRENT_BLOCK_INDEX_VERSION
                )));
            }
            // Where dcrd upgrades an older database in place (`upgradeDB`,
            // `chainio.go:1676`), the port refuses it, before it reads
            // anything else: the only older version a dcroxide ever wrote
            // is dcrd's 14, whose per-block rows sit under keys this build
            // does not look them up by (see
            // `chaindb::CURRENT_DATABASE_VERSION`).  Opening it would miss
            // those rows -- the chain would take its stored blocks for
            // blocks it never had -- or read a per-height stake row of
            // another height, so the operator is told the one remedy
            // there is.
            if info.version < chaindb::CURRENT_DATABASE_VERSION {
                return Err(chaindb::ChainDbError::OlderVersion(info.version));
            }
        }

        let Some(db_info) = db_info else {
            // Create the initial chain state (dcrd `createChainState`).
            let genesis_block = params.genesis_block.clone();
            let genesis_hash = genesis_block.header.block_hash();
            let genesis = chain.best_chain.tip().expect("genesis node");
            let stake_params = stake_node_params(params);
            let created = chaindb::DatabaseInfo {
                version: chaindb::CURRENT_DATABASE_VERSION,
                comp_ver: crate::CURRENT_COMPRESSION_VERSION,
                bidx_ver: chaindb::CURRENT_BLOCK_INDEX_VERSION,
                created_unix,
                stxo_ver: chaindb::CURRENT_SPEND_JOURNAL_VERSION,
            };
            db.update(|tx| {
                let meta = tx.metadata();
                meta.create_bucket(chaindb::BCDB_INFO_BUCKET_NAME)?;
                chaindb::db_put_database_info(tx, &created).map_err(chain_db_to_db_error)?;
                meta.create_bucket(chaindb::BLOCK_INDEX_BUCKET_NAME)?;
                meta.create_bucket(chaindb::SPEND_JOURNAL_BUCKET_NAME)?;

                // The genesis block index row and best chain state.
                let entry = crate::chainio::BlockIndexEntry {
                    header: genesis_block.header,
                    status: chain.store.node(genesis).status.0,
                    vote_info: Vec::new(),
                };
                chaindb::db_put_block_index_entry(tx, &genesis_hash, 0, &entry)
                    .map_err(chain_db_to_db_error)?;
                chaindb::db_put_best_state(
                    tx,
                    genesis_hash,
                    0,
                    chain.state_snapshot.total_txns,
                    0,
                    chain.store.node(genesis).work_sum,
                )
                .map_err(chain_db_to_db_error)?;

                // The stake database and the genesis block itself.
                dcroxide_stake::stakedb::init_database_state(
                    tx,
                    stake_params,
                    &genesis_hash,
                    created_unix as u32,
                )
                .map_err(stake_db_to_db_error)?;
                tx.store_block(&genesis_block)?;

                // The remaining buckets and the empty genesis filter.
                meta.create_bucket(chaindb::GCS_FILTER_BUCKET_NAME)?;
                struct NoScripts;
                impl dcroxide_gcs::blockcf2::PrevScripter for NoScripts {
                    fn prev_script(&self, _out: &OutPoint) -> Option<(u16, &[u8])> {
                        None
                    }
                }
                let genesis_filter = dcroxide_gcs::blockcf2::regular(&genesis_block, &NoScripts)
                    .map_err(|e| db_driver_error(format!("genesis filter: {e:?}")))?;
                chaindb::db_put_gcs_filter(tx, &genesis_hash, 0, &genesis_filter)
                    .map_err(chain_db_to_db_error)?;
                meta.create_bucket(chaindb::TREASURY_BUCKET_NAME)?;
                meta.create_bucket(chaindb::TREASURY_TSPEND_BUCKET_NAME)?;
                meta.create_bucket(chaindb::HEADER_CMTS_BUCKET_NAME)?;
                meta.create_bucket(chaindb::UTXO_SET_BUCKET_NAME)?;

                // The deployment version row.
                chaindb::db_put_deployment_ver(
                    tx,
                    crate::thresholdstate::current_deployment_version(params),
                )
                .map_err(chain_db_to_db_error)?;
                Ok(())
            })?;
            chain.filters.insert(
                genesis_hash.0,
                Arc::new({
                    struct NoScripts;
                    impl dcroxide_gcs::blockcf2::PrevScripter for NoScripts {
                        fn prev_script(&self, _out: &OutPoint) -> Option<(u16, &[u8])> {
                            None
                        }
                    }
                    dcroxide_gcs::blockcf2::regular(&params.genesis_block, &NoScripts)
                        .expect("genesis filter")
                }),
            );
            chain.db = Some(db);
            // dcrd's `initChainState` goes on to load the state
            // `createChainState` has just written, so a fresh start logs
            // the index load and the deployment version like any other
            // and looks for the fork rejection checkpoint and the
            // assumed valid node in the one-node index
            // (`chainio.go:1691-1764`, `:1570`).  The index here already
            // holds the genesis node `Chain::new` built, so there is
            // nothing to read back, and the deployment version row
            // written above leaves the update nothing to write.
            chain.log(LogLevel::Info, "Loading block index...");
            chain.log_block_index_loaded(&Stopwatch::start());
            chain.maybe_set_fork_rejection_checkpoint(params);
            chain.load_assume_valid_node();
            chain.update_deployment_version(params)?;
            // Record the fresh utxo set state at the genesis tip
            // (dcrd initializes the utxo cache during `New`).
            chain.initialize_utxo_state(params)?;
            chain.log_chain_opened(&created);
            return Ok(chain);
        };

        // Load the chain state (dcrd `initChainState`).
        let mut load_err: Option<chaindb::ChainDbError> = None;
        let mut new_rules_start_time = 0u64;
        db.view(|tx| {
            match chain.load_chain_state(tx, params) {
                Ok(start_time) => new_rules_start_time = start_time,
                Err(err) => load_err = Some(err),
            }
            Ok(())
        })?;
        if let Some(err) = load_err {
            return Err(err);
        }
        chain.db = Some(db);

        // dcrd flushes the block index here when new rules were
        // detected, "since blocks may have been unmarked", before it
        // advances the deployment version (`chainio.go:1779-1796`).
        // The unmarking never marks those nodes modified, though, so
        // that flush writes none of their rows (`blockindex.go:1420`
        // returns on an empty modified set): the cleared statuses live
        // in memory only.  The flush is kept for whatever else is
        // queued, as dcrd has it.
        if new_rules_start_time != 0 {
            chain.flush_block_index(params)?;
        }
        chain.update_deployment_version(params)?;

        // Catch the utxo set up to the tip of the best chain: the
        // cache only flushes periodically, so an unclean shutdown
        // leaves the on-disk set behind the chain (dcrd initializes
        // the utxo cache during `New`).
        chain.initialize_utxo_state(params)?;
        chain.log_chain_opened(&db_info);
        Ok(chain)
    }

    /// Find the assumed valid node once the block index is loaded, when
    /// its header is known, and log it at debug (dcrd's lookup near the
    /// end of the `initChainState` load, `chainio.go:1758-1764`).
    fn load_assume_valid_node(&mut self) {
        if self.assume_valid == Hash::ZERO {
            return;
        }
        self.assume_valid_node = self.index.lookup_node(&self.assume_valid);
        if let Some(node) = self.assume_valid_node {
            let (hash, height) = (self.store.node(node).hash, self.store.node(node).height);
            self.log(
                LogLevel::Debug,
                &format!("Assumed valid node is {hash} (height {height})"),
            );
        }
    }

    /// Log how long the block index took to load (dcrd's debug line
    /// after `loadBlockIndex`, `chainio.go:1716`).  Left out without a
    /// clock to time it (see [`Stopwatch`]).
    fn log_block_index_loaded(&mut self, started: &Stopwatch) {
        if let Some(nanos) = started.elapsed_nanos() {
            self.log(
                LogLevel::Debug,
                &format!(
                    "Block index loaded in {}",
                    crate::gotime::go_duration_string(nanos)
                ),
            );
        }
    }

    /// Log the lines that end dcrd's `blockchain.New` once the UTXO
    /// cache is initialized (`chain.go:2264-2315`): the block and UTXO
    /// database versions, the best known header, and the chain state.
    ///
    /// The UTXO database line carries the versions the port's UTXO rows
    /// are in, not a stored record: the set lives in the block database
    /// with no backend info of its own (see
    /// [`crate::chaindb::CURRENT_UTXO_DATABASE_VERSION`]).  Those are the
    /// values a fresh dcrd `utxodb` records -- database version 3,
    /// compression version 1, and the utxo set key set version the
    /// outpoint key prefix carries.
    ///
    /// dcrd's version 3 test network invalidation pass sits between the
    /// version lines and the best header in `New`; it has no port (see
    /// [`Chain::open`]).
    fn log_chain_opened(&mut self, db_info: &crate::chaindb::DatabaseInfo) {
        self.log(
            LogLevel::Info,
            &format!(
                "Blockchain database version info: chain: {}, compression: {}, block index: \
                 {}, spend journal: {}",
                db_info.version, db_info.comp_ver, db_info.bidx_ver, db_info.stxo_ver
            ),
        );
        self.log(
            LogLevel::Info,
            &format!(
                "UTXO database version info: version: {}, compression: {}, utxo set: {}",
                crate::chaindb::CURRENT_UTXO_DATABASE_VERSION,
                crate::CURRENT_COMPRESSION_VERSION,
                crate::utxoio::UTXO_PREFIX_UTXO_SET[1]
            ),
        );

        let (best_header_hash, best_header_height) = self.best_header();
        self.log(
            LogLevel::Info,
            &format!("Best known header: height {best_header_height}, hash {best_header_hash}"),
        );

        let tip = self.best_chain.tip().expect("best chain tip");
        let (tip_height, tip_hash, work_sum) = {
            let n = self.store.node(tip);
            (n.height, n.hash, n.work_sum)
        };
        let total_txns = self.state_snapshot.total_txns;
        let progress = self.verify_progress();
        self.log(
            LogLevel::Info,
            &format!(
                "Chain state: height {tip_height}, hash {tip_hash}, total transactions \
                 {total_txns}, work {work_sum}, progress {progress:.2}%"
            ),
        );
    }

    /// A guess of the progress of the chain verification process: the
    /// best chain tip's height over the best known header's, as a
    /// percentage (dcrd `VerifyProgress`, `chainquery.go:244-252`).
    fn verify_progress(&self) -> f64 {
        let (_, best_header_height) = self.best_header();
        if best_header_height == 0 {
            return 0.0;
        }
        let tip = self.best_chain.tip().expect("best chain tip");
        let tip_height = self.store.node(tip).height;
        (tip_height as f64 / best_header_height as f64).min(1.0) * 100.0
    }

    /// Load the block index, best chain state, stake node, and chain
    /// data from the database transaction (the body of dcrd
    /// `initChainState` after initialization is known to have
    /// happened).
    ///
    /// Returns the start time of the newly detected deployments, which
    /// the caller needs: a non-zero one is what makes dcrd flush the
    /// block index before advancing the stored deployment version
    /// (`chainio.go:1779-1796`).
    fn load_chain_state(
        &mut self,
        tx: &dcroxide_database::Transaction,
        params: &Params,
    ) -> Result<u64, crate::chaindb::ChainDbError> {
        use crate::chaindb;

        let state = chaindb::db_fetch_best_state(tx)?;

        // dcrd announces the load once the best state is read, and
        // times it from here, the deployment start time lookup
        // included (`chainio.go:1691-1716`).
        self.log(LogLevel::Info, "Loading block index...");
        let bidx_start = Stopwatch::start();

        // Determine the earliest start time of newly detected
        // deployment versions and update the stored version.
        let cur_version = crate::thresholdstate::current_deployment_version(params);
        let prev_version = chaindb::db_fetch_deployment_ver(tx)?;
        let mut new_rules_start_time: u64 = 0;
        if cur_version != 0 && cur_version > prev_version {
            let next_version = crate::thresholdstate::next_deployment_version(params, prev_version);
            if let Some((_, deployments)) =
                params.deployments.iter().find(|(v, _)| *v == next_version)
                && let Some(first) = deployments.first()
            {
                new_rules_start_time = first.start_time;
            }
        }

        // Load the block index in height order, building each node as
        // its row is decoded rather than collecting the rows first, as
        // dcrd's `loadBlockIndex` walks its cursor
        // (`chainio.go:1416-1509`).  Each block index key already carries
        // the block hash in bytes 4..36, avoiding re-hashing every stored
        // header on startup (verified with `debug_assert_eq!` in debug builds).
        let genesis_hash = params.genesis_block.header.block_hash();
        let mut first = true;
        let mut last_node: Option<NodeId> = None;
        let mut active_chain: Vec<NodeId> = Vec::new();
        chaindb::db_load_block_index_with_hashes(tx, |key_hash, entry| {
            let key_hash = key_hash.unwrap_or_else(|| entry.header.block_hash());
            debug_assert_eq!(
                entry.header.block_hash(),
                key_hash,
                "block index key hash disagreed with stored header"
            );
            if first {
                // The first entry is the genesis block, which the
                // constructor already created, so there is nothing to
                // add -- only the shape to check.
                first = false;
                if key_hash != genesis_hash {
                    return Err(chaindb::ChainDbError::Corrupt(
                        "expected first block index entry to be the genesis block".into(),
                    ));
                }
                last_node = self.index.lookup_node(&genesis_hash);
                if let Some(gen_id) = last_node {
                    active_chain.push(gen_id);
                }
                return Ok(());
            }
            // Rows arrive in height order, so the previous one is very
            // likely the parent (dcrd's `lastNode` shortcut).
            let parent = match last_node {
                Some(last) if entry.header.prev_block == self.store.node(last).hash => last,
                _ => self
                    .index
                    .lookup_node(&entry.header.prev_block)
                    .ok_or_else(|| {
                        chaindb::ChainDbError::Corrupt(format!(
                            "could not find parent for block {key_hash}"
                        ))
                    })?,
            };
            let node = self.store.new_node_with_hash_and_chain(
                &entry.header,
                key_hash,
                Some(parent),
                &active_chain,
            );
            let h = usize::try_from(self.store.node(node).height).unwrap_or(usize::MAX);
            if h == active_chain.len() && active_chain.last().copied() == Some(parent) {
                active_chain.push(node);
            }
            {
                // Only the votes come back from the row.  The voted and
                // revoked tickets stay unpopulated, exactly as dcrd's
                // `loadBlockIndex` leaves `ticketsVoted`/`ticketsRevoked`
                // nil (`chainio.go:1488-1502`), so the first
                // `maybe_fetch_ticket_info` re-reads them from the block
                // (`stakenode.go:71-81`).  Marking them populated here
                // handed `fetch_stake_node` empty lists, which recorded
                // every voter as missed and dropped every revocation.
                let n = self.store.node_mut(node);
                n.status = crate::blockindex::BlockStatus(entry.status);
                n.votes = entry.vote_info;
            }

            // Unmark blocks that failed validation before newly
            // detected consensus rules took effect.  The change is made
            // in memory only, exactly as in dcrd: its `loadBlockIndex`
            // clears the bits and then inserts the node with
            // `addNodeFromDB`, which never marks it modified
            // (`chainio.go:1494-1502`, `blockindex.go:742-760`).  So the
            // row keeps its failure on disk until something else
            // rewrites it -- a revalidation, or a ticket info reload
            // (`maybe_fetch_ticket_info` marks like dcrd's
            // `PopulateTicketInfo`) -- and a node restarted again
            // before that reloads it as failed, even though the
            // deployment version has moved on by then.
            if new_rules_start_time != 0 {
                let status = self.store.node(node).status;
                if status.known_validate_failed() || status.known_invalid_ancestor() {
                    let median_time = self.store.calc_past_median_time(node);
                    if median_time >= 0 && median_time as u64 >= new_rules_start_time {
                        let n = self.store.node_mut(node);
                        n.status = crate::blockindex::BlockStatus(
                            n.status.0
                                & !(crate::blockindex::BlockStatus::VALIDATE_FAILED.0
                                    | crate::blockindex::BlockStatus::INVALID_ANCESTOR.0),
                        );
                    }
                }
            }

            let parent_can_validate = self.index.can_validate(&self.store, parent);
            self.store.node_mut(node).is_fully_linked = parent_can_validate;
            self.index.add_node_from_db(&self.store, node);
            last_node = Some(node);
            Ok(())
        })?;
        // Set the best chain to the stored state.
        let tip = self.index.lookup_node(&state.hash).ok_or_else(|| {
            crate::chaindb::ChainDbError::Corrupt(format!(
                "cannot find chain tip {} in block index",
                state.hash
            ))
        })?;
        self.best_chain.set_tip(&self.store, Some(tip));
        self.index.prune_cached_tips(&self.store, tip);
        // dcrd's `pruneCachedTips` stamps the time of the prune
        // (`blockindex.go:1041`, `:1051`); with no monotonic clock the
        // first connect's adjusted time stands in.
        self.cached_tips_last_pruned_nanos = (self.periodic_clock)();
        self.index.add_best_chain_candidate(tip);
        self.log_block_index_loaded(&bidx_start);

        // Load the stake node for the tip.
        let tip_header = self.store.header(tip);
        let stake_node = dcroxide_stake::stakedb::load_best_node(
            tx,
            state.height,
            &state.hash,
            &tip_header.serialize(),
            stake_node_params(params),
        )
        .map_err(|e| crate::chaindb::ChainDbError::Db(stake_db_to_db_error(e)))?;
        {
            let n = self.store.node_mut(tip);
            n.new_tickets = Some(stake_node.new_tickets().to_vec());
            n.stake_node = Some(Arc::new(stake_node));
        }

        // Warm the recent-window mirrors (blocks, spend journals,
        // filters, commitments, treasury state rows) only within
        // `MIN_MEMORY_STAKE_NODES` of the tip; everything older is
        // served from the database on demand through the fallbacks, so
        // a restart at a large tip does not load the whole chain into
        // memory.  dcrd keeps none of these resident; it reads its
        // database, which the fallbacks do past the window.
        let keep_below = i64::from(state.height).saturating_sub(Self::MIN_MEMORY_STAKE_NODES);
        let node_ids: Vec<NodeId> = {
            let mut ids = Vec::new();
            let _ = self.index.for_each_chain_tip(|t| -> Result<(), ()> {
                let mut n = Some(t);
                while let Some(id) = n {
                    if self.store.node(id).height < keep_below {
                        break;
                    }
                    ids.push(id);
                    n = self.store.node(id).parent;
                }
                Ok(())
            });
            ids.sort_unstable();
            ids.dedup();
            ids
        };
        for id in node_ids {
            let n = self.store.node(id);
            if !n.status.have_data() {
                continue;
            }
            let hash = n.hash;
            let height = n.height as u32;
            let raw = tx.fetch_block(&hash, height)?;
            let (block, _) = dcroxide_wire::MsgBlock::from_bytes(&raw).map_err(|e| {
                crate::chaindb::ChainDbError::Corrupt(format!("bad stored block: {e:?}"))
            })?;
            self.blocks.insert(hash.0, Arc::new(block));

            if let Some(journal) = crate::chaindb::db_fetch_spend_journal_entry(tx, &hash, height)?
            {
                self.spend_journal.insert(hash.0, journal);
            }
            if let Some(filter) = crate::chaindb::db_fetch_gcs_filter(tx, &hash, height)? {
                self.filters.insert(hash.0, Arc::new(filter));
            }
            let commitments = crate::chaindb::db_fetch_header_commitments(tx, &hash, height)?;
            if !commitments.is_empty() {
                self.header_commitments.insert(hash.0, commitments);
            }
            if let Some(ts) = crate::treasurydb::db_fetch_treasury_balance(tx, &hash, height)? {
                self.treasury_state.insert(hash.0, ts);
            }
        }

        // The per-height ticket database rows are read from the
        // database on demand (through `ticket_rows_by_height`) during
        // the stake-node regeneration walk, so they are not warmed
        // into memory here.
        let meta = tx.metadata();

        // The treasury spend rows, one per mined treasury spend, are
        // loaded in full: `check_tspend_exists` reads only the mirror,
        // so read errors and malformed key lengths must propagate rather
        // than silently dropping mined tspends.
        if let Some(bucket) = meta.bucket(crate::chaindb::TREASURY_TSPEND_BUCKET_NAME) {
            let mut rows: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            bucket.try_for_each(|k, v| {
                rows.push((k.to_vec(), v.to_vec()));
                Ok(())
            })?;
            for (k, v) in rows {
                if k.len() != 32 {
                    return Err(crate::chaindb::ChainDbError::Corrupt(format!(
                        "corrupt tspend key length: expected 32 bytes, got {}",
                        k.len()
                    )));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&k);
                let blocks = crate::treasurydb::deserialize_tspend(&v)
                    .map_err(crate::chaindb::ChainDbError::Corrupt)?;
                self.tspend_blocks.insert(hash, blocks);
            }
        }

        // The UTXO set stays on disk: entries are read through the
        // cache on demand (dcrd's utxo backend), and
        // `initialize_utxo_state` catches the set up to the tip after
        // the chain state loads.

        // Rebuild the best state snapshot.
        let tip_block = self
            .blocks
            .get(&state.hash.0)
            .ok_or_else(|| crate::chaindb::ChainDbError::Corrupt("missing tip block".into()))?
            .clone();
        let stake_node = self
            .store
            .node(tip)
            .stake_node
            .clone()
            .expect("tip stake node loaded");
        let next_stake_diff = {
            let view = NodeBranchView {
                store: &self.store,
                tip,
            };
            let node_diff = crate::difficulty::ChainView::node(&view, self.store.node(tip).height);
            crate::agendas::calc_next_required_stake_difficulty(&view, node_diff.as_ref(), params)
                .map_err(crate::chaindb::ChainDbError::Rule)?
        };
        self.maybe_set_fork_rejection_checkpoint(params);
        self.load_assume_valid_node();
        let tip_node = self.store.node(tip);
        self.state_snapshot = BestState {
            hash: tip_node.hash,
            prev_hash: tip_node
                .parent
                .map(|p| self.store.node(p).hash)
                .unwrap_or(Hash::ZERO),
            height: tip_node.height,
            bits: tip_node.bits,
            next_pool_size: stake_node.pool_size() as u32,
            next_stake_diff,
            block_size: tip_block.serialize_size() as u64,
            num_txns: tip_block.transactions.len() as u64,
            total_txns: state.total_txns,
            median_time: self.store.calc_past_median_time(tip),
            total_subsidy: state.total_subsidy,
            next_expiring_tickets: stake_node.expiring_next_block(),
            next_winning_tickets: stake_node.winners().to_vec(),
            missed_tickets: stake_node.missed_ticket_set(),
            next_final_state: stake_node.final_state(),
        };
        Ok(new_rules_start_time)
    }

    /// Advance the stored deployment version to the binary's (dcrd
    /// `updateDeploymentVersion`, `chainio.go:1547-1572`).
    ///
    /// Its own transaction, after the block index flush, in the order
    /// dcrd's `initChainState` uses (`chainio.go:1779-1796`).  dcrd
    /// orders it so the unmarked rows are durable before the version
    /// moves, but the new-rules pass clears those statuses in memory
    /// only (the flush writes none of their rows, QK-0016), so
    /// advancing the stored version is what ends the pass on every
    /// later start, whether or not a crash comes in between.
    fn update_deployment_version(
        &mut self,
        params: &Params,
    ) -> Result<(), crate::chaindb::ChainDbError> {
        let cur_version = crate::thresholdstate::current_deployment_version(params);
        // Zero means the network does not track deployments and always
        // uses the latest rules, so there is nothing to record.
        if cur_version == 0 {
            return Ok(());
        }
        let Some(db) = &self.db else {
            return Ok(());
        };
        let log_sink = &mut self.log_sink;
        db.update(|tx| {
            let stored =
                crate::chaindb::db_fetch_deployment_ver(tx).map_err(chain_db_to_db_error)?;
            if stored != cur_version {
                crate::chaindb::db_put_deployment_ver(tx, cur_version)
                    .map_err(chain_db_to_db_error)?;
            }
            // dcrd logs this inside the transaction (`chainio.go:1570`),
            // so the line is out before the commit, and a commit that
            // then fails `New` follows it rather than suppressing it.
            if let Some(sink) = log_sink {
                sink(
                    LogLevel::Info,
                    &format!("Deployment version {cur_version} loaded"),
                );
            }
            Ok(())
        })
        .map_err(crate::chaindb::ChainDbError::Db)
    }

    /// Flush the durable chain state: the modified block index rows,
    /// the UTXO cache, its set state, and the best chain state (the
    /// clean-shutdown flush dcrd performs).
    pub fn flush(&mut self, params: &Params) -> Result<(), crate::chaindb::ChainDbError> {
        if self.db.is_none() {
            return Ok(());
        }
        let rows = self.take_block_index_rows(params)?;
        let tip = self.best_chain.tip().expect("best chain tip");
        let (tip_hash, tip_height, work_sum) = {
            let n = self.store.node(tip);
            (n.hash, n.height, n.work_sum)
        };
        let eviction_height = self.utxo_calc_flush_eviction_height(tip_height as u32);
        let snapshot = self.state_snapshot.clone();
        let db = self.db.as_ref().expect("checked above");
        let cache = self.utxo_cache.borrow();
        // One transaction for the block index rows, the UTXO entries,
        // and both state markers: dcrd's backend `PutUtxos` couples the
        // entry writes with the utxo set state atomically, so a crash
        // mid-shutdown can never leave the flushed set ahead of (or
        // behind) its recorded state.
        db.update(|tx| {
            for (hash, height, entry) in &rows {
                crate::chaindb::db_put_block_index_entry(tx, hash, *height, entry)
                    .map_err(chain_db_to_db_error)?;
            }
            crate::chaindb::db_put_utxos(tx, utxo_flush_rows(&cache))
                .map_err(chain_db_to_db_error)?;
            crate::chaindb::db_put_utxo_set_state(
                tx,
                &crate::utxoio::UtxoSetState {
                    last_flush_height: tip_height as u32,
                    last_flush_hash: tip_hash,
                },
            )
            .map_err(chain_db_to_db_error)?;
            crate::chaindb::db_put_best_state(
                tx,
                snapshot.hash,
                snapshot.height as u32,
                snapshot.total_txns,
                snapshot.total_subsidy,
                work_sum,
            )
            .map_err(chain_db_to_db_error)?;
            Ok(())
        })?;
        drop(cache);
        self.utxo_flush_finish(eviction_height, tip_hash);
        // Make everything durable: dcrd's UTXO cache flush makes the
        // block database durable on every flush (`flushBlockDB` at
        // the start of dcrd's `UtxoCache.flush`); with the single
        // shared database here, one flush after the combined update
        // covers both atomically.
        if let Err(e) = self.db.as_ref().expect("checked above").flush() {
            return Err(crate::chaindb::ChainDbError::Db(e));
        }
        self.utxo_stamp_durable_flush();
        // Every flush before this one is in that durable commit too.
        self.utxo_awaiting_durable.clear();
        self.utxo_periodic_awaiting = None;
        Ok(())
    }

    /// Flush the modified block index rows and warn rather than fail
    /// on the write (dcrd `flushBlockIndexWarnOnly`,
    /// `chain.go:1519-1523`).
    ///
    /// The administrative paths use this: their work is already done by
    /// the time they reach it, and dcrd does not fail an
    /// `invalidateblock` because the write did not land.
    ///
    /// The warning goes to the package log sink, which the daemon
    /// renders under dcrd's `CHAN` tag; with no sink installed nothing
    /// is emitted, exactly as dcrd's `slog.Disabled` package default.
    /// The text after the colon is this storage layer's own error
    /// description, not dcrd's.
    ///
    /// Note that dcrd's `blockIndex.Flush` clears its modified set only
    /// after a successful write, so a failed flush there is retried by
    /// the next one; here the rows are already drained by the time the
    /// failure is seen, so nothing retries them.  That divergence is
    /// recorded in PARITY.md and is not changed by this warning.
    fn flush_block_index_warn_only(&mut self, params: &Params) {
        if let Err(e) = self.flush_block_index(params) {
            self.log(
                LogLevel::Warn,
                &format!("Unable to flush block index changes to db: {e}"),
            );
        }
    }

    /// Write the modified block index entries to the database,
    /// populating pruned ticket info first (dcrd `flushBlockIndex`).
    fn flush_block_index(&mut self, params: &Params) -> Result<(), crate::chaindb::ChainDbError> {
        if self.db.is_none() {
            return Ok(());
        }
        // Nothing to flush when no node is modified: dcrd's
        // `blockIndex.Flush` returns before it touches the database at
        // all (`blockindex.go:1418-1423`).  Without this the
        // unconditional `db.update` below still opens a write
        // transaction, which a closed or write-latched store refuses
        // (`check_open`/`check_writable` run before the closure), so
        // `flush_block_index_warn_only` would warn where dcrd is
        // silent -- notably on `force_head_reorganization`'s success
        // path, where dcrd's own comment says the index is modified
        // only if the block failed to connect.
        if self.index.modified_len() == 0 {
            return Ok(());
        }
        let rows = self.take_block_index_rows(params)?;
        let db = self.db.as_ref().expect("checked above");
        db.update(|tx| {
            for (hash, height, entry) in &rows {
                crate::chaindb::db_put_block_index_entry(tx, hash, *height, entry)
                    .map_err(chain_db_to_db_error)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Collect the modified block index rows for a flush, populating
    /// pruned ticket info first (the row half of dcrd
    /// `flushBlockIndex`).
    fn take_block_index_rows(
        &mut self,
        params: &Params,
    ) -> Result<Vec<(Hash, u32, crate::chainio::BlockIndexEntry)>, crate::chaindb::ChainDbError>
    {
        let modified = self.index.take_modified();
        // Reload any pruned ticket info for the modified nodes that can
        // be validated (dcrd `flushBlockIndex`, `chain.go:1493-1506`).
        // `can_validate` rather than `have_data` is dcrd's gate: it
        // guarantees every ancestor has its data, which the maturing
        // tickets lookup reads.
        for &id in &modified {
            if !self.index.can_validate(&self.store, id) {
                continue;
            }
            if let Err(err) = self.maybe_fetch_ticket_info(id, params) {
                // dcrd returns before `blockIndex.Flush` clears its
                // modified set, so the nodes stay queued.
                for &id in &modified {
                    self.index.mark_modified(id);
                }
                return Err(crate::chaindb::ChainDbError::Corrupt(err.description));
            }
        }
        // The reload marks each node it populates, which dcrd does
        // before `Flush` drains the set; every one of them is already
        // in `modified`, so drain the marks again rather than rewrite
        // those rows at the next flush.
        let _ = self.index.take_modified();
        let mut rows = Vec::with_capacity(modified.len());
        for id in modified {
            let n = self.store.node(id);
            rows.push((
                n.hash,
                n.height as u32,
                crate::chainio::BlockIndexEntry {
                    header: self.store.header(id),
                    status: n.status.0,
                    vote_info: n.votes.clone(),
                },
            ));
        }
        Ok(rows)
    }

    /// Apply the view's committed changes to the UTXO cache with dcrd
    /// `UtxoCache.Commit` semantics (`utxocache.go:641-770`, since
    /// `5d19ba36`, `6853ba82`, `fb1f4b70`): spent view entries go
    /// through the spend bookkeeping and everything else is added or
    /// updated.  When commit assertions are enabled on `view`, also
    /// asserts every modified entry was verified by the block
    /// assertions, every committed cache entry has valid post-commit
    /// state, and the net UTXO set count/value delta matches what the
    /// block assertions expected.
    ///
    /// One deliberate divergence: when an unspent entry for an output
    /// that a disconnect in the view marked spent is added over a
    /// missing cache slot (e.g. after a restart or eviction of a
    /// flushed disapproved parent), this port consults the backend
    /// rather than blindly marking the entry fresh as dcrd's `addEntry`
    /// does (`utxocache.go:289-294`).  If the backend holds a row for
    /// it, the incoming entry is kept non-fresh so a subsequent spend
    /// before the next flush deletes the backend row, and the backend
    /// entry is accounted for as replaced in the UTXO set delta and
    /// commit assertions (preventing both dcrd's stale-row bug and a
    /// false UTXO set delta mismatch panic after restart/eviction).
    ///
    /// # Panics
    ///
    /// When a zero-confirmation spend in the view is not also marked
    /// spent, or the cache holds an unspent entry for it, or when
    /// commit assertions are enabled and any commit invariant fails,
    /// with dcrd's texts (`utxocache.go:549-768`).
    pub fn commit_view(&mut self, view: &mut UtxoView) {
        let assertions_enabled = view.commit_assertions_enabled();
        let best_hash = view.best_hash();
        // Taken before the commit, which clears them.
        let disconnected = view.take_disconnected_outs();
        // dcrd reads its cache map directly here, so an explicit spent
        // marker counts as no entry, as its nil does.
        let cache = self.utxo_cache.get_mut();
        let mut updates = view.commit_unordered(
            |key| matches!(cache.get(key), Some(Some(entry)) if !entry.is_spent()),
        );
        let mut delta = crate::utxoview::UtxoSetDelta::default();
        for (key, entry) in updates.drain(..) {
            if entry.is_spent() {
                let (spent, slot_state) = self.cache_spend_entry(key);
                if let Some((spent_amount, _)) = spent {
                    #[allow(
                        clippy::arithmetic_side_effects,
                        reason = "net block UTXO count and atom delta fit well inside i64"
                    )]
                    {
                        delta.count -= 1;
                        delta.amount -= spent_amount;
                    }
                }
                if assertions_enabled {
                    Self::assert_spend_committed(best_hash, key, spent, slot_state);
                }
            } else {
                let amount = entry.amount();
                #[allow(
                    clippy::arithmetic_side_effects,
                    reason = "net block UTXO count and atom delta fit well inside i64"
                )]
                {
                    delta.count += 1;
                    delta.amount += amount;
                }
                let backend_may_hold = disconnected.contains(&UtxoKey(key));
                let (replaced, final_state_bits) =
                    self.cache_add_entry(key, entry, backend_may_hold);
                if let Some(replaced_entry) = &replaced
                    && !replaced_entry.is_spent()
                {
                    #[allow(
                        clippy::arithmetic_side_effects,
                        reason = "net block UTXO count and atom delta fit well inside i64"
                    )]
                    {
                        delta.count -= 1;
                        delta.amount -= replaced_entry.amount();
                    }
                }
                if assertions_enabled {
                    Self::assert_add_committed(best_hash, key, replaced.as_ref(), final_state_bits);
                }
            }
        }
        // The view fills the same buffer at its next commit.
        view.keep_commit_buffer(updates);

        if let Some(expected_delta) = view.take_commit_expected_delta()
            && delta != expected_delta
        {
            panic!(
                "committing view@{best_hash} changed the utxo set by {} entries and {} atoms \
                 instead of the expected {} entries and {} atoms",
                delta.count, delta.amount, expected_delta.count, expected_delta.amount
            );
        }
    }

    /// Assert the cache state after committing a spent entry (dcrd
    /// `UtxoCache.assertSpendCommitted`, `utxocache.go:554-575`, since
    /// `fb1f4b70`), using the slot state returned directly from
    /// [`Self::cache_spend_entry`] without a second map lookup.
    fn assert_spend_committed(
        best_hash: Hash,
        key: OutPointKey,
        spent: Option<(i64, bool)>,
        slot_state: Option<Option<u8>>,
    ) {
        let outpoint = || OutPoint {
            hash: Hash(key.0),
            index: key.1,
            tree: key.2,
        };
        if let Some(Some(bits)) = slot_state
            && (bits & crate::utxoentry::UTXO_STATE_SPENT) == 0
        {
            let outpoint = outpoint();
            panic!(
                "output {outpoint} (tree {}) from view@{best_hash} is unspent in the cache after \
                 being committed as spent",
                outpoint.tree
            );
        }
        if let Some((_, true)) = spent
            && !matches!(slot_state, Some(None))
        {
            let outpoint = outpoint();
            panic!(
                "output {outpoint} (tree {}) from view@{best_hash} is fresh and does not have a \
                 nil entry in the cache after being committed as spent",
                outpoint.tree
            );
        }
        if let Some(Some(bits)) = slot_state
            && (bits & crate::utxoentry::UTXO_STATE_MODIFIED) == 0
        {
            let outpoint = outpoint();
            panic!(
                "output {outpoint} (tree {}) from view@{best_hash} is not marked modified after \
                 being committed as spent",
                outpoint.tree
            );
        }
        if let Some((_, false)) = spent
            && !matches!(
                slot_state,
                Some(Some(bits))
                    if (bits & crate::utxoentry::UTXO_STATE_SPENT) != 0
                        && (bits & crate::utxoentry::UTXO_STATE_MODIFIED) != 0
            )
        {
            let outpoint = outpoint();
            panic!(
                "output {outpoint} (tree {}) from view@{best_hash} might exist in the backend \
                 but is not retained as the modified spent entry in the cache after being \
                 committed as spent",
                outpoint.tree
            );
        }
    }

    /// Assert the cache state after committing an unspent entry (dcrd
    /// `UtxoCache.assertAddCommitted`, `utxocache.go:599-619`, since
    /// `fb1f4b70`), using the final state bits returned directly from
    /// [`Self::cache_add_entry`] without a second map lookup.
    fn assert_add_committed(
        best_hash: Hash,
        key: OutPointKey,
        replaced: Option<&UtxoEntry>,
        final_state_bits: u8,
    ) {
        let outpoint = || OutPoint {
            hash: Hash(key.0),
            index: key.1,
            tree: key.2,
        };
        if (final_state_bits & crate::utxoentry::UTXO_STATE_SPENT) != 0
            || (final_state_bits & crate::utxoentry::UTXO_STATE_MODIFIED) == 0
        {
            let outpoint = outpoint();
            panic!(
                "output {outpoint} (tree {}) from view@{best_hash} is not the modified unspent \
                 entry in the cache after being committed as unspent",
                outpoint.tree
            );
        }
        let is_fresh = (final_state_bits & crate::utxoentry::UTXO_STATE_FRESH) != 0;
        let want_fresh = replaced.is_none_or(UtxoEntry::is_fresh);
        if is_fresh != want_fresh {
            let outpoint = outpoint();
            panic!(
                "output {outpoint} (tree {}) from view@{best_hash} has incorrect fresh state \
                 after being committed (entry {is_fresh}, want {want_fresh})",
                outpoint.tree,
            );
        }
    }

    /// Add or update an unspent entry in the cache and return any
    /// replaced entry together with the stored entry's final state bits
    /// (dcrd `UtxoCache.addEntry`, `utxocache.go:277-315`): new-to-cache
    /// entries are marked fresh and updates take the existing entry's
    /// freshness, clearing any fresh bit the incoming entry carries when
    /// the existing one is not (`utxocache.go:305-310`).
    ///
    /// `backend_may_hold` says that the backend may hold a row for the
    /// output even when the cache has no slot for it, as it may for an
    /// output a disconnect marked spent.  Over a missing slot, such an
    /// entry checks the backend (see [`Self::commit_view`]).
    fn cache_add_entry(
        &mut self,
        key: OutPointKey,
        mut entry: UtxoEntry,
        backend_may_hold: bool,
    ) -> (Option<UtxoEntry>, u8) {
        entry.set_state_bits(entry.state_bits() | crate::utxoentry::UTXO_STATE_MODIFIED);
        let entry_size = utxo_entry_size(&entry);
        let mut total = self.utxo_total_entry_size.get();
        let missing_slot_backend =
            if backend_may_hold && !self.utxo_cache.get_mut().contains_key(&key) {
                self.backend_fetch_entry(&key)
            } else {
                None
            };
        // One probe of the map for the lookup and store alike.
        let slot = self.utxo_cache.get_mut().get_or_insert_none(key);
        let replaced = match slot.take() {
            Some(existing) => {
                if existing.is_fresh() {
                    entry.set_state_bits(entry.state_bits() | crate::utxoentry::UTXO_STATE_FRESH);
                } else {
                    entry.set_state_bits(entry.state_bits() & !crate::utxoentry::UTXO_STATE_FRESH);
                }
                total = total.saturating_sub(utxo_entry_size(&existing));
                Some(existing)
            }
            None => {
                if let Some(backend_entry) = missing_slot_backend {
                    entry.set_state_bits(entry.state_bits() & !crate::utxoentry::UTXO_STATE_FRESH);
                    Some(backend_entry)
                } else {
                    entry.set_state_bits(entry.state_bits() | crate::utxoentry::UTXO_STATE_FRESH);
                    None
                }
            }
        };
        let final_state_bits = entry.state_bits();
        *slot = Some(entry);
        self.utxo_total_entry_size
            .set(total.saturating_add(entry_size));
        (replaced, final_state_bits)
    }

    /// Spend an output in the cache and return `(spent, slot_state)`
    /// where `spent` is `Some((amount, was_fresh))` when an existing
    /// unspent entry was transitioned to spent and `slot_state` mirrors
    /// the resulting cache slot (`None` if absent, `Some(None)` for a
    /// nil tombstone, `Some(Some(state_bits))` for a stored entry) so
    /// [`Self::assert_spend_committed`] needs no second map lookup
    /// (dcrd `UtxoCache.spendEntry`, `utxocache.go:328-424`).
    fn cache_spend_entry(&mut self, key: OutPointKey) -> (Option<(i64, bool)>, Option<Option<u8>>) {
        // What the cache probe decided; the mutating follow-ups run
        // with the probe's borrow released.
        enum SpendAction {
            Noop(Option<u8>),
            MarkedSpent(i64, u8),
            FreshToNil(u64, i64),
            BackendLookup,
        }
        let action = match self.utxo_cache.get_mut().get_mut(&key) {
            Some(slot) => match slot {
                None => SpendAction::Noop(None),
                // Nothing to update when the cache already holds the
                // output spent, and it is not a double spend (dcrd
                // `utxocache.go:340-358`).
                Some(entry) if entry.is_spent() => SpendAction::Noop(Some(entry.state_bits())),
                Some(entry) => {
                    let amount = entry.amount();
                    if entry.is_fresh() {
                        // A fresh entry was never flushed: replace it
                        // in place with an explicit spent marker so
                        // later lookups still hit.
                        let removed_size = utxo_entry_size(entry);
                        *slot = None;
                        SpendAction::FreshToNil(removed_size, amount)
                    } else {
                        let bits = entry.state_bits()
                            | crate::utxoentry::UTXO_STATE_SPENT
                            | crate::utxoentry::UTXO_STATE_MODIFIED;
                        entry.set_state_bits(bits);
                        SpendAction::MarkedSpent(amount, bits)
                    }
                }
            },
            None => SpendAction::BackendLookup,
        };
        match action {
            SpendAction::Noop(slot) => (None, Some(slot)),
            SpendAction::MarkedSpent(amount, bits) => (Some((amount, false)), Some(Some(bits))),
            SpendAction::FreshToNil(removed_size, amount) => {
                self.utxo_total_entry_size.set(
                    self.utxo_total_entry_size
                        .get()
                        .saturating_sub(removed_size),
                );
                (Some((amount, true)), Some(None))
            }
            // The output has no cache entry at all: pull it from the
            // backend so the next flush removes its row (a missing
            // backend entry is not an error and is NOT negatively
            // cached here — a double spend would be the only future
            // lookup).
            SpendAction::BackendLookup => {
                self.utxo_cache_misses
                    .set(self.utxo_cache_misses.get().wrapping_add(1));
                if let Some(mut entry) = self.backend_fetch_entry(&key) {
                    let amount = entry.amount();
                    let was_fresh = entry.is_fresh();
                    self.utxo_total_entry_size.set(
                        self.utxo_total_entry_size
                            .get()
                            .saturating_add(utxo_entry_size(&entry)),
                    );
                    let bits = entry.state_bits()
                        | crate::utxoentry::UTXO_STATE_SPENT
                        | crate::utxoentry::UTXO_STATE_MODIFIED;
                    entry.set_state_bits(bits);
                    self.utxo_cache.get_mut().insert(key, Some(entry));
                    (Some((amount, was_fresh)), Some(Some(bits)))
                } else {
                    (None, None)
                }
            }
        }
    }

    /// Fetch an entry from the backend, bypassing the cache: the
    /// utxo set bucket on disk for database-backed chains (dcrd
    /// `levelDbUtxoBackend.FetchEntry`) and the in-memory map for the
    /// pure-memory test chains.  Missing outputs return `None`;
    /// entries for spent outputs and undecodable rows panic — the
    /// resolver seam has no error channel, so the class dcrd surfaces
    /// as backend errors aborts here (a documented divergence).
    ///
    /// A redb *read* error aborts here too.  `db_fetch_utxo_entry`
    /// reads with `Bucket::try_get`, which returns it rather than
    /// reading it as a missing output, as `levelDbUtxoBackend.Get`
    /// separates `ErrNotFound` from a real error and `dbFetchUtxoEntry`
    /// propagates it.  Read as absence it would not stay within one
    /// transaction: after an I/O error redb keeps serving cached pages
    /// and fails only the uncached ones, so every later block needing
    /// an uncached output would be rejected as `ErrMissingTxOut` until
    /// restart.
    fn backend_fetch_entry(&self, key: &OutPointKey) -> Option<UtxoEntry> {
        let Some(db) = &self.db else {
            return self.utxo_backend.get(key).cloned();
        };
        let outpoint = OutPoint {
            hash: Hash(key.0),
            index: key.1,
            tree: key.2,
        };
        let mut found: Option<UtxoEntry> = None;
        db.view(|tx| {
            found = crate::chaindb::db_fetch_utxo_entry(tx, &outpoint)
                .expect("corrupt utxo backend entry");
            Ok(())
        })
        .expect("utxo backend read");
        found
    }

    /// The eviction height for a flush at the given best height —
    /// the height the flush records, exactly the parameter dcrd's
    /// `flush` receives: entries in blocks below it leave the cache
    /// when the maximum size has been reached, and zero (no height
    /// eviction) otherwise (the eviction half of dcrd
    /// `UtxoCache.flush`).
    fn utxo_calc_flush_eviction_height(&self, best_height: u32) -> u32 {
        if self.utxo_cache_total_size() < self.utxo_cache_max_bytes {
            return 0;
        }
        self.calc_eviction_height(best_height)
    }

    /// The eviction height from the best height and the last eviction
    /// height (dcrd `UtxoCache.calcEvictionHeight`).
    fn calc_eviction_height(&self, best_height: u32) -> u32 {
        if best_height < self.utxo_last_eviction_height {
            return best_height;
        }
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "best_height >= utxo_last_eviction_height by the early return above"
        )]
        let last_eviction_depth = best_height - self.utxo_last_eviction_height;
        let num_blocks_to_evict =
            (f64::from(last_eviction_depth) * UTXO_CACHE_EVICTION_PERCENTAGE).ceil() as u32;
        self.utxo_last_eviction_height
            .saturating_add(num_blocks_to_evict)
    }

    /// The total size of the cache in dcrd's accounting: the map
    /// overhead, outpoint, and pointer per entry plus the entry sizes
    /// (dcrd `UtxoCache.totalSize`).
    fn utxo_cache_total_size(&self) -> u64 {
        let num_entries = self.utxo_cache.borrow().len() as u64;
        UTXO_CACHE_MAP_OVERHEAD
            .saturating_add(UTXO_CACHE_OUTPOINT_SIZE)
            .saturating_add(UTXO_CACHE_POINTER_SIZE)
            .saturating_mul(num_entries)
            .saturating_add(self.utxo_total_entry_size.get())
    }

    /// Whether a non-forced flush is due (dcrd
    /// `UtxoCache.shouldFlush`): not when already flushed through the
    /// best hash, and otherwise when the maximum size or the periodic
    /// flush interval has been reached.  The interval counts from the
    /// last flush a durable commit has carried, not from the last flush
    /// as dcrd's does, so a periodic flush can follow a size-triggered
    /// one sooner than dcrd's would, when no durable commit has carried
    /// that one yet.
    fn utxo_should_flush(&self, best_hash: &Hash) -> bool {
        if self.utxo_last_flush_hash == *best_hash {
            return false;
        }
        if self.utxo_cache_total_size() >= self.utxo_cache_max_bytes {
            return true;
        }
        self.utxo_periodic_flush_due()
    }

    /// Whether the periodic flush interval has been reached: the time
    /// test of dcrd `UtxoCache.shouldFlush` (`utxocache.go:678`),
    /// counted from the last flush a durable commit has carried.  Never
    /// while the commit the last periodic flush asked for has not been
    /// seen to land (`utxo_periodic_awaiting`).
    fn utxo_periodic_flush_due(&self) -> bool {
        if self.utxo_periodic_awaiting.is_some() {
            return false;
        }
        let (Some(now), Some(last)) = (self.periodic_now(), self.utxo_last_durable_flush_nanos)
        else {
            return false;
        };
        now.saturating_sub(last) >= UTXO_PERIODIC_FLUSH_SECS.saturating_mul(NANOS_PER_SEC)
    }

    /// Conditionally flush the cache to the backend (dcrd
    /// `UtxoCache.MaybeFlush`).
    ///
    /// A forced flush ends in a durable database flush, as every dcrd
    /// flush follows one (`flushBlockDB`, `utxocache.go:722`).  One the
    /// periodic interval has come due for asks the database for a flush
    /// whose commit, in the daemon, is made on a thread of its own
    /// (`Database::flush_in_background`), and returns while it is made.
    /// A flush only the size limit tripped commits its rows and the set
    /// state in one transaction and returns with them in the database's
    /// write cache, where the next durable commit picks them up: the
    /// write cache's own (its size, its timer, an index's request), or
    /// the next forced or periodic flush here.  Each of those is decided
    /// as a block connects or a transaction commits, so while nothing
    /// does either, the rows wait there for a clean shutdown: the wait is
    /// bounded in work, not in time.
    ///
    /// Whichever durable commit carries a flush, the flush counts for
    /// the periodic interval once it has landed, from the time the flush
    /// was written ([`Chain::utxo_settle_durable`], called first here).
    ///
    /// dcrd flushes the block database first because its UTXO set is a
    /// separate database that must never run ahead of the block index.
    /// Here both are rows of one store, and every durable commit holds
    /// whole transactions in the order they committed.  The rows and
    /// the set state are written in one transaction, so on disk they
    /// always describe the same block, and that block's connect is in
    /// the same durable state.  The best state is at or past that
    /// block, except across an interrupted disconnect, where the set
    /// state names the disconnected block and its spend journal row is
    /// still present, because the row is removed in a later
    /// transaction.  An unclean stop loses what followed the last
    /// durable commit, which [`Chain::initialize_utxo_state`] and the
    /// block download make up.
    fn maybe_flush_utxo_cache(
        &mut self,
        best_hash: Hash,
        best_height: u32,
        force: bool,
    ) -> Result<(), crate::chaindb::ChainDbError> {
        self.utxo_settle_durable();
        if force {
            return self.flush_utxo_cache(best_hash, best_height);
        }
        if self.utxo_should_flush(&best_hash) {
            // The clock never steps back, so a flush the interval
            // granted is still due at this second reading.
            let end = if self.utxo_periodic_flush_due() {
                UtxoFlushEnd::Periodic
            } else {
                UtxoFlushEnd::Commit
            };
            self.flush_utxo_cache_with(best_hash, best_height, end)?;
        }
        Ok(())
    }

    /// Flush the cache to the backend (dcrd `UtxoCache.flush`): the
    /// modified entries are written — spent tombstones delete their
    /// backend rows, unspent entries land with the cache state
    /// cleared — and the cache then evicts tombstones, spent entries,
    /// and (once the maximum size has been reached) entries in blocks
    /// below the eviction height, keeping the rest as clean read
    /// cache.  The entry writes and the utxo set state land in ONE
    /// database transaction, exactly as dcrd's backend
    /// `PutUtxos(utxos, state)` couples them, so a crash can never
    /// leave the flushed set and its recorded state out of step.  The
    /// flush ends in a durable database flush.
    fn flush_utxo_cache(
        &mut self,
        last_flush_hash: Hash,
        last_flush_height: u32,
    ) -> Result<(), crate::chaindb::ChainDbError> {
        self.flush_utxo_cache_with(last_flush_hash, last_flush_height, UtxoFlushEnd::Durable)
    }

    /// [`Chain::flush_utxo_cache`], ending as `end` says once the rows
    /// and the set state are committed; see
    /// [`Chain::maybe_flush_utxo_cache`] for which flush ends how.
    fn flush_utxo_cache_with(
        &mut self,
        last_flush_hash: Hash,
        last_flush_height: u32,
        end: UtxoFlushEnd,
    ) -> Result<(), crate::chaindb::ChainDbError> {
        if self.utxo_flush_test_hooks.disabled {
            return Ok(());
        }
        let eviction_height = self.utxo_calc_flush_eviction_height(last_flush_height);
        if let Some(db) = &self.db {
            // The rows are serialized straight out of the cache, which
            // ignores the state bits, so nothing is cloned to clear
            // them first.
            let cache = self.utxo_cache.borrow();
            db.update(|tx| {
                crate::chaindb::db_put_utxos(tx, utxo_flush_rows(&cache))
                    .map_err(chain_db_to_db_error)?;
                crate::chaindb::db_put_utxo_set_state(
                    tx,
                    &crate::utxoio::UtxoSetState {
                        last_flush_height,
                        last_flush_hash,
                    },
                )
                .map_err(chain_db_to_db_error)?;
                Ok(())
            })
            .map_err(crate::chaindb::ChainDbError::Db)?;
        } else {
            self.utxo_flush_to_memory_backend();
        }
        // The eviction needs the rows only committed, not durable: an
        // evicted entry is read back through the database cache's
        // overlay until that reaches disk, and a crash before then loses
        // the in-memory state along with it.
        self.utxo_flush_finish(eviction_height, last_flush_hash);
        if let Some(log) = self.utxo_flush_test_hooks.log.as_mut() {
            log.push((last_flush_hash, last_flush_height));
        }
        // A chain without a database has no write cache, so each of its
        // flushes counts.
        let Some(db) = self.db.as_ref() else {
            self.utxo_stamp_durable_flush();
            return Ok(());
        };
        // Every commit up to the flush's own, which is the last: a commit
        // another thread made since only makes the mark later, and a
        // flush that captures the mark's commits captures this one's.
        let mark = db.commit_mark();
        match end {
            // A size-triggered flush returns here, and its rows ride in
            // the next durable commit, which counts it once it has
            // landed.
            UtxoFlushEnd::Commit => {
                let written = self.periodic_now();
                self.utxo_awaiting_durable.push_back((mark, written));
            }
            // The periodic flush asks for the durable commit itself but
            // does not wait for it; with background commits off it is
            // made before the call returns, and settles at once.  The
            // clock is read after the call, which is where it was read
            // when this flush ended in `Database::flush`.
            UtxoFlushEnd::Periodic => {
                db.flush_in_background()
                    .map_err(crate::chaindb::ChainDbError::Db)?;
                let written = self.periodic_now();
                self.utxo_awaiting_durable.push_back((mark, written));
                self.utxo_periodic_awaiting = Some(mark);
                self.utxo_settle_durable();
            }
            // A forced flush is the chain's durability barrier, as
            // dcrd's `flushBlockDB` is for every flush of its cache, and
            // carries every flush before it.
            UtxoFlushEnd::Durable => {
                db.flush().map_err(crate::chaindb::ChainDbError::Db)?;
                self.utxo_stamp_durable_flush();
                self.utxo_awaiting_durable.clear();
                self.utxo_periodic_awaiting = None;
            }
        }
        Ok(())
    }

    /// Count every utxo cache flush a durable commit has carried since
    /// the last look: move the durable-flush stamp to the time the
    /// newest of them was written, never back, and let the periodic
    /// interval come due again once the commit the last periodic flush
    /// asked for has landed.
    ///
    /// The database says a commit has landed only after its sync has
    /// returned and it has retired what it captured
    /// (`Database::is_durable`), so nothing here counts a flush a crash
    /// can still lose; one whose commit failed latches the database and
    /// is never counted.  Looked at each time the chain decides whether
    /// to flush, after every block it connects, so a commit that lands
    /// between two blocks counts at the second, from the time its flush
    /// was written all the same.
    fn utxo_settle_durable(&mut self) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let mut settled: Option<i64> = None;
        while let Some(&(mark, written)) = self.utxo_awaiting_durable.front() {
            if !db.is_durable(mark) {
                break;
            }
            self.utxo_awaiting_durable.pop_front();
            settled = settled.max(written);
        }
        if self
            .utxo_periodic_awaiting
            .is_some_and(|mark| db.is_durable(mark))
        {
            self.utxo_periodic_awaiting = None;
        }
        if let Some(written) = settled {
            let stamp = self
                .utxo_last_durable_flush_nanos
                .map_or(written, |last| last.max(written));
            self.utxo_last_durable_flush_nanos = Some(stamp);
        }
    }

    /// Apply the modified cache entries to the in-memory backend of a
    /// chain without a database (the write half of dcrd
    /// `UtxoCache.flush`; dcrd's `dbPutUtxoEntry` skips unmodified
    /// entries the same way).  Database-backed chains write
    /// [`utxo_flush_rows`] inside their flush transaction instead.
    fn utxo_flush_to_memory_backend(&mut self) {
        let mut memory_writes: Vec<(OutPointKey, Option<UtxoEntry>)> = Vec::new();
        for (key, entry) in self.utxo_cache.get_mut().iter_dirty_shards() {
            let Some(entry) = entry else {
                continue;
            };
            if !entry.is_modified() {
                continue;
            }
            if entry.is_spent() {
                memory_writes.push((key.0, None));
            } else {
                let mut cleaned = entry.clone();
                cleaned.set_state_bits(0);
                memory_writes.push((key.0, Some(cleaned)));
            }
        }
        for (key, write) in memory_writes {
            match write {
                None => {
                    self.utxo_backend.remove(&key);
                }
                Some(entry) => {
                    self.utxo_backend.insert(key, entry);
                }
            }
        }
    }

    /// Evict and clean the cache after a successful backend write
    /// (the post-write half of dcrd `UtxoCache.flush`): tombstones,
    /// spent entries, and entries below the eviction height leave;
    /// everything retained has its modified and fresh flags cleared.
    /// Live ticket submissions are retained across mid-IBD evictions
    /// while the retained total stays below `utxo_cache_max_bytes` so
    /// votes and revocations hit memory instead of disk.
    fn utxo_flush_finish(&mut self, eviction_height: u32, last_flush_hash: Hash) {
        let mut total = self.utxo_total_entry_size.get();
        let retain_tickets = eviction_height != 0 && self.utxo_cache_max_bytes > 1;
        let cache = self.utxo_cache.get_mut();
        if eviction_height == 0 {
            cache.retain_dirty_and_compact(|_, entry| {
                let evict = match entry {
                    None => true,
                    Some(e) => e.is_spent(),
                };
                if evict {
                    if let Some(e) = entry {
                        total = total.saturating_sub(utxo_entry_size(e));
                    }
                    return false;
                }
                if let Some(e) = entry {
                    e.set_state_bits(
                        e.state_bits()
                            & !(crate::utxoentry::UTXO_STATE_MODIFIED
                                | crate::utxoentry::UTXO_STATE_FRESH),
                    );
                }
                true
            });
            #[cfg(test)]
            debug_assert!(
                cache.iter().all(|(_, entry)| entry
                    .as_ref()
                    .is_some_and(|e| !e.is_spent() && !e.is_modified() && !e.is_fresh())),
                "retain_dirty_and_compact missed a spent/tombstone/modified/fresh entry"
            );
        } else {
            cache.retain_and_compact(|_, entry| {
                let evict = match entry {
                    None => true,
                    Some(e) => {
                        e.is_spent()
                            || (e.block_height() < i64::from(eviction_height)
                                && !(retain_tickets && e.ticket_minimal_outputs_data().is_some()))
                    }
                };
                if evict {
                    if let Some(e) = entry {
                        total = total.saturating_sub(utxo_entry_size(e));
                    }
                    return false;
                }
                if let Some(e) = entry {
                    e.set_state_bits(
                        e.state_bits()
                            & !(crate::utxoentry::UTXO_STATE_MODIFIED
                                | crate::utxoentry::UTXO_STATE_FRESH),
                    );
                }
                true
            });
        }
        if retain_tickets && total >= self.utxo_cache_max_bytes {
            self.utxo_cache.get_mut().retain_and_compact(|_, entry| {
                let evict = match entry {
                    None => true,
                    Some(e) => e.block_height() < i64::from(eviction_height),
                };
                if evict {
                    if let Some(e) = entry {
                        total = total.saturating_sub(utxo_entry_size(e));
                    }
                    return false;
                }
                true
            });
        }
        self.utxo_cache.get_mut().clear_dirty_hints();
        self.utxo_total_entry_size.set(total);
        self.utxo_last_flush_hash = last_flush_hash;
        if eviction_height != 0 {
            self.utxo_last_eviction_height = eviction_height;
        }
    }

    /// Stamp, now, a flush that ended in a durable database flush, or
    /// any flush of a chain without a database (dcrd `c.lastFlushTime =
    /// c.timeNow()`, `utxocache.go:769`, which every dcrd flush reaches);
    /// the other flushes are stamped by [`Chain::utxo_settle_durable`]
    /// once a durable commit has carried them.  With no monotonic clock,
    /// a flush before the first processing call (gettxoutsetinfo's) has
    /// no time to stamp, and leaves the stamp for that call's adjusted
    /// time to seed.
    fn utxo_stamp_durable_flush(&mut self) {
        if let Some(now) = self.periodic_now() {
            self.utxo_last_durable_flush_nanos = Some(now);
        }
    }

    /// Catch the utxo set up to the tip of the best chain (dcrd
    /// `UtxoCache.Initialize`, without the backend upgrade step that
    /// does not apply to a fresh implementation): since the cache
    /// only flushes periodically, an unclean shutdown leaves the
    /// recorded utxo set state behind the best chain — or past it,
    /// across an interrupted disconnect.  Blocks are disconnected
    /// back to the fork point using their spend journals and replayed
    /// forward through the cache until the set matches the tip.  On a
    /// fresh backend the state is simply recorded at the tip.
    ///
    /// It opens and closes with dcrd's two Info lines, "UTXO cache
    /// initializing (max size: N MiB)..." and "UTXO cache initialization
    /// completed" (`utxocache.go:825`, `:863`, `:1060`), so a catch-up
    /// after a crash is visible between them.  The size is the cache's
    /// maximum at the time, which is why the daemon sets it before the
    /// open ([`OpenConfig::utxo_cache_max_bytes`]).  A failed or
    /// interrupted catch-up returns without the second line, as dcrd's
    /// does.
    pub fn initialize_utxo_state(
        &mut self,
        params: &Params,
    ) -> Result<(), crate::chaindb::ChainDbError> {
        if self.db.is_none() {
            return Ok(());
        }
        self.log(
            LogLevel::Info,
            &format!(
                "UTXO cache initializing (max size: {} MiB)...",
                self.utxo_cache_max_bytes / 1024 / 1024
            ),
        );

        // The recorded utxo set state.
        let mut state: Option<crate::utxoio::UtxoSetState> = None;
        let mut state_err: Option<crate::chaindb::ChainDbError> = None;
        {
            let db = self.db.as_ref().expect("checked above");
            db.view(|tx| {
                match crate::chaindb::db_fetch_utxo_set_state(tx) {
                    Ok(s) => state = s,
                    Err(e) => state_err = Some(e),
                }
                Ok(())
            })
            .map_err(crate::chaindb::ChainDbError::Db)?;
        }
        if let Some(e) = state_err {
            return Err(e);
        }

        let tip = self.best_chain.tip().expect("best chain tip");
        let (tip_hash, tip_height) = {
            let n = self.store.node(tip);
            (n.hash, n.height)
        };

        // A fresh backend: record the state at the tip (dcrd's
        // `PutUtxos` over the empty cache).
        let state = match state {
            None => {
                let recorded = crate::utxoio::UtxoSetState {
                    last_flush_height: tip_height as u32,
                    last_flush_hash: tip_hash,
                };
                let db = self.db.as_ref().expect("checked above");
                db.update(|tx| {
                    crate::chaindb::db_put_utxo_set_state(tx, &recorded)
                        .map_err(chain_db_to_db_error)?;
                    Ok(())
                })
                .map_err(crate::chaindb::ChainDbError::Db)?;
                recorded
            }
            Some(s) => s,
        };

        // Start from the recorded state (dcrd seeds the last flush
        // hash and eviction height from it).
        self.utxo_last_flush_hash = state.last_flush_hash;
        self.utxo_last_eviction_height = state.last_flush_height;

        // Already caught up to the tip.
        if state.last_flush_hash == tip_hash {
            self.log(LogLevel::Info, "UTXO cache initialization completed");
            return Ok(());
        }

        // The last flushed block must exist in the index; anything
        // else is backend corruption (dcrd panics identically).
        let last_flushed = self
            .index
            .lookup_node(&state.last_flush_hash)
            .unwrap_or_else(|| {
                panic!(
                    "last flushed block node hash {} (height {}) does not exist",
                    state.last_flush_hash, state.last_flush_height
                )
            });

        // The marker must also agree with the index about that block's
        // HEIGHT, which the lookup above does not check.
        //
        // This is the one place a rolled-back metadata store is cheaply
        // detectable. `reconcileDB` compares the block-file cursor against
        // the block files and nothing else, so a store that lost recent
        // commits comes up looking like an ordinary unclean shutdown; the
        // 2026-08-17 fjall work found a journal truncation leaving rows the
        // marker does not account for, and nothing at startup noticed. A
        // marker and an index that disagree about the same hash's height is
        // the signature of exactly that: two durability domains that rolled
        // back by different amounts.
        //
        // It is narrower than the invariant `crash.rs` asserts, which counts
        // the rows a marker names. A live UTXO set records no expected row
        // count, so that check has nothing to compare against here. This one
        // costs a field comparison on a node already loaded.
        let indexed_height = self.store.node(last_flushed).height;
        if indexed_height as u32 != state.last_flush_height {
            panic!(
                "utxo set state names block {} at height {}, but the block index has it at \
                 height {indexed_height}: the metadata store and the block index disagree, \
                 which a consistent shutdown cannot produce",
                state.last_flush_hash, state.last_flush_height
            );
        }
        let fork = self.best_chain.find_fork(&self.store, last_flushed);

        let mut view = UtxoView::new();
        view.set_best_hash(tip_hash);
        view.enable_commit_assertions();
        let mut assert_scratch = crate::utxoview::AssertScratch::default();

        // Disconnect back to the point of the fork: unspend the spent
        // txos from each block's journal and remove the utxos it
        // created.  Blocks only need disconnecting when an unclean
        // shutdown occurred between a block being disconnected and
        // the cache being flushed; in the typical catch-up the fork
        // IS the last flushed node and this loop is skipped.
        let mut n = Some(last_flushed);
        let mut next_block_to_detach: Option<Arc<MsgBlock>> = None;
        while let Some(id) = n {
            if Some(id) == fork {
                break;
            }
            // Stop promptly on a shutdown request, before each block
            // (dcrd `utxocache.go:893-898`).  The replay so far stays
            // in the cache, unflushed, exactly as dcrd leaves it.
            if self.interrupt_requested() {
                return Err(crate::chaindb::ChainDbError::Interrupted);
            }
            let block = match next_block_to_detach.take() {
                Some(b) => b,
                None => self.block_arc(id)?,
            };
            assert_eq!(
                self.store.node(id).hash,
                block.header.block_hash(),
                "detach block node hash does not match the block"
            );
            // The parent is also the next block to detach, so it moves
            // into `next_block_to_detach` once this block is done with
            // it rather than being loaded again (dcrd
            // `nextBlockToDetach`).
            let parent_id = self.store.node(id).parent.expect("detached block parent");
            let parent = self.block_arc(parent_id)?;

            // The treasury agenda state of the block being detached and
            // that of its parent, which it may have disapproved
            // (`utxocache.go:926-935`).
            let prev_height = Some(self.store.node(parent_id).height);
            let (is_treasury_enabled, is_parent_treasury_enabled) = {
                let parent_view = NodeBranchView {
                    store: &self.store,
                    tip: parent_id,
                };
                (
                    crate::agendas::is_treasury_agenda_active(&parent_view, prev_height, params)
                        .map_err(crate::chaindb::ChainDbError::Rule)?,
                    crate::agendas::is_parent_treasury_agenda_active(
                        &parent_view,
                        prev_height,
                        params,
                    )
                    .map_err(crate::chaindb::ChainDbError::Rule)?,
                )
            };
            let stxos = self
                .fetch_spend_journal(&block, is_treasury_enabled)
                .map_err(|e| crate::chaindb::ChainDbError::Corrupt(e.description.clone()))?;
            view.disconnect_block(
                params,
                &block,
                &parent,
                &stxos,
                &ChainUtxoResolver { chain: self },
                is_treasury_enabled,
                is_parent_treasury_enabled,
            )
            .map_err(|e| {
                crate::chaindb::ChainDbError::Corrupt(format!("utxo catch-up disconnect: {e:?}"))
            })?;
            view.assert_block_disconnected(
                params,
                &block,
                &parent,
                is_treasury_enabled,
                is_parent_treasury_enabled,
                &mut assert_scratch,
            );
            self.commit_view(&mut view);
            let (parent_hash, parent_height) = {
                let p = self.store.node(parent_id);
                (p.hash, p.height as u32)
            };
            self.maybe_flush_utxo_cache(parent_hash, parent_height, false)?;
            next_block_to_detach = Some(parent);
            n = Some(parent_id);
        }

        // Replay the blocks after the fork point forward through the
        // cache.
        let mut attach_nodes = Vec::new();
        let mut m = Some(tip);
        while let Some(id) = m {
            if Some(id) == fork {
                break;
            }
            attach_nodes.push(id);
            m = self.store.node(id).parent;
        }
        attach_nodes.reverse();
        let mut prev_block_attached: Option<Arc<MsgBlock>> = None;
        for id in attach_nodes {
            // dcrd checks for a shutdown request before each block here
            // too (`utxocache.go:989-994`).
            if self.interrupt_requested() {
                return Err(crate::chaindb::ChainDbError::Interrupted);
            }
            // The parent is the block attached on the previous
            // iteration; only the first node's parent is fetched (dcrd
            // `prevBlockAttached`), so each block is loaded once.
            let block = self.block_arc(id)?;
            let parent_id = self.store.node(id).parent.expect("attach parent");
            let parent = match prev_block_attached.take() {
                Some(p) => p,
                None => self.block_arc(parent_id)?,
            };
            assert_eq!(
                self.store.node(parent_id).hash,
                parent.header.block_hash(),
                "attach block node parent hash does not match the parent block"
            );
            // The treasury agenda state of the block being attached and
            // that of its parent, which it may disapprove
            // (`utxocache.go:1019-1028`).
            let prev_height = Some(self.store.node(parent_id).height);
            let (is_treasury_enabled, is_parent_treasury_enabled) = {
                let parent_view = NodeBranchView {
                    store: &self.store,
                    tip: parent_id,
                };
                (
                    crate::agendas::is_treasury_agenda_active(&parent_view, prev_height, params)
                        .map_err(crate::chaindb::ChainDbError::Rule)?,
                    crate::agendas::is_parent_treasury_agenda_active(
                        &parent_view,
                        prev_height,
                        params,
                    )
                    .map_err(crate::chaindb::ChainDbError::Rule)?,
                )
            };
            let tx_hashes = BlockTxHashes::compute(&block);
            let tx_types = BlockTxTypes::compute(&block);
            view.connect_block_with_hashes(
                params,
                &block,
                &tx_hashes,
                Some(&tx_types),
                None,
                &parent,
                |flag| self.fetch_spend_journal(&parent, flag),
                &ChainUtxoResolver { chain: self },
                None,
                is_treasury_enabled,
                is_parent_treasury_enabled,
            )
            .map_err(|e| {
                crate::chaindb::ChainDbError::Corrupt(format!("utxo catch-up connect: {e:?}"))
            })?;
            view.assert_block_connected(
                params,
                &block,
                &tx_hashes,
                &tx_types,
                &parent,
                is_treasury_enabled,
                is_parent_treasury_enabled,
                &mut assert_scratch,
            );
            self.commit_view(&mut view);
            let (node_hash, node_height) = {
                let nd = self.store.node(id);
                (nd.hash, nd.height as u32)
            };
            self.maybe_flush_utxo_cache(node_hash, node_height, false)?;
            prev_block_attached = Some(block);
        }
        // The unflushed tail stays in the cache for the normal flush
        // triggers, exactly like dcrd's initialization.
        self.log(LogLevel::Info, "UTXO cache initialization completed");
        Ok(())
    }

    /// Whether a shutdown has been requested through the interrupt the
    /// chain was opened with (dcrd's non-blocking receive from
    /// `b.interrupt`).
    fn interrupt_requested(&self) -> bool {
        self.interrupt
            .as_ref()
            .is_some_and(|interrupt| interrupt.load(Ordering::SeqCst))
    }

    /// Fetch an entry through the cache and backend (dcrd
    /// `UtxoCache.FetchEntry`): cache hits return a clone with the
    /// modified and fresh flags cleared — spent tombstones are still
    /// returned spent, which is what preserves original entry fields
    /// across disconnects — and misses read the backend, caching the
    /// entry (or its absence) for later lookups.
    pub fn fetch_utxo_entry(&self, op: &OutPoint) -> Option<UtxoEntry> {
        let key = (op.hash.0, op.index, op.tree);
        if let Some(entry) = self.utxo_cache.borrow().get(&key) {
            self.utxo_cache_hits
                .set(self.utxo_cache_hits.get().wrapping_add(1));
            let mut cloned = entry.clone()?;
            cloned.set_state_bits(
                cloned.state_bits()
                    & !(crate::utxoentry::UTXO_STATE_MODIFIED | crate::utxoentry::UTXO_STATE_FRESH),
            );
            return Some(cloned);
        }
        self.utxo_cache_misses
            .set(self.utxo_cache_misses.get().wrapping_add(1));
        let fetched = self.backend_fetch_entry(&key);
        if let Some(entry) = &fetched {
            self.utxo_total_entry_size.set(
                self.utxo_total_entry_size
                    .get()
                    .saturating_add(utxo_entry_size(entry)),
            );
        }
        // Backend entries carry no state flags, and a missing output
        // is negatively cached so other code can use the presence of
        // an entry to avoid reloading it (dcrd caches the nil too).
        self.utxo_cache.borrow_mut().insert(key, fetched.clone());
        fetched
    }

    /// Fetch a batch of entries through the cache and backend, one
    /// result per outpoint in order: per-outpoint semantics are
    /// exactly [`Self::fetch_utxo_entry`]'s — hits are cloned with
    /// the modified and fresh flags cleared, misses are cached
    /// (missing outputs negatively) — but every cache miss of the
    /// batch reads the backend within ONE database view transaction
    /// instead of opening one per outpoint (dcrd's
    /// `UtxoCache.FetchEntries` needs no such batching because its
    /// leveldb reads are transactionless).
    pub fn fetch_utxo_entries(&self, outpoints: &[OutPoint]) -> Vec<Option<UtxoEntry>> {
        let mut results = Vec::with_capacity(outpoints.len());
        self.fetch_utxo_entries_into(outpoints, &mut results);
        results
    }

    /// [`Self::fetch_utxo_entries`] into a buffer the caller keeps:
    /// whatever `results` held is replaced with the batch's results.
    /// The view of each attached block resolves its inputs through
    /// here, into the one buffer the chain hands from view to view.
    fn fetch_utxo_entries_into(
        &self,
        outpoints: &[OutPoint],
        results: &mut Vec<Option<UtxoEntry>>,
    ) {
        // Serve cache hits and collect the missing indexes (one
        // borrow across the pass; the counters update in bulk after).
        results.clear();
        results.reserve(outpoints.len());
        let mut scratch = self.utxo_fetch_scratch.borrow_mut();
        scratch.missing.clear();
        {
            let cache = self.utxo_cache.borrow();
            for (i, op) in outpoints.iter().enumerate() {
                let key = (op.hash.0, op.index, op.tree);
                match cache.get(&key) {
                    Some(entry) => {
                        results.push(entry.clone().map(|mut cloned| {
                            cloned.set_state_bits(
                                cloned.state_bits()
                                    & !(crate::utxoentry::UTXO_STATE_MODIFIED
                                        | crate::utxoentry::UTXO_STATE_FRESH),
                            );
                            cloned
                        }));
                    }
                    None => {
                        scratch.missing.push(i);
                        results.push(None);
                    }
                }
            }
        }
        self.utxo_cache_misses.set(
            self.utxo_cache_misses
                .get()
                .wrapping_add(scratch.missing.len() as u64),
        );
        self.utxo_cache_hits.set(
            self.utxo_cache_hits
                .get()
                .wrapping_add((outpoints.len().wrapping_sub(scratch.missing.len())) as u64),
        );
        if scratch.missing.is_empty() {
            return;
        }

        // Read every miss from the backend in one view transaction
        // (or the in-memory map for the pure-memory test chains),
        // with [`Self::backend_fetch_entry`]'s exact panic semantics
        // for corruption and read failures.
        let UtxoFetchScratch {
            missing,
            miss_outpoints,
            fetched,
        } = &mut *scratch;
        miss_outpoints.clear();
        miss_outpoints.extend(missing.iter().map(|&i| outpoints[i]));
        fetched.clear();
        match &self.db {
            Some(db) => {
                db.view(|tx| {
                    crate::chaindb::db_fetch_utxo_entries_into(tx, miss_outpoints, fetched)
                        .expect("corrupt utxo backend entry");
                    Ok(())
                })
                .expect("utxo backend read");
            }
            None => {
                fetched.reserve(miss_outpoints.len());
                fetched.extend(miss_outpoints.iter().map(|op| {
                    self.utxo_backend
                        .get(&(op.hash.0, op.index, op.tree))
                        .cloned()
                }));
            }
        }

        // Cache each fetched entry (or its absence) and fill in the
        // result slots, exactly as the per-outpoint path does.  A
        // duplicate outpoint within the batch caches (and accounts
        // for) its entry only once — the key can only already be
        // present from an earlier duplicate in this same loop, since
        // the first pass saw it missing.
        let mut cache = self.utxo_cache.borrow_mut();
        for (&i, entry) in missing.iter().zip(fetched.drain(..)) {
            let op = &outpoints[i];
            let key = (op.hash.0, op.index, op.tree);
            if cache.insert_if_vacant(key, || entry.clone())
                && let Some(entry) = &entry
            {
                self.utxo_total_entry_size.set(
                    self.utxo_total_entry_size
                        .get()
                        .saturating_add(utxo_entry_size(entry)),
                );
            }
            results[i] = entry;
        }
    }

    /// Force the UTXO cache out to the backend at the current tip, so
    /// the backend holds the full set for a stats walk (dcrd's
    /// `FetchStats` opens with `maybeFlushFn(…, force: true, …)`,
    /// `utxocache.go:536`).
    ///
    /// This is the half of the stats path that must run with exclusive
    /// chain access, and it is deliberately kept that way.  dcrd reads
    /// `bestChain.Tip()` in `FetchUtxoStats` (`utxocache.go:1105`)
    /// without holding `chainLock`, while its connect path commits to
    /// the cache and flushes *before* publishing the tip
    /// (`chain.go:717`, `:728`, `:735`).  A stats call landing in that
    /// window force-flushes against the previous tip and leaves a
    /// `lastFlushHash` on disk that is one block behind a backend which
    /// already contains the newer block; the catch-up replay then
    /// reconnects an already-applied block, and both implementations
    /// stop rather than absorb it: the view lacks the inputs the block
    /// already spent, and both panic with "view missing input …"
    /// (dcrd `utxoviewpoint.go:274-280` and `:342-348` since
    /// `e60cedc5`, reached from the replay at `utxocache.go:1034`; the
    /// port's `UtxoView` connect functions, reached from
    /// [`Self::initialize_utxo_state`]).  Holding the chain lock across
    /// the flush closes that window, so the port does not inherit the
    /// race.  Only the walk below is safe to run unlocked.
    pub fn flush_utxo_cache_for_stats(&mut self) -> Result<(), crate::chaindb::ChainDbError> {
        let tip = self.best_chain.tip().expect("best chain tip");
        let (tip_hash, tip_height) = {
            let n = self.store.node(tip);
            (n.hash, n.height)
        };
        if self.utxo_flush_test_hooks.log.is_none()
            && !self.utxo_cache.borrow().has_dirty()
            && self.utxo_last_flush_hash == tip_hash
            && self.utxo_awaiting_durable.is_empty()
            && self.utxo_cache_total_size() < self.utxo_cache_max_bytes
        {
            return Ok(());
        }
        self.flush_utxo_cache(tip_hash, tip_height as u32)
    }

    /// Statistics on the current UTXO set (dcrd
    /// `BlockChain.FetchUtxoStats`).  Flushes, then walks; callers that
    /// hold the chain behind a lock should instead call
    /// [`Self::flush_utxo_cache_for_stats`], release the lock, and walk
    /// with [`Self::utxo_stats_from_backend`], which is what dcrd's
    /// `FetchStats` does — its backend walk
    /// (`utxobackend.go:529`) runs with no lock held at all.
    pub fn fetch_utxo_stats(&mut self) -> Result<UtxoStats, crate::chaindb::ChainDbError> {
        self.flush_utxo_cache_for_stats()?;
        match &self.db {
            Some(db) => Self::utxo_stats_from_backend(db),
            None => self.utxo_stats_from_memory(),
        }
    }

    /// Walk a database-backed UTXO set and fold it into the stats (dcrd
    /// `levelDbUtxoBackend.FetchStats`, `utxobackend.go:529`).
    ///
    /// Takes only the backend handle — no `self` — so it structurally
    /// cannot touch the chain, and therefore cannot be holding the
    /// chain lock while it runs.  That signature is the guarantee: on
    /// mainnet this walks millions of entries, and dcrd holds nothing
    /// across the equivalent walk.  The caller must have forced a flush
    /// first (see [`Self::flush_utxo_cache_for_stats`]), which is what
    /// makes the backend a complete and consistent view.
    pub fn utxo_stats_from_backend(
        db: &dcroxide_database::Database,
    ) -> Result<UtxoStats, crate::chaindb::ChainDbError> {
        let tx = db.begin(false).map_err(crate::chaindb::ChainDbError::Db)?;
        let res = Self::utxo_stats_from_tx(&tx);
        let _ = tx.rollback();
        res
    }

    /// Walk the UTXO set bucket from an already-opened read transaction
    /// so callers (such as `gettxoutsetinfo`) can pin the MVCC snapshot
    /// alongside `best_snapshot()` under the chain lock and then run the
    /// multi-million-row walk unlocked against that exact tip.
    pub fn utxo_stats_from_tx(
        tx: &dcroxide_database::Transaction,
    ) -> Result<UtxoStats, crate::chaindb::ChainDbError> {
        // The forced flush means the backend holds the full set: the
        // utxo bucket, walked in serialized-key order exactly as dcrd's
        // backend iterates.  The walk is already in key order, so the
        // running totals and leaf order accumulate straight in.
        let mut streamed = UtxoStats {
            utxos: 0,
            transactions: 0,
            size: 0,
            total: 0,
            serialized_hash: Hash::ZERO,
        };
        // dcrd collects the distinct transaction hashes in a map, but the
        // keys lead with the hash and the walk is in key order, so every
        // output of a transaction is adjacent: counting the changes of
        // hash gives the same count without holding a hash per
        // transaction.
        let mut transactions: i64 = 0;
        let mut last_tx_hash: Option<[u8; 32]> = None;
        let mut merkle = StreamingMerkle::new();
        {
            let mut corrupt: Option<String> = None;
            let Some(bucket) = tx.metadata().bucket(crate::chaindb::UTXO_SET_BUCKET_NAME) else {
                return Err(crate::chaindb::ChainDbError::Corrupt(
                    "missing utxo set bucket".into(),
                ));
            };
            let mut batch_bufs: [Vec<u8>; 8] = core::array::from_fn(|_| Vec::with_capacity(64));
            let mut batch_len = 0usize;
            let flush_batch =
                |batch_bufs: &[Vec<u8>; 8], batch_len: &mut usize, merkle: &mut StreamingMerkle| {
                    let n = *batch_len;
                    if n == 0 {
                        return;
                    }
                    if n == 8 {
                        let slices: [&[u8]; 8] = core::array::from_fn(|i| batch_bufs[i].as_slice());
                        let b0 = dcroxide_chainhash::compression_blocks(slices[0].len());
                        let hashes = if slices[1..]
                            .iter()
                            .all(|s| dcroxide_chainhash::compression_blocks(s.len()) == b0)
                        {
                            dcroxide_chainhash::hash_equal_blocks_x8(slices, b0)
                        } else {
                            let h0 = dcroxide_chainhash::hash_slices_x4([
                                slices[0], slices[1], slices[2], slices[3],
                            ]);
                            let h1 = dcroxide_chainhash::hash_slices_x4([
                                slices[4], slices[5], slices[6], slices[7],
                            ]);
                            [h0[0], h0[1], h0[2], h0[3], h1[0], h1[1], h1[2], h1[3]]
                        };
                        merkle.push_leaf_batch8(&hashes);
                    } else {
                        for buf in &batch_bufs[..n] {
                            merkle.push_leaf(dcroxide_chainhash::hash_h(buf));
                        }
                    }
                    *batch_len = 0;
                };
            // `try_for_each`: dcrd's `FetchStats` checks the
            // iterator's error after its walk, so a read fault fails
            // the stats instead of truncating them.  The walk streams
            // the bucket a window at a time rather than gathering
            // every key of the set before the first row (dcrd's
            // iterator holds one row).
            bucket
                .try_for_each(|k, v| {
                    if corrupt.is_some() {
                        return Ok(());
                    }
                    // The same decoder dcrd's vectors pin (dcrd
                    // `decodeOutpointKey`), so a corrupt key reports
                    // dcrd's text after the colon below.
                    match crate::utxoio::decode_outpoint_key(k) {
                        Ok(outpoint) => {
                            if v.is_empty() {
                                corrupt = Some(format!(
                                    "database contains entry for spent tx output {}:{}",
                                    outpoint.hash, outpoint.index
                                ));
                                return Ok(());
                            }
                            match crate::utxoio::deserialize_utxo_entry_amount_only(
                                v,
                                outpoint.index,
                            ) {
                                Ok(amount) => {
                                    // The walk visits the bucket in
                                    // serialized-key order, so the
                                    // running totals and leaf order are
                                    // already what the sorted pass
                                    // below would produce — nothing
                                    // needs collecting.
                                    streamed.utxos = streamed.utxos.wrapping_add(1);
                                    streamed.size = streamed.size.wrapping_add(v.len() as i64);
                                    streamed.total = streamed.total.wrapping_add(amount);
                                    #[allow(
                                        clippy::arithmetic_side_effects,
                                        reason = "one per distinct transaction hash walked, so \
                                                  at most the row count, far below i64::MAX"
                                    )]
                                    if last_tx_hash != Some(outpoint.hash.0) {
                                        transactions += 1;
                                        last_tx_hash = Some(outpoint.hash.0);
                                    }
                                    batch_bufs[batch_len].clear();
                                    batch_bufs[batch_len].extend_from_slice(v);
                                    batch_len = batch_len.wrapping_add(1);
                                    if batch_len == 8 {
                                        flush_batch(&batch_bufs, &mut batch_len, &mut merkle);
                                    }
                                }
                                // dcrd's text, with the inner error's
                                // bare description
                                // (`utxobackend.go:563-566`).
                                Err(e) => {
                                    corrupt = Some(format!(
                                        "corrupt utxo entry for {}:{}: {e}",
                                        outpoint.hash, outpoint.index
                                    ))
                                }
                            }
                        }
                        Err(e) => {
                            // dcrd `utxobackend.go:539-542`.
                            let key: String = k.iter().map(|b| format!("{b:02x}")).collect();
                            corrupt = Some(format!("corrupt outpoint for key {key}: {e}"))
                        }
                    }
                    Ok(())
                })
                .map_err(crate::chaindb::ChainDbError::Db)?;
            if let Some(desc) = corrupt {
                return Err(crate::chaindb::ChainDbError::Corrupt(desc));
            }
            flush_batch(&batch_bufs, &mut batch_len, &mut merkle);
        }

        let mut stats = streamed;
        stats.serialized_hash = merkle.finish();
        stats.transactions = transactions;
        Ok(stats)
    }

    /// Fold the in-memory UTXO backend into the stats, for the chains
    /// without a backing database that the pure differential tests use.
    /// The VLQ-coded output index makes serialized-key order diverge
    /// from numeric order across VLQ length boundaries, so these rows
    /// are sorted by their serialized keys rather than trusting the
    /// map's tuple order — the database walk gets that ordering from
    /// the bucket for free.
    fn utxo_stats_from_memory(&self) -> Result<UtxoStats, crate::chaindb::ChainDbError> {
        let mut streamed = UtxoStats {
            utxos: 0,
            transactions: 0,
            size: 0,
            total: 0,
            serialized_hash: Hash::ZERO,
        };
        // Counted as the database walk counts them: the sorted rows keep
        // each transaction's outputs adjacent.
        let mut transactions: i64 = 0;
        let mut last_tx_hash: Option<[u8; 32]> = None;
        let mut leaves: Vec<Hash> = Vec::new();
        {
            let mut rows: Vec<UtxoStatsRow> = Vec::with_capacity(self.utxo_backend.len());
            for (key, entry) in &self.utxo_backend {
                let outpoint = OutPoint {
                    hash: Hash(key.0),
                    index: key.1,
                    tree: key.2,
                };
                let serialized = crate::utxoio::serialize_utxo_entry(entry)
                    .expect("the utxo backend never holds spent entries");
                // Reduce to the leaf hash and the counters here; the
                // serialized bytes are not needed past this point.
                rows.push((
                    crate::utxoio::outpoint_key(&outpoint),
                    dcroxide_chainhash::hash_h(&serialized),
                    serialized.len() as i64,
                    entry.amount(),
                    key.0,
                ));
            }
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            leaves.reserve(rows.len());
            for (_, leaf, size, amount, tx_hash) in rows {
                streamed.utxos = streamed.utxos.wrapping_add(1);
                streamed.size = streamed.size.wrapping_add(size);
                streamed.total = streamed.total.wrapping_add(amount);
                #[allow(
                    clippy::arithmetic_side_effects,
                    reason = "one per distinct transaction hash walked, so at most the row \
                              count, far below i64::MAX"
                )]
                if last_tx_hash != Some(tx_hash) {
                    transactions += 1;
                    last_tx_hash = Some(tx_hash);
                }
                leaves.push(leaf);
            }
        }

        let mut stats = streamed;
        stats.serialized_hash = dcroxide_standalone::calc_merkle_root_in_place(&mut leaves);
        stats.transactions = transactions;
        Ok(stats)
    }

    /// The spent txouts for the block from the spend journal,
    /// reconstructing the fraud proof fields from the block's
    /// spending inputs (dcrd `dbFetchSpendJournalEntry`).
    pub fn fetch_spend_journal(
        &self,
        block: &MsgBlock,
        is_treasury_enabled: bool,
    ) -> Result<Vec<SpentTxOut>, RuleError> {
        // A transaction that cannot be opened fails the operation, as
        // dcrd's `db.View` around `dbFetchSpendJournalEntry` does.
        let serialized = self
            .spend_journal_row(&block.header.block_hash(), block.header.height)
            .map_err(db_read_rule_error)?
            .unwrap_or_default();

        // The block's own transactions, lent rather than copied.
        let mut block_txns: Vec<&MsgTx> = Vec::new();
        if !block.stransactions.is_empty() && is_treasury_enabled {
            // Skip the treasurybase and remove treasury spends.
            for stx in &block.stransactions[1..] {
                if dcroxide_stake::is_tspend(stx) {
                    continue;
                }
                block_txns.push(stx);
            }
        } else {
            block_txns.extend(block.stransactions.iter());
        }
        block_txns.extend(block.transactions.iter().skip(1));

        // dcrd separates two failures here and the port had merged
        // them.  Journal data missing for a block that spends anything
        // is a broken invariant and it panics (`panicf("missing spend
        // journal data for %s")`), but a row that is present and fails
        // to decode is corruption: `dbFetchSpendJournalEntry` returns
        // it as `database.ErrCorruption` and the reorg fails cleanly
        // with the node still up.  Panicking on that arm too meant a
        // corrupt row killed the process under `panic = "abort"` the
        // next time any disconnect touched it.
        if !block_txns.is_empty() && serialized.is_empty() {
            panic!(
                "missing spend journal data for {}",
                block.header.block_hash()
            );
        }
        crate::chainio::deserialize_spend_journal_entry(&serialized, &block_txns).map_err(|e| {
            // Carried as `ErrUtxoBackendCorruption`: dcrd expresses
            // this through a type the port has no counterpart for, and
            // the kind is what keeps `is_rule_violation` from blaming
            // the peer for local corruption.
            // The inner error prints as dcrd's bare `errDeserialize`
            // text (`chainio.go:790-792`).
            rule_error(
                RuleErrorKind::UtxoBackendCorruption,
                alloc::format!(
                    "corrupt spend information for {}: {e}",
                    block.header.block_hash()
                ),
            )
        })
    }

    /// The block data for a node on the stake-node paths, or the error
    /// dcrd's `fetchBlockByNode` returns there: the database's
    /// `ErrBlockNotFound` with its "block %s does not exist" text
    /// (`database/ffldb/db.go:1241`), or the failed read or decode.
    /// The stake-node error type has no database kind, so it travels
    /// as `ErrDatabaseCorrupt`; only the description is dcrd's.
    fn stake_block_by_node(
        &self,
        node: NodeId,
    ) -> Result<Arc<MsgBlock>, dcroxide_stake::RuleError> {
        self.block_arc(node).map_err(|e| dcroxide_stake::RuleError {
            kind: dcroxide_stake::ErrorKind::DatabaseCorrupt,
            description: format!("{e}"),
        })
    }

    /// Load the list of newly maturing tickets for a node by looking
    /// back to the block containing the tickets to mature (dcrd
    /// `maybeFetchNewTickets`).  `None` means never looked up while
    /// an empty list means no tickets mature at this node.
    ///
    /// dcrd fetches that block on every lookup (`stakenode.go:43`); the
    /// port takes the list from [`Chain::ticket_purchases`] when it holds
    /// one and fetches the block only on a miss, so a block that cannot
    /// be read back is reported only then.
    pub fn maybe_fetch_new_tickets(
        &mut self,
        node: NodeId,
        params: &Params,
    ) -> Result<(), dcroxide_stake::RuleError> {
        if self.store.node(node).new_tickets.is_some() {
            return Ok(());
        }

        // No tickets in the live ticket pool are possible before
        // stake enabled height.
        if self.store.node(node).height < params.stake_enabled_height {
            self.store.node_mut(node).new_tickets = Some(Vec::new());
            return Ok(());
        }

        let Some(mature_node) = self
            .store
            .relative_ancestor(node, i64::from(params.ticket_maturity))
        else {
            let n = self.store.node(node);
            return Err(dcroxide_stake::RuleError {
                kind: dcroxide_stake::ErrorKind::DatabaseCorrupt,
                description: format!(
                    "unable to obtain ancestor {} blocks prior to {} (height {})",
                    params.ticket_maturity, n.hash, n.height
                ),
            });
        };
        let mature_hash = self.store.node(mature_node).hash;
        let tickets = match self.ticket_purchases.get(&mature_hash.0) {
            Some(tickets) => tickets.clone(),
            None => {
                self.ticket_purchase_misses = self.ticket_purchase_misses.wrapping_add(1);
                let mature_block = self.stake_block_by_node(mature_node)?;
                ticket_purchase_hashes(&mature_block)
            }
        };
        self.store.node_mut(node).new_tickets = Some(tickets);
        Ok(())
    }

    /// File a block's ticket purchases under its hash for
    /// [`Self::maybe_fetch_new_tickets`], dropping the oldest entries
    /// past twice the ticket maturity: a block's list is wanted when the
    /// block `ticket_maturity` above it connects, and the rest is room
    /// for side chain blocks accepted in between.  `stake_hashes`, when
    /// the caller has them, are the hashes of `block`'s stake
    /// transactions in order, so the purchases are not hashed again.
    fn remember_ticket_purchases(
        &mut self,
        hash: [u8; 32],
        block: &MsgBlock,
        stake_hashes: Option<&[dcroxide_chainhash::Hash]>,
        params: &Params,
    ) {
        if self.ticket_purchases.contains_key(&hash) {
            return;
        }
        let tickets = match stake_hashes {
            // One hash per stake transaction: `assert_for` checked it
            // where the hashes were filed.
            Some(hashes) if hashes.len() == block.stransactions.len() => {
                // Room for as many purchases as the header counts, which
                // a block that passed its sanity check holds, so the
                // list is not copied as it grows.  The count is only
                // room, and never more than the tree has transactions.
                let room = usize::from(block.header.fresh_stake).min(hashes.len());
                let mut tickets = Vec::with_capacity(room);
                tickets.extend(
                    block
                        .stransactions
                        .iter()
                        .zip(hashes)
                        .filter(|(stx, _)| dcroxide_stake::is_sstx(stx))
                        .map(|(_, hash)| *hash),
                );
                tickets
            }
            _ => ticket_purchase_hashes(block),
        };
        self.ticket_purchases.insert(hash, tickets);
        self.ticket_purchase_order.push_back(hash);
        let keep = usize::from(params.ticket_maturity).saturating_mul(2);
        while self.ticket_purchase_order.len() > keep {
            if let Some(oldest) = self.ticket_purchase_order.pop_front() {
                self.ticket_purchases.remove(&oldest);
            }
        }
    }

    /// Load and populate the prunable ticket information in the node
    /// if needed (dcrd `maybeFetchTicketInfo`).
    ///
    /// The block comes through `block_data`, so a node whose body has
    /// left the recent window is re-read from the database, and a
    /// missing body is an error rather than a panic, as in dcrd.  The
    /// node is marked modified like dcrd's `PopulateTicketInfo` marks
    /// it (`blockindex.go:964-969`), so its row is rewritten at the
    /// next flush with whatever status it holds in memory.
    pub fn maybe_fetch_ticket_info(
        &mut self,
        node: NodeId,
        params: &Params,
    ) -> Result<(), dcroxide_stake::RuleError> {
        self.maybe_fetch_new_tickets(node, params)?;

        if !self.store.node(node).ticket_info_populated {
            let block = self.stake_block_by_node(node)?;
            let info = dcroxide_stake::find_spent_tickets_in_block(&block);
            let votes = info.votes.iter().map(|v| (v.version, v.bits)).collect();
            self.store
                .populate_ticket_info(node, info.voted_tickets, info.revoked_tickets, votes);
            self.index.mark_modified(node);
        }
        Ok(())
    }

    /// Record the recent-window mirror of the ticket database rows for
    /// a main chain node whose stake node is loaded: the undo data and
    /// maturing tickets by height (the row content of dcrd
    /// `stake.WriteConnectedBestNode`, which `connect_block` also writes
    /// to the database in its connect transaction).
    pub fn write_stake_db_rows(&mut self, node: NodeId) {
        let n = self.store.node(node);
        let stake_node = n.stake_node.as_ref().expect("stake node loaded");
        self.stake_undo
            .insert(n.height, stake_node.undo_data().to_vec());
        self.stake_new_tickets
            .insert(n.height, stake_node.new_tickets().to_vec());
    }

    /// The stake node for the requested node, creating it if needed:
    /// a cached node is returned directly, a node whose parent stake
    /// node is loaded is connected forward, and anything else is
    /// reached by disconnecting from the current best chain tip back
    /// to the fork point (regenerating pruned nodes from the ticket
    /// undo rows) and replaying any side chain blocks up to the
    /// requested node (dcrd `fetchStakeNode`).
    ///
    /// The node returned is the one the block index holds, shared: dcrd
    /// returns its `node.stakeNode` pointer the same way
    /// (`stakenode.go:99-118`).
    pub fn fetch_stake_node(
        &mut self,
        node: NodeId,
        params: &Params,
    ) -> Result<Arc<StakeNode>, dcroxide_stake::RuleError> {
        // Return the cached immutable stake node when it is already
        // loaded.
        if let Some(stake_node) = &self.store.node(node).stake_node {
            return Ok(Arc::clone(stake_node));
        }

        // Create the requested stake node from the parent stake node
        // when it is already loaded as an optimization.
        if let Some(parent) = self.store.node(node).parent
            && self.store.node(parent).stake_node.is_some()
        {
            self.maybe_fetch_ticket_info(node, params)?;
            let n = self.store.node(node);
            let new_tickets = n.new_tickets.as_deref().expect("new tickets loaded");
            let iv = self.store.lottery_iv(node);
            let parent_stake_node = self.store.node(parent).stake_node.as_ref().expect("loaded");
            let stake_node = Arc::new(parent_stake_node.connect(
                iv,
                &n.tickets_voted,
                &n.tickets_revoked,
                new_tickets,
            )?);
            self.store.node_mut(node).stake_node = Some(Arc::clone(&stake_node));
            return Ok(stake_node);
        }

        // Undo the effects from the current tip back to, and
        // including, the fork point, regenerating and populating any
        // stake nodes along the way that are not already loaded.
        let tip = self.best_chain.tip().expect("best chain tip");
        let fork = self.best_chain.find_fork(&self.store, node);
        let mut cur = Some(tip);
        while let Some(n) = cur {
            if Some(n) == fork {
                break;
            }
            let prev = self.store.node(n).parent;
            let Some(prev_id) = prev else {
                break;
            };
            if self.store.node(prev_id).stake_node.is_none() {
                // Generate the previous stake node by starting with
                // the child stake node and undoing the modifications
                // caused by the stake details in the previous block,
                // restoring the previous node's own bookkeeping from
                // the ticket database rows like dcrd does.  A row that
                // cannot be read fails the fetch, as it does in dcrd.
                let prev_height = self.store.node(prev_id).height;
                let (utds, tickets) = self.ticket_rows_by_height(prev_height)?;
                let prev_iv = self.store.lottery_iv(prev_id);
                let stake_node = self
                    .store
                    .node(n)
                    .stake_node
                    .as_ref()
                    .expect("stake node along the walk is loaded")
                    .disconnect(prev_iv, &utds, &tickets)?;
                self.store.node_mut(prev_id).stake_node = Some(Arc::new(stake_node));
            }
            cur = prev;
        }

        // Nothing more to do if the requested node is the fork point
        // itself.
        if fork == Some(node) {
            return Ok(self
                .store
                .node(node)
                .stake_node
                .clone()
                .expect("fork stake node loaded"));
        }

        // The requested node is on a side chain, so replay the
        // effects of the blocks up to the requested node.
        let mut attach_nodes = Vec::new();
        let mut n = Some(node);
        while let Some(id) = n {
            if Some(id) == fork {
                break;
            }
            attach_nodes.push(id);
            n = self.store.node(id).parent;
        }
        for &id in attach_nodes.iter().rev() {
            if self.store.node(id).stake_node.is_some() {
                continue;
            }
            self.maybe_fetch_ticket_info(id, params)?;
            let nd = self.store.node(id);
            let voted = nd.tickets_voted.clone();
            let revoked = nd.tickets_revoked.clone();
            let new_tickets = nd.new_tickets.clone().expect("new tickets loaded");
            let parent = nd.parent.expect("side chain node has a parent");
            let iv = self.store.lottery_iv(id);
            let parent_stake_node = self
                .store
                .node(parent)
                .stake_node
                .as_ref()
                .expect("parent stake node loaded along the attach path");
            let stake_node = parent_stake_node.connect(iv, &voted, &revoked, &new_tickets)?;
            self.store.node_mut(id).stake_node = Some(Arc::new(stake_node));
        }

        Ok(self
            .store
            .node(node)
            .stake_node
            .clone()
            .expect("requested stake node loaded"))
    }

    /// [`Self::fetch_stake_node`] for a block whose connect drops its
    /// parent's stake node at its end: the block's node is made of the
    /// parent's in place ([`StakeNode::connect_in_place`]), so the
    /// treap nodes no other version holds are changed where they stand
    /// instead of being copied for the block and freed with the parent.
    ///
    /// The parent's node leaves the index for it.  The node returned is
    /// the one [`Self::fetch_stake_node`] returns, and the index holds it
    /// as that would; beside it comes what rebuilds the parent's node,
    /// should the connect fail later on (`connect_block_with_hashes`).
    /// The parent's node is left in the index, and the block's made from
    /// it as [`Self::fetch_stake_node`] makes it, when anything else
    /// holds it; a node the index holds for the block already is
    /// returned as it is, and one whose parent holds none is fetched.  A
    /// block whose tickets the parent's treaps refuse is refused with
    /// the same error, and the parent's node goes back to the index as
    /// it was.
    fn fetch_stake_node_taking_parent(
        &mut self,
        node: NodeId,
        precomputed_iv: Option<Hash>,
        params: &Params,
    ) -> Result<(Arc<StakeNode>, Option<ParentRestore>), dcroxide_stake::RuleError> {
        let parent = match self.store.node(node).parent {
            Some(parent)
                if self.store.node(node).stake_node.is_none()
                    && self.store.node(parent).stake_node.is_some() =>
            {
                parent
            }
            _ => return Ok((self.fetch_stake_node(node, params)?, None)),
        };
        self.maybe_fetch_ticket_info(node, params)?;
        let held = self
            .store
            .node_mut(parent)
            .stake_node
            .take()
            .expect("checked above");
        let parent_stake_node = match Arc::try_unwrap(held) {
            Ok(parent_stake_node) => parent_stake_node,
            Err(shared) => {
                self.store.node_mut(parent).stake_node = Some(shared);
                return Ok((self.fetch_stake_node(node, params)?, None));
            }
        };
        let iv = match precomputed_iv {
            Some(iv) => {
                debug_assert_eq!(
                    iv,
                    self.store.lottery_iv(node),
                    "precomputed lottery_iv disagreed with node header"
                );
                iv
            }
            None => self.store.lottery_iv(node),
        };
        let n = self.store.node(node);
        let new_tickets = n.new_tickets.as_deref().expect("new tickets loaded");
        match parent_stake_node.connect_in_place_with_scratch(
            &mut self.stake_connect_scratch,
            iv,
            &n.tickets_voted,
            &n.tickets_revoked,
            new_tickets,
        ) {
            Ok((stake_node, restore)) => {
                let stake_node = Arc::new(stake_node);
                self.store.node_mut(node).stake_node = Some(Arc::clone(&stake_node));
                Ok((stake_node, Some(restore)))
            }
            Err(refused) => {
                let dcroxide_stake::ticketnode::InPlaceRefusal {
                    error,
                    parent: parent_stake_node,
                } = *refused;
                self.store.node_mut(parent).stake_node = Some(Arc::new(parent_stake_node));
                Err(error)
            }
        }
    }

    /// The error for a block already known to be invalid, either
    /// directly or through an invalid ancestor (dcrd
    /// `checkKnownInvalidBlock`).
    pub fn check_known_invalid_block(&self, node: NodeId) -> Result<(), RuleError> {
        let status = self.index.node_status(&self.store, node);
        if status.known_validate_failed() {
            return Err(rule_error(
                RuleErrorKind::KnownInvalidBlock,
                format!(
                    "block {} is known to be invalid",
                    self.store.node(node).hash
                ),
            ));
        }
        if status.known_invalid_ancestor() {
            return Err(rule_error(
                RuleErrorKind::InvalidAncestorBlock,
                format!(
                    "block {} is known to be part of an invalid branch",
                    self.store.node(node).hash
                ),
            ));
        }
        Ok(())
    }

    /// Attempt to discover and set the old fork rejection checkpoint
    /// node: two weeks worth of blocks behind the hard-coded assumed
    /// valid block once its header is known (dcrd
    /// `maybeSetForkRejectionCheckpoint`), logging the checkpoint at
    /// debug as dcrd does (`process.go:86`).
    pub fn maybe_set_fork_rejection_checkpoint(&mut self, params: &Params) {
        if self.reject_forks_checkpoint.is_some() || self.allow_old_forks {
            return;
        }
        let Some(hard_coded) = self.index.lookup_node(&params.assume_valid) else {
            return;
        };
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "node heights come from the u32 header height and \
                      expected_blocks_in_two_weeks is a positive network-derived count of at \
                      most 1209600, so the difference stays inside i64"
        )]
        let mut checkpoint_height =
            self.store.node(hard_coded).height - self.expected_blocks_in_two_weeks;
        if checkpoint_height < 0 {
            checkpoint_height = 0;
        }
        self.reject_forks_checkpoint = self.store.ancestor(hard_coded, checkpoint_height);
        if let Some(node) = self.reject_forks_checkpoint {
            let (hash, height) = (self.store.node(node).hash, self.store.node(node).height);
            self.log(
                LogLevel::Debug,
                &format!("Fork rejection checkpoint set to {hash} (height {height})"),
            );
        }
    }

    /// Update the assumed valid node when the provided node matches
    /// the configured assumed valid hash (dcrd
    /// `maybeUpdateAssumeValid`).
    pub fn maybe_update_assume_valid(&mut self, node: NodeId) {
        if self.assume_valid == Hash::ZERO || self.assume_valid != self.store.node(node).hash {
            return;
        }
        self.assume_valid_node = Some(node);
    }

    /// Whether the node is both an ancestor of the assumed valid node
    /// and an ancestor of the best header, with the assumed valid
    /// node clamped back to at least two weeks worth of blocks behind
    /// the best header (dcrd `isAssumeValidAncestor`).
    pub fn is_assume_valid_ancestor(&self, node: NodeId) -> bool {
        let Some(mut assume_valid_node) = self.assume_valid_node else {
            return false;
        };
        let Some(best_header) = self.index.best_header() else {
            return false;
        };
        if !self.store.is_ancestor_of(node, best_header) {
            return false;
        }
        let best_height = self.store.node(best_header).height;
        if best_height < self.expected_blocks_in_two_weeks {
            return false;
        }
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "best_height >= expected_blocks_in_two_weeks by the early return above"
        )]
        let clamp_to_height = best_height - self.expected_blocks_in_two_weeks;
        if self.store.node(assume_valid_node).height > clamp_to_height {
            assume_valid_node = self
                .store
                .ancestor(assume_valid_node, clamp_to_height)
                .expect("clamp height is within the branch");
        }
        self.store.is_ancestor_of(node, assume_valid_node)
    }

    /// Potentially accept the header to the block index and return
    /// its block node (dcrd `maybeAcceptBlockHeader`,
    /// `process.go:145-221`).  A header already in the index is only
    /// checked for being known invalid.  A new one must pass the
    /// context-free header sanity checks and the positional checks, and
    /// must neither be an orphan nor extend a known invalid branch;
    /// accepting it updates the assumed valid and fork rejection
    /// checkpoint tracking.
    pub fn maybe_accept_block_header(
        &mut self,
        header: &BlockHeader,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> Result<NodeId, RuleError> {
        let hash = header.block_hash();
        let pow_limit = dcroxide_standalone::BigInt::from_bytes_be(
            dcroxide_standalone::Sign::Plus,
            &params.pow_limit.to_be_bytes(),
        );
        self.maybe_accept_block_header_with_hashes(
            header,
            hash,
            None,
            &pow_limit,
            adjusted_time_unix,
            params,
        )
    }

    fn maybe_accept_block_header_with_hashes(
        &mut self,
        header: &BlockHeader,
        hash: Hash,
        pow_hash_v2: Option<&Hash>,
        pow_limit: &dcroxide_standalone::BigInt,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> Result<NodeId, RuleError> {
        // Avoid validating the header again if its validation status
        // is already known.
        if let Some(node) = self.index.lookup_node(&hash) {
            self.check_known_invalid_block(node)?;
            return Ok(node);
        }

        // Perform context-free sanity checks on the block header.  They,
        // the positional checks and the new block node below each read
        // the header's hash, which dcrd computes afresh in each
        // (`validate.go:753`, `:1303`, `blockindex.go:235`): the one
        // computed above is that hash, of this same header, so it is
        // handed to them.  Each compares it with the header's hash only
        // under debug assertions, so in a release build all three rely
        // on `hash` being the hash of `header` here, and the node is
        // indexed under it.
        check_block_header_sanity_with_hashes(
            header,
            &hash,
            pow_hash_v2,
            pow_limit,
            adjusted_time_unix,
            false,
            params,
        )?;

        // Orphan headers are not allowed and this function should
        // never be called with the genesis block.
        let prev_hash = header.prev_block;
        let Some(prev_node) = self.index.lookup_node(&prev_hash) else {
            return Err(rule_error(
                RuleErrorKind::MissingParent,
                format!("previous block {prev_hash} is not known"),
            ));
        };

        // There is no need to validate the header if an ancestor is
        // already known to be invalid.
        if self
            .index
            .node_status(&self.store, prev_node)
            .known_invalid()
        {
            return Err(rule_error(
                RuleErrorKind::InvalidAncestorBlock,
                format!("previous block {prev_hash} is known to be invalid"),
            ));
        }

        // The block header must pass all of the validation rules
        // which depend on its position within the block chain.  The
        // fork rejection facts dcrd reads from its index mid-check
        // are supplied up front; the block is never in the index on
        // this path due to the lookup above.
        let fork_rejection = self.reject_forks_checkpoint.map(|cp| ForkRejection {
            checkpoint_height: self.store.node(cp).height,
            prev_is_checkpoint_ancestor: self.store.is_ancestor_of(prev_node, cp),
            block_in_index: false,
        });
        let prev_height = self.store.node(prev_node).height;
        let view = NodeBranchView {
            store: &self.store,
            tip: prev_node,
        };
        check_block_header_positional_with_hash(
            &view,
            header,
            &hash,
            Some(prev_height),
            false,
            fork_rejection.as_ref(),
            params,
        )?;

        // Create a new block node for the block and add it to the
        // block index.
        let new_node = self.store.new_node_with_hash(header, hash, Some(prev_node));
        self.store.node_mut(new_node).status = BlockStatus::NONE;
        self.index.add_node(&self.store, new_node);

        self.maybe_set_fork_rejection_checkpoint(params);
        self.maybe_update_assume_valid(new_node);

        Ok(new_node)
    }

    /// Insert a new block header into the chain using headers-first
    /// semantics (dcrd `ProcessBlockHeader`).
    ///
    /// The modified block index entries are flushed after every header,
    /// since a new header always adds one (`process.go:258-262`).  Like
    /// dcrd's, the flush is a metadata commit into the database's write
    /// cache, which reaches disk only when the cache itself flushes, so
    /// it costs an in-memory overlay commit per header and no sync.
    ///
    /// Without it nothing drained the set until a block connected, and
    /// sync is strictly headers-first: the whole header chain
    /// accumulated, so the first connect materialized every row at once
    /// -- roughly 250 MB for mainnet, a header apiece -- and none of it
    /// was durable in the meantime, so a host that could not afford that
    /// allocation re-downloaded every header and failed at the same
    /// point again.
    pub fn process_block_header(
        &mut self,
        header: &BlockHeader,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> Result<(), RuleError> {
        self.maybe_accept_block_header(header, adjusted_time_unix, params)?;
        self.flush_block_index(params).map_err(persist_rule_error)?;
        Ok(())
    }

    /// Insert a connected batch of headers (such as a `headers` wire message)
    /// whose block hashes the caller has already computed, reusing `pow_limit`,
    /// precomputing BLAKE3 v2 PoW hashes in parallel across worker threads when
    /// needed, and flushing modified block index entries once per batch (or
    /// flushing any accepted prefix if an entry fails).
    pub fn process_block_headers_with_hashes(
        &mut self,
        headers: &[BlockHeader],
        header_hashes: &[Hash],
        adjusted_time_unix: i64,
        params: &Params,
    ) -> Result<(), (usize, RuleError)> {
        assert_eq!(
            headers.len(),
            header_hashes.len(),
            "header_hashes must match headers length"
        );
        if headers.is_empty() {
            return Ok(());
        }
        let pow_limit = dcroxide_standalone::BigInt::from_bytes_be(
            dcroxide_standalone::Sign::Plus,
            &params.pow_limit.to_be_bytes(),
        );

        let pow_v2: Vec<Option<Hash>> = if headers.len() >= 16 {
            let first_need = headers.iter().zip(header_hashes).position(|(h, hash)| {
                dcroxide_standalone::check_proof_of_work(hash, h.bits, &pow_limit).is_err()
            });
            if let Some(start) = first_need {
                let mut out = alloc::vec![None; headers.len()];
                // Fast path: when all remaining headers fail BLAKE-256 PoW
                // (every post-DCP0011 header batch), hash the contiguous tail
                // directly with 8/4-lane SIMD BLAKE3.
                let tail = &headers[start..];
                let all_need = tail.iter().zip(&header_hashes[start..]).all(|(h, hash)| {
                    dcroxide_standalone::check_proof_of_work(hash, h.bits, &pow_limit).is_err()
                });
                if all_need {
                    let v2_hashes = BlockHeader::pow_hashes_v2_batch(tail);
                    for (slot, h) in out[start..].iter_mut().zip(v2_hashes) {
                        *slot = Some(h);
                    }
                } else {
                    for ((hdr, bhash), slot) in headers[start..]
                        .iter()
                        .zip(&header_hashes[start..])
                        .zip(&mut out[start..])
                    {
                        if dcroxide_standalone::check_proof_of_work(bhash, hdr.bits, &pow_limit)
                            .is_err()
                        {
                            *slot = Some(hdr.pow_hash_v2());
                        }
                    }
                }
                out
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        for (idx, (header, &hash)) in headers.iter().zip(header_hashes).enumerate() {
            let v2 = pow_v2.get(idx).and_then(Option::as_ref);

            if let Err(err) = self.maybe_accept_block_header_with_hashes(
                header,
                hash,
                v2,
                &pow_limit,
                adjusted_time_unix,
                params,
            ) {
                if idx > 0 {
                    let _ = self.flush_block_index(params);
                }
                return Err((idx, err));
            }
        }
        self.flush_block_index(params)
            .map_err(|e| (headers.len().saturating_sub(1), persist_rule_error(e)))?;
        Ok(())
    }

    /// Connect the block to the end of the best chain (dcrd
    /// `connectBlock`): flush the block index, write the best state,
    /// spend journal, ticket database rows, treasury balance and spend
    /// rows, filter, and header commitment leaves in one database
    /// transaction, commit the view to the UTXO cache and maybe flush
    /// it, move the best chain tip and maybe prune the cached chain
    /// tips, replace the best state snapshot, send the connected and
    /// new-tickets notifications, and prune the parent's stake node
    /// once it falls far enough behind the best header.
    ///
    /// Not reproduced: the difficulty retarget debug log lines, and
    /// `addRecentBlock`, whose recent block cache the `blocks` mirror
    /// stands in for (the block entered it when its data was accepted).
    #[allow(clippy::too_many_arguments)]
    pub fn connect_block(
        &mut self,
        node: NodeId,
        block: &Arc<MsgBlock>,
        parent: &Arc<MsgBlock>,
        view: &mut UtxoView,
        stxos: Vec<SpentTxOut>,
        filter: FilterV2,
        params: &Params,
    ) -> Result<(), RuleError> {
        let tx_hashes = Arc::new(BlockTxHashes::compute(block));
        let num_spent_outputs = count_spent_outputs(block);
        self.connect_block_with_hashes(
            node,
            block,
            parent,
            tx_hashes,
            view,
            &stxos,
            num_spent_outputs,
            Arc::new(filter),
            None,
            params,
        )
    }

    /// [`Self::connect_block`] given the hashes of the block's
    /// transactions, which must have been computed from this very
    /// block, and the number of outputs the block spends, which must be
    /// [`count_spent_outputs`] of this very block.  The hashes are sent
    /// with the block on the connected event, for the daemon's
    /// observers (dcrd's read them from the `*dcrutil.Block` the event
    /// carries).  The count is a function of the block alone, and the
    /// caller that sized the spend journal with it
    /// (`chain.go:1195-1196`) passes it on, where dcrd classifies the
    /// block's stake transactions a second time (`chain.go:605`).
    #[allow(clippy::too_many_arguments)]
    fn connect_block_with_hashes(
        &mut self,
        node: NodeId,
        block: &Arc<MsgBlock>,
        parent: &Arc<MsgBlock>,
        tx_hashes: Arc<BlockTxHashes>,
        view: &mut UtxoView,
        stxos: &[SpentTxOut],
        num_spent_outputs: usize,
        filter: SharedFilter,
        filter_hash: Option<Hash>,
        params: &Params,
    ) -> Result<(), RuleError> {
        tx_hashes.assert_for(block);

        // Make sure it's extending the end of the best chain.
        let tip = self.best_chain.tip().expect("best chain tip");
        assert_eq!(
            block.header.prev_block,
            self.store.node(tip).hash,
            "block connects to a block other than the best chain tip"
        );

        let parent_id = self
            .store
            .node(node)
            .parent
            .expect("connected block has a parent");
        let prev_height = Some(self.store.node(parent_id).height);
        let check_tx_flags = {
            let parent_view = NodeBranchView {
                store: &self.store,
                tip: parent_id,
            };
            crate::validate::determine_check_tx_flags(&parent_view, prev_height, params)?
        };

        // Sanity check the correct number of stxos are provided.  The
        // count is the caller's; a debug build holds it to the block.
        debug_assert_eq!(
            num_spent_outputs,
            count_spent_outputs(block),
            "the count passed is not the number of outputs the block spends"
        );
        assert_eq!(
            stxos.len(),
            num_spent_outputs,
            "provided stxos do not match the outputs the block spends"
        );

        // Whether this connect drops the parent's stake node when it ends
        // (dcrd `connectBlock`, `chain.go:783-796`), decided before the
        // block's own stake node is made: when it does, that node is made
        // of the parent's in place.  The connect's end drops the parent's
        // by this answer, which nothing in between can change: the best
        // header moves only on a header's acceptance, a block marked
        // invalid or reconsidered, or the load at startup, never in a connect.
        let prunes_parent = self.connect_prunes_parent(node);
        let precomputed_iv = self.accepted_block_lottery_iv(block);
        let (stake_node, parent_restore) = if prunes_parent {
            self.fetch_stake_node_taking_parent(node, precomputed_iv, params)
        } else {
            self.fetch_stake_node(node, params)
                .map(|stake_node| (stake_node, None))
        }
        .map_err(stake_rule_error)?;

        let connected = self.connect_block_with_stake_node(
            node,
            block,
            parent,
            tx_hashes,
            view,
            stxos,
            filter,
            filter_hash,
            params,
            check_tx_flags,
            &stake_node,
            prunes_parent,
        );
        // A connect that failed leaves the parent the tip, and the tip
        // needs its stake node: every later fetch starts from it.  When
        // the block's node was made of the parent's, the parent's is
        // rebuilt from it; the block's stays in the index, as it does
        // when it was made of a copy.  On success, recycle the restore's
        // buffers into `stake_connect_scratch` for the next block.
        if let Some(restore) = parent_restore {
            if connected.is_err() {
                let parent_stake_node = restore.rebuild(&stake_node);
                self.store.node_mut(parent_id).stake_node = Some(Arc::new(parent_stake_node));
            } else {
                restore.recycle_into(&mut self.stake_connect_scratch);
            }
        }
        connected
    }

    /// The connect of [`Self::connect_block_with_hashes`] from the point
    /// where the block's stake node is in hand: the best state, the
    /// database rows, the UTXO set, the new tip, the events, and, when
    /// `prunes_parent` says so, the drop of the parent's stake node and
    /// mirror entries.  Every error it returns comes before the tip
    /// moves.
    #[allow(clippy::too_many_arguments)]
    fn connect_block_with_stake_node(
        &mut self,
        node: NodeId,
        block: &Arc<MsgBlock>,
        parent: &Arc<MsgBlock>,
        tx_hashes: Arc<BlockTxHashes>,
        view: &mut UtxoView,
        stxos: &[SpentTxOut],
        filter: SharedFilter,
        filter_hash: Option<Hash>,
        params: &Params,
        check_tx_flags: crate::validate::AgendaFlags,
        stake_node: &StakeNode,
        prunes_parent: bool,
    ) -> Result<(), RuleError> {
        let parent_id = self
            .store
            .node(node)
            .parent
            .expect("connected block has a parent");
        let prev_height = Some(self.store.node(parent_id).height);

        // Calculate the next stake difficulty and the header
        // commitment leaves for the active agendas.
        let filter_hash = match filter_hash {
            Some(h) => {
                debug_assert_eq!(h, filter.hash(), "precomputed filter hash mismatch");
                h
            }
            None => filter.hash(),
        };
        let (next_stake_diff, hdr_commitments_active) = {
            let node_view = NodeBranchView {
                store: &self.store,
                tip: node,
            };
            let node_diff =
                crate::difficulty::ChainView::node(&node_view, self.store.node(node).height);
            let next_stake_diff = crate::agendas::calc_next_required_stake_difficulty(
                &node_view,
                node_diff.as_ref(),
                params,
            )?;
            let parent_view = NodeBranchView {
                store: &self.store,
                tip: parent_id,
            };
            let active = crate::agendas::is_header_commitments_agenda_active(
                &parent_view,
                prev_height,
                params,
            )?;
            (next_stake_diff, active)
        };
        let hdr_commitment_leaves = if hdr_commitments_active {
            alloc::vec![filter_hash]
        } else {
            Vec::new()
        };

        // Generate the new best state snapshot.
        let subsidy = crate::validate::calculate_added_subsidy(block, parent);
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "the lengths of two in-memory Vecs of one block cannot overflow usize"
        )]
        let num_txns = (block.transactions.len() + block.stransactions.len()) as u64;
        let n = self.store.node(node);
        let node_hash = n.hash;
        let node_height = n.height;
        let state = BestState {
            hash: node_hash,
            prev_hash: block.header.prev_block,
            height: node_height,
            bits: n.bits,
            next_pool_size: stake_node.pool_size() as u32,
            next_stake_diff,
            block_size: u64::from(block.header.size),
            num_txns,
            total_txns: self.state_snapshot.total_txns.wrapping_add(num_txns),
            median_time: self.store.calc_past_median_time(node),
            total_subsidy: self.state_snapshot.total_subsidy.wrapping_add(subsidy),
            next_expiring_tickets: stake_node.expiring_next_block(),
            next_winning_tickets: stake_node.winners().to_vec(),
            missed_tickets: stake_node.missed_ticket_set(),
            next_final_state: stake_node.final_state(),
        };
        let tickets_new = stake_node.new_tickets().to_vec();

        // The database writes: the spend journal record, the ticket
        // database rows, the filter, and the commitment leaves.  Build
        // them in locals first and only publish into the in-memory
        // mirrors AFTER `db.update` commits so a persistence error
        // leaves no partially-mutated mirror state behind.
        let serialized_journal =
            crate::chainio::serialize_spend_journal_entry(stxos).unwrap_or_default();
        // The treasury account and spend rows when the agenda is active
        // (dcrd `connectBlock` taking the flag once at `chain.go:602`).
        // Computed before the transaction opens and published after it
        // commits, so the rows travel with the best state they belong
        // to: dcrd writes both inside its single `db.Update`
        // (`chain.go:660-708`), and a durable best state whose treasury
        // row is missing reads back as a zero balance that every
        // descendant then inherits.
        let treasury_records = check_tx_flags
            .is_treasury_enabled()
            .then(|| self.treasury_records_for_block(node, block, params));

        if self.db.is_some() {
            let index_rows = if self.index.modified_len() > 0 {
                self.take_block_index_rows(params)
                    .map_err(persist_rule_error)?
            } else {
                Vec::new()
            };
            let work_sum = self.store.node(node).work_sum;
            let (total_txns, total_subsidy) = (state.total_txns, state.total_subsidy);
            let db = self.db.as_ref().expect("checked above");
            db.update(|tx| {
                for (hash, height, entry) in &index_rows {
                    crate::chaindb::db_put_block_index_entry(tx, hash, *height, entry)
                        .map_err(chain_db_to_db_error)?;
                }
                crate::chaindb::db_put_best_state(
                    tx,
                    node_hash,
                    node_height as u32,
                    total_txns,
                    total_subsidy,
                    work_sum,
                )
                .map_err(chain_db_to_db_error)?;
                crate::chaindb::db_put_spend_journal_entry(
                    tx,
                    &node_hash,
                    node_height as u32,
                    &serialized_journal,
                )
                .map_err(chain_db_to_db_error)?;
                dcroxide_stake::stakedb::write_connected_best_node(tx, stake_node, &node_hash)
                    .map_err(stake_db_to_db_error)?;
                if let Some((block_hash, ts, tspend_updates)) = &treasury_records {
                    Self::db_write_treasury_records(
                        tx,
                        block_hash,
                        node_height as u32,
                        ts,
                        tspend_updates,
                    )?;
                }
                crate::chaindb::db_put_gcs_filter(tx, &node_hash, node_height as u32, &filter)
                    .map_err(chain_db_to_db_error)?;
                crate::chaindb::db_put_header_commitments(
                    tx,
                    &node_hash,
                    node_height as u32,
                    &hdr_commitment_leaves,
                )
                .map_err(chain_db_to_db_error)?;
                Ok(())
            })
            .map_err(|e| persist_rule_error(crate::chaindb::ChainDbError::Db(e)))?;
        }

        // The rows are committed now (or there is no database), so all
        // mirrors consensus reads can catch up atomically.
        self.spend_journal.insert(node_hash.0, serialized_journal);
        self.write_stake_db_rows(node);
        self.filters.insert(node_hash.0, filter);
        self.header_commitments
            .insert(node_hash.0, hdr_commitment_leaves);
        if let Some((block_hash, ts, tspend_updates)) = treasury_records {
            self.apply_treasury_records(block_hash, ts, &tspend_updates);
            self.remember_treasury_votes(block_hash, block, params);
        }

        // Commit all entries in the view to the UTXO set, then
        // conditionally flush the cache to the backend.  A flush is
        // forced when the chain believes it is current since blocks
        // connect infrequently at that point; during the initial sync
        // the size limit and periodic interval gate it (dcrd
        // `MaybeFlush(&node.hash, height, isCurrent, ...)` after each
        // connect).
        self.commit_view(view);
        let is_chain_current = self.is_current(node, self.utxo_clock_unix);
        self.maybe_flush_utxo_cache(node_hash, node_height as u32, is_chain_current)
            .map_err(persist_rule_error)?;

        // This node is now the end of the best chain.
        self.best_chain.set_tip(&self.store, Some(node));
        self.maybe_prune_cached_tips(node);
        self.state_snapshot = state;

        // The connected and new-tickets events (dcrd sends the former
        // with the chain lock released and the latter with it held;
        // the synchronous callback here must only queue either way).
        Self::send_ntfn(
            &mut self.notifications,
            &Notification::BlockConnected(BlockConnectedNtfnsData {
                block: Arc::clone(block),
                parent_block: Arc::clone(parent),
                tx_hashes,
                check_tx_flags,
            }),
        );
        if node_height >= params.stake_enabled_height {
            Self::send_ntfn(
                &mut self.notifications,
                &Notification::NewTickets(TicketNotificationsData {
                    hash: node_hash,
                    height: node_height,
                    stake_difficulty: next_stake_diff,
                    tickets_new,
                }),
            );
        }

        // Optimization: immediately prune the parent's stake node when
        // it is no longer needed due to being too far behind the best
        // known header (dcrd `connectBlock`, `chain.go:783-796`).
        // During initial sync that is every block, so memory stays flat
        // however fast blocks connect, instead of growing until the
        // next timed prune.  The parent's entries in the port's
        // recent-window mirrors go with it when a database backs them:
        // dcrd holds none of those in memory at all.  The block's own
        // stake node was then made of the parent's in place, unless
        // something else held it, so there is usually no stake node left
        // here to drop.
        if prunes_parent {
            if self.db.is_some() {
                self.remember_treasury_summary(parent_id, params);
            }
            self.prune_node_memory(parent_id, self.db.is_some());
        }
        Ok(())
    }

    /// Whether connecting the node drops its parent's stake node: the
    /// node is more than [`Self::MIN_MEMORY_STAKE_NODES`] below the best
    /// header (dcrd `connectBlock`, `chain.go:783-796`), as every block
    /// of the initial sync is.
    fn connect_prunes_parent(&self, node: NodeId) -> bool {
        let best_header_height = self
            .index
            .best_header()
            .map_or(0, |h| self.store.node(h).height);
        let mut prune_height = 0;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "best_header_height > MIN_MEMORY_STAKE_NODES by the condition"
        )]
        if best_header_height > Self::MIN_MEMORY_STAKE_NODES {
            prune_height = best_header_height - Self::MIN_MEMORY_STAKE_NODES;
        }
        self.store.node(node).height < prune_height
    }

    /// Disconnect the block from the end of the main chain: restore
    /// the parent's best state, drop the ticket database rows above
    /// the parent, apply the view to the UTXO set, and remove the
    /// block's spend journal record (dcrd `disconnectBlock`; the GCS
    /// filter and commitment leaves are intentionally retained).
    pub fn disconnect_block(
        &mut self,
        node: NodeId,
        block: &Arc<MsgBlock>,
        parent: &Arc<MsgBlock>,
        view: &mut UtxoView,
        params: &Params,
    ) -> Result<(), RuleError> {
        // Make sure the node being disconnected is the end of the
        // best chain.
        let tip = self.best_chain.tip().expect("best chain tip");
        assert_eq!(
            self.store.node(node).hash,
            self.store.node(tip).hash,
            "block being disconnected is not the end of the best chain"
        );

        let parent_id = self.store.node(node).parent.expect("parent");
        let prev_height = Some(self.store.node(parent_id).height);
        let parent_view = NodeBranchView {
            store: &self.store,
            tip: parent_id,
        };
        let check_tx_flags =
            crate::validate::determine_check_tx_flags(&parent_view, prev_height, params)?;

        self.fetch_stake_node(node, params)
            .map_err(stake_rule_error)?;
        let parent_stake_node = self
            .fetch_stake_node(parent_id, params)
            .map_err(stake_rule_error)?;

        // Generate the new best state snapshot for the parent.  The
        // next stake difficulty comes from the disconnected block's
        // own header commitment like dcrd.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "the lengths of two in-memory Vecs of one block cannot overflow usize"
        )]
        let num_parent_txns = (parent.transactions.len() + parent.stransactions.len()) as u64;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "the lengths of two in-memory Vecs of one block cannot overflow usize"
        )]
        let num_block_txns = (block.transactions.len() + block.stransactions.len()) as u64;
        let subsidy = crate::validate::calculate_added_subsidy(block, parent);
        let pn = self.store.node(parent_id);
        let state = BestState {
            hash: pn.hash,
            prev_hash: pn
                .parent
                .map(|gp| self.store.node(gp).hash)
                .unwrap_or(Hash::ZERO),
            height: pn.height,
            bits: pn.bits,
            next_pool_size: parent_stake_node.pool_size() as u32,
            next_stake_diff: self.store.node(node).sbits,
            block_size: u64::from(parent.header.size),
            num_txns: num_parent_txns,
            total_txns: self.state_snapshot.total_txns.wrapping_sub(num_block_txns),
            median_time: self.store.calc_past_median_time(parent_id),
            total_subsidy: self.state_snapshot.total_subsidy.wrapping_sub(subsidy),
            next_expiring_tickets: parent_stake_node.expiring_next_block(),
            next_winning_tickets: parent_stake_node.winners().to_vec(),
            missed_tickets: parent_stake_node.missed_ticket_set(),
            next_final_state: parent_stake_node.final_state(),
        };

        // Persist the disconnected best state and ticket rows before
        // pruning the in-memory stake mirrors so a failed write leaves
        // no partially-mutated mirror state behind.
        let node_height = self.store.node(node).height;
        if self.db.is_some() {
            self.flush_block_index(params).map_err(persist_rule_error)?;
            let parent_work = self.store.node(parent_id).work_sum;
            let parent_hash = self.store.node(parent_id).hash;
            let child_undo = self
                .store
                .node(node)
                .stake_node
                .as_ref()
                .expect("child stake node loaded")
                .undo_data()
                .to_vec();
            let (total_txns, total_subsidy) = (state.total_txns, state.total_subsidy);
            let parent_height = self.store.node(parent_id).height;
            let db = self.db.as_ref().expect("checked above");
            db.update(|tx| {
                crate::chaindb::db_put_best_state(
                    tx,
                    parent_hash,
                    parent_height as u32,
                    total_txns,
                    total_subsidy,
                    parent_work,
                )
                .map_err(chain_db_to_db_error)?;
                dcroxide_stake::stakedb::write_disconnected_best_node(
                    tx,
                    &parent_stake_node,
                    &parent_hash,
                    &child_undo,
                )
                .map_err(stake_db_to_db_error)?;
                Ok(())
            })
            .map_err(|e| persist_rule_error(crate::chaindb::ChainDbError::Db(e)))?;
        }
        // Drop the ticket database mirror rows above the new tip now
        // that the database write has committed (the row effect of dcrd
        // `stake.WriteDisconnectedBestNode`).
        self.stake_undo.retain(|h, _| *h < node_height);
        self.stake_new_tickets.retain(|h, _| *h < node_height);

        // Commit all entries in the view to the UTXO set.  dcrd then
        // forces a cache flush on every disconnect, which drops the
        // spent tombstones; blocks detached after this point resurrect
        // their spent outputs from the journal's fraud proof fields,
        // which the attach asserted equal to the originals; the timing
        // decides what the cache and backend hold.  The flush records
        // the parent — the new tip — as the utxo set state, exactly
        // the hash and height dcrd's disconnect passes `MaybeFlush`.
        self.commit_view(view);
        let (parent_hash, parent_height) = {
            let p = self.store.node(parent_id);
            (p.hash, p.height as u32)
        };
        self.flush_utxo_cache(parent_hash, parent_height)
            .map_err(persist_rule_error)?;

        // Remove the block's spend journal record after the flush like
        // dcrd, since the journal is the cache's recovery source: dcrd
        // runs `dbRemoveSpendJournalEntry` in its own transaction
        // intentionally AFTER the forced `MaybeFlush`, so a crash
        // between the best-state write and the flush still finds the
        // journal record it needs to recover.
        let node_hash = self.store.node(node).hash;
        let journal_height = node_height as u32;
        if let Some(db) = self.db.as_ref() {
            db.update(|tx| {
                crate::chaindb::db_remove_spend_journal_entry(tx, &node_hash, journal_height)
                    .map_err(chain_db_to_db_error)?;
                Ok(())
            })
            .map_err(|e| persist_rule_error(crate::chaindb::ChainDbError::Db(e)))?;
        }
        self.spend_journal.remove(&node_hash.0);

        // This node's parent is now the end of the best chain.
        self.best_chain.set_tip(&self.store, Some(parent_id));
        self.state_snapshot = state;

        // The disconnected event with the flags that were active for
        // the DISCONNECTED block (dcrd sends it with the chain lock
        // released; the synchronous callback here must only queue).
        Self::send_ntfn(
            &mut self.notifications,
            &Notification::BlockDisconnected(BlockDisconnectedNtfnsData {
                block: Arc::clone(block),
                parent_block: Arc::clone(parent),
                check_tx_flags,
            }),
        );
        Ok(())
    }

    /// The version 2 GCS filter for the block, loaded when previously
    /// stored and created from the post-connect view otherwise (dcrd
    /// `loadOrCreateFilter`).
    pub fn load_or_create_filter(
        &self,
        block: &MsgBlock,
        view: &UtxoView,
    ) -> Result<FilterV2, RuleError> {
        self.load_or_create_filter_with_hash_and_speculative(block, None, None, None, None, view)
            .map(|(f, _)| Arc::unwrap_or_clone(f))
    }

    /// [`Self::load_or_create_filter`] given the block's hash, transaction
    /// types, spend journal, and optional worker-built speculative filter.
    fn load_or_create_filter_with_hash_and_speculative(
        &self,
        block: &MsgBlock,
        block_hash: Option<&Hash>,
        tx_types: Option<&BlockTxTypes>,
        journal: Option<(&[SpentTxOut], &crate::journalscripts::BlockJournalStarts)>,
        speculative: Option<&SpeculativeFilter>,
        view: &UtxoView,
    ) -> Result<(SharedFilter, Option<Hash>), RuleError> {
        let block_hash = match block_hash {
            Some(block_hash) => {
                crate::validate::debug_assert_block_hash(&block.header, block_hash);
                *block_hash
            }
            None => block.header.block_hash(),
        };
        if let Some(filter) = self.filters.get(&block_hash.0) {
            return Ok((Arc::clone(filter), None));
        }
        let built = match tx_types {
            Some(tx_types) => {
                tx_types.assert_for(block);
                crate::validate::connected_block_filter_with_speculative(
                    block,
                    tx_types.stake(),
                    view,
                    journal,
                    speculative,
                )
            }
            None => {
                let stake_types: Vec<dcroxide_stake::TxType> = block
                    .stransactions
                    .iter()
                    .map(crate::blockhashes::classify_tx)
                    .collect();
                crate::validate::connected_block_filter_with_speculative(
                    block,
                    &stake_types,
                    view,
                    journal,
                    speculative,
                )
            }
        };
        // dcrd `ruleError(ErrMissingTxOut, err.Error())`.
        built
            .map(|(f, h)| (f, Some(h)))
            .map_err(|e| rule_error(RuleErrorKind::MissingTxOut, format!("{e}")))
    }

    /// Reorganize the chain to the given target without attempting to
    /// undo failed reorgs: disconnect blocks back to the fork point
    /// and connect the blocks of the new branch, fully validating any
    /// that have not been validated before (dcrd
    /// `reorganizeChainInternal`).
    ///
    /// A shutdown requested through the chain's interrupt stops the
    /// reorganization before the next block either loop would detach or
    /// attach, with dcrd's `errInterruptRequested`
    /// (`chain.go:1053-1057`, `:1154-1158`); the blocks already moved
    /// stay moved, as in dcrd.
    pub fn reorganize_chain_internal(
        &mut self,
        target: NodeId,
        params: &Params,
    ) -> Result<(), RuleError> {
        // The view, and the attach of each block, work in the buffers
        // the last reorganization left, and leave them for the next
        // one however this one returns.
        let mut scratch = core::mem::take(&mut self.attach_scratch);
        let mut view = UtxoView::new();
        view.set_scratch(core::mem::take(&mut scratch.view));
        let result = self.reorganize_chain_internal_with(target, params, &mut view, &mut scratch);
        scratch.view = view.take_scratch();
        scratch.stxos.clear();
        self.attach_scratch = scratch;
        result
    }

    /// [`Self::reorganize_chain_internal`] over the view it made, which
    /// holds its own buffers, and the rest of the chain's buffers for
    /// attaching a block.
    fn reorganize_chain_internal_with(
        &mut self,
        target: NodeId,
        params: &Params,
        view: &mut UtxoView,
        scratch: &mut AttachScratch,
    ) -> Result<(), RuleError> {
        let mut tip = self.best_chain.tip();
        let fork = self.best_chain.find_fork(&self.store, target);

        // Disconnect all of the blocks back to the point of the fork.
        if let Some(t) = tip {
            view.set_best_hash(self.store.node(t).hash);
        }
        view.enable_commit_assertions();
        let mut next_block_to_detach: Option<Arc<MsgBlock>> = None;
        while let Some(n) = tip {
            if Some(n) == fork {
                break;
            }
            if self.interrupt_requested() {
                return Err(interrupt_rule_error());
            }
            let block = match next_block_to_detach.take() {
                Some(b) => b,
                None => self.stored_block_arc(n)?,
            };
            assert_eq!(
                self.store.node(n).hash,
                block.header.block_hash(),
                "detach block node hash does not match the block"
            );
            let parent_id = self.store.node(n).parent.expect("detached block parent");
            let parent = self.stored_block_arc(parent_id)?;
            next_block_to_detach = Some(Arc::clone(&parent));

            // The treasury agenda state of the block being detached and
            // that of its parent, which it may have disapproved
            // (`chain.go:1086-1095`).
            let parent_view = NodeBranchView {
                store: &self.store,
                tip: parent_id,
            };
            let prev_height = Some(self.store.node(parent_id).height);
            let is_treasury_enabled =
                crate::agendas::is_treasury_agenda_active(&parent_view, prev_height, params)?;
            let is_parent_treasury_enabled = crate::agendas::is_parent_treasury_agenda_active(
                &parent_view,
                prev_height,
                params,
            )?;

            // Load the spent txos for the block from the spend
            // journal and update the view to unspend them.
            let stxos = self.fetch_spend_journal(&block, is_treasury_enabled)?;
            view.disconnect_block(
                params,
                &block,
                &parent,
                &stxos,
                &ChainUtxoResolver { chain: self },
                is_treasury_enabled,
                is_parent_treasury_enabled,
            )?;

            // Assert the view is consistent with disconnecting the
            // block (dcrd `chain.go:1118-1119`, since `1b65df19`).
            view.assert_block_disconnected(
                params,
                &block,
                &parent,
                is_treasury_enabled,
                is_parent_treasury_enabled,
                &mut scratch.assert,
            );

            // Update the chain state.
            self.disconnect_block(n, &block, &parent, view, params)?;
            tip = Some(parent_id);
        }

        // Determine the blocks to attach after the fork point in
        // forward order.
        let mut attach_nodes = Vec::new();
        let mut n = Some(target);
        while let Some(id) = n {
            if Some(id) == fork {
                break;
            }
            attach_nodes.push(id);
            n = self.store.node(id).parent;
        }
        attach_nodes.reverse();

        // The parent of the first block attached is the fork block, which
        // the detach loop already loaded when it ran (dcrd `forkBlock`);
        // every later block's parent is the block attached before it
        // (`prevBlockAttached`).  Only a fork block no detach loaded is
        // fetched.  Every fetch shares the `blocks` mirror's `Arc`, so a
        // block that extends the tip -- whose body and parent are both in
        // the mirror -- is attached without copying either.
        let mut fork_block = next_block_to_detach;
        let mut prev_block_attached: Option<Arc<MsgBlock>> = None;
        for node in attach_nodes {
            if self.interrupt_requested() {
                return Err(interrupt_rule_error());
            }
            let block = self.stored_block_arc(node)?;
            // This block's transaction hashes: the ones the processing
            // call computed, or the block arrived with, when it is the
            // block being processed, fresh ones for any other.  Its
            // transactions' classification likewise: the one the call
            // made, or one made here.
            let tx_hashes = self.tx_hashes_for(&block);
            let tx_types = self.tx_types_for(&block);
            let parent_id = self.store.node(node).parent.expect("attach parent");
            let parent = match prev_block_attached.take().or_else(|| fork_block.take()) {
                Some(parent) => parent,
                None => self.stored_block_arc(parent_id)?,
            };
            assert_eq!(
                self.store.node(parent_id).hash,
                parent.header.block_hash(),
                "attach block node parent hash does not match the parent block"
            );
            prev_block_attached = Some(Arc::clone(&block));

            // The treasury agenda state of the block being attached and
            // that of its parent, which it may disapprove
            // (`chain.go:1181-1190`).
            let prev_height = Some(self.store.node(parent_id).height);
            let (is_treasury_enabled, is_parent_treasury_enabled) = {
                let parent_view = NodeBranchView {
                    store: &self.store,
                    tip: parent_id,
                };
                (
                    crate::agendas::is_treasury_agenda_active(&parent_view, prev_height, params)?,
                    crate::agendas::is_parent_treasury_agenda_active(
                        &parent_view,
                        prev_height,
                        params,
                    )?,
                )
            };

            // Skip validation when the block has already been
            // validated; the view, stxos, and header commitment data
            // are still needed.
            let num_spent_outputs = count_spent_outputs(&block);
            let stxos = &mut scratch.stxos;
            stxos.clear();
            stxos.reserve(num_spent_outputs);
            let filter;
            let filter_hash;
            if self.index.node_status(&self.store, node).has_validated() {
                // The connect of each transaction and the filter read the
                // classification this loop holds for the block, and the
                // filter reads the previous scripts from the spend journal
                // the connect builds, as the connect checks do on the other
                // branch.
                let mut journal_starts =
                    crate::journalscripts::BlockJournalStarts::for_block(&block);
                view.connect_block_with_hashes(
                    params,
                    &block,
                    &tx_hashes,
                    Some(&tx_types),
                    Some(&mut journal_starts),
                    &parent,
                    |flag| self.fetch_spend_journal(&parent, flag),
                    &ChainUtxoResolver { chain: self },
                    Some(&mut *stxos),
                    is_treasury_enabled,
                    is_parent_treasury_enabled,
                )?;
                // A block added without full validation is attached
                // here, so this lookup is made for every such block.
                // When it is the block being processed the call already
                // holds its hash; any other block's header is hashed by
                // the lookup.
                let block_hash = self.accepted_block_hash(&block);
                let speculative_filter = self.accepted_block_speculative_filter(&block);
                let (loaded_filter, loaded_hash) = self
                    .load_or_create_filter_with_hash_and_speculative(
                        &block,
                        block_hash.as_ref(),
                        Some(&tx_types),
                        Some((stxos.as_slice(), &journal_starts)),
                        speculative_filter.as_deref(),
                        view,
                    )?;
                filter = loaded_filter;
                filter_hash = loaded_hash;
            } else {
                // The block must pass all of the validation rules
                // which depend on having the full block data for all
                // of its ancestors available, unless it recently did
                // (dcrd's `checkBlockContext` returns early on a
                // `recentContextChecks` hit, `validate.go:2110-2114`,
                // before it fetches the parent stake node).
                let node_hash = self.store.node(node).hash;
                if !self.recent_context_checks.contains(&node_hash) {
                    let parent_stake_node = self
                        .fetch_stake_node(parent_id, params)
                        .map_err(stake_rule_error)?;
                    // No hash and no counts are handed in.  The block
                    // being processed reaches this check only when the
                    // one made as it was accepted failed without marking
                    // it, or when enough blocks were linked with it to
                    // push it out of the recent checks; like any other
                    // block checked here, it then has its header hashed
                    // and its signature operations counted by the check.
                    // The classification of its transactions is the one
                    // this loop holds for it.
                    let reg_clean = self.accepted_block_reg_outputs_stake_op_clean(&block);
                    let context_result = check_block_context_for(
                        &self.store,
                        parent_id,
                        &block,
                        None,
                        None,
                        Some(&tx_types),
                        reg_clean,
                        &parent_stake_node,
                        false,
                        &mut self.recent_merkle_checks,
                        params,
                    );
                    if let Err(err) = context_result {
                        self.mark_block_failed_on_context_violation(node, &err);
                        self.drop_unconnectable_candidates(node, &err);
                        return Err(err);
                    }
                }

                // Mark the block as recently checked to avoid checking
                // it again when processing (dcrd `chain.go:1227-1229`).
                self.recent_context_checks.put(node_hash);

                let run_scripts = !self.bulk_import_mode && !self.is_assume_valid_ancestor(node);
                let mut subsidy_cache = dcroxide_standalone::SubsidyCache::new(params);
                let node_info = {
                    let nd = self.store.node(node);
                    (nd.height, nd.hash, nd.voters, nd.vote_bits)
                };
                let sig_ops = self.accepted_block_sig_ops(&block);
                let speculative_filter = self.accepted_block_speculative_filter(&block);
                let connect_result = {
                    let parent_view = NodeBranchView {
                        store: &self.store,
                        tip: parent_id,
                    };
                    crate::validate::check_connect_block_with_hashes(
                        &parent_view,
                        &mut subsidy_cache,
                        node_info.0,
                        node_info.1,
                        node_info.2,
                        node_info.3,
                        &block,
                        &tx_hashes,
                        &tx_types,
                        sig_ops.as_ref(),
                        speculative_filter.as_deref(),
                        &parent,
                        |flag| self.fetch_spend_journal(&parent, flag),
                        view,
                        &ChainUtxoResolver { chain: self },
                        Some(&mut *stxos),
                        run_scripts,
                        // The scripts of the blocks the chain connects
                        // run on the persistent script pool.  The three
                        // handles are the ones this loop already holds,
                        // and the block and the hashes are the ones
                        // passed above.  For a block in the `blocks`
                        // mirror that is the mirror's allocation, which
                        // is the caller's own when the block arrived
                        // shared or hashed, and for the block being
                        // processed the hashes are the ones filed with
                        // it.  The pool is lent reference counts of
                        // them and copies neither.
                        crate::validate::ScriptRunner::Pooled {
                            block: &block,
                            tx_hashes: &tx_hashes,
                            sig_cache: self.sig_cache.as_ref(),
                        },
                        &|blk: &MsgBlock| self.tspend_checks(parent_id, blk, params),
                        params,
                    )
                };
                match connect_result {
                    // The connect checks built the filter from the
                    // post-connect view and checked the header commitment
                    // against it; it is stored as is (dcrd receives it
                    // through the header commitment data out-param).
                    Ok((checked_filter, checked_hash)) => {
                        filter = checked_filter;
                        filter_hash = Some(checked_hash);
                    }
                    Err(err) => {
                        self.mark_block_failed_on_rule_violation(node, &err);
                        return Err(err);
                    }
                }
                self.index
                    .set_status_flags(&mut self.store, node, BlockStatus::VALIDATED);
            }

            // Assert the resulting view is consistent with connecting
            // the block, on either branch above, before anything of the
            // block is written (dcrd `chain.go:1252-1253`, since
            // `64ae2d17` / `2e85ebfb`).
            view.assert_block_connected(
                params,
                &block,
                &tx_hashes,
                &tx_types,
                &parent,
                is_treasury_enabled,
                is_parent_treasury_enabled,
                &mut scratch.assert,
            );

            // Update the chain state and drop any best chain
            // candidates that now have less work than the new tip.
            self.connect_block_with_hashes(
                node,
                &block,
                &parent,
                tx_hashes,
                view,
                stxos,
                num_spent_outputs,
                filter,
                filter_hash,
                params,
            )?;
            self.index.remove_less_work_candidates(&self.store, node);
        }

        Ok(())
    }

    /// Reorganize the chain to the given target with handling for
    /// failed reorgs: when the target is or becomes invalid, fall
    /// back to the best valid chain candidate (dcrd
    /// `reorganizeChain`).  All accumulated reorg errors are returned
    /// (dcrd wraps multiple in a `MultiError`), unless the forced UTXO
    /// cache flush on latching to current fails: that error is then
    /// returned alone, as dcrd's `return err` does.
    ///
    /// A shutdown requested through the chain's interrupt is checked
    /// before every attempt and ends the call at once with dcrd's
    /// `errInterruptRequested` alone, whether it is seen here or by
    /// [`Self::reorganize_chain_internal`], without trying another
    /// candidate (`chain.go:1296-1300`, `:1331-1334`): the current
    /// latch update, its flush and the reorganization notification are
    /// skipped, and only the completion event dcrd defers still fires.
    pub fn reorganize_chain(
        &mut self,
        target: Option<NodeId>,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> Vec<RuleError> {
        let mut reorg_errs = Vec::new();
        let mut target = target;
        let tip = self.best_chain.tip();
        if target.is_none() || tip == target {
            return reorg_errs;
        }

        let orig_tip = tip;
        let mut sent_reorging_ntfn = false;
        while let Some(t) = target {
            let cur_tip = self.best_chain.tip();
            if cur_tip == Some(t) {
                break;
            }
            if self.interrupt_requested() {
                return self.reorganize_interrupted(sent_reorging_ntfn);
            }

            // Notify a reorganization to a competing branch is under
            // way; a plain tip extension sends nothing (dcrd sends
            // this at most once with the chain lock held).
            if !sent_reorging_ntfn
                && cur_tip.is_some_and(|tip_node| !self.is_ancestor_of(tip_node, t))
            {
                Self::send_ntfn(&mut self.notifications, &Notification::ChainReorgStarted);
                sent_reorging_ntfn = true;
            }

            if let Err(err) = self.reorganize_chain_internal(t, params) {
                // Shutting down.
                if is_interrupt_rule_error(&err) {
                    return self.reorganize_interrupted(sent_reorging_ntfn);
                }
                let is_rule = err.kind.is_rule_violation();
                reorg_errs.push(err);
                // Do not continue trying other candidates after a
                // persistence/database error (non-rule failure), since
                // the UTXO cache or durable tip may have been modified
                // prior to the fault.
                if !is_rule {
                    break;
                }

                // Determine a new best candidate since the reorg
                // failed; bail out if it does not change to avoid
                // attempting the same reorg over and over.
                let new_target = self.index.find_best_chain_candidate(&self.store);
                if new_target == Some(t) {
                    break;
                }
                target = new_target;
            }
        }

        // Potentially update whether the chain believes it is current
        // based on the actual new tip.
        let mut latch_flush_failed = false;
        if let Some(new_tip) = self.best_chain.tip() {
            let was_latched = self.is_current_latch;
            self.maybe_update_is_current(new_tip, adjusted_time_unix);

            // If the chain just latched to current, force the UTXO
            // cache to flush to the backend, which ensures the full
            // set is on disk when the chain becomes current and
            // allows fetching up-to-date utxo set stats (dcrd
            // `reorganizeChain`).
            if !was_latched && self.is_current_latch {
                let (new_hash, new_height) = {
                    let n = self.store.node(new_tip);
                    (n.hash, n.height)
                };
                if let Err(e) = self.flush_utxo_cache(new_hash, new_height as u32) {
                    // dcrd returns the flush error here, which skips
                    // the reorganization-outcome notification below
                    // (its deferred completion event still fires), and
                    // it is the whole result: the reorg errors gathered
                    // above are dropped (`chain.go:1368-1374`).
                    reorg_errs = alloc::vec![persist_rule_error(e)];
                    latch_flush_failed = true;
                }
            }
        }

        // The reorganization outcome when the tip actually moved,
        // then the completion event dcrd defers, which fires even
        // when every attempt failed.
        if sent_reorging_ntfn {
            let new_tip = self.best_chain.tip();
            if !latch_flush_failed
                && new_tip != orig_tip
                && let (Some(orig), Some(new)) = (orig_tip, new_tip)
            {
                let (old_hash, old_height) = {
                    let n = self.store.node(orig);
                    (n.hash, n.height)
                };
                let (new_hash, new_height) = {
                    let n = self.store.node(new);
                    (n.hash, n.height)
                };
                Self::send_ntfn(
                    &mut self.notifications,
                    &Notification::Reorganization(ReorganizationNtfnsData {
                        old_hash,
                        old_height,
                        new_hash,
                        new_height,
                    }),
                );
            }
            Self::send_ntfn(&mut self.notifications, &Notification::ChainReorgDone);
        }
        reorg_errs
    }

    /// The result of a [`Self::reorganize_chain`] a shutdown request
    /// stopped: dcrd's `errInterruptRequested` alone, after the
    /// completion event its deferred send fires when the start event
    /// went out.
    fn reorganize_interrupted(&mut self, sent_reorging_ntfn: bool) -> Vec<RuleError> {
        if sent_reorging_ntfn {
            Self::send_ntfn(&mut self.notifications, &Notification::ChainReorgDone);
        }
        alloc::vec![interrupt_rule_error()]
    }

    /// Perform the checks that must pass before any further validation
    /// of the block's data, and return whether its data commitment is
    /// definitively known to be valid (dcrd
    /// `checkBlockDataPreconditions`, `validate.go:1954-2049`): the wire
    /// protocol's size limit, then the header's commitment to the
    /// transaction trees with the variant the positional state of the
    /// header commitments agenda after `prev_node` selects, and where
    /// that state is decided its commitment to the block's size, which
    /// dcrd leaves to the data sanity checks (see
    /// [`crate::validate::check_block_data_preconditions`]).
    ///
    /// A definitive success records the block in the recent merkle
    /// checks, so the contextual checks need not hash the transaction
    /// trees again.  A block whose header names another size is not
    /// recorded.  Resolving a historical activation anchor caches it in
    /// the store, as dcrd's positional query does.
    pub fn check_block_data_preconditions(
        &mut self,
        block: &MsgBlock,
        prev_node: Option<NodeId>,
        params: &Params,
    ) -> Result<bool, RuleError> {
        let leaves = BlockMerkleLeaves::compute(block);
        self.check_block_data_preconditions_with_leaves(
            block, &leaves, None, None, None, prev_node, params,
        )
    }

    /// [`Self::check_block_data_preconditions`] given the block's merkle
    /// leaves, which must have been computed from this very block, and
    /// the roots of the two trees over them when the block arrived with
    /// those too.  The roots spare this call the building of the trees
    /// and change nothing else of it.
    ///
    /// `block_hash` is the hash of the block's header when the caller
    /// holds it, the key a proven commitment is recorded under (dcrd
    /// `block.Hash()`, `validate.go:2031`).  Without it the header is
    /// hashed here once the commitment is proven.
    #[allow(clippy::too_many_arguments)]
    fn check_block_data_preconditions_with_leaves(
        &mut self,
        block: &MsgBlock,
        leaves: &BlockMerkleLeaves,
        roots: Option<&BlockMerkleRoots>,
        combined_root: Option<Hash>,
        block_hash: Option<&Hash>,
        prev_node: Option<NodeId>,
        params: &Params,
    ) -> Result<bool, RuleError> {
        if let Some(block_hash) = block_hash {
            crate::validate::debug_assert_block_hash(&block.header, block_hash);
        }
        let proven = crate::validate::check_block_data_preconditions_with_roots(
            block,
            leaves,
            roots,
            combined_root,
            || {
                self.is_agenda_active_positional_by_id(
                    prev_node,
                    crate::agendas::VOTE_ID_HEADER_COMMITMENTS,
                    params,
                )
            },
        )?;

        // Mark the header as having definitively been proven to commit
        // to the data, to avoid computing and checking the merkle roots
        // again in the typical case.  This must only be set when the
        // agenda state is definitively known.  An eviction from the
        // bounded cache only means checking them again later.
        if proven {
            self.recent_merkle_checks.put(match block_hash {
                Some(block_hash) => *block_hash,
                None => block.header.block_hash(),
            });
        }
        Ok(proven)
    }

    /// Mark the block as having failed validation, and its descendants
    /// as having an invalid ancestor, when a check of its data in
    /// [`Self::process_block`] failed with a consensus rule violation
    /// and its data commitment has definitively been proven (dcrd
    /// `process.go:505-515`, `:537-547`).  The body is not stored at this
    /// point, so there is none to drop.
    fn mark_block_failed_if_data_commit_proven(
        &mut self,
        node: NodeId,
        data_commit_proven: bool,
        err: &RuleError,
    ) {
        if data_commit_proven && err.kind.is_rule_violation() {
            self.index
                .mark_block_failed_validation(&mut self.store, node);
        }
    }

    /// Accept the data for the block, updating the block index state
    /// for the full data now being available, and return the
    /// descendant blocks now eligible for validation (dcrd
    /// `maybeAcceptBlockData`, `process.go:267-338`).  The block is
    /// stored to the database and to the `blocks` mirror, and its ticket
    /// purchases are filed in [`Chain::ticket_purchases`]; the stake node
    /// pruner dcrd calls here runs at the end of `process_block` instead.
    ///
    /// A failed positional check is returned without marking the block:
    /// whether it may be marked depends on whether its data commitment
    /// has been proven, which only [`Self::process_block`] knows.
    pub fn maybe_accept_block_data(
        &mut self,
        node: NodeId,
        block: &MsgBlock,
        fast_add: bool,
        params: &Params,
    ) -> Result<Vec<NodeId>, RuleError> {
        self.maybe_accept_block_data_with_hashes(
            node,
            ArrivingBlock::Borrowed(block),
            None,
            fast_add,
            params,
        )
    }

    /// [`Self::maybe_accept_block_data`] for the processing calls
    /// ([`Self::process_block`] and its shared and hashed forms), which
    /// hand in the block's hashes: the ones they computed from it, or
    /// the ones it arrived with.  They are filed beside the `blocks`
    /// mirror's `Arc` of the block, where the connect that follows in
    /// the same call finds them (`tx_hashes_for`).  Without hashes
    /// nothing is filed, and that connect hashes the block itself.
    ///
    /// The hashes come with the hash of the block's header, which then
    /// is not computed again here: it keys the mirror, the ticket
    /// purchases and the stored block (dcrd reads `block.Hash()`
    /// throughout `maybeAcceptBlockData`, `process.go:267-338`), and it
    /// is filed with the hashes for the steps that follow in the same
    /// call (`accepted_block_hash`).
    fn maybe_accept_block_data_with_hashes(
        &mut self,
        node: NodeId,
        arriving: ArrivingBlock<'_>,
        hashes: Option<(&Hash, &Arc<BlockTxHashes>)>,
        fast_add: bool,
        params: &Params,
    ) -> Result<Vec<NodeId>, RuleError> {
        let block = arriving.block();
        let tx_hashes = hashes.map(|(_, tx_hashes)| tx_hashes);
        if self.index.node_status(&self.store, node).have_data() {
            return Ok(Vec::new());
        }

        // Populate the prunable ticket and vote information, marking the
        // node for the next flush as dcrd's `PopulateTicketInfo` does
        // (`blockindex.go:964-969`, called at `process.go:296-298`), so
        // its row is rewritten with the votes even when a check below
        // rejects the data.
        let info = match arriving.hashed() {
            Some(hashed) => dcroxide_stake::find_spent_tickets_in_block_with_types(
                block,
                hashed.tx_types().stake(),
            ),
            None => dcroxide_stake::find_spent_tickets_in_block(block),
        };
        let votes = info.votes.iter().map(|v| (v.version, v.bits)).collect();
        self.store
            .populate_ticket_info(node, info.voted_tickets, info.revoked_tickets, votes);
        self.index.mark_modified(node);

        // The block data must pass the position-dependent checks.  This
        // only checks the block data, not the header, which was checked
        // when it was accepted to the block index.
        let prev_height = self
            .store
            .node(node)
            .parent
            .map(|p| self.store.node(p).height);
        crate::validate::check_block_data_positional(block, prev_height, fast_add)?;

        // Store the block and update the index state for the data now
        // being available, which may make descendants fully linked.
        // The store is skipped when the database already has the
        // block (dcrd `dbMaybeStoreBlock`): a crash between a prior
        // store and the index status flush leaves the bytes present
        // without the stored bit, and the redelivered block must heal
        // that window rather than be rejected on the database's
        // block-exists error.  dcrd asks `HasBlock` and then
        // `StoreBlock`, which asks again before it stores
        // (`chainio.go:461-472`, `ffldb/db.go:1168-1173`); here the
        // store is asked once, and its refusal of a block it has is
        // read as the answer.
        //
        // A block that arrived shared goes into the mirror as the
        // caller's own allocation, as dcrd's `ProcessBlock` caches the
        // caller's pointer (`process.go:571`).  A borrowed one is copied
        // here, the one copy of it the chain makes, because its caller
        // keeps its own.  Every later step shares the mirror's `Arc`.
        let block_hash = match hashes {
            Some((block_hash, _)) => {
                crate::validate::debug_assert_block_hash(&block.header, block_hash);
                *block_hash
            }
            None => block.header.block_hash(),
        };
        if let Some(db) = &self.db {
            // Persist the block to disk BEFORE mutating in-memory
            // `blocks`, `accepted_tx_hashes`, or `ticket_purchases`, so
            // a failed store leaves no phantom cached body or evicted
            // ticket-purchase entries behind.
            //
            // A block that arrived with the bytes it was decoded from
            // laid out as its record is stored as that record, as dcrd's
            // `StoreBlock` writes the bytes its block was made from
            // (`ffldb/db.go:1175`, `dcrutil/block.go:54-58`; made in
            // `OnBlock`, `server.go:1359`).  They were compared with the
            // bytes `store_block` serializes before the record was kept
            // (`HashedBlock::keep_wire_bytes`), so what is stored does
            // not depend on how the block arrived.
            let record = arriving.hashed().and_then(HashedBlock::record);
            let stored = db.update(|tx| {
                let stored = match record {
                    Some(record) => tx.store_block_record(&block_hash, record),
                    // The hash is this block's header's, computed from it
                    // above or handed in with it, so the store does not
                    // hash the header a second time.
                    None => tx.store_block_hashed(&block_hash, block),
                };
                match stored {
                    Err(err) if err.kind == dcroxide_database::ErrorKind::BlockExists => Ok(()),
                    stored => stored,
                }
            });
            if let Err(err) = stored {
                return Err(persist_rule_error(crate::chaindb::ChainDbError::Db(err)));
            }
        }
        let sig_ops = arriving.hashed().map(|hashed| *hashed.sig_ops());
        let lottery_iv = arriving.hashed().map(HashedBlock::lottery_iv);
        let pre_tx_types = arriving
            .hashed()
            .map(|hashed| Arc::clone(hashed.tx_types()));
        let reg_outputs_stake_op_clean = arriving
            .hashed()
            .map(HashedBlock::reg_outputs_stake_op_clean);
        let speculative_filter = arriving
            .hashed()
            .and_then(HashedBlock::speculative_filter)
            .map(Arc::clone);
        let mirrored = arriving.shared();
        // The hashes go with the allocation the mirror holds, which is
        // the one the connect that follows in this call is handed.  It
        // is the block they were computed from or a field for field copy
        // of it, so they are its hashes either way, and the block hash
        // is its header's.  A block that arrived counted files its
        // counts of signature operations with them: the mirror then
        // holds the very allocation that was counted.  The block's
        // transactions are classified here, once, from that allocation,
        // for the contextual checks and the connect that follow (or
        // reused directly from `HashedBlock`).
        self.accepted_tx_hashes = tx_hashes.map(|tx_hashes| {
            tx_hashes.assert_for(&mirrored);
            let tx_types =
                pre_tx_types.unwrap_or_else(|| Arc::new(BlockTxTypes::compute(&mirrored)));
            AcceptedHashes {
                block: Arc::clone(&mirrored),
                tx_hashes: Arc::clone(tx_hashes),
                block_hash,
                lottery_iv,
                sig_ops,
                tx_types,
                reg_outputs_stake_op_clean,
                speculative_filter,
            }
        });
        #[cfg(test)]
        FILED_TX_HASHES.set(tx_hashes.map_or(core::ptr::null(), Arc::as_ptr));
        self.remember_ticket_purchases(
            block_hash.0,
            &mirrored,
            tx_hashes.map(|tx_hashes| tx_hashes.stake()),
            params,
        );
        self.blocks.insert(block_hash.0, mirrored);
        self.index
            .set_status_flags(&mut self.store, node, BlockStatus::DATA_STORED);
        let tip = self.best_chain.tip().expect("best chain tip");
        Ok(self.index.accept_block_data(&mut self.store, node, tip))
    }

    /// Tentatively accept fully linked blocks by running the
    /// contextual checks over each, marking any rule violations, and
    /// return those accepted along with the error for the first failure
    /// (dcrd `maybeAcceptBlocks`; the `blocks` mirror stands in for its
    /// recent block cache).  Each block that passes is recorded as recently
    /// checked, so the connect does not check it again.  A checked
    /// block that directly extends the current tip while the chain is
    /// current sends the early new-tip event.
    pub fn maybe_accept_blocks(
        &mut self,
        nodes: Vec<NodeId>,
        fast_add: bool,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> (Vec<NodeId>, Option<RuleError>) {
        let cur_tip = self.best_chain.tip();
        let is_current = cur_tip.is_some_and(|t| self.is_current(t, adjusted_time_unix));
        for (i, &node) in nodes.iter().enumerate() {
            let parent_id = self.store.node(node).parent.expect("linked block parent");
            let node_hash = self.store.node(node).hash;
            // The block is shared from the `blocks` mirror, where
            // `maybe_accept_block_data` put it, rather than copied out
            // of it (dcrd's `fetchBlockByNode` hands back its recent
            // block cache's pointer); only a block the mirror no longer
            // holds is read back.  dcrd fetches it first and returns a
            // failed read as `nodes[:i], err` (`process.go:360-363`).
            let block = match self.stored_block_arc(node) {
                Ok(block) => block,
                Err(err) => return (nodes[..i].to_vec(), Some(err)),
            };
            // dcrd's `checkBlockContext` returns early on a
            // `recentContextChecks` hit (`validate.go:2110-2114`).
            let parent_stake_node = if self.recent_context_checks.contains(&node_hash) {
                None
            } else {
                match self.fetch_stake_node(parent_id, params) {
                    Ok(sn) => Some(sn),
                    Err(err) => return (nodes[..i].to_vec(), Some(stake_rule_error(err))),
                }
            };
            // The block being processed is checked with the hash the
            // call already holds for it, the classification of its
            // transactions the call made, and its counts of signature
            // operations when it arrived with them; any other linked
            // block's header is hashed, its transactions classified and
            // its signature operations counted, by the check.
            let block_hash = self.accepted_block_hash(&block);
            let sig_ops = self.accepted_block_sig_ops(&block);
            let tx_types = self.accepted_block_tx_types(&block);
            let reg_clean = self.accepted_block_reg_outputs_stake_op_clean(&block);
            if let Some(parent_stake_node) = &parent_stake_node
                && let Err(err) = check_block_context_for(
                    &self.store,
                    parent_id,
                    &block,
                    block_hash.as_ref(),
                    sig_ops.as_ref(),
                    tx_types.as_deref(),
                    reg_clean,
                    parent_stake_node,
                    fast_add,
                    &mut self.recent_merkle_checks,
                    params,
                )
            {
                self.mark_block_failed_on_context_violation(node, &err);
                return (nodes[..i].to_vec(), Some(err));
            }

            // Mark the block as recently checked to avoid checking it
            // again when connecting it in the typical case (dcrd
            // `process.go:376-386`).  The flags it was checked with are
            // not recorded, exactly as in dcrd.
            self.recent_context_checks.put(node_hash);

            // The block checked out and intends to directly extend
            // the tip as of processing entry: dcrd's early new-tip
            // event, sent with the chain lock held so the daemon can
            // relay before the expensive connect.
            if is_current && self.store.node(node).parent == cur_tip {
                Self::send_ntfn(
                    &mut self.notifications,
                    &Notification::NewTipBlockChecked(&block),
                );
            }
        }
        (nodes, None)
    }

    /// The main workhorse for inserting new blocks into the chain,
    /// including duplicate rejection, all validation rules, best
    /// chain selection, and reorganization (dcrd `ProcessBlock`; the
    /// block index flush is not reproduced).  Returns the length of
    /// the fork the block
    /// extended alongside any errors; the fork length is zero when
    /// the block extended or became the best chain tip.
    ///
    /// The block is borrowed, so the chain copies it once it accepts the
    /// data; a caller that holds the block in an `Arc` and has no further
    /// use for a copy of its own calls [`Self::process_shared_block`].
    pub fn process_block(
        &mut self,
        block: &MsgBlock,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> (i64, Vec<RuleError>) {
        self.process_arriving_block(ArrivingBlock::Borrowed(block), adjusted_time_unix, params)
    }

    /// [`Self::process_block`] for a block the caller shares by
    /// reference count: the same checks in the same order and the same
    /// results, with the caller's own allocation kept in the `blocks`
    /// mirror in place of a copy of it (dcrd `ProcessBlock` caching the
    /// `*dcrutil.Block` it was handed, `process.go:571`).
    ///
    /// Nothing depends on the `Arc` being the only one: the caller, and
    /// anyone it shares the block with, may keep theirs.
    pub fn process_shared_block(
        &mut self,
        block: &Arc<MsgBlock>,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> (i64, Vec<RuleError>) {
        self.process_arriving_block(ArrivingBlock::Shared(block), adjusted_time_unix, params)
    }

    /// [`Self::process_shared_block`] for a block that arrives with its
    /// hashes, made before it reached the chain ([`HashedBlock`]): the
    /// same checks in the same order and the same results, with the
    /// block's header and transactions not hashed again here, its two
    /// merkle trees not built here, and its signature operations not
    /// counted here unless the count it arrived with is over the limit.
    /// A block that also carries its record for the block files
    /// ([`HashedBlock::record`]) is stored as that record where another
    /// block is serialized, which leaves the same bytes in the block
    /// files.  A block that also carries the verdict of its data sanity
    /// checks ([`HashedBlock::check_data_sanity`]), reached with the
    /// values of `params` those checks read, is not checked again: the
    /// verdict is returned where [`Self::process_block`] makes the
    /// checks, after the header and merkle checks and before the data is
    /// accepted, error, kind and text, and a failure marks the block as
    /// the checks' own does.  A verdict reached with other values is
    /// not read, and the checks are made here.
    ///
    /// Each hash is consulted exactly where [`Self::process_block`]
    /// computes it.  The block hash is read at the start, where that
    /// hashes the header, for the duplicate and known-invalid checks.
    /// The transaction hashes are read after those and the header
    /// checks; a block refused by one of them was hashed for nothing,
    /// and is refused as it would have been.  The roots of the trees are
    /// compared with the header where [`Self::process_block`] builds and
    /// compares them, by the same code, which selects the commitment by
    /// the agenda and combines the two under DCP0005.  The counts of
    /// signature operations are read by the contextual check made as the
    /// block is accepted, where [`Self::process_block`] counts: the one
    /// the treasury agenda selects is compared with the limit there, and
    /// where it is over, the block is counted as [`Self::process_block`]
    /// counts it, which gives the error and its text.  The block kept in
    /// the `blocks` mirror is the `Arc` the [`HashedBlock`] owns.
    pub fn process_hashed_block(
        &mut self,
        block: &HashedBlock,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> (i64, Vec<RuleError>) {
        self.process_arriving_block(ArrivingBlock::Hashed(block), adjusted_time_unix, params)
    }

    /// [`Self::process_block_inner`], wrapped so that the transaction
    /// hashes filed for the block while it is processed are dropped on
    /// every return.
    fn process_arriving_block(
        &mut self,
        arriving: ArrivingBlock<'_>,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> (i64, Vec<RuleError>) {
        // An earlier call's hashes are that call's.
        self.accepted_tx_hashes = None;
        let result = self.process_block_inner(arriving, adjusted_time_unix, params);
        // However the call ended, nothing outlives it.
        self.accepted_tx_hashes = None;
        result
    }

    /// The body of [`Self::process_block`], [`Self::process_shared_block`]
    /// and [`Self::process_hashed_block`].
    fn process_block_inner(
        &mut self,
        arriving: ArrivingBlock<'_>,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> (i64, Vec<RuleError>) {
        let block = arriving.block();
        self.observe_adjusted_time(adjusted_time_unix);

        // The block's hash, for the whole call: the one a block that was
        // hashed before it reached the chain arrived with, computed from
        // the header of the very block that value owns, and otherwise
        // the header hashed here, once (dcrd `block.Hash()`,
        // `process.go:452`, which a `dcrutil.Block` computes as it is
        // made).  The checks below, the acceptance of the data with the
        // store, the contextual checks and the filter lookup of a block
        // attached without full validation are handed this one.  The
        // view that connects such a block still hashes its header for
        // the best hash it records (`UtxoView::connect_block_with_hashes`),
        // and the block attached after this one hashes it as its parent.
        let hash = match arriving.hashed() {
            Some(hashed) => {
                crate::validate::debug_assert_block_hash(&block.header, hashed.hash());
                *hashed.hash()
            }
            None => block.header.block_hash(),
        };

        // The block must not already exist in the main chain or side
        // chains.
        if self.index.have_block(&self.store, &hash) {
            return (
                0,
                alloc::vec![rule_error(
                    RuleErrorKind::DuplicateBlock,
                    format!("already have block {hash}"),
                )],
            );
        }

        // Reject blocks that are already known to be invalid.
        let existing = self.index.lookup_node(&hash);
        if let Some(node) = existing
            && let Err(err) = self.check_known_invalid_block(node)
        {
            return (0, alloc::vec![err]);
        }

        // Potentially accept the header to the block index when it
        // does not already exist.  This fully validates it, with both
        // the context-free and the positional checks, which include
        // proof of work, so a significant amount of work must have been
        // done to add the header to the index.
        let node = match existing {
            Some(node) => node,
            None => match self.maybe_accept_block_header(&block.header, adjusted_time_unix, params)
            {
                Ok(node) => node,
                Err(err) => return (0, alloc::vec![err]),
            },
        };

        // The block must pass all preconditions that are required
        // before any further validation of the block data.  Notably,
        // the header must commit to the data, so that the data being
        // validated is actually the data for the claimed header.  Until
        // the contextual checks succeed, a failure may only be
        // attributed to the block when these pass and the data
        // commitment has definitively been proven (dcrd
        // `process.go:488-499`).  A failure here never marks the block.
        // Where the commitment can be proven, these also refuse a block
        // whose header names another size than the block's, which dcrd
        // refuses only in the sanity checks below, after proving the
        // commitment, and so marks: a copy of a valid block with a
        // repeated merkle tail would have the valid block refused
        // afterwards (PARITY.md, *The header's size and a proven data
        // commitment*).
        let parent = self.store.node(node).parent;
        // Hash the block's transactions once.  The merkle roots, the
        // duplicate check and the connect below all read these, and the
        // connected-block event carries them to the daemon (dcrd hashes
        // each transaction once in `dcrutil.NewTx` and again in
        // `TxHashFull`).  They belong to this block instance: computed
        // from `block` and only ever used with it.  A block that arrived
        // with its hashes brings them in the value that owns it, and
        // this is the first point at which they are read: the checks
        // above did not depend on them.  Such a block also brings the
        // roots of its two transaction trees, which the merkle check
        // below then compares with the header in place of building the
        // trees; for any other block it builds them, as it compares.
        let computed_leaves;
        let (tx_hashes, merkle_leaves, merkle_roots, combined_root) = match arriving.hashed() {
            Some(hashed) => (
                Arc::clone(hashed.tx_hashes()),
                hashed.merkle_leaves(),
                Some(hashed.merkle_roots()),
                Some(hashed.combined_merkle_root()),
            ),
            None => {
                let (tx_hashes, leaves) = BlockTxHashes::compute_with_merkle_leaves(block);
                self.arrivals_hashed = self.arrivals_hashed.wrapping_add(1);
                computed_leaves = leaves;
                (Arc::new(tx_hashes), &computed_leaves, None, None)
            }
        };
        let data_commit_proven = match self.check_block_data_preconditions_with_leaves(
            block,
            merkle_leaves,
            merkle_roots,
            combined_root,
            Some(&hash),
            parent,
            params,
        ) {
            Ok(proven) => proven,
            Err(err) => return (0, alloc::vec![err]),
        };

        // Perform preliminary sanity checks on the block data and its
        // transactions, to quickly eliminate blocks that are obviously
        // incorrect before any attempt to accept the data.  A rule
        // violation marks the block and its descendants when the data
        // commitment has definitively been proven.  A block that was
        // checked before it reached the chain, with the values of these
        // parameters the checks read, brings their verdict, which is
        // returned here, where the checks are made for any other block.
        let (sanity, checked_here) = crate::validate::check_block_data_sanity_with_verdict(
            block,
            &tx_hashes,
            arriving.hashed().and_then(HashedBlock::data_sanity),
            params,
        );
        if checked_here {
            self.arrivals_checked = self.arrivals_checked.wrapping_add(1);
        }
        if let Err(err) = sanity {
            self.mark_block_failed_if_data_commit_proven(node, data_commit_proven, &err);
            return (0, alloc::vec![err]);
        }

        // Skip the more expensive validation checks when the block is
        // an ancestor of the assumed valid block or a bulk import.
        // Defer setting `BlockStatus::VALIDATED` until after
        // `maybe_accept_block_data_with_hashes` and `maybe_accept_blocks`
        // succeed for `node` (or until `maybe_accept_block_data_with_hashes`
        // succeeds when `node` is still unlinked behind a missing parent),
        // so a non-marking error (e.g. `BadMerkleRoot` or a transient read
        // fault) cannot leave `VALIDATED` set ahead of `reorganize_chain`.
        let fast_add = self.bulk_import_mode || self.is_assume_valid_ancestor(node);

        // Accept the block data and determine the blocks now eligible
        // for full validation, marking a rule violation exactly as the
        // sanity checks above do.  dcrd also flushes the block index here
        // (`process.go:549-554`); this port does not, because
        // `connect_block` flushes moments later and the data-stored bits
        // self-heal through the store-block dedup window, so it would be
        // a write per block for nothing.
        let linked = match self.maybe_accept_block_data_with_hashes(
            node,
            arriving,
            Some((&hash, &tx_hashes)),
            fast_add,
            params,
        ) {
            Ok(linked) => linked,
            Err(err) => {
                self.mark_block_failed_if_data_commit_proven(node, data_commit_proven, &err);
                return (0, alloc::vec![err]);
            }
        };

        // Tentatively accept the linked blocks, then find the best
        // chain candidate and attempt to reorganize to it regardless
        // of any acceptance failure, exactly like dcrd.
        let mut final_errs = Vec::new();
        let node_was_linked = linked.contains(&node);
        let (accepted, accept_err) =
            self.maybe_accept_blocks(linked, fast_add, adjusted_time_unix, params);
        if fast_add
            && (!node_was_linked || accepted.contains(&node))
            && !self.store.node(node).status.known_invalid()
        {
            self.index
                .set_status_flags(&mut self.store, node, BlockStatus::VALIDATED);
        }
        if let Some(err) = accept_err {
            final_errs.push(err);
        }

        let target = self.index.find_best_chain_candidate(&self.store);
        final_errs.extend(self.reorganize_chain(target, adjusted_time_unix, params));

        // The acceptance events, sent after any reorganization so the
        // data is relative to the final best chain, skipping nodes
        // already known invalid; the processed block is the data for
        // every accepted node, exactly like dcrd.
        let best_height = self
            .best_chain
            .tip()
            .map(|t| self.store.node(t).height)
            .unwrap_or(0);
        for &accepted_node in &accepted {
            if self
                .index
                .node_status(&self.store, accepted_node)
                .known_invalid()
            {
                continue;
            }
            let mut accepted_fork_len = 0;
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "both heights come from u32 header fields, so the difference fits in i64"
            )]
            if let Some(fork) = self.best_chain.find_fork(&self.store, accepted_node) {
                accepted_fork_len =
                    self.store.node(accepted_node).height - self.store.node(fork).height;
            }
            Self::send_ntfn(
                &mut self.notifications,
                &Notification::BlockAccepted(BlockAcceptedNtfnsData {
                    best_height,
                    fork_len: accepted_fork_len,
                    block,
                }),
            );
        }

        let mut fork_len = 0;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "both heights come from u32 header fields, so the difference fits in i64"
        )]
        if final_errs.is_empty()
            && let Some(fork) = self.best_chain.find_fork(&self.store, node)
        {
            fork_len = self.store.node(node).height - self.store.node(fork).height;
        }

        // Prune old in-memory state on the pruning interval so a
        // sustained sync stays memory-bounded (dcrd
        // `chainPruner.pruneChainIfNeeded`, which `maybeAcceptBlockData`
        // calls before storing the block, `process.go:310`; here it runs
        // once the call's reorganization is done, which changes nothing
        // but when the memory is released).
        self.prune_if_needed(adjusted_time_unix);

        (fork_len, final_errs)
    }

    /// Manually invalidate the block as if it had violated a
    /// consensus rule, mark its descendants as having an invalid
    /// ancestor, and reorganize to the best remaining valid chain
    /// (dcrd `InvalidateBlock`).
    pub fn invalidate_block(
        &mut self,
        hash: &Hash,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> Vec<RuleError> {
        // The reorganization below checks whether the chain is current
        // and may flush the utxo cache.
        self.observe_adjusted_time(adjusted_time_unix);
        let Some(node) = self.index.lookup_node(hash) else {
            return alloc::vec![rule_error(
                RuleErrorKind::UnknownBlock,
                format!("block {hash} is not known"),
            )];
        };

        // Disallow invalidation of the genesis block.
        if self.store.node(node).height == 0 {
            return alloc::vec![rule_error(
                RuleErrorKind::InvalidateGenesisBlock,
                "invalidating the genesis block is not allowed",
            )];
        }

        // Nothing to do when the block already failed validation;
        // a block that is merely on an invalid branch is still
        // manually marked.
        if self
            .index
            .node_status(&self.store, node)
            .known_validate_failed()
        {
            return Vec::new();
        }

        // Simply mark the block when it is not part of the current
        // best chain.  Either way it must not pass the contextual or
        // merkle checks on a cache hit again (dcrd `process.go:705-709`).
        let node_hash = self.store.node(node).hash;
        self.recent_context_checks.delete(&node_hash);
        self.recent_merkle_checks.delete(&node_hash);
        if !self.best_chain.contains(&self.store, node) {
            self.index
                .mark_block_failed_validation(&mut self.store, node);
            self.flush_block_index_warn_only(params);
            return Vec::new();
        }

        // Reorganize back to the parent and mark the block and its
        // descendants.
        let parent = self.store.node(node).parent.expect("non-genesis parent");
        let errs = self.reorganize_chain(Some(parent), adjusted_time_unix, params);
        if !errs.is_empty() {
            // dcrd flushes warn-only before returning here
            // (`process.go:725-729`).  The roll-back already moved the
            // tip and marked descendants, so the modified set holds
            // work that a restart would otherwise redo.
            self.flush_block_index_warn_only(params);
            return errs;
        }
        self.index
            .mark_block_failed_validation(&mut self.store, node);
        self.flush_block_index_warn_only(params);

        // Reset whether the chain believes it is current since the
        // best chain was just invalidated.
        let new_tip = self.best_chain.tip().expect("best chain tip");
        self.is_current_latch = false;
        self.maybe_update_is_current(new_tip, adjusted_time_unix);

        // Repopulate the best chain candidates by scouring the block
        // tree, since the new tip was likely removed from them.
        self.index.add_best_chain_candidate(new_tip);
        let mut tips: Vec<NodeId> = Vec::new();
        let _ = self.index.for_each_chain_tip(|tip| -> Result<(), ()> {
            tips.push(tip);
            Ok(())
        });
        let new_tip_work = self.store.node(new_tip).work_sum;
        for tip in tips {
            // Chain tips with less work than the new tip are not
            // candidates, nor are any of their ancestors.
            if self.store.node(tip).work_sum < new_tip_work {
                continue;
            }

            // Find the first ancestor of the tip that is not known to
            // be invalid and can be validated.
            let mut n = Some(tip);
            while let Some(id) = n {
                if !self.store.node(id).status.known_invalid()
                    && self.index.can_validate(&self.store, id)
                {
                    break;
                }
                n = self.store.node(id).parent;
            }
            if let Some(id) = n
                && id != new_tip
                && self.store.node(id).work_sum >= new_tip_work
            {
                self.index.add_best_chain_candidate(id);
            }
        }

        // Reorganize to the best remaining candidate.
        let target = self.index.find_best_chain_candidate(&self.store);
        self.flush_block_index_warn_only(params);
        self.reorganize_chain(target, adjusted_time_unix, params)
    }

    /// Remove the known invalid status from the block and its
    /// ancestors, clear the invalid ancestor status from descendants
    /// not otherwise invalid, and reorganize to the best resulting
    /// chain (dcrd `ReconsiderBlock`).
    pub fn reconsider_block(
        &mut self,
        hash: &Hash,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> Vec<RuleError> {
        // The reorganization below checks whether the chain is current
        // and may flush the utxo cache.
        self.observe_adjusted_time(adjusted_time_unix);
        let Some(node) = self.index.lookup_node(hash) else {
            return alloc::vec![rule_error(
                RuleErrorKind::UnknownBlock,
                format!("block {hash} is not known"),
            )];
        };

        // Remove invalidity flags from the block and its ancestors
        // while tracking the earliest block marked as having failed
        // validation, adding any that become eligible as best chain
        // candidates and restoring unlinked children entries.
        let cur_best_tip = self.best_chain.tip().expect("best chain tip");
        let cur_best_work = self.store.node(cur_best_tip).work_sum;
        let mut vf_node = node;
        let mut n = Some(node);
        while let Some(id) = n {
            if self.store.node(id).height == 0 {
                break;
            }
            let status = self.store.node(id).status;
            if status.known_invalid() {
                if status.known_validate_failed() {
                    vf_node = id;
                }
                self.index.unset_status_flags(
                    &mut self.store,
                    id,
                    BlockStatus(BlockStatus::VALIDATE_FAILED.0 | BlockStatus::INVALID_ANCESTOR.0),
                );
                // Ensure it undergoes full revalidation should that be
                // necessary (dcrd `process.go:836-837`).
                let hash = self.store.node(id).hash;
                self.recent_context_checks.delete(&hash);
                self.recent_merkle_checks.delete(&hash);
            }

            if self.index.can_validate(&self.store, id)
                && self.store.node(id).work_sum >= cur_best_work
            {
                self.index.add_best_chain_candidate(id);
            }

            let nd = self.store.node(id);
            if !nd.is_fully_linked
                && nd.status.have_data()
                && let Some(parent) = nd.parent
            {
                self.index.add_unlinked_child(parent, id);
            }
            n = self.store.node(id).parent;
        }

        // Remove the invalid ancestor flag from descendants of the
        // earliest failed block that are neither themselves marked as
        // failed nor descendants of another such block.
        let mut tips: Vec<NodeId> = Vec::new();
        let _ = self.index.for_each_chain_tip_after_height(
            &self.store,
            vf_node,
            |tip| -> Result<(), ()> {
                tips.push(tip);
                Ok(())
            },
        );
        for tip in tips {
            if !self.store.is_ancestor_of(vf_node, tip) {
                continue;
            }

            // Find the final descendant not known to descend from
            // another block that failed validation.
            let mut final_ok = tip;
            let mut m = tip;
            while m != vf_node {
                if self.store.node(m).status.known_validate_failed() {
                    final_ok = self.store.node(m).parent.expect("descendant parent");
                }
                m = self.store.node(m).parent.expect("descendant parent");
            }

            let mut m = final_ok;
            while m != vf_node {
                self.index.unset_status_flags(
                    &mut self.store,
                    m,
                    BlockStatus(BlockStatus::INVALID_ANCESTOR.0),
                );
                let hash = self.store.node(m).hash;
                self.recent_context_checks.delete(&hash);
                self.recent_merkle_checks.delete(&hash);
                if self.index.can_validate(&self.store, m)
                    && self.store.node(m).work_sum >= cur_best_work
                {
                    self.index.add_best_chain_candidate(m);
                }
                let nd = self.store.node(m);
                if !nd.is_fully_linked
                    && nd.status.have_data()
                    && let Some(parent) = nd.parent
                {
                    self.index.add_unlinked_child(parent, m);
                }
                m = self.store.node(m).parent.expect("descendant parent");
            }
        }

        // Update the best known invalid block and the best header
        // over all tips.
        self.index.reset_best_invalid();
        let mut all_tips: Vec<NodeId> = Vec::new();
        let _ = self.index.for_each_chain_tip(|tip| -> Result<(), ()> {
            all_tips.push(tip);
            Ok(())
        });
        for tip in all_tips {
            if self.store.node(tip).status.known_invalid() {
                self.index.maybe_update_best_invalid(&self.store, tip);
            }
            self.index
                .maybe_update_best_header_for_tip(&self.store, tip);
        }

        // Reset the current latch and reorganize to the best
        // candidate, then force pruning of the cached chain tips.
        self.is_current_latch = false;
        let target = self.index.find_best_chain_candidate(&self.store);
        self.flush_block_index_warn_only(params);
        let errs = self.reorganize_chain(target, adjusted_time_unix, params);
        let best = self.best_chain.tip().expect("best chain tip");
        self.index.prune_cached_tips(&self.store, best);
        // dcrd's `pruneCachedTips` stamps the time of the prune.
        if let Some(now) = self.periodic_now() {
            self.cached_tips_last_pruned_nanos = Some(now);
        }
        errs
    }

    /// Prune the cached chain tips relative to the new best node at
    /// most once per [`CACHED_TIPS_PRUNE_INTERVAL_SECS`] (dcrd
    /// `blockIndex.MaybePruneCachedTips`, `blockindex.go:1054-1065`,
    /// called by `connectBlock` right after the tip moves), timed on
    /// the periodic clock like the other periodic work here.  dcrd's
    /// load path prunes and stamps the time (`chainio.go:1710`), as the
    /// load here does; with no monotonic clock the load has no time to
    /// stamp, so the adjusted time of the first connect made by a
    /// processing call stands in and the first timed prune comes one
    /// interval later, as it does in dcrd.  A connect made before any
    /// processing call has no time to read and neither prunes nor
    /// stamps.
    fn maybe_prune_cached_tips(&mut self, best_node: NodeId) {
        let Some(now) = self.periodic_now() else {
            return;
        };
        let Some(last) = self.cached_tips_last_pruned_nanos else {
            self.cached_tips_last_pruned_nanos = Some(now);
            return;
        };
        if now.saturating_sub(last) >= CACHED_TIPS_PRUNE_INTERVAL_SECS.saturating_mul(NANOS_PER_SEC)
        {
            self.index.prune_cached_tips(&self.store, best_node);
            self.cached_tips_last_pruned_nanos = Some(now);
        }
    }

    /// Force a reorganization to a sibling of the current best chain
    /// tip (dcrd `forceHeadReorganization`).
    pub fn force_head_reorganization(
        &mut self,
        former_best: Hash,
        new_best: Hash,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> Vec<RuleError> {
        // The reorganization below checks whether the chain is current
        // and may flush the utxo cache.
        self.observe_adjusted_time(adjusted_time_unix);
        if former_best == new_best {
            return alloc::vec![rule_error(
                RuleErrorKind::ForceReorgSameBlock,
                "tried to force reorg to the same block",
            )];
        }
        let former_best_node = self.best_chain.tip().expect("best chain tip");
        if self.store.node(former_best_node).hash != former_best {
            return alloc::vec![rule_error(
                RuleErrorKind::ForceReorgWrongChain,
                "tried to force reorg on wrong chain",
            )];
        }
        let new_best_node = self.index.lookup_node(&new_best);
        let valid_sibling = new_best_node
            .is_some_and(|n| self.store.node(n).parent == self.store.node(former_best_node).parent);
        if !valid_sibling {
            return alloc::vec![rule_error(
                RuleErrorKind::ForceReorgMissingChild,
                "missing child of common parent for forced reorg",
            )];
        }
        let new_best_node = new_best_node.expect("checked above");
        let status = self.index.node_status(&self.store, new_best_node);
        if status.known_invalid() {
            return alloc::vec![rule_error(
                RuleErrorKind::KnownInvalidBlock,
                "block is known to be invalid",
            )];
        }
        if !status.have_data() {
            return alloc::vec![rule_error(
                RuleErrorKind::NoBlockData,
                "block data is not available",
            )];
        }
        // dcrd flushes warn-only after the reorganization whether or
        // not it succeeded, "as the only time the index will be
        // modified is if the block failed to connect"
        // (`chain.go:1456-1461`).
        let errs = self.reorganize_chain(Some(new_best_node), adjusted_time_unix, params);
        self.flush_block_index_warn_only(params);
        errs
    }

    /// Fully validate that connecting the block template to the
    /// current tip of the main chain or its parent does not violate
    /// any consensus rules aside from proof of work (dcrd
    /// `CheckConnectBlockTemplate`).
    pub fn check_connect_block_template(
        &mut self,
        block: &MsgBlock,
        adjusted_time_unix: i64,
        params: &Params,
    ) -> Result<(), RuleError> {
        // The template must build off the current tip or its parent.
        let tip = self.best_chain.tip().expect("best chain tip");
        let tip_hash = self.store.node(tip).hash;
        let tip_parent = self.store.node(tip).parent;
        let parent_hash = block.header.prev_block;
        let prev_node = if parent_hash == tip_hash {
            Some(tip)
        } else {
            tip_parent.filter(|tp| parent_hash == self.store.node(*tp).hash)
        };
        let Some(prev_node) = prev_node else {
            // dcrd names the tip's parent when there is one
            // (`validate.go:4659-4669`).
            let str = match tip_parent {
                Some(tp) => format!(
                    "previous block must be the current chain tip {tip_hash} or its parent \
                     {}, but got {parent_hash}",
                    self.store.node(tp).hash
                ),
                None => format!(
                    "previous block must be the current chain tip {tip_hash}, but got \
                     {parent_hash}"
                ),
            };
            return Err(rule_error(RuleErrorKind::InvalidTemplateParent, str));
        };
        let prev_height = self.store.node(prev_node).height;

        // The block must pass all preconditions that are required
        // before any further validation of the block data (dcrd
        // `validate.go:4672-4676`, which discards the proven flag).
        self.check_block_data_preconditions(block, Some(prev_node), params)?;

        // Context-free sanity checks, skipping the proof of work.
        crate::validate::check_block_sanity(block, adjusted_time_unix, true, params)?;

        // The positional checks over the parent branch.  dcrd's
        // `checkBlockPositional` is a method on the chain, and the
        // `checkBlockHeaderPositional` it calls reads the chain's own
        // fork rejection checkpoint and block index, so the check is
        // live on this path (`validate.go:1298-1312`, reached through
        // `checkBlockPositional` at `:1380-1412`, whose sole caller is
        // `CheckConnectBlockTemplate` at `:4687`).  Supplying `None`
        // here made `ErrForkTooOld` structurally unreachable for the
        // one consumer dcrd has.
        //
        // `block_in_index` is looked up rather than assumed false: dcrd
        // evaluates `b.index.LookupNode(&blockHash) == nil` on this
        // path too, and a caller may hand over a block already in the
        // index.
        let fork_rejection = self.reject_forks_checkpoint.map(|cp| ForkRejection {
            checkpoint_height: self.store.node(cp).height,
            prev_is_checkpoint_ancestor: self.store.is_ancestor_of(prev_node, cp),
            block_in_index: self.index.lookup_node(&block.header.block_hash()).is_some(),
        });
        {
            let view = NodeBranchView {
                store: &self.store,
                tip: prev_node,
            };
            crate::validate::check_block_positional(
                &view,
                block,
                Some(prev_height),
                false,
                fork_rejection.as_ref(),
                params,
            )?;
        }

        // The contextual checks, again skipping the proof of work.
        // dcrd's `checkBlockContext` skips them for a block that
        // recently passed them (`validate.go:2110-2114`), which a
        // caller handing over an already processed block can reach.
        if !self
            .recent_context_checks
            .contains(&block.header.block_hash())
        {
            let prev_stake_node = self
                .fetch_stake_node(prev_node, params)
                .map_err(stake_rule_error)?;
            let view = NodeBranchView {
                store: &self.store,
                tip: prev_node,
            };
            crate::validate::check_block_context(
                &view,
                block,
                Some(prev_height),
                false,
                true,
                prev_stake_node.pool_size() as u32,
                prev_stake_node.final_state(),
                Some(&prev_stake_node),
                &mut self.recent_merkle_checks,
                params,
            )?;
        }

        // A template is never in the block index, so the assumed
        // valid ancestry check inside dcrd's connect always reports
        // false and scripts run unless bulk importing.
        let run_scripts = !self.bulk_import_mode;
        let is_treasury_enabled = {
            let view = NodeBranchView {
                store: &self.store,
                tip: prev_node,
            };
            crate::agendas::is_treasury_agenda_active(&view, Some(prev_height), params)?
        };

        let mut view = UtxoView::new();
        view.set_best_hash(tip_hash);
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "prev_height is a node height from a u32 header field, so + 1 fits in i64"
        )]
        let template_info = (
            prev_height + 1,
            block.header.block_hash(),
            block.header.voters,
            block.header.vote_bits,
        );
        let mut subsidy_cache = dcroxide_standalone::SubsidyCache::new(params);

        if prev_node == tip {
            // Use the chain state as is when extending the main chain.
            // dcrd wraps a failed parent fetch here, and only here, as
            // `ErrMissingParent` carrying the fetch error's text
            // (`validate.go:4706-4709`); the tip-parent arm below
            // returns the fetch error itself.
            let parent = self
                .block_arc(tip)
                .map_err(|e| rule_error(RuleErrorKind::MissingParent, format!("{e}")))?;
            let branch_view = NodeBranchView {
                store: &self.store,
                tip: prev_node,
            };
            return crate::validate::check_connect_block(
                &branch_view,
                &mut subsidy_cache,
                template_info.0,
                template_info.1,
                template_info.2,
                template_info.3,
                block,
                &parent,
                |flag| self.fetch_spend_journal(&parent, flag),
                &mut view,
                &ChainUtxoResolver { chain: self },
                None,
                run_scripts,
                self.sig_cache.as_deref(),
                &|blk: &MsgBlock| self.tspend_checks(prev_node, blk, params),
                params,
            )
            .map(|_| ());
        }

        // The template builds on the parent of the current tip: undo
        // the tip block to reach the template's point of view.  The
        // tip's treasury agenda state is the template's, and its parent's
        // is redone with that parent's own (`validate.go:4732-4755`).
        let tip_block = self.stored_block_arc(tip)?;
        let parent = self.stored_block_arc(prev_node)?;
        let stxos = self.fetch_spend_journal(&tip_block, is_treasury_enabled)?;
        let is_parent_treasury_enabled = {
            let view = NodeBranchView {
                store: &self.store,
                tip: prev_node,
            };
            crate::agendas::is_parent_treasury_agenda_active(&view, Some(prev_height), params)?
        };
        view.disconnect_block(
            params,
            &tip_block,
            &parent,
            &stxos,
            &ChainUtxoResolver { chain: self },
            is_treasury_enabled,
            is_parent_treasury_enabled,
        )?;
        let branch_view = NodeBranchView {
            store: &self.store,
            tip: prev_node,
        };
        crate::validate::check_connect_block(
            &branch_view,
            &mut subsidy_cache,
            template_info.0,
            template_info.1,
            template_info.2,
            template_info.3,
            block,
            &parent,
            |flag| self.fetch_spend_journal(&parent, flag),
            &mut view,
            &ChainUtxoResolver { chain: self },
            None,
            run_scripts,
            self.sig_cache.as_deref(),
            &|blk: &MsgBlock| self.tspend_checks(prev_node, blk, params),
            params,
        )
        .map(|_| ())
    }

    /// Load utxo details from the point of view of just having
    /// connected the given block, which must be a block template that
    /// connects to the parent of the current tip of the main chain
    /// (dcrd `FetchUtxoViewParentTemplate`).  dcrd's rule errors
    /// (`ErrInvalidTemplateParent`) surface here as their message
    /// strings, matching the mining seam that consumes them.
    pub fn fetch_utxo_view_parent_template(
        &self,
        block: &MsgBlock,
        params: &Params,
    ) -> Result<UtxoView, String> {
        // The block template must build off the parent of the current
        // tip of the main chain.
        let tip = self.best_chain.tip().expect("best chain tip");
        let tip_hash = self.store.node(tip).hash;
        let Some(tip_parent) = self.store.node(tip).parent else {
            return Err(format!(
                "unable to fetch utxos for non-existent parent of the current tip {tip_hash}"
            ));
        };
        let tip_parent_hash = self.store.node(tip_parent).hash;
        let parent_hash = block.header.prev_block;
        if parent_hash != tip_parent_hash {
            return Err(format!(
                "previous block must be the parent of the current chain tip {tip_parent_hash}, \
                 but got {parent_hash}"
            ));
        }

        // Since the block template is building on the parent of the
        // current tip, undo the transactions and spend information
        // for the tip block to reach the point of view of the block
        // template.
        let mut view = UtxoView::new();
        view.set_best_hash(tip_hash);
        let tip_block = self.block_arc(tip).map_err(|e| format!("{e}"))?;
        let parent = self.block_arc(tip_parent).map_err(|e| format!("{e}"))?;

        // Determine if the treasury agenda is active for the tip block
        // and its parent (`headercmt.go:96-105`).  The template's parent
        // is the tip's, so these are the template's and its parent's too.
        let is_treasury_enabled = self
            .is_treasury_agenda_active(&tip_parent_hash, params)
            .map_err(|e| e.description)?;
        let is_parent_treasury_enabled = {
            let view = NodeBranchView {
                store: &self.store,
                tip: tip_parent,
            };
            let height = self.store.node(tip_parent).height;
            crate::agendas::is_parent_treasury_agenda_active(&view, Some(height), params)
                .map_err(|e| e.description)?
        };

        // Load all of the spent txos for the tip block from the spend
        // journal, then update the view to unspend all of them and
        // remove the utxos created by the tip block.  Also, if the
        // block votes against its parent, reconnect all of the
        // regular transactions.
        let stxos = self
            .fetch_spend_journal(&tip_block, is_treasury_enabled)
            .map_err(|e| e.description.clone())?;
        view.disconnect_block(
            params,
            &tip_block,
            &parent,
            &stxos,
            &ChainUtxoResolver { chain: self },
            is_treasury_enabled,
            is_parent_treasury_enabled,
        )
        .map_err(|e| e.description)?;

        // The view is now from the point of view of the parent of the
        // current tip block.  However, calculating the commitment
        // root requires the view to include outputs created in the
        // candidate block, so update the view to mark all utxos
        // referenced by the block as spent and add all transactions
        // being created by the block to it.  In the case the block
        // votes against the parent, also disconnect all of the
        // regular transactions in the parent block (dcrd passes nil
        // stxos to collect here; the parent journal is decoded lazily,
        // only on that disapproval path, as dcrd does).
        view.connect_block(
            params,
            block,
            &parent,
            |flag| self.fetch_spend_journal(&parent, flag),
            &ChainUtxoResolver { chain: self },
            None,
            is_treasury_enabled,
            is_parent_treasury_enabled,
        )
        .map_err(|e| e.description)?;

        Ok(view)
    }

    /// Ensure extending the provided block with one containing the
    /// specified number of ticket purchases cannot make the chain
    /// unrecoverable through ticket exhaustion (dcrd
    /// `checkTicketExhaustion`).
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "heights and the pool size come from u32 header fields, purchases from u8 \
                  counts over at most ticket_maturity + 1 (a u16) blocks, and the maturity, \
                  votes per block and stake validation height are small network constants, \
                  so every sum, difference and product here stays far inside i64"
    )]
    pub fn check_ticket_exhaustion(
        &self,
        prev_node: NodeId,
        ticket_purchases: u8,
        params: &Params,
    ) -> Result<(), RuleError> {
        // Nothing to do when the chain is not far enough along for
        // exhaustion to be an issue.
        let prev = self.store.node(prev_node);
        let next_height = prev.height + 1;
        let ticket_maturity = i64::from(params.ticket_maturity);
        if next_height + ticket_maturity + 1 < params.stake_validation_height {
            return Ok(());
        }

        // The final live pool size after the maturity period.
        let mut final_pool_size = i64::from(prev.pool_size);
        {
            let view = NodeBranchView {
                store: &self.store,
                tip: prev_node,
            };
            final_pool_size += crate::difficulty::sum_purchased_tickets(
                &view,
                Some(prev.height),
                ticket_maturity + 1,
            );
        }
        final_pool_size += i64::from(ticket_purchases);
        let mut voting_blocks_in_maturity_period = ticket_maturity + 2;
        if prev.height < params.stake_validation_height {
            voting_blocks_in_maturity_period -= params.stake_validation_height - prev.height;
        }
        let votes_per_block = i64::from(params.tickets_per_block);
        final_pool_size -= voting_blocks_in_maturity_period * votes_per_block;

        if final_pool_size < votes_per_block {
            let purchases_needed = votes_per_block - final_pool_size;
            return Err(rule_error(
                RuleErrorKind::TicketExhaustion,
                format!(
                    "extending block {} (height {}) with a block that contains fewer than \
                     {purchases_needed} ticket purchase(s) would result in an unrecoverable \
                     chain due to ticket exhaustion",
                    prev.hash, prev.height
                ),
            ));
        }
        Ok(())
    }

    /// The hash-keyed wrapper for the ticket exhaustion check (dcrd
    /// `CheckTicketExhaustion`).
    pub fn check_ticket_exhaustion_by_hash(
        &self,
        hash: &Hash,
        ticket_purchases: u8,
        params: &Params,
    ) -> Result<(), RuleError> {
        let node = self.index.lookup_node(hash).ok_or_else(|| {
            rule_error(
                RuleErrorKind::UnknownBlock,
                format!("block {hash} is not known"),
            )
        })?;
        self.check_ticket_exhaustion(node, ticket_purchases, params)
    }

    /// Whether the block with the given hash is in the main chain
    /// (dcrd `MainChainHasBlock`).
    pub fn main_chain_has_block(&self, hash: &Hash) -> bool {
        self.index
            .lookup_node(hash)
            .is_some_and(|n| self.best_chain.contains(&self.store, n))
    }

    /// The height of the main chain block with the given hash (dcrd
    /// `BlockHeightByHash`).
    pub fn block_height_by_hash(&self, hash: &Hash) -> Option<i64> {
        self.index
            .lookup_node(hash)
            .filter(|n| self.best_chain.contains(&self.store, *n))
            .map(|n| self.store.node(n).height)
    }

    /// The hash of the main chain block at the given height (dcrd
    /// `BlockHashByHeight`).
    pub fn block_hash_by_height(&self, height: i64) -> Option<Hash> {
        self.best_chain
            .node_by_height(height)
            .map(|n| self.store.node(n).hash)
    }

    /// The header of the block with the given hash regardless of
    /// chain (dcrd `HeaderByHash`).
    pub fn header_by_hash(&self, hash: &Hash) -> Option<BlockHeader> {
        self.index.lookup_node(hash).map(|n| self.store.header(n))
    }

    /// The header of the main chain block at the given height (dcrd
    /// `HeaderByHeight`).
    pub fn header_by_height(&self, height: i64) -> Option<BlockHeader> {
        self.best_chain
            .node_by_height(height)
            .map(|n| self.store.header(n))
    }

    /// Fetch a stored block from the database — the fallback once the
    /// recent in-memory window has been pruned (dcrd serves every
    /// block from its database through `dbFetchBlockByNode`).  A failed
    /// read, including the database's own `ErrBlockNotFound`, and a
    /// body that does not decode come back as the error dcrd returns
    /// there, never as a missing block.  A chain without a database
    /// holds every block in the window, so a block missing from it is
    /// reported with the database's "does not exist" text.
    fn db_fetch_stored_block(
        &self,
        hash: &Hash,
        height: u32,
    ) -> Result<MsgBlock, crate::chaindb::ChainDbError> {
        fetch_stored_block(self.db.as_ref(), hash, height)
    }

    /// The block data for a node from the recent in-memory window or
    /// the database (dcrd `fetchBlockByNode`).  A block in the window
    /// comes back as the mirror's own `Arc`, not a copy, the way dcrd's
    /// recent block cache hands back its pointer.
    fn block_arc(&self, node: NodeId) -> Result<Arc<MsgBlock>, crate::chaindb::ChainDbError> {
        let (hash, height) = (self.store.node(node).hash, self.store.node(node).height);
        if let Some(block) = self.blocks.get(&hash.0) {
            return Ok(Arc::clone(block));
        }
        self.db_fetch_stored_block(&hash, height as u32)
            .map(Arc::new)
    }

    /// [`Self::block_arc`] on the paths that return a rule error: the
    /// reorganization loops, `maybe_accept_blocks` and the template
    /// checks, where dcrd returns `fetchBlockByNode`'s error and the
    /// operation fails with the node still running.  The database error
    /// is carried with its own text under a kind `is_rule_violation`
    /// excludes ([`db_read_rule_error`]), so it neither brands the block
    /// nor blames the peer for it.
    fn stored_block_arc(&self, node: NodeId) -> Result<Arc<MsgBlock>, RuleError> {
        self.block_arc(node).map_err(db_read_rule_error)
    }

    /// The transaction hashes of a block about to be connected: the
    /// ones the processing call filed, which it computed from the block
    /// or the block arrived with, when `block` is the very allocation
    /// they were filed with (the pointers are compared, never the block
    /// hashes), and freshly computed ones for any other block, counted
    /// in [`Chain::tx_hash_recomputes`].
    fn tx_hashes_for(&mut self, block: &Arc<MsgBlock>) -> Arc<BlockTxHashes> {
        if let Some(accepted) = &self.accepted_tx_hashes
            && Arc::ptr_eq(&accepted.block, block)
        {
            return Arc::clone(&accepted.tx_hashes);
        }
        self.tx_hash_recomputes = self.tx_hash_recomputes.wrapping_add(1);
        Arc::new(BlockTxHashes::compute(block))
    }

    /// The classification of the transactions of a block about to be
    /// connected: the one the processing call filed when `block` is the
    /// very allocation it was filed with (the pointers are compared, as
    /// in [`Self::tx_hashes_for`]), and a fresh one for any other block.
    fn tx_types_for(&self, block: &Arc<MsgBlock>) -> Arc<BlockTxTypes> {
        self.accepted_block_tx_types(block)
            .unwrap_or_else(|| Arc::new(BlockTxTypes::compute(block)))
    }

    /// The classification of the block's transactions when `block` is the
    /// very allocation the processing call filed its hashes with (the
    /// pointers are compared, as in [`Self::tx_hashes_for`]): the one that
    /// call made from this block.  `None` for any other block, which the
    /// contextual checks classify themselves.
    fn accepted_block_tx_types(&self, block: &Arc<MsgBlock>) -> Option<Arc<BlockTxTypes>> {
        match &self.accepted_tx_hashes {
            Some(accepted) if Arc::ptr_eq(&accepted.block, block) => {
                Some(Arc::clone(&accepted.tx_types))
            }
            _ => None,
        }
    }

    /// The hash of the block's header when `block` is the very
    /// allocation the processing call filed its hashes with (the
    /// pointers are compared, as in [`Self::tx_hashes_for`]): the hash
    /// that call computed from this block's header, or the block arrived
    /// with.  `None` for any other block, whose header is hashed where
    /// its hash is needed.
    fn accepted_block_hash(&self, block: &Arc<MsgBlock>) -> Option<Hash> {
        match &self.accepted_tx_hashes {
            Some(accepted) if Arc::ptr_eq(&accepted.block, block) => Some(accepted.block_hash),
            _ => None,
        }
    }

    /// The block's counts of signature operations when `block` is the
    /// very allocation the processing call filed its hashes with (the
    /// pointers are compared, as in [`Self::tx_hashes_for`]) and it
    /// arrived with them in a [`HashedBlock`].  `None` for any other
    /// block, and for that one when it arrived without, and the
    /// contextual checks then count it themselves.
    fn accepted_block_sig_ops(&self, block: &Arc<MsgBlock>) -> Option<BlockSigOps> {
        match &self.accepted_tx_hashes {
            Some(accepted) if Arc::ptr_eq(&accepted.block, block) => accepted.sig_ops,
            _ => None,
        }
    }

    fn accepted_block_reg_outputs_stake_op_clean(
        &self,
        block: &Arc<MsgBlock>,
    ) -> Option<(bool, bool)> {
        match &self.accepted_tx_hashes {
            Some(accepted) if Arc::ptr_eq(&accepted.block, block) => {
                accepted.reg_outputs_stake_op_clean
            }
            _ => None,
        }
    }

    fn accepted_block_lottery_iv(&self, block: &Arc<MsgBlock>) -> Option<Hash> {
        match &self.accepted_tx_hashes {
            Some(accepted) if Arc::ptr_eq(&accepted.block, block) => accepted.lottery_iv,
            _ => None,
        }
    }

    fn accepted_block_speculative_filter(
        &self,
        block: &Arc<MsgBlock>,
    ) -> Option<Arc<SpeculativeFilter>> {
        match &self.accepted_tx_hashes {
            Some(accepted) if Arc::ptr_eq(&accepted.block, block) => {
                accepted.speculative_filter.as_ref().map(Arc::clone)
            }
            _ => None,
        }
    }

    /// The block data for a node as an owned block, for the public
    /// accessors that return one: a copy of a block in the window, or
    /// the block read back from the database.
    fn block_data(&self, node: NodeId) -> Option<MsgBlock> {
        self.block_arc(node).ok().map(Arc::unwrap_or_clone)
    }

    /// A block's serialized spend journal row from the recent window
    /// or the database.  A transaction that cannot be opened is dcrd's
    /// failed `db.View` and comes back as the error; a row the bucket
    /// does not return is `None`, which is all dcrd's ffldb `Get` can
    /// say even when the underlying read failed.
    fn spend_journal_row(
        &self,
        hash: &Hash,
        height: u32,
    ) -> Result<Option<Vec<u8>>, crate::chaindb::ChainDbError> {
        if let Some(row) = self.spend_journal.get(&hash.0) {
            return Ok(Some(row.clone()));
        }
        let Some(db) = self.db.as_ref() else {
            return Ok(None);
        };
        let mut found = Ok(None);
        db.view(|tx| {
            found = crate::chaindb::db_fetch_spend_journal_entry(tx, hash, height);
            Ok(())
        })?;
        found
    }

    /// A block's version 2 GCS filter from the recent window or the
    /// database: `Ok(None)` when no filter is stored, and the error
    /// dcrd's `dbFetchGCSFilter` returns for a failed read or a row
    /// that does not decode.
    fn gcs_filter(
        &self,
        hash: &Hash,
        height: u32,
    ) -> Result<Option<FilterV2>, crate::chaindb::ChainDbError> {
        if let Some(filter) = self.filters.get(&hash.0) {
            return Ok(Some(FilterV2::clone(filter)));
        }
        let Some(db) = self.db.as_ref() else {
            return Ok(None);
        };
        let mut found = Ok(None);
        db.view(|tx| {
            found = crate::chaindb::db_fetch_gcs_filter(tx, hash, height);
            Ok(())
        })?;
        found
    }

    /// A block's serialized version 2 GCS filter from the recent window
    /// or the database, without decoding it (dcrd
    /// `dbFetchRawGCSFilter`, which `LocateCFiltersV2` serves from).
    fn raw_gcs_filter(
        &self,
        hash: &Hash,
        height: u32,
    ) -> Result<Option<Vec<u8>>, crate::chaindb::ChainDbError> {
        if let Some(filter) = self.filters.get(&hash.0) {
            return Ok(Some(filter.bytes().to_vec()));
        }
        let Some(db) = self.db.as_ref() else {
            return Ok(None);
        };
        let mut found = Ok(None);
        db.view(|tx| {
            found = crate::chaindb::db_fetch_raw_gcs_filter(tx, hash, height);
            Ok(())
        })?;
        found
    }

    /// A block's header commitment leaves from the recent window or
    /// the database, or the error dcrd's `dbFetchHeaderCommitments`
    /// returns for a failed read or a row that does not decode.
    fn commitments_by_block_hash(
        &self,
        hash: &Hash,
        height: u32,
    ) -> Result<Vec<Hash>, crate::chaindb::ChainDbError> {
        if let Some(leaves) = self.header_commitments.get(&hash.0) {
            return Ok(leaves.clone());
        }
        let Some(db) = self.db.as_ref() else {
            return Ok(Vec::new());
        };
        let mut found = Ok(Vec::new());
        db.view(|tx| {
            found = crate::chaindb::db_fetch_header_commitments(tx, hash, height);
            Ok(())
        })?;
        found
    }

    /// A block node's treasury state row from the recent window or the
    /// database (dcrd reads `dbFetchTreasuryBalance` on every lookup).
    /// `Ok(None)` is dcrd's `errDbTreasury`, the missing key, which
    /// `sumPastTreasuryChanges` reads as the end of the records.  A row
    /// that does not decode (dcrd's `errDeserialize`) or a failed read
    /// is `Err` with its text: `sumPastTreasuryChanges` returns those,
    /// and only `calculateTreasuryBalance` reads every error as zero.
    fn treasury_state_row(
        &self,
        node: NodeId,
    ) -> Result<Option<alloc::borrow::Cow<'_, crate::treasurydb::TreasuryState>>, String> {
        let (hash, height) = (self.store.node(node).hash, self.store.node(node).height);
        if let Some(ts) = self.treasury_state.get(&hash.0) {
            return Ok(Some(alloc::borrow::Cow::Borrowed(ts)));
        }
        let Some(db) = self.db.as_ref() else {
            return Ok(None);
        };
        let mut found = Ok(None);
        db.view(|tx| {
            found = crate::treasurydb::db_fetch_treasury_balance(tx, &hash, height as u32);
            Ok(())
        })
        .map_err(|e| format!("{e}"))?;
        found
            .map(|row| row.map(alloc::borrow::Cow::Owned))
            .map_err(|e| format!("{e}"))
    }

    /// A height's ticket database rows (undo data and new tickets)
    /// from the recent window or the database, the fallback in dcrd's
    /// `stake.Node.DisconnectNode` (`tickets.go:762-779`), which reads
    /// both through `DbFetchBlockUndoData` and `DbFetchNewTickets`.
    ///
    /// A failed read, a missing row and a row that does not decode come
    /// back as the error dcrd's fetchers return, which `fetchStakeNode`
    /// passes up with the node still running.  The stake-node error
    /// type has no database kind, so each travels as
    /// `ErrDatabaseCorrupt` with the ticket database error's
    /// description (as `stake_block_by_node` carries dcrd's
    /// `ErrBlockNotFound`).
    fn ticket_rows_by_height(
        &self,
        height: i64,
    ) -> Result<(Vec<UndoTicketData>, Vec<Hash>), dcroxide_stake::RuleError> {
        if let (Some(utds), Some(ths)) = (
            self.stake_undo.get(&height),
            self.stake_new_tickets.get(&height),
        ) {
            return Ok((utds.clone(), ths.clone()));
        }
        let corrupt = |description: String| dcroxide_stake::RuleError {
            kind: dcroxide_stake::ErrorKind::DatabaseCorrupt,
            description,
        };
        let stake_db_error = |err: dcroxide_stake::stakedb::StakeDbError| match err {
            dcroxide_stake::stakedb::StakeDbError::Db(e) => corrupt(format!("{e}")),
            dcroxide_stake::stakedb::StakeDbError::Ticket(e) => corrupt(e.description),
            dcroxide_stake::stakedb::StakeDbError::Rule(e) => e,
        };
        // A chain without a database keeps every row in the mirrors, so
        // a row missing there is the missing key.
        let Some(db) = self.db.as_ref() else {
            let what = if self.stake_undo.contains_key(&height) {
                "new tickets"
            } else {
                "block undo data"
            };
            return Err(corrupt(format!("missing key for {what}")));
        };
        let mut found = Err(corrupt(String::new()));
        db.view(|tx| {
            found = dcroxide_stake::stakedb::db_fetch_block_undo_data(tx, height as u32)
                .and_then(|utds| {
                    dcroxide_stake::stakedb::db_fetch_new_tickets(tx, height as u32)
                        .map(|ths| (utds, ths))
                })
                .map_err(stake_db_error);
            Ok(())
        })
        .map_err(|e| corrupt(format!("{e}")))?;
        found
    }

    /// The depth of the recent window: how many blocks keep their stake
    /// nodes and recent-window mirror entries in memory (dcrd
    /// `minMemoryStakeNodes`).  The timed prune measures it below the
    /// best chain tip, but the connect-time prune measures it below the
    /// best known header (`chain.go:783-796`), so during initial sync,
    /// with the header chain far ahead, each connected block's parent
    /// leaves memory at once and next to nothing stays.
    pub const MIN_MEMORY_STAKE_NODES: i64 = 288;

    /// Set the maximum pending-UTXO-cache size before a connect flushes
    /// it (dcrd's `--utxocachemaxsize`, in bytes).
    ///
    /// This sizes an already open chain, whose startup catch-up replay
    /// has run at the size it was opened with.  dcrd fixes the size
    /// before `New` (`UtxoCacheConfig.MaxSize`), so a node that follows
    /// it passes the size through [`OpenConfig::utxo_cache_max_bytes`]
    /// instead.
    pub fn set_utxo_cache_max_bytes(&mut self, bytes: u64) {
        self.utxo_cache_max_bytes = bytes;
    }

    /// Prune old in-memory state on the pruning interval — the target
    /// block time (dcrd's `chainPruner.pruneChainIfNeeded`, called from
    /// `maybeAcceptBlockData`, `process.go:310`), timed on the monotonic
    /// clock dcrd's `time.Now()` differences read; `adjusted_time_unix`
    /// stands in only in a build without `std`, which has no such clock.
    /// A chain without a database never prunes: the memory is its only
    /// store.
    pub fn prune_if_needed(&mut self, adjusted_time_unix: i64) {
        if self.db.is_none() {
            return;
        }
        let now = (self.periodic_clock)()
            .unwrap_or_else(|| adjusted_time_unix.saturating_mul(NANOS_PER_SEC));
        // Without a monotonic clock, the first observation seeds the
        // stamp dcrd takes at construction (`lastPruneTime:
        // time.Now()`), so the first prune fires one interval later,
        // not immediately.
        let Some(last) = self.last_prune_nanos else {
            self.last_prune_nanos = Some(now);
            return;
        };
        if now.saturating_sub(last) < self.prune_interval_secs.saturating_mul(NANOS_PER_SEC) {
            return;
        }
        self.last_prune_nanos = Some(now);
        self.prune_chain_memory(Self::MIN_MEMORY_STAKE_NODES);
    }

    /// A reading of the clock the periodic jobs are timed on, in
    /// nanoseconds: [`Chain::periodic_clock`], or, in a build with no
    /// monotonic clock, the adjusted time of the processing call in
    /// flight, which is `None` until a processing call first hands one
    /// in.  That stand-in stops the jobs for as long as a backward step
    /// of the adjusted clock takes to make up, which dcrd's monotonic
    /// readings never do.
    fn periodic_now(&self) -> Option<i64> {
        (self.periodic_clock)().or_else(|| {
            self.adjusted_time_observed
                .then(|| self.utxo_clock_unix.saturating_mul(NANOS_PER_SEC))
        })
    }

    /// Record the adjusted time of the processing call in flight, which
    /// the is-current check reads.  With no monotonic clock it is also
    /// the periodic clock, and its first observation seeds the durable
    /// flush stamp, which nothing before it could set, so no periodic
    /// flush fires within the interval of startup, as dcrd's
    /// `lastFlushTime: time.Now()` at cache construction ensures.
    fn observe_adjusted_time(&mut self, adjusted_time_unix: i64) {
        self.utxo_clock_unix = adjusted_time_unix;
        self.adjusted_time_observed = true;
        if self.utxo_last_durable_flush_nanos.is_none() {
            self.utxo_last_durable_flush_nanos = self.periodic_now();
        }
    }

    /// Drop a rejected block's body from the in-memory mirror.
    ///
    /// `maybe_accept_block_data` stores every block that clears the
    /// positional checks, which is before the contextual and connect
    /// checks run, so a block that fails one of those has already been
    /// cloned into `blocks`.  The stale sweep in `prune_chain_memory`
    /// only reaches heights below `tip - MIN_MEMORY_STAKE_NODES`, so a
    /// peer that keeps feeding proof-of-work-valid blocks that fail a
    /// later check at a stationary tip holds every one of them resident
    /// for as long as the flood lasts.  dcrd cannot grow this way: it
    /// stores bodies to the database only and mirrors just
    /// `recentBlockCacheSize = 12` of them, and its own comment is
    /// explicit that proof-of-work is what makes filling the *disk*
    /// prohibitive -- it never puts the memory at stake in the first
    /// place.
    ///
    /// Only a chain that has a database may drop them: without one the
    /// map is the only copy.  That is the same guard the stale sweep
    /// uses, and for the same reason -- `block_data` falls back to
    /// `db_fetch_stored_block`, and every block reaching here was
    /// written by `maybe_accept_block_data` on the way in.
    fn forget_rejected_block_body(&mut self, node: NodeId) {
        if self.db.is_some() {
            let hash = self.store.node(node).hash;
            self.blocks.remove(&hash.0);
            self.ticket_purchases.remove(&hash.0);
        }
    }

    /// Mark a block whose connect checks failed as having failed
    /// validation, and drop its body, only when the failure is a
    /// consensus rule violation.
    ///
    /// dcrd marks on `errors.As(err, &RuleError)` alone
    /// (`chain.go:1234-1241`).  Database corruption, assertion and
    /// context errors fail the operation without branding the block, so
    /// it stays a candidate and is retried after a restart or repair.
    /// The port carries those failures as the kinds
    /// `RuleErrorKind::is_rule_violation` excludes -- a corrupt parent
    /// spend journal row on the disapproval path is
    /// `ErrUtxoBackendCorruption` -- so that is the test here, as it
    /// already is for peer blame.
    fn mark_block_failed_on_rule_violation(&mut self, node: NodeId, err: &RuleError) {
        if err.kind.is_rule_violation() {
            self.index
                .mark_block_failed_validation(&mut self.store, node);
            self.forget_rejected_block_body(node);
        }
    }

    /// [`Self::mark_block_failed_on_rule_violation`] for a block whose
    /// contextual checks failed, which dcrd's `maybeAcceptBlocks` and
    /// `reorganizeChainInternal` do not mark when the failure is
    /// `ErrBadMerkleRoot` (`process.go:367-374`, `chain.go:1219-1225`):
    /// the header has then not been shown to commit to that data.  The
    /// data is rejected all the same, so its body is dropped from memory
    /// as a marked block's is.
    fn mark_block_failed_on_context_violation(&mut self, node: NodeId, err: &RuleError) {
        if err.kind == RuleErrorKind::BadMerkleRoot {
            self.forget_rejected_block_body(node);
        } else {
            self.mark_block_failed_on_rule_violation(node, err);
        }
    }

    /// Take a block that the reorganization could not attach because its
    /// contextual merkle check failed, and every best chain candidate
    /// that descends from it, out of the best chain candidates, without
    /// marking any of them.
    ///
    /// dcrd leaves such a block a candidate (`chain.go:1219-1225`), and
    /// while it is the best one `reorganizeChain` is handed it again as
    /// the next target and stops (`chain.go:1348-1351`): the tip stays
    /// where the attempt left it until a valid branch with more work
    /// than the block, or than a branch on it, arrives.  The block
    /// reaches the attach loop's contextual checks only when it is not
    /// validated, its merkle check depends on nothing but the block and
    /// its ancestors, and its hash never enters the recent merkle checks,
    /// so every reorganization to it or to a descendant attaches it and
    /// fails here.  Dropping them, as `MarkBlockFailedValidation` would,
    /// lets [`Self::reorganize_chain`] fall back to the next best
    /// candidate in the same call, as it does after any failure that
    /// marks a block.  PARITY.md records the divergence.  Any other
    /// failure of the check either marks the block, which removes the
    /// same candidates, or is not a rule violation, and then leaves them
    /// to be tried again, as in dcrd.
    ///
    /// dcrd's candidates always hold at least the current tip, which
    /// `RemoveLessWorkCandidates` asserts (`blockindex.go:1288-1293`),
    /// and the unmarked block and the branch on it keep that true there
    /// by staying candidates.  When the removal takes every candidate,
    /// the tip, the block's parent and so no descendant of it, is made
    /// one again, so the next connect does not find the set empty and a
    /// later sibling of equal work still loses the tie to it.
    fn drop_unconnectable_candidates(&mut self, node: NodeId, err: &RuleError) {
        if err.kind != RuleErrorKind::BadMerkleRoot {
            return;
        }
        self.index
            .remove_best_chain_candidates_from(&self.store, node);
        if self.index.num_best_chain_candidates() == 0
            && let Some(tip) = self.best_chain.tip()
        {
            self.index.add_best_chain_candidate(tip);
        }
    }

    /// Drop one node's prunable in-memory state: the stake-related
    /// fields dcrd's pruners nil (`stakeNode`, `newTickets`,
    /// `ticketsVoted`, `ticketsRevoked`), and, when `evict_mirrors` is
    /// set, the block's entries in the port's recent-window mirrors,
    /// which the database fallbacks serve from then on.
    fn prune_node_memory(&mut self, id: NodeId, evict_mirrors: bool) {
        let (hash, height) = {
            let node = self.store.node(id);
            (node.hash, node.height)
        };
        let old_stake_node = {
            // dcrd nils the ticket slices, which is what makes its
            // `maybeFetchTicketInfo` re-read them; the flag is that
            // nil-ness here, so it has to go with the lists.
            let node = self.store.node_mut(id);
            let sn = node.stake_node.take();
            node.new_tickets = None;
            node.tickets_voted = Vec::new();
            node.tickets_revoked = Vec::new();
            node.ticket_info_populated = false;
            sn
        };
        #[cfg(feature = "std")]
        if let Some(sn) = old_stake_node
            && Arc::strong_count(&sn) == 1
        {
            retire_drop(RetiredDrop::StakeNode(sn));
        }
        #[cfg(not(feature = "std"))]
        drop(old_stake_node);
        if !evict_mirrors {
            return;
        }
        // The genesis block stays resident: chains are created
        // around it and it has no journal or ticket rows.
        if height > 0
            && let Some(blk) = self.blocks.remove(&hash.0)
        {
            #[cfg(feature = "std")]
            if Arc::strong_count(&blk) == 1 {
                retire_drop(RetiredDrop::Block(blk));
            }
            #[cfg(not(feature = "std"))]
            drop(blk);
        }
        if let Some(journal) = self.spend_journal.remove(&hash.0) {
            #[cfg(feature = "std")]
            if !journal.is_empty() {
                retire_drop(RetiredDrop::Bytes(journal));
            }
            #[cfg(not(feature = "std"))]
            drop(journal);
        }
        self.filters.remove(&hash.0);
        self.header_commitments.remove(&hash.0);
        self.stake_undo.remove(&height);
        self.stake_new_tickets.remove(&height);
        self.treasury_state.remove(&hash.0);
    }

    /// dcrd `pruneStakeNodes`, extended for the port's recent-window
    /// mirrors: clear the stake-related fields on block nodes deeper
    /// than the keep depth below the tip, and, when a database backs
    /// the chain, evict those blocks' bodies, spend journal rows,
    /// filters, commitment leaves, per-height ticket rows and treasury
    /// state rows from memory — every one of them is persisted per
    /// connect and read back through the database fallbacks.  Without
    /// a database the mirrors are the only copy and stay.  The walk
    /// stops at the first already-pruned node exactly like dcrd's
    /// `stakeNode == nil` bound.
    pub fn prune_chain_memory(&mut self, keep_depth: i64) {
        let Some(tip) = self.best_chain.tip() else {
            return;
        };
        let mut prune_to = tip;
        for _ in 0..keep_depth.saturating_sub(1) {
            match self.store.node(prune_to).parent {
                Some(parent) => prune_to = parent,
                None => return,
            }
        }
        let Some(first) = self.store.node(prune_to).parent else {
            return;
        };

        // Only a chain that has a database may drop the mirrors: without
        // one they are the only copy, and an evicted treasury row would
        // read as a zero balance instead of failing.  A resident body
        // then no longer extends the walk either, since nothing below
        // dcrd's bound is left to evict.
        let evict_mirrors = self.db.is_some();
        let mut prune_nodes = Vec::new();
        let mut walk = Some(first);
        while let Some(id) = walk {
            let node = self.store.node(id);
            if node.stake_node.is_none()
                && !(evict_mirrors && self.blocks.contains_key(&node.hash.0))
            {
                break;
            }
            prune_nodes.push(id);
            walk = node.parent;
        }

        // Oldest to newest, like dcrd.
        for id in prune_nodes.into_iter().rev() {
            self.prune_node_memory(id, evict_mirrors);
        }

        // The walk above follows `parent` from the best-chain tip, so it
        // only ever visits ancestors of that tip.  Three populations are
        // therefore never visited: side-chain blocks, blocks
        // disconnected by a reorg, and blocks that cleared the
        // positional checks and were then rejected by a contextual or
        // connect check.
        //
        // The third is dropped at the point of rejection now, by
        // `forget_rejected_block_body`, because it was the one an
        // attacker controls: a peer feeding proof-of-work-valid blocks
        // that fail a later check does not move the tip, so nothing it
        // sends ever falls below the sweep horizon and the map grew for
        // as long as the flood ran.  The other two are bounded by
        // honest fork churn rather than by an attacker, and are left to
        // the height sweep below.
        //
        // dcrd has no equivalent leak to prune, because it never
        // accumulates bodies in the first place: `maybeAcceptBlockData`
        // stores to the *database* only (`process.go:321-327`, whose
        // comment says keeping doomed-but-proof-of-work-valid blocks on
        // disk is deliberate), and the sole in-memory copy is a fixed
        // `recentBlockCacheSize = 12` LRU (`chain.go:41-46`).  Its
        // steady-state body footprint is 12 whatever the fork history.
        // Its spend journal, filters and header commitments have no
        // in-memory mirror at all.
        //
        // Dropping these costs a database read: every one was written by
        // `maybe_accept_block_data`, and `block_data` already falls back
        // to `db_fetch_stored_block`.  Only a chain that *has* a
        // database may drop them -- without one the map is the only
        // copy, and `prune_chain_memory` is `pub`, so the guard belongs
        // here rather than only in `prune_if_needed`.
        if self.db.is_some() {
            let keep_from = self.store.node(prune_to).height;
            let stale: Vec<[u8; 32]> = self
                .blocks
                .keys()
                .copied()
                .filter(|raw| match self.index.lookup_node(&Hash(*raw)) {
                    Some(id) => {
                        let height = self.store.node(id).height;
                        height > 0 && height < keep_from
                    }
                    None => false,
                })
                .collect();
            for raw in stale {
                self.blocks.remove(&raw);
                self.spend_journal.remove(&raw);
                self.filters.remove(&raw);
                self.header_commitments.remove(&raw);
            }

            // Connect-time mirrors (`filters`, `header_commitments`,
            // `treasury_state`) can outlive their body in `blocks` when
            // a previously evicted block is reconnected from disk and
            // later disconnected onto a side chain; sweep each on its
            // own.
            let stale_non_genesis = |raw: &[u8; 32]| match self.index.lookup_node(&Hash(*raw)) {
                Some(id) => {
                    let height = self.store.node(id).height;
                    height > 0 && height < keep_from
                }
                None => false,
            };
            self.filters.retain(|raw, _| !stale_non_genesis(raw));
            self.header_commitments
                .retain(|raw, _| !stale_non_genesis(raw));

            let stale: Vec<[u8; 32]> = self
                .treasury_state
                .keys()
                .copied()
                .filter(|raw| match self.index.lookup_node(&Hash(*raw)) {
                    Some(id) => self.store.node(id).height < keep_from,
                    None => false,
                })
                .collect();
            for raw in stale {
                self.treasury_state.remove(&raw);
            }
        }
    }

    /// The block with the given hash when its data is available (dcrd
    /// `BlockByHash`).
    pub fn block_by_hash(&self, hash: &Hash) -> Option<MsgBlock> {
        self.index
            .lookup_node(hash)
            .filter(|n| self.index.node_status(&self.store, *n).have_data())
            .and_then(|n| self.block_data(n))
    }

    /// The main chain block at the given height (dcrd
    /// `BlockByHeight`).
    pub fn block_by_height(&self, height: i64) -> Option<MsgBlock> {
        self.best_chain
            .node_by_height(height)
            .and_then(|n| self.block_data(n))
    }

    /// The past median time of the block with the given hash (dcrd
    /// `MedianTimeByHash`).
    pub fn median_time_by_hash(&self, hash: &Hash) -> Option<i64> {
        self.index
            .lookup_node(hash)
            .map(|n| self.store.calc_past_median_time(n))
    }

    /// The cumulative work of the block with the given hash (dcrd
    /// `ChainWork`).
    pub fn chain_work(&self, hash: &Hash) -> Option<Uint256> {
        self.index
            .lookup_node(hash)
            .map(|n| self.store.node(n).work_sum)
    }

    /// The hashes for the next blocks after the current best chain
    /// tip that are needed to make progress towards the current best
    /// known header, skipping any blocks that already have their data
    /// available, up to the given maximum (dcrd `PutNextNeededBlocks`
    /// with the provided slice length as the maximum).
    pub fn put_next_needed_blocks(&self, max_results: usize) -> Vec<Hash> {
        // Nothing to do when no results are requested.
        let mut out = Vec::with_capacity(max_results);
        if max_results == 0 {
            return out;
        }

        // Populate the results by making use of a sliding window.  Note
        // that the needed block hashes are populated in forwards order
        // while it is necessary to walk the block index backwards to
        // determine them.  Further, an unknown number of blocks may
        // already have their data and need to be skipped, so it's not
        // possible to determine the precise height after the fork point
        // to start iterating from.  Using a sliding window efficiently
        // handles these conditions without needing additional
        // allocations.
        //
        // The strategy is to initially determine the common ancestor
        // between the current best chain tip and the current best known
        // header as the starting fork point and move the fork point
        // forward by the window size after populating the output with
        // all relevant nodes in the window until either there are no
        // more results or the desired number of results have been
        // populated.
        const WINDOW_SIZE: i64 = 32;
        let mut window = [Hash([0u8; 32]); WINDOW_SIZE as usize];
        let Some(best_header) = self.index.best_header() else {
            return out;
        };
        let mut fork = self.best_chain.find_fork(&self.store, best_header);
        while out.len() < max_results && fork.is_some() && fork != Some(best_header) {
            let fork_node = fork.expect("fork checked above");

            // Determine the final descendant block on the branch that
            // leads to the best known header in this window by clamping
            // the number of descendants to consider to the window size.
            let mut end_node = best_header;
            let fork_height = self.store.node(fork_node).height;
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "both heights come from u32 header fields, so the difference fits in i64"
            )]
            let num_blocks_to_consider = self.store.node(end_node).height - fork_height;
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "fork_height comes from a u32 header field, so + WINDOW_SIZE (32) fits \
                          in i64"
            )]
            if num_blocks_to_consider > WINDOW_SIZE {
                end_node = self
                    .store
                    .ancestor(end_node, fork_height + WINDOW_SIZE)
                    .expect("ancestor within branch");
            }

            // Populate the blocks in this window from back to front by
            // walking backwards from the final block to consider in the
            // window to the first one excluding any blocks that already
            // have their data available.
            let mut window_idx = WINDOW_SIZE as usize;
            let mut node = Some(end_node);
            while let Some(n) = node {
                if n == fork_node {
                    break;
                }
                #[allow(
                    clippy::arithmetic_side_effects,
                    reason = "end_node is at most WINDOW_SIZE blocks above its ancestor \
                              fork_node, so the walk decrements window_idx (from WINDOW_SIZE) \
                              at most WINDOW_SIZE times"
                )]
                if !self.index.node_status(&self.store, n).have_data() {
                    window_idx -= 1;
                    window[window_idx] = self.store.node(n).hash;
                }
                node = self.store.node(n).parent;
            }

            // Populate the outputs with as many from the back of the
            // window as possible (since the window might not have been
            // fully populated due to skipped blocks).
            for hash in &window[window_idx..] {
                if out.len() >= max_results {
                    break;
                }
                out.push(*hash);
            }

            // Move the fork point forward to the final block of the
            // window.
            fork = Some(end_node);
        }

        out
    }

    /// The entire generation of blocks at the current tip height
    /// (dcrd `TipGeneration`).
    pub fn tip_generation(&self) -> Vec<Hash> {
        let Some(tip) = self.best_chain.tip() else {
            return Vec::new();
        };
        let height = self.store.node(tip).height;
        self.index
            .tips_at_height(height)
            .into_iter()
            .map(|n| self.store.node(n).hash)
            .collect()
    }

    /// The main chain block hashes in the half-open height range
    /// `[start_height, end_height)`, with the end limited to the best
    /// chain height (dcrd `HeightRange`, `chain.go:1777-1825`).  A
    /// negative start or an end below the start is dcrd's plain error,
    /// with its text.
    pub fn height_range(&self, start_height: i64, end_height: i64) -> Result<Vec<Hash>, String> {
        if start_height < 0 {
            return Err(format!(
                "start height of fetch range must not be less than zero - got {start_height}"
            ));
        }
        if end_height < start_height {
            return Err(format!(
                "end height of fetch range must not be less than the start height - got \
                 start {start_height}, end {end_height}"
            ));
        }
        let mut out = Vec::new();
        let mut h = start_height;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "h < end_height in the body, so h + 1 <= end_height"
        )]
        while h < end_height {
            match self.best_chain.node_by_height(h) {
                Some(n) => out.push(self.store.node(n).hash),
                None => break,
            }
            h += 1;
        }
        Ok(out)
    }

    /// Look up a block node that the chain can validate, the shared
    /// entry check of dcrd's hash-keyed query surface
    /// (`unknownBlockError` on failure).
    fn lookup_validatable(&self, hash: &Hash) -> Result<NodeId, RuleError> {
        self.index
            .lookup_node(hash)
            .filter(|n| self.index.can_validate(&self.store, *n))
            .ok_or_else(|| {
                rule_error(
                    RuleErrorKind::UnknownBlock,
                    format!("block {hash} is not known"),
                )
            })
    }

    /// Cooked stake version information for up to `count` blocks
    /// walking backwards from the given block (dcrd
    /// `GetStakeVersions`).  dcrd reports the unknown block through
    /// its context error and the negative count through a plain
    /// error; both surface here as message strings.
    pub fn get_stake_versions(
        &self,
        hash: &Hash,
        count: i32,
    ) -> Result<Vec<StakeVersions>, String> {
        let start_node = self.lookup_validatable(hash).map_err(|e| e.description)?;

        // Nothing to do if no count requested.
        if count == 0 {
            return Ok(Vec::new());
        }
        if count < 0 {
            return Err(format!("count must not be less than zero - got {count}"));
        }

        // Limit the requested count to the max possible for the
        // requested block.
        let mut count = i64::from(count);
        let start_height = self.store.node(start_node).height;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "start_height is a node height from a u32 header field, so + 1 fits in i64"
        )]
        if count > start_height + 1 {
            count = start_height + 1;
        }

        let mut result = Vec::with_capacity(count as usize);
        let mut prev_node = Some(start_node);
        let mut i = 0i64;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "i < count past the break, so i + 1 <= count"
        )]
        while let Some(id) = prev_node {
            if i >= count {
                break;
            }
            let node = self.store.node(id);
            result.push(StakeVersions {
                hash: node.hash,
                height: node.height,
                block_version: node.block_version,
                stake_version: node.stake_version,
                votes: node.votes.clone(),
            });
            prev_node = node.parent;
            i += 1;
        }
        Ok(result)
    }

    /// The expected stake version for the block AFTER the given block
    /// hash (dcrd `CalcStakeVersionByHash`): the last prior valid
    /// majority stake version, walking back one interval at a time.
    pub fn calc_stake_version_by_hash(&self, hash: &Hash, params: &Params) -> Result<u32, String> {
        let node = self.lookup_validatable(hash).map_err(|e| e.description)?;
        let view = NodeBranchView {
            store: &self.store,
            tip: node,
        };
        let height = self.store.node(node).height;
        // The view is passed directly so the stake version caches
        // engage (dcrd `CalcStakeVersionByHash` reads the same
        // caches).
        Ok(crate::stakever::calc_stake_version(&view, height, params))
    }

    /// The required proof of work difficulty for the block AFTER the
    /// given block hash, based on the active difficulty retarget
    /// rules (dcrd `CalcNextRequiredDifficulty`).
    pub fn calc_next_required_difficulty_by_hash(
        &self,
        hash: &Hash,
        new_block_time_unix: i64,
        params: &Params,
    ) -> Result<u32, String> {
        let node = self.lookup_validatable(hash).map_err(|e| e.description)?;
        let view = NodeBranchView {
            store: &self.store,
            tip: node,
        };
        let prev_node = crate::difficulty::ChainView::node(&view, self.store.node(node).height)
            .expect("node at its own height");
        crate::agendas::calc_next_required_difficulty(
            &view,
            &prev_node,
            new_block_time_unix,
            params,
        )
        .map_err(|e| e.description)
    }

    /// The rule change threshold state of the given agenda for the
    /// block AFTER the given block hash (dcrd `NextThresholdState`,
    /// `thresholdstate.go:552-577`): the forced state of a forced agenda
    /// (a required agenda's default included), and otherwise the
    /// agenda's state, which needs its deployment.
    pub fn next_threshold_state(
        &self,
        hash: &Hash,
        deployment_id: &str,
        params: &Params,
    ) -> Result<ThresholdStateTuple, RuleError> {
        let node = self.lookup_validatable(hash)?;
        let view = NodeBranchView {
            store: &self.store,
            tip: node,
        };
        let agenda = crate::agendas::lookup_agenda(
            params,
            crate::thresholdstate::VoteChainView::historical_agendas(&view, params.net),
            deployment_id,
        )?;
        if let Some(forced) = agenda.forced_state {
            return Ok(forced);
        }
        if agenda.deployment.is_none() {
            return Err(agenda_without_deployment_error(deployment_id));
        }
        let height = self.store.node(node).height;
        Ok(agenda_state(
            &view,
            Some(height),
            deployment_id,
            &agenda,
            params,
        ))
    }

    /// Whether the agenda with the given ID is active for the block
    /// AFTER the given node, using only the node's position in the
    /// chain and its ancestors' headers, or dcrd's `ErrUnknownAgendaID`
    /// when the network has no such agenda (dcrd
    /// `isAgendaActivePositionalByID`, `agendas.go:693-702`).
    ///
    /// It needs no block data, so the block processing path can ask it
    /// before an ancestor's data, and therefore its votes, is
    /// available.  `None` is the genesis block's missing parent, for
    /// which agendas are never active.  A historical anchor this
    /// resolves is cached in the store, as is any anchor a tally
    /// discovers, and either then makes later answers definite for
    /// its descendants.
    pub fn is_agenda_active_positional_by_id(
        &self,
        prev_node: Option<NodeId>,
        agenda_id: &str,
        params: &Params,
    ) -> Result<crate::agendas::AgendaActiveInfo, RuleError> {
        let Some(prev) = prev_node else {
            // dcrd looks the agenda up before handling the genesis
            // block's nil parent, for which the answer is definitely
            // inactive.
            crate::agendas::lookup_agenda(
                params,
                crate::agendas::historical_agendas(params.net),
                agenda_id,
            )?;
            return Ok(crate::agendas::AgendaActiveInfo {
                is_valid: true,
                is_active: false,
            });
        };
        let view = NodeBranchView {
            store: &self.store,
            tip: prev,
        };
        crate::agendas::is_agenda_active_positional_by_id(
            &view,
            Some(self.store.node(prev).height),
            agenda_id,
            params,
        )
    }

    /// The maximum allowed block size for the block after the given
    /// one (dcrd `BlockChain.MaxBlockSize`, `chain.go:1655-1671`, over
    /// `maxBlockSize`, `chain.go:1630-1653`).
    ///
    /// The larger size, `MaximumBlockSizes[1]`, applies only when the
    /// max block size agenda is active for that block and the
    /// parameters define a second size; otherwise the result is
    /// `MaximumBlockSizes[0]`.  The agenda can be active by its vote, by
    /// a forced choice, or by default: a required agenda the network
    /// defines no deployment for is active on every network but the
    /// main network (`agendas.go:572-589`).
    pub fn max_block_size(&self, hash: &Hash, params: &Params) -> Result<i64, RuleError> {
        let node = self.lookup_validatable(hash)?;
        let view = NodeBranchView {
            store: &self.store,
            tip: node,
        };
        let height = self.store.node(node).height;
        crate::agendas::max_block_size(&view, Some(height), params)
    }

    /// Whether the DCP0006 treasury agenda is active for the block
    /// AFTER the given block (dcrd
    /// `BlockChain.IsTreasuryAgendaActive`).
    pub fn is_treasury_agenda_active(
        &self,
        prev_hash: &Hash,
        params: &Params,
    ) -> Result<bool, RuleError> {
        self.is_agenda_active_by_hash_fn(prev_hash, |view, prev_height| {
            crate::agendas::is_treasury_agenda_active(view, prev_height, params)
        })
    }

    /// Whether the DCP0011 blake3 proof of work agenda is active for
    /// the block AFTER the given block (dcrd
    /// `BlockChain.IsBlake3PowAgendaActive`).
    pub fn is_blake3_pow_agenda_active(
        &self,
        prev_hash: &Hash,
        params: &Params,
    ) -> Result<bool, RuleError> {
        self.is_agenda_active_by_hash(prev_hash, crate::agendas::VOTE_ID_BLAKE3_POW, params)
    }

    /// Whether the DCP0009 automatic ticket revocations agenda is
    /// active for the block AFTER the given block (dcrd
    /// `BlockChain.IsAutoRevocationsAgendaActive`).
    pub fn is_auto_revocations_agenda_active(
        &self,
        prev_hash: &Hash,
        params: &Params,
    ) -> Result<bool, RuleError> {
        self.is_agenda_active_by_hash(prev_hash, crate::agendas::VOTE_ID_AUTO_REVOCATIONS, params)
    }

    /// Whether the given single-choice agenda is active for the block
    /// AFTER the given block, the by-hash query every agenda without a
    /// special case of its own goes through.
    fn is_agenda_active_by_hash(
        &self,
        prev_hash: &Hash,
        vote_id: &'static str,
        params: &Params,
    ) -> Result<bool, RuleError> {
        self.is_agenda_active_by_hash_fn(prev_hash, |view, prev_height| {
            crate::agendas::is_agenda_active(view, prev_height, vote_id, params)
        })
    }

    /// The shared body of the by-hash agenda queries (dcrd
    /// `isAgendaActiveByHash`, `agendas.go:772-786`): inactive for the
    /// genesis block, the unknown-block error for a block the chain
    /// cannot validate, and otherwise the agenda's own check (dcrd's
    /// `isActiveFn`) from the point of view of that block.
    fn is_agenda_active_by_hash_fn(
        &self,
        prev_hash: &Hash,
        is_active_fn: impl FnOnce(&NodeBranchView<'_>, Option<i64>) -> Result<bool, RuleError>,
    ) -> Result<bool, RuleError> {
        // Agendas are never active for the genesis block.
        if *prev_hash == Hash::ZERO {
            return Ok(false);
        }
        let node = self.lookup_validatable(prev_hash)?;
        let view = NodeBranchView {
            store: &self.store,
            tip: node,
        };
        let height = self.store.node(node).height;
        is_active_fn(&view, Some(height))
    }

    /// Whether the DCP0010 modified subsidy split agenda is active for
    /// the block AFTER the given block (dcrd
    /// `BlockChain.IsSubsidySplitAgendaActive`).
    pub fn is_subsidy_split_agenda_active(
        &self,
        prev_hash: &Hash,
        params: &Params,
    ) -> Result<bool, RuleError> {
        self.is_agenda_active_by_hash(
            prev_hash,
            crate::agendas::VOTE_ID_CHANGE_SUBSIDY_SPLIT,
            params,
        )
    }

    /// Whether the DCP0012 modified subsidy split round 2 agenda is
    /// active for the block AFTER the given block (dcrd
    /// `BlockChain.IsSubsidySplitR2AgendaActive`).
    pub fn is_subsidy_split_r2_agenda_active(
        &self,
        prev_hash: &Hash,
        params: &Params,
    ) -> Result<bool, RuleError> {
        self.is_agenda_active_by_hash(
            prev_hash,
            crate::agendas::VOTE_ID_CHANGE_SUBSIDY_SPLIT_R2,
            params,
        )
    }

    /// Whether the DCP0002/DCP0003 LN features agenda is active for
    /// the block AFTER the given block (dcrd
    /// `BlockChain.IsLNFeaturesAgendaActive`).
    pub fn is_ln_features_agenda_active(
        &self,
        prev_hash: &Hash,
        params: &Params,
    ) -> Result<bool, RuleError> {
        self.is_agenda_active_by_hash(prev_hash, crate::agendas::VOTE_ID_LN_FEATURES, params)
    }

    /// Whether the DCP0005 header commitments agenda is active for
    /// the block AFTER the given block (dcrd
    /// `BlockChain.IsHeaderCommitmentsAgendaActive`).
    pub fn is_header_commitments_agenda_active(
        &self,
        prev_hash: &Hash,
        params: &Params,
    ) -> Result<bool, RuleError> {
        self.is_agenda_active_by_hash(
            prev_hash,
            crate::agendas::VOTE_ID_HEADER_COMMITMENTS,
            params,
        )
    }

    /// The height at which the given agenda's threshold state last
    /// changed as of the given block hash (dcrd
    /// `StateLastChangedHeight`, `thresholdstate.go:513-546`); zero when
    /// the state has never changed, and 1 for a forced agenda (a
    /// required agenda's default included).
    pub fn state_last_changed_height(
        &self,
        hash: &Hash,
        deployment_id: &str,
        params: &Params,
    ) -> Result<i64, RuleError> {
        let node = self.lookup_validatable(hash)?;
        let view = NodeBranchView {
            store: &self.store,
            tip: node,
        };
        let agenda = crate::agendas::lookup_agenda(
            params,
            crate::thresholdstate::VoteChainView::historical_agendas(&view, params.net),
            deployment_id,
        )?;
        if agenda.forced_state.is_some() {
            // The state change height is 1 since the genesis block
            // never experiences changes regardless of consensus rule
            // changes.
            return Ok(1);
        }
        let Some((version, deployment)) = agenda.deployment else {
            return Err(agenda_without_deployment_error(deployment_id));
        };

        // Find the height at which the current state changed.
        let height = self.store.node(node).height;
        Ok(state_last_changed(&view, height, version, deployment, params).unwrap_or(0))
    }

    /// The vote counts for the deployment over the current rule change
    /// activation interval as of the best chain tip (the walk inside
    /// dcrd `getVoteCounts`).
    fn get_vote_counts_internal(
        &self,
        node: NodeId,
        version: u32,
        deployment: &ConsensusDeployment,
        params: &Params,
    ) -> VoteCounts {
        // Don't try to count votes before the stake validation height
        // since there could not possibly have been any.
        let svh = params.stake_validation_height;
        let mut result = VoteCounts {
            total: 0,
            total_abstain: 0,
            vote_choices: alloc::vec![0u32; deployment.vote.choices.len()],
        };
        let node_height = self.store.node(node).height;
        if node_height < svh {
            return result;
        }

        // Calculate the final height of the prior interval.
        let rcai = i64::from(params.rule_change_activation_interval);
        let height = calc_want_height(svh, rcai, node_height);

        let mut count_node = node;
        while self.store.node(count_node).height > height {
            for vote in &self.store.node(count_node).votes {
                // Wrong versions do not count.
                if vote.0 != version {
                    continue;
                }

                // Increase total votes.
                result.total = result.total.wrapping_add(1);

                match deployment.vote.vote_index(vote.1) {
                    None => {
                        // Invalid votes are treated as abstain.
                        result.total_abstain = result.total_abstain.wrapping_add(1);
                    }
                    Some(index) => {
                        if deployment.vote.choices[index].is_abstain {
                            result.total_abstain = result.total_abstain.wrapping_add(1);
                        }
                        result.vote_choices[index] = result.vote_choices[index].wrapping_add(1);
                    }
                }
            }
            count_node = self
                .store
                .node(count_node)
                .parent
                .expect("above the interval boundary implies a parent");
        }
        result
    }

    /// The vote counts for the specified version and deployment
    /// identifier for the current rule change activation interval
    /// (dcrd `GetVoteCounts`).
    pub fn get_vote_counts(
        &self,
        version: u32,
        deployment_id: &str,
        params: &Params,
    ) -> Result<VoteCounts, RuleError> {
        if let Some((_, deployments)) = params.deployments.iter().find(|(v, _)| *v == version) {
            for deployment in deployments {
                if deployment.vote.id == deployment_id {
                    let tip = self.best_chain.tip().expect("best chain tip");
                    return Ok(self.get_vote_counts_internal(tip, version, deployment, params));
                }
            }
        }
        Err(rule_error(
            RuleErrorKind::UnknownDeploymentID,
            format!("deployment ID {deployment_id} does not exist"),
        ))
    }

    /// The total number of version votes for the current rule change
    /// activation interval as of the best chain tip (dcrd
    /// `CountVoteVersion`).
    pub fn count_vote_version(&self, version: u32, params: &Params) -> u32 {
        let count_tip = self.best_chain.tip().expect("best chain tip");

        // Don't try to count votes before the stake validation height
        // since there could not possibly have been any.
        let svh = params.stake_validation_height;
        let tip_height = self.store.node(count_tip).height;
        if tip_height < svh {
            return 0;
        }

        // Calculate the final height of the prior interval.
        let rcai = i64::from(params.rule_change_activation_interval);
        let height = calc_want_height(svh, rcai, tip_height);

        let mut total: u32 = 0;
        let mut count_node = count_tip;
        while self.store.node(count_node).height > height {
            for vote in &self.store.node(count_node).votes {
                // Wrong versions do not count.
                if vote.0 != version {
                    continue;
                }

                // Increase total votes.
                total = total.wrapping_add(1);
            }
            count_node = self
                .store
                .node(count_node)
                .parent
                .expect("above the interval boundary implies a parent");
        }
        total
    }

    /// Information on the consensus deployment agendas and their
    /// respective states at the provided hash for the provided
    /// deployment version (dcrd `GetVoteInfo`).
    pub fn get_vote_info(
        &self,
        hash: &Hash,
        version: u32,
        params: &Params,
    ) -> Result<VoteInfo, RuleError> {
        let deployments = params
            .deployments
            .iter()
            .find(|(v, _)| *v == version)
            .map(|(_, d)| d)
            .ok_or_else(|| {
                rule_error(
                    RuleErrorKind::UnknownDeploymentVersion,
                    format!("stake version {version} does not exist"),
                )
            })?;

        let mut vote_info = VoteInfo {
            agendas: Vec::with_capacity(deployments.len()),
            agenda_status: Vec::with_capacity(deployments.len()),
        };
        for deployment in deployments {
            vote_info.agendas.push(deployment.clone());
            let status = self.next_threshold_state(hash, deployment.vote.id, params)?;
            vote_info.agenda_status.push(status);
        }
        Ok(vote_info)
    }

    /// Locate the block after the first known block in the locator
    /// along with the number of subsequent blocks needed, respecting
    /// the stop hash and max entries (dcrd `locateInventory`).
    fn locate_inventory(
        &self,
        locator: &[Hash],
        hash_stop: &Hash,
        max_entries: u32,
    ) -> (Option<NodeId>, u32) {
        // There are no block locators so a specific block is being
        // requested as identified by the stop hash.
        let stop_node = self.index.lookup_node(hash_stop);
        if locator.is_empty() {
            let Some(stop) = stop_node else {
                // No blocks with the stop hash were found so there is
                // nothing to do.
                return (None, 0);
            };
            return (Some(stop), 1);
        }

        // Find the most recent locator block hash in the main chain.
        // In the case none of the hashes in the locator are in the
        // main chain, fall back to the genesis block.
        let mut start_node = self.best_chain.genesis();
        for hash in locator {
            if let Some(node) = self.index.lookup_node(hash)
                && self.best_chain.contains(&self.store, node)
            {
                start_node = Some(node);
                break;
            }
        }

        // Start at the block after the most recently known block.
        // When there is no next block it means the most recently known
        // block is the tip of the best chain, so there is nothing more
        // to do.
        let Some(start_node) = start_node.and_then(|n| self.best_chain.next(&self.store, n)) else {
            return (None, 0);
        };

        // Calculate how many entries are needed.
        let tip = self.best_chain.tip().expect("best chain tip");
        let start_height = self.store.node(start_node).height;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "both heights come from u32 header fields, so the difference plus one fits \
                      in i64"
        )]
        let mut total = (self.store.node(tip).height - start_height + 1) as u32;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "both heights come from u32 header fields, so the difference plus one fits \
                      in i64"
        )]
        if let Some(stop) = stop_node
            && self.best_chain.contains(&self.store, stop)
            && self.store.node(stop).height >= start_height
        {
            total = (self.store.node(stop).height - start_height + 1) as u32;
        }
        if total > max_entries {
            total = max_entries;
        }

        (Some(start_node), total)
    }

    /// The hashes of the blocks after the first known block in the
    /// locator until the provided stop hash is reached, or up to the
    /// provided max number of block hashes (dcrd `LocateBlocks`).
    ///
    /// When no locators are provided the stop hash is treated as a
    /// request for that block itself; when none of the locators are
    /// known, hashes starting after the genesis block are returned.
    pub fn locate_blocks(&self, locator: &[Hash], hash_stop: &Hash, max_hashes: u32) -> Vec<Hash> {
        // Find the node after the first known block in the locator and
        // the total number of nodes after it needed while respecting
        // the stop hash and max entries.
        let (mut node, total) = self.locate_inventory(locator, hash_stop, max_hashes);

        // Populate and return the found hashes.
        let mut hashes = Vec::with_capacity(total as usize);
        for _ in 0..total {
            let id = node.expect("the total is bounded by the chain view");
            hashes.push(self.store.node(id).hash);
            node = self.best_chain.next(&self.store, id);
        }
        hashes
    }

    /// The headers of the blocks after the first known block in the
    /// locator until the provided stop hash is reached, or up to
    /// wire's max headers per message (dcrd `LocateHeaders`).
    pub fn locate_headers(&self, locator: &[Hash], hash_stop: &Hash) -> Vec<BlockHeader> {
        let max_headers = dcroxide_wire::MAX_BLOCK_HEADERS_PER_MSG as u32;
        let (mut node, total) = self.locate_inventory(locator, hash_stop, max_headers);

        // Populate and return the found headers.
        let mut headers = Vec::with_capacity(total as usize);
        for _ in 0..total {
            let id = node.expect("the total is bounded by the chain view");
            headers.push(self.store.header(id));
            node = self.best_chain.next(&self.store, id);
        }
        headers
    }

    /// A block locator for the passed block hash, or for the latest
    /// known tip of the best chain when the hash is not known (dcrd
    /// `BlockLocatorFromHash`).
    pub fn block_locator_from_hash(&self, hash: &Hash) -> Vec<Hash> {
        let node = self.index.lookup_node(hash);
        self.best_chain.block_locator(&self.store, node)
    }

    /// The best chain state snapshot (dcrd `BlockChain.BestSnapshot`).
    pub fn best_snapshot(&self) -> &BestState {
        &self.state_snapshot
    }

    /// The stake node at the tip of the best chain, if loaded.
    fn tip_stake_node(&self) -> Option<&StakeNode> {
        let tip = self.best_chain.tip()?;
        self.store.node(tip).stake_node.as_deref()
    }

    /// Whether the ticket exists in the live ticket treap of the best
    /// node (dcrd `BlockChain.CheckLiveTicket`).
    pub fn check_live_ticket(&self, hash: &Hash) -> bool {
        self.tip_stake_node()
            .is_some_and(|sn| sn.exists_live_ticket(hash))
    }

    /// Whether each ticket exists in the live ticket treap of the best
    /// node (dcrd `BlockChain.CheckLiveTickets`).
    pub fn check_live_tickets(&self, hashes: &[Hash]) -> Vec<bool> {
        match self.tip_stake_node() {
            Some(sn) => hashes.iter().map(|h| sn.exists_live_ticket(h)).collect(),
            None => alloc::vec![false; hashes.len()],
        }
    }

    /// All currently live tickets from the best node's stake state
    /// (dcrd `BlockChain.LiveTickets`).
    pub fn live_tickets(&self) -> Vec<Hash> {
        self.tip_stake_node()
            .map(StakeNode::live_tickets)
            .unwrap_or_default()
    }

    /// The value of all the locked funds in the ticket pool, summing
    /// the amount of every live ticket's stake submission output (dcrd
    /// `BlockChain.TicketPoolValue`).  Returns `None` when a live
    /// ticket's utxo is unexpectedly missing, matching dcrd's error.
    ///
    /// dcrd fetches the entries one at a time through its cache
    /// (`stakeext.go:146-154`); the port fetches them as one batch,
    /// with the same per-entry cache semantics, so the cache misses of
    /// a cold call -- the whole live pool, tens of thousands of entries
    /// on mainnet -- share one read transaction instead of opening one
    /// apiece.
    pub fn ticket_pool_value(&self) -> Option<i64> {
        let outpoints: Vec<OutPoint> = self
            .live_tickets()
            .into_iter()
            .map(|hash| OutPoint {
                hash,
                index: 0,
                tree: dcroxide_wire::TX_TREE_STAKE,
            })
            .collect();
        let mut amt: i64 = 0;
        for utxo in self.fetch_utxo_entries(&outpoints) {
            amt = amt.wrapping_add(utxo?.amount());
        }
        Some(amt)
    }

    /// The next tickets eligible for voting, the number of tickets in
    /// the ticket pool, and the final state of the lottery PRNG for
    /// the given block, including side chain blocks (dcrd
    /// `BlockChain.LotteryDataForBlock`).  Returns empty data below
    /// stake enabled height and the unknown-block error when the
    /// block is not in the index.
    pub fn lottery_data_for_block(
        &mut self,
        hash: &Hash,
        params: &Params,
    ) -> Result<(Vec<Hash>, usize, [u8; 6]), RuleError> {
        let Some(node) = self.index.lookup_node(hash) else {
            return Err(rule_error(
                RuleErrorKind::UnknownBlock,
                format!("block {hash} is not known"),
            ));
        };
        if self.store.node(node).height < params.stake_enabled_height {
            return Ok((Vec::new(), 0, [0u8; 6]));
        }
        let stake_node = self
            .fetch_stake_node(node, params)
            .map_err(|e| rule_error(RuleErrorKind::UnknownBlock, e.description))?;
        Ok((
            stake_node.winners().to_vec(),
            stake_node.pool_size(),
            stake_node.final_state(),
        ))
    }

    /// The version 2 GCS filter for the given block hash along with a
    /// header commitment inclusion proof, regardless of whether the
    /// block is part of the main chain (dcrd
    /// `BlockChain.FilterByBlockHash`).  A missing filter surfaces as
    /// the no-filter error kind; the filter and commitment leaves are
    /// served from the recent window or the database, and a failed read
    /// or a row that does not decode is the database error dcrd
    /// returns (`headercmt.go:174-190`), never a missing filter or a
    /// proof over no leaves.
    pub fn filter_by_block_hash(&self, hash: &Hash) -> Result<(FilterV2, HeaderProof), RuleError> {
        // Avoid a lookup when there is no way the filter data for the
        // requested block is available.
        let Some(node) = self
            .index
            .lookup_node(hash)
            .filter(|&node| self.index.node_status(&self.store, node).have_data())
        else {
            return Err(rule_error(
                RuleErrorKind::NoFilter,
                format!("no filter available for block {hash}"),
            ));
        };
        let height = self.store.node(node).height as u32;

        let Some(filter) = self.gcs_filter(hash, height).map_err(db_read_rule_error)? else {
            return Err(rule_error(
                RuleErrorKind::NoFilter,
                format!("no filter available for block {hash}"),
            ));
        };
        let leaves = self
            .commitments_by_block_hash(hash, height)
            .map_err(db_read_rule_error)?;

        // Generate the header commitment inclusion proof for the
        // filter.
        let proof = dcroxide_standalone::generate_inclusion_proof(&leaves, HEADER_CMT_FILTER_INDEX);
        Ok((
            filter,
            HeaderProof {
                proof_index: HEADER_CMT_FILTER_INDEX,
                proof_hashes: proof,
            },
        ))
    }

    /// All committed filters between the start and end hashes
    /// (inclusive) prepared as a batched cfilters response (dcrd
    /// `BlockChain.LocateCFiltersV2`).  Both blocks must exist and the
    /// start must be an ancestor of the end; the batch is bounded by
    /// the wire maximum.
    pub fn locate_cfilters_v2(
        &self,
        start_hash: &Hash,
        end_hash: &Hash,
    ) -> Result<dcroxide_wire::MsgCFiltersV2, RuleError> {
        let start_node = self.index.lookup_node(start_hash).ok_or_else(|| {
            rule_error(
                RuleErrorKind::UnknownBlock,
                format!("block {start_hash} is not known"),
            )
        })?;
        let end_node = self.index.lookup_node(end_hash).ok_or_else(|| {
            rule_error(
                RuleErrorKind::UnknownBlock,
                format!("block {end_hash} is not known"),
            )
        })?;
        if !self.store.is_ancestor_of(start_node, end_node) {
            return Err(rule_error(
                RuleErrorKind::NotAnAncestor,
                format!("start block {start_hash} is not an ancestor of end block {end_hash}"),
            ));
        }

        #[allow(
            clippy::arithmetic_side_effects,
            reason = "both heights come from u32 header fields, so the difference plus one fits \
                      in i64"
        )]
        let nb = self.store.node(end_node).height - self.store.node(start_node).height + 1;
        if nb > dcroxide_wire::MAX_CFILTERS_V2_PER_BATCH as i64 {
            return Err(rule_error(
                RuleErrorKind::RequestTooLarge,
                format!(
                    "number of requested cfilters {nb} greater than max allowed {}",
                    dcroxide_wire::MAX_CFILTERS_V2_PER_BATCH
                ),
            ));
        }
        let nb = nb as usize;

        // Fetch the block hashes, with the heights that key their rows,
        // for the range by walking parents back from the end node.
        let mut blocks = alloc::vec![(Hash([0u8; 32]), 0u32); nb];
        let mut node = Some(end_node);
        for slot in blocks.iter_mut().rev() {
            let id = node.expect("the range is bounded by the ancestor check");
            *slot = (self.store.node(id).hash, self.store.node(id).height as u32);
            node = self.store.node(id).parent;
        }

        // Build the per-block filter responses with their inclusion
        // proofs.
        let mut cfilters = Vec::with_capacity(nb);
        for (hash, height) in &blocks {
            // The recent window or the database, so a pruned range is
            // still served (dcrd reads every filter from its cfilter
            // database).  dcrd serves the stored bytes without decoding
            // them (`dbFetchRawGCSFilter`), but returns a commitments
            // row that fails to read or decode as the error
            // (`headercmt.go:256-275`).
            let Some(filter) = self
                .raw_gcs_filter(hash, *height)
                .map_err(db_read_rule_error)?
            else {
                return Err(rule_error(
                    RuleErrorKind::NoFilter,
                    format!("no filter available for block {hash}"),
                ));
            };
            let leaves = self
                .commitments_by_block_hash(hash, *height)
                .map_err(db_read_rule_error)?;
            let proof =
                dcroxide_standalone::generate_inclusion_proof(&leaves, HEADER_CMT_FILTER_INDEX);
            cfilters.push(dcroxide_wire::MsgCFilterV2 {
                block_hash: *hash,
                data: filter,
                proof_index: HEADER_CMT_FILTER_INDEX,
                proof_hashes: proof,
            });
        }

        Ok(dcroxide_wire::MsgCFiltersV2 { cfilters })
    }

    /// Estimate the next stake difficulty by pretending the given
    /// number of tickets will be purchased in the remainder of the
    /// interval, or the maximum possible number when the flag is set
    /// (dcrd `EstimateNextStakeDifficulty`).  dcrd reports the unknown
    /// block through its context error and the excessive ticket counts
    /// through plain errors; both surface here as message strings.
    pub fn estimate_next_stake_difficulty(
        &self,
        hash: &Hash,
        new_tickets: i64,
        use_max_tickets: bool,
        params: &Params,
    ) -> Result<i64, String> {
        let node = self.lookup_validatable(hash).map_err(|e| e.description)?;
        let view = NodeBranchView {
            store: &self.store,
            tip: node,
        };
        let cur_node = crate::difficulty::ChainView::node(&view, self.store.node(node).height);
        crate::agendas::estimate_next_stake_difficulty(
            &view,
            cur_node.as_ref(),
            new_tickets,
            use_max_tickets,
            params,
        )
    }

    /// Cache decoded treasury votes for a connected block inside a bounded
    /// FIFO covering a full voting window so `tspend_vote_window` avoids
    /// re-reading evicted blocks from disk.
    fn remember_treasury_votes(&mut self, hash: Hash, block: &MsgBlock, params: &Params) {
        let keep = usize::try_from(
            params
                .treasury_vote_interval
                .saturating_mul(params.treasury_vote_interval_multiplier),
        )
        .unwrap_or(4096)
        .saturating_add(64);
        if keep == 0 {
            return;
        }
        let mut decoded: Vec<(Hash, u8)> = Vec::new();
        for stx in &block.stransactions {
            if let Ok(votes) = dcroxide_stake::check_ssgen_votes(stx) {
                for vote in votes {
                    decoded.push((vote.hash, vote.vote));
                }
            }
        }
        let entry = if decoded.is_empty() {
            Arc::clone(&self.empty_treasury_votes)
        } else {
            Arc::from(decoded.into_boxed_slice())
        };
        if self.treasury_votes_cache.insert(hash.0, entry).is_none() {
            self.treasury_votes_cache_order.push_back(hash.0);
            while self.treasury_votes_cache_order.len() > keep {
                if let Some(oldest) = self.treasury_votes_cache_order.pop_front() {
                    self.treasury_votes_cache.remove(&oldest);
                }
            }
        }
    }

    /// Summarize a block's `treasury_state` row into `(balance, net_value)`
    /// inside the bounded FIFO balance cache before IBD parent pruning drops
    /// the full `TreasuryState` vector from memory.
    fn remember_treasury_summary(&mut self, node: NodeId, params: &Params) {
        let keep = usize::from(params.coinbase_maturity).saturating_mul(2);
        if keep == 0 {
            return;
        }
        let hash = self.store.node(node).hash.0;
        let Some(ts) = self.treasury_state.get(&hash) else {
            return;
        };
        let mut net_value = 0i64;
        for v in &ts.values {
            net_value = net_value.wrapping_add(v.amount);
        }
        if self
            .treasury_balance_cache
            .insert(hash, (ts.balance, net_value))
            .is_none()
        {
            self.treasury_balance_cache_order.push_back(hash);
            while self.treasury_balance_cache_order.len() > keep {
                if let Some(oldest) = self.treasury_balance_cache_order.pop_front() {
                    self.treasury_balance_cache.remove(&oldest);
                }
            }
        }
    }

    /// Look up `(balance, net_value)` for a block node from the live
    /// `treasury_state` mirror, the IBD summary ring cache, or the database.
    fn treasury_balance_summary(&self, node: NodeId) -> Option<(i64, i64)> {
        let hash = self.store.node(node).hash.0;
        if let Some(ts) = self.treasury_state.get(&hash) {
            let mut net_value = 0i64;
            for v in &ts.values {
                net_value = net_value.wrapping_add(v.amount);
            }
            return Some((ts.balance, net_value));
        }
        if let Some(&summary) = self.treasury_balance_cache.get(&hash) {
            return Some(summary);
        }
        let Ok(Some(ts)) = self.treasury_state_row(node) else {
            return None;
        };
        let mut net_value = 0i64;
        for v in &ts.values {
            net_value = net_value.wrapping_add(v.amount);
        }
        Some((ts.balance, net_value))
    }

    /// The treasury balance as of the block after the given node:
    /// the node's stored balance plus the maturing values from the
    /// coinbase-maturity ancestor (dcrd `calculateTreasuryBalance`).
    pub fn calculate_treasury_balance(&self, prev_node: NodeId, params: &Params) -> i64 {
        let relative_maturity = i64::from(params.coinbase_maturity.wrapping_sub(1));
        let Some(want_node) = self.store.relative_ancestor(prev_node, relative_maturity) else {
            return 0;
        };
        // dcrd reads any error from either fetch as a zero balance, not
        // only the missing key.
        let Some((prev_balance, _)) = self.treasury_balance_summary(prev_node) else {
            return 0;
        };
        let Some((_, net_value)) = self.treasury_balance_summary(want_node) else {
            return 0;
        };
        prev_balance.wrapping_add(net_value)
    }

    /// The treasury state and spend rows a connected block produces
    /// (dcrd's method forms of `dbPutTreasuryBalance` and `dbPutTSpend`,
    /// up to the point where they write).
    ///
    /// Pure, so the rows can be written inside `connect_block`'s single
    /// transaction and the in-memory mirrors published only once that
    /// transaction commits.  Reading the existing spend list rather than
    /// inserting into it is what keeps the mirror from moving ahead of
    /// the write.
    ///
    /// One divergence follows from that read: a block carrying the same
    /// tspend hash twice yields `[H]` where the mutating form yielded
    /// `[H, H]`.  Consensus cannot produce such a block --
    /// `check_block_data_sanity` rejects duplicate transactions -- but
    /// [`Self::put_treasury_records`] is public and harnesses drive it
    /// directly.
    fn treasury_records_for_block(
        &self,
        node: NodeId,
        block: &MsgBlock,
        params: &Params,
    ) -> (
        Hash,
        crate::treasurydb::TreasuryState,
        Vec<(Hash, Vec<Hash>)>,
    ) {
        let parent = self.store.node(node).parent.expect("connected parent");
        let balance = self.calculate_treasury_balance(parent, params);
        let ts = crate::treasurydb::treasury_state_for_block(block, balance);
        let block_hash = self.store.node(node).hash;

        let mut tspend_updates: Vec<(Hash, Vec<Hash>)> = Vec::new();
        for stx in &block.stransactions {
            if !dcroxide_stake::is_tspend(stx) {
                continue;
            }
            let tx_hash = stx.tx_hash();
            let mut blocks = self
                .tspend_blocks
                .get(&tx_hash.0)
                .cloned()
                .unwrap_or_default();
            blocks.push(block_hash);
            tspend_updates.push((tx_hash, blocks));
        }

        (block_hash, ts, tspend_updates)
    }

    /// Publish the treasury rows to the in-memory mirrors consensus
    /// reads, after the transaction carrying them has committed.
    fn apply_treasury_records(
        &mut self,
        block_hash: Hash,
        ts: crate::treasurydb::TreasuryState,
        tspend_updates: &[(Hash, Vec<Hash>)],
    ) {
        self.treasury_state.insert(block_hash.0, ts);
        for (tx_hash, blocks) in tspend_updates {
            self.tspend_blocks.insert(tx_hash.0, blocks.clone());
        }
    }

    /// Write the treasury rows for a connected block inside the caller's
    /// transaction (dcrd `connectBlock`'s `dbPutTreasuryBalance` and
    /// `dbPutTSpend` calls, `chain.go:680-692`).
    fn db_write_treasury_records(
        tx: &dcroxide_database::Transaction,
        block_hash: &Hash,
        block_height: u32,
        ts: &crate::treasurydb::TreasuryState,
        tspend_updates: &[(Hash, Vec<Hash>)],
    ) -> Result<(), dcroxide_database::Error> {
        crate::treasurydb::db_put_treasury_balance(tx, block_hash, block_height, ts)
            .map_err(chain_db_to_db_error)?;
        for (tx_hash, blocks) in tspend_updates {
            crate::treasurydb::db_put_tspend(tx, tx_hash, blocks).map_err(chain_db_to_db_error)?;
        }
        Ok(())
    }

    /// Record the treasury state and spend rows for a connected block
    /// (dcrd's method forms of `dbPutTreasuryBalance` and
    /// `dbPutTSpend`), writing through to the database when
    /// persistent.
    ///
    /// `connect_block` does not call this: it folds the same rows into
    /// its own transaction so the best state and the treasury cannot
    /// land on opposite sides of a crash.  Kept for the harnesses that
    /// drive the treasury database directly.
    pub fn put_treasury_records(
        &mut self,
        node: NodeId,
        block: &MsgBlock,
        params: &Params,
    ) -> Result<(), RuleError> {
        let (block_hash, ts, tspend_updates) = self.treasury_records_for_block(node, block, params);
        let block_height = self.store.node(node).height as u32;

        if let Some(db) = &self.db {
            db.update(|tx| {
                Self::db_write_treasury_records(tx, &block_hash, block_height, &ts, &tspend_updates)
            })
            .map_err(|e| persist_rule_error(crate::chaindb::ChainDbError::Db(e)))?;
        }
        self.apply_treasury_records(block_hash, ts, &tspend_updates);
        Ok(())
    }

    /// The blocks a treasury spend was mined in (dcrd `FetchTSpend`).
    pub fn fetch_tspend(&self, tspend: &Hash) -> Vec<Hash> {
        self.tspend_blocks
            .get(&tspend.0)
            .cloned()
            .unwrap_or_default()
    }

    /// Verify the treasury spend has not been mined in a block on the
    /// chain of the previous node (dcrd `checkTSpendExists`).
    pub fn check_tspend_exists(&self, prev_node: NodeId, tspend: &Hash) -> Result<(), String> {
        let Some(blocks) = self.tspend_blocks.get(&tspend.0) else {
            return Ok(());
        };
        for block_hash in blocks {
            let Some(node) = self.index.lookup_node(block_hash) else {
                continue;
            };
            if !self.store.is_ancestor_of(node, prev_node) {
                continue;
            }
            return Err(format!(
                "treasury spend has already been mined on this chain {tspend}"
            ));
        }
        Ok(())
    }

    /// Capture a treasury spend's voting window up to the given node
    /// for a tally taken later, possibly with the chain lock released
    /// (the window checks and the node walk of dcrd `tSpendCountVotes`).
    /// The window and inside-window checks run here, before any block
    /// is read, in dcrd's order; see [`TSpendVoteWindow`] for why the
    /// tally itself needs nothing from the chain.
    pub fn tspend_vote_window(
        &self,
        prev_node: NodeId,
        tspend: &MsgTx,
        params: &Params,
    ) -> Result<TSpendVoteWindow, String> {
        let expiry = tspend.expiry;
        let (start, end) = dcroxide_standalone::calc_tspend_window(
            expiry,
            params.treasury_vote_interval,
            params.treasury_vote_interval_multiplier,
        )
        .map_err(|e| format!("{e}"))?;

        let tspend_hash = tspend.tx_hash();
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "a node height comes from a u32 header field, so + 1 fits in i64"
        )]
        let next_height = self.store.node(prev_node).height + 1;
        if !dcroxide_standalone::inside_tspend_window(
            next_height,
            expiry,
            params.treasury_vote_interval,
            params.treasury_vote_interval_multiplier,
        ) {
            return Err(format!(
                "treasury spend {tspend_hash} at height {next_height} with expiry {expiry} is \
                 outside of the valid window [{start}, {end}]"
            ));
        }

        // The window's blocks from the node back to the window start,
        // preferring cached decoded treasury votes, then the recent block
        // mirror, falling back to disk only on a cold cache.
        let mut blocks = Vec::new();
        let mut node = Some(prev_node);
        while let Some(id) = node {
            let n = self.store.node(id);
            if n.height < i64::from(start) {
                break;
            }
            let source = if let Some(votes) = self.treasury_votes_cache.get(&n.hash.0) {
                TSpendBlockSource::CachedVotes(Arc::clone(votes))
            } else if let Some(blk) = self.blocks.get(&n.hash.0) {
                TSpendBlockSource::Block(Arc::clone(blk))
            } else {
                TSpendBlockSource::Disk
            };
            blocks.push((n.height, n.hash, source));
            node = n.parent;
        }
        Ok(TSpendVoteWindow {
            start,
            end,
            next_height,
            tspend_hash,
            blocks,
            db: self.db.clone(),
        })
    }

    /// Tally the treasury votes for a treasury spend up to the given
    /// node (dcrd `tSpendCountVotes`).  Returns the window start and
    /// end alongside the yes and no counts.
    pub fn tspend_count_votes(
        &self,
        prev_node: NodeId,
        tspend: &MsgTx,
        params: &Params,
    ) -> Result<(u32, u32, u32, u32), String> {
        self.tspend_vote_window(prev_node, tspend, params)?
            .count_votes()
    }

    /// Verify the treasury spend has enough votes to be included in a
    /// block after the given node (dcrd `checkTSpendHasVotes`).
    pub fn check_tspend_has_votes(
        &self,
        prev_node: NodeId,
        tspend: &MsgTx,
        params: &Params,
    ) -> Result<(), String> {
        self.tspend_vote_window(prev_node, tspend, params)?
            .check_has_votes(params)
    }

    /// Sum the debits and credits over the given number of blocks
    /// ending at the node (dcrd `sumPastTreasuryChanges`).  Returns
    /// the spent and added totals along with the node before the
    /// window.
    ///
    /// Only a missing row ends the walk early, as dcrd's `errDbTreasury`
    /// check does; a row that does not decode, or a failed read, is
    /// returned as the error, which `tspend_checks` turns into
    /// `ErrInvalidExpenditure` as dcrd's `tspendChecks` does.  It is
    /// carried as `ErrUtxoBackendCorruption`, the kind the port gives
    /// the other local-corruption errors dcrd returns as plain errors
    /// (see `fetch_spend_journal`).
    fn sum_past_treasury_changes(
        &self,
        pre_tvi_node: NodeId,
        nb_blocks: u64,
    ) -> Result<(i64, i64, Option<NodeId>), RuleError> {
        let mut node = Some(pre_tvi_node);
        let mut spent = 0i64;
        let mut added = 0i64;
        let mut i = 0u64;
        // Lazily open a single read transaction shared across every database
        // lookup in this window rather than opening one `db.view` per block.
        let mut read_tx: Option<dcroxide_database::Transaction> = None;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "i < nb_blocks past the break, so i + 1 <= nb_blocks"
        )]
        while let Some(id) = node {
            if i >= nb_blocks {
                break;
            }
            let (hash, height) = (self.store.node(id).hash, self.store.node(id).height);
            let row = if let Some(ts) = self.treasury_state.get(&hash.0) {
                Some(alloc::borrow::Cow::Borrowed(ts))
            } else if let Some(db) = self.db.as_ref() {
                if read_tx.is_none() {
                    read_tx = Some(db.begin(false).map_err(|e| {
                        rule_error(RuleErrorKind::UtxoBackendCorruption, format!("{e}"))
                    })?);
                }
                let tx = read_tx.as_ref().expect("opened above");
                crate::treasurydb::db_fetch_treasury_balance(tx, &hash, height as u32)
                    .map_err(|e| rule_error(RuleErrorKind::UtxoBackendCorruption, format!("{e}")))?
                    .map(alloc::borrow::Cow::Owned)
            } else {
                None
            };
            let Some(ts) = row else {
                // The record doesn't exist: the end of when treasury
                // records are available.
                node = None;
                break;
            };
            for v in &ts.values {
                if v.typ.is_debit() {
                    spent = spent.wrapping_add(v.amount.wrapping_neg());
                } else {
                    added = added.wrapping_add(v.amount);
                }
            }
            node = self.store.node(id).parent;
            i += 1;
        }
        if let Some(tx) = read_tx {
            let _ = tx.rollback();
        }
        Ok((spent, added, node))
    }

    /// The maximum treasury expenditure per the original DCP0006
    /// policy (dcrd `maxTreasuryExpenditureDCP0006`).
    fn max_treasury_expenditure_dcp0006(
        &self,
        pre_tvi_node: NodeId,
        params: &Params,
    ) -> Result<i64, RuleError> {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "network constants: at most 288 * 12 * 2 = 6912 on the built-in networks"
        )]
        let policy_window = params.treasury_vote_interval
            * params.treasury_vote_interval_multiplier
            * params.treasury_expenditure_window;

        let (spent_recent_window, _, mut node) =
            self.sum_past_treasury_changes(pre_tvi_node, policy_window)?;

        let mut spent_prior_windows = 0i64;
        let mut nb_non_empty_windows = 0i64;
        let mut i = 0u64;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "i < treasury_expenditure_policy in the body and nb_non_empty_windows <= i, \
                      so both stay below that small network constant"
        )]
        while i < params.treasury_expenditure_policy {
            let Some(id) = node else {
                break;
            };
            let (spent, _, next) = self.sum_past_treasury_changes(id, policy_window)?;
            if spent > 0 {
                spent_prior_windows = spent_prior_windows.wrapping_add(spent);
                nb_non_empty_windows += 1;
            }
            node = next;
            i += 1;
        }

        #[allow(
            clippy::arithmetic_side_effects,
            reason = "nb_non_empty_windows > 0 in this branch, so the divisor is neither zero \
                      nor -1"
        )]
        let avg_spent_prior_windows = if nb_non_empty_windows > 0 {
            spent_prior_windows / nb_non_empty_windows
        } else {
            params.treasury_expenditure_bootstrap as i64
        };
        let avg_plus_allowance = avg_spent_prior_windows.wrapping_add(avg_spent_prior_windows / 2);
        if avg_plus_allowance > spent_recent_window {
            Ok(avg_plus_allowance.wrapping_sub(spent_recent_window))
        } else {
            Ok(0)
        }
    }

    /// The maximum treasury expenditure per the DCP0007 reverted
    /// policy (dcrd `maxTreasuryExpenditureDCP0007`).
    fn max_treasury_expenditure_dcp0007(
        &self,
        pre_tvi_node: NodeId,
        params: &Params,
    ) -> Result<i64, RuleError> {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "network constants: at most 288 * 12 * 2 = 6912 on the built-in networks"
        )]
        let policy_window = params.treasury_vote_interval
            * params.treasury_vote_interval_multiplier
            * params.treasury_expenditure_window;
        let (spent_recent, added_recent, _) =
            self.sum_past_treasury_changes(pre_tvi_node, policy_window)?;
        let added_plus_allowance = added_recent.wrapping_add(added_recent / 2);
        if added_plus_allowance > spent_recent {
            Ok(added_plus_allowance.wrapping_sub(spent_recent))
        } else {
            Ok(0)
        }
    }

    /// The maximum treasury expenditure per the DCP0013 policy (dcrd
    /// `maxTreasuryExpenditureDCP0013`).
    fn max_treasury_expenditure_dcp0013(
        &self,
        pre_tvi_node: NodeId,
        params: &Params,
    ) -> Result<i64, RuleError> {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "network constants: at most 288 * 12 * 2 = 6912 on the built-in networks"
        )]
        let policy_window = params.treasury_vote_interval
            * params.treasury_vote_interval_multiplier
            * params.treasury_expenditure_window;
        let (spent_recent, _, _) = self.sum_past_treasury_changes(pre_tvi_node, policy_window)?;
        let treasury_balance = self.calculate_treasury_balance(pre_tvi_node, params);

        let mut max_spendable = treasury_balance.wrapping_add(spent_recent).wrapping_mul(4) / 100;
        if max_spendable < self.treasury_spend_limit_floor {
            max_spendable = self.treasury_spend_limit_floor;
        }
        let mut allowed_to_spend = 0i64;
        if max_spendable > spent_recent {
            allowed_to_spend = max_spendable.wrapping_sub(spent_recent);
        }
        if allowed_to_spend > treasury_balance {
            allowed_to_spend = treasury_balance;
        }
        Ok(allowed_to_spend)
    }

    /// The maximum treasury expenditure at the block after the node,
    /// selected by the active policy agenda (dcrd
    /// `maxTreasuryExpenditure`).
    pub fn max_treasury_expenditure(
        &self,
        pre_tvi_node: NodeId,
        params: &Params,
    ) -> Result<i64, RuleError> {
        let prev_height = Some(self.store.node(pre_tvi_node).height);
        let view = NodeBranchView {
            store: &self.store,
            tip: pre_tvi_node,
        };
        let dcp0013_active =
            crate::agendas::is_max_treasury_spend_agenda_active(&view, prev_height, params)?;
        if dcp0013_active {
            return self.max_treasury_expenditure_dcp0013(pre_tvi_node, params);
        }
        let revert_active =
            crate::agendas::is_revert_treasury_policy_active(&view, prev_height, params)?;
        if revert_active {
            return self.max_treasury_expenditure_dcp0007(pre_tvi_node, params);
        }
        self.max_treasury_expenditure_dcp0006(pre_tvi_node, params)
    }

    /// Verify the total treasury spend amount is within the allowed
    /// expenditure for a block extending the node (dcrd
    /// `checkTSpendsExpenditure`).
    pub fn check_tspends_expenditure(
        &self,
        pre_tvi_node: NodeId,
        total_tspend_amount: i64,
        params: &Params,
    ) -> Result<(), String> {
        if total_tspend_amount == 0 {
            return Ok(());
        }
        if total_tspend_amount < 0 {
            return Err(format!(
                "invalid precondition: totalTSpendAmount must not be negative (got \
                 {total_tspend_amount})"
            ));
        }
        let treasury_balance = self.calculate_treasury_balance(pre_tvi_node, params);
        if treasury_balance.wrapping_sub(total_tspend_amount) < 0 {
            return Err(format!(
                "treasury balance may not become negative: balance {treasury_balance} spend \
                 {total_tspend_amount}"
            ));
        }
        let allowed_to_spend = self
            .max_treasury_expenditure(pre_tvi_node, params)
            .map_err(|e| format!("{e}"))?;
        if total_tspend_amount > allowed_to_spend {
            return Err(format!(
                "treasury spend greater than allowed {total_tspend_amount} > {allowed_to_spend}"
            ));
        }
        Ok(())
    }

    /// The complete treasury spend checks for a block on a treasury
    /// vote interval, incl. the duplicate-mine, vote tally, and
    /// expenditure rules the stateless subset defers (dcrd
    /// `tspendChecks`).
    pub fn tspend_checks(
        &self,
        prev_node: NodeId,
        block: &MsgBlock,
        params: &Params,
    ) -> Result<(), RuleError> {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "a node height comes from a u32 header field, so + 1 fits in i64"
        )]
        let block_height = self.store.node(prev_node).height + 1;
        let tvi = params.treasury_vote_interval;
        if !dcroxide_standalone::is_treasury_vote_interval(block_height as u64, tvi) {
            return Ok(());
        }

        let mut total_tspend_amount = 0i64;
        for stx in &block.stransactions {
            if !dcroxide_stake::is_tspend(stx) {
                continue;
            }

            // The expiry window.
            let exp = stx.expiry;
            if !dcroxide_standalone::inside_tspend_window(
                block_height,
                exp,
                tvi,
                params.treasury_vote_interval_multiplier,
            ) {
                return Err(rule_error(
                    RuleErrorKind::InvalidTSpendWindow,
                    format!(
                        "block at height {block_height} contains treasury spend transaction \
                         {} with expiry {exp} that is outside of the valid window",
                        stx.tx_hash()
                    ),
                ));
            }

            // A valid treasury spend always stores the entire amount
            // the treasury is spending in the first input.  It has
            // already been verified to match the commitment value by
            // checkTreasurySpendInputs during the stake tree connect
            // (dcrd 2.2 moved the value-in check there), so here it
            // only accumulates the total while checking for overflow.
            let value_in = stx.tx_in[0].value_in;
            let (sum, ok) =
                crate::checkedmath::AddSigned::add_signed(total_tspend_amount, value_in);
            total_tspend_amount = sum;
            if !ok {
                return Err(rule_error(
                    RuleErrorKind::BadTxOutValue,
                    "total value of all treasury spends overflows accumulator",
                ));
            }

            // The duplicate-mine check.
            if let Err(err) = self.check_tspend_exists(prev_node, &stx.tx_hash()) {
                return Err(rule_error(
                    RuleErrorKind::TSpendExists,
                    format!(
                        "block contains a TSpend transaction ({}) that has been mined in \
                         another block: {err}",
                        stx.tx_hash()
                    ),
                ));
            }

            // The vote tally.
            if let Err(err) = self.check_tspend_has_votes(prev_node, stx, params) {
                return Err(rule_error(
                    RuleErrorKind::NotEnoughTSpendVotes,
                    format!(
                        "block contains a TSpend transaction ({}) that does not have enough \
                         votes: {err}",
                        stx.tx_hash()
                    ),
                ));
            }
        }

        // The aggregate expenditure bound.
        if total_tspend_amount > 0
            && let Err(err) = self.check_tspends_expenditure(prev_node, total_tspend_amount, params)
        {
            return Err(rule_error(
                RuleErrorKind::InvalidExpenditure,
                format!("block contains a TSpend that has an invalid expenditure: {err}"),
            ));
        }
        Ok(())
    }

    /// Whether the node's timestamp is more than 24 hours old
    /// relative to the adjusted time (dcrd `isOldTimestamp`).
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "adjusted_time_unix is the local clock plus the median peer offset (dcrd's \
                  AdjustedTime), nowhere near i64::MIN + 86400"
    )]
    fn is_old_timestamp(&self, node: NodeId, adjusted_time_unix: i64) -> bool {
        const DAY_SECS: i64 = 24 * 60 * 60;
        self.store.node(node).timestamp < adjusted_time_unix - DAY_SECS
    }

    /// Potentially update whether the chain believes it is current,
    /// latching once it becomes so (dcrd `maybeUpdateIsCurrent`).
    pub fn maybe_update_is_current(&mut self, cur_best: NodeId, adjusted_time_unix: i64) {
        if !self.is_current_latch {
            // Not current with less cumulative work than the minimum
            // known work for the network.
            if let Some(min_work) = &self.min_known_work
                && self.store.node(cur_best).work_sum < *min_work
            {
                return;
            }

            // Not current when not synced to the best header.
            let Some(best_header) = self.index.best_header() else {
                return;
            };
            let synced = self.store.node(cur_best).height == self.store.node(best_header).height
                || self.store.is_ancestor_of(best_header, cur_best);
            if !synced {
                return;
            }
        }

        self.is_current_latch = !self.is_old_timestamp(cur_best, adjusted_time_unix);
    }

    /// Whether the chain believes it is current (dcrd `isCurrent`).
    pub fn is_current(&self, cur_best: NodeId, adjusted_time_unix: i64) -> bool {
        self.is_current_latch && !self.is_old_timestamp(cur_best, adjusted_time_unix)
    }

    /// Whether the chain believes it is current, resolved at the best
    /// chain tip (dcrd's exported `IsCurrent`; the adjusted time is
    /// injected rather than read from a time source).
    pub fn is_current_at(&self, adjusted_time_unix: i64) -> bool {
        let tip = self.best_chain.tip().expect("best chain tip");
        self.is_current(tip, adjusted_time_unix)
    }

    /// Potentially update whether the chain believes it is current,
    /// resolved at the best chain tip (dcrd's exported
    /// `MaybeUpdateIsCurrent`).
    pub fn maybe_update_is_current_at(&mut self, adjusted_time_unix: i64) {
        let tip = self.best_chain.tip().expect("best chain tip");
        self.maybe_update_is_current(tip, adjusted_time_unix);
    }

    /// The hash and height of the current best known header, which may
    /// be ahead of the best block during a sync (dcrd `BestHeader`).
    pub fn best_header(&self) -> (Hash, i64) {
        let id = self
            .index
            .best_header()
            .expect("the genesis header always exists");
        let node = self.store.node(id);
        (node.hash, node.height)
    }

    /// Whether the header is known to the chain (dcrd `HaveHeader`).
    pub fn have_header(&self, hash: &Hash) -> bool {
        self.index.lookup_node(hash).is_some()
    }

    /// Whether the block data is available (dcrd `HaveBlock`).
    pub fn have_block(&self, hash: &Hash) -> bool {
        self.index.have_block(&self.store, hash)
    }
}

/// The text [`persist_rule_error`] gives a database corruption, up to
/// the error's kind: it renders the `ChainDbError` with `{:?}`, so a
/// `dcroxide_database::Error` shows its kind first.
const PERSISTED_DB_ERROR_PREFIX: &str = "chain database failure: Db(Error { kind: ";

/// Convert a persistence failure into a rule error so it flows
/// through the existing error paths.  dcrd returns these as plain
/// errors, unchanged out of its database updates (`chain.go:676-679`,
/// `:866-869`), and Go's `%v` renders a `database.Error` as its bare
/// description (`database/error.go:150-152`), so the description here
/// is the error's own text, the text dcrd's `submitblock` reply and
/// sync manager log carry.
///
/// A database `ErrCorruption` is the exception.  The rule error keeps
/// its kind only in the text, which [`is_persisted_db_corruption`]
/// reads back for dcrd's corruption-only `Critical failure` line, so
/// that one error renders as `chain database failure: ` over the
/// `ChainDbError`'s debug form.  Public so tests can check
/// [`is_persisted_db_corruption`] against the text this produces.
pub fn persist_rule_error(err: crate::chaindb::ChainDbError) -> RuleError {
    // A rule error carried through a database path is returned as is.
    if let crate::chaindb::ChainDbError::Rule(rule_err) = err {
        return rule_err;
    }
    let description = match &err {
        crate::chaindb::ChainDbError::Db(e)
            if e.kind == dcroxide_database::ErrorKind::Corruption =>
        {
            format!("chain database failure: {err:?}")
        }
        _ => format!("{err}"),
    };
    RuleError {
        kind: RuleErrorKind::UnknownBlock,
        description,
    }
}

/// Convert a failed chain database read -- a block body, filter or
/// header commitments row that cannot be read or does not decode, or a
/// read transaction that cannot be opened -- into the error the
/// rule-error paths return.  dcrd returns these as plain database
/// errors, never rule violations, so they travel with the database
/// error's own text under a kind `is_rule_violation` excludes.
///
/// The kind keeps the split dcrd's sync manager makes with its
/// `Critical failure` line, which it prints only for
/// `database.ErrCorruption` and `ErrUtxoBackendCorruption`
/// (`internal/netsync/manager.go:1266-1270`).  A read that fails as
/// corruption -- the database's own `ErrCorruption` (a block whose
/// checksum does not match), or a stored row that does not decode,
/// which dcrd also returns as `ErrCorruption` (`chainio.go:858-859`,
/// `:950-961`) -- is `ErrUtxoBackendCorruption`, the kind the port
/// gives the other local corruption (see `fetch_spend_journal`).  Any
/// other database failure (an I/O error, a missing block, a closed or
/// failed store) is `ErrUtxoBackend`, which, like dcrd's plain
/// database error, matches neither.  Public so the daemon's tests can
/// check that split against what this produces.
pub fn db_read_rule_error(err: crate::chaindb::ChainDbError) -> RuleError {
    // A rule error carried through a database path is returned as is.
    if let crate::chaindb::ChainDbError::Rule(rule_err) = err {
        return rule_err;
    }
    let kind = match &err {
        crate::chaindb::ChainDbError::Db(e)
            if e.kind != dcroxide_database::ErrorKind::Corruption =>
        {
            RuleErrorKind::UtxoBackend
        }
        crate::chaindb::ChainDbError::Interrupted => RuleErrorKind::UtxoBackend,
        _ => RuleErrorKind::UtxoBackendCorruption,
    };
    rule_error(kind, format!("{err}"))
}

/// The hashes of a block's ticket purchases in block order: the tickets
/// that mature `ticket_maturity` blocks later (the list dcrd
/// `maybeFetchNewTickets` builds from the ancestor's block).
fn ticket_purchase_hashes(block: &MsgBlock) -> Vec<dcroxide_chainhash::Hash> {
    block
        .stransactions
        .iter()
        .filter(|stx| dcroxide_stake::is_sstx(stx))
        .map(|stx| stx.tx_hash())
        .collect()
}

/// Read a stored block from the database (the database half of dcrd
/// `fetchBlockByNode`, `dbFetchBlockByNode` inside a `View`), for
/// [`Chain::db_fetch_stored_block`] and for a [`TSpendVoteWindow`]
/// tallied after the chain lock is released.  With no database the
/// block is reported with the database's "does not exist" text.
fn fetch_stored_block(
    db: Option<&dcroxide_database::Database>,
    hash: &Hash,
    height: u32,
) -> Result<MsgBlock, crate::chaindb::ChainDbError> {
    let Some(db) = db else {
        return Err(crate::chaindb::ChainDbError::Db(dcroxide_database::Error {
            kind: dcroxide_database::ErrorKind::BlockNotFound,
            description: format!("block {hash} does not exist"),
        }));
    };
    let mut raw = Vec::new();
    db.view(|tx| {
        raw = tx.fetch_block(hash, height)?;
        Ok(())
    })?;
    let (block, _) = dcroxide_wire::MsgBlock::from_bytes(&raw)
        .map_err(|e| crate::chaindb::ChainDbError::Corrupt(format!("{e}")))?;
    Ok(block)
}

enum TSpendBlockSource {
    CachedVotes(Arc<[(Hash, u8)]>),
    Block(Arc<MsgBlock>),
    Disk,
}

/// A treasury spend's voting window captured from the chain by
/// [`Chain::tspend_vote_window`]: the window bounds, the window's
/// blocks from the tallying node back to the window start with the
/// recent window's copy of each body it holds, and the database the
/// rest are read from.
///
/// dcrd's exported `TSpendCountVotes` and `CheckTSpendHasVotes` take no
/// `chainLock` (`treasury.go:1097-1109`, `:1162-1168`):
/// `tSpendCountVotes` reads each body through `fetchBlockByNode` under
/// a database `View` only.  The daemon's RPC and mining seams therefore
/// capture this under the chain mutex and read and tally the blocks
/// after releasing it, as `fetch_utxo_stats` does for its backend walk,
/// so a block waiting to connect does not wait for up to TVI x
/// multiplier block reads per treasury spend.  Nothing the tally reads
/// can change under it: block bodies are never rewritten or deleted,
/// and `fetchBlockByNode` does not populate dcrd's recent block cache,
/// so a read after the lock is released returns what one under it
/// would.  The connect path (`tspend_checks`) tallies under the lock,
/// where dcrd also holds `chainLock`.
pub struct TSpendVoteWindow {
    start: u32,
    end: u32,
    /// The height of the block the tally is for, one past the
    /// tallying node.
    next_height: i64,
    tspend_hash: Hash,
    /// Height, hash and vote source, newest first.
    blocks: Vec<(i64, Hash, TSpendBlockSource)>,
    db: Option<dcroxide_database::Database>,
}

impl TSpendVoteWindow {
    /// Tally the yes and no votes for the treasury spend over the
    /// window (the tally loop of dcrd `tSpendCountVotes`).  Returns the
    /// window start and end alongside the yes and no counts.
    pub fn count_votes(&self) -> Result<(u32, u32, u32, u32), String> {
        let tspend_hash = self.tspend_hash;

        // Tally the total number of yes and no votes in the voting
        // window.  dcrd 2.2 guards the tallies against overflow even
        // though the voting window and per-block vote limits make it
        // unreachable in practice.
        let mut total_yes = 0u32;
        let mut total_no = 0u32;
        let mut read_tx: Option<dcroxide_database::Transaction> = None;
        let tally_vote = |vote_bits: u8,
                          height: i64,
                          total_yes: &mut u32,
                          total_no: &mut u32|
         -> Result<(), String> {
            match vote_bits {
                dcroxide_stake::TREASURY_VOTE_YES => {
                    let (sum, ok) = crate::checkedmath::AddUnsigned::add_unsigned(*total_yes, 1);
                    *total_yes = sum;
                    if !ok {
                        return Err(format!(
                            "yes vote for treasury spend {tspend_hash} at height \
                             {height} causes yes count to overflow"
                        ));
                    }
                }
                dcroxide_stake::TREASURY_VOTE_NO => {
                    let (sum, ok) = crate::checkedmath::AddUnsigned::add_unsigned(*total_no, 1);
                    *total_no = sum;
                    if !ok {
                        return Err(format!(
                            "no vote for treasury spend {tspend_hash} at height \
                             {height} causes no count to overflow"
                        ));
                    }
                }
                _ => {}
            }
            Ok(())
        };

        for (height, hash, source) in &self.blocks {
            match source {
                TSpendBlockSource::CachedVotes(votes) => {
                    for &(vote_hash, vote_bits) in votes.iter() {
                        if vote_hash == tspend_hash {
                            tally_vote(vote_bits, *height, &mut total_yes, &mut total_no)?;
                        }
                    }
                    continue;
                }
                TSpendBlockSource::Block(block) => {
                    for stx in &block.stransactions {
                        let Ok(votes) = dcroxide_stake::check_ssgen_votes(stx) else {
                            continue;
                        };
                        for vote in &votes {
                            if vote.hash == tspend_hash {
                                tally_vote(vote.vote, *height, &mut total_yes, &mut total_no)?;
                            }
                        }
                    }
                    continue;
                }
                TSpendBlockSource::Disk => {}
            }
            // dcrd returns `fetchBlockByNode`'s error here ("Should not
            // happen", `treasury.go:1033-1037`), and the RPC seam can
            // hand over any indexed header, including one whose body
            // was never stored, so a missing body must not panic.
            let fetched = if let Some(db) = self.db.as_ref() {
                if read_tx.is_none() {
                    read_tx = Some(db.begin(false).map_err(|e| format!("{e}"))?);
                }
                let tx = read_tx.as_ref().expect("opened above");
                let raw = tx
                    .fetch_block(hash, *height as u32)
                    .map_err(|e| format!("{e}"))?;
                dcroxide_wire::MsgBlock::from_bytes(&raw)
                    .map_err(|e| format!("{e}"))?
                    .0
            } else {
                fetch_stored_block(None, hash, *height as u32).map_err(|e| format!("{e}"))?
            };
            for stx in &fetched.stransactions {
                let Ok(votes) = dcroxide_stake::check_ssgen_votes(stx) else {
                    // Not a stake vote.
                    continue;
                };
                for vote in &votes {
                    if vote.hash == tspend_hash {
                        tally_vote(vote.vote, *height, &mut total_yes, &mut total_no)?;
                    }
                }
            }
        }
        if let Some(tx) = read_tx {
            let _ = tx.rollback();
        }
        Ok((self.start, self.end, total_yes, total_no))
    }

    /// Verify the treasury spend has enough votes to be included in the
    /// block after the tallying node (dcrd `checkTSpendHasVotes`).
    pub fn check_has_votes(&self, params: &Params) -> Result<(), String> {
        let (start, end, yes, no) = self.count_votes()?;

        // Passing criteria are the quorum and required percentages.
        // dcrd computes maxVotes in wrapping u32 before widening.
        let max_votes =
            u64::from(u32::from(params.tickets_per_block).wrapping_mul(end.wrapping_sub(start)));
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "max_votes <= u32::MAX and the quorum multiplier is 1 on every built-in \
                      network, so the product fits in u64; the divisor is the nonzero network \
                      constant 5"
        )]
        let quorum = max_votes * params.treasury_vote_quorum_multiplier
            / params.treasury_vote_quorum_divisor;
        // Go adds the u32 tallies before widening; mirror the wrapping
        // semantics exactly.
        let num_votes_cast = u64::from(yes.wrapping_add(no));
        if num_votes_cast < quorum {
            return Err(format!(
                "quorum not met: yes {yes} no {no}  quorum {quorum} max {max_votes}"
            ));
        }

        // Treat the maximum remaining votes as possible no votes,
        // enabling early passage only when yes cannot drop below the
        // threshold.
        let cur_block_height = self.next_height as u32;
        let remaining_blocks = end.wrapping_sub(cur_block_height);
        let max_remaining_votes =
            u64::from(remaining_blocks.wrapping_mul(u32::from(params.tickets_per_block)));
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "both addends are at most u32::MAX, so the sum is below 2^33 and its product \
                      with the required multiplier (3 on every built-in network) fits in u64; \
                      the divisor is the nonzero network constant 5"
        )]
        let required_votes = (num_votes_cast + max_remaining_votes)
            * params.treasury_vote_required_multiplier
            / params.treasury_vote_required_divisor;
        if u64::from(yes) < required_votes {
            return Err(format!(
                "not enough yes votes: yes {yes} no {no} quorum {quorum} max {max_votes} \
                 required {required_votes} maxRemainingVotes {max_remaining_votes}"
            ));
        }
        Ok(())
    }
}

/// Whether the rule error is a database corruption that
/// [`persist_rule_error`] carried: a `dcroxide_database::Error` of kind
/// `Corruption` (dcrd `database.ErrCorruption`), whose kind the rule
/// error keeps only in its rendered text.  The daemon's sync adapter
/// reads it for dcrd's corruption-only `Critical failure` line
/// (netsync `manager.go:1266-1270`, `:1647-1649`).
pub fn is_persisted_db_corruption(err: &RuleError) -> bool {
    err.kind == RuleErrorKind::UnknownBlock
        && err
            .description
            .strip_prefix(PERSISTED_DB_ERROR_PREFIX)
            .is_some_and(|rest| rest.starts_with("Corruption,"))
}

/// Wrap a message as a driver-specific database error for use inside
/// database transaction closures.
fn db_driver_error(description: String) -> dcroxide_database::Error {
    dcroxide_database::Error {
        kind: dcroxide_database::ErrorKind::DriverSpecific,
        description,
    }
}

/// Convert a ticket database error into a database error for use
/// inside database transaction closures.  dcrd returns the error of
/// its `stake` database entry points unchanged (`chainio.go:1360-1363`
/// and `:1721-1725`, `chain.go:676-679` and `:866-869`), so a database
/// error keeps its kind here (a `database.ErrCorruption` read from the
/// ticket rows is still one), and a ticket database `DBError` or a
/// stake `RuleError` carries its bare description, which is all Go's
/// `Error()` renders for either (`stake/internal/ticketdb/error.go:64-66`,
/// `stake/error.go:323-325`).
fn stake_db_to_db_error(err: dcroxide_stake::stakedb::StakeDbError) -> dcroxide_database::Error {
    match err {
        dcroxide_stake::stakedb::StakeDbError::Db(e) => e,
        dcroxide_stake::stakedb::StakeDbError::Ticket(e) => db_driver_error(e.description),
        dcroxide_stake::stakedb::StakeDbError::Rule(e) => db_driver_error(e.description),
    }
}

/// Convert a chain database error into a database error for use
/// inside database transaction closures.  A database error passes
/// through unchanged, and any other failure carries its own text, as
/// [`persist_rule_error`] renders it, rather than a debug dump of the
/// port's error type.
fn chain_db_to_db_error(err: crate::chaindb::ChainDbError) -> dcroxide_database::Error {
    match err {
        crate::chaindb::ChainDbError::Db(err) => err,
        other => db_driver_error(format!("{other}")),
    }
}

/// O(log N) streaming Decred merkle root builder matching
/// `dcroxide_standalone::calc_merkle_root_in_place` identically while using
/// fixed stack memory (~2 KiB) instead of collecting every leaf hash.
struct StreamingMerkle {
    frontier: [Option<Hash>; 64],
    leaf_count: u64,
}

impl StreamingMerkle {
    fn new() -> Self {
        Self {
            frontier: [None; 64],
            leaf_count: 0,
        }
    }

    #[inline]
    fn hash_pair(left: &Hash, right: &Hash) -> Hash {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&left.0);
        buf[32..].copy_from_slice(&right.0);
        dcroxide_chainhash::hash_64(&buf)
    }

    #[inline]
    fn concat_pair(left: &Hash, right: &Hash) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&left.0);
        buf[32..].copy_from_slice(&right.0);
        buf
    }

    #[inline]
    fn push_at_level(&mut self, mut level: usize, mut cur: Hash) {
        while let Some(left) = self.frontier[level].take() {
            cur = Self::hash_pair(&left, &cur);
            level = level.wrapping_add(1);
        }
        self.frontier[level] = Some(cur);
    }

    #[inline]
    fn push_leaf(&mut self, h: Hash) {
        self.push_at_level(0, h);
        self.leaf_count = self.leaf_count.wrapping_add(1);
    }

    #[inline]
    fn push_leaf_batch8(&mut self, leaves: &[Hash; 8]) {
        if (self.leaf_count & 7) == 0 {
            let pairs = [
                Self::concat_pair(&leaves[0], &leaves[1]),
                Self::concat_pair(&leaves[2], &leaves[3]),
                Self::concat_pair(&leaves[4], &leaves[5]),
                Self::concat_pair(&leaves[6], &leaves[7]),
            ];
            let p = dcroxide_chainhash::hash_pairs64_x4(&pairs);
            let q0 = Self::hash_pair(&p[0], &p[1]);
            let q1 = Self::hash_pair(&p[2], &p[3]);
            let subroot = Self::hash_pair(&q0, &q1);
            self.push_at_level(3, subroot);
            self.leaf_count = self.leaf_count.wrapping_add(8);
        } else {
            for &h in leaves {
                self.push_leaf(h);
            }
        }
    }

    fn finish(mut self) -> Hash {
        if self.leaf_count == 0 {
            return Hash::ZERO;
        }
        let mut top = 63usize;
        while top > 0 && self.frontier[top].is_none() {
            top = top.wrapping_sub(1);
        }
        let mut level = 0usize;
        while self.frontier[level].is_none() {
            level = level.wrapping_add(1);
        }
        let mut cur = self.frontier[level]
            .take()
            .expect("populated frontier slot");
        while level < top {
            cur = Self::hash_pair(&cur, &cur);
            level = level.wrapping_add(1);
            while let Some(left) = self.frontier[level].take() {
                cur = Self::hash_pair(&left, &cur);
                level = level.wrapping_add(1);
            }
        }
        cur
    }
}

/// The backend writes a UTXO cache flush makes, borrowed straight out
/// of the cache (the write half of dcrd `UtxoCache.flush`): nothing
/// for unmodified entries or absent markers, a delete for spent ones,
/// and the entry itself otherwise, whose serialization ignores the
/// cache state bits.
fn utxo_flush_rows(cache: &UtxoCacheMap) -> impl Iterator<Item = (OutPoint, Option<&UtxoEntry>)> {
    #[cfg(feature = "std")]
    {
        let mut rows: Vec<(UtxoKey, Option<&UtxoEntry>)> = cache
            .iter_dirty_shards()
            .filter_map(|(key, entry)| {
                let entry = entry.as_ref()?;
                if !entry.is_modified() {
                    return None;
                }
                Some((*key, (!entry.is_spent()).then_some(entry)))
            })
            .collect();
        rows.sort_unstable_by_key(|(a, _)| *a);
        rows.into_iter().map(|(key, entry)| {
            let (hash, index, tree) = key.0;
            let outpoint = OutPoint {
                hash: Hash(hash),
                index,
                tree,
            };
            (outpoint, entry)
        })
    }
    #[cfg(not(feature = "std"))]
    {
        cache.iter_dirty_shards().filter_map(|(key, entry)| {
            let entry = entry.as_ref()?;
            if !entry.is_modified() {
                return None;
            }
            let (hash, index, tree) = key.0;
            let outpoint = OutPoint {
                hash: Hash(hash),
                index,
                tree,
            };
            Some((outpoint, (!entry.is_spent()).then_some(entry)))
        })
    }
}

/// Convert a stake rule error from the ticket state machine into a
/// chain rule error like dcrd's error pass-through.
///
/// `ErrDatabaseCorrupt` is what the stake-node paths carry a database
/// failure as (a ticket row or block body that cannot be read), which
/// dcrd returns as a plain database error, never a rule violation.  It
/// passes through with its own text as `ErrUtxoBackendCorruption`, the
/// kind the port gives the other local-corruption errors (see
/// `fetch_spend_journal`), so `is_rule_violation` does not blame a peer
/// for it.
fn stake_rule_error(err: dcroxide_stake::RuleError) -> RuleError {
    if err.kind == dcroxide_stake::ErrorKind::DatabaseCorrupt {
        return rule_error(RuleErrorKind::UtxoBackendCorruption, err.description);
    }
    RuleError {
        kind: RuleErrorKind::TicketUnavailable,
        description: format!("stake node error: {err:?}"),
    }
}

/// dcrd's `errInterruptRequested` ("interrupt requested",
/// `upgrade.go:34-36`) as the error the reorganization paths return.
///
/// dcrd's is a plain error, not a `RuleError`; the port's one error
/// type needs a kind, and `ErrUtxoBackend` is one that
/// [`RuleErrorKind::is_rule_violation`] leaves out and that no caller
/// singles out, so the error takes dcrd's non-rule-error branches (the
/// sync manager's "Failed to process block" line, the RPC server's
/// internal error) with dcrd's text.
fn interrupt_rule_error() -> RuleError {
    rule_error(
        RuleErrorKind::UtxoBackend,
        format!("{}", crate::chaindb::ChainDbError::Interrupted),
    )
}

/// Whether the error is [`interrupt_rule_error`]'s (dcrd's
/// `errors.Is(err, errInterruptRequested)`).
fn is_interrupt_rule_error(err: &RuleError) -> bool {
    *err == interrupt_rule_error()
}

/// dcrd's error for an agenda with no deployment where the query needs
/// one (`thresholdstate.go:530-534`, `:567-571`).  Unreachable with
/// valid parameters: only forced agendas lack a deployment.
fn agenda_without_deployment_error(agenda_id: &str) -> RuleError {
    rule_error(
        RuleErrorKind::UnknownDeploymentID,
        format!("agenda ID {agenda_id} does not have associated deployment information"),
    )
}

/// Run the contextual block checks for a linked block or an attach
/// candidate over its parent branch (the dcrd `checkBlockContext` calls
/// in `maybeAcceptBlocks` and the reorg attach loop), consulting and
/// updating the chain's recent merkle checks.  `block_hash` is the hash
/// of the block's header when the caller holds it, `sig_ops` the block's
/// counts of signature operations when it arrived with them, and
/// `tx_types` the classification of its transactions when the caller
/// holds it.
#[allow(clippy::too_many_arguments)]
fn check_block_context_for(
    store: &NodeStore,
    parent_id: NodeId,
    block: &MsgBlock,
    block_hash: Option<&Hash>,
    sig_ops: Option<&BlockSigOps>,
    tx_types: Option<&BlockTxTypes>,
    reg_outputs_stake_op_clean: Option<(bool, bool)>,
    parent_stake_node: &StakeNode,
    fast_add: bool,
    merkle_checks: &mut LruHashSet,
    params: &Params,
) -> Result<(), RuleError> {
    let parent_view = NodeBranchView {
        store,
        tip: parent_id,
    };
    let prev_height = Some(store.node(parent_id).height);
    crate::validate::check_block_context_with_hash(
        &parent_view,
        block,
        block_hash,
        sig_ops,
        tx_types,
        reg_outputs_stake_op_clean,
        prev_height,
        fast_add,
        false,
        parent_stake_node.pool_size() as u32,
        parent_stake_node.final_state(),
        Some(parent_stake_node),
        merkle_checks,
        params,
    )
}

/// Cooked per-block stake version information walking backwards from a
/// block (dcrd `StakeVersions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StakeVersions {
    /// The block hash.
    pub hash: Hash,
    /// The block height.
    pub height: i64,
    /// The block header version.
    pub block_version: i32,
    /// The block header stake version.
    pub stake_version: u32,
    /// The votes in the block as (version, bits) pairs.
    pub votes: Vec<(u32, u16)>,
}

/// Information on consensus deployment agendas and their respective
/// states for a deployment version (dcrd `VoteInfo`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteInfo {
    /// The agendas for the version.
    pub agendas: Vec<ConsensusDeployment>,
    /// The threshold state of each agenda, index-aligned with
    /// [`Self::agendas`].
    pub agenda_status: Vec<ThresholdStateTuple>,
}

/// What the node's signature pre-verification asks of the chain, kept
/// apart from the processing above.
impl Chain {
    /// The height at and below which the blocks of the best header's
    /// branch are connected without their scripts checked: `i64::MAX`
    /// in bulk import mode, the height of the assumed valid node clamped
    /// as [`Chain::is_assume_valid_ancestor`] clamps it when that node is
    /// an ancestor of the best header, and -1 otherwise, with no assumed
    /// valid node or a best header less than two weeks of blocks in.
    ///
    /// For the node's signature pre-verification
    /// (`crate::preverify::Preverifier::set_floor`), which needs no more
    /// than a good guess: a block off that branch, or an assumed valid
    /// node on another, is only a block pre-verified for nothing or not
    /// pre-verified.  Nothing is decided from it.
    pub fn script_skip_floor(&self) -> i64 {
        if self.bulk_import_mode {
            return i64::MAX;
        }
        let (Some(assume_valid_node), Some(best_header)) =
            (self.assume_valid_node, self.index.best_header())
        else {
            return -1;
        };
        if !self.store.is_ancestor_of(assume_valid_node, best_header) {
            return -1;
        }
        let best_height = self.store.node(best_header).height;
        if best_height < self.expected_blocks_in_two_weeks {
            return -1;
        }
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "best_height >= expected_blocks_in_two_weeks by the early return above"
        )]
        let clamp_to_height = best_height - self.expected_blocks_in_two_weeks;
        self.store
            .node(assume_valid_node)
            .height
            .min(clamp_to_height)
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "test arithmetic over small fixed values"
)]
mod tests {
    use super::*;

    fn hash_of(n: u8) -> Hash {
        Hash([n; 32])
    }

    thread_local! {
        /// The periodic clock a test drives, in nanoseconds; each test
        /// runs on its own thread.
        static TEST_CLOCK: Cell<i64> = const { Cell::new(0) };
    }

    fn test_clock() -> Option<i64> {
        Some(TEST_CLOCK.with(Cell::get))
    }

    fn set_test_clock(secs: i64) {
        TEST_CLOCK.with(|clock| clock.set(secs * NANOS_PER_SEC));
    }

    /// Time the chain's periodic jobs on the test clock, stamped as
    /// dcrd stamps them when the chain is built.
    fn use_test_clock(chain: &mut Chain) {
        chain.periodic_clock = test_clock;
        chain.last_prune_nanos = test_clock();
        chain.utxo_last_durable_flush_nanos = test_clock();
        chain.cached_tips_last_pruned_nanos = test_clock();
    }

    /// The battery's main chain blocks in order, with its clock.
    fn battery_main_chain() -> (Vec<MsgBlock>, i64) {
        let mut now = 0;
        let mut blocks: Vec<MsgBlock> = Vec::new();
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "now" => now = f[1].parse().expect("now"),
                "accept" if f[2] == "true" => {
                    let raw = dcroxide_testutil::unhex(f[4]);
                    let (block, _) = MsgBlock::from_bytes(&raw).expect("block");
                    if blocks
                        .last()
                        .is_some_and(|prev| block.header.prev_block != prev.header.block_hash())
                    {
                        break;
                    }
                    blocks.push(block);
                }
                _ => {}
            }
        }
        (blocks, now)
    }

    /// dcrd's `recentContextChecks` and `recentMerkleChecks` are each an
    /// `lru.Set` of 25 hashes (`contextCheckCacheSize` and
    /// `merkleCheckCacheSize`, `chain.go:48-55`) whose `Contains`
    /// refreshes a hit.
    #[test]
    fn recent_check_caches_are_bounded_lru_sets() {
        assert_eq!(CONTEXT_CHECK_CACHE_SIZE, 25);
        assert_eq!(MERKLE_CHECK_CACHE_SIZE, 25);
        for limit in [CONTEXT_CHECK_CACHE_SIZE, MERKLE_CHECK_CACHE_SIZE] {
            let mut cache = LruHashSet::new(limit);
            for n in 0..limit as u8 {
                cache.put(hash_of(n));
            }
            // A hit becomes the most recently used, so the next insertion
            // evicts the second-oldest instead.
            assert!(cache.contains(&hash_of(0)));
            cache.put(hash_of(200));
            assert_eq!(cache.hashes.len(), limit);
            assert!(cache.contains(&hash_of(0)));
            assert!(!cache.contains(&hash_of(1)));
            assert!(cache.contains(&hash_of(200)));

            // Putting a present hash refreshes rather than duplicates it.
            cache.put(hash_of(2));
            assert_eq!(cache.hashes.len(), limit);
            assert_eq!(cache.hashes.back(), Some(&hash_of(2).0));

            cache.delete(&hash_of(2));
            assert!(!cache.contains(&hash_of(2)));
            assert_eq!(cache.hashes.len(), limit - 1);

            // The trait the contextual checks consult is the same set.
            let as_trait: &mut dyn crate::validate::MerkleCheckCache = &mut cache;
            assert!(as_trait.contains(&hash_of(200)));
            as_trait.put(hash_of(201));
            assert_eq!(cache.hashes.back(), Some(&hash_of(201).0));
        }
    }

    /// Accepted blocks are recorded as context-checked and as having
    /// proven merkle roots (dcrd `process.go:386`, `chain.go:1229`,
    /// `validate.go:2134-2143`), and invalidating a block forgets both
    /// (`process.go:708-709`), so it is fully checked again should it
    /// need to be; reconsidering it records it again.
    #[test]
    fn accepted_blocks_are_recorded_and_invalidation_forgets_them() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let mut now = 0;
        let mut accepted = 0;
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "now" => now = f[1].parse().expect("now"),
                "accept" => {
                    let raw = dcroxide_testutil::unhex(f[4]);
                    let (block, _) = MsgBlock::from_bytes(&raw).expect("block");
                    let (_, errs) = chain.process_block(&block, now, &params);
                    assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                    accepted += 1;
                    if accepted == 30 {
                        break;
                    }
                }
                _ => {}
            }
        }
        let tip = chain.best_chain.tip().expect("tip");
        let tip_hash = chain.store.node(tip).hash;
        assert!(
            chain.recent_context_checks.hashes.contains(&tip_hash.0),
            "the connected block was not recorded as context-checked"
        );
        assert!(
            chain.recent_merkle_checks.hashes.contains(&tip_hash.0),
            "the connected block's merkle roots were not recorded as proven"
        );

        let errs = chain.invalidate_block(&tip_hash, now, &params);
        assert!(errs.is_empty(), "{errs:?}");
        assert!(
            !chain.recent_context_checks.hashes.contains(&tip_hash.0),
            "an invalidated block must not skip its context checks"
        );
        assert!(
            !chain.recent_merkle_checks.hashes.contains(&tip_hash.0),
            "an invalidated block must not skip its merkle checks"
        );

        // Reconsidering reconnects it, running the checks again since
        // the invalidation cleared its validated status.
        let errs = chain.reconsider_block(&tip_hash, now, &params);
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(chain.best_chain.tip(), Some(tip), "the block reconnects");
        assert!(chain.recent_context_checks.hashes.contains(&tip_hash.0));
        assert!(chain.recent_merkle_checks.hashes.contains(&tip_hash.0));
    }

    /// Force the result of the deployment with the given vote ID, as
    /// dcrd's test helper `forceDeploymentResult` does.
    fn force_deployment_result(params: &mut Params, vote_id: &str, choice_id: &'static str) {
        let mut found = false;
        for (_, deployments) in &mut params.deployments {
            for deployment in deployments.iter_mut() {
                if deployment.vote.id == vote_id {
                    deployment.forced_choice_id = choice_id;
                    found = true;
                }
            }
        }
        assert!(found, "no {vote_id} deployment");
    }

    /// A block whose header commits to its two regular and one stake
    /// transaction with the given merkle root variant, and to its size.
    fn committed_block(variant: crate::validate::MerkleRootVariant) -> MsgBlock {
        let tx = |n: u8| MsgTx {
            tx_in: alloc::vec![dcroxide_wire::TxIn {
                previous_out_point: OutPoint {
                    hash: hash_of(n),
                    index: 0,
                    tree: 0,
                },
                sequence: u32::MAX,
                ..dcroxide_wire::TxIn::default()
            }],
            tx_out: alloc::vec![dcroxide_wire::TxOut {
                value: 1,
                version: 0,
                pk_script: alloc::vec![0x51],
            }],
            ..MsgTx::default()
        };
        let mut block = MsgBlock {
            header: BlockHeader::from_bytes(&[0u8; 180]).expect("header").0,
            transactions: alloc::vec![tx(1), tx(2)],
            stransactions: alloc::vec![tx(3)],
        };
        match variant {
            crate::validate::MerkleRootVariant::Original => {
                block.header.merkle_root =
                    dcroxide_standalone::calc_tx_tree_merkle_root(&block.transactions);
                block.header.stake_root =
                    dcroxide_standalone::calc_tx_tree_merkle_root(&block.stransactions);
            }
            crate::validate::MerkleRootVariant::Dcp0005 => {
                block.header.merkle_root = dcroxide_standalone::calc_combined_tx_tree_merkle_root(
                    &block.transactions,
                    &block.stransactions,
                );
            }
        }
        block.header.size = block.serialize_size() as u32;
        block
    }

    /// The positional state of the header commitments agenda after the
    /// genesis block decides the data preconditions on each network
    /// (dcrd `checkBlockDataPreconditions`, `validate.go:1954-2049`).
    /// Simnet forces the agenda active, and mainnet and testnet3 have it
    /// inactive below their historical anchors, so each proves the
    /// commitment with one variant and records it in the recent merkle
    /// checks.  Regnet can only determine it once a tally discovers an
    /// activation, so it accepts either variant without proving the
    /// commitment -- unless the agenda is forced, as dcrd's process
    /// tests force it to "no" (`process_test.go:223`).
    ///
    /// The same block under a header that names another size is proven
    /// nowhere and recorded nowhere: where the variant would prove it,
    /// it is refused for its size, which dcrd leaves to the data sanity
    /// checks (PARITY.md, *The header's size and a proven data
    /// commitment*); the other variant still fails the merkle check
    /// first; and regnet still accepts it for now.
    #[test]
    fn data_preconditions_prove_the_commitment_per_network() {
        use crate::validate::MerkleRootVariant::{Dcp0005, Original};
        let mut forced_no = dcroxide_chaincfg::regnet_params();
        force_deployment_result(
            &mut forced_no,
            crate::agendas::VOTE_ID_HEADER_COMMITMENTS,
            "no",
        );
        let cases = [
            ("simnet", dcroxide_chaincfg::simnet_params(), Some(Dcp0005)),
            (
                "mainnet",
                dcroxide_chaincfg::mainnet_params(),
                Some(Original),
            ),
            (
                "testnet3",
                dcroxide_chaincfg::testnet3_params(),
                Some(Original),
            ),
            ("regnet", dcroxide_chaincfg::regnet_params(), None),
            ("regnet forced no", forced_no, Some(Original)),
        ];
        for (name, params, proven_variant) in cases {
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            let genesis = chain.best_chain.tip();
            for variant in [Original, Dcp0005] {
                let block = committed_block(variant);
                let hash = block.header.block_hash();
                let result = chain.check_block_data_preconditions(&block, genesis, &params);
                let proven = result == Ok(true);
                match proven_variant {
                    Some(proven_by) if proven_by == variant => {
                        assert_eq!(result, Ok(true), "{name} {variant:?}");
                    }
                    Some(_) => {
                        let err = result.expect_err("the other variant is refused");
                        assert_eq!(err.kind, RuleErrorKind::BadMerkleRoot, "{name} {variant:?}");
                    }
                    None => assert_eq!(result, Ok(false), "{name} {variant:?}"),
                }
                assert_eq!(
                    chain.recent_merkle_checks.hashes.contains(&hash.0),
                    proven,
                    "{name} {variant:?}: only a proven commitment is recorded"
                );

                let mut resized = block.clone();
                resized.header.size += 1;
                let resized_hash = resized.header.block_hash();
                let result = chain.check_block_data_preconditions(&resized, genesis, &params);
                match proven_variant {
                    Some(proven_by) if proven_by == variant => assert_eq!(
                        result,
                        Err(rule_error(
                            RuleErrorKind::WrongBlockSize,
                            format!(
                                "serialized block is not size indicated in header - got {}, \
                                 expected {}",
                                resized.header.size,
                                resized.serialize_size()
                            ),
                        )),
                        "{name} {variant:?}, resized"
                    ),
                    Some(_) => assert_eq!(
                        result.map_err(|err| err.kind),
                        Err(RuleErrorKind::BadMerkleRoot),
                        "{name} {variant:?}, resized"
                    ),
                    None => assert_eq!(result, Ok(false), "{name} {variant:?}, resized"),
                }
                assert!(
                    !chain.recent_merkle_checks.hashes.contains(&resized_hash.0),
                    "{name} {variant:?}: a header that names another size is not recorded"
                );
            }
        }
    }

    /// dcrd records a block in its recent merkle checks once the
    /// contextual merkle check passes, even when a later contextual
    /// check fails (`validate.go:2134-2143`), and never for a block
    /// whose merkle roots fail.  On plain regnet the preconditions prove
    /// nothing, so the contextual check is what records the battery's
    /// blocks.
    #[test]
    fn the_contextual_merkle_check_records_a_pass_before_later_checks() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let mut now = 0;
        let mut seen = 0;
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "now" => now = f[1].parse().expect("now"),
                "accept" => {
                    let raw = dcroxide_testutil::unhex(f[4]);
                    let (block, _) = MsgBlock::from_bytes(&raw).expect("block");
                    let (_, errs) = chain.process_block(&block, now, &params);
                    assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                }
                "reject" if f[1] == "bmf5" || f[1] == "bmf13" => {
                    let raw = dcroxide_testutil::unhex(f[3]);
                    let (block, _) = MsgBlock::from_bytes(&raw).expect("block");
                    let (_, errs) = chain.process_block(&block, now, &params);
                    assert_eq!(errs[0].kind.kind_name(), f[2], "{}", f[1]);
                    let recorded = chain
                        .recent_merkle_checks
                        .hashes
                        .contains(&block.header.block_hash().0);
                    if f[1] == "bmf13" {
                        // ErrMultipleCoinbases follows the merkle check.
                        assert!(recorded, "bmf13 passed the merkle check");
                    } else {
                        assert!(!recorded, "bmf5 failed the merkle check");
                    }
                    seen += 1;
                    if seen == 2 {
                        return;
                    }
                }
                "reject" => {
                    let raw = dcroxide_testutil::unhex(f[3]);
                    let (block, _) = MsgBlock::from_bytes(&raw).expect("block");
                    let (_, errs) = chain.process_block(&block, now, &params);
                    assert_eq!(errs[0].kind.kind_name(), f[2], "{}", f[1]);
                }
                _ => {}
            }
        }
        panic!("bmf5 and bmf13 are in the battery");
    }

    /// A database failure on the stake-node paths is local corruption,
    /// which dcrd returns as the ticket database's own error, not a rule
    /// violation a peer could be blamed for (review finding S1-p#2).
    #[test]
    fn stake_database_errors_are_not_rule_violations() {
        let err = stake_rule_error(dcroxide_stake::RuleError {
            kind: dcroxide_stake::ErrorKind::DatabaseCorrupt,
            description: "missing key for block undo data".into(),
        });
        assert_eq!(err.kind, RuleErrorKind::UtxoBackendCorruption);
        assert!(!err.kind.is_rule_violation());
        assert_eq!(err.description, "missing key for block undo data");
    }

    /// Only a contextual `ErrBadMerkleRoot` takes a block out of the best
    /// chain candidates without marking it.  A failure of the check that
    /// is not a rule violation (an unknown agenda, a historical forced
    /// choice, a backend failure) marks nothing and leaves the block a
    /// candidate, to be tried again as in dcrd.  The tip stands in for
    /// the block, with its parent made another candidate so the removal
    /// leaves one.
    #[test]
    fn only_a_contextual_bad_merkle_root_drops_unmarked_candidates() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let (blocks, now) = battery_main_chain();
        for block in &blocks[..4] {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "{errs:?}");
        }
        let tip = chain.best_chain.tip().expect("tip");
        let parent = chain.store.node(tip).parent.expect("parent");
        chain.index.add_best_chain_candidate(parent);
        for kind in [
            RuleErrorKind::UnknownAgendaID,
            RuleErrorKind::HistoricalForcedChoice,
            RuleErrorKind::UtxoBackendCorruption,
        ] {
            assert!(!kind.is_rule_violation());
            chain.drop_unconnectable_candidates(tip, &rule_error(kind, "context check failed"));
            assert!(chain.index.is_best_chain_candidate(tip), "{kind:?}");
        }

        chain.drop_unconnectable_candidates(
            tip,
            &rule_error(RuleErrorKind::BadMerkleRoot, "context check failed"),
        );
        assert!(!chain.index.is_best_chain_candidate(tip));
        assert!(chain.index.is_best_chain_candidate(parent));
    }

    /// Connecting blocks prunes the cached chain tips at most once per
    /// `cachedTipsPruneInterval`, relative to the block just connected
    /// (dcrd `connectBlock` calling `MaybePruneCachedTips`,
    /// `chain.go:736`).  The port pruned only at load and on reconsider,
    /// so the cached tips never moved past the startup height (review
    /// finding B7-c#4).
    #[test]
    fn connecting_blocks_prunes_the_cached_tips_on_the_interval() {
        use crate::blockindex::CACHED_TIPS_PRUNE_DEPTH;

        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        set_test_clock(0);
        use_test_clock(&mut chain);
        let mut now = 0;
        let blocks: Vec<MsgBlock> = include_str!("../tests/data/fullblock_vectors.txt")
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split(' ').collect();
                match f[0] {
                    "now" => {
                        now = f[1].parse().expect("now");
                        None
                    }
                    "accept" => Some(
                        MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4]))
                            .expect("block")
                            .0,
                    ),
                    _ => None,
                }
            })
            .collect();
        let mut blocks = blocks.iter();
        // Process blocks with the periodic clock at `clock` seconds until
        // one moves the tip, returning the new tip's height.  The
        // adjusted time stays the battery's.
        let mut connect_one = |chain: &mut Chain, clock: i64| loop {
            set_test_clock(clock);
            let before = chain.best_chain.tip();
            let block = blocks.next().expect("the battery has blocks left");
            let (_, errs) = chain.process_block(block, now, &params);
            let is_orphan = errs.len() == 1 && errs[0].kind == RuleErrorKind::MissingParent;
            assert!(errs.is_empty() || is_orphan, "{errs:?}");
            let tip = chain.best_chain.tip();
            if tip != before {
                return chain.store.node(tip.expect("tip")).height;
            }
        };

        // Nothing prunes within the interval of the chain's stamp.
        for _ in 0..40 {
            connect_one(&mut chain, CACHED_TIPS_PRUNE_INTERVAL_SECS - 1);
        }
        assert_eq!(chain.index.cached_tips_start(), 0, "pruned too early");

        // A connect one interval on prunes relative to its block.
        let later = CACHED_TIPS_PRUNE_INTERVAL_SECS;
        let height = connect_one(&mut chain, later);
        assert!(height > CACHED_TIPS_PRUNE_DEPTH, "the chain is deep enough");
        assert_eq!(
            chain.index.cached_tips_start(),
            height - CACHED_TIPS_PRUNE_DEPTH,
            "the cached tips were not pruned after the interval"
        );

        // Not again until another interval has passed.
        for _ in 0..3 {
            connect_one(&mut chain, later + CACHED_TIPS_PRUNE_INTERVAL_SECS - 1);
        }
        assert_eq!(
            chain.index.cached_tips_start(),
            height - CACHED_TIPS_PRUNE_DEPTH,
            "pruned again within the interval"
        );
        let height = connect_one(&mut chain, later + CACHED_TIPS_PRUNE_INTERVAL_SECS);
        assert_eq!(
            chain.index.cached_tips_start(),
            height - CACHED_TIPS_PRUNE_DEPTH
        );
    }

    /// The chain pruner, the utxo cache's periodic flush and the
    /// cached-tip prune are timed on the monotonic clock, as dcrd times
    /// them with `time.Now()` differences (`prune.go:82-84`,
    /// `utxocache.go:678`, `blockindex.go:1061`): a step of the adjusted
    /// clock neither hastens them nor, stepping back, stops them until
    /// it has made the step up.  The port timed all three on the
    /// adjusted clock, so correcting a clock that ran eight hours fast
    /// left a current node unpruned for eight hours (review finding
    /// GAP07#1).
    #[test]
    fn the_periodic_jobs_run_on_the_monotonic_clock() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let db = dcroxide_database::Database::create(&opts).expect("create database");
        let mut chain = Chain::open(db, &params, Hash::ZERO, false, 0).expect("open chain");
        set_test_clock(0);
        use_test_clock(&mut chain);
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 41, "the battery has a long main chain");
        let connect = |chain: &mut Chain, block: &MsgBlock, adjusted: i64| {
            let (_, errs) = chain.process_block(block, adjusted, &params);
            assert!(errs.is_empty(), "{errs:?}");
            assert_eq!(
                chain.store.node(chain.best_chain.tip().expect("tip")).hash,
                block.header.block_hash()
            );
        };
        // Two days on, every block looks old, so the chain never
        // latches to current and forces a flush of its own.
        const HOUR: i64 = 60 * 60;
        let fast = now + 48 * HOUR;
        let stamps = |chain: &Chain| {
            (
                chain.last_prune_nanos,
                chain.utxo_last_durable_flush_nanos,
                chain.cached_tips_last_pruned_nanos,
            )
        };

        // The adjusted clock jumps eight hours ahead while the
        // monotonic clock stands still: nothing is due.
        for block in &blocks[..20] {
            connect(&mut chain, block, fast - 8 * HOUR);
        }
        for block in &blocks[20..40] {
            connect(&mut chain, block, fast);
        }
        assert_eq!(stamps(&chain), (Some(0), Some(0), Some(0)));

        // The adjusted clock is corrected eight hours back while ten
        // minutes pass: every job is past its interval and runs.
        set_test_clock(10 * 60);
        connect(&mut chain, &blocks[40], fast - 8 * HOUR);
        let ten_minutes = Some(10 * 60 * NANOS_PER_SEC);
        assert_eq!(stamps(&chain), (ten_minutes, ten_minutes, ten_minutes));
        let tip = chain.best_chain.tip().expect("tip");
        assert_eq!(chain.utxo_last_flush_hash, chain.store.node(tip).hash);
    }

    /// With no monotonic clock (a build without `std`), a forced flush
    /// made before the first processing call hands in the adjusted time
    /// leaves the flush stamp for that call to seed, so no periodic
    /// flush fires within the interval of startup, as dcrd's
    /// `lastFlushTime: time.Now()` at cache construction ensures.  The
    /// GAP07#1 fix stamped such a flush at adjusted time zero, which
    /// blocked the seeding and made the first block after
    /// gettxoutsetinfo flush at once.  A size-limit flush in the open's
    /// catch-up did the same then; with no clock reading it is no
    /// longer durable, and so never reaches the stamp.
    #[test]
    fn without_a_monotonic_clock_an_early_flush_leaves_the_stamp_to_seed() {
        fn no_clock() -> Option<i64> {
            None
        }
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let db = dcroxide_database::Database::create(&opts).expect("create database");
        let mut chain = Chain::open(db, &params, Hash::ZERO, false, 0).expect("open chain");
        // What a build without `std` holds once the chain is open: no
        // clock, and no stamp that could be read from one.
        chain.periodic_clock = no_clock;
        chain.last_prune_nanos = None;
        chain.utxo_last_durable_flush_nanos = None;
        chain.cached_tips_last_pruned_nanos = None;
        let genesis = chain.store.node(chain.best_chain.tip().expect("tip")).hash;
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 21, "the battery has a long main chain");
        let connect = |chain: &mut Chain, block: &MsgBlock, adjusted: i64| {
            let (_, errs) = chain.process_block(block, adjusted, &params);
            assert!(errs.is_empty(), "{errs:?}");
        };
        // Two days on, every block looks old, so the chain never
        // latches to current and forces a flush of its own.
        let fast = now + 48 * 60 * 60;

        // gettxoutsetinfo before the first block: there is no time to
        // stamp the flush with.
        chain.flush_utxo_cache_for_stats().expect("stats flush");
        assert_eq!(chain.utxo_last_durable_flush_nanos, None);

        // The first processing call seeds every stamp with its adjusted
        // time, and nothing is due within the interval.
        for block in &blocks[..20] {
            connect(&mut chain, block, fast);
        }
        let seeded = Some(fast * NANOS_PER_SEC);
        assert_eq!(
            (
                chain.last_prune_nanos,
                chain.utxo_last_durable_flush_nanos,
                chain.cached_tips_last_pruned_nanos
            ),
            (seeded, seeded, seeded)
        );
        assert_eq!(
            chain.utxo_last_flush_hash, genesis,
            "flushed within the interval"
        );

        // One flush interval on, the periodic flush runs.
        let later = fast + UTXO_PERIODIC_FLUSH_SECS;
        connect(&mut chain, &blocks[20], later);
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            Some(later * NANOS_PER_SEC)
        );
        assert_eq!(chain.utxo_last_flush_hash, blocks[20].header.block_hash());
    }

    /// A database-backed regnet chain on the test clock whose UTXO cache
    /// is at its size limit after every connect, with a count of the
    /// durable flushes its database makes.  Everything the open wrote is
    /// flushed first, so the count moves only for what a test does.
    fn size_limited_chain(
        opts: &mut dcroxide_database::Options,
        params: &Params,
    ) -> (Chain, Arc<core::sync::atomic::AtomicUsize>) {
        let flushes = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&flushes);
        opts.flush_observer = Some(Arc::new(move |_: &dcroxide_database::FlushObservation| {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        let db = dcroxide_database::Database::create(opts).expect("create database");
        let mut chain = Chain::open(db, params, Hash::ZERO, false, 0).expect("open chain");
        set_test_clock(0);
        use_test_clock(&mut chain);
        chain.utxo_cache_max_bytes = 1;
        let db = chain.db.as_ref().expect("db");
        db.flush().expect("flush what the open wrote");
        (chain, flushes)
    }

    /// The block the utxo set state names, read through the database's
    /// write cache.
    fn recorded_utxo_set_hash(db: &dcroxide_database::Database) -> Hash {
        let mut recorded = None;
        db.view(|tx| {
            recorded = crate::chaindb::db_fetch_utxo_set_state(tx).expect("utxo set state");
            Ok(())
        })
        .expect("read the utxo set state");
        recorded.expect("a recorded utxo set state").last_flush_hash
    }

    /// A UTXO cache flush that only the size limit tripped writes its
    /// rows and the set state and returns without a durable database
    /// flush; the first flush 120 s or more after the last durable one
    /// ends in one, however often the size limit tripped in between.
    /// Every flush ended in a durable commit before, as each of dcrd's
    /// follows `flushBlockDB` (`utxocache.go:722`).  The interval counts
    /// from the last flush a durable commit carried, not from the last
    /// flush as dcrd's `lastFlushTime` does (`utxocache.go:769`):
    /// size-triggered flushes would otherwise postpone the periodic one
    /// for as long as they kept coming.  No durable commit carries them
    /// here, since the write cache never fills.  Without background
    /// commits, the periodic flush's commit is made before it returns.
    #[test]
    fn a_size_triggered_utxo_flush_is_durable_only_once_the_interval_has_passed() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let (mut chain, flushes) = size_limited_chain(&mut opts, &params);
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 23, "the battery has a long main chain");
        // Two days on, every block looks old, so the chain never
        // latches to current and forces a flush of its own.
        let fast = now + 48 * 60 * 60;
        let connect = |chain: &mut Chain, block: &MsgBlock| {
            let (_, errs) = chain.process_block(block, fast, &params);
            assert!(errs.is_empty(), "{errs:?}");
        };
        let durable = || flushes.load(Ordering::SeqCst);
        let base = durable();

        // Within the interval of the last durable flush, every connect
        // flushes the cache and none of the flushes is durable.
        for block in &blocks[..10] {
            connect(&mut chain, block);
        }
        set_test_clock(60);
        for block in &blocks[10..20] {
            connect(&mut chain, block);
        }
        set_test_clock(UTXO_PERIODIC_FLUSH_SECS - 1);
        connect(&mut chain, &blocks[20]);
        assert_eq!(durable(), base, "a size-triggered flush was durable");
        let flushed = blocks[20].header.block_hash();
        assert_eq!(chain.utxo_last_flush_hash, flushed);
        assert_eq!(
            recorded_utxo_set_hash(chain.db.as_ref().expect("db")),
            flushed,
            "the flush wrote the set state"
        );
        assert_eq!(chain.utxo_last_durable_flush_nanos, Some(0));

        // One interval after the last durable flush, the flush is
        // durable although the size limit tripped it too.
        set_test_clock(UTXO_PERIODIC_FLUSH_SECS);
        connect(&mut chain, &blocks[21]);
        assert_eq!(durable(), base + 1, "the periodic flush was not durable");
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            Some(UTXO_PERIODIC_FLUSH_SECS * NANOS_PER_SEC)
        );

        // The next interval counts from that flush.
        set_test_clock(2 * UTXO_PERIODIC_FLUSH_SECS - 1);
        connect(&mut chain, &blocks[22]);
        assert_eq!(durable(), base + 1, "durable within the interval");
        set_test_clock(2 * UTXO_PERIODIC_FLUSH_SECS);
        connect(&mut chain, &blocks[23]);
        assert_eq!(durable(), base + 2);
    }

    /// The flushes a caller forces end in a durable database flush and
    /// move the durable-flush stamp, with the cache at its size limit
    /// and inside the periodic interval: gettxoutsetinfo's, a forced
    /// `maybe_flush_utxo_cache`, and the shutdown flush.
    #[test]
    fn forced_utxo_flushes_end_in_a_durable_commit() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let (mut chain, flushes) = size_limited_chain(&mut opts, &params);
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 6, "the battery has a long main chain");
        let fast = now + 48 * 60 * 60;
        let connect = |chain: &mut Chain, block: &MsgBlock| {
            let (_, errs) = chain.process_block(block, fast, &params);
            assert!(errs.is_empty(), "{errs:?}");
        };
        let durable = || flushes.load(Ordering::SeqCst);
        let base = durable();
        let stamp = |secs: i64| Some(secs * NANOS_PER_SEC);

        for block in &blocks[..5] {
            connect(&mut chain, block);
        }
        assert_eq!(durable(), base, "a size-triggered flush was durable");
        assert_eq!(chain.utxo_last_durable_flush_nanos, stamp(0));

        // gettxoutsetinfo's flush.
        set_test_clock(10);
        chain.flush_utxo_cache_for_stats().expect("stats flush");
        assert_eq!(durable(), base + 1, "the stats flush");
        assert_eq!(chain.utxo_last_durable_flush_nanos, stamp(10));

        // A forced flush, ten seconds after the last durable one.
        connect(&mut chain, &blocks[5]);
        assert_eq!(durable(), base + 1);
        set_test_clock(20);
        let (tip_hash, tip_height) = (blocks[5].header.block_hash(), blocks[5].header.height);
        chain
            .maybe_flush_utxo_cache(tip_hash, tip_height, true)
            .expect("forced flush");
        assert_eq!(durable(), base + 2, "the forced flush");
        assert_eq!(chain.utxo_last_durable_flush_nanos, stamp(20));

        // The shutdown flush.
        connect(&mut chain, &blocks[6]);
        assert_eq!(durable(), base + 2);
        set_test_clock(30);
        chain.flush(&params).expect("shutdown flush");
        assert_eq!(durable(), base + 3, "the shutdown flush");
        assert_eq!(chain.utxo_last_durable_flush_nanos, stamp(30));
    }

    /// Once the chain is current, every connect ends in a durable
    /// database flush, with the cache at its size limit as it is after
    /// an initial sync: the force a current chain asks for is tested
    /// before the size rule, so nothing changes at the tip.
    #[test]
    fn a_connect_on_a_current_chain_is_durable_at_the_size_limit() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let (mut chain, flushes) = size_limited_chain(&mut opts, &params);
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 6, "the battery has a long main chain");
        let durable = || flushes.load(Ordering::SeqCst);
        let base = durable();

        // The battery's own clock makes the first block recent, so the
        // chain latches to current on it, and the latch forces a flush.
        let (_, errs) = chain.process_block(&blocks[0], now, &params);
        assert!(errs.is_empty(), "{errs:?}");
        assert!(chain.is_current_at(now), "the chain latched to current");
        assert_eq!(durable(), base + 1, "the latch flush");

        // Every later connect is forced, well inside the interval.
        for (connected, block) in blocks[1..6].iter().enumerate() {
            set_test_clock(connected as i64 + 1);
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "{errs:?}");
            assert_eq!(chain.utxo_last_flush_hash, block.header.block_hash());
            assert_eq!(
                durable(),
                base + 2 + connected,
                "one durable flush for each connect"
            );
            assert_eq!(
                chain.utxo_last_durable_flush_nanos,
                Some((connected as i64 + 1) * NANOS_PER_SEC)
            );
        }
    }

    /// Every disconnect ends in a durable database flush, with the cache
    /// at its size limit and inside the periodic interval: dcrd forces
    /// the flush that follows a disconnect (`chain.go:898`), and the
    /// spend journal row of the disconnected block is removed only
    /// after it.  Each flush records the disconnected block's parent
    /// and moves the durable-flush stamp.
    #[test]
    fn a_disconnect_ends_in_a_durable_commit() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let (mut chain, flushes) = size_limited_chain(&mut opts, &params);
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 5, "the battery has a long main chain");
        // Two days on, every block looks old, so the chain never
        // latches to current and forces a flush of its own.
        let fast = now + 48 * 60 * 60;
        let durable = || flushes.load(Ordering::SeqCst);
        let base = durable();

        for block in &blocks[..5] {
            let (_, errs) = chain.process_block(block, fast, &params);
            assert!(errs.is_empty(), "{errs:?}");
        }
        assert_eq!(durable(), base, "a size-triggered flush was durable");
        assert_eq!(chain.utxo_last_durable_flush_nanos, Some(0));

        // Invalidating the block below the tip disconnects two blocks,
        // ten seconds after the last durable flush.
        set_test_clock(10);
        let errs = chain.invalidate_block(&blocks[3].header.block_hash(), fast, &params);
        assert!(errs.is_empty(), "{errs:?}");
        let new_tip = blocks[2].header.block_hash();
        assert_eq!(chain.best_snapshot().hash, new_tip);
        assert!(!chain.is_current_at(fast), "no latch flush was forced");
        assert_eq!(durable(), base + 2, "one durable flush for each disconnect");
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            Some(10 * NANOS_PER_SEC)
        );
        assert_eq!(chain.utxo_last_flush_hash, new_tip);
        assert_eq!(
            recorded_utxo_set_hash(chain.db.as_ref().expect("db")),
            new_tip
        );
    }

    /// A chain with no database has no write cache for a flush's rows to
    /// wait in, so each of its flushes moves the durable-flush stamp, a
    /// size-triggered one inside the periodic interval included, and
    /// its interval counts from the last flush as dcrd's does
    /// (`utxocache.go:769`).
    #[test]
    fn a_chain_without_a_database_stamps_every_utxo_flush() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        set_test_clock(0);
        use_test_clock(&mut chain);
        chain.utxo_cache_max_bytes = 1;
        let (blocks, now) = battery_main_chain();
        // Two days on, every block looks old, so the chain never
        // latches to current and forces a flush of its own.
        let fast = now + 48 * 60 * 60;

        set_test_clock(60);
        let (_, errs) = chain.process_block(&blocks[0], fast, &params);
        assert!(errs.is_empty(), "{errs:?}");
        assert!(!chain.is_current_at(fast), "the flush was not forced");
        assert_eq!(chain.utxo_last_flush_hash, blocks[0].header.block_hash());
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            Some(60 * NANOS_PER_SEC),
            "a flush with no write cache to wait in was not stamped"
        );
    }

    /// A size-triggered UTXO cache flush that a durable commit the chain
    /// did not ask for has carried counts for the periodic interval, from
    /// the time it was written, at the first connect after that commit:
    /// the periodic flush then comes due 120 s after it, not 120 s after
    /// the last flush the chain made durable itself.  Here the commit is
    /// a `Database::flush` of the test's; in the daemon it is the write
    /// cache's own, on its size or its timer, or one the index asks for.
    #[test]
    fn a_durable_commit_that_carries_a_size_triggered_flush_moves_the_stamp_to_that_flush() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let (mut chain, flushes) = size_limited_chain(&mut opts, &params);
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 4, "the battery has a long main chain");
        // Two days on, every block looks old, so the chain never
        // latches to current and forces a flush of its own.
        let fast = now + 48 * 60 * 60;
        let connect = |chain: &mut Chain, block: &MsgBlock| {
            let (_, errs) = chain.process_block(block, fast, &params);
            assert!(errs.is_empty(), "{errs:?}");
        };
        let durable = || flushes.load(Ordering::SeqCst);
        let base = durable();
        let stamp = |secs: i64| Some(secs * NANOS_PER_SEC);

        // A size-triggered flush at 60 s, then a durable commit that
        // carries it.
        set_test_clock(60);
        connect(&mut chain, &blocks[0]);
        assert_eq!(durable(), base, "a size-triggered flush was durable");
        assert_eq!(chain.utxo_last_flush_hash, blocks[0].header.block_hash());
        chain
            .db
            .as_ref()
            .expect("db")
            .flush()
            .expect("a durable commit");
        assert_eq!(durable(), base + 1);
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            stamp(0),
            "stamped before the chain looked"
        );

        // The next connect counts it, from the time it was written; its
        // own flush waits in the write cache.
        set_test_clock(100);
        connect(&mut chain, &blocks[1]);
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            stamp(60),
            "a size-triggered flush a durable commit carried was not counted"
        );
        assert_eq!(durable(), base + 1);

        // The interval counts from 60 s.
        set_test_clock(60 + UTXO_PERIODIC_FLUSH_SECS - 1);
        connect(&mut chain, &blocks[2]);
        assert_eq!(durable(), base + 1, "a periodic flush within the interval");
        assert_eq!(chain.utxo_last_durable_flush_nanos, stamp(60));
        set_test_clock(60 + UTXO_PERIODIC_FLUSH_SECS);
        connect(&mut chain, &blocks[3]);
        assert_eq!(durable(), base + 2, "the periodic flush");
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            stamp(60 + UTXO_PERIODIC_FLUSH_SECS)
        );
        assert!(chain.utxo_awaiting_durable.is_empty());
    }

    /// A size-triggered flush is counted only once a durable commit holds
    /// its own transaction, not when one holds the commits before it.
    /// The database's write cache is given no room here, so every commit
    /// first makes the commits before it durable, and the flush, the last
    /// transaction of its connect, is the one commit that is not: looked
    /// at then, it moves nothing; after a durable commit of it, the stamp
    /// moves to the time it was written.
    #[test]
    fn a_size_triggered_flush_is_not_counted_until_its_own_transaction_is_durable() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let mut opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        opts.cache_max_size = 0;
        let (mut chain, flushes) = size_limited_chain(&mut opts, &params);
        let (blocks, now) = battery_main_chain();
        let fast = now + 48 * 60 * 60;
        set_test_clock(60);
        let (_, errs) = chain.process_block(&blocks[0], fast, &params);
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(chain.utxo_last_flush_hash, blocks[0].header.block_hash());
        assert!(
            flushes.load(Ordering::SeqCst) > 0,
            "the connect's commits made those before them durable"
        );
        chain.utxo_settle_durable();
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            Some(0),
            "a flush was counted while its own transaction was in the write cache"
        );
        assert_eq!(chain.utxo_awaiting_durable.len(), 1);
        chain
            .db
            .as_ref()
            .expect("db")
            .flush()
            .expect("a durable commit");
        chain.utxo_settle_durable();
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            Some(60 * NANOS_PER_SEC)
        );
        assert!(chain.utxo_awaiting_durable.is_empty());
    }

    /// Longer than anything here takes: a step that has not happened by
    /// then never will.
    const NEVER: std::time::Duration = std::time::Duration::from_secs(60);

    /// Each flush a database's observer saw, with the name of the thread
    /// it saw it on.
    type SeenFlushes =
        Arc<std::sync::Mutex<Vec<(Option<String>, dcroxide_database::FlushObservation)>>>;

    /// What [`gated_chain`] hands a test.
    struct GatedChain {
        chain: Chain,
        /// Holds the database's commit thread at its first write while
        /// armed.
        gate: Arc<dcroxide_testutil::gate::GateBackend>,
        /// The storage under the gate, which can lose power.
        power: Arc<dcroxide_testutil::powerloss::PowerLossBackend>,
        seen: SeenFlushes,
    }

    /// A database-backed regnet chain in `dir`, on the test clock, with
    /// background commits on, as in the daemon, and both caches at their
    /// default sizes, which no battery block fills: the only flushes are
    /// the periodic one and those a test asks for.  The storage can hold
    /// the commit thread at its first write and lose power.  What the
    /// open wrote is flushed, and that flush's observation dropped.
    fn gated_chain(dir: &std::path::Path, params: &Params) -> GatedChain {
        use dcroxide_testutil::gate::GateBackend;
        use dcroxide_testutil::powerloss::PowerLossBackend;

        std::fs::create_dir_all(dir).expect("mkdir");
        let power = PowerLossBackend::create(&dir.join("metadata.redb"), true);
        let gate = GateBackend::new(Arc::clone(&power) as dcroxide_database::SharedBackend);
        let mut opts = dcroxide_database::Options::new(dir, params.net.0);
        opts.backend = Some(Arc::clone(&gate) as dcroxide_database::SharedBackend);
        opts.background_commit = true;
        let seen: SeenFlushes = Arc::default();
        {
            let seen = Arc::clone(&seen);
            opts.flush_observer = Some(Arc::new(
                move |obs: &dcroxide_database::FlushObservation| {
                    let thread = std::thread::current().name().map(String::from);
                    seen.lock().expect("seen").push((thread, *obs));
                },
            ));
        }
        let db = dcroxide_database::Database::create(&opts).expect("create database");
        let mut chain = Chain::open(db, params, Hash::ZERO, false, 0).expect("open chain");
        set_test_clock(0);
        use_test_clock(&mut chain);
        let db = chain.db.as_ref().expect("db");
        db.flush().expect("flush what the open wrote");
        seen.lock().expect("seen").clear();
        GatedChain {
            chain,
            gate,
            power,
            seen,
        }
    }

    /// The periodic UTXO cache flush asks the database for a durable
    /// commit and returns while that commit is made on a thread of its
    /// own, held here at its first write: the flush's rows and set state
    /// are written, and the stamp has not moved, since nothing is durable
    /// yet.  Blocks connected meanwhile start no other periodic flush,
    /// though the interval is past.  Once the commit has landed, the next
    /// connect stamps the flush with the time the clock showed throughout
    /// the periodic flush, and the interval counts from there.  The
    /// periodic flush used to end in `Database::flush`, which held the
    /// thread connecting blocks until its commit had synced.
    #[test]
    fn a_periodic_flush_hands_its_commit_over_and_is_stamped_once_it_lands() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let GatedChain {
            mut chain,
            gate,
            seen,
            ..
        } = gated_chain(&dir.path().join("chain"), &params);
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 15, "the battery has a long main chain");
        // Two days on, every block looks old, so the chain never
        // latches to current and forces a flush of its own.
        let fast = now + 48 * 60 * 60;
        let connect = |chain: &mut Chain, block: &MsgBlock| {
            let (_, errs) = chain.process_block(block, fast, &params);
            assert!(errs.is_empty(), "{errs:?}");
        };
        let stamp = |secs: i64| Some(secs * NANOS_PER_SEC);
        let opened_at = chain.utxo_last_flush_hash;

        for block in &blocks[..5] {
            connect(&mut chain, block);
        }
        assert_eq!(chain.utxo_last_flush_hash, opened_at, "nothing was due");

        // The interval is due: the flush is written and its commit
        // handed over, and held.
        set_test_clock(UTXO_PERIODIC_FLUSH_SECS);
        gate.arm();
        connect(&mut chain, &blocks[5]);
        let periodic = blocks[5].header.block_hash();
        assert_eq!(
            chain.utxo_last_flush_hash, periodic,
            "the periodic flush was not written"
        );
        assert_eq!(
            recorded_utxo_set_hash(chain.db.as_ref().expect("db")),
            periodic
        );
        assert!(
            gate.wait_held(NEVER),
            "the periodic flush's commit is under way on a thread of its own"
        );
        assert!(
            !gate.holds_a_length_change(),
            "the commit was stopped growing the file, where no transaction can begin beside it"
        );
        assert!(seen.lock().expect("seen").is_empty(), "a commit landed");
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            stamp(0),
            "a flush was stamped before its commit landed"
        );

        // Past the interval, with the commit held: no flush.
        set_test_clock(UTXO_PERIODIC_FLUSH_SECS + 1);
        assert!(
            !chain.utxo_periodic_flush_due(),
            "a periodic flush is due while the last one's commit is under way"
        );
        for (i, block) in blocks[6..11].iter().enumerate() {
            set_test_clock(UTXO_PERIODIC_FLUSH_SECS + 1 + i as i64);
            connect(&mut chain, block);
        }
        assert_eq!(
            chain.utxo_last_flush_hash, periodic,
            "a periodic flush started while the last one's commit was under way"
        );
        assert_eq!(chain.utxo_last_durable_flush_nanos, stamp(0));

        // The commit lands; the chain counts it at the next connect.
        gate.open();
        chain
            .db
            .as_ref()
            .expect("db")
            .wait_background_commit()
            .expect("the commit landed");
        {
            let seen = seen.lock().expect("seen");
            assert_eq!(seen.len(), 1, "{seen:?}");
            let (thread, obs) = &seen[0];
            assert_eq!(
                thread.as_deref(),
                Some(dcroxide_database::COMMIT_THREAD_NAME)
            );
            assert!(obs.background && !obs.explicit, "{obs:?}");
        }
        assert_eq!(chain.utxo_last_durable_flush_nanos, stamp(0));
        set_test_clock(UTXO_PERIODIC_FLUSH_SECS + 10);
        connect(&mut chain, &blocks[11]);
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            stamp(UTXO_PERIODIC_FLUSH_SECS),
            "the landed flush was not stamped with the clock's reading at the periodic flush"
        );
        assert_eq!(chain.utxo_last_flush_hash, periodic);

        // Due again one interval after it.
        set_test_clock(2 * UTXO_PERIODIC_FLUSH_SECS - 1);
        connect(&mut chain, &blocks[12]);
        assert_eq!(
            chain.utxo_last_flush_hash, periodic,
            "flushed within the interval"
        );
        set_test_clock(2 * UTXO_PERIODIC_FLUSH_SECS);
        connect(&mut chain, &blocks[13]);
        assert_eq!(chain.utxo_last_flush_hash, blocks[13].header.block_hash());
        chain
            .db
            .as_ref()
            .expect("db")
            .wait_background_commit()
            .expect("the commit landed");
        set_test_clock(2 * UTXO_PERIODIC_FLUSH_SECS + 1);
        connect(&mut chain, &blocks[14]);
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            stamp(2 * UTXO_PERIODIC_FLUSH_SECS)
        );
        assert_eq!(seen.lock().expect("seen").len(), 2);
    }

    /// A periodic flush whose commit fails on the database's commit thread
    /// latches the database, and is never stamped: the stamp stays where
    /// it was, no other periodic flush is asked for, and the next connect
    /// is refused, naming the failure.  An unclean stop then leaves the
    /// store as the flush before it did.
    #[test]
    fn a_failed_periodic_commit_never_moves_the_stamp_and_the_next_write_is_refused() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let db_dir = dir.path().join("chain");
        let GatedChain {
            mut chain,
            gate,
            power,
            seen,
        } = gated_chain(&db_dir, &params);
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 6, "the battery has a long main chain");
        let fast = now + 48 * 60 * 60;
        let genesis = chain.best_snapshot().hash;
        for block in &blocks[..5] {
            let (_, errs) = chain.process_block(block, fast, &params);
            assert!(errs.is_empty(), "{errs:?}");
        }

        set_test_clock(UTXO_PERIODIC_FLUSH_SECS);
        gate.arm();
        let (_, errs) = chain.process_block(&blocks[5], fast, &params);
        assert!(errs.is_empty(), "{errs:?}");
        assert!(gate.wait_held(NEVER), "the periodic flush's commit is held");
        power.power_fails_after(0);
        gate.open();
        let db = chain.db.as_ref().expect("db");
        assert!(
            db.is_fatal_settled(),
            "the failed commit latched the database"
        );

        set_test_clock(UTXO_PERIODIC_FLUSH_SECS + 10);
        let (_, errs) = chain.process_block(&blocks[6], fast, &params);
        assert!(
            errs.iter()
                .any(|e| e.kind == RuleErrorKind::UnknownBlock
                    && e.description.contains("power cut")),
            "the next connect was not refused for the failed commit: {errs:?}"
        );
        assert_eq!(chain.utxo_last_durable_flush_nanos, Some(0));
        assert!(
            chain.utxo_periodic_awaiting.is_some(),
            "the failed commit was taken for one that landed"
        );
        assert!(seen.lock().expect("seen").is_empty(), "a commit landed");

        drop(chain);
        power.cut_power();
        let db = dcroxide_database::Database::open(&dcroxide_database::Options::new(
            &db_dir,
            params.net.0,
        ))
        .expect("reopen database");
        let mut best = None;
        db.view(|tx| {
            best = Some(crate::chaindb::db_fetch_best_state(tx).expect("best state"));
            Ok(())
        })
        .expect("read the best state");
        assert_eq!(best.expect("best state").hash, genesis);
        assert_eq!(recorded_utxo_set_hash(&db), genesis);
    }

    /// What the stamp counts is on disk: a periodic flush whose commit has
    /// landed, and been stamped, is what an unclean stop leaves, with the
    /// block connected after it lost, and the chain reopens at its block
    /// with the UTXO set of a chain that was never stopped.
    #[test]
    fn a_stamped_periodic_flush_survives_a_power_cut() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let db_dir = dir.path().join("chain");
        let GatedChain {
            mut chain,
            gate,
            power,
            ..
        } = gated_chain(&db_dir, &params);
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 6, "the battery has a long main chain");
        let fast = now + 48 * 60 * 60;
        let connect = |chain: &mut Chain, block: &MsgBlock| {
            let (_, errs) = chain.process_block(block, fast, &params);
            assert!(errs.is_empty(), "{errs:?}");
        };

        // The reference: the same six blocks on a chain never stopped.
        let ref_dir = tempfile::tempdir().expect("tempdir");
        let ref_opts = dcroxide_database::Options::new(ref_dir.path().join("chain"), params.net.0);
        let ref_db = dcroxide_database::Database::create(&ref_opts).expect("create database");
        let mut reference = Chain::open(ref_db, &params, Hash::ZERO, false, 0).expect("open chain");
        for block in &blocks[..6] {
            connect(&mut reference, block);
        }
        let expected = reference.fetch_utxo_stats().expect("reference stats");

        for block in &blocks[..5] {
            connect(&mut chain, block);
        }
        set_test_clock(UTXO_PERIODIC_FLUSH_SECS);
        gate.arm();
        connect(&mut chain, &blocks[5]);
        assert!(gate.wait_held(NEVER), "the periodic flush's commit is held");
        gate.open();
        chain
            .db
            .as_ref()
            .expect("db")
            .wait_background_commit()
            .expect("the commit landed");
        set_test_clock(UTXO_PERIODIC_FLUSH_SECS + 10);
        connect(&mut chain, &blocks[6]);
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            Some(UTXO_PERIODIC_FLUSH_SECS * NANOS_PER_SEC)
        );
        drop(chain);
        power.cut_power();

        let periodic = blocks[5].header.block_hash();
        let db = dcroxide_database::Database::open(&dcroxide_database::Options::new(
            &db_dir,
            params.net.0,
        ))
        .expect("reopen database");
        assert_eq!(recorded_utxo_set_hash(&db), periodic);
        let mut chain = Chain::open(db, &params, Hash::ZERO, false, 0).expect("reopen chain");
        assert_eq!(
            chain.best_snapshot().hash,
            periodic,
            "the block after the periodic flush was durable, or the flush was not"
        );
        assert_eq!(chain.fetch_utxo_stats().expect("stats"), expected);
    }

    /// A chain without a database whose backend, cache and a view over
    /// them hold every combination a commit meets, built the same way
    /// for the same seed.
    ///
    /// Per outpoint the backend holds a row or not; the cache holds
    /// nothing, a clean copy of the row, an entry the backend has never
    /// seen, a changed copy of the row, a spent tombstone or an absent
    /// marker; and the view holds nothing or an entry in one of the
    /// states a commit handles.  A zero-confirmation spend sits only
    /// over a cache slot without an unspent entry, since a commit stops
    /// on any other (dcrd `utxocache.go:602-606`, since `22fd2431`).
    fn chain_and_view_to_commit(seed: u64) -> (Chain, UtxoView) {
        use crate::utxoentry::{
            UTXO_STATE_FRESH, UTXO_STATE_MODIFIED, UTXO_STATE_SPENT, UTXO_STATE_SPENT_BY_ZERO_CONF,
        };

        let mut rng = dcroxide_testutil::SplitMix64(seed);
        let entry = |n: u64, state: u8| {
            let mut entry = UtxoEntry::new(
                n as i64,
                alloc::vec![0x51; 1 + (n % 40) as usize],
                (n % 7) as u32,
                0,
                0,
                false,
                false,
                dcroxide_stake::TxType::Regular,
                None,
            );
            entry.set_state_bits(state);
            entry
        };

        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let mut view = UtxoView::new();
        let mut cached_size = 0u64;
        let mut hash = [0u8; 32];
        for n in 0..600u64 {
            // Three outputs to a transaction, so keys differ in the
            // index and the tree alone too.
            if n % 3 == 0 {
                rng.fill(&mut hash);
            }
            let outpoint = OutPoint {
                hash: Hash(hash),
                index: (n % 3) as u32,
                tree: (n % 2) as i8,
            };
            let key = (outpoint.hash.0, outpoint.index, outpoint.tree);

            let in_backend = rng.below(2) == 0;
            if in_backend {
                chain.utxo_backend.insert(key, entry(n, 0));
            }
            let cached = match (rng.below(6), in_backend) {
                (0, _) => None,
                (1, true) => Some(Some(entry(n, 0))),
                (2, true) => Some(Some(entry(n + 1000, UTXO_STATE_MODIFIED))),
                (3, true) => Some(Some(entry(n, UTXO_STATE_MODIFIED | UTXO_STATE_SPENT))),
                (4, false) => Some(Some(entry(n, UTXO_STATE_MODIFIED | UTXO_STATE_FRESH))),
                (5, false) => Some(None),
                _ => None,
            };
            let cached_unspent = matches!(&cached, Some(Some(entry)) if !entry.is_spent());
            if let Some(cached) = cached {
                cached_size += cached.as_ref().map_or(0, utxo_entry_size);
                chain.utxo_cache.get_mut().insert(key, cached);
            }

            let view_state = match rng.below(8) {
                0 => continue,
                1 => 0,
                2 => UTXO_STATE_SPENT,
                3 => UTXO_STATE_MODIFIED,
                4 => UTXO_STATE_MODIFIED | UTXO_STATE_FRESH,
                5 if !cached_unspent => {
                    UTXO_STATE_MODIFIED | UTXO_STATE_SPENT | UTXO_STATE_SPENT_BY_ZERO_CONF
                }
                // Over a spent tombstone too, which the cache leaves
                // as it is.
                _ => UTXO_STATE_MODIFIED | UTXO_STATE_SPENT,
            };
            view.insert_entry(&outpoint, entry(n + 2000, view_state));
        }
        chain.utxo_total_entry_size.set(cached_size);
        (chain, view)
    }

    /// What a chain's UTXO state is made of, for comparing two chains.
    fn utxo_state_of(chain: &Chain) -> impl PartialEq + core::fmt::Debug {
        (
            chain
                .utxo_cache
                .borrow()
                .iter()
                .map(|(key, entry)| (key.0, entry.clone()))
                .collect::<BTreeMap<_, _>>(),
            chain.utxo_backend.clone(),
            chain.utxo_total_entry_size.get(),
            chain.utxo_cache_hits.get(),
            chain.utxo_cache_misses.get(),
        )
    }

    /// Committing a view leaves the cache, its accounting and the view
    /// exactly as the commit that searched the view did: that one
    /// copied the view's keys, looked each entry up again, removed it
    /// and applied it to the cache, in outpoint key order (dcrd
    /// `UtxoCache.Commit`, `utxocache.go:552-634`).  The flush that
    /// follows then writes the same rows.
    #[test]
    fn committing_a_view_leaves_the_cache_as_the_searching_commit_did() {
        let mut tally = [0usize; 3];
        for seed in 1..=4 {
            let (mut chain, mut view) = chain_and_view_to_commit(seed);
            let (mut reference, mut reference_view) = chain_and_view_to_commit(seed);
            assert!(
                utxo_state_of(&chain) == utxo_state_of(&reference),
                "seed {seed}: the two chains start alike"
            );
            let in_view = view.entries().count();

            chain.commit_view(&mut view);

            let keys: Vec<OutPointKey> = reference_view.entries().map(|(key, _)| *key).collect();
            let mut applied = 0;
            for key in keys {
                let outpoint = OutPoint {
                    hash: Hash(key.0),
                    index: key.1,
                    tree: key.2,
                };
                let entry = reference_view.lookup_entry(&outpoint).expect("present");
                if !entry.is_modified() {
                    continue;
                }
                let entry = entry.clone();
                reference_view.remove_entry(&outpoint);
                if entry.is_spent_by_zero_conf() {
                    continue;
                }
                applied += 1;
                if entry.is_spent() {
                    reference.cache_spend_entry(key);
                } else {
                    // No disconnect ran in these views.
                    reference.cache_add_entry(key, entry, false);
                }
            }

            assert_eq!(
                utxo_state_of(&chain),
                utxo_state_of(&reference),
                "seed {seed}: the cache after the commit"
            );
            assert!(
                view.entries().eq(reference_view.entries()),
                "seed {seed}: what stays in the view"
            );
            let stayed = view.entries().count();
            tally[0] += applied;
            tally[1] += stayed;
            tally[2] += in_view - applied - stayed;

            // Flush rows are emitted in outpoint key order.
            let flushed: Vec<OutPointKey> = utxo_flush_rows(&chain.utxo_cache.borrow())
                .map(|(op, _)| (op.hash.0, op.index, op.tree))
                .collect();
            assert!(
                flushed.windows(2).all(|pair| pair[0] < pair[1]),
                "seed {seed}: flush rows are not in outpoint key order"
            );

            let tip = hash_of(seed as u8);
            chain.flush_utxo_cache(tip, 5).expect("flush");
            reference.flush_utxo_cache(tip, 5).expect("flush");
            assert_eq!(
                utxo_state_of(&chain),
                utxo_state_of(&reference),
                "seed {seed}: the backend and the cache after the flush"
            );
        }
        // Changes applied, entries kept, zero-confirmation spends
        // dropped: the seeds exercised all three.
        assert!(tally.iter().all(|&entries| entries >= 200), "{tally:?}");
    }

    /// The fresh bit a commit gives an output that a disconnect in the
    /// view marked spent and a later transaction of the view added
    /// again.  P = [coinbase, T] is disconnected and T added again, as
    /// a block that disapproves P and reincludes T does.  Over a
    /// missing slot the entry is not fresh, whether or not the backend
    /// holds P's row, so a spend before the next flush deletes that
    /// row, and a delete of a row the backend lacks changes nothing.
    /// Over an explicit spent marker or a cached copy the commit
    /// follows dcrd's `addEntry`, and so does it for an output no
    /// disconnect touched and for the input the disconnect restored,
    /// which are fresh over a missing slot.
    #[test]
    fn an_output_a_disconnect_marked_spent_is_not_fresh_over_a_missing_slot() {
        use crate::utxoentry::{UTXO_STATE_MODIFIED, UTXO_STATE_SPENT};
        use dcroxide_wire::{TxIn, TxOut};

        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let op_true = |value: i64| TxOut {
            value,
            version: 0,
            pk_script: alloc::vec![0x51],
        };
        let spend_of = |previous_out_point: OutPoint, value_in: i64| TxIn {
            previous_out_point,
            sequence: u32::MAX,
            value_in,
            block_height: 1,
            block_index: 1,
            signature_script: Vec::new(),
        };
        let x = OutPoint {
            hash: hash_of(1),
            index: 0,
            tree: 0,
        };
        let coinbase = MsgTx {
            tx_in: alloc::vec![spend_of(
                OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: 0,
                },
                0,
            )],
            tx_out: alloc::vec![op_true(0)],
            ..MsgTx::default()
        };
        let t = MsgTx {
            tx_in: alloc::vec![spend_of(x, 4_000)],
            tx_out: alloc::vec![op_true(1_000); 4],
            ..MsgTx::default()
        };
        // An output of the block that adds T again, which no disconnect
        // touched.
        let u = MsgTx {
            tx_in: alloc::vec![spend_of(OutPoint { index: 1, ..x }, 500)],
            tx_out: alloc::vec![op_true(500)],
            ..MsgTx::default()
        };
        let (mut header, _) = BlockHeader::from_bytes(&[0u8; 180]).expect("zero header");
        header.height = 10;
        let p = MsgBlock {
            header,
            transactions: alloc::vec![coinbase, t.clone()],
            stransactions: Vec::new(),
        };
        let t_out = |index: u32| (t.tx_hash().0, index, 0i8);
        let u_out = (u.tx_hash().0, 0, 0i8);
        let x_key = (x.hash.0, x.index, x.tree);
        let row = |height: u32| {
            UtxoEntry::new(
                1_000,
                alloc::vec![0x51],
                height,
                1,
                0,
                false,
                false,
                dcroxide_stake::TxType::Regular,
                None,
            )
        };

        // T:0 and T:2 are P's rows; T:1 and T:3 never reached the
        // backend.  The cache holds P's T:2, a marker for T:1, and
        // nothing for T:0, T:3, U:0 or X.
        chain.utxo_backend.insert(t_out(0), row(10));
        chain.utxo_backend.insert(t_out(2), row(10));
        chain.utxo_cache.get_mut().insert(t_out(1), None);
        chain.utxo_cache.get_mut().insert(t_out(2), Some(row(10)));
        chain.utxo_total_entry_size.set(utxo_entry_size(&row(10)));

        let mut view = UtxoView::new();
        let stxo = crate::utxoview::entry_to_spent_tx_out(&UtxoEntry::new(
            4_000,
            alloc::vec![0x51],
            1,
            1,
            0,
            false,
            false,
            dcroxide_stake::TxType::Regular,
            None,
        ));
        let hashes = crate::utxoview::collect_tx_hashes(&p.transactions);
        view.disconnect_transactions(&p, &hashes, &[stxo], false, false)
            .expect("disconnect P's regular tree");
        view.add_tx_outs(&t, 11, 1, false);
        view.add_tx_outs(&u, 11, 2, false);
        assert_eq!(
            view.clone().take_disconnected_outs().len(),
            4,
            "a copy keeps the record of T's outputs"
        );
        chain.commit_view(&mut view);
        assert!(
            view.take_disconnected_outs().is_empty(),
            "the commit clears the record"
        );

        let fresh = |chain: &Chain, key: OutPointKey| {
            let cache = chain.utxo_cache.borrow();
            let entry = cache
                .get(&key)
                .and_then(Option::as_ref)
                .expect("the commit added the entry");
            assert!(!entry.is_spent(), "{key:?} is unspent");
            entry.is_fresh()
        };
        assert!(!fresh(&chain, t_out(0)), "T:0, no slot, P's row");
        assert!(fresh(&chain, t_out(1)), "T:1, an explicit spent marker");
        assert!(!fresh(&chain, t_out(2)), "T:2, P's copy cached");
        assert!(fresh(&chain, t_out(3)), "T:3, no slot, no row");
        assert!(fresh(&chain, u_out), "U:0, which no disconnect touched");
        assert!(fresh(&chain, x_key), "X, the input the disconnect restored");

        // Spend T's outputs and U's before the next flush.
        let mut spends = UtxoView::new();
        for key in [t_out(0), t_out(1), t_out(2), t_out(3), u_out] {
            let mut entry = row(11);
            entry.set_state_bits(UTXO_STATE_MODIFIED | UTXO_STATE_SPENT);
            let outpoint = OutPoint {
                hash: Hash(key.0),
                index: key.1,
                tree: key.2,
            };
            spends.insert_entry(&outpoint, entry);
        }
        chain.commit_view(&mut spends);
        chain.flush_utxo_cache(hash_of(9), 11).expect("flush");
        for key in [t_out(0), t_out(1), t_out(2), t_out(3), u_out] {
            assert!(
                !chain.utxo_backend.contains_key(&key),
                "{key:?} was spent, but the backend still holds its row"
            );
        }
        assert!(
            chain.utxo_backend.contains_key(&x_key),
            "the flush wrote the restored X"
        );
    }

    /// A forced flush whose durable database flush fails returns the
    /// error and leaves the durable-flush stamp where it was: the rows
    /// did not reach the disk, so the periodic interval still counts
    /// from the last flush that did.  The storage under the metadata
    /// store refuses every write and sync from the flush on, as a
    /// device that lost power would.
    #[test]
    fn a_utxo_flush_whose_durable_commit_fails_does_not_move_the_stamp() {
        use dcroxide_testutil::powerloss::PowerLossBackend;

        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let db_dir = dir.path().join("chain");
        std::fs::create_dir_all(&db_dir).expect("mkdir");
        let backend = PowerLossBackend::create(&db_dir.join("metadata.redb"), true);
        let mut opts = dcroxide_database::Options::new(&db_dir, params.net.0);
        opts.backend = Some(Arc::clone(&backend) as dcroxide_database::SharedBackend);
        let (mut chain, flushes) = size_limited_chain(&mut opts, &params);
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 3, "the battery has a long main chain");
        // Two days on, every block looks old, so the chain never
        // latches to current and forces a flush of its own.
        let fast = now + 48 * 60 * 60;
        let durable = || flushes.load(Ordering::SeqCst);
        let base = durable();
        for block in &blocks[..3] {
            let (_, errs) = chain.process_block(block, fast, &params);
            assert!(errs.is_empty(), "{errs:?}");
        }
        assert_eq!(durable(), base, "a size-triggered flush was durable");

        // gettxoutsetinfo's flush, ten seconds on, with the power out:
        // its transaction commits to the write cache and its durable
        // flush fails.
        set_test_clock(10);
        backend.power_fails_after(0);
        let err = chain
            .flush_utxo_cache_for_stats()
            .expect_err("the durable flush must fail");
        assert!(backend.power_failed(), "the failure was the storage's");
        assert!(
            matches!(err, crate::chaindb::ChainDbError::Db(_)),
            "{err:?}"
        );
        assert_eq!(
            chain.utxo_last_durable_flush_nanos,
            Some(0),
            "a flush that did not reach the disk moved the stamp"
        );
    }

    /// An unclean stop after a UTXO cache flush that was not durable
    /// leaves the utxo set state one flush behind the best state, with
    /// the rows that belong to it, and the next open replays the block
    /// between them.
    ///
    /// The database's write cache is given no room here, so each commit
    /// first makes every commit before it durable and the unclean stop
    /// loses exactly the last transaction, which is the tip's UTXO
    /// flush.  Every durable state is such a prefix of the commit
    /// order; this is the shortest one a flush can be lost to.
    #[test]
    fn a_utxo_flush_lost_in_an_unclean_stop_is_replayed_on_reopen() {
        let params = dcroxide_chaincfg::regnet_params();
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() >= 40, "the battery has a long main chain");
        let blocks = &blocks[..40];
        let (parent_hash, tip_hash) = (
            blocks[38].header.block_hash(),
            blocks[39].header.block_hash(),
        );
        // Two days on, every block looks old, so the chain never
        // latches to current and forces a flush of its own.
        let fast = now + 48 * 60 * 60;

        // The reference: the same blocks, flushed at the tip by the
        // stats.
        let dir_a = tempfile::tempdir().expect("tempdir");
        let opts_a = dcroxide_database::Options::new(dir_a.path().join("chain"), params.net.0);
        let db_a = dcroxide_database::Database::create(&opts_a).expect("create database");
        let mut reference = Chain::open(db_a, &params, Hash::ZERO, false, 0).expect("open chain");
        for block in blocks {
            let (_, errs) = reference.process_block(block, fast, &params);
            assert!(errs.is_empty(), "{errs:?}");
        }
        let expected = reference.fetch_utxo_stats().expect("reference stats");
        assert!(expected.utxos > 0, "the blocks leave a utxo set");

        // The crash run: every connect flushes the UTXO cache, no flush
        // is durable, and the chain and its database are dropped with
        // neither a flush nor a close.
        let dir_b = tempfile::tempdir().expect("tempdir");
        let mut opts_b = dcroxide_database::Options::new(dir_b.path().join("chain"), params.net.0);
        opts_b.cache_max_size = 0;
        let (mut chain, _flushes) = size_limited_chain(&mut opts_b, &params);
        for block in blocks {
            let (_, errs) = chain.process_block(block, fast, &params);
            assert!(errs.is_empty(), "{errs:?}");
        }
        assert_eq!(chain.utxo_last_durable_flush_nanos, Some(0));
        assert_eq!(
            recorded_utxo_set_hash(chain.db.as_ref().expect("db")),
            tip_hash,
            "the tip's flush was made"
        );
        drop(chain);

        // What reached the disk: the tip's connect, and the utxo set as
        // of its parent.
        let db = dcroxide_database::Database::open(&opts_b).expect("reopen database");
        let mut best = None;
        db.view(|tx| {
            best = Some(crate::chaindb::db_fetch_best_state(tx).expect("best state"));
            Ok(())
        })
        .expect("read the best state");
        assert_eq!(best.expect("best state").hash, tip_hash);
        assert_eq!(
            recorded_utxo_set_hash(&db),
            parent_hash,
            "the tip's flush was durable when it returned"
        );

        // The open replays the tip into the utxo set.
        let mut chain = Chain::open(db, &params, Hash::ZERO, false, 0).expect("reopen chain");
        assert_eq!(chain.best_snapshot().hash, tip_hash);
        assert_eq!(
            chain.fetch_utxo_stats().expect("caught-up stats"),
            expected,
            "the replayed utxo set is the reference's"
        );
    }

    /// `e955dc91` (`TestDisconnectBestStateWorkSum`): disconnecting the
    /// tip block must persist the new tip's (`parent`'s) cumulative work
    /// sum in `best_state`, not the disconnected block's work sum.
    #[test]
    fn disconnect_best_state_stores_parent_work_sum() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let db = dcroxide_database::Database::create(&opts).expect("create");
        let mut chain = Chain::open(db, &params, Hash::ZERO, false, 0).expect("open");

        let expect_stored_work_sum = |chain: &Chain, label: &str| {
            let tip_id = chain.best_chain.tip().expect("tip");
            let tip_node = chain.store.node(tip_id);
            let mut best = None;
            chain
                .db
                .as_ref()
                .expect("db")
                .view(|tx| {
                    best = Some(crate::chaindb::db_fetch_best_state(tx).expect("best state"));
                    Ok(())
                })
                .expect("view");
            let best = best.expect("best state");
            assert_eq!(best.hash, tip_node.hash, "{label}: stored hash");
            assert_eq!(
                best.work_sum, tip_node.work_sum,
                "{label}: stored work sum must match new tip"
            );
        };

        expect_stored_work_sum(&chain, "genesis");
        let (now, blocks) = tip_extensions(2);
        for (i, block) in blocks.iter().enumerate() {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "block {i}: {errs:?}");
            expect_stored_work_sum(&chain, &format!("after connect {i}"));
        }

        // Invalidate the tip so it is disconnected without connecting
        // another block, leaving blocks[0] as the new tip.
        let tip_hash = blocks[1].header.block_hash();
        let parent_hash = blocks[0].header.block_hash();
        let errs = chain.invalidate_block(&tip_hash, now, &params);
        assert!(errs.is_empty(), "invalidate tip: {errs:?}");
        assert_eq!(chain.best_snapshot().hash, parent_hash);
        expect_stored_work_sum(&chain, "after disconnect");
    }

    /// A flush of the UTXO cache hands the database its rows in
    /// ascending order of the keys they are stored under, the deletes
    /// among the puts.  A database transaction stages a row whose key
    /// sorts above every row it has staged without a search for that key
    /// among them, so a flush is staged without those searches for as
    /// long as this order holds.  The cache is walked by hash, then
    /// output index, then tree, and a row's key is the hash, then the
    /// tree, then the index, the last two as variable-length quantities
    /// (dcrd `outpointKey`).  The two orders part only within one hash:
    /// between index 16,511 and index 16,512, whose longer encoding
    /// sorts below the shorter one, and between outputs in both trees.
    #[test]
    fn a_utxo_flush_stages_its_rows_in_ascending_key_order() {
        use crate::utxoentry::{UTXO_STATE_FRESH, UTXO_STATE_MODIFIED};

        let entry = |state: u8| {
            let mut entry = UtxoEntry::new(
                1_000,
                alloc::vec![0x51],
                10,
                1,
                0,
                false,
                false,
                dcroxide_stake::TxType::Regular,
                None,
            );
            entry.set_state_bits(state);
            entry
        };
        let row_keys = |cache: &UtxoCacheMap| -> Vec<Vec<u8>> {
            utxo_flush_rows(cache)
                .map(|(outpoint, _)| crate::utxoio::outpoint_key(&outpoint))
                .collect()
        };

        // Hashes that differ in their first byte, in their last and in
        // between, each with outputs on both sides of every step in the
        // length of an index's encoding below 16,512, and every hash in
        // one tree.  The cache is filled from its greatest key down, in
        // every state an entry can be flushed or passed over in.
        let mut hashes = [
            [0x00; 32], [0x00; 32], [0x00; 32], [0x7f; 32], [0x80; 32], [0xff; 32],
        ];
        hashes[1][31] = 0x01;
        hashes[2][15] = 0x01;
        let indices = [0u32, 1, 127, 128, 255, 256, 16_383, 16_384, 16_511];
        let mut cache = UtxoCacheMap::default();
        let (mut puts, mut deletes) = (0usize, 0usize);
        for (h, hash) in hashes.iter().enumerate().rev() {
            for (i, index) in indices.iter().enumerate().rev() {
                let slot = match (h + i) % 5 {
                    // A marker for an output the backend does not hold
                    // and an entry as it was loaded: not rows.
                    0 => None,
                    1 => Some(entry(0)),
                    2 => {
                        deletes += 1;
                        let mut spent = entry(0);
                        spent.spend();
                        Some(spent)
                    }
                    3 => {
                        puts += 1;
                        Some(entry(UTXO_STATE_MODIFIED))
                    }
                    _ => {
                        puts += 1;
                        Some(entry(UTXO_STATE_MODIFIED | UTXO_STATE_FRESH))
                    }
                };
                cache.insert((*hash, *index, (h % 2) as i8), slot);
            }
        }
        assert!(
            puts >= 10 && deletes >= 10,
            "{puts} puts, {deletes} deletes"
        );
        let rows: Vec<bool> = utxo_flush_rows(&cache)
            .map(|(_, entry)| entry.is_some())
            .collect();
        assert_eq!(rows.iter().filter(|put| **put).count(), puts);
        assert_eq!(rows.iter().filter(|put| !**put).count(), deletes);
        let keys = row_keys(&cache);
        assert_eq!(keys.len(), puts + deletes);
        for pair in keys.windows(2) {
            assert!(pair[0] < pair[1], "{:02x?} then {:02x?}", pair[0], pair[1]);
        }

        // Where the orders part, the later row sorts below the earlier.
        let parted: [[OutPointKey; 2]; 2] = [
            [([0x11; 32], 16_511, 0), ([0x11; 32], 16_512, 0)],
            [([0x11; 32], 0, 1), ([0x11; 32], 1, 0)],
        ];
        for pair in parted {
            let mut cache = UtxoCacheMap::default();
            for key in pair {
                cache.insert(key, Some(entry(UTXO_STATE_MODIFIED)));
            }
            let keys = row_keys(&cache);
            assert_eq!(keys.len(), 2, "{pair:?}");
            assert!(keys[0] > keys[1], "{pair:?}");
        }
    }

    /// A block that extends the tip is attached, and announced, as the
    /// `blocks` mirror's own copy, together with its parent's, not as
    /// fresh copies of either: dcrd shares one `*dcrutil.Block` from its
    /// recent block cache and reuses the fork block as the first
    /// parent (`chain.go:1140-1172`).  The port deep-copied both out of
    /// the mirror for every connect (review finding B2-p#4).
    #[test]
    fn connecting_a_block_shares_the_mirrored_block_and_parent() {
        type Connected = Vec<(Arc<MsgBlock>, Arc<MsgBlock>)>;

        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let connected: Arc<std::sync::Mutex<Connected>> = Arc::default();
        let sink = Arc::clone(&connected);
        chain.set_notification_callback(Box::new(move |ntfn| {
            if let Notification::BlockConnected(data) = ntfn {
                sink.lock()
                    .expect("sink")
                    .push((Arc::clone(&data.block), Arc::clone(&data.parent_block)));
            }
        }));

        let mut now = 0;
        let mut checked = 0;
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "now" => now = f[1].parse().expect("now"),
                "accept" => {
                    let (block, _) =
                        MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4])).expect("block");
                    let before = chain.best_chain.tip();
                    let (_, errs) = chain.process_block(&block, now, &params);
                    assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                    let last = core::mem::take(&mut *connected.lock().expect("connected")).pop();
                    let tip = chain.best_chain.tip().expect("tip");
                    if chain.store.node(tip).parent != before {
                        continue;
                    }
                    let parent = before.expect("parent");
                    let (block_arc, parent_arc) = last.expect("a connect notification");
                    let mirrored = |id: NodeId| &chain.blocks[&chain.store.node(id).hash.0];
                    assert!(
                        Arc::ptr_eq(&block_arc, mirrored(tip)),
                        "{}: the connected block is a copy of the mirror's",
                        f[1]
                    );
                    assert!(
                        Arc::ptr_eq(&parent_arc, mirrored(parent)),
                        "{}: the connected block's parent is a copy of the mirror's",
                        f[1]
                    );
                    checked += 1;
                    if checked == 20 {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert_eq!(checked, 20, "the battery extends the tip often enough");
    }

    /// The connect takes the filed transaction hashes for the very
    /// allocation they were filed with and for nothing else: not for an
    /// equal block in another allocation, not for a block with the same
    /// header -- so the same block hash -- and other transactions, and
    /// not for another block.  Nothing is keyed by block hash.  The
    /// block hash filed with them is handed out by the same rule, and so
    /// are the counts of signature operations and the classification of
    /// the transactions filed with them.
    #[test]
    fn hashes_are_only_reused_for_the_very_block_they_were_filed_with() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);

        // Two blocks of the battery: the first with a stake tree, and
        // the one after it.
        let mut accepted = include_str!("../tests/data/fullblock_vectors.txt")
            .lines()
            .map(|line| line.split(' ').collect::<Vec<&str>>())
            .filter(|f| f[0] == "accept")
            .map(|f| {
                MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4]))
                    .expect("block")
                    .0
            })
            .skip_while(|block| block.stransactions.is_empty());
        let a = accepted.next().expect("a block with a stake tree");
        let b = accepted.next().expect("the block after it");

        let filed = Arc::new(BlockTxHashes::compute(&a));
        let arc_a = Arc::new(a.clone());
        let hash_a = a.header.block_hash();
        let counts_a = BlockSigOps::compute(&a);
        let types_a = Arc::new(BlockTxTypes::compute(&a));
        chain.accepted_tx_hashes = Some(AcceptedHashes {
            block: Arc::clone(&arc_a),
            tx_hashes: Arc::clone(&filed),
            block_hash: hash_a,
            lottery_iv: None,
            sig_ops: Some(counts_a),
            tx_types: Arc::clone(&types_a),
            reg_outputs_stake_op_clean: None,
            speculative_filter: None,
        });

        // The very allocation: the filed hashes, and nothing is hashed.
        let got = chain.tx_hashes_for(&arc_a);
        assert!(Arc::ptr_eq(&got, &filed));
        assert_eq!(chain.tx_hash_recomputes, 0);
        let headers_hashed = dcroxide_wire::header_hashes_on_this_thread();
        assert_eq!(chain.accepted_block_hash(&arc_a), Some(hash_a));
        assert_eq!(
            dcroxide_wire::header_hashes_on_this_thread(),
            headers_hashed
        );
        assert_eq!(chain.accepted_block_sig_ops(&arc_a), Some(counts_a));
        let classified = crate::blockhashes::BLOCKS_CLASSIFIED.get();
        let types = chain.accepted_block_tx_types(&arc_a).expect("filed types");
        assert!(Arc::ptr_eq(&types, &types_a));
        assert!(Arc::ptr_eq(&chain.tx_types_for(&arc_a), &types_a));
        assert_eq!(crate::blockhashes::BLOCKS_CLASSIFIED.get(), classified);

        // An equal block in another allocation: equal hashes, computed
        // again, and no block hash is handed out for it, nor the filed
        // classification: the connect classifies it again.
        let got = chain.tx_hashes_for(&Arc::new(a.clone()));
        assert!(!Arc::ptr_eq(&got, &filed));
        assert_eq!(*got, *filed);
        assert_eq!(chain.tx_hash_recomputes, 1);
        assert_eq!(chain.accepted_block_hash(&Arc::new(a.clone())), None);
        assert_eq!(chain.accepted_block_sig_ops(&Arc::new(a.clone())), None);
        assert!(
            chain
                .accepted_block_tx_types(&Arc::new(a.clone()))
                .is_none()
        );
        let types = chain.tx_types_for(&Arc::new(a.clone()));
        assert!(!Arc::ptr_eq(&types, &types_a));
        assert_eq!(*types, *types_a);
        assert_eq!(
            crate::blockhashes::BLOCKS_CLASSIFIED.get(),
            classified.wrapping_add(1)
        );

        // The same header, hence the same block hash, over one stake
        // transaction fewer.
        let mut shorter = a.clone();
        shorter.stransactions.pop();
        assert_eq!(shorter.header.block_hash(), a.header.block_hash());
        let got = chain.tx_hashes_for(&Arc::new(shorter.clone()));
        assert_eq!(*got, BlockTxHashes::compute(&shorter));
        assert_ne!(*got, *filed);
        assert_eq!(chain.tx_hash_recomputes, 2);

        // The same header over the same number of transactions, one of
        // them altered: the case a length check alone would let through.
        let mut altered = a.clone();
        altered.transactions[0].lock_time ^= 1;
        assert_eq!(altered.header.block_hash(), a.header.block_hash());
        assert!(filed.fits(&altered) && !filed.is_for(&altered));
        let got = chain.tx_hashes_for(&Arc::new(altered.clone()));
        assert_eq!(*got, BlockTxHashes::compute(&altered));
        assert_ne!(*got, *filed);
        assert_eq!(chain.tx_hash_recomputes, 3);
        assert_eq!(chain.accepted_block_hash(&Arc::new(altered.clone())), None);
        assert_eq!(
            chain.accepted_block_sig_ops(&Arc::new(altered.clone())),
            None
        );
        assert!(chain.accepted_block_tx_types(&Arc::new(altered)).is_none());

        // Another block.
        let got = chain.tx_hashes_for(&Arc::new(b.clone()));
        assert_eq!(*got, BlockTxHashes::compute(&b));
        assert_eq!(chain.tx_hash_recomputes, 4);
        assert_eq!(chain.accepted_block_hash(&Arc::new(b.clone())), None);
        assert_eq!(chain.accepted_block_sig_ops(&Arc::new(b.clone())), None);
        assert!(
            chain
                .accepted_block_tx_types(&Arc::new(b.clone()))
                .is_none()
        );
        assert_eq!(
            *chain.tx_types_for(&Arc::new(b.clone())),
            BlockTxTypes::compute(&b)
        );

        // None of that disturbed the slot.
        assert!(Arc::ptr_eq(&chain.tx_hashes_for(&arc_a), &filed));
        assert_eq!(chain.tx_hash_recomputes, 4);
        assert_eq!(chain.accepted_block_hash(&arc_a), Some(hash_a));
        assert_eq!(chain.accepted_block_sig_ops(&arc_a), Some(counts_a));
        assert!(Arc::ptr_eq(&chain.tx_types_for(&arc_a), &types_a));

        // Hashes filed for a block that arrived without counts hand out
        // none, for that very allocation too.
        chain.accepted_tx_hashes = Some(AcceptedHashes {
            block: Arc::clone(&arc_a),
            tx_hashes: Arc::clone(&filed),
            block_hash: hash_a,
            lottery_iv: None,
            sig_ops: None,
            tx_types: Arc::clone(&types_a),
            reg_outputs_stake_op_clean: None,
            speculative_filter: None,
        });
        assert_eq!(chain.accepted_block_hash(&arc_a), Some(hash_a));
        assert_eq!(chain.accepted_block_sig_ops(&arc_a), None);

        // With nothing filed, every block is hashed.
        chain.accepted_tx_hashes = None;
        let got = chain.tx_hashes_for(&arc_a);
        assert!(!Arc::ptr_eq(&got, &filed));
        assert_eq!(*got, *filed);
        assert_eq!(chain.tx_hash_recomputes, 5);
        assert_eq!(chain.accepted_block_hash(&arc_a), None);
        assert_eq!(chain.accepted_block_sig_ops(&arc_a), None);
        assert!(chain.accepted_block_tx_types(&arc_a).is_none());
        assert!(!Arc::ptr_eq(&chain.tx_types_for(&arc_a), &types_a));
    }

    /// The network's genesis block, and the hashes of a block with one
    /// more stake transaction.
    fn genesis_and_another_shape(params: &Params) -> (Arc<MsgBlock>, BlockTxHashes) {
        let genesis = params.genesis_block.clone();
        let mut other = genesis.clone();
        other.stransactions.push(other.transactions[0].clone());
        (Arc::new(genesis), BlockTxHashes::compute(&other))
    }

    /// The chain's connect refuses hashes that are not its block's, with
    /// `assert_for`'s own message and before anything else.
    #[test]
    #[should_panic(expected = "transaction hashes are not one per transaction")]
    fn the_chain_connect_refuses_hashes_of_another_shape() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let (genesis, wrong) = genesis_and_another_shape(&params);
        let tip = chain.best_chain.tip().expect("tip");
        let mut view = UtxoView::new();
        let filter =
            dcroxide_gcs::blockcf2::regular(&genesis, &crate::validate::ViewScripts(&view))
                .expect("filter");
        let _ = chain.connect_block_with_hashes(
            tip,
            &genesis,
            &genesis,
            Arc::new(wrong),
            &mut view,
            &[],
            0,
            Arc::new(filter),
            None,
            &params,
        );
    }

    /// A chain whose tip is the parent of the battery's first block that
    /// spends outputs, with what a connect of that block takes: the
    /// tip's node, the block, its parent, a view, a filter, and the
    /// number of outputs the block spends.  The node is the tip's, which
    /// has a parent as the block's own would; the connect reads no more
    /// of it before it checks the spend journal, and the view and the
    /// filter are not read before that either.
    #[allow(clippy::type_complexity)]
    fn before_the_first_spending_block() -> (
        Params,
        Chain,
        NodeId,
        Arc<MsgBlock>,
        Arc<MsgBlock>,
        UtxoView,
        FilterV2,
        usize,
    ) {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let (now, blocks) = tip_extensions(40);
        let at = blocks
            .iter()
            .position(|block| count_spent_outputs(block) > 0)
            .expect("the battery spends outputs early");
        for block in &blocks[..at] {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "{errs:?}");
        }
        let tip = chain.best_chain.tip().expect("tip");
        let view = UtxoView::new();
        let filter = dcroxide_gcs::blockcf2::regular(
            &params.genesis_block,
            &crate::validate::ViewScripts(&view),
        )
        .expect("filter");
        let block = Arc::new(blocks[at].clone());
        let parent = Arc::new(blocks[at - 1].clone());
        let count = count_spent_outputs(&block);
        (params, chain, tip, block, parent, view, filter, count)
    }

    /// The chain's connect refuses a spend journal that does not hold
    /// one entry for each output the block spends (dcrd's panic,
    /// `chain.go:604-609`), when it counts them itself.
    #[test]
    #[should_panic(expected = "provided stxos do not match the outputs the block spends")]
    fn the_chain_connect_refuses_a_spend_journal_of_another_length() {
        let (params, mut chain, tip, block, parent, mut view, filter, _) =
            before_the_first_spending_block();
        let _ = chain.connect_block(tip, &block, &parent, &mut view, Vec::new(), filter, &params);
    }

    /// The same refusal when the connect is handed the block's count.
    #[test]
    #[should_panic(expected = "provided stxos do not match the outputs the block spends")]
    fn the_chain_connect_holds_the_spend_journal_to_the_count_it_is_handed() {
        let (params, mut chain, tip, block, parent, mut view, filter, count) =
            before_the_first_spending_block();
        let _ = chain.connect_block_with_hashes(
            tip,
            &block,
            &parent,
            Arc::new(BlockTxHashes::compute(&block)),
            &mut view,
            &[],
            count,
            Arc::new(filter),
            None,
            &params,
        );
    }

    /// The count the connect is handed must be its block's.  Recounting
    /// is what handing it over saves, so only a debug build compares
    /// the two, here with a journal that fits the count handed over.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "the count passed is not the number of outputs the block spends")]
    fn the_chain_connect_refuses_a_count_that_is_not_its_blocks() {
        let (params, mut chain, tip, block, parent, mut view, filter, count) =
            before_the_first_spending_block();
        let _ = chain.connect_block_with_hashes(
            tip,
            &block,
            &parent,
            Arc::new(BlockTxHashes::compute(&block)),
            &mut view,
            &vec![SpentTxOut::default(); count + 1],
            count + 1,
            Arc::new(filter),
            None,
            &params,
        );
    }

    /// Every connect of dcrd's full block battery, those of its
    /// reorganizations included, is handed the count of its own block:
    /// a debug build's connect compares the two, and the battery
    /// connects blocks whose stake transactions spend outputs and
    /// blocks that spend another number of outputs than their parent,
    /// so neither a constant nor a neighbouring block's count would do.
    #[cfg(debug_assertions)]
    #[test]
    fn the_battery_connects_every_block_with_its_own_spent_output_count() {
        use crate::utxoview::count_spent_stake_outputs;

        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        // (stake outputs spent, outputs spent, outputs the parent spends)
        let connected: Arc<std::sync::Mutex<Vec<(usize, usize, usize)>>> = Arc::default();
        let sink = Arc::clone(&connected);
        chain.set_notification_callback(Box::new(move |ntfn| {
            if let Notification::BlockConnected(data) = ntfn {
                sink.lock().expect("sink").push((
                    count_spent_stake_outputs(&data.block),
                    count_spent_outputs(&data.block),
                    count_spent_outputs(&data.parent_block),
                ));
            }
        }));

        let mut now = 0;
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            let block_hex = match f[0] {
                "now" => {
                    now = f[1].parse().expect("now");
                    continue;
                }
                "accept" => f[4],
                "reject" => f[3],
                "orphanorreject" => f[2],
                _ => continue,
            };
            let (block, _) =
                MsgBlock::from_bytes(&dcroxide_testutil::unhex(block_hex)).expect("block");
            // The verdicts are `fullblock_vectors.rs`'s to check.
            let _ = chain.process_block(&block, now, &params);
        }

        let connected = connected.lock().expect("connected");
        let with_stake_spends = connected.iter().filter(|c| c.0 > 0).count();
        let unlike_the_parent = connected.iter().filter(|c| c.1 != c.2).count();
        assert!(connected.len() >= 200, "{} connects", connected.len());
        assert!(
            with_stake_spends >= 100,
            "{with_stake_spends} with stake spends"
        );
        assert!(
            unlike_the_parent >= 10,
            "{unlike_the_parent} unlike the parent"
        );
    }

    /// A block's ticket purchases are filed in room made for as many as
    /// its header counts, so the list is not moved as it fills: under
    /// the header's own count it has less room than the same hashes
    /// collected into a list that grows are left with.  The count is
    /// only room.  A header that counts more than the stake tree has
    /// transactions is not given room for its count, one that counts
    /// none leaves the list to grow, and either way the list is the
    /// block's ticket purchases in block order, as it is when the
    /// hashes are computed here.  Hashes that are not one for each
    /// stake transaction are not used.  A block that is processed is
    /// filed in room made the same way.
    #[test]
    fn a_blocks_ticket_purchases_are_filed_in_room_for_the_headers_count() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let (blocks, now) = battery_main_chain();
        // A block with more ticket purchases than a list that grows
        // starts with room for, and other stake transactions too.
        let block = blocks
            .iter()
            .find(|block| {
                let tickets = usize::from(block.header.fresh_stake);
                tickets > 4 && block.stransactions.len() > tickets
            })
            .expect("a block with ticket purchases and votes");
        let want = ticket_purchase_hashes(block);
        assert_eq!(want.len(), usize::from(block.header.fresh_stake));
        let tx_hashes = BlockTxHashes::compute(block);
        let stake_hashes = tx_hashes.stake();
        // The same hashes collected into a list that grows as it fills.
        let grown: Vec<Hash> = block
            .stransactions
            .iter()
            .zip(stake_hashes)
            .filter(|(stx, _)| dcroxide_stake::is_sstx(stx))
            .map(|(_, hash)| *hash)
            .collect();
        assert_eq!(grown, want);
        assert!(grown.capacity() > want.len(), "{} tickets", want.len());
        assert!(block.stransactions.len() < usize::from(u8::MAX));

        let mut filed = |fresh_stake: u8, hashes: Option<&[Hash]>| {
            let mut block = block.clone();
            block.header.fresh_stake = fresh_stake;
            let key = [0x11; 32];
            chain.remember_ticket_purchases(key, &block, hashes, &params);
            chain.ticket_purchases.remove(&key).expect("the list filed")
        };

        // The header's own count.
        let list = filed(block.header.fresh_stake, Some(stake_hashes));
        assert_eq!(list, want);
        assert!(
            list.capacity() < grown.capacity(),
            "room for {}, {} when grown",
            list.capacity(),
            grown.capacity()
        );

        // A count past the stake tree's transactions.
        let list = filed(u8::MAX, Some(stake_hashes));
        assert_eq!(list, want);
        assert!(
            list.capacity() < usize::from(u8::MAX),
            "room for {}",
            list.capacity()
        );

        // A count of none, and no hashes to take the purchases' from.
        assert_eq!(filed(0, Some(stake_hashes)), want);
        assert_eq!(filed(block.header.fresh_stake, None), want);

        // Hashes that are not one for each stake transaction: paired
        // off in order, no purchase would be given its own hash.
        let short = &stake_hashes[1..];
        assert_eq!(filed(block.header.fresh_stake, Some(short)), want);

        // Processed, the block hands in its hashes, and its purchases
        // are filed in the room made for them.
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let hash = block.header.block_hash();
        for block in &blocks {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "{errs:?}");
            if block.header.block_hash() == hash {
                break;
            }
        }
        let list = &chain.ticket_purchases[&hash.0];
        assert_eq!(list, &want);
        assert!(
            list.capacity() < grown.capacity(),
            "room for {}, {} when grown",
            list.capacity(),
            grown.capacity()
        );
    }

    /// A batch fetched into a buffer replaces whatever the buffer held:
    /// the results, and what the fetch does to the cache and its
    /// accounting, are those of the fetch that returns a vector of its
    /// own, over outpoints the cache holds, ones only the backend
    /// holds, and one neither holds.
    #[test]
    fn a_batch_fetched_into_a_buffer_replaces_what_the_buffer_held() {
        let (chain, _) = chain_and_view_to_commit(5);
        let (reference, _) = chain_and_view_to_commit(5);
        let mut keys: alloc::collections::BTreeSet<OutPointKey> =
            chain.utxo_backend.keys().copied().collect();
        let backend_only = keys
            .iter()
            .filter(|key| chain.utxo_cache.borrow().get(key).is_none())
            .count();
        keys.extend(chain.utxo_cache.borrow().keys().map(|key| key.0));
        let mut outpoints: Vec<OutPoint> = keys
            .iter()
            .map(|&(hash, index, tree)| OutPoint {
                hash: Hash(hash),
                index,
                tree,
            })
            .collect();
        outpoints.push(OutPoint {
            hash: Hash([0xee; 32]),
            index: 9,
            tree: 0,
        });
        assert!(backend_only >= 50, "{backend_only} only in the backend");
        let cached = keys.len() - backend_only;
        assert!(cached >= 50, "{cached} in the cache");

        let stale = chain.utxo_backend.values().next().cloned();
        assert!(stale.is_some());
        let mut got = vec![stale; outpoints.len() + 3];
        chain.fetch_utxo_entries_into(&outpoints, &mut got);
        let want = reference.fetch_utxo_entries(&outpoints);
        assert!(got == want, "the batch's results");
        assert!(want.last() == Some(&None), "the outpoint nothing holds");
        assert!(
            utxo_state_of(&chain) == utxo_state_of(&reference),
            "the chain after the batch"
        );

        // A smaller batch into the buffer the larger one filled, for an
        // outpoint whose answer is not the one the buffer starts with.
        let at = (0..want.len())
            .find(|&i| want[i] != want[0])
            .expect("the answers differ");
        let smaller = &outpoints[at..=at];
        chain.fetch_utxo_entries_into(smaller, &mut got);
        assert!(
            got == reference.fetch_utxo_entries(smaller),
            "the smaller batch's results"
        );
        assert!(
            utxo_state_of(&chain) == utxo_state_of(&reference),
            "the chain after the smaller batch"
        );
    }

    /// The buffers the attach of a block fills are the ones the block
    /// before it filled.  Over dcrd's full block battery, with its
    /// reorganizations and the blocks it refuses, no processing call
    /// leaves a buffer smaller than it found it, and a buffer that did
    /// not grow is still the same allocation, and the view's buffers and
    /// the spend journal hold nothing between calls.  Every buffer comes into
    /// use, the ones sized by a block's inputs end with room for the
    /// largest block connected, and most calls that connect a block
    /// which spends outputs find every buffer large enough and leave
    /// all of them where they were.
    #[test]
    fn attaching_a_block_fills_the_buffers_the_block_before_it_filled() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        // The outputs spent by the blocks the current call connected,
        // and the most inputs, spent outputs and outputs spent by the
        // regular tree that any connected block had.
        let counts: Arc<[core::sync::atomic::AtomicUsize; 4]> = Arc::default();
        let sink = Arc::clone(&counts);
        chain.set_notification_callback(Box::new(move |ntfn| {
            if let Notification::BlockConnected(data) = ntfn {
                let block = &data.block;
                let inputs: usize = block
                    .transactions
                    .iter()
                    .chain(&block.stransactions)
                    .map(|tx| tx.tx_in.len())
                    .sum();
                let spent = count_spent_outputs(block);
                let regular = crate::utxoview::count_spent_regular_outputs(block);
                sink[0].fetch_add(spent, Ordering::SeqCst);
                sink[1].fetch_max(inputs, Ordering::SeqCst);
                sink[2].fetch_max(spent, Ordering::SeqCst);
                sink[3].fetch_max(regular, Ordering::SeqCst);
            }
        }));

        let mut before = chain.attach_scratch.allocations();
        let (mut spending_calls, mut settled_calls) = (0usize, 0usize);
        let mut now = 0;
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            let block_hex = match f[0] {
                "now" => {
                    now = f[1].parse().expect("now");
                    continue;
                }
                "accept" => f[4],
                "reject" => f[3],
                "orphanorreject" => f[2],
                _ => continue,
            };
            let (block, _) =
                MsgBlock::from_bytes(&dcroxide_testutil::unhex(block_hex)).expect("block");
            counts[0].store(0, Ordering::SeqCst);
            // The verdicts are `fullblock_vectors.rs`'s to check.
            let _ = chain.process_block(&block, now, &params);
            let after = chain.attach_scratch.allocations();
            let mut settled = true;
            for (was, is) in before.iter().zip(&after) {
                let (name, was_at, was_capacity, _) = *was;
                let (_, at, capacity, len) = *is;
                assert!(
                    capacity >= was_capacity,
                    "{name} went from room for {was_capacity} to room for {capacity}"
                );
                // A buffer with no allocation has no address to keep.
                if capacity == was_capacity && capacity > 0 {
                    assert_eq!(at, was_at, "{name} moved without growing");
                }
                settled &= capacity == was_capacity;
                // The assertion's buffers are emptied by their next
                // use; the others hold nothing between calls.
                if !matches!(
                    name,
                    "spent_regular_outs" | "created_regular_outs" | "want_data"
                ) {
                    assert_eq!(len, 0, "{name} holds something between calls");
                }
            }
            if counts[0].load(Ordering::SeqCst) > 0 {
                spending_calls += 1;
                settled_calls += usize::from(settled);
            }
            before = after;
        }

        // Each buffer was used, and the ones whose size a block's shape
        // gives have room for the largest block connected: a buffer
        // that only some other path filled would be smaller.
        let most = |i: usize| counts[i].load(Ordering::SeqCst);
        for (name, _, capacity, _) in &before {
            assert!(*capacity > 0, "{name} was never used");
            let needs = match *name {
                "needed" => most(1),
                "stxos" => most(2),
                // `spent_regular_outs` is now only filled when a block
                // disapproves its parent or has a same-block regular spend.
                _ => continue,
            };
            assert!(needs > 100, "{name}: the largest block needs {needs}");
            assert!(
                *capacity >= needs,
                "{name} has room for {capacity}, and the largest block needs {needs}"
            );
        }
        assert!(spending_calls >= 100, "{spending_calls} spending calls");
        assert!(
            settled_calls * 2 > spending_calls,
            "{settled_calls} of {spending_calls} spending calls left every buffer in place"
        );
    }

    /// A connect moves the block's spend journal, filter and commitment
    /// leaves into the mirrors and writes the database rows from the
    /// mirrors' entries.  Over the battery's main chain, each connected
    /// block's mirror entries and database rows are the same, and they
    /// are that block's: the journal holds an entry for each output the
    /// block spends, and the filter is the one its leaves commit to and
    /// not its parent's.
    #[test]
    fn a_connect_writes_the_rows_its_mirrors_hold() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let db = dcroxide_database::Database::create(&opts).expect("create");
        let mut chain = Chain::open(db, &params, Hash::ZERO, false, 0).expect("open");
        let (blocks, now) = battery_main_chain();

        let (mut with_journal, mut with_leaves) = (0, 0);
        let mut parent_filter: Option<Vec<u8>> = None;
        for block in &blocks {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "{errs:?}");
            let (hash, height) = (block.header.block_hash(), block.header.height);
            assert_eq!(
                chain.best_chain.tip().map(|tip| chain.store.node(tip).hash),
                Some(hash)
            );

            let journal = chain.spend_journal[&hash.0].clone();
            let filter = chain.filters[&hash.0].clone();
            let leaves = chain.header_commitments[&hash.0].clone();

            // The mirrors hold this block's rows.
            let is_treasury_enabled = chain
                .is_treasury_agenda_active(&block.header.prev_block, &params)
                .expect("agenda");
            let stxos = chain
                .fetch_spend_journal(block, is_treasury_enabled)
                .expect("journal");
            assert_eq!(stxos.len(), count_spent_outputs(block));
            assert_eq!(journal.is_empty(), stxos.is_empty());
            assert!(filter.n() > 0, "block {height}: an empty filter");
            assert!(
                leaves.is_empty() || leaves == [filter.hash()],
                "block {height}: leaves of another filter"
            );
            if let Some(parent_filter) = &parent_filter {
                assert_ne!(filter.bytes(), &parent_filter[..]);
            }

            // The database holds what the mirrors hold.
            let db = chain.db.as_ref().expect("database");
            db.view(|tx| {
                assert_eq!(
                    crate::chaindb::db_fetch_spend_journal_entry(tx, &hash, height)
                        .expect("journal row"),
                    Some(journal.clone()),
                    "block {height}: journal row"
                );
                assert_eq!(
                    crate::chaindb::db_fetch_raw_gcs_filter(tx, &hash, height)
                        .expect("filter row")
                        .as_deref(),
                    Some(filter.bytes()),
                    "block {height}: filter row"
                );
                assert_eq!(
                    crate::chaindb::db_fetch_header_commitments(tx, &hash, height)
                        .expect("leaves row"),
                    leaves,
                    "block {height}: leaves row"
                );
                Ok(())
            })
            .expect("view");

            with_journal += usize::from(!journal.is_empty());
            with_leaves += usize::from(!leaves.is_empty());
            parent_filter = Some(filter.bytes().to_vec());
        }
        assert!(with_journal > 50, "{with_journal} blocks with a journal");
        // The battery never activates the header commitments agenda, so
        // every list of leaves it connects is empty;
        // `a_connect_writes_the_commitment_leaves_its_mirror_holds`
        // connects its blocks with the agenda active.
        assert_eq!(with_leaves, 0, "the battery commits to a filter");
    }

    /// With the header commitments agenda active, the leaves a connect
    /// files are the hash of the block's filter (dcrd `connectBlock`,
    /// `chain.go:636-643`), and the row written is the mirror's entry,
    /// as for the journal and the filter.  The battery never activates
    /// the agenda, so each block of its main chain is connected as the
    /// battery has it, detached, and attached again under parameters
    /// that force the agenda active: the attach of a block that is
    /// already validated runs none of the checks that would hold its
    /// header to the commitment, and it files the leaves, the journal
    /// and the filter anew.
    #[test]
    fn a_connect_writes_the_commitment_leaves_its_mirror_holds() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut active = dcroxide_chaincfg::regnet_params();
        force_deployment_result(
            &mut active,
            crate::agendas::VOTE_ID_HEADER_COMMITMENTS,
            "yes",
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let db = dcroxide_database::Database::create(&opts).expect("create");
        let mut chain = Chain::open(db, &params, Hash::ZERO, false, 0).expect("open");
        let (blocks, now) = battery_main_chain();
        assert!(blocks.len() > 100, "{} blocks", blocks.len());

        let mut with_journal = 0;
        let mut parent_leaves: Option<Vec<Hash>> = None;
        for block in &blocks {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "{errs:?}");
            let (hash, height) = (block.header.block_hash(), block.header.height);
            let tip = chain.best_chain.tip().expect("tip");
            assert_eq!(chain.store.node(tip).hash, hash);
            let parent = chain.store.node(tip).parent.expect("parent");

            // As the battery has it: no leaves.
            let journal = chain.spend_journal[&hash.0].clone();
            let filter = chain.filters[&hash.0].clone();
            assert!(chain.header_commitments[&hash.0].is_empty());

            // Detached, and attached with the agenda active.
            chain
                .reorganize_chain_internal(parent, &params)
                .expect("detach");
            assert_eq!(chain.best_chain.tip(), Some(parent));
            assert!(!chain.spend_journal.contains_key(&hash.0));
            chain
                .reorganize_chain_internal(tip, &active)
                .expect("attach");
            assert_eq!(chain.best_chain.tip(), Some(tip));

            // The mirrors hold this block's leaves, journal and filter.
            let leaves = alloc::vec![filter.hash()];
            assert_eq!(
                chain.header_commitments[&hash.0], leaves,
                "block {height}: leaves mirror"
            );
            assert_ne!(Some(&leaves), parent_leaves.as_ref(), "block {height}");
            assert_eq!(
                chain.spend_journal[&hash.0], journal,
                "block {height}: journal mirror"
            );
            assert_eq!(
                chain.filters[&hash.0].bytes(),
                filter.bytes(),
                "block {height}: filter mirror"
            );

            // The database holds what the mirrors hold.
            let db = chain.db.as_ref().expect("database");
            db.view(|tx| {
                assert_eq!(
                    crate::chaindb::db_fetch_header_commitments(tx, &hash, height)
                        .expect("leaves row"),
                    leaves,
                    "block {height}: leaves row"
                );
                assert_eq!(
                    crate::chaindb::db_fetch_spend_journal_entry(tx, &hash, height)
                        .expect("journal row"),
                    Some(journal.clone()),
                    "block {height}: journal row"
                );
                assert_eq!(
                    crate::chaindb::db_fetch_raw_gcs_filter(tx, &hash, height)
                        .expect("filter row")
                        .as_deref(),
                    Some(filter.bytes()),
                    "block {height}: filter row"
                );
                Ok(())
            })
            .expect("view");

            with_journal += usize::from(!journal.is_empty());
            parent_leaves = Some(leaves);
        }
        assert!(with_journal > 50, "{with_journal} blocks with a journal");
    }

    /// The stake node `fetch_stake_node` hands out is the one the block
    /// index holds, shared and not copied, as dcrd returns its
    /// `node.stakeNode` pointer (`stakenode.go:99-118`): for a node that
    /// is loaded, and for one connected from its loaded parent, which is
    /// then the node the index keeps.  The node connected from the
    /// parent is the one the block's own connect made.
    #[test]
    fn the_stake_node_handed_out_is_the_one_the_index_holds() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let (blocks, now) = battery_main_chain();

        let (mut with_votes, mut with_new_tickets) = (0, 0);
        for block in &blocks {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "{errs:?}");
            let tip = chain.best_chain.tip().expect("tip");

            // Loaded: the index's own node.
            let held = chain.store.node(tip).stake_node.clone().expect("loaded");
            let fetched = chain.fetch_stake_node(tip, &params).expect("fetch");
            assert!(Arc::ptr_eq(&fetched, &held));

            // Dropped and connected again from the parent's.
            chain.store.node_mut(tip).stake_node = None;
            let connected = chain.fetch_stake_node(tip, &params).expect("connect");
            let kept = chain.store.node(tip).stake_node.as_ref().expect("kept");
            assert!(Arc::ptr_eq(&connected, kept));
            assert!(!Arc::ptr_eq(&connected, &held));

            // Both are the parent's node connected with this block's
            // votes, revocations and new tickets, in that order.
            let node = chain.store.node(tip);
            let parent = node.parent.expect("parent");
            let want = chain
                .store
                .node(parent)
                .stake_node
                .as_ref()
                .expect("parent stake node")
                .connect(
                    chain.store.lottery_iv(tip),
                    &node.tickets_voted,
                    &node.tickets_revoked,
                    node.new_tickets.as_deref().expect("new tickets"),
                )
                .expect("connect");
            for got in [&connected, &held] {
                assert_eq!(got.height(), want.height());
                assert_eq!(got.winners(), want.winners());
                assert_eq!(got.final_state(), want.final_state());
                assert_eq!(got.pool_size(), want.pool_size());
                assert_eq!(got.new_tickets(), want.new_tickets());
                assert_eq!(got.undo_data(), want.undo_data());
                assert_eq!(got.live_tickets(), want.live_tickets());
                assert_eq!(got.missed_tickets(), want.missed_tickets());
                assert_eq!(got.revoked_tickets(), want.revoked_tickets());
            }

            with_votes += usize::from(!node.tickets_voted.is_empty());
            with_new_tickets +=
                usize::from(node.new_tickets.as_ref().is_some_and(|t| !t.is_empty()));
        }
        assert!(with_votes > 10, "{with_votes} blocks with votes");
        assert!(
            with_new_tickets > 40,
            "{with_new_tickets} blocks with new tickets"
        );
    }

    /// What a test compares of a stake node: every answer it gives.
    fn stake_answers(node: &StakeNode) -> impl PartialEq + core::fmt::Debug + use<> {
        (
            (node.height(), node.winners().to_vec(), node.final_state()),
            (
                node.pool_size(),
                node.new_tickets().to_vec(),
                node.undo_data().to_vec(),
            ),
            (
                node.live_tickets(),
                node.missed_tickets(),
                node.revoked_tickets(),
                node.expiring_next_block(),
            ),
        )
    }

    /// The stake node a connect that drops its parent's makes in place
    /// is the one `fetch_stake_node` makes, and the index holds it as
    /// that would.  The parent's node leaves the index for it when the
    /// index alone holds that node, and what comes back beside the block's
    /// node rebuilds the parent's.  When anything else holds the
    /// parent's node, it stays in the index, the same node, and nothing
    /// comes back to rebuild it with.
    #[test]
    fn the_stake_node_made_in_place_is_the_one_fetch_stake_node_makes() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let (blocks, now) = battery_main_chain();

        let (mut taken, mut left) = (0, 0);
        for (number, block) in blocks.iter().enumerate() {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "{errs:?}");
            let tip = chain.best_chain.tip().expect("tip");
            let parent = chain.store.node(tip).parent.expect("parent");
            if chain.store.node(parent).stake_node.is_none() {
                continue;
            }

            // The tip's node made again, from a copy of the parent's
            // that holds no reference to the index's.
            let want = {
                let n = chain.store.node(tip);
                let parent_copy: StakeNode = chain
                    .store
                    .node(parent)
                    .stake_node
                    .as_deref()
                    .expect("loaded")
                    .clone();
                parent_copy
                    .connect(
                        chain.store.lottery_iv(tip),
                        &n.tickets_voted,
                        &n.tickets_revoked,
                        n.new_tickets.as_deref().expect("new tickets"),
                    )
                    .expect("connect")
            };
            let parent_answers = stake_answers(
                chain
                    .store
                    .node(parent)
                    .stake_node
                    .as_deref()
                    .expect("loaded"),
            );
            chain.store.node_mut(tip).stake_node = None;

            // One block in three, something else holds the parent's.
            let holder = (number % 3 == 0).then(|| {
                Arc::clone(
                    chain
                        .store
                        .node(parent)
                        .stake_node
                        .as_ref()
                        .expect("loaded"),
                )
            });
            let (made, restore) = chain
                .fetch_stake_node_taking_parent(tip, None, &params)
                .expect("connect");
            let kept = chain.store.node(tip).stake_node.as_ref().expect("kept");
            assert!(Arc::ptr_eq(&made, kept));
            assert_eq!(stake_answers(&made), stake_answers(&want));
            match (holder, restore) {
                (Some(holder), None) => {
                    left += 1;
                    let index = chain.store.node(parent).stake_node.as_ref();
                    assert!(index.is_some_and(|index| Arc::ptr_eq(index, &holder)));
                    assert_eq!(stake_answers(&holder), parent_answers);
                }
                (None, Some(restore)) => {
                    taken += 1;
                    assert!(chain.store.node(parent).stake_node.is_none());
                    let rebuilt = restore.rebuild(&made);
                    assert_eq!(stake_answers(&rebuilt), parent_answers);
                    assert_eq!(stake_answers(&made), stake_answers(&want));
                    chain.store.node_mut(parent).stake_node = Some(Arc::new(rebuilt));
                }
                (holder, restore) => panic!(
                    "block {number}: held elsewhere {}, taken {}",
                    holder.is_some(),
                    restore.is_some()
                ),
            }
        }
        assert!(taken > 40 && left > 20, "{taken} taken, {left} left");
    }

    /// A block the parent's treaps refuse is refused by the fetch that
    /// takes the parent's node with the error `Node::connect` gives, and
    /// the parent's node goes back to the index answering as before,
    /// the block left without one: the parent is still the tip, and the
    /// next fetch of the block's node starts from the parent's.  When
    /// something else holds the parent's node, it stays in the index,
    /// the same node.
    ///
    /// Along the battery's main chain each tip is made again in the ways
    /// its parent's treaps refuse: with a vote for a ticket that is not a
    /// winner, refused before any ticket moves; with a revocation of a
    /// ticket it voted, refused after the winners' moves; and with its
    /// last vote dropped, that winner revoked and a ticket bought twice,
    /// refused after a winner was spent, one missed, the missed one
    /// revoked and the block's own tickets bought.  One call in three,
    /// the parent's node is held elsewhere.
    #[test]
    fn a_block_the_parents_treaps_refuse_gives_the_parent_its_node_back() {
        use dcroxide_stake::ErrorKind;

        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let (blocks, now) = battery_main_chain();
        let not_a_winner = Hash([0xa5; 32]);
        let bought_twice = Hash([0x3c; 32]);

        let (mut taken, mut left) = (0usize, 0usize);
        let (mut before_any_move, mut after_spent, mut after_every_kind) = (0usize, 0usize, 0usize);
        for (number, block) in blocks.iter().enumerate() {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "{errs:?}");
            let tip = chain.best_chain.tip().expect("tip");
            let parent = chain.store.node(tip).parent.expect("parent");
            let Some(parent_node) = chain.store.node(parent).stake_node.as_deref() else {
                continue;
            };
            let parent_answers = stake_answers(parent_node);
            let tip_node = Arc::clone(chain.store.node(tip).stake_node.as_ref().expect("loaded"));
            let height = chain.store.node(tip).height;
            let (voted, revoked, bought) = {
                let n = chain.store.node(tip);
                (
                    n.tickets_voted.clone(),
                    n.tickets_revoked.clone(),
                    n.new_tickets.clone().expect("new tickets"),
                )
            };

            let mut refusals = Vec::new();
            if height >= params.stake_enabled_height {
                let mut with_unknown = voted.clone();
                with_unknown.push(not_a_winner);
                refusals.push((
                    ErrorKind::UnknownTicketSpent,
                    with_unknown,
                    revoked.clone(),
                    bought.clone(),
                ));
            }
            if let Some(&spent) = voted.first() {
                let mut with_spent = revoked.clone();
                with_spent.push(spent);
                refusals.push((
                    ErrorKind::MissingTicket,
                    voted.clone(),
                    with_spent,
                    bought.clone(),
                ));
            }
            {
                let mut fewer = voted.clone();
                let mut with_missed = revoked.clone();
                if let Some(missed) = fewer.pop() {
                    with_missed.push(missed);
                }
                let mut twice = bought.clone();
                twice.extend([bought_twice, bought_twice]);
                refusals.push((ErrorKind::DuplicateTicket, fewer, with_missed, twice));
            }

            for (kind, tickets_voted, tickets_revoked, new_tickets) in refusals {
                // The error the connect from the parent's node gives,
                // which leaves that node as it is.
                let want = chain
                    .store
                    .node(parent)
                    .stake_node
                    .as_deref()
                    .expect("loaded")
                    .connect(
                        chain.store.lottery_iv(tip),
                        &tickets_voted,
                        &tickets_revoked,
                        &new_tickets,
                    )
                    .expect_err("the connect refuses the block");
                assert_eq!(want.kind, kind, "block {number}");
                match kind {
                    ErrorKind::UnknownTicketSpent => before_any_move += 1,
                    ErrorKind::MissingTicket => after_spent += 1,
                    _ => after_every_kind += usize::from(tickets_revoked.len() > revoked.len()),
                }

                {
                    let n = chain.store.node_mut(tip);
                    n.tickets_voted = tickets_voted;
                    n.tickets_revoked = tickets_revoked;
                    n.new_tickets = Some(new_tickets);
                    n.stake_node = None;
                }
                let holder = ((taken + left) % 3 == 0).then(|| {
                    Arc::clone(
                        chain
                            .store
                            .node(parent)
                            .stake_node
                            .as_ref()
                            .expect("loaded"),
                    )
                });
                let error = match chain.fetch_stake_node_taking_parent(tip, None, &params) {
                    Ok(_) => panic!("block {number}: {kind:?} accepted"),
                    Err(error) => error,
                };
                assert_eq!(error, want, "block {number}");
                assert!(
                    chain.store.node(tip).stake_node.is_none(),
                    "block {number}: a refused block has a stake node"
                );
                let back = chain
                    .store
                    .node(parent)
                    .stake_node
                    .as_ref()
                    .expect("the parent's node is back in the index");
                assert_eq!(stake_answers(back), parent_answers, "block {number}");
                if let Some(holder) = holder {
                    left += 1;
                    assert!(Arc::ptr_eq(back, &holder), "block {number}");
                } else {
                    taken += 1;
                }

                // The block as it is: its node is made of the parent's
                // again, and the one the chain made goes back.
                {
                    let n = chain.store.node_mut(tip);
                    n.tickets_voted = voted.clone();
                    n.tickets_revoked = revoked.clone();
                    n.new_tickets = Some(bought.clone());
                }
                let again = chain.fetch_stake_node(tip, &params).expect("connect");
                assert_eq!(stake_answers(&again), stake_answers(&tip_node));
                chain.store.node_mut(tip).stake_node = Some(Arc::clone(&tip_node));
            }
        }
        assert!(
            before_any_move > 100 && after_spent > 15 && after_every_kind > 15,
            "{before_any_move} before any move, {after_spent} after the winners' moves, \
             {after_every_kind} after every kind of move"
        );
        assert!(taken > 150 && left > 75, "{taken} taken, {left} left");
    }

    /// The connect checks refuse hashes that are not their block's, with
    /// `assert_for`'s own message.
    #[test]
    #[should_panic(expected = "transaction hashes are not one per transaction")]
    fn the_connect_check_refuses_hashes_of_another_shape() {
        let params = dcroxide_chaincfg::regnet_params();
        let chain = Chain::new(&params, Hash::ZERO, false);
        let (genesis, wrong) = genesis_and_another_shape(&params);
        let tip = chain.best_chain.tip().expect("tip");
        // A fresh view's best hash is zero, the genesis block's
        // `prev_block`, so the check that runs before the hashes are
        // read passes.
        let mut view = UtxoView::new();
        let mut subsidy_cache = dcroxide_standalone::SubsidyCache::new(&params);
        let _ = crate::validate::check_connect_block_with_hashes(
            &NodeBranchView {
                store: &chain.store,
                tip,
            },
            &mut subsidy_cache,
            1,
            genesis.header.block_hash(),
            0,
            0,
            &genesis,
            &wrong,
            &BlockTxTypes::compute(&genesis),
            None,
            None,
            &genesis,
            |_| Ok(Vec::new()),
            &mut view,
            &|_: &OutPoint| -> Option<UtxoEntry> { None },
            None,
            false,
            crate::validate::ScriptRunner::Scoped(None),
            &|_: &MsgBlock| Ok(()),
            &params,
        );
    }

    /// A block that extends the tip is hashed into a `BlockTxHashes`
    /// exactly once by the whole call, with and without full validation:
    /// no step falls back to a function that hashes for itself.  (The
    /// merkle context check builds `BlockMerkleLeaves`, which this does
    /// not count.)
    #[test]
    fn a_tip_extension_builds_its_hashes_exactly_once() {
        let params = dcroxide_chaincfg::regnet_params();
        for bulk_import in [false, true] {
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            chain.bulk_import_mode = bulk_import;
            let (mut now, mut checked) = (0, 0);
            for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
                let f: Vec<&str> = line.split(' ').collect();
                match f[0] {
                    "now" => now = f[1].parse().expect("now"),
                    "accept" if f[2] == "true" && checked < 30 => {
                        let (block, _) =
                            MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4])).expect("block");
                        let tip_before = chain.best_chain.tip();
                        let before = crate::blockhashes::BLOCKS_HASHED.get();
                        let (_, errs) = chain.process_block(&block, now, &params);
                        assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                        let tip = chain.best_chain.tip().expect("tip");
                        let tip_node = chain.store.node(tip);
                        assert!(
                            tip_node.hash == block.header.block_hash()
                                && tip_node.parent == tip_before,
                            "{}: not a tip extension",
                            f[1]
                        );
                        assert_eq!(
                            crate::blockhashes::BLOCKS_HASHED.get().wrapping_sub(before),
                            1,
                            "{} (bulk import: {bulk_import}): hashed more than once",
                            f[1]
                        );
                        checked += 1;
                    }
                    "accept" => break,
                    _ => {}
                }
            }
            assert_eq!(checked, 30);
        }
    }

    /// A block that extends the tip has each of its transactions
    /// classified exactly once by the whole call, into a `BlockTxTypes`,
    /// with and without full validation, whether it arrives hashed or
    /// not: the contextual checks made as it is accepted, the connect
    /// checks, the connect of each transaction, the filter and the view
    /// assertion all read the classification filed with its hashes.  A
    /// block added without full validation, as in a bulk import and as the
    /// ancestors of the assumed valid block are, is connected and has its
    /// filter built from it too.
    ///
    /// The count is of every classification this crate makes
    /// (`crate::blockhashes::classify_tx`), the filter build handed no
    /// types included; those the debug assertions make to check a type
    /// handed in, here and in the gcs crate's typed build, are not
    /// counted.
    #[test]
    fn a_tip_extension_classifies_its_transactions_exactly_once() {
        let params = dcroxide_chaincfg::regnet_params();
        for (bulk_import, hashed) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            chain.bulk_import_mode = bulk_import;
            let (mut now, mut checked, mut stake_txs) = (0, 0, 0);
            for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
                let f: Vec<&str> = line.split(' ').collect();
                match f[0] {
                    "now" => now = f[1].parse().expect("now"),
                    "accept" if f[2] == "true" && checked < 30 => {
                        let (block, _) =
                            MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4])).expect("block");
                        stake_txs += block.stransactions.len();
                        let txs = (block.transactions.len() + block.stransactions.len()) as u64;
                        let tip_before = chain.best_chain.tip();
                        let block_hash = block.header.block_hash();
                        let blocks_before = crate::blockhashes::BLOCKS_CLASSIFIED.get();
                        let txs_before = crate::blockhashes::TXS_CLASSIFIED.get();
                        let (_, errs) = if hashed {
                            let hashed = HashedBlock::new(Arc::new(block));
                            chain.process_hashed_block(&hashed, now, &params)
                        } else {
                            chain.process_block(&block, now, &params)
                        };
                        assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                        let tip = chain.best_chain.tip().expect("tip");
                        let tip_node = chain.store.node(tip);
                        assert!(
                            tip_node.hash == block_hash && tip_node.parent == tip_before,
                            "{}: not a tip extension",
                            f[1]
                        );
                        assert_eq!(
                            crate::blockhashes::BLOCKS_CLASSIFIED
                                .get()
                                .wrapping_sub(blocks_before),
                            1,
                            "{} (bulk import: {bulk_import}, hashed: {hashed}): classified \
                             other than once",
                            f[1]
                        );
                        assert_eq!(
                            crate::blockhashes::TXS_CLASSIFIED
                                .get()
                                .wrapping_sub(txs_before),
                            txs,
                            "{} (bulk import: {bulk_import}, hashed: {hashed}): a transaction \
                             classified other than once",
                            f[1]
                        );
                        checked += 1;
                    }
                    "accept" => break,
                    _ => {}
                }
            }
            assert_eq!(checked, 30);
            assert!(stake_txs > 30, "the blocks have stake trees: {stake_txs}");
        }
    }

    /// The filter the chain builds as it attaches a block reads every
    /// previous script from the spend journal the block's connect built,
    /// whether the chain validates the block in full (the connect checks)
    /// or adds it without, as in a bulk import and as the ancestors of the
    /// assumed valid block are (the view's connect in the attach loop):
    /// over dcrd's full block battery, every block attached reads each
    /// input the filter commits to from the journal and none from the
    /// view, and the battery's blocks spend enough to show it.  A bulk
    /// import takes the battery's accepted blocks up to the first that does
    /// not join the main chain, 162 of them, and none of the blocks dcrd
    /// refuses, which a bulk import would add unchecked.  (Under debug
    /// assertions each such filter is also built from the view and
    /// compared.)
    #[test]
    fn an_attached_blocks_filter_reads_its_scripts_from_the_spend_journal() {
        let params = dcroxide_chaincfg::regnet_params();
        for bulk_import in [false, true] {
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            chain.bulk_import_mode = bulk_import;
            let before = crate::journalscripts::JOURNAL_READS.get();
            let (mut now, mut added) = (0, 0);
            for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
                let f: Vec<&str> = line.split(' ').collect();
                match f[0] {
                    "now" => now = f[1].parse().expect("now"),
                    "accept" if bulk_import && f[2] != "true" => break,
                    "accept" => {
                        let (block, _) =
                            MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4])).expect("block");
                        let (_, errs) = chain.process_block(&block, now, &params);
                        if bulk_import {
                            assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                            added += 1;
                        }
                    }
                    _ => {}
                }
            }
            let (journal, view) = crate::journalscripts::JOURNAL_READS.get();
            let (journal, view) = (journal - before.0, view - before.1);
            let floor = if bulk_import {
                assert_eq!(
                    added, 162,
                    "the battery's blocks before its first refused one"
                );
                400
            } else {
                1_000
            };
            assert!(
                journal > floor && view == 0,
                "bulk import {bulk_import}: {journal} scripts read from the journal and {view} \
                 from the view"
            );
        }
    }

    /// A block validated in full has its scripts checked with the hashes
    /// computed for it, in both trees: every input the script check
    /// collects while the battery's first run of tip extensions is
    /// processed carries its transaction's hash, so each engine is
    /// handed one (and under debug assertions checks it against its
    /// transaction).  A bulk import runs no scripts and collects nothing.
    ///
    /// None of these blocks' scripts executes a signature opcode, so
    /// this shows that the hashes reach every item, not that a signature
    /// hash was built on one.  That is shown by the signed block of
    /// `validate::tests`, and by the battery's later blocks, whose
    /// signatures verify through the same call wherever the whole
    /// battery is processed (in this module,
    /// `the_contextual_merkle_check_records_a_pass_before_later_checks`).
    #[test]
    fn a_fully_validated_block_checks_its_scripts_with_its_hashes() {
        let params = dcroxide_chaincfg::regnet_params();
        // The inputs of a tree that are not coinbase-style: the ones the
        // script check collects, there being no revocation to skip.
        let spends = |txs: &[dcroxide_wire::MsgTx]| -> u64 {
            assert!(!txs.iter().any(dcroxide_stake::is_ssrtx));
            txs.iter()
                .flat_map(|tx| &tx.tx_in)
                .filter(|tx_in| tx_in.previous_out_point.index != u32::MAX)
                .count() as u64
        };
        for bulk_import in [false, true] {
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            chain.bulk_import_mode = bulk_import;
            let before = crate::validate::BLOCK_SCRIPT_ITEMS.get();
            let (mut now, mut regular_spends, mut stake_spends) = (0, 0u64, 0u64);
            for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
                let f: Vec<&str> = line.split(' ').collect();
                match f[0] {
                    "now" => now = f[1].parse().expect("now"),
                    "accept" if f[2] == "true" => {
                        let (block, _) =
                            MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4])).expect("block");
                        let (_, errs) = chain.process_block(&block, now, &params);
                        assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                        regular_spends = regular_spends.wrapping_add(spends(&block.transactions));
                        stake_spends = stake_spends.wrapping_add(spends(&block.stransactions));
                    }
                    "accept" => break,
                    _ => {}
                }
            }
            assert!(
                regular_spends > 0 && stake_spends > 0,
                "{regular_spends} regular and {stake_spends} stake inputs to check"
            );
            let after = crate::validate::BLOCK_SCRIPT_ITEMS.get();
            let with_hash = after.0.wrapping_sub(before.0);
            let without = after.1.wrapping_sub(before.1);
            if bulk_import {
                assert_eq!((with_hash, without), (0, 0));
            } else {
                assert_eq!(
                    (with_hash, without),
                    (regular_spends.wrapping_add(stake_spends), 0),
                    "{regular_spends} regular and {stake_spends} stake inputs"
                );
            }
        }
    }

    /// The battery's blocks that extend the tip one after another, with
    /// the current time the battery is replayed at.
    fn tip_extensions(limit: usize) -> (i64, Vec<MsgBlock>) {
        let params = dcroxide_chaincfg::regnet_params();
        let (mut now, mut tip, mut blocks) = (0, params.genesis_hash, Vec::new());
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "now" => now = f[1].parse().expect("now"),
                "accept" if f[2] == "true" => {
                    let (block, _) =
                        MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4])).expect("block");
                    if block.header.prev_block != tip {
                        break;
                    }
                    tip = block.header.block_hash();
                    blocks.push(block);
                    if blocks.len() == limit {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert_eq!(
            blocks.len(),
            limit,
            "the battery extends the tip often enough"
        );
        (now, blocks)
    }

    /// A block that arrives with its hashes is not hashed again by the
    /// processing call, with and without full validation: the chain
    /// reads the hashes and the merkle leaves it was handed, keeps the
    /// block they came with, and the connect that follows takes the
    /// hashes from the slot.  A block that arrives without is hashed
    /// once, by the chain.
    #[test]
    fn a_hashed_block_is_processed_without_hashing_it_again() {
        let params = dcroxide_chaincfg::regnet_params();
        let (now, blocks) = tip_extensions(30);
        for bulk_import in [false, true] {
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            chain.bulk_import_mode = bulk_import;
            // A twin that is handed every block without hashes, for how
            // often a processing call builds merkle leaves in a pass of
            // their own.  The contextual merkle check does when the
            // positional one could not prove the commitment, whatever
            // the block arrived with.
            let mut twin = Chain::new(&params, Hash::ZERO, false);
            twin.bulk_import_mode = bulk_import;
            for (i, block) in blocks.iter().enumerate() {
                let leaves_before = crate::blockhashes::LEAVES_HASHED.get();
                let (_, errs) = twin.process_block(block, now, &params);
                assert!(errs.is_empty(), "block {i} on the twin: {errs:?}");
                let leaves_of_a_plain_block = crate::blockhashes::LEAVES_HASHED
                    .get()
                    .wrapping_sub(leaves_before);

                let shared = Arc::new(block.clone());
                // Every other block arrives hashed.
                let hashed = (i % 2 == 0).then(|| HashedBlock::new(Arc::clone(&shared)));

                let hashed_before = crate::blockhashes::BLOCKS_HASHED.get();
                let leaves_before = crate::blockhashes::LEAVES_HASHED.get();
                let arrivals_before = chain.arrivals_hashed;
                let recomputes_before = chain.tx_hash_recomputes;
                let (fork_len, errs) = match &hashed {
                    Some(hashed) => chain.process_hashed_block(hashed, now, &params),
                    None => chain.process_shared_block(&shared, now, &params),
                };
                assert!(errs.is_empty(), "block {i}: {errs:?}");
                assert_eq!(fork_len, 0, "block {i}");
                let tip = chain.best_chain.tip().expect("tip");
                assert_eq!(chain.store.node(tip).hash, block.header.block_hash());

                let hashed_here = crate::blockhashes::BLOCKS_HASHED
                    .get()
                    .wrapping_sub(hashed_before);
                let arrivals = chain.arrivals_hashed.wrapping_sub(arrivals_before);
                let expected = u64::from(hashed.is_none());
                assert_eq!(
                    (hashed_here, arrivals),
                    (expected, expected),
                    "block {i} (bulk import: {bulk_import})"
                );
                assert_eq!(chain.tx_hash_recomputes, recomputes_before, "block {i}");
                // The leaves a block arrived with are the ones the
                // processing call uses: it builds leaves in a pass of
                // their own no more often than for a block it hashed
                // itself.
                assert_eq!(
                    crate::blockhashes::LEAVES_HASHED
                        .get()
                        .wrapping_sub(leaves_before),
                    leaves_of_a_plain_block,
                    "block {i} (bulk import: {bulk_import}): the merkle leaves were built again"
                );
                // The mirror holds the allocation that arrived.
                assert!(
                    Arc::ptr_eq(&chain.blocks[&block.header.block_hash().0], &shared),
                    "block {i}"
                );
                assert!(chain.accepted_tx_hashes.is_none(), "block {i}");
            }
        }
    }

    /// A block that arrives with its hashes brings the roots of its two
    /// merkle trees, and the processing call builds neither tree for the
    /// check that compares them with the header: two trees fewer than
    /// for the same block arriving without, whether the agenda that
    /// selects the commitment is decided for the block or not.  Where it
    /// is decided the commitment is proven by that check, nothing checks
    /// it again, and the call builds no tree at all.  Where it is not,
    /// the contextual check builds both trees from the block again,
    /// whatever the block arrived with.
    #[test]
    fn a_hashed_block_is_processed_without_building_its_merkle_trees() {
        let (now, blocks) = tip_extensions(30);
        for decided in [false, true] {
            let mut params = dcroxide_chaincfg::regnet_params();
            if decided {
                force_deployment_result(
                    &mut params,
                    crate::agendas::VOTE_ID_HEADER_COMMITMENTS,
                    "no",
                );
            }
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            // A twin that is handed every block without hashes.
            let mut twin = Chain::new(&params, Hash::ZERO, false);
            for (i, block) in blocks.iter().enumerate() {
                let before = crate::blockhashes::TREES_BUILT.get();
                let (_, errs) = twin.process_block(block, now, &params);
                assert!(errs.is_empty(), "block {i} on the twin: {errs:?}");
                let trees_of_a_plain_block =
                    crate::blockhashes::TREES_BUILT.get().wrapping_sub(before);
                assert_eq!(
                    trees_of_a_plain_block,
                    if decided { 2 } else { 4 },
                    "block {i} (decided: {decided})"
                );

                let shared = Arc::new(block.clone());
                // Every other block arrives hashed.  The trees built
                // where it is hashed are not the processing call's.
                let hashed = (i % 2 == 0).then(|| HashedBlock::new(Arc::clone(&shared)));
                let before = crate::blockhashes::TREES_BUILT.get();
                let (_, errs) = match &hashed {
                    Some(hashed) => chain.process_hashed_block(hashed, now, &params),
                    None => chain.process_shared_block(&shared, now, &params),
                };
                assert!(errs.is_empty(), "block {i}: {errs:?}");
                let tip = chain.best_chain.tip().expect("tip");
                assert_eq!(chain.store.node(tip).hash, block.header.block_hash());
                let spared = if hashed.is_some() { 2 } else { 0 };
                assert_eq!(
                    crate::blockhashes::TREES_BUILT.get().wrapping_sub(before),
                    trees_of_a_plain_block - spared,
                    "block {i} (decided: {decided}, hashed: {})",
                    hashed.is_some()
                );
                // The commitment that was checked is recorded under the
                // block's hash however the block arrived.
                assert!(
                    chain
                        .recent_merkle_checks
                        .hashes
                        .contains(&block.header.block_hash().0),
                    "block {i} (decided: {decided})"
                );
            }
        }
    }

    /// A block that arrives with its hashes brings its counts of
    /// signature operations, and the contextual check made as it is
    /// accepted reads the one its treasury agenda answer selects in
    /// place of counting the block, with and without full validation.
    /// The same block arriving without is counted by that check once,
    /// and neither is counted again when it is connected.  The outcome
    /// is the same either way.
    #[test]
    fn a_hashed_block_is_processed_without_counting_its_sig_ops() {
        let params = dcroxide_chaincfg::regnet_params();
        let (now, blocks) = tip_extensions(30);
        for bulk_import in [false, true] {
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            chain.bulk_import_mode = bulk_import;
            // A twin that is handed every block without hashes.
            let mut twin = Chain::new(&params, Hash::ZERO, false);
            twin.bulk_import_mode = bulk_import;
            for (i, block) in blocks.iter().enumerate() {
                let what = format!("block {i} (bulk import: {bulk_import})");
                let before = crate::blockhashes::SIG_OP_LOOPS.get();
                let twin_result = twin.process_block(block, now, &params);
                assert!(
                    twin_result.1.is_empty(),
                    "{what} on the twin: {twin_result:?}"
                );
                assert_eq!(
                    crate::blockhashes::SIG_OP_LOOPS.get().wrapping_sub(before),
                    1,
                    "{what} on the twin"
                );

                let shared = Arc::new(block.clone());
                // Every other block arrives hashed.
                let hashed = (i % 2 == 0).then(|| HashedBlock::new(Arc::clone(&shared)));
                let before = crate::blockhashes::SIG_OP_LOOPS.get();
                let result = match &hashed {
                    Some(hashed) => chain.process_hashed_block(hashed, now, &params),
                    None => chain.process_shared_block(&shared, now, &params),
                };
                assert_eq!(result, twin_result, "{what}");
                assert_eq!(
                    crate::blockhashes::SIG_OP_LOOPS.get().wrapping_sub(before),
                    u64::from(hashed.is_none()),
                    "{what} (hashed: {})",
                    hashed.is_some()
                );
                let tip = chain.best_chain.tip().expect("tip");
                assert_eq!(chain.store.node(tip).hash, block.header.block_hash());
                assert!(chain.accepted_tx_hashes.is_none(), "{what}");
            }
        }
    }

    /// dcrd's full block battery through `process_hashed_block`, beside
    /// `process_block` on a twin chain: every row gives the same result,
    /// and the chain handed hashed blocks counts the signature
    /// operations of the block a call processes only where the count
    /// the block arrived with is over the limit.  Each call counts the
    /// blocks it checks in context other than that one, those linked
    /// with it and those a reorganization attaches, on both chains.  So
    /// a row costs the hashed chain the twin's counts, less one where
    /// the block was checked as it was accepted and its count is within
    /// the limit; over the limit, the hashed chain counts the block
    /// itself.  Five of the six rows dcrd refuses for too many signature
    /// operations are refused through that count.  The sixth has a count
    /// within the limit and is refused as it is connected, by the count
    /// that includes pay-to-script-hash inputs, on both chains.
    #[test]
    fn the_battery_counts_a_hashed_block_only_over_the_limit() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut twin = Chain::new(&params, Hash::ZERO, false);
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let mut now = 0;
        let (mut spared, mut counted_over, mut refused_within) = (0u64, Vec::new(), Vec::new());
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            let hex = match f[0] {
                "now" => {
                    now = f[1].parse().expect("now");
                    continue;
                }
                "accept" => f[4],
                "reject" => f[3],
                "orphanorreject" => f[2],
                _ => continue,
            };
            let name = f[1];
            let (block, _) = MsgBlock::from_bytes(&dcroxide_testutil::unhex(hex)).expect("block");
            let hashed = HashedBlock::new(Arc::new(block.clone()));
            // No block of the battery has a count over the limit under
            // one answer of the treasury agenda only.
            let counts = hashed.sig_ops();
            let over = !crate::validate::sig_op_count_is_within_limit(counts.get(false));
            assert_eq!(
                over,
                !crate::validate::sig_op_count_is_within_limit(counts.get(true)),
                "{name}"
            );

            let loops = || crate::blockhashes::SIG_OP_LOOPS.get();
            let before = loops();
            let twin_result = twin.process_block(&block, now, &params);
            let twin_loops = loops() - before;
            let before = loops();
            let result = chain.process_hashed_block(&hashed, now, &params);
            let hashed_loops = loops() - before;

            assert_eq!(result, twin_result, "{name}");
            if over {
                assert_eq!(hashed_loops, twin_loops, "{name}");
                if twin_loops > 0 {
                    let err = result.1.first().expect("refused");
                    assert_eq!(err.kind, RuleErrorKind::TooManySigOps, "{name}");
                    counted_over.push(name);
                }
            } else {
                let fewer = twin_loops
                    .checked_sub(hashed_loops)
                    .unwrap_or_else(|| panic!("{name}: {twin_loops} against {hashed_loops}"));
                assert!(fewer <= 1, "{name}: {twin_loops} against {hashed_loops}");
                spared += fewer;
                if result
                    .1
                    .iter()
                    .any(|err| err.kind == RuleErrorKind::TooManySigOps)
                {
                    refused_within.push(name);
                }
            }
        }
        assert_eq!(counted_over, ["bcs2", "bmo2", "bmo4", "bmo6", "bsc1"]);
        assert_eq!(refused_within, ["bshso1"]);
        // One for each row whose block was checked in context as it was
        // accepted, within the limit.
        assert_eq!(spared, 262);
    }

    /// Counts reach the contextual check only for the block the
    /// processing call is processing.  A block whose data arrived, hashed
    /// and counted, before its parent's is checked when the parent's
    /// data links it, by the call that processes the parent, and that
    /// check counts it: its counts went with the call that delivered it.
    /// The parent is checked with the counts it arrived with.
    #[test]
    fn a_block_linked_by_its_parent_is_counted_by_the_check() {
        let params = dcroxide_chaincfg::regnet_params();
        let (now, blocks) = tip_extensions(12);
        let (parent, child) = (&blocks[10], &blocks[11]);
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        for (i, block) in blocks[..10].iter().enumerate() {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "block {i}: {errs:?}");
        }
        for header in [&parent.header, &child.header] {
            chain
                .process_block_header(header, now, &params)
                .expect("header");
        }

        // The child first: its data is accepted and waits for the
        // parent's, and nothing is checked in context.
        let before = crate::blockhashes::SIG_OP_LOOPS.get();
        let (_, errs) =
            chain.process_hashed_block(&HashedBlock::new(Arc::new(child.clone())), now, &params);
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(crate::blockhashes::SIG_OP_LOOPS.get(), before);
        assert_ne!(
            chain.store.node(chain.best_chain.tip().expect("tip")).hash,
            child.header.block_hash()
        );

        // The parent links both: one count, the child's.
        let before = crate::blockhashes::SIG_OP_LOOPS.get();
        let (_, errs) =
            chain.process_hashed_block(&HashedBlock::new(Arc::new(parent.clone())), now, &params);
        assert!(errs.is_empty(), "{errs:?}");
        assert_eq!(
            crate::blockhashes::SIG_OP_LOOPS.get().wrapping_sub(before),
            1
        );
        let tip = chain.best_chain.tip().expect("tip");
        assert_eq!(chain.store.node(tip).hash, child.header.block_hash());
    }

    /// The contextual check counts, and reads the carried count, by the
    /// answer its treasury agenda query gives for the block.  A block
    /// one transaction longer than a block of the battery, whose count
    /// is at the limit while `OP_TSPEND` does not count and two over it
    /// once it does, passes the check over the battery's chain, where
    /// the agenda is inactive.  The same block shaped for the agenda,
    /// with a version 3 coinbase and a treasurybase, fails it over the
    /// same chain with the agenda forced active, with the error and text
    /// of the check's own count under that answer.  Each is checked
    /// with the counts it carries and without, to the same result.
    #[test]
    fn the_contextual_check_counts_by_its_treasury_agenda_answer() {
        use crate::validate::{
            MAX_SIG_OPS_PER_BLOCK, check_block_sig_ops, count_block_sig_ops,
            determine_check_tx_flags,
        };
        use dcroxide_txscript::{OP_CHECKSIG, OP_DATA_12, OP_RETURN, OP_TADD, OP_TSPEND};
        use dcroxide_wire::{TxIn, TxOut};

        let inactive = dcroxide_chaincfg::regnet_params();
        let mut active = dcroxide_chaincfg::regnet_params();
        force_deployment_result(&mut active, crate::agendas::VOTE_ID_TREASURY, "yes");

        let (now, blocks) = tip_extensions(30);
        let (last, earlier) = blocks.split_last().expect("blocks");
        let mut chain = Chain::new(&inactive, Hash::ZERO, false);
        for (i, block) in earlier.iter().enumerate() {
            let (_, errs) = chain.process_block(block, now, &inactive);
            assert!(errs.is_empty(), "block {i}: {errs:?}");
        }
        let parent_id = chain.best_chain.tip().expect("tip");
        let parent_stake_node = chain
            .fetch_stake_node(parent_id, &inactive)
            .expect("stake node");
        let prev_height = chain.store.node(parent_id).height;
        let view = NodeBranchView {
            store: &chain.store,
            tip: parent_id,
        };
        for (params, treasury) in [(&inactive, false), (&active, true)] {
            let flags = determine_check_tx_flags(&view, Some(prev_height), params).expect("flags");
            assert_eq!(flags.is_treasury_enabled(), treasury);
        }
        let height = u32::try_from(prev_height + 1).expect("height");

        // The block shaped for the agenda: a version 3 coinbase, whose
        // first output then commits to the height, without the output
        // that pays the project subsidy, which a treasurybase pays once
        // the agenda is active.
        let mut shaped = last.clone();
        let coinbase = &mut shaped.transactions[0];
        coinbase.version = dcroxide_stake::TX_VERSION_TREASURY;
        coinbase.tx_out.remove(0);
        let mut height_commitment = vec![OP_RETURN, OP_DATA_12];
        height_commitment.extend(height.to_le_bytes());
        height_commitment.extend([0; 8]);
        shaped.stransactions.insert(
            0,
            MsgTx {
                version: dcroxide_stake::TX_VERSION_TREASURY,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: 0,
                    },
                    block_index: u32::MAX,
                    ..TxIn::default()
                }],
                tx_out: vec![
                    TxOut {
                        value: 1,
                        pk_script: vec![OP_TADD],
                        ..TxOut::default()
                    },
                    TxOut {
                        pk_script: height_commitment,
                        ..TxOut::default()
                    },
                ],
                ..MsgTx::default()
            },
        );
        assert!(dcroxide_stake::is_treasury_base(&shaped.stransactions[0]));

        let pow_limit = dcroxide_standalone::BigInt::from_bytes_be(
            dcroxide_standalone::Sign::Plus,
            &inactive.pow_limit.to_be_bytes(),
        );
        for (params, treasury, mut block) in
            [(&inactive, false, last.clone()), (&active, true, shaped)]
        {
            let what = format!("treasury: {treasury}");
            let combined = dcroxide_standalone::calc_combined_tx_tree_merkle_root(
                &last.transactions,
                &last.stransactions,
            ) == last.header.merkle_root;

            // One more regular transaction, whose output takes the count
            // to the limit and whose input script holds two treasury
            // spend opcodes (an output may not hold one once the agenda
            // is active, `ErrRegTxCreateStakeOut`).
            let counted = count_block_sig_ops(&block, false).expect("count");
            assert_eq!(count_block_sig_ops(&block, true), Some(counted), "{what}");
            let room = usize::try_from(MAX_SIG_OPS_PER_BLOCK).expect("limit")
                - usize::try_from(counted).expect("count");
            block.transactions.push(MsgTx {
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash([7; 32]),
                        index: 0,
                        tree: 0,
                    },
                    signature_script: vec![OP_TSPEND, OP_TSPEND],
                    ..TxIn::default()
                }],
                tx_out: vec![TxOut {
                    value: 1,
                    pk_script: vec![OP_CHECKSIG; room],
                    ..TxOut::default()
                }],
                ..MsgTx::default()
            });

            // The header commits to the trees as the battery's did, and
            // meets its target under either proof of work hash.
            if combined {
                block.header.merkle_root = dcroxide_standalone::calc_combined_tx_tree_merkle_root(
                    &block.transactions,
                    &block.stransactions,
                );
            } else {
                block.header.merkle_root =
                    dcroxide_standalone::calc_tx_tree_merkle_root(&block.transactions);
                block.header.stake_root =
                    dcroxide_standalone::calc_tx_tree_merkle_root(&block.stransactions);
            }
            block.header.size = u32::try_from(block.serialize_size()).expect("size");
            let meets = |header: &BlockHeader| {
                [header.pow_hash_v1(), header.pow_hash_v2()]
                    .iter()
                    .all(|hash| {
                        dcroxide_standalone::check_proof_of_work(hash, header.bits, &pow_limit)
                            .is_ok()
                    })
            };
            while !meets(&block.header) {
                block.header.nonce += 1;
            }

            let counts = BlockSigOps::compute(&block);
            assert_eq!(counts.get(false), Some(5_000), "{what}");
            assert_eq!(counts.get(true), Some(5_002), "{what}");
            let expected = check_block_sig_ops(&block, treasury).map(drop);
            assert_eq!(expected.is_err(), treasury, "{what}: {expected:?}");
            if let Err(err) = &expected {
                assert_eq!(err.kind, RuleErrorKind::TooManySigOps, "{what}");
            }
            for carried in [Some(&counts), None] {
                let result = check_block_context_for(
                    &chain.store,
                    parent_id,
                    &block,
                    None,
                    carried,
                    None,
                    None,
                    &parent_stake_node,
                    false,
                    &mut LruHashSet::new(4),
                    params,
                );
                assert_eq!(result, expected, "{what}, carried: {}", carried.is_some());
            }
        }
    }

    /// The data sanity checks a processing call made, as the unit tests
    /// count them (`blockhashes::SANITY_CHECKS`), while `f` ran.
    fn sanity_checks_made<T>(f: impl FnOnce() -> T) -> (T, u64) {
        let before = crate::blockhashes::SANITY_CHECKS.get();
        let result = f();
        (
            result,
            crate::blockhashes::SANITY_CHECKS.get().wrapping_sub(before),
        )
    }

    /// A block hashed and checked for its data's sanity before it
    /// reached the chain, as the reader thread checks it.
    fn checked(block: &Arc<MsgBlock>, params: &Params) -> HashedBlock {
        let mut hashed = HashedBlock::new(Arc::clone(block));
        hashed.check_data_sanity(crate::validate::DataSanityParams::of(params));
        hashed
    }

    /// A block that arrives hashed with the verdict of its data sanity
    /// checks, reached with the values of the parameters it is processed
    /// with, is not checked again by the processing call, with and
    /// without full validation.  One that arrives hashed without a
    /// verdict, or plain, is checked once, as before.  The outcome is the
    /// same every way.
    #[test]
    fn a_checked_block_is_processed_without_its_data_sanity_checks() {
        let params = dcroxide_chaincfg::regnet_params();
        let (now, blocks) = tip_extensions(30);
        for bulk_import in [false, true] {
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            chain.bulk_import_mode = bulk_import;
            // A twin that is handed every block plain.
            let mut twin = Chain::new(&params, Hash::ZERO, false);
            twin.bulk_import_mode = bulk_import;
            for (i, block) in blocks.iter().enumerate() {
                let what = format!("block {i} (bulk import: {bulk_import})");
                let (twin_result, twin_checks) =
                    sanity_checks_made(|| twin.process_block(block, now, &params));
                assert!(
                    twin_result.1.is_empty(),
                    "{what} on the twin: {twin_result:?}"
                );
                assert_eq!(twin_checks, 1, "{what} on the twin");

                // In turn: checked, hashed without a verdict, plain.
                let shared = Arc::new(block.clone());
                let arrivals_before = chain.arrivals_checked;
                let (result, checks) = match i % 3 {
                    0 => {
                        let hashed = checked(&shared, &params);
                        sanity_checks_made(|| chain.process_hashed_block(&hashed, now, &params))
                    }
                    1 => {
                        let hashed = HashedBlock::new(Arc::clone(&shared));
                        sanity_checks_made(|| chain.process_hashed_block(&hashed, now, &params))
                    }
                    _ => sanity_checks_made(|| chain.process_shared_block(&shared, now, &params)),
                };
                assert_eq!(result, twin_result, "{what}");
                assert_eq!(checks, u64::from(i % 3 != 0), "{what}");
                assert_eq!(
                    chain.arrivals_checked.wrapping_sub(arrivals_before),
                    checks,
                    "{what}"
                );
                let tip = chain.best_chain.tip().expect("tip");
                assert_eq!(chain.store.node(tip).hash, block.header.block_hash());
            }
        }
    }

    /// dcrd's full block battery through `process_hashed_block`, every
    /// block checked for its data's sanity as the reader thread checks
    /// it, beside `process_block` on a twin chain.  Every row gives the
    /// same result, and the chain handed the verdicts makes the checks
    /// for no row, where the twin makes them for every row that gets as
    /// far as them.  A failing verdict is the result exactly where the
    /// twin's checks refuse the block, with the same error.  Thirteen
    /// rows are refused that way, of ten kinds; no row whose verdict
    /// fails is refused by a check before them.  Each of those blocks
    /// then arrives a second time and is refused by its verdict again:
    /// over the battery's chain no data commitment is proven before the
    /// checks, so none was marked.  Where an earlier check does refuse a
    /// block whose verdict fails, that refusal is the result
    /// (`a_failing_verdict_is_not_read_where_an_earlier_check_refuses_the_block`,
    /// `a_block_refused_by_its_verdict_is_known_invalid_when_it_arrives_again`).
    #[test]
    fn the_battery_returns_a_carried_verdict_where_the_checks_are_made() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut twin = Chain::new(&params, Hash::ZERO, false);
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let mut now = 0;
        let (mut reached, mut refused_there, mut failing) = (0usize, Vec::new(), Vec::new());
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            let hex = match f[0] {
                "now" => {
                    now = f[1].parse().expect("now");
                    continue;
                }
                "accept" => f[4],
                "reject" => f[3],
                "orphanorreject" => f[2],
                _ => continue,
            };
            let name = f[1];
            let (block, _) = MsgBlock::from_bytes(&dcroxide_testutil::unhex(hex)).expect("block");
            let hashed = checked(&Arc::new(block.clone()), &params);
            let verdict = hashed
                .data_sanity()
                .and_then(|verdict| verdict.for_params(&params))
                .expect("a verdict for these parameters")
                .clone();

            let (twin_result, twin_checks) =
                sanity_checks_made(|| twin.process_block(&block, now, &params));
            let (result, checks) =
                sanity_checks_made(|| chain.process_hashed_block(&hashed, now, &params));
            assert_eq!(result, twin_result, "{name}");
            assert_eq!(checks, 0, "{name}");
            match (twin_checks, verdict) {
                (1, Ok(())) => reached += 1,
                (1, Err(err)) => {
                    reached += 1;
                    assert_eq!(result, (0, alloc::vec![err.clone()]), "{name}");
                    refused_there.push((name, err.kind.kind_name()));
                }
                (0, Ok(())) => {}
                (0, Err(err)) => panic!("{name}: refused before the checks, {err:?}"),
                (n, _) => panic!("{name}: the twin checked {n} times"),
            }
            if hashed.data_sanity().is_some_and(|verdict| {
                verdict
                    .for_params(&params)
                    .is_some_and(|verdict| verdict.is_err())
            }) {
                failing.push((name, block, hashed));
            }
        }
        assert_eq!(reached, 331);
        assert_eq!(
            refused_there,
            [
                ("bv1", "ErrDuplicateTxInputs"),
                ("bv5", "ErrFreshStakeMismatch"),
                ("bsd0", "ErrNotEnoughStake"),
                ("bsd1", "ErrStakeBelowMinimum"),
                ("bmf2", "ErrNoTransactions"),
                ("bmf7", "ErrWrongBlockSize"),
                ("bmf14", "ErrDuplicateTx"),
                ("bmf25", "ErrMissingTxOut"),
                ("bmf31", "ErrMissingTxOut"),
                ("bmf35", "ErrMissingTxOut"),
                ("bmf38", "ErrDuplicateTx"),
                ("bmf39", "ErrDuplicateTx"),
                ("bts2", "ErrMissingTxOut"),
                ("bts7", "ErrMissingTxOut"),
                ("bts8", "ErrMissingTxOut"),
                ("bts9", "ErrMissingTxOut"),
                ("bcb6", "ErrNoTxInputs"),
                ("bcb7", "ErrNoTxOutputs"),
                ("bcb8", "ErrBadTxOutValue"),
                ("bcb9", "ErrBadTxOutValue"),
                ("bcb10", "ErrBadTxOutValue"),
                ("bcb14", "ErrDuplicateTxInputs"),
            ]
        );

        // Every block refused with its verdict arrives again, with the
        // same verdict.  None of them was marked as failed: over the
        // battery's chain the header commitments agenda is not decided,
        // so no data commitment is proven before the sanity checks.  So
        // the twin's checks refuse each again, and the verdict is the
        // result again.  (A block that was marked is refused before the
        // checks: `a_block_refused_by_its_verdict_is_known_invalid_when_it_arrives_again`.)
        assert_eq!(failing.len(), refused_there.len());
        for (name, block, hashed) in &failing {
            let verdict = hashed
                .data_sanity()
                .and_then(|verdict| verdict.for_params(&params))
                .expect("a verdict")
                .clone()
                .expect_err("failing");
            let (twin_result, twin_checks) =
                sanity_checks_made(|| twin.process_block(block, now, &params));
            let (result, checks) =
                sanity_checks_made(|| chain.process_hashed_block(hashed, now, &params));
            assert_eq!(result, twin_result, "{name} again");
            assert_eq!((checks, twin_checks), (0, 1), "{name} again");
            assert_eq!(result, (0, alloc::vec![verdict]), "{name} again");
        }
        // The chains' own count of the arriving blocks they checked says
        // the same.
        assert_eq!(chain.arrivals_checked, 0);
        assert_eq!(
            twin.arrivals_checked,
            u64::try_from(reached + failing.len()).expect("count")
        );
    }

    /// A block refused by its verdict where its data commitment is
    /// proven is marked as failed, as the checks' own refusal marks it,
    /// and when it arrives again, with the same verdict, it is refused
    /// as a block known to be invalid, before the sanity checks, on both
    /// chains.  The block is the next block of the battery with one
    /// output paying a negative amount, its header committing to the
    /// changed transactions, over a chain where the header commitments
    /// agenda is decided, so that the merkle check proves the
    /// commitment.
    #[test]
    fn a_block_refused_by_its_verdict_is_known_invalid_when_it_arrives_again() {
        let mut params = dcroxide_chaincfg::regnet_params();
        force_deployment_result(
            &mut params,
            crate::agendas::VOTE_ID_HEADER_COMMITMENTS,
            "no",
        );
        let (now, blocks) = tip_extensions(4);
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let mut twin = Chain::new(&params, Hash::ZERO, false);
        for (i, block) in blocks[..3].iter().enumerate() {
            for chain in [&mut chain, &mut twin] {
                let (_, errs) = chain.process_block(block, now, &params);
                assert!(errs.is_empty(), "block {i}: {errs:?}");
            }
        }

        let mut block = blocks[3].clone();
        block.transactions[0].tx_out[0].value = -1;
        assert_eq!(
            block.header.merkle_root,
            dcroxide_standalone::calc_tx_tree_merkle_root(&blocks[3].transactions),
            "the battery's block commits to its trees one by one"
        );
        block.header.merkle_root =
            dcroxide_standalone::calc_tx_tree_merkle_root(&block.transactions);
        let pow_limit = dcroxide_standalone::BigInt::from_bytes_be(
            dcroxide_standalone::Sign::Plus,
            &params.pow_limit.to_be_bytes(),
        );
        let meets = |header: &BlockHeader| {
            [header.pow_hash_v1(), header.pow_hash_v2()]
                .iter()
                .all(|hash| {
                    dcroxide_standalone::check_proof_of_work(hash, header.bits, &pow_limit).is_ok()
                })
        };
        while !meets(&block.header) {
            block.header.nonce = block.header.nonce.wrapping_add(1);
        }
        let block = Arc::new(block);
        let hashed = checked(&block, &params);
        let refused = hashed
            .data_sanity()
            .and_then(|verdict| verdict.for_params(&params))
            .expect("a verdict")
            .clone()
            .expect_err("a negative amount");
        assert_eq!(refused.kind, RuleErrorKind::BadTxOutValue, "{refused:?}");

        // The first time, the verdict is the result, and marks the block.
        let (twin_result, twin_checks) =
            sanity_checks_made(|| twin.process_shared_block(&block, now, &params));
        let (result, checks) =
            sanity_checks_made(|| chain.process_hashed_block(&hashed, now, &params));
        assert_eq!(result, twin_result);
        assert_eq!((checks, twin_checks), (0, 1));
        assert_eq!(result, (0, alloc::vec![refused.clone()]));
        for chain in [&chain, &twin] {
            let node = chain
                .index
                .lookup_node(&block.header.block_hash())
                .expect("indexed");
            assert!(
                chain.index.node_status(&chain.store, node).known_invalid(),
                "the block is marked"
            );
        }

        // The second time, the block is known to be invalid, and the
        // verdict is not read.
        let (twin_result, twin_checks) =
            sanity_checks_made(|| twin.process_shared_block(&block, now, &params));
        let (result, checks) =
            sanity_checks_made(|| chain.process_hashed_block(&hashed, now, &params));
        assert_eq!(result, twin_result);
        assert_eq!((checks, twin_checks), (0, 0));
        assert_eq!(result.1.len(), 1, "{result:?}");
        assert_ne!(result.1[0], refused, "{result:?}");
        assert_eq!(
            result.1[0].kind,
            RuleErrorKind::KnownInvalidBlock,
            "{result:?}"
        );
    }

    /// A block whose verdict fails, and which a check that comes before
    /// the data sanity checks refuses, is refused by that check, with
    /// its kind and text, as the block arriving plain is: an accepted
    /// block's header over transactions of which one pays a negative
    /// amount is a duplicate block, and the next block's header over
    /// such transactions fails the merkle check.  Neither chain makes
    /// the sanity checks.
    #[test]
    fn a_failing_verdict_is_not_read_where_an_earlier_check_refuses_the_block() {
        let params = dcroxide_chaincfg::regnet_params();
        let (now, blocks) = tip_extensions(4);
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let mut twin = Chain::new(&params, Hash::ZERO, false);
        for (i, block) in blocks[..3].iter().enumerate() {
            for chain in [&mut chain, &mut twin] {
                let (_, errs) = chain.process_block(block, now, &params);
                assert!(errs.is_empty(), "block {i}: {errs:?}");
            }
        }
        let negative = |block: &MsgBlock| {
            let mut block = block.clone();
            block.transactions[0].tx_out[0].value = -1;
            Arc::new(block)
        };
        for (block, kind) in [
            (negative(&blocks[2]), RuleErrorKind::DuplicateBlock),
            (negative(&blocks[3]), RuleErrorKind::BadMerkleRoot),
        ] {
            let hashed = checked(&block, &params);
            let verdict = hashed
                .data_sanity()
                .and_then(|verdict| verdict.for_params(&params))
                .expect("a verdict")
                .clone();
            let refused = verdict.expect_err("a negative amount");
            assert_eq!(refused.kind, RuleErrorKind::BadTxOutValue, "{refused:?}");

            let (twin_result, twin_checks) =
                sanity_checks_made(|| twin.process_shared_block(&block, now, &params));
            let (result, checks) =
                sanity_checks_made(|| chain.process_hashed_block(&hashed, now, &params));
            assert_eq!(result, twin_result);
            assert_eq!((checks, twin_checks), (0, 0));
            assert_eq!(result.1.len(), 1, "{result:?}");
            assert_eq!(result.1[0].kind, kind, "{result:?}");
        }
    }

    /// A verdict is read only with the values it was reached with.  A
    /// block whose coinbase passes the network's largest transaction
    /// size, checked with that size set one byte under it, is accepted
    /// by a chain that processes it with the network's parameters, which
    /// makes the checks itself.  The same block checked with the
    /// network's values, and processed with that size set under it,
    /// is refused for its coinbase's size, as a block arriving plain is.
    #[test]
    fn a_verdict_reached_with_other_values_is_not_read() {
        let params = dcroxide_chaincfg::regnet_params();
        let (now, blocks) = tip_extensions(6);
        let (last, earlier) = blocks.split_last().expect("blocks");
        let mut tight = params.clone();
        tight.max_tx_size = last.transactions[0].serialize_size() - 1;
        let last = Arc::new(last.clone());
        let fresh = || {
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            for (i, block) in earlier.iter().enumerate() {
                let (_, errs) = chain.process_block(block, now, &params);
                assert!(errs.is_empty(), "block {i}: {errs:?}");
            }
            chain
        };

        // Checked with the size under the coinbase's: the verdict says
        // too big, and is not read.
        let hashed = checked(&last, &tight);
        let carried = hashed.data_sanity().expect("a verdict");
        assert_eq!(carried.for_params(&params), None);
        let refused = carried
            .for_params(&tight)
            .expect("its own values")
            .clone()
            .expect_err("too big");
        assert_eq!(refused.kind, RuleErrorKind::TxTooBig, "{refused:?}");
        let mut chain = fresh();
        let (result, checks) =
            sanity_checks_made(|| chain.process_hashed_block(&hashed, now, &params));
        assert_eq!(result, (0, Vec::new()));
        assert_eq!(checks, 1);
        let tip = chain.best_chain.tip().expect("tip");
        assert_eq!(chain.store.node(tip).hash, last.header.block_hash());

        // Checked with the network's values and processed with the size
        // under the coinbase's: the chain's own checks refuse it, as they
        // refuse the block arriving plain.
        let hashed = checked(&last, &params);
        let mut chain = fresh();
        let (result, checks) =
            sanity_checks_made(|| chain.process_hashed_block(&hashed, now, &tight));
        assert_eq!(checks, 1);
        assert_eq!(result, (0, alloc::vec![refused.clone()]));
        let mut twin = fresh();
        assert_eq!(twin.process_shared_block(&last, now, &tight), result);
    }

    /// The contextual proof of work check reaches the same verdict, with
    /// the same text, when it is handed the header's block hash as when
    /// it hashes the header itself, for a header that meets its target
    /// and for one that does not.  While the version 1 proof of work
    /// applies the hash in hand is the one compared and the header is
    /// not hashed; under the version 2 proof of work the hash in hand is
    /// not the proof of work hash and plays no part.
    #[test]
    fn the_contextual_proof_of_work_check_takes_the_block_hash_it_is_handed() {
        use crate::validate::{check_proof_of_work_context, check_proof_of_work_context_with_hash};
        use dcroxide_wire::header_hashes_on_this_thread;

        let (_, blocks) = tip_extensions(1);
        let pow_limit = dcroxide_standalone::BigInt::from_bytes_be(
            dcroxide_standalone::Sign::Plus,
            &dcroxide_chaincfg::regnet_params().pow_limit.to_be_bytes(),
        );
        let meets_v1 = |header: &BlockHeader| {
            dcroxide_standalone::check_proof_of_work(&header.pow_hash_v1(), header.bits, &pow_limit)
                .is_ok()
        };
        let meets_v2 = |header: &BlockHeader| {
            dcroxide_standalone::check_proof_of_work(&header.pow_hash_v2(), header.bits, &pow_limit)
                .is_ok()
        };
        // Four headers of the battery's first block, by nonce: one for
        // each combination of meeting the target under the two proof of
        // work hashes.
        let with_nonce = |v1: bool, v2: bool| {
            let mut header = blocks[0].header;
            header.nonce = 0;
            while (meets_v1(&header), meets_v2(&header)) != (v1, v2) {
                header.nonce += 1;
            }
            header
        };
        let headers = [
            with_nonce(true, true),
            with_nonce(true, false),
            with_nonce(false, true),
            with_nonce(false, false),
        ];

        for blake3 in [false, true] {
            let mut params = dcroxide_chaincfg::regnet_params();
            force_deployment_result(
                &mut params,
                crate::agendas::VOTE_ID_BLAKE3_POW,
                if blake3 { "yes" } else { "no" },
            );
            let chain = Chain::new(&params, Hash::ZERO, false);
            let view = NodeBranchView {
                store: &chain.store,
                tip: chain.best_chain.tip().expect("tip"),
            };
            for header in &headers {
                let what = format!("blake3: {blake3}, nonce {}", header.nonce);
                let hash = header.block_hash();
                let meets = if blake3 {
                    meets_v2(header)
                } else {
                    meets_v1(header)
                };

                let before = header_hashes_on_this_thread();
                let handed = check_proof_of_work_context_with_hash(
                    &view,
                    header,
                    Some(&hash),
                    0,
                    false,
                    &params,
                );
                assert_eq!(
                    header_hashes_on_this_thread(),
                    before,
                    "{what}: the header was hashed beside the hash in hand"
                );
                let hashing = check_proof_of_work_context(&view, header, 0, false, &params);
                assert_eq!(
                    header_hashes_on_this_thread() - before,
                    u64::from(!blake3),
                    "{what}"
                );

                assert_eq!(handed, hashing, "{what}");
                assert_eq!(handed.is_ok(), meets, "{what}: {handed:?}");
                if let Err(err) = &handed {
                    assert_eq!(err.kind, RuleErrorKind::HighHash, "{what}");
                }
                // The flag that skips the check skips it either way.
                assert_eq!(
                    check_proof_of_work_context_with_hash(
                        &view,
                        header,
                        Some(&hash),
                        0,
                        true,
                        &params
                    ),
                    Ok(()),
                    "{what}"
                );
            }
        }
    }

    /// The contextual block checks reach the same verdict, with the same
    /// text, and leave the same record in the recent merkle checks when
    /// they are handed the block's hash as when they hash the header
    /// themselves: for the battery's blocks that extend the tip, each
    /// checked over its parent, and for the same blocks with another
    /// transaction than the header commits to.  Handed the hash, they
    /// hash no header.
    #[test]
    fn the_contextual_checks_take_the_block_hash_they_are_handed() {
        use dcroxide_wire::header_hashes_on_this_thread;

        let params = dcroxide_chaincfg::regnet_params();
        let (now, blocks) = tip_extensions(30);
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let (mut passed, mut failed) = (0usize, 0usize);
        for (i, block) in blocks.iter().enumerate() {
            let parent_id = chain.best_chain.tip().expect("tip");
            let parent_stake_node = chain
                .fetch_stake_node(parent_id, &params)
                .expect("stake node");
            let mut altered = block.clone();
            altered.transactions[0].lock_time ^= 1;
            for case in [block, &altered] {
                let hash = case.header.block_hash();
                let check = |block_hash: Option<&Hash>| {
                    let mut merkle_checks = LruHashSet::new(4);
                    let before = header_hashes_on_this_thread();
                    let result = check_block_context_for(
                        &chain.store,
                        parent_id,
                        case,
                        block_hash,
                        None,
                        None,
                        None,
                        &parent_stake_node,
                        false,
                        &mut merkle_checks,
                        &params,
                    );
                    let hashed = header_hashes_on_this_thread() - before;
                    (result, merkle_checks.hashes, hashed)
                };
                let (handed, handed_record, handed_hashes) = check(Some(&hash));
                let (hashing, hashing_record, hashing_hashes) = check(None);
                assert_eq!(handed, hashing, "block {i}");
                assert_eq!(handed_record, hashing_record, "block {i}");
                assert_eq!(handed_hashes, 0, "block {i}: a header was hashed");
                assert_eq!(hashing_hashes, 2, "block {i}");
                match &handed {
                    Ok(()) => {
                        assert!(handed_record.contains(&hash.0), "block {i}");
                        passed += 1;
                    }
                    Err(err) => {
                        assert_eq!(err.kind, RuleErrorKind::BadMerkleRoot, "block {i}");
                        assert!(handed_record.is_empty(), "block {i}");
                        failed += 1;
                    }
                }
            }
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "block {i}: {errs:?}");
        }
        assert_eq!((passed, failed), (30, 30));
    }

    /// A block the chain already has is refused as a duplicate before
    /// the hashes it arrived with are looked at.  The block here has an
    /// accepted block's header, hence its hash, over other transactions:
    /// were the hashes read first, the merkle check would refuse it for
    /// its merkle root instead.  It is refused the same way through
    /// every entry.
    #[test]
    fn a_duplicate_block_is_refused_before_its_hashes_are_read() {
        let params = dcroxide_chaincfg::regnet_params();
        let (now, blocks) = tip_extensions(3);
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        for block in &blocks {
            let (_, errs) = chain.process_block(block, now, &params);
            assert!(errs.is_empty(), "{errs:?}");
        }

        let mut altered = blocks[1].clone();
        altered.transactions[0].lock_time ^= 1;
        assert_eq!(altered.header.block_hash(), blocks[1].header.block_hash());
        let hash = altered.header.block_hash();
        let shared = Arc::new(altered.clone());
        let hashed = HashedBlock::new(Arc::clone(&shared));
        // Its merkle root is wrong, so the checks that read the hashes
        // would refuse it for that.
        let wrong_root = crate::validate::check_merkle_roots_with_leaves(
            &altered,
            hashed.merkle_leaves(),
            Some(hashed.merkle_roots()),
            crate::validate::MerkleRootVariant::Original,
        )
        .expect_err("the altered block does not match its header");
        assert_eq!(wrong_root.kind, RuleErrorKind::BadMerkleRoot);

        let arrivals_before = chain.arrivals_hashed;
        let results = [
            chain.process_block(&altered, now, &params),
            chain.process_shared_block(&shared, now, &params),
            chain.process_hashed_block(&hashed, now, &params),
        ];
        for (fork_len, errs) in results {
            assert_eq!(fork_len, 0);
            assert_eq!(errs.len(), 1, "{errs:?}");
            assert_eq!(errs[0].kind, RuleErrorKind::DuplicateBlock);
            assert_eq!(errs[0].description, format!("already have block {hash}"));
        }
        // Nothing was hashed for it, and the chain kept the block it
        // had, not this one.
        assert_eq!(chain.arrivals_hashed, arrivals_before);
        assert!(!Arc::ptr_eq(&chain.blocks[&hash.0], &shared));
        assert_eq!(*chain.blocks[&hash.0], blocks[1]);
    }

    /// The connect checks on the genesis block, no script run, with a
    /// pooled runner that holds an equal copy of the block, or of its
    /// hashes, in place of the one being checked.
    fn connect_check_with_a_copy_in_the_runner(copy_the_block: bool) {
        let params = dcroxide_chaincfg::regnet_params();
        let chain = Chain::new(&params, Hash::ZERO, false);
        let genesis = Arc::new(params.genesis_block.clone());
        let tx_hashes = Arc::new(BlockTxHashes::compute(&genesis));
        let block_copy = Arc::new(MsgBlock::clone(&genesis));
        let hashes_copy = Arc::new(BlockTxHashes::clone(&tx_hashes));
        let (shared_block, shared_hashes) = if copy_the_block {
            (&block_copy, &tx_hashes)
        } else {
            (&genesis, &hashes_copy)
        };
        let tip = chain.best_chain.tip().expect("tip");
        let mut view = UtxoView::new();
        let mut subsidy_cache = dcroxide_standalone::SubsidyCache::new(&params);
        let _ = crate::validate::check_connect_block_with_hashes(
            &NodeBranchView {
                store: &chain.store,
                tip,
            },
            &mut subsidy_cache,
            1,
            genesis.header.block_hash(),
            0,
            0,
            &genesis,
            &tx_hashes,
            &BlockTxTypes::compute(&genesis),
            None,
            None,
            &genesis,
            |_| Ok(Vec::new()),
            &mut view,
            &|_: &OutPoint| -> Option<UtxoEntry> { None },
            None,
            false,
            crate::validate::ScriptRunner::Pooled {
                block: shared_block,
                tx_hashes: shared_hashes,
                sig_cache: None,
            },
            &|_: &MsgBlock| Ok(()),
            &params,
        );
    }

    #[test]
    fn streaming_merkle_matches_calc_merkle_root_all_sizes() {
        for n in 0usize..=130 {
            let leaves: Vec<Hash> = (0..n)
                .map(|i| {
                    let bytes = (i as u64).to_le_bytes();
                    dcroxide_chainhash::hash_h(&bytes)
                })
                .collect();
            let mut ref_leaves = leaves.clone();
            let expected = dcroxide_standalone::calc_merkle_root_in_place(&mut ref_leaves);

            // Push one-by-one.
            let mut single = StreamingMerkle::new();
            for &h in &leaves {
                single.push_leaf(h);
            }
            assert_eq!(single.finish(), expected, "single leaf push n={n}");

            // Push in 8-leaf SIMD batches + remainder.
            let mut batched = StreamingMerkle::new();
            let (chunks, rem) = leaves.as_chunks::<8>();
            for chunk in chunks {
                batched.push_leaf_batch8(chunk);
            }
            for &h in rem {
                batched.push_leaf(h);
            }
            assert_eq!(batched.finish(), expected, "batched8 leaf push n={n}");
        }
    }

    /// The connect checks refuse a pooled runner whose block is not the
    /// very block being connected, in every build and whether or not a
    /// script runs: the script pool's helpers would read the
    /// transactions of the one while the items were collected from the
    /// other.
    #[test]
    #[should_panic(
        expected = "the script pool was handed another block or other hashes than the ones \
                    being checked"
    )]
    fn the_shared_block_must_be_the_block_being_connected() {
        connect_check_with_a_copy_in_the_runner(true);
    }

    /// And one whose hashes are not the very hashes being checked.
    #[test]
    #[should_panic(
        expected = "the script pool was handed another block or other hashes than the ones \
                    being checked"
    )]
    fn the_shared_hashes_must_be_the_hashes_being_checked() {
        connect_check_with_a_copy_in_the_runner(false);
    }

    /// The scripts of every block the chain connects are offered to the
    /// script pool: both trees of a tip extension arrive at the script
    /// check with a pooled runner, and a tree goes to the pool exactly
    /// when it holds four script items or more (on a machine with more
    /// than one CPU).  A bulk import checks no script.  Afterwards the
    /// chain's copy of the block has the owners it has after a bulk
    /// import: no batch outlives the call that made it.
    ///
    /// A bulk import marks a block validated before it is connected
    /// (dcrd `process.go:521-524`), so neither its inputs nor its
    /// scripts are checked, and since `e60cedc5` a view lacking an
    /// input panics (`utxoviewpoint.go:342-348`): a bulk import of a
    /// block the battery refuses for its inputs stops the process, in
    /// dcrd as here.  The bulk replay therefore takes the blocks the
    /// battery accepts and those it refuses only because a script fails
    /// (`ErrScriptValidation`), whose inputs exist, and a bulk import
    /// accepts the latter.
    #[test]
    fn a_connected_blocks_scripts_are_offered_to_the_script_pool() {
        let params = dcroxide_chaincfg::regnet_params();
        let pool_width = crate::scriptpool::Pool::global().width();
        // The script items of a tree that holds no revocation: its
        // inputs that are not coinbase-style.
        let items = |txs: &[dcroxide_wire::MsgTx]| -> Option<usize> {
            if txs.iter().any(dcroxide_stake::is_ssrtx) {
                return None;
            }
            let spends = txs
                .iter()
                .flat_map(|tx| &tx.tx_in)
                .filter(|tx_in| tx_in.previous_out_point.index != u32::MAX)
                .count();
            Some(spends)
        };
        let mut owners: Vec<BTreeMap<Hash, usize>> = Vec::new();
        for bulk_import in [false, true] {
            let mut chain = Chain::new(&params, Hash::ZERO, false);
            chain.bulk_import_mode = bulk_import;
            let (mut now, mut extensions, mut pooled_trees, mut inline_trees) =
                (0, 0u64, 0u64, 0u64);
            let mut owners_now = BTreeMap::new();
            for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
                let f: Vec<&str> = line.split(' ').collect();
                let hex = match f[0] {
                    "now" => {
                        now = f[1].parse().expect("now");
                        continue;
                    }
                    "accept" => f[4],
                    "reject" if !bulk_import || f[2] == "ErrScriptValidation" => f[3],
                    _ => continue,
                };
                let (block, _) =
                    MsgBlock::from_bytes(&dcroxide_testutil::unhex(hex)).expect("block");
                let tip_before = chain.best_chain.tip();
                let before = crate::validate::BLOCK_SCRIPT_ROUTES.get();
                let runs_before = crate::scriptpool::BATCHES_RUN.get();
                let (_, errs) = chain.process_block(&block, now, &params);
                let after = crate::validate::BLOCK_SCRIPT_ROUTES.get();
                let pooled_runner = after.0.wrapping_sub(before.0);
                let to_pool = after.1.wrapping_sub(before.1);
                // Counted inside the pool: every tree counted on its way
                // there was run by it, and nothing else was.
                assert_eq!(
                    crate::scriptpool::BATCHES_RUN
                        .get()
                        .wrapping_sub(runs_before),
                    to_pool,
                    "{}: the trees for the pool are the batches it ran",
                    f[1]
                );
                if bulk_import {
                    assert_eq!((pooled_runner, to_pool), (0, 0), "{}", f[1]);
                    if f[0] == "reject" {
                        assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                    }
                }

                // Only a block that was accepted and alone extended the
                // tip is counted: its two trees were checked by this
                // call and nothing else was.
                let block_hash = block.header.block_hash();
                let tip = chain.best_chain.tip().expect("tip");
                let tip_node = chain.store.node(tip);
                if !errs.is_empty() || tip_node.hash != block_hash || tip_node.parent != tip_before
                {
                    continue;
                }
                extensions = extensions.wrapping_add(1);
                let mirrored = chain.blocks.get(&block_hash.0).expect("mirrored");
                owners_now.insert(block_hash, Arc::strong_count(mirrored));
                if bulk_import {
                    continue;
                }
                assert_eq!(pooled_runner, 2, "{}: both trees, pooled runner", f[1]);
                let trees = [items(&block.stransactions), items(&block.transactions)];
                if let [Some(stake), Some(regular)] = trees {
                    let large = [stake, regular].iter().filter(|n| **n >= 4).count() as u64;
                    let small = [stake, regular]
                        .iter()
                        .filter(|n| (1..4).contains(*n))
                        .count();
                    let expected = if pool_width > 0 { large } else { 0 };
                    assert_eq!(to_pool, expected, "{}: {stake} and {regular} items", f[1]);
                    pooled_trees = pooled_trees.wrapping_add(large);
                    inline_trees = inline_trees.wrapping_add(small as u64);
                } else {
                    assert!(to_pool <= 2, "{}", f[1]);
                }
            }
            assert!(extensions > 100, "{extensions} tip extensions");
            if !bulk_import {
                assert!(
                    pooled_trees > 0 && inline_trees > 0,
                    "{pooled_trees} trees for the pool, {inline_trees} below its threshold"
                );
            }
            owners.push(owners_now);
        }
        // The blocks both replays extended their tips with are
        // compared.
        let mut compared = 0;
        for (block_hash, validated_owners) in &owners[0] {
            if let Some(imported_owners) = owners[1].get(block_hash) {
                assert_eq!(validated_owners, imported_owners, "{block_hash}");
                compared += 1;
            }
        }
        assert!(compared > 100, "{compared} blocks compared");
    }

    /// Every block a processing call validates has both its trees
    /// checked with a pooled runner, whichever block of the call it is:
    /// the block the call was handed, and every other block a
    /// reorganization attaches that had only been stored until then.  A
    /// block the call refuses was checked up to its failure: neither
    /// tree, one or both.
    ///
    /// dcrd's full block battery is replayed with every block fully
    /// validated.  Which blocks a call validated and which it refused is
    /// read from the block index, before and after the call.
    #[test]
    fn every_block_a_call_validates_is_checked_with_a_pooled_runner() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        // The node of every block the replay has given the index.
        let mut nodes: Vec<NodeId> = Vec::new();
        // The calls that validated one block and refused none, and those
        // that validated several and refused none.
        let (mut now, mut one, mut several) = (0, 0u64, 0u64);
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            let hex = match f[0] {
                "now" => {
                    now = f[1].parse().expect("now");
                    continue;
                }
                "accept" => f[4],
                "reject" => f[3],
                _ => continue,
            };
            let (block, _) = MsgBlock::from_bytes(&dcroxide_testutil::unhex(hex)).expect("block");
            let mut statuses: Vec<BlockStatus> = nodes
                .iter()
                .map(|&node| chain.index.node_status(&chain.store, node))
                .collect();
            let routes = crate::validate::BLOCK_SCRIPT_ROUTES.get();
            let _ = chain.process_block(&block, now, &params);
            let pooled_runner = crate::validate::BLOCK_SCRIPT_ROUTES
                .get()
                .0
                .wrapping_sub(routes.0);

            // A block the index first held in this call had no status
            // before it.
            if let Some(node) = chain.index.lookup_node(&block.header.block_hash())
                && !nodes.contains(&node)
            {
                nodes.push(node);
                statuses.push(BlockStatus::NONE);
            }
            let (mut validated, mut refused) = (0u64, 0u64);
            for (&node, was) in nodes.iter().zip(&statuses) {
                let is = chain.index.node_status(&chain.store, node);
                validated += u64::from(is.has_validated() && !was.has_validated());
                refused += u64::from(is.known_validate_failed() && !was.known_validate_failed());
            }
            assert!(
                (2 * validated..=2 * (validated + refused)).contains(&pooled_runner),
                "{}: {pooled_runner} trees checked with a pooled runner for {validated} blocks \
                 validated and {refused} refused",
                f[1]
            );
            if refused == 0 {
                one += u64::from(validated == 1);
                several += u64::from(validated > 1);
            }
        }
        assert!(
            one > 100 && several >= 5,
            "{one} calls validated one block, {several} validated several"
        );
    }

    /// A template check offers the script pool nothing: the public
    /// `check_connect_block` keeps the scoped workers.  Every block of
    /// the battery that builds on the tip is first checked as a template
    /// and then processed, so the checks run on the chain states the
    /// blocks were made for, and many of them reach their scripts.
    #[test]
    fn a_template_check_offers_the_script_pool_nothing() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let (mut now, mut templates, mut with_scripts, mut passed) = (0, 0u64, 0u64, 0u64);
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            let hex = match f[0] {
                "now" => {
                    now = f[1].parse().expect("now");
                    continue;
                }
                "accept" => f[4],
                "reject" => f[3],
                _ => continue,
            };
            let (block, _) = MsgBlock::from_bytes(&dcroxide_testutil::unhex(hex)).expect("block");
            let tip = chain.best_chain.tip().expect("tip");
            if block.header.prev_block == chain.store.node(tip).hash {
                let routes = crate::validate::BLOCK_SCRIPT_ROUTES.get();
                let runs = crate::scriptpool::BATCHES_RUN.get();
                let items = crate::validate::BLOCK_SCRIPT_ITEMS.get();
                let verdict = chain.check_connect_block_template(&block, now, &params);
                assert_eq!(
                    crate::validate::BLOCK_SCRIPT_ROUTES.get(),
                    routes,
                    "{}: a template check offers the pool nothing",
                    f[1]
                );
                assert_eq!(
                    crate::scriptpool::BATCHES_RUN.get(),
                    runs,
                    "{}: a template check runs nothing on the pool",
                    f[1]
                );
                templates = templates.wrapping_add(1);
                if crate::validate::BLOCK_SCRIPT_ITEMS.get() != items {
                    with_scripts = with_scripts.wrapping_add(1);
                }
                passed = passed.wrapping_add(u64::from(verdict.is_ok()));
            }
            let _ = chain.process_block(&block, now, &params);
        }
        assert!(
            with_scripts > 100 && passed > 100,
            "{templates} template checks, {with_scripts} that collected script items, {passed} \
             that passed"
        );
    }

    /// A script that fails in a tree the script pool runs refuses the
    /// block as one that fails on the scoped workers does: the error is
    /// the failing input's own, the block is marked as having failed
    /// validation, the tip stays, and a valid block is accepted on it
    /// afterwards.
    ///
    /// The refused block is a twin of a block of the battery that
    /// extends the tip with enough stake script items for the pool: one
    /// signature script in the middle of the stake tree is changed, the
    /// merkle root in the header that covers it is computed again, and
    /// the proof of work is found again.  The valid block is the
    /// battery's own.  One twin is made for each size of stake tree the
    /// battery's first run of tip extensions has.
    #[test]
    fn a_script_that_fails_on_the_script_pool_refuses_the_block() {
        let params = dcroxide_chaincfg::regnet_params();
        let pow_limit = dcroxide_standalone::BigInt::from_bytes_be(
            dcroxide_standalone::Sign::Plus,
            &params.pow_limit.to_be_bytes(),
        );
        let to_pool = u64::from(crate::scriptpool::Pool::global().width() > 0);
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let mut now = 0;
        // The sizes of the stake trees a twin was refused for.
        let mut refused: Vec<usize> = Vec::new();
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "now" => {
                    now = f[1].parse().expect("now");
                    continue;
                }
                "accept" if f[2] == "true" => {}
                "accept" => break,
                _ => continue,
            }
            let name = f[1];
            let (block, _) = MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4])).expect("block");
            let tip = chain.best_chain.tip().expect("tip");
            assert_eq!(
                block.header.prev_block,
                chain.store.node(tip).hash,
                "{name}"
            );

            // The stake tree's script items, there being no revocation
            // to skip: its inputs that are not coinbase-style.
            let spends: Vec<(usize, usize)> = block
                .stransactions
                .iter()
                .enumerate()
                .flat_map(|(tx_idx, tx)| {
                    tx.tx_in
                        .iter()
                        .enumerate()
                        .filter(|(_, tx_in)| tx_in.previous_out_point.index != u32::MAX)
                        .map(move |(tx_in_idx, _)| (tx_idx, tx_in_idx))
                })
                .collect();
            assert!(!block.stransactions.iter().any(dcroxide_stake::is_ssrtx));
            if spends.len() >= 4 && !refused.contains(&spends.len()) {
                let (tx_idx, tx_in_idx) = spends[(spends.len() - 1) / 2];
                let mut twin = block.clone();
                let script = &mut twin.stransactions[tx_idx].tx_in[tx_in_idx].signature_script;
                *script.last_mut().expect("a signature script") ^= 0x01;
                // The header commits to the signature scripts through
                // the combined root of both trees, or through the stake
                // tree's own root before that agenda.
                let combined = |block: &MsgBlock| {
                    dcroxide_standalone::calc_combined_tx_tree_merkle_root(
                        &block.transactions,
                        &block.stransactions,
                    )
                };
                let stake_root = |block: &MsgBlock| {
                    dcroxide_standalone::calc_tx_tree_merkle_root(&block.stransactions)
                };
                if block.header.merkle_root == combined(&block) {
                    twin.header.merkle_root = combined(&twin);
                } else {
                    assert_eq!(block.header.stake_root, stake_root(&block), "{name}");
                    twin.header.stake_root = stake_root(&twin);
                }
                let is_blake3 = chain
                    .is_blake3_pow_agenda_active(&block.header.prev_block, &params)
                    .expect("blake3 agenda");
                twin.header.nonce = 0;
                loop {
                    let pow_hash = if is_blake3 {
                        twin.header.pow_hash_v2()
                    } else {
                        twin.header.pow_hash_v1()
                    };
                    if dcroxide_standalone::check_proof_of_work(
                        &pow_hash,
                        twin.header.bits,
                        &pow_limit,
                    )
                    .is_ok()
                    {
                        break;
                    }
                    twin.header.nonce = twin.header.nonce.wrapping_add(1);
                }
                let twin_hash = twin.header.block_hash();
                assert_ne!(twin_hash, block.header.block_hash(), "{name}");

                let routes = crate::validate::BLOCK_SCRIPT_ROUTES.get();
                let runs = crate::scriptpool::BATCHES_RUN.get();
                let (_, errs) = chain.process_block(&twin, now, &params);
                assert_eq!(errs.len(), 1, "{name}: {errs:?}");
                let err = &errs[0];
                assert_eq!(
                    err.kind,
                    RuleErrorKind::ScriptValidation,
                    "{name}: {}",
                    err.description
                );
                let names_the_input = format!(
                    "failed to validate input {}:{tx_in_idx} ",
                    twin.stransactions[tx_idx].tx_hash()
                );
                assert!(
                    err.description.starts_with(&names_the_input),
                    "{name}: {}",
                    err.description
                );
                // The stake tree is checked first, so it is the one tree
                // this call checked: with a pooled runner, and by the
                // pool wherever the machine gives the pool a helper.
                let routes_after = crate::validate::BLOCK_SCRIPT_ROUTES.get();
                assert_eq!(routes_after.0.wrapping_sub(routes.0), 1, "{name}");
                assert_eq!(
                    routes_after.1.wrapping_sub(routes.1),
                    to_pool,
                    "{name}: {} stake script items",
                    spends.len()
                );
                assert_eq!(
                    crate::scriptpool::BATCHES_RUN.get().wrapping_sub(runs),
                    to_pool,
                    "{name}"
                );

                assert_eq!(chain.best_chain.tip(), Some(tip), "{name}: the tip stays");
                let twin_node = chain
                    .index
                    .lookup_node(&twin_hash)
                    .expect("the twin's node");
                assert!(
                    chain
                        .index
                        .node_status(&chain.store, twin_node)
                        .known_validate_failed(),
                    "{name}: the refused block is marked"
                );
                refused.push(spends.len());
            }

            let (_, errs) = chain.process_block(&block, now, &params);
            assert!(errs.is_empty(), "{name}: {errs:?}");
            let tip = chain.best_chain.tip().expect("tip");
            assert_eq!(
                chain.store.node(tip).hash,
                block.header.block_hash(),
                "{name}"
            );
        }
        assert!(
            refused.len() >= 2,
            "stake trees of {refused:?} items were refused on the pool"
        );
    }

    /// The script pool is handed a block in the allocations it arrived
    /// in.  Whichever way a block reaches the chain, the batch the pool
    /// runs holds by reference count the block the `blocks` mirror
    /// holds, which is the caller's own allocation when the block came
    /// shared or hashed and the chain's one copy of it when it was lent;
    /// the hashes the processing call filed with the block, which are
    /// the caller's own allocation when the block came with them; and
    /// the chain's signature cache.  Nothing is copied for the pool, and
    /// when the call returns the batch is gone: the block, its hashes
    /// and the cache have the owners they had before, and the mirror.
    #[test]
    fn the_script_pool_holds_a_block_as_it_arrived() {
        let params = dcroxide_chaincfg::regnet_params();
        let (now, blocks) = tip_extensions(150);
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let cache = Arc::clone(chain.sig_cache.as_ref().expect("the default cache"));
        let no_batch: crate::validate::PooledBatchOwners =
            (core::ptr::null(), core::ptr::null(), core::ptr::null());
        // The blocks with a tree the pool ran, by the way they arrived:
        // lent, shared, hashed.
        let mut pooled = [0usize; 3];
        for (i, block) in blocks.iter().enumerate() {
            let form = i % 3;
            let shared = Arc::new(block.clone());
            let hashed = (form == 2).then(|| HashedBlock::new(Arc::clone(&shared)));
            let block_owners = Arc::strong_count(&shared);

            crate::validate::POOLED_BATCH_OWNERS.set(no_batch);
            FILED_TX_HASHES.set(core::ptr::null());
            let routes = crate::validate::BLOCK_SCRIPT_ROUTES.get();
            let (_, errs) = match (form, &hashed) {
                (0, _) => chain.process_block(block, now, &params),
                (_, None) => chain.process_shared_block(&shared, now, &params),
                (_, Some(hashed)) => chain.process_hashed_block(hashed, now, &params),
            };
            assert!(errs.is_empty(), "block {i}: {errs:?}");
            let to_pool = crate::validate::BLOCK_SCRIPT_ROUTES
                .get()
                .1
                .wrapping_sub(routes.1);
            let (batch_block, batch_hashes, batch_cache) =
                crate::validate::POOLED_BATCH_OWNERS.get();
            let mirror = &chain.blocks[&block.header.block_hash().0];

            // Whether or not a tree went to the pool, nothing of the
            // call is left holding what it was handed.
            assert_eq!(Arc::strong_count(&cache), 2, "block {i}");
            if form == 0 {
                assert_eq!(Arc::strong_count(mirror), 1, "block {i}");
            } else {
                assert!(Arc::ptr_eq(mirror, &shared), "block {i}");
                assert_eq!(Arc::strong_count(&shared), block_owners + 1, "block {i}");
            }
            if let Some(hashed) = &hashed {
                assert_eq!(Arc::strong_count(hashed.tx_hashes()), 1, "block {i}");
            }

            if to_pool == 0 {
                assert_eq!(
                    (batch_block, batch_hashes, batch_cache),
                    no_batch,
                    "block {i}"
                );
                continue;
            }
            pooled[form] += 1;
            assert!(
                core::ptr::eq(batch_block, Arc::as_ptr(mirror)),
                "block {i}: the batch held the mirror's block"
            );
            assert!(
                core::ptr::eq(batch_cache, Arc::as_ptr(&cache)),
                "block {i}: the batch held the chain's signature cache"
            );
            // The hashes are the ones the call filed with the block,
            // whoever computed them; for a lent or a shared block they
            // are gone by now, and only their address is compared.
            assert!(
                !batch_hashes.is_null() && core::ptr::eq(batch_hashes, FILED_TX_HASHES.get()),
                "block {i}: the batch held the hashes filed with the block"
            );
            match &hashed {
                // The lent block is not the one the pool read: the
                // chain's copy is.
                None if form == 0 => assert!(!core::ptr::eq(batch_block, block), "block {i}"),
                None => assert!(
                    core::ptr::eq(batch_block, Arc::as_ptr(&shared)),
                    "block {i}: the batch held the caller's block"
                ),
                Some(hashed) => {
                    assert!(
                        core::ptr::eq(batch_block, Arc::as_ptr(hashed.block())),
                        "block {i}: the batch held the caller's block"
                    );
                    assert!(
                        core::ptr::eq(batch_hashes, Arc::as_ptr(hashed.tx_hashes())),
                        "block {i}: the batch held the hashes the block arrived with"
                    );
                }
            }
        }
        if crate::scriptpool::Pool::global().width() > 0 {
            assert!(
                pooled.iter().all(|blocks| *blocks >= 10),
                "{pooled:?} blocks with a pooled tree arrived lent, shared and hashed"
            );
        } else {
            assert_eq!(pooled, [0; 3]);
        }
    }

    /// A block in the form the daemon's reader thread hands over during
    /// the initial chain sync, on a chain over a database that already
    /// has the block's header: hashed before it arrived, with the bytes
    /// it was decoded from kept as its record for the block files
    /// ([`HashedBlock::keep_wire_bytes`]).  One processing call uses all
    /// of what such a block arrives with, and makes or copies none of it
    /// again:
    ///
    /// - The call hashes no transaction and builds no merkle leaf or
    ///   tree.  It hashes one header for a block that is fully
    ///   validated, the parent's, and one more for a block added without
    ///   full validation, the block's own in the view that connects it.
    /// - The `blocks` mirror holds the caller's allocation.
    /// - The block is stored as the record it arrived with, which the
    ///   database writes as it stands and lets go of with its
    ///   transaction.
    /// - Both trees of a fully validated block reach the script check
    ///   with a pooled runner.  A tree with enough script items for the
    ///   script pool is run by it (on a machine with more than one CPU),
    ///   in a batch that holds by reference count the caller's block, the
    ///   hashes the block arrived with and the chain's signature cache.
    ///   A block added without full validation has no script checked.
    /// - When the call returns the mirror is the block's one new owner,
    ///   and the hashes, the record and the signature cache have the
    ///   owners they had before it.
    ///
    /// The header commitments agenda is forced, as it is decided for
    /// every block of the main and test networks: the merkle commitment
    /// is then proven where the roots the block arrived with are compared
    /// with the header, and no later check builds a tree.
    #[test]
    fn a_block_with_its_hashes_and_its_record_is_processed_as_it_arrived_over_a_database() {
        use crate::blockhashes::{BLOCKS_HASHED, LEAVES_HASHED, TREES_BUILT};
        use crate::scriptpool::{BATCHES_RUN, MIN_POOLED_ITEMS, Pool};
        use crate::validate::{BLOCK_SCRIPT_ROUTES, POOLED_BATCH_OWNERS, PooledBatchOwners};
        use dcroxide_database::BlockRecord;
        use dcroxide_wire::header_hashes_on_this_thread;

        let mut params = dcroxide_chaincfg::regnet_params();
        force_deployment_result(
            &mut params,
            crate::agendas::VOTE_ID_HEADER_COMMITMENTS,
            "no",
        );
        let (now, blocks) = tip_extensions(150);
        let pool_width = Pool::global().width();
        let no_batch: PooledBatchOwners = (core::ptr::null(), core::ptr::null(), core::ptr::null());
        // The script items of a tree that holds no revocation: its
        // inputs that are not coinbase-style.
        let script_items = |txs: &[MsgTx]| -> usize {
            txs.iter()
                .flat_map(|tx| &tx.tx_in)
                .filter(|tx_in| tx_in.previous_out_point.index != u32::MAX)
                .count()
        };
        for bulk_import in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
            let db = dcroxide_database::Database::create(&opts).expect("create database");
            let mut chain = Chain::open(db, &params, Hash::ZERO, false, 0).expect("open chain");
            chain.bulk_import_mode = bulk_import;
            for block in &blocks {
                chain
                    .process_block_header(&block.header, now, &params)
                    .expect("header");
            }
            let cache = Arc::clone(chain.sig_cache.as_ref().expect("the default cache"));
            // The blocks with a tree the pool ran.
            let mut pooled = 0usize;
            for (i, block) in blocks.iter().enumerate() {
                let what = format!("block {i} (bulk import: {bulk_import})");
                assert!(
                    !block.stransactions.iter().any(dcroxide_stake::is_ssrtx),
                    "{what}"
                );
                let shared = Arc::new(block.clone());
                let mut hashed = HashedBlock::new(Arc::clone(&shared));
                // The block's serialization, which is the bytes a reader
                // decoded it from, behind the room the head of a record
                // takes.
                let mut buf = alloc::vec![0u8; BlockRecord::PREFIX_LEN];
                buf.extend_from_slice(&block.serialize());
                assert!(
                    hashed.keep_wire_bytes(buf, BlockRecord::PREFIX_LEN, params.net.0),
                    "{what}"
                );
                let hash = *hashed.hash();
                let block_owners = Arc::strong_count(&shared);

                POOLED_BATCH_OWNERS.set(no_batch);
                let routes = BLOCK_SCRIPT_ROUTES.get();
                let runs = BATCHES_RUN.get();
                let hashing = (BLOCKS_HASHED.get(), LEAVES_HASHED.get(), TREES_BUILT.get());
                let chain_hashing = (chain.arrivals_hashed, chain.tx_hash_recomputes);
                let headers = header_hashes_on_this_thread();
                let (fork_len, errs) = chain.process_hashed_block(&hashed, now, &params);
                let headers = header_hashes_on_this_thread().wrapping_sub(headers);
                assert!(errs.is_empty(), "{what}: {errs:?}");
                assert_eq!(fork_len, 0, "{what}");
                let tip = chain.best_chain.tip().expect("tip");
                assert_eq!(chain.store.node(tip).hash, hash, "{what}");

                // Nothing the block arrived with was made again.
                assert_eq!(
                    (BLOCKS_HASHED.get(), LEAVES_HASHED.get(), TREES_BUILT.get()),
                    hashing,
                    "{what}: transactions hashed, leaves built, trees built"
                );
                assert_eq!(
                    (chain.arrivals_hashed, chain.tx_hash_recomputes),
                    chain_hashing,
                    "{what}"
                );
                assert_eq!(headers, if bulk_import { 2 } else { 1 }, "{what}");

                // The mirror holds the caller's block, the database wrote
                // the record the block arrived with, and neither the call
                // nor the database kept anything else.
                assert!(Arc::ptr_eq(&chain.blocks[&hash.0], &shared), "{what}");
                assert_eq!(Arc::strong_count(&shared), block_owners + 1, "{what}");
                assert_eq!(Arc::strong_count(hashed.tx_hashes()), 1, "{what}");
                assert_eq!(
                    Arc::strong_count(hashed.record().expect("kept")),
                    1,
                    "{what}"
                );
                assert_eq!(Arc::strong_count(&cache), 2, "{what}");
                let db = chain.db.as_ref().expect("a chain over a database");
                assert_eq!(db.records_written_as_laid_out(), i as u64 + 1, "{what}");

                // Where the scripts ran.
                let routes_after = BLOCK_SCRIPT_ROUTES.get();
                let pooled_runner = routes_after.0.wrapping_sub(routes.0);
                let to_pool = routes_after.1.wrapping_sub(routes.1);
                assert_eq!(BATCHES_RUN.get().wrapping_sub(runs), to_pool, "{what}");
                let batch = POOLED_BATCH_OWNERS.get();
                if bulk_import {
                    assert_eq!((pooled_runner, to_pool), (0, 0), "{what}");
                    assert_eq!(batch, no_batch, "{what}");
                    continue;
                }
                assert_eq!(pooled_runner, 2, "{what}: both trees, pooled runner");
                let for_the_pool = [&block.stransactions, &block.transactions]
                    .iter()
                    .filter(|txs| script_items(txs) >= MIN_POOLED_ITEMS)
                    .count() as u64;
                assert_eq!(
                    to_pool,
                    if pool_width > 0 { for_the_pool } else { 0 },
                    "{what}"
                );
                if to_pool == 0 {
                    assert_eq!(batch, no_batch, "{what}");
                    continue;
                }
                pooled += 1;
                let (batch_block, batch_hashes, batch_cache) = batch;
                assert!(
                    core::ptr::eq(batch_block, Arc::as_ptr(hashed.block())),
                    "{what}: the batch held the caller's block"
                );
                assert!(
                    core::ptr::eq(batch_hashes, Arc::as_ptr(hashed.tx_hashes())),
                    "{what}: the batch held the hashes the block arrived with"
                );
                assert!(
                    core::ptr::eq(batch_cache, Arc::as_ptr(&cache)),
                    "{what}: the batch held the chain's signature cache"
                );
            }
            if bulk_import || pool_width == 0 {
                assert_eq!(pooled, 0, "bulk import: {bulk_import}");
            } else {
                assert!(pooled >= 50, "{pooled} blocks with a pooled tree");
            }
        }
    }

    /// The hashes filed while a block is processed do not outlive the
    /// call, whether it accepts the block or refuses it.
    #[test]
    fn the_filed_hashes_do_not_outlive_the_processing_call() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let (mut now, mut accepted, mut refused) = (0, 0usize, 0usize);
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            let hex = match f[0] {
                "now" => {
                    now = f[1].parse().expect("now");
                    continue;
                }
                "accept" => f[4],
                "reject" => f[3],
                _ => continue,
            };
            let (block, _) = MsgBlock::from_bytes(&dcroxide_testutil::unhex(hex)).expect("block");
            let (_, errs) = chain.process_block(&block, now, &params);
            assert!(
                chain.accepted_tx_hashes.is_none(),
                "{}: the slot outlived the call",
                f[1]
            );
            if errs.is_empty() {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
        assert!(
            accepted > 0 && refused > 0,
            "{accepted} accepted, {refused} refused"
        );
    }

    /// `prune_chain_memory` is `pub`, and on a chain without a database
    /// the recent-window mirrors are the only copy of the bodies, spend
    /// journal rows and ticket rows, so it leaves them and clears only
    /// the stake fields.  A reorganization across the pruned blocks
    /// then still finds all of them (review finding B2-c#6).
    #[test]
    fn pruning_a_memory_only_chain_keeps_what_a_reorg_needs() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let mut now = 0;
        let mut bf4 = None;
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "now" => now = f[1].parse().expect("now"),
                "accept" => {
                    let (block, _) =
                        MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4])).expect("block");
                    if f[1] == "bf4" {
                        bf4 = Some(block);
                        break;
                    }
                    let (_, errs) = chain.process_block(&block, now, &params);
                    assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                }
                _ => {}
            }
        }
        let bf4 = bf4.expect("bf4 in the battery");

        // Everything below the tip leaves memory on a chain with a
        // database; here only the stake fields may go.
        chain.prune_chain_memory(1);
        let tip = chain.best_chain.tip().expect("tip");
        let fork = chain.store.node(tip).parent.expect("fork");
        assert!(chain.store.node(fork).stake_node.is_none());
        let fork_hash = chain.store.node(fork).hash;
        assert!(chain.blocks.contains_key(&fork_hash.0));
        assert!(chain.spend_journal.contains_key(&fork_hash.0));

        // `bf4` extends the side branch off the fork past the tip, so
        // the tip is detached against the fork block.
        let (_, errs) = chain.process_block(&bf4, now, &params);
        assert!(errs.is_empty(), "{errs:?}");
        let tip = chain.best_chain.tip().expect("tip");
        assert_eq!(chain.store.node(tip).hash, bf4.header.block_hash());
    }

    #[test]
    fn pruning_memory_only_chain_still_regenerates_genesis_stake_node() {
        let params = dcroxide_chaincfg::regnet_params();
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let mut now = 0;
        let mut accepted = 0;
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "now" => now = f[1].parse().expect("now"),
                "accept" => {
                    let (block, _) =
                        MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4])).expect("block");
                    let (_, errs) = chain.process_block(&block, now, &params);
                    assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                    accepted += 1;
                    if accepted == 2 {
                        break;
                    }
                }
                _ => {}
            }
        }
        assert_eq!(accepted, 2);

        chain.prune_chain_memory(1);
        let genesis = chain.best_chain.node_by_height(0).expect("genesis");
        assert!(chain.store.node(genesis).stake_node.is_none());

        let sn = chain
            .fetch_stake_node(genesis, &params)
            .expect("genesis stake node should regenerate on memory-only chain");
        assert_eq!(sn.height(), 0);
    }

    /// `height_range` is dcrd's half-open `[start, end)` range capped at
    /// the best chain height, and a negative start or an end below the
    /// start is dcrd's plain error with its text rather than an empty
    /// list (`chain.go:1784-1825`; review finding B3-p#8).
    #[test]
    fn height_range_is_half_open_and_rejects_dcrd_argument_errors() {
        let params = dcroxide_chaincfg::regnet_params();
        let chain = Chain::new(&params, Hash::ZERO, false);
        let genesis = chain.store.node(chain.best_chain.tip().expect("tip")).hash;

        assert_eq!(
            chain.height_range(-1, 0),
            Err(String::from(
                "start height of fetch range must not be less than zero - got -1"
            ))
        );
        assert_eq!(
            chain.height_range(2, 1),
            Err(String::from(
                "end height of fetch range must not be less than the start height - got start \
                 2, end 1"
            ))
        );
        assert_eq!(chain.height_range(0, 0), Ok(Vec::new()));
        // Exclusive of the end, and capped at the tip.
        assert_eq!(chain.height_range(0, 1), Ok(alloc::vec![genesis]));
        assert_eq!(chain.height_range(0, 5), Ok(alloc::vec![genesis]));
        assert_eq!(chain.height_range(1, 5), Ok(Vec::new()));
    }

    /// The ticket database layer's errors reach the chain as dcrd's:
    /// a database error unchanged, so a `database.ErrCorruption` read
    /// from the ticket rows still takes the sync manager's corruption
    /// branch, and a ticket database or stake rule error as its bare
    /// description (review finding RG03#2).  The port rewrapped every
    /// one as a driver-specific error over its debug rendering.
    #[test]
    fn ticket_database_errors_keep_dcrds_kind_and_text() {
        use dcroxide_stake::stakedb::StakeDbError;

        let corruption = stake_db_to_db_error(StakeDbError::Db(dcroxide_database::Error {
            kind: dcroxide_database::ErrorKind::Corruption,
            description: String::from("checksum mismatch"),
        }));
        assert_eq!(corruption.kind, dcroxide_database::ErrorKind::Corruption);
        assert_eq!(corruption.description, "checksum mismatch");
        assert!(is_persisted_db_corruption(&persist_rule_error(
            crate::chaindb::ChainDbError::Db(corruption)
        )));

        let missing = stake_db_to_db_error(StakeDbError::Ticket(
            dcroxide_stake::ticketdb::TicketDbError {
                kind: dcroxide_stake::ticketdb::TicketDbErrorKind::MissingKey,
                description: String::from("missing key 00 to delete"),
            },
        ));
        assert_eq!(missing.kind, dcroxide_database::ErrorKind::DriverSpecific);
        assert_eq!(missing.description, "missing key 00 to delete");

        let rule = stake_db_to_db_error(StakeDbError::Rule(dcroxide_stake::RuleError {
            kind: dcroxide_stake::ErrorKind::DatabaseCorrupt,
            description: String::from("best state corruption"),
        }));
        assert_eq!(rule.description, "best state corruption");
    }

    /// A chain database failure raised inside a database update that is
    /// not itself a database error (a missing bucket, a row that will
    /// not serialize) reaches the caller as its own text, not a debug
    /// dump of `ChainDbError` (review finding RG03#2).
    #[test]
    fn chain_database_failures_keep_their_own_text() {
        let err = chain_db_to_db_error(crate::chaindb::ChainDbError::Corrupt(String::from(
            "missing utxo set bucket",
        )));
        assert_eq!(err.kind, dcroxide_database::ErrorKind::DriverSpecific);
        assert_eq!(err.description, "missing utxo set bucket");
        assert_eq!(
            persist_rule_error(crate::chaindb::ChainDbError::Db(err)).description,
            "missing utxo set bucket"
        );
    }

    /// dcrd's `calculateTreasuryBalance` takes the relative maturity as
    /// `int64(CoinbaseMaturity - 1)`, subtracting at `uint16`, so a zero
    /// coinbase maturity wraps to a distance of 65535 blocks.  Widening
    /// first made it -1, an ancestor above the node that never exists,
    /// so the maturing values were dropped and the balance read as zero.
    #[test]
    fn treasury_balance_maturity_subtracts_at_u16_like_dcrd() {
        let mut params = dcroxide_chaincfg::regnet_params();
        params.coinbase_maturity = 0;
        let mut chain = Chain::new(&params, Hash::ZERO, false);
        let genesis = chain.best_chain.genesis().expect("genesis");
        let genesis_hash = chain.store.node(genesis).hash;

        // A node 65535 blocks above genesis, so dcrd's wrapped distance
        // lands exactly on the genesis block.
        let mut header = params.genesis_block.header;
        header.prev_block = genesis_hash;
        header.height = 65535;
        let prev = chain.store.new_node(&header, Some(genesis));
        let prev_hash = chain.store.node(prev).hash;

        chain.treasury_state.insert(
            prev_hash.0,
            crate::treasurydb::TreasuryState {
                balance: 100,
                values: Vec::new(),
            },
        );
        chain.treasury_state.insert(
            genesis_hash.0,
            crate::treasurydb::TreasuryState {
                balance: 0,
                values: alloc::vec![crate::treasurydb::TreasuryValue {
                    typ: crate::treasurydb::TreasuryValueType::TAdd,
                    amount: 7,
                }],
            },
        );

        assert_eq!(chain.calculate_treasury_balance(prev, &params), 107);
    }

    /// Accepting a new header hashes it once.  Composed from their
    /// public forms, the same steps hash it four times, as dcrd's do:
    /// for the index lookup (`process.go:165`), in the proof of work
    /// check (`validate.go:753`), in the positional checks (`:1303`) and
    /// for the new block index node (`blockindex.go:235`).  Header
    /// acceptance hands the lookup's hash to the other three.
    ///
    /// The count is of `BlockHeader::block_hash` calls on this thread,
    /// so a hash made anywhere under the call is seen.  It is taken
    /// around `process_block_header`, the call the sync manager makes
    /// for each header of a headers message, which flushes the new
    /// index row as well.  A header the index already has is hashed for
    /// the lookup and no more.
    ///
    /// Not counted: under debug assertions each of the three hashes the
    /// serialized header once more to hold the handed hash to it.  In a
    /// release build nothing but `maybe_accept_block_header` itself
    /// holds the two together.
    #[test]
    fn accepting_a_header_hashes_it_once() {
        use crate::validate::{check_block_header_positional, check_block_header_sanity};
        use dcroxide_wire::header_hashes_on_this_thread;

        let hashed_since = |before: u64| header_hashes_on_this_thread().wrapping_sub(before);

        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let db = dcroxide_database::Database::create(&opts).expect("create database");
        let mut chain = Chain::open(db, &params, Hash::ZERO, false, 0).expect("open chain");
        let (now, blocks) = tip_extensions(30);
        let mut prev = chain.best_chain.genesis().expect("genesis");
        for (i, block) in blocks.iter().enumerate() {
            let header = &block.header;
            let hash = header.block_hash();
            // The proof of work check reads the block hash as the
            // version 1 proof of work hash, which is what it is.
            assert_eq!(header.pow_hash_v1(), hash, "header {i}");

            // What the steps cost a caller that has only the header: a
            // hash each, and none for the context-free checks when the
            // proof of work is not looked at.
            let before = header_hashes_on_this_thread();
            check_block_header_sanity(header, now, true, &params).expect("sane");
            assert_eq!(hashed_since(before), 0, "header {i}");
            check_block_header_sanity(header, now, false, &params).expect("sane");
            assert_eq!(hashed_since(before), 1, "header {i}");
            let view = NodeBranchView {
                store: &chain.store,
                tip: prev,
            };
            let prev_height = Some(chain.store.node(prev).height);
            check_block_header_positional(&view, header, prev_height, false, None, &params)
                .expect("positional");
            assert_eq!(hashed_since(before), 2, "header {i}");
            let _ = NodeStore::new().new_node(header, None);
            assert_eq!(hashed_since(before), 3, "header {i}");

            // Accepting the header runs the same checks and makes the
            // same node on the one hash of the lookup.
            let before = header_hashes_on_this_thread();
            chain
                .process_block_header(header, now, &params)
                .unwrap_or_else(|err| panic!("header {i}: {err:?}"));
            assert_eq!(hashed_since(before), 1, "header {i}");
            let node = chain.index.lookup_node(&hash).expect("indexed by its hash");
            assert_eq!(chain.index.best_header(), Some(node), "header {i}");
            assert_eq!(chain.store.node(node).hash, hash, "header {i}");
            assert_eq!(chain.store.node(node).parent, Some(prev), "header {i}");
            assert_eq!(chain.store.header(node), *header, "header {i}");

            // A header the index already holds is looked up by its hash
            // and neither checked nor given another node.
            let before = header_hashes_on_this_thread();
            chain
                .process_block_header(header, now, &params)
                .unwrap_or_else(|err| panic!("known header {i}: {err:?}"));
            assert_eq!(hashed_since(before), 1, "known header {i}");
            assert_eq!(
                chain.maybe_accept_block_header(header, now, &params).ok(),
                Some(node),
                "header {i}"
            );
            assert_eq!(chain.index.best_header(), Some(node), "header {i}");
            prev = node;
        }
    }

    #[test]
    fn prune_chain_memory_sweeps_filters_and_header_commitments_without_body() {
        let params = dcroxide_chaincfg::regnet_params();
        let dir = tempfile::tempdir().expect("tempdir");
        let opts = dcroxide_database::Options::new(dir.path().join("chain"), params.net.0);
        let db = dcroxide_database::Database::create(&opts).expect("create database");
        let mut chain = Chain::open(db, &params, Hash::ZERO, false, 0).expect("open chain");

        let mut now = 0;
        let mut bf4 = None;
        for line in include_str!("../tests/data/fullblock_vectors.txt").lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "now" => now = f[1].parse().expect("now"),
                "accept" => {
                    let (block, _) =
                        MsgBlock::from_bytes(&dcroxide_testutil::unhex(f[4])).expect("block");
                    if f[1] == "bf4" {
                        bf4 = Some(block);
                        break;
                    }
                    let (_, errs) = chain.process_block(&block, now, &params);
                    assert!(errs.is_empty(), "{}: {errs:?}", f[1]);
                }
                _ => {}
            }
        }
        let bf4 = bf4.expect("bf4 in the battery");
        let old_tip = chain.best_chain.tip().expect("old tip");
        let side_hash = chain.store.node(old_tip).hash;

        // Reorg onto bf4 so old_tip becomes a disconnected side-chain block
        // whose connect-time mirrors remain in memory.
        let (_, errs) = chain.process_block(&bf4, now, &params);
        assert!(errs.is_empty(), "{errs:?}");
        assert!(chain.filters.contains_key(&side_hash.0));
        assert!(chain.header_commitments.contains_key(&side_hash.0));

        // Simulate a block whose body was already evicted from `blocks`
        // before being reconnected from disk and later disconnected.
        chain.blocks.remove(&side_hash.0);

        chain.prune_chain_memory(1);

        assert!(
            !chain.filters.contains_key(&side_hash.0),
            "stale side-chain filter was not swept when body was absent from blocks"
        );
        assert!(
            !chain.header_commitments.contains_key(&side_hash.0),
            "stale side-chain header_commitments was not swept when body was absent from blocks"
        );
    }

    #[test]
    fn sharded_utxo_cache_map_tracks_len_and_compacts_after_eviction() {
        let mut map = UtxoCacheMap::default();
        assert!(map.is_empty());
        assert_eq!(map.len(), 0);

        let make_key = |i: u32| -> OutPointKey {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&i.to_le_bytes());
            h[8..12].copy_from_slice(&(i.wrapping_mul(0x9e37_79b9)).to_le_bytes());
            (h, i % 7, (i % 2) as i8)
        };
        let make_entry = |h: u32| {
            UtxoEntry::new(
                1000,
                vec![0x76, 0xa9],
                h,
                0,
                0,
                false,
                false,
                dcroxide_stake::TxType::Regular,
                None,
            )
        };

        for i in 0u32..4000 {
            let k = make_key(i);
            assert!(map.insert(k, Some(make_entry(i))).is_none());
        }
        assert_eq!(map.len(), 4000);

        // Updating existing keys must not increment len.
        for i in 0u32..500 {
            let k = make_key(i);
            assert!(map.insert(k, Some(make_entry(i + 10_000))).is_some());
            assert!(!map.insert_if_vacant(k, || None));
            let slot = map.get_or_insert_none(k);
            assert!(slot.is_some());
        }
        assert_eq!(map.len(), 4000);

        // `get_or_insert_none` and `insert_if_vacant` on fresh keys increment len.
        let fresh1 = make_key(99_001);
        assert!(map.get_or_insert_none(fresh1).is_none());
        let fresh2 = make_key(99_002);
        assert!(map.insert_if_vacant(fresh2, || Some(make_entry(99_002))));
        assert_eq!(map.len(), 4002);

        #[cfg(feature = "std")]
        let cap_before = map.total_capacity();

        // Evict all but 200 entries and verify compaction + exact remaining set.
        map.retain_and_compact(|_, entry| match entry {
            None => false,
            Some(e) => e.block_height() >= 3800 && e.block_height() < 4000,
        });
        assert_eq!(map.len(), 200);
        assert_eq!(map.iter().count(), 200);
        for i in 3800u32..4000 {
            assert!(map.contains_key(&make_key(i)), "missing retained key {i}");
        }
        #[cfg(feature = "std")]
        {
            let cap_after = map.total_capacity();
            assert!(
                cap_after < cap_before,
                "expected compaction after 95% eviction: before={cap_before} after={cap_after}"
            );
        }
    }
}
