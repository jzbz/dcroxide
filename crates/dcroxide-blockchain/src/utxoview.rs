// SPDX-License-Identifier: ISC
//! The unspent transaction output view (dcrd `utxoviewpoint.go`): the
//! in-memory set of utxo entries relevant to a block, with the
//! transaction and block connect/disconnect transitions producing and
//! consuming the spend journal.
//!
//! dcrd resolves entries missing from the view through its utxo cache
//! and database; here the callers supply a resolver closure returning
//! the backing entry for an outpoint (or `None` when it does not
//! exist), and the disapproved-parent disconnect takes the parent's
//! spend journal directly rather than fetching it.

#[cfg(any(test, not(feature = "std")))]
use alloc::collections::BTreeMap;
use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::hash::{Hash as CoreHash, Hasher};
use core::ops::{Deref, DerefMut};

use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_stake::TxType;
use dcroxide_wire::{MsgBlock, MsgTx, OutPoint};

use crate::RuleError;
use crate::chainio::SpentTxOut;
use crate::utxoentry::{
    UTXO_STATE_MODIFIED, UTXO_STATE_SPENT, UTXO_STATE_SPENT_BY_ZERO_CONF, UtxoEntry,
    encode_utxo_flags, is_ticket_submission_output,
};

/// The key identifying an outpoint within the view.
pub type OutPointKey = ([u8; 32], u32, i8);

/// An [`OutPointKey`] as the UTXO maps hold it: the same key, with the
/// comparison their searches run written out.
///
/// The order is the tuple's own: the hash bytes, then the output index,
/// then the tree.  It has to be, because both maps are walked in it:
/// the view hands its changes to the cache in key order, and the cache
/// writes the rows of a flush in key order.  The tuple's derived
/// comparison goes through the C library's `memcmp` for the 32 hash
/// bytes, a call for every key that a descent of either map visits.
/// This one reads the hash as four big-endian words, which compare as
/// the bytes they are made of do, and is inlined into the search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UtxoKey(pub(crate) OutPointKey);

impl Ord for UtxoKey {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        let (hash, index, tree) = &self.0;
        let (other_hash, other_index, other_tree) = &other.0;
        let (words, _) = hash.as_chunks::<8>();
        let (other_words, _) = other_hash.as_chunks::<8>();
        for (word, other_word) in words.iter().zip(other_words) {
            // Big-endian, so the first byte that differs decides, as
            // it does between the byte strings.
            let word = u64::from_be_bytes(*word);
            let other_word = u64::from_be_bytes(*other_word);
            if word != other_word {
                return word.cmp(&other_word);
            }
        }
        index.cmp(other_index).then(tree.cmp(other_tree))
    }
}

impl PartialOrd for UtxoKey {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl CoreHash for UtxoKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        let (hash, index, tree) = &self.0;
        let (words, _) = hash.as_chunks::<8>();
        for word in words {
            state.write_u64(u64::from_ne_bytes(*word));
        }
        state.write_u64((u64::from(*index) << 8) | u64::from(*tree as u8));
    }
}

/// Fast per-instance keyed hasher for 32-byte BLAKE-256 hashes and
/// [`UtxoKey`]s.  Seeded from `std`'s `RandomState` per map instance so
/// attacker-chosen keys cannot trigger hash-flooding collisions while
/// keeping each probe to a few cycles.
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub(crate) struct UtxoKeyBuildHasher {
    seed: u64,
}

#[cfg(feature = "std")]
impl UtxoKeyBuildHasher {
    /// Construct a keyed hasher from a pre-generated random seed.
    #[inline]
    pub(crate) fn with_seed(seed: u64) -> Self {
        Self { seed }
    }
}

#[cfg(feature = "std")]
impl Default for UtxoKeyBuildHasher {
    fn default() -> Self {
        use std::hash::BuildHasher;
        let seed = std::collections::hash_map::RandomState::new().hash_one(0u64);
        Self { seed }
    }
}

/// Streaming mixer for [`UtxoKeyBuildHasher`].
#[cfg(feature = "std")]
pub(crate) struct UtxoKeyHasher(u64);

#[cfg(feature = "std")]
impl Hasher for UtxoKeyHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            self.write_u64(u64::from_ne_bytes(*chunk));
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            tail[..rem.len()].copy_from_slice(rem);
            self.write_u64(u64::from_ne_bytes(tail));
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0 ^ i).wrapping_mul(0x517cc1b727220a95);
    }

    #[inline]
    fn finish(&self) -> u64 {
        let x = self.0;
        x ^ (x >> 32)
    }
}

#[cfg(feature = "std")]
impl core::hash::BuildHasher for UtxoKeyBuildHasher {
    type Hasher = UtxoKeyHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        UtxoKeyHasher(self.seed)
    }
}

/// Map keyed by [`UtxoKey`]: `O(1)` keyed `HashMap` under `std` and
/// `BTreeMap` in `no_std` builds.
#[cfg(feature = "std")]
pub(crate) type UtxoKeyMap<V> = std::collections::HashMap<UtxoKey, V, UtxoKeyBuildHasher>;

/// Entry type for [`UtxoKeyMap`].
#[cfg(feature = "std")]
pub(crate) type UtxoKeyMapEntry<'a, V> = std::collections::hash_map::Entry<'a, UtxoKey, V>;

/// Map keyed by [`UtxoKey`]: `BTreeMap` in `no_std` builds.
#[cfg(not(feature = "std"))]
pub(crate) type UtxoKeyMap<V> = BTreeMap<UtxoKey, V>;

/// Map keyed by 32-byte transaction hash.
#[cfg(feature = "std")]
type TxHashMap<V> = std::collections::HashMap<[u8; 32], V, UtxoKeyBuildHasher>;

#[cfg(not(feature = "std"))]
type TxHashMap<V> = BTreeMap<[u8; 32], V>;

/// Set of 32-byte transaction hashes used by [`AssertScratch`] to detect
/// same-block regular spends without sorting every input and output.
#[cfg(feature = "std")]
type TxHashSet = std::collections::HashSet<[u8; 32], UtxoKeyBuildHasher>;

#[cfg(not(feature = "std"))]
type TxHashSet = BTreeSet<[u8; 32]>;

/// An entry stored inside [`UtxoView`], carrying a per-view bit that
/// records whether block assertions verified this modified entry
/// (eliminating the separate `expected_modified` set allocation).
#[derive(Clone, Debug)]
struct ViewEntry {
    entry: UtxoEntry,
    asserted: bool,
}

impl ViewEntry {
    #[inline]
    fn new(entry: UtxoEntry) -> Self {
        Self {
            entry,
            asserted: false,
        }
    }
}

impl Deref for ViewEntry {
    type Target = UtxoEntry;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.entry
    }
}

impl DerefMut for ViewEntry {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.entry
    }
}

fn key(op: &OutPoint) -> UtxoKey {
    UtxoKey((op.hash.0, op.index, op.tree))
}

/// A resolver for entries missing from the view, standing in for
/// dcrd's utxo cache and database lookups.
pub trait UtxoResolver {
    /// The backing entry for the outpoint, if it exists.
    fn resolve(&self, outpoint: &OutPoint) -> Option<UtxoEntry>;

    /// The backing entries for a batch of outpoints, one result per
    /// outpoint in order.  The default resolves each outpoint
    /// individually; database-backed resolvers override this to read
    /// every miss of a block in a single database transaction
    /// (mirroring dcrd's `UtxoCache.FetchEntries`, which serves the
    /// whole filtered set in one call — its leveldb backend needs no
    /// per-read transaction, the redb-backed store amortizes one).
    fn resolve_batch(&self, outpoints: &[OutPoint]) -> Vec<Option<UtxoEntry>> {
        outpoints.iter().map(|op| self.resolve(op)).collect()
    }

    /// [`Self::resolve_batch`] into a buffer the caller keeps: whatever
    /// the buffer held is replaced with one result per outpoint in
    /// order.  The default puts the batch's own allocation in the
    /// buffer's place, which costs what [`Self::resolve_batch`] costs;
    /// a resolver that can write its results into the buffer it is
    /// handed overrides this, so a view that resolves a batch for every
    /// block fills the one buffer, which grows only for a batch larger
    /// than any before it.
    fn resolve_batch_into(&self, outpoints: &[OutPoint], results: &mut Vec<Option<UtxoEntry>>) {
        *results = self.resolve_batch(outpoints);
    }
}

impl<F: Fn(&OutPoint) -> Option<UtxoEntry>> UtxoResolver for F {
    fn resolve(&self, outpoint: &OutPoint) -> Option<UtxoEntry> {
        self(outpoint)
    }
}

/// The number of utxos the regular transactions in the block spend
/// (dcrd `countSpentRegularOutputs`).
pub fn count_spent_regular_outputs(block: &MsgBlock) -> usize {
    // Skip the coinbase since it has no inputs.
    block.transactions[1..]
        .iter()
        .map(|tx| tx.tx_in.len())
        .sum()
}

/// The number of utxos the stake transactions in the block spend
/// (dcrd `countSpentStakeOutputs`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "counts the block's in-memory stake transactions and their inputs, each at least one byte, so the sum fits usize"
)]
pub fn count_spent_stake_outputs(block: &MsgBlock) -> usize {
    let mut num_spent = 0;
    for stx in &block.stransactions {
        if dcroxide_stake::is_ssgen(stx) {
            // Exclude the stakebase.
            num_spent += 1;
            continue;
        }
        // Exclude treasurybases and treasury spends since neither has
        // any inputs.  dcrd uses the strict stake.IsTreasuryBase here
        // (chain.go:966), not the minimal standalone check.
        if dcroxide_stake::is_treasury_base(stx) || dcroxide_stake::is_tspend(stx) {
            continue;
        }
        num_spent += stx.tx_in.len();
    }
    num_spent
}

/// The number of utxos the passed block spends (dcrd
/// `countSpentOutputs`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "both counts are of the block's in-memory transactions and inputs, each at least one byte, so the sum fits usize"
)]
pub fn count_spent_outputs(block: &MsgBlock) -> usize {
    count_spent_regular_outputs(block) + count_spent_stake_outputs(block)
}

/// Whether the output is the treasury add change output, which is not
/// spendable through the utxo set (dcrd `isTreasuryAddOutput` checks
/// output zero, the amount destined for the treasury account).
fn is_treasury_add_output(tx_type: TxType, tx_out_idx: u32) -> bool {
    tx_type == TxType::TAdd && tx_out_idx == 0
}

/// Convert a view entry to its spend journal form (dcrd
/// `utxoEntryToSpentTxOut`).
pub fn entry_to_spent_tx_out(entry: &UtxoEntry) -> SpentTxOut {
    SpentTxOut {
        amount: entry.amount(),
        pk_script: entry.pk_script.clone(),
        ticket_min_outs: entry.ticket_minimal_outputs_data().map(|d| d.to_vec()),
        block_height: entry.block_height() as u32,
        block_index: entry.block_index(),
        script_version: entry.script_version(),
        // dcrd encodes `encodeFlags(IsCoinBase(), HasExpiry(),
        // TransactionType())` (utxoviewpoint.go:231-232), and
        // `TransactionType` is an unchecked cast of the raw type bits,
        // so every value 0-15 survives into the journal.  The txout
        // flags share the utxo flags' layout (bit 0 coinbase, bit 1
        // expiry, bits 2-5 type), which makes that encoding exactly
        // the entry's low six bits.
        packed_flags: entry.packed_flags & 0x3f,
    }
}

/// Compute the transaction hash of every transaction in the slice, in
/// order.  The disconnect paths compute these once per block tree and
/// thread them through the helpers so no transaction is re-serialized
/// and re-hashed per use (dcrd wraps transactions in `dcrutil.Tx`,
/// which memoizes the hash).  The connect paths are handed a
/// [`crate::blockhashes::BlockTxHashes`] instead.
pub fn collect_tx_hashes(txs: &[MsgTx]) -> Vec<Hash> {
    txs.iter().map(|tx| tx.tx_hash()).collect()
}

/// The buffers a view fills and empties again for each block it
/// connects: the outpoints it asks its resolver for, the resolver's
/// answers, and the entries a commit hands on.  Each was allocated and
/// freed for every block, at a size that changes from block to
/// block.  A view keeps them from one use to the next, and the chain,
/// which makes a new view for every reorganization, hands them from
/// each view to the one after it ([`UtxoView::set_scratch`],
/// [`UtxoView::take_scratch`]), so a block allocates one only when it
/// needs more room than any block before it did.
///
/// Only the allocations are kept.  Every buffer is empty between uses,
/// so what a view does with a block never depends on the buffers it
/// was handed, and a view that was handed none allocates its own, as
/// it did before there were any to hand over.
#[derive(Default)]
pub(crate) struct ViewScratch {
    /// The outpoints missing from the view, queued for one resolve.
    needed: Vec<OutPoint>,
    /// The resolver's answers for `needed`.
    resolved: Vec<Option<UtxoEntry>>,
    /// The modified entries a commit takes out of the view.
    updates: Vec<(OutPointKey, UtxoEntry)>,
    /// The view's entry table allocation, emptied between blocks so
    /// connecting a block allocates no hash table once settled.
    entries: UtxoKeyMap<ViewEntry>,
}

#[cfg(test)]
impl ViewScratch {
    /// The address and capacity of each buffer's allocation and how
    /// much the buffer holds, for the tests that hold a buffer to the
    /// allocation it had.
    pub(crate) fn allocations(&self) -> [(&'static str, usize, usize, usize); 3] {
        [
            (
                "needed",
                self.needed.as_ptr().addr(),
                self.needed.capacity(),
                self.needed.len(),
            ),
            (
                "resolved",
                self.resolved.as_ptr().addr(),
                self.resolved.capacity(),
                self.resolved.len(),
            ),
            (
                "updates",
                self.updates.as_ptr().addr(),
                self.updates.capacity(),
                self.updates.len(),
            ),
        ]
    }
}

/// The buffers [`UtxoView::assert_block_connected`] and
/// [`UtxoView::assert_block_disconnected`] fill for each block they are
/// called for, kept by the caller from one block to the next so that a
/// call allocates only when it needs more room than the calls before it
/// did.  What they hold between calls means nothing: each call empties
/// a buffer before it fills it.
#[derive(Default)]
pub(crate) struct AssertScratch {
    /// Every output the block's regular tree spends, with the index of
    /// the transaction that spends it.
    spent_regular_outs: Vec<(UtxoKey, u32)>,
    /// Every spendable output the block's regular tree creates, with
    /// the index of the transaction that creates it.
    created_regular_outs: Vec<(UtxoKey, u32)>,
    /// The minimal outputs of a ticket, serialized to compare with the
    /// ones the ticket's entry carries.
    want_data: Vec<u8>,
    /// Regular transaction hashes of a large block, reused to check for
    /// same-block regular spends before constructing [`OutpointIndex`].
    regular_tx_hashes: TxHashSet,
}

#[cfg(test)]
impl AssertScratch {
    /// The address, capacity and length of each buffer, as
    /// [`ViewScratch::allocations`] gives them.
    pub(crate) fn allocations(&self) -> [(&'static str, usize, usize, usize); 3] {
        [
            (
                "spent_regular_outs",
                self.spent_regular_outs.as_ptr().addr(),
                self.spent_regular_outs.capacity(),
                self.spent_regular_outs.len(),
            ),
            (
                "created_regular_outs",
                self.created_regular_outs.as_ptr().addr(),
                self.created_regular_outs.capacity(),
                self.created_regular_outs.len(),
            ),
            (
                "want_data",
                self.want_data.as_ptr().addr(),
                self.want_data.capacity(),
                self.want_data.len(),
            ),
        ]
    }
}

/// Net change to the UTXO set recorded by block and commit assertions
/// (dcrd `utxoSetDelta`, `utxoviewpoint.go:22-29`, since `6853ba82`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UtxoSetDelta {
    /// Net change in the number of UTXOs.
    pub(crate) count: i64,
    /// Net change in the total value (in atoms) of all UTXOs.
    pub(crate) amount: i64,
}

/// Expectations accumulated by block assertions for verification when
/// the view is committed (dcrd `utxoViewCommitAssertions`,
/// `utxoviewpoint.go:31-43`, since `5d19ba36` and `6853ba82`).
#[derive(Default)]
struct UtxoViewCommitAssertions {
    /// Number of distinct entries in `UtxoView::entries` marked as
    /// verified by block assertions (the per-entry flag itself lives in
    /// [`ViewEntry::asserted`]).
    expected_modified_count: usize,
    /// Expected net change to the UTXO set based only on the block data.
    expected_delta: UtxoSetDelta,
}

/// A view into the set of unspent transaction outputs from a specific
/// point of view in the chain (dcrd `UtxoViewpoint`).
#[derive(Default)]
pub struct UtxoView {
    entries: UtxoKeyMap<ViewEntry>,
    best_hash: Hash,
    /// The regular tree outputs that later transactions in the same
    /// block spend and that may bypass cache updates (dcrd
    /// `zeroConfOuts`, `utxoviewpoint.go:34-39`).  They are found when
    /// the inputs are fetched, before outputs of earlier transactions
    /// in the block are added to the view, and the connect or
    /// disconnect of that block's regular tree consumes them.  An
    /// empty set holds no allocation.
    zero_conf_outs: BTreeSet<UtxoKey>,
    /// The outputs a disconnect of a transaction tree has marked spent
    /// since the view was last committed, whether it found them in the
    /// view or built them from the transaction.  dcrd builds a missing
    /// one without looking at its cache or backend
    /// (`utxoviewpoint.go:444-503`), so the backend may hold a row for
    /// it that the cache has no slot for, as after a restart.  When a
    /// later transaction of the view adds one again, the commit must
    /// not take it for an output the backend has never seen; see
    /// [`crate::process::Chain::commit_view`].  Only disconnects fill
    /// it, so the view of a block that approves its parent holds no
    /// allocation here.  The view's entries and their states are not
    /// affected.
    disconnected_outs: BTreeSet<UtxoKey>,
    /// Expectations checked when the view is committed to the cache;
    /// `None` until enabled via [`Self::enable_commit_assertions`].
    commit_assertions: Option<UtxoViewCommitAssertions>,
    /// The buffers the view fills for each block, empty between uses;
    /// see [`ViewScratch`].
    scratch: ViewScratch,
}

impl Clone for UtxoView {
    /// A copy of the view's entries and best hash (dcrd `clone`,
    /// `utxoviewpoint.go:1291-1304`), without the zero-confirmation
    /// set or commit assertions, which dcrd's copy does not carry
    /// either.  The record of the outputs a disconnect marked spent
    /// describes the entries, so it goes with them.  The copy starts
    /// without buffers of its own: the original keeps the ones it holds.
    fn clone(&self) -> UtxoView {
        UtxoView {
            entries: self.entries.clone(),
            best_hash: self.best_hash,
            zero_conf_outs: BTreeSet::new(),
            disconnected_outs: self.disconnected_outs.clone(),
            commit_assertions: None,
            scratch: ViewScratch::default(),
        }
    }
}

impl UtxoView {
    /// A new empty view (dcrd `NewUtxoViewpoint`).
    pub fn new() -> UtxoView {
        UtxoView::default()
    }

    /// Hand the view the buffers an earlier view filled, in place of
    /// the ones it holds, so it allocates one only for a block that
    /// needs more room than they have; see [`ViewScratch`].
    pub(crate) fn set_scratch(&mut self, mut scratch: ViewScratch) {
        if self.entries.is_empty() {
            scratch.entries.clear();
            self.entries = core::mem::take(&mut scratch.entries);
        }
        self.scratch = scratch;
    }

    /// Take the view's buffers, for the next view.  The view allocates
    /// its own if it is used again.
    pub(crate) fn take_scratch(&mut self) -> ViewScratch {
        let mut scratch = core::mem::take(&mut self.scratch);
        self.entries.clear();
        #[cfg(feature = "std")]
        if self.entries.capacity() > 2048 {
            self.entries = UtxoKeyMap::with_capacity_and_hasher(512, self.entries.hasher().clone());
        }
        scratch.entries = core::mem::take(&mut self.entries);
        scratch
    }

    /// The hash of the best block in the chain the view represents
    /// (dcrd `BestHash`).
    pub fn best_hash(&self) -> Hash {
        self.best_hash
    }

    /// Set the best block hash (dcrd `SetBestHash`).
    pub fn set_best_hash(&mut self, hash: Hash) {
        self.best_hash = hash;
    }

    /// The entry for the outpoint, if present in the view (dcrd
    /// `LookupEntry`).
    pub fn lookup_entry(&self, outpoint: &OutPoint) -> Option<&UtxoEntry> {
        self.entries.get(&key(outpoint)).map(|ve| &ve.entry)
    }

    /// A mutable reference to the entry for the outpoint, if any
    /// (the mutable side of dcrd's `LookupEntry`, used by the mining
    /// code to mark template inputs spent).
    pub fn lookup_entry_mut(&mut self, outpoint: &OutPoint) -> Option<&mut UtxoEntry> {
        self.entries.get_mut(&key(outpoint)).map(|ve| &mut ve.entry)
    }

    /// Remove the entry for the outpoint (dcrd `RemoveEntry`).
    pub fn remove_entry(&mut self, outpoint: &OutPoint) {
        self.entries.remove(&key(outpoint));
    }

    /// Enable additional commit-time assertions on this view (dcrd
    /// `enableCommitAssertions`, `utxoviewpoint.go:108-125`, since
    /// `5d19ba36` and `6853ba82`).
    ///
    /// # Panics
    ///
    /// When the view already carries expected modified entries or a
    /// non-zero UTXO set delta expectation, with dcrd's texts.
    #[doc(hidden)]
    pub fn enable_commit_assertions(&mut self) {
        match &self.commit_assertions {
            None => {
                self.commit_assertions = Some(UtxoViewCommitAssertions::default());
            }
            Some(ca) => {
                let num_entries = ca.expected_modified_count;
                if num_entries != 0 {
                    panic!(
                        "attempt to enable commit assertions on view@{} that already has \
                         {num_entries} expected modified entries",
                        self.best_hash
                    );
                }
                if ca.expected_delta.count != 0 || ca.expected_delta.amount != 0 {
                    panic!(
                        "attempt to enable commit assertions on view@{} that already has utxo set \
                         delta expectations",
                        self.best_hash
                    );
                }
            }
        }
    }

    /// Record the expected UTXO set count and value delta resulting
    /// from creating or spending an output (dcrd `expectUtxoSetDelta`).
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "net UTXO count and atom delta within a single block fit well inside i64"
    )]
    fn expect_utxo_set_delta(&mut self, created: bool, amount: i64) {
        let Some(ca) = &mut self.commit_assertions else {
            return;
        };
        let (count, amount) = if created { (1, amount) } else { (-1, -amount) };
        ca.expected_delta.count += count;
        ca.expected_delta.amount += amount;
    }

    /// Whether commit assertions are enabled on this view.
    pub(crate) fn commit_assertions_enabled(&self) -> bool {
        self.commit_assertions.is_some()
    }

    /// Take the expected UTXO set delta and clear the accumulated
    /// commit assertion expectations (leaving assertions enabled for
    /// subsequent blocks on the same view, matching dcrd
    /// `utxocache.go:766-767`).
    pub(crate) fn take_commit_expected_delta(&mut self) -> Option<UtxoSetDelta> {
        let ca = self.commit_assertions.as_mut()?;
        ca.expected_modified_count = 0;
        Some(core::mem::take(&mut ca.expected_delta))
    }

    /// Drain the view's committed changes with dcrd `UtxoCache.Commit`
    /// semantics: modified entries leave the view and are returned as
    /// upserts — spent ones as spent tombstones exactly like dcrd's
    /// cache retains them until its next flush, which is what allows
    /// later disconnects to restore the original entry fields —
    /// entries spent by a later transaction in the same block leave
    /// the view with no backing set effect, and unmodified entries
    /// stay in the view untouched.
    ///
    /// `cache_holds_unspent` answers whether the cache the changes go
    /// to holds an unspent entry for an output, which the commit asks
    /// only of the zero-confirmation spends.
    ///
    /// The record of the outputs a disconnect marked spent is cleared;
    /// a cache that needs it takes it first
    /// (`take_disconnected_outs`).
    ///
    /// The changes are returned in the view's own buffer for them.  A
    /// caller that commits a view for each block gives the buffer back
    /// once it has taken the changes out (`keep_commit_buffer`), and
    /// the view's next commit fills it again; a caller that keeps the
    /// changes just keeps them.
    ///
    /// # Panics
    ///
    /// With dcrd's texts (`utxocache.go:594-606`, since `e60cedc5` and
    /// `22fd2431`), when a zero-confirmation spend is not also marked
    /// spent, or when the cache holds an unspent entry for it: such an
    /// output only ever existed in the view.
    pub fn commit(
        &mut self,
        cache_holds_unspent: impl Fn(&OutPointKey) -> bool,
    ) -> Vec<(OutPointKey, UtxoEntry)> {
        self.commit_impl(cache_holds_unspent, true)
    }

    /// Same semantics as [`Self::commit`], without sorting the returned
    /// updates by outpoint key (used on the hot block-connect path into
    /// the hash-indexed UTXO cache).
    pub(crate) fn commit_unordered(
        &mut self,
        cache_holds_unspent: impl Fn(&OutPointKey) -> bool,
    ) -> Vec<(OutPointKey, UtxoEntry)> {
        self.commit_impl(cache_holds_unspent, false)
    }

    fn commit_impl(
        &mut self,
        cache_holds_unspent: impl Fn(&OutPointKey) -> bool,
        sorted: bool,
    ) -> Vec<(OutPointKey, UtxoEntry)> {
        let mut updates = core::mem::take(&mut self.scratch.updates);
        updates.clear();
        updates.reserve(self.entries.len());
        let assertions_enabled = self.commit_assertions.is_some();
        let best_hash = self.best_hash;

        #[cfg(feature = "std")]
        let mut drained_sorted: Vec<(UtxoKey, ViewEntry)> = Vec::new();
        #[cfg(feature = "std")]
        let mut unmodified: Vec<(UtxoKey, ViewEntry)> = Vec::new();

        #[cfg(feature = "std")]
        let items: Vec<(UtxoKey, ViewEntry)> = if sorted {
            drained_sorted.extend(self.entries.drain());
            drained_sorted.sort_unstable_by_key(|(a, _)| *a);
            drained_sorted
        } else {
            Vec::new()
        };

        let mut process = |key: UtxoKey,
                           mut ve: ViewEntry,
                           unmod: &mut Vec<(UtxoKey, ViewEntry)>| {
            if !ve.entry.is_modified() {
                ve.asserted = false;
                unmod.push((key, ve));
                return;
            }
            if assertions_enabled && !ve.asserted {
                let (hash, index, tree) = key.0;
                let outpoint = OutPoint {
                    hash: Hash(hash),
                    index,
                    tree,
                };
                panic!(
                    "output {outpoint} (tree {}) from view@{best_hash} is marked modified without \
                     being verified by the block assertions",
                    outpoint.tree
                );
            }
            if ve.entry.is_spent_by_zero_conf() {
                // Zero-confirmation spends must also be marked spent and
                // must not have an unspent cache entry (dcrd
                // `utxocache.go:594-606`).
                let outpoint = || {
                    let (hash, index, tree) = key.0;
                    OutPoint {
                        hash: Hash(hash),
                        index,
                        tree,
                    }
                };
                if !ve.entry.is_spent() {
                    let outpoint = outpoint();
                    panic!(
                        "output {outpoint} (tree {}) from view@{best_hash} is simultaneously \
                         marked spent by a transaction later in the same block and not spent",
                        outpoint.tree
                    );
                }
                if cache_holds_unspent(&key.0) {
                    let outpoint = outpoint();
                    panic!(
                        "output {outpoint} (tree {}) from view@{best_hash} is marked as only \
                         having ever existed in the view, but has an unspent cache entry",
                        outpoint.tree
                    );
                }
                return;
            }
            updates.push((key.0, ve.entry));
        };

        #[cfg(feature = "std")]
        {
            if sorted {
                for (key, ve) in items {
                    process(key, ve, &mut unmodified);
                }
            } else {
                #[allow(
                    clippy::iter_over_hash_type,
                    reason = "commit_unordered processes distinct outpoint keys whose cache updates commute; deterministic ordering is preserved in pub fn commit and at UTXO cache flush"
                )]
                for (key, ve) in self.entries.drain() {
                    process(key, ve, &mut unmodified);
                }
            }
            for (key, ve) in unmodified {
                self.entries.insert(key, ve);
            }
        }
        #[cfg(not(feature = "std"))]
        {
            let _ = sorted;
            let mut unmodified: Vec<(UtxoKey, ViewEntry)> = Vec::new();
            for (key, ve) in core::mem::take(&mut self.entries) {
                process(key, ve, &mut unmodified);
            }
            for (key, ve) in unmodified {
                self.entries.insert(key, ve);
            }
        }
        self.disconnected_outs = BTreeSet::new();
        updates
    }

    /// Give back the buffer [`Self::commit`] returned its changes in,
    /// for the view's next commit to fill.  Anything left in it is
    /// dropped.
    pub(crate) fn keep_commit_buffer(&mut self, mut updates: Vec<(OutPointKey, UtxoEntry)>) {
        updates.clear();
        self.scratch.updates = updates;
    }

    /// Take the outputs a disconnect of a transaction tree has marked
    /// spent since the view was last committed, for the commit to the
    /// UTXO cache that follows.
    pub(crate) fn take_disconnected_outs(&mut self) -> BTreeSet<UtxoKey> {
        core::mem::take(&mut self.disconnected_outs)
    }

    /// Insert an entry directly; the resolver-driven analogue of
    /// dcrd's cache fetch populating the view.
    pub fn insert_entry(&mut self, outpoint: &OutPoint, entry: UtxoEntry) {
        self.entries.insert(key(outpoint), ViewEntry::new(entry));
    }

    /// All entries in the view in key order, with their outpoints.
    pub fn entries(&self) -> impl Iterator<Item = (&OutPointKey, &UtxoEntry)> {
        #[cfg(feature = "std")]
        {
            let mut items: Vec<(&UtxoKey, &UtxoEntry)> =
                self.entries.iter().map(|(k, ve)| (k, &ve.entry)).collect();
            items.sort_unstable_by_key(|(a, _)| *a);
            items.into_iter().map(|(k, e)| (&k.0, e))
        }
        #[cfg(not(feature = "std"))]
        {
            self.entries.iter().map(|(key, ve)| (&key.0, &ve.entry))
        }
    }

    /// Add the outputs `start..end` of the transaction that are not
    /// provably unspendable to the view (dcrd `addTxOuts`,
    /// `utxoviewpoint.go:92-162`, the common body of `AddTxOut` and
    /// `AddTxOuts`).  An output the view already holds is marked
    /// unspent and has every field rewritten, since a reorganization
    /// can replace it with a different transaction of the same hash.
    /// The caller must have checked that the range exists.
    ///
    /// The unspendable test comes before the ticket minimal outputs
    /// are built, so an unspendable output costs no serialization, as
    /// in dcrd since `248a9d40`.
    ///
    /// `tx_type` is `dcroxide_stake::determine_tx_type` of the
    /// transaction, which dcrd computes here: the public callers classify
    /// the transaction, and the block connect hands in the type its
    /// `BlockTxTypes` holds.
    #[allow(clippy::too_many_arguments)]
    fn add_tx_outs_internal(
        &mut self,
        tx: &MsgTx,
        tx_type: TxType,
        tx_hash: &Hash,
        start: u32,
        end: u32,
        block_height: i64,
        block_index: u32,
        is_treasury_enabled: bool,
    ) {
        debug_assert_eq!(
            tx_type,
            dcroxide_stake::determine_tx_type(tx),
            "the type handed in is not the transaction's"
        );
        let is_coin_base = dcroxide_standalone::is_coin_base_tx(tx, is_treasury_enabled);
        let has_expiry = tx.expiry != dcroxide_wire::NO_EXPIRY_VALUE;
        let tree: i8 = if tx_type != TxType::Regular { 1 } else { 0 };
        let flags = encode_utxo_flags(is_coin_base, has_expiry, tx_type);
        for tx_out_idx in start..end {
            // The treasury add change output is not spendable.
            if is_treasury_add_output(tx_type, tx_out_idx) {
                continue;
            }
            // Unspendable outputs never make it into the view.
            let tx_out = &tx.tx_out[tx_out_idx as usize];
            if dcroxide_txscript::is_unspendable(tx_out.value, &tx_out.pk_script) {
                continue;
            }
            let outpoint = OutPoint {
                hash: *tx_hash,
                index: tx_out_idx,
                tree,
            };
            let entry = self.entries.entry(key(&outpoint)).or_insert_with(|| {
                ViewEntry::new(UtxoEntry::new(
                    0,
                    Vec::new(),
                    0,
                    0,
                    0,
                    false,
                    false,
                    TxType::Regular,
                    None,
                ))
            });
            entry.amount = tx_out.value;
            entry.block_height = block_height as u32;
            entry.block_index = block_index;
            entry.script_version = tx_out.version;
            entry.packed_flags = flags;
            // Ticket submission outputs carry the serialized minimal
            // outputs so votes and revocations can be validated.
            entry.ticket_min_outs = if is_ticket_submission_output(tx_type as u8, tx_out_idx) {
                let mut data =
                    alloc::vec![0u8; crate::chainio::serialize_size_for_minimal_outputs(tx)];
                crate::chainio::put_tx_to_minimal_outputs(&mut data, tx);
                Some(alloc::sync::Arc::new(data.into_boxed_slice()))
            } else {
                None
            };
            // The output is always unspent and modified once added.
            entry.state &= !(UTXO_STATE_SPENT | UTXO_STATE_SPENT_BY_ZERO_CONF);
            entry.state |= UTXO_STATE_MODIFIED;
            if entry.pk_script.as_slice() != tx_out.pk_script.as_slice() {
                entry.pk_script = crate::PkScript::from(tx_out.pk_script.as_slice());
            }
        }
    }

    /// Add the specified output of the transaction to the view (dcrd
    /// `AddTxOut`).
    pub fn add_tx_out(
        &mut self,
        tx: &MsgTx,
        tx_out_idx: u32,
        block_height: i64,
        block_index: u32,
        is_treasury_enabled: bool,
    ) {
        self.add_tx_out_with_hash(
            tx,
            &tx.tx_hash(),
            tx_out_idx,
            block_height,
            block_index,
            is_treasury_enabled,
        );
    }

    /// [`Self::add_tx_out`] with the transaction's hash supplied by a
    /// caller that already has it (dcrd's `dcrutil.Tx` memoizes the
    /// hash; the port passes it along instead of recomputing it).  An
    /// out-of-range output index adds nothing, as in dcrd `AddTxOut`.
    pub fn add_tx_out_with_hash(
        &mut self,
        tx: &MsgTx,
        tx_hash: &Hash,
        tx_out_idx: u32,
        block_height: i64,
        block_index: u32,
        is_treasury_enabled: bool,
    ) {
        if tx_out_idx >= tx.tx_out.len() as u32 {
            return;
        }
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "tx_out_idx < tx.tx_out.len() as u32 <= u32::MAX was checked above, so tx_out_idx + 1 fits u32"
        )]
        self.add_tx_outs_internal(
            tx,
            crate::blockhashes::classify_tx(tx),
            tx_hash,
            tx_out_idx,
            tx_out_idx + 1,
            block_height,
            block_index,
            is_treasury_enabled,
        );
    }

    /// Add all outputs of the transaction to the view (dcrd
    /// `AddTxOuts`).
    pub fn add_tx_outs(
        &mut self,
        tx: &MsgTx,
        block_height: i64,
        block_index: u32,
        is_treasury_enabled: bool,
    ) {
        self.add_tx_outs_with_hash(
            tx,
            &tx.tx_hash(),
            block_height,
            block_index,
            is_treasury_enabled,
        );
    }

    /// [`UtxoView::add_tx_outs`] with the transaction hash supplied
    /// by the caller, for the block connect and disconnect paths that
    /// compute each tree's hashes once per block.
    pub fn add_tx_outs_with_hash(
        &mut self,
        tx: &MsgTx,
        tx_hash: &Hash,
        block_height: i64,
        block_index: u32,
        is_treasury_enabled: bool,
    ) {
        self.add_tx_outs_typed(
            tx,
            crate::blockhashes::classify_tx(tx),
            tx_hash,
            block_height,
            block_index,
            is_treasury_enabled,
        );
    }

    /// [`Self::add_tx_outs_with_hash`] given the transaction's type, which
    /// must be `dcroxide_stake::determine_tx_type` of this very
    /// transaction.
    fn add_tx_outs_typed(
        &mut self,
        tx: &MsgTx,
        tx_type: TxType,
        tx_hash: &Hash,
        block_height: i64,
        block_index: u32,
        is_treasury_enabled: bool,
    ) {
        self.add_tx_outs_internal(
            tx,
            tx_type,
            tx_hash,
            0,
            tx.tx_out.len() as u32,
            block_height,
            block_index,
            is_treasury_enabled,
        );
    }

    /// Connect a stake tree transaction, spending its inputs and
    /// adding its outputs (dcrd `connectStakeTransaction`).  The
    /// caller supplies the transaction's hash, computed once per
    /// block.
    ///
    /// # Panics
    ///
    /// When the view does not hold an input the transaction spends, or
    /// holds it already spent, with dcrd's texts
    /// (`utxoviewpoint.go:274-284`, since `e60cedc5` and `22fd2431`):
    /// either is an invariant violation there is no recovering from.
    pub fn connect_stake_transaction(
        &mut self,
        tx: &MsgTx,
        tx_hash: &Hash,
        block_height: i64,
        block_index: u32,
        stxos: Option<&mut Vec<SpentTxOut>>,
        is_treasury_enabled: bool,
    ) {
        self.connect_stake_transaction_typed(
            tx,
            crate::blockhashes::classify_tx(tx),
            tx_hash,
            block_height,
            block_index,
            stxos,
            is_treasury_enabled,
        );
    }

    /// [`Self::connect_stake_transaction`] given the transaction's type,
    /// which must be `dcroxide_stake::determine_tx_type` of this very
    /// transaction, for the outputs it adds: the block connect checks
    /// hand in the type their block's `BlockTxTypes` holds.
    ///
    /// # Panics
    ///
    /// As [`Self::connect_stake_transaction`] does.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn connect_stake_transaction_typed(
        &mut self,
        tx: &MsgTx,
        tx_type: TxType,
        tx_hash: &Hash,
        block_height: i64,
        block_index: u32,
        mut stxos: Option<&mut Vec<SpentTxOut>>,
        is_treasury_enabled: bool,
    ) {
        // Treasurybases have no inputs to spend.
        if is_treasury_enabled && block_index == 0 {
            return;
        }
        // Treasury spends source from the treasury account.
        if is_treasury_enabled && dcroxide_stake::is_tspend(tx) {
            self.add_tx_outs_typed(
                tx,
                tx_type,
                tx_hash,
                block_height,
                block_index,
                is_treasury_enabled,
            );
            return;
        }
        let is_vote = dcroxide_stake::is_ssgen(tx);
        for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
            // Votes have no input at the stakebase index.
            if is_vote && tx_in_idx == 0 {
                continue;
            }
            // The referenced output must be in the view and not
            // already spent.
            let prev_out = &tx_in.previous_out_point;
            let Some(entry) = self.entries.get_mut(&key(prev_out)) else {
                panic!("view missing input {prev_out} (tree {})", prev_out.tree);
            };
            if entry.is_spent() {
                panic!(
                    "attempt to spend already spent output {prev_out} (tree {})",
                    prev_out.tree
                );
            }
            if let Some(stxos) = stxos.as_deref_mut() {
                stxos.push(entry_to_spent_tx_out(entry));
            }
            entry.spend();
        }
        self.add_tx_outs_typed(
            tx,
            tx_type,
            tx_hash,
            block_height,
            block_index,
            is_treasury_enabled,
        );
    }

    /// Connect every stake tree transaction of the block (dcrd
    /// `connectStakeTransactions`).  `stake_tx_hashes` carries the
    /// hash of each stake transaction, computed once per block.
    ///
    /// # Panics
    ///
    /// When the view does not hold an input a transaction spends, or
    /// holds it already spent, as [`Self::connect_stake_transaction`]
    /// does.
    pub fn connect_stake_transactions(
        &mut self,
        block: &MsgBlock,
        stake_tx_hashes: &[Hash],
        stxos: Option<&mut Vec<SpentTxOut>>,
        is_treasury_enabled: bool,
    ) {
        self.connect_stake_transactions_typed(
            block,
            stake_tx_hashes,
            None,
            stxos,
            None,
            is_treasury_enabled,
        );
    }

    /// [`Self::connect_stake_transactions`] given the type of each stake
    /// transaction when the caller holds them, which must be the block's
    /// (`BlockTxTypes::stake`): the attach loop hands in the ones its
    /// block's `BlockTxTypes` holds.  Without them each transaction is
    /// classified as it is connected, as dcrd's `AddTxOuts` classifies it.
    ///
    /// With `journal_starts` and `stxos`, the spend journal's length is
    /// recorded before each transaction is connected and once after the
    /// last, as the connect checks record it, so that the filter of a
    /// block attached without full validation can read each input's
    /// previous script from the journal (`crate::journalscripts`).
    ///
    /// # Panics
    ///
    /// As [`Self::connect_stake_transactions`] does, and on a list of
    /// types that is not one per stake transaction.
    pub(crate) fn connect_stake_transactions_typed(
        &mut self,
        block: &MsgBlock,
        stake_tx_hashes: &[Hash],
        stake_types: Option<&[TxType]>,
        mut stxos: Option<&mut Vec<SpentTxOut>>,
        mut journal_starts: Option<&mut crate::journalscripts::JournalStarts>,
        is_treasury_enabled: bool,
    ) {
        debug_assert_eq!(
            block.stransactions.len(),
            stake_tx_hashes.len(),
            "one hash per stake transaction"
        );
        if let Some(stake_types) = stake_types {
            assert_eq!(
                block.stransactions.len(),
                stake_types.len(),
                "one type per stake transaction"
            );
        }
        let height = i64::from(block.header.height);
        for (i, (tx, tx_hash)) in block.stransactions.iter().zip(stake_tx_hashes).enumerate() {
            let tx_type = match stake_types {
                Some(stake_types) => stake_types[i],
                None => crate::blockhashes::classify_tx(tx),
            };
            if let (Some(starts), Some(stxos)) = (journal_starts.as_deref_mut(), stxos.as_deref()) {
                starts.push(stxos.len());
            }
            self.connect_stake_transaction_typed(
                tx,
                tx_type,
                tx_hash,
                height,
                i as u32,
                stxos.as_deref_mut(),
                is_treasury_enabled,
            );
        }
        if let (Some(starts), Some(stxos)) = (journal_starts, stxos.as_deref()) {
            starts.push(stxos.len());
        }
    }

    /// Connect a regular tree transaction, spending its inputs and
    /// adding its outputs (dcrd `connectRegularTransaction`).  A spend
    /// of an output in the view's zero-confirmation set, which the
    /// fetch of the block's inputs fills, is marked as a
    /// zero-confirmation spend.  The caller supplies the transaction's
    /// hash, computed once per block.
    ///
    /// # Panics
    ///
    /// When the view does not hold an input the transaction spends, or
    /// holds it already spent, with dcrd's texts
    /// (`utxoviewpoint.go:342-352`, since `e60cedc5` and `22fd2431`).
    pub fn connect_regular_transaction(
        &mut self,
        tx: &MsgTx,
        tx_hash: &Hash,
        block_height: i64,
        block_index: u32,
        stxos: Option<&mut Vec<SpentTxOut>>,
        is_treasury_enabled: bool,
    ) {
        self.connect_regular_transaction_typed(
            tx,
            crate::blockhashes::classify_tx(tx),
            tx_hash,
            block_height,
            block_index,
            stxos,
            is_treasury_enabled,
        );
    }

    /// [`Self::connect_regular_transaction`] given the transaction's
    /// type, which must be `dcroxide_stake::determine_tx_type` of this
    /// very transaction, for the outputs it adds: the block connect
    /// checks hand in the type their block's `BlockTxTypes` holds.
    ///
    /// # Panics
    ///
    /// As [`Self::connect_regular_transaction`] does.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn connect_regular_transaction_typed(
        &mut self,
        tx: &MsgTx,
        tx_type: TxType,
        tx_hash: &Hash,
        block_height: i64,
        block_index: u32,
        mut stxos: Option<&mut Vec<SpentTxOut>>,
        is_treasury_enabled: bool,
    ) {
        if dcroxide_standalone::is_coin_base_tx(tx, is_treasury_enabled) {
            self.add_tx_outs_typed(
                tx,
                tx_type,
                tx_hash,
                block_height,
                block_index,
                is_treasury_enabled,
            );
            return;
        }
        for tx_in in &tx.tx_in {
            // The referenced output must be in the view and not
            // already spent.
            let prev_out = &tx_in.previous_out_point;
            let prev_key = key(prev_out);
            let Some(entry) = self.entries.get_mut(&prev_key) else {
                panic!("view missing input {prev_out} (tree {})", prev_out.tree);
            };
            if entry.is_spent() {
                panic!(
                    "attempt to spend already spent output {prev_out} (tree {})",
                    prev_out.tree
                );
            }
            if let Some(stxos) = stxos.as_deref_mut() {
                stxos.push(entry_to_spent_tx_out(entry));
            }
            entry.spend();
            // Mark eligible outputs spent by later transactions in the
            // regular tree of the same block as zero-confirmation
            // spends (`utxoviewpoint.go:365-369`).
            if self.zero_conf_outs.contains(&prev_key) {
                entry.state |= UTXO_STATE_SPENT_BY_ZERO_CONF;
            }
        }
        self.add_tx_outs_typed(
            tx,
            tx_type,
            tx_hash,
            block_height,
            block_index,
            is_treasury_enabled,
        );
    }

    /// Connect every regular tree transaction of the block, marking the
    /// eligible outputs that later transactions in the tree spend as
    /// zero-confirmation spends, and clear the view's
    /// zero-confirmation set (dcrd `connectRegularTransactions`).
    /// `regular_tx_hashes` carries the hash of each regular
    /// transaction, computed once per block.
    ///
    /// # Panics
    ///
    /// When the view does not hold an input a transaction spends, or
    /// holds it already spent, as [`Self::connect_regular_transaction`]
    /// does.
    pub fn connect_regular_transactions(
        &mut self,
        block: &MsgBlock,
        regular_tx_hashes: &[Hash],
        stxos: Option<&mut Vec<SpentTxOut>>,
        is_treasury_enabled: bool,
    ) {
        self.connect_regular_transactions_typed(
            block,
            regular_tx_hashes,
            None,
            stxos,
            None,
            is_treasury_enabled,
        );
    }

    /// [`Self::connect_regular_transactions`] given the type of each
    /// regular transaction when the caller holds them, which must be the
    /// block's (`BlockTxTypes::regular`): the attach loop hands in the
    /// ones its block's `BlockTxTypes` holds.  Without them each
    /// transaction is classified as it is connected, as dcrd's
    /// `AddTxOuts` classifies it.  `journal_starts` records where each
    /// transaction's entries begin in the spend journal, as
    /// [`Self::connect_stake_transactions_typed`] records it.
    ///
    /// # Panics
    ///
    /// As [`Self::connect_regular_transactions`] does, and on a list of
    /// types that is not one per regular transaction.
    pub(crate) fn connect_regular_transactions_typed(
        &mut self,
        block: &MsgBlock,
        regular_tx_hashes: &[Hash],
        regular_types: Option<&[TxType]>,
        mut stxos: Option<&mut Vec<SpentTxOut>>,
        mut journal_starts: Option<&mut crate::journalscripts::JournalStarts>,
        is_treasury_enabled: bool,
    ) {
        debug_assert_eq!(
            block.transactions.len(),
            regular_tx_hashes.len(),
            "one hash per regular transaction"
        );
        if let Some(regular_types) = regular_types {
            assert_eq!(
                block.transactions.len(),
                regular_types.len(),
                "one type per regular transaction"
            );
        }
        let height = i64::from(block.header.height);
        for (i, (tx, tx_hash)) in block.transactions.iter().zip(regular_tx_hashes).enumerate() {
            let tx_type = match regular_types {
                Some(regular_types) => regular_types[i],
                None => crate::blockhashes::classify_tx(tx),
            };
            if let (Some(starts), Some(stxos)) = (journal_starts.as_deref_mut(), stxos.as_deref()) {
                starts.push(stxos.len());
            }
            self.connect_regular_transaction_typed(
                tx,
                tx_type,
                tx_hash,
                height,
                i as u32,
                stxos.as_deref_mut(),
                is_treasury_enabled,
            );
        }
        if let (Some(starts), Some(stxos)) = (journal_starts, stxos.as_deref()) {
            starts.push(stxos.len());
        }
        self.clear_zero_conf_outs();
    }

    /// Drop the view's zero-confirmation set once the regular tree it
    /// was found for has been connected or disconnected (dcrd sets
    /// `zeroConfOuts` to nil).
    pub(crate) fn clear_zero_conf_outs(&mut self) {
        self.zero_conf_outs = BTreeSet::new();
    }

    /// Disconnect one of the block's transaction trees, restoring the
    /// spent outputs from the spend journal (dcrd
    /// `disconnectTransactions`).  The create-if-missing map shape
    /// mirrors dcrd's.  An output of the block in the view's
    /// zero-confirmation set is marked as a zero-confirmation spend,
    /// and disconnecting the regular tree clears the set (dcrd
    /// `disconnectRegularTransactions`).  Every output marked spent is
    /// also recorded for the commit, which dcrd does not do (see
    /// [`crate::process::Chain::commit_view`]).  `tx_hashes` carries
    /// the hash of each transaction in the tree being disconnected,
    /// computed once per block.
    #[allow(clippy::map_entry)]
    pub fn disconnect_transactions(
        &mut self,
        block: &MsgBlock,
        tx_hashes: &[Hash],
        stxos: &[SpentTxOut],
        stake_tree: bool,
        is_treasury_enabled: bool,
    ) -> Result<(), RuleError> {
        let num_spent_regular = count_spent_regular_outputs(block);
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "stxos.len() and num_spent_regular count in-memory items, at most isize::MAX each, so the differences minus 1 fit i64"
        )]
        let (mut stxo_idx, transactions) = if stake_tree {
            (
                stxos.len() as i64 - num_spent_regular as i64 - 1,
                &block.stransactions,
            )
        } else {
            (stxos.len() as i64 - 1, &block.transactions)
        };

        for tx_idx in (0..transactions.len()).rev() {
            let tx = &transactions[tx_idx];
            let tx_hash = tx_hashes[tx_idx];
            let tx_type = if stake_tree {
                crate::blockhashes::classify_tx(tx)
            } else {
                TxType::Regular
            };
            let is_vote = tx_type == TxType::SSGen;
            let mut is_treasury_base = false;
            let mut is_treasury_spend = false;
            if is_treasury_enabled {
                is_treasury_spend = tx_type == TxType::TSpend && stake_tree;
                is_treasury_base = tx_type == TxType::TreasuryBase && stake_tree && tx_idx == 0;
            }

            // Treasurybase transactions don't have any inputs to spend
            // or outputs to add since their outputs are not represented
            // as utxos (dcrd `63a0fc73`).
            if is_treasury_base {
                continue;
            }

            let tree: i8 = if tx_type != TxType::Regular { 1 } else { 0 };
            let is_coin_base = !stake_tree && tx_idx == 0;
            let has_expiry = tx.expiry != dcroxide_wire::NO_EXPIRY_VALUE;

            // Mark every spendable output of this transaction spent.
            for (tx_out_idx, tx_out) in tx.tx_out.iter().enumerate() {
                // Treasury adds and provably unspendable outputs are
                // never represented as utxos (dcrd `63a0fc73`).
                if is_treasury_add_output(tx_type, tx_out_idx as u32)
                    || dcroxide_txscript::is_unspendable(tx_out.value, &tx_out.pk_script)
                {
                    continue;
                }
                let outpoint = OutPoint {
                    hash: tx_hash,
                    index: tx_out_idx as u32,
                    tree,
                };
                let k = key(&outpoint);
                if !self.entries.contains_key(&k) {
                    let ticket_min_outs =
                        if is_ticket_submission_output(tx_type as u8, tx_out_idx as u32) {
                            let mut data = alloc::vec![
                                0u8;
                                crate::chainio::serialize_size_for_minimal_outputs(tx)
                            ];
                            crate::chainio::put_tx_to_minimal_outputs(&mut data, tx);
                            Some(data.into_boxed_slice())
                        } else {
                            None
                        };
                    let mut entry = UtxoEntry::with_script(
                        tx_out.value,
                        crate::PkScript::from(tx_out.pk_script.as_slice()),
                        block.header.height,
                        tx_idx as u32,
                        tx_out.version,
                        is_coin_base,
                        has_expiry,
                        tx_type,
                        ticket_min_outs,
                    );
                    entry.state |= UTXO_STATE_MODIFIED;
                    self.entries.insert(k, ViewEntry::new(entry));
                }
                let entry = self.entries.get_mut(&k).expect("just inserted");
                entry.spend();
                // Mark eligible outputs spent by later transactions in
                // the same block as zero-confirmation spends
                // (`utxoviewpoint.go:498-502`).
                if self.zero_conf_outs.contains(&k) {
                    entry.state |= UTXO_STATE_SPENT_BY_ZERO_CONF;
                }
                self.disconnected_outs.insert(k);
            }

            // Coinbases, treasurybases, and treasury spends have no
            // inputs to restore.
            if is_coin_base || is_treasury_base || is_treasury_spend {
                continue;
            }

            // Restore the inputs from the journal in reverse order.
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "stxo_idx indexes stxos just before each decrement, so it is >= 0 there and stxo_idx - 1 >= -1"
            )]
            for tx_in_idx in (0..tx.tx_in.len()).rev() {
                if is_vote && tx_in_idx == 0 {
                    continue;
                }
                let stxo = &stxos[stxo_idx as usize];
                stxo_idx -= 1;
                let tx_in = &tx.tx_in[tx_in_idx];
                let k = key(&tx_in.previous_out_point);
                if !self.entries.contains_key(&k) {
                    // Rebuild the entry from the journal, carrying the
                    // journal's packed flags through directly.
                    let mut entry = UtxoEntry::with_script(
                        tx_in.value_in,
                        stxo.pk_script.clone(),
                        stxo.block_height,
                        stxo.block_index,
                        stxo.script_version,
                        false,
                        false,
                        TxType::Regular,
                        stxo.ticket_min_outs.as_deref().map(Into::into),
                    );
                    entry.packed_flags = stxo.packed_flags;
                    self.entries.insert(k, ViewEntry::new(entry));
                }
                let entry = self.entries.get_mut(&k).expect("just inserted");
                entry.state &= !(UTXO_STATE_SPENT | UTXO_STATE_SPENT_BY_ZERO_CONF);
                entry.state |= UTXO_STATE_MODIFIED;
            }
        }
        if !stake_tree {
            self.clear_zero_conf_outs();
        }
        Ok(())
    }

    /// Queue an outpoint whose entry is missing from the view for a
    /// batched resolve (the `add` of dcrd's `ViewFilteredSet`:
    /// outpoints already in the view are skipped).  Duplicates within
    /// a block are not filtered here: they only arise from invalid
    /// blocks, and [`Self::resolve_queued`] writes the same backend
    /// result for each copy, so a set and a list resolve alike.
    fn queue_missing(&self, needed: &mut Vec<OutPoint>, outpoint: &OutPoint) {
        if self.entries.contains_key(&key(outpoint)) {
            return;
        }
        needed.push(*outpoint);
    }

    /// Resolve the queued outpoints in one batch and write each result
    /// into the view (the resolve half of dcrd's `fetchUtxosMain` over
    /// `UtxoCache.FetchEntries`).
    ///
    /// The write is unconditional, as in dcrd: an entry that exists is
    /// inserted over whatever the view holds, and a missing one
    /// removes it (an absent entry is the port's form of dcrd's nil
    /// entry).  The overwrite matters for a forward reference, an input
    /// that spends an output of a transaction later in the same block:
    /// it is queued because the output is not in the view yet, and a
    /// later input that legitimately spends the same origin can then
    /// add that output before the resolve runs.  dcrd resets it to the
    /// backend's nil, so the forward reference fails with
    /// `ErrMissingTxOut`; keeping the in-flight entry instead would let
    /// the earlier transaction spend an output its origin re-adds as
    /// unspent when it connects.
    fn resolve_queued(&mut self, resolver: &impl UtxoResolver, needed: &[OutPoint]) {
        if needed.is_empty() {
            return;
        }
        // The answers go into the view's buffer for them, which is
        // emptied again as they are written into the view.
        let mut resolved = core::mem::take(&mut self.scratch.resolved);
        resolver.resolve_batch_into(needed, &mut resolved);
        debug_assert_eq!(needed.len(), resolved.len(), "resolver batch size mismatch");
        for (outpoint, entry) in needed.iter().zip(resolved.drain(..)) {
            let k = key(outpoint);
            match entry {
                Some(entry) => {
                    self.entries.insert(k, ViewEntry::new(entry));
                }
                None => {
                    self.entries.remove(&k);
                }
            }
        }
        self.scratch.resolved = resolved;
    }

    /// The view's buffer for the outpoints to resolve, emptied, with
    /// room for `capacity` of them.  [`Self::keep_needed`] gives it
    /// back.
    fn take_needed(&mut self, capacity: usize) -> Vec<OutPoint> {
        let mut needed = core::mem::take(&mut self.scratch.needed);
        needed.clear();
        needed.reserve(capacity);
        needed
    }

    /// Give back the buffer [`Self::take_needed`] handed out, emptied.
    fn keep_needed(&mut self, mut needed: Vec<OutPoint>) {
        needed.clear();
        self.scratch.needed = needed;
    }

    /// Whether the view holds any output of the transaction in the
    /// regular tree (dcrd `hasAnyRegularTxOut`,
    /// `utxoviewpoint.go:1110-1122`).  dcrd tests for a non-nil entry;
    /// the view stores no entry where dcrd stores a nil one, so
    /// presence is the same test.
    fn has_any_regular_tx_out(&self, tx: &MsgTx, tx_hash: &Hash) -> bool {
        (0..tx.tx_out.len() as u32).any(|index| {
            self.entries.contains_key(&key(&OutPoint {
                hash: *tx_hash,
                index,
                tree: 0,
            }))
        })
    }

    /// Queue the missing utxos for the regular transactions' inputs
    /// that are not created by an earlier transaction in that same tree
    /// and are not already in the view, and replace the view's
    /// zero-confirmation set with outputs eligible to bypass cache
    /// updates when spent (dcrd `neededRegularInputUtxos`,
    /// `utxoviewpoint.go:1581-1645`, since `4eba968f`).
    ///
    /// Outputs of earlier transactions in the regular tree are
    /// intentionally NOT added to the view here: they are added when
    /// those transactions are connected or reconstructed from the spend
    /// journal on disconnects and disapprovals.  `regular_tx_hashes`
    /// carries the hash of each regular transaction, computed once per
    /// block.
    fn needed_regular_input_utxos(
        &mut self,
        block: &MsgBlock,
        regular_tx_hashes: &[Hash],
        needed: &mut Vec<OutPoint>,
    ) {
        if block.transactions.len() <= 1 {
            return;
        }
        let tx_in_flight: Option<TxHashMap<usize>> = if regular_tx_hashes.len() > 16 {
            #[cfg(feature = "std")]
            let mut map = TxHashMap::with_capacity_and_hasher(
                regular_tx_hashes.len(),
                UtxoKeyBuildHasher::default(),
            );
            #[cfg(not(feature = "std"))]
            let mut map = TxHashMap::new();
            for (i, tx_hash) in regular_tx_hashes.iter().enumerate() {
                map.insert(tx_hash.0, i);
            }
            Some(map)
        } else {
            None
        };
        let mut zero_conf_eligible: TxHashMap<bool> = TxHashMap::default();
        let mut zero_conf_outs: BTreeSet<UtxoKey> = BTreeSet::new();
        for (i, tx) in block.transactions.iter().enumerate().skip(1) {
            for tx_in in &tx.tx_in {
                let prev_out = &tx_in.previous_out_point;
                let in_flight_index = if prev_out.tree == dcroxide_wire::TX_TREE_REGULAR {
                    match &tx_in_flight {
                        Some(map) => map.get(&prev_out.hash.0).copied().filter(|&idx| i > idx),
                        None => regular_tx_hashes[..i]
                            .iter()
                            .position(|h| *h == prev_out.hash),
                    }
                } else {
                    None
                };
                if let Some(in_flight_index) = in_flight_index {
                    // A spend may bypass the cache only when the
                    // output exists in the view alone, which is
                    // guaranteed only for outputs the transaction
                    // newly creates: the creating transaction is
                    // eligible when the view holds none of its
                    // outputs before any of them is added here
                    // (`utxoviewpoint.go:1600-1632`).  The answer
                    // is kept per transaction, since later
                    // transactions can spend several of its
                    // outputs.
                    let origin_tx = &block.transactions[in_flight_index];
                    let origin_hash = &regular_tx_hashes[in_flight_index];
                    let eligible = match zero_conf_eligible.get(&prev_out.hash.0) {
                        Some(&eligible) => eligible,
                        None => {
                            let eligible = !self.has_any_regular_tx_out(origin_tx, origin_hash);
                            zero_conf_eligible.insert(prev_out.hash.0, eligible);
                            eligible
                        }
                    };
                    if eligible {
                        zero_conf_outs.insert(key(prev_out));
                    }
                    continue;
                }
                self.queue_missing(needed, prev_out);
            }
        }
        self.zero_conf_outs = zero_conf_outs;
    }

    /// Queue the missing utxos for the stake transactions' inputs
    /// (the stake half of dcrd `fetchInputUtxos`'s set construction).
    fn queue_stake_input_utxos(
        &self,
        block: &MsgBlock,
        needed: &mut Vec<OutPoint>,
        is_treasury_enabled: bool,
    ) {
        for (tx_idx, stx) in block.stransactions.iter().enumerate() {
            // Treasurybases and treasury spends have no inputs.  dcrd
            // uses the strict stake.IsTreasuryBase here
            // (utxoviewpoint.go:1266), not the minimal standalone check.
            let should_be_treasury_base = is_treasury_enabled && tx_idx == 0;
            if should_be_treasury_base && dcroxide_stake::is_treasury_base(stx) {
                continue;
            }
            if is_treasury_enabled && dcroxide_stake::is_tspend(stx) {
                continue;
            }
            let is_vote = dcroxide_stake::is_ssgen(stx);
            for (tx_in_idx, tx_in) in stx.tx_in.iter().enumerate() {
                if is_vote && tx_in_idx == 0 {
                    continue;
                }
                self.queue_missing(needed, &tx_in.previous_out_point);
            }
        }
    }

    /// Load the utxos for the regular transactions' inputs into the
    /// view from the backing store as needed (dcrd
    /// `fetchRegularInputUtxos`, `utxoviewpoint.go:1647-1660`, since
    /// `4eba968f`).  `regular_tx_hashes` carries the hash of each
    /// regular transaction, computed once per block.
    ///
    /// The view's zero-confirmation set is replaced with the outputs
    /// eligible to bypass cache updates when spent.  Eligibility
    /// depends on what the view holds when this runs, so any entries
    /// that already exist must be added first, and the set must be
    /// consumed by connecting or disconnecting the regular tree of the
    /// same block before any further fetch.
    pub fn fetch_regular_input_utxos(
        &mut self,
        block: &MsgBlock,
        regular_tx_hashes: &[Hash],
        resolver: &impl UtxoResolver,
    ) {
        let mut needed = self.take_needed(0);
        self.needed_regular_input_utxos(block, regular_tx_hashes, &mut needed);
        self.resolve_queued(resolver, &needed);
        self.keep_needed(needed);
    }

    /// Load the utxos for all of the block's inputs into the view
    /// (dcrd `fetchInputUtxos`, `utxoviewpoint.go:1662-1717`, over the
    /// resolver: every missing outpoint across both trees resolves in
    /// one batch, so a database-backed resolver reads them all in one
    /// transaction).  `regular_tx_hashes` carries the hash of each
    /// regular transaction, computed once per block; the stake tree
    /// only resolves inputs and needs no hashes.
    ///
    /// The regular tree is fetched as [`Self::fetch_regular_input_utxos`]
    /// fetches it, with the same requirements on callers.  The stake
    /// tree may not spend outputs created in the same block, so all of
    /// its inputs are resolved unless already in the view, such as the
    /// historical grandfathered outputs added via `add_sbss_violations`.
    pub fn fetch_input_utxos(
        &mut self,
        block: &MsgBlock,
        regular_tx_hashes: &[Hash],
        resolver: &impl UtxoResolver,
        is_treasury_enabled: bool,
    ) {
        let mut needed = self.take_needed(block_input_count(block));
        self.needed_regular_input_utxos(block, regular_tx_hashes, &mut needed);
        self.queue_stake_input_utxos(block, &mut needed, is_treasury_enabled);
        self.resolve_queued(resolver, &needed);
        self.keep_needed(needed);
    }

    /// Disconnect the regular transactions of a disapproved parent
    /// block, given its spend journal (dcrd
    /// `disconnectDisapprovedBlock` with the journal supplied by the
    /// caller).
    ///
    /// The treasury flag must say whether the agenda is active for the
    /// passed block, not for the block that disapproves it
    /// (`utxoviewpoint.go:583-584`), and the journal must have been
    /// decoded with the same flag.
    pub fn disconnect_disapproved_block(
        &mut self,
        parent: &MsgBlock,
        parent_stxos: &[SpentTxOut],
        resolver: &impl UtxoResolver,
        is_treasury_enabled: bool,
    ) -> Result<(), RuleError> {
        let parent_regular_tx_hashes = collect_tx_hashes(&parent.transactions);
        self.fetch_regular_input_utxos(parent, &parent_regular_tx_hashes, resolver);
        assert_eq!(
            parent_stxos.len(),
            count_spent_outputs(parent),
            "provided stxos do not match the outputs the parent spends"
        );
        self.disconnect_transactions(
            parent,
            &parent_regular_tx_hashes,
            parent_stxos,
            false,
            is_treasury_enabled,
        )
    }

    /// Add the output that older consensus rules let a stake
    /// transaction spend in the block that created it, when the block
    /// is at a height that has one (dcrd `addSBSSViolations`,
    /// `utxoviewpoint.go:616-634`): output 0 of the regular
    /// transaction [`crate::validate::sbss_violation_hash`] names for
    /// the network and height.  Without it the block, which is part of
    /// the network's history, would be rejected.  Callers add it after
    /// any undo of a disapproved parent and before the block's inputs
    /// are fetched, so it is already in the view when the fetch runs.
    pub(crate) fn add_sbss_violations(
        &mut self,
        params: &Params,
        block: &MsgBlock,
        regular_tx_hashes: &[Hash],
        is_treasury_enabled: bool,
    ) {
        self.add_sbss_violations_with(
            &sbss_violation_lookup(params),
            block,
            regular_tx_hashes,
            is_treasury_enabled,
        );
    }

    /// [`Self::add_sbss_violations`] over the given lookup of the
    /// violating transaction's hash by height.
    fn add_sbss_violations_with(
        &mut self,
        sbss_violation: &impl Fn(i64) -> Option<Hash>,
        block: &MsgBlock,
        regular_tx_hashes: &[Hash],
        is_treasury_enabled: bool,
    ) {
        // Nothing to do for blocks that do not have a violation.
        let height = i64::from(block.header.height);
        let Some(violation_hash) = sbss_violation(height) else {
            return;
        };
        for (idx, (tx, tx_hash)) in block.transactions.iter().zip(regular_tx_hashes).enumerate() {
            if *tx_hash == violation_hash {
                self.add_tx_out_with_hash(tx, tx_hash, 0, height, idx as u32, is_treasury_enabled);
                return;
            }
        }
    }

    /// Panic unless the view is consistent with the completed
    /// transition that connected `block` (dcrd `assertBlockConnected`,
    /// `utxoviewpoint.go:1019-1075`, since `64ae2d17`, `08c5b039`,
    /// `2e85ebfb`, `5d19ba36`, `6853ba82`).
    ///
    /// Every non-excepted transaction input must reference a spent and
    /// modified entry matching its witness details, every spendable
    /// output must have an entry matching its details and spent state,
    /// and outputs never represented as UTXOs (treasurybase, treasury
    /// add output 0, provably unspendable) must not have entries in the
    /// view.  When `block` disapproves `parent`, the regular tree of
    /// `parent` is also asserted as disconnected, with `block` taking
    /// precedence for any outpoint it spends or creates.
    ///
    /// When commit assertions are enabled via
    /// [`Self::enable_commit_assertions`], also accumulates
    /// `expected_modified` and `expected_delta` for verification during
    /// [`crate::process::Chain::commit_view`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn assert_block_connected(
        &mut self,
        params: &Params,
        block: &MsgBlock,
        tx_hashes: &crate::blockhashes::BlockTxHashes,
        tx_types: &crate::blockhashes::BlockTxTypes,
        parent: &MsgBlock,
        is_treasury_enabled: bool,
        is_parent_treasury_enabled: bool,
        scratch: &mut AssertScratch,
    ) {
        self.assert_block_connected_with(
            &sbss_violation_lookup(params),
            block,
            tx_hashes,
            tx_types,
            parent,
            is_treasury_enabled,
            is_parent_treasury_enabled,
            scratch,
        );
    }

    /// [`Self::assert_block_connected`] over the given lookup of the
    /// grandfathered same-block stake spends.
    #[allow(clippy::too_many_arguments)]
    fn assert_block_connected_with(
        &mut self,
        sbss_violation: &impl Fn(i64) -> Option<Hash>,
        block: &MsgBlock,
        tx_hashes: &crate::blockhashes::BlockTxHashes,
        tx_types: &crate::blockhashes::BlockTxTypes,
        parent: &MsgBlock,
        is_treasury_enabled: bool,
        is_parent_treasury_enabled: bool,
        scratch: &mut AssertScratch,
    ) {
        tx_hashes.assert_for(block);
        tx_types.assert_for(block);

        let approves_parent = crate::validate::header_approves_parent(&block.header);
        let regular_hashes = tx_hashes.regular();
        if let Some(first_tx) = block.transactions.first()
            && !dcroxide_standalone::is_coin_base_tx(first_tx, is_treasury_enabled)
        {
            panic!(
                "block {} first tx {} is not a coinbase",
                block.header.block_hash(),
                regular_hashes[0]
            );
        }

        let needs_index = !approves_parent
            || has_same_block_regular_spend(block, regular_hashes, &mut scratch.regular_tx_hashes);

        let mut a_idx = if needs_index {
            let spent_buf = core::mem::take(&mut scratch.spent_regular_outs);
            let created_buf = core::mem::take(&mut scratch.created_regular_outs);
            Some(OutpointIndex::new(
                block,
                regular_hashes,
                is_treasury_enabled,
                spent_buf,
                created_buf,
            ))
        } else {
            None
        };
        if !approves_parent {
            let a_idx_ref = a_idx.as_mut().expect("index built on disapproval");
            // The final state of outpoints is decided by the child when
            // connecting a block that disapproves its parent, including
            // any outpoint spent by the child's stake tree.
            a_idx_ref.add_stake_spends(block);
            let parent_regular_hashes = collect_tx_hashes(&parent.transactions);
            let p_idx = OutpointIndex::new(
                parent,
                &parent_regular_hashes,
                is_parent_treasury_enabled,
                Vec::new(),
                Vec::new(),
            );
            let mut p = BlockUtxoViewAsserter {
                view: self,
                sbss_violation,
                block: parent,
                regular_hashes: &parent_regular_hashes,
                stake_hashes: &[],
                stake_types: &[],
                outpoint_idx: Some(&p_idx),
                decided_by_idx: Some(&*a_idx_ref),
                is_treasury_enabled: is_parent_treasury_enabled,
                is_disconnect: true,
                want_data: &mut scratch.want_data,
            };
            p.assert_regular_inputs();
            p.assert_regular_outputs();
        }

        {
            let mut a = BlockUtxoViewAsserter {
                view: self,
                sbss_violation,
                block,
                regular_hashes,
                stake_hashes: tx_hashes.stake(),
                stake_types: tx_types.stake(),
                outpoint_idx: a_idx.as_ref(),
                decided_by_idx: None,
                is_treasury_enabled,
                is_disconnect: false,
                want_data: &mut scratch.want_data,
            };
            a.assert_regular_inputs();
            a.assert_stake_inputs();
            a.assert_regular_outputs();
            a.assert_stake_outputs();
        }

        if let Some(a_idx) = a_idx {
            scratch.spent_regular_outs = a_idx.spent_outs;
            scratch.created_regular_outs = a_idx.created_outs;
        }
    }

    /// Panic unless the view is consistent with the completed
    /// transition that disconnected `block` (dcrd
    /// `assertBlockDisconnected`, `utxoviewpoint.go:1117-1137`, since
    /// `1b65df19`, `2e85ebfb`, `5d19ba36`, `6853ba82`).
    ///
    /// Every spendable output created by `block` must be spent and
    /// modified, every input spent by `block` must be restored unspent
    /// and modified with its witness details (except historical SBSS
    /// violations and same-block regular spends), and outputs never
    /// represented as UTXOs must not have entries.  When `block`
    /// disapproved `parent`, `parent`'s regular tree is asserted as
    /// reconnected and takes precedence over `block` for any outpoint
    /// `parent` spends or creates.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn assert_block_disconnected(
        &mut self,
        params: &Params,
        block: &MsgBlock,
        parent: &MsgBlock,
        is_treasury_enabled: bool,
        is_parent_treasury_enabled: bool,
        scratch: &mut AssertScratch,
    ) {
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(block);
        let tx_types = crate::blockhashes::BlockTxTypes::compute(block);
        self.assert_block_disconnected_with(
            &sbss_violation_lookup(params),
            block,
            &tx_hashes,
            &tx_types,
            parent,
            is_treasury_enabled,
            is_parent_treasury_enabled,
            scratch,
        );
    }

    /// [`Self::assert_block_disconnected`] over the given lookup of the
    /// grandfathered same-block stake spends.
    #[allow(clippy::too_many_arguments)]
    fn assert_block_disconnected_with(
        &mut self,
        sbss_violation: &impl Fn(i64) -> Option<Hash>,
        block: &MsgBlock,
        tx_hashes: &crate::blockhashes::BlockTxHashes,
        tx_types: &crate::blockhashes::BlockTxTypes,
        parent: &MsgBlock,
        is_treasury_enabled: bool,
        is_parent_treasury_enabled: bool,
        scratch: &mut AssertScratch,
    ) {
        tx_hashes.assert_for(block);
        tx_types.assert_for(block);

        let spent_buf = core::mem::take(&mut scratch.spent_regular_outs);
        let created_buf = core::mem::take(&mut scratch.created_regular_outs);
        let a_idx = OutpointIndex::new(
            block,
            tx_hashes.regular(),
            is_treasury_enabled,
            spent_buf,
            created_buf,
        );

        let parent_idx = if !crate::validate::header_approves_parent(&block.header) {
            let parent_regular_hashes = collect_tx_hashes(&parent.transactions);
            let p_idx = OutpointIndex::new(
                parent,
                &parent_regular_hashes,
                is_parent_treasury_enabled,
                Vec::new(),
                Vec::new(),
            );
            let mut p = BlockUtxoViewAsserter {
                view: self,
                sbss_violation,
                block: parent,
                regular_hashes: &parent_regular_hashes,
                stake_hashes: &[],
                stake_types: &[],
                outpoint_idx: Some(&p_idx),
                decided_by_idx: None,
                is_treasury_enabled: is_parent_treasury_enabled,
                is_disconnect: false,
                want_data: &mut scratch.want_data,
            };
            p.assert_regular_inputs();
            p.assert_regular_outputs();
            Some(p_idx)
        } else {
            None
        };

        {
            let mut a = BlockUtxoViewAsserter {
                view: self,
                sbss_violation,
                block,
                regular_hashes: tx_hashes.regular(),
                stake_hashes: tx_hashes.stake(),
                stake_types: tx_types.stake(),
                outpoint_idx: Some(&a_idx),
                decided_by_idx: parent_idx.as_ref(),
                is_treasury_enabled,
                is_disconnect: true,
                want_data: &mut scratch.want_data,
            };
            a.assert_regular_inputs();
            a.assert_stake_inputs();
            a.assert_regular_outputs();
            a.assert_stake_outputs();
        }

        scratch.spent_regular_outs = a_idx.spent_outs;
        scratch.created_regular_outs = a_idx.created_outs;
    }

    /// Mark spent the output [`Self::add_sbss_violations`] adds, once
    /// the block that holds it has been disconnected, so the disconnect
    /// does not leave it in the set (dcrd `removeSBSSViolations`,
    /// `utxoviewpoint.go:978-1008`): the disconnect of the stake tree
    /// restores it as an input of the stake transaction that spent it.
    ///
    /// # Panics
    ///
    /// When the output is missing from the view, with dcrd's text.
    fn remove_sbss_violations_with(
        &mut self,
        sbss_violation: &impl Fn(i64) -> Option<Hash>,
        block: &MsgBlock,
        regular_tx_hashes: &[Hash],
    ) {
        // Nothing to do for blocks that do not have a violation.
        let height = i64::from(block.header.height);
        let Some(violation_hash) = sbss_violation(height) else {
            return;
        };
        if !regular_tx_hashes.contains(&violation_hash) {
            return;
        }
        let out = OutPoint {
            hash: violation_hash,
            index: 0,
            tree: 0,
        };
        let Some(entry) = self.entries.get_mut(&key(&out)) else {
            panic!(
                "SBS spend violation output {out} for block {} (height {height}) is missing \
                 from the view after disconnecting it",
                block.header.block_hash()
            );
        };
        entry.spend();
    }

    /// Update the view to represent connecting the passed block,
    /// undoing the parent's regular transactions first when the block
    /// disapproves it, and adding the output a grandfathered same-block
    /// stake spend needs before the inputs are fetched (dcrd
    /// `connectBlock`).
    ///
    /// The parent's spend journal is only needed to undo a disapproved
    /// parent, so it is supplied lazily and decoded solely on that
    /// path — matching dcrd, which fetches it inside `connectBlock`
    /// only when the block disapproves its parent rather than eagerly
    /// at every caller.  The parent is undone with its own treasury
    /// flag, `is_parent_treasury_enabled`, which differs from the
    /// block's own at the treasury agenda activation boundary, and
    /// `parent_stxos` is handed that flag to decode the journal with,
    /// as dcrd's `disconnectDisapprovedBlock` decodes it with the one
    /// flag it is given (`utxoviewpoint.go:941-949`).
    #[allow(clippy::too_many_arguments)]
    pub fn connect_block(
        &mut self,
        params: &Params,
        block: &MsgBlock,
        parent: &MsgBlock,
        parent_stxos: impl FnOnce(bool) -> Result<Vec<SpentTxOut>, RuleError>,
        resolver: &impl UtxoResolver,
        stxos: Option<&mut Vec<SpentTxOut>>,
        is_treasury_enabled: bool,
        is_parent_treasury_enabled: bool,
    ) -> Result<(), RuleError> {
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(block);
        self.connect_block_with_hashes(
            params,
            block,
            &tx_hashes,
            None,
            None,
            parent,
            parent_stxos,
            resolver,
            stxos,
            is_treasury_enabled,
            is_parent_treasury_enabled,
        )
    }

    /// [`Self::connect_block`] given the hashes of the block's
    /// transactions (dcrd `connectBlock` reading them from its
    /// `dcrutil.Block`), which must have been computed from this very
    /// block, and the classification of its transactions when the caller
    /// holds it, which must be this very block's: the attach loop hands
    /// in its block's `BlockTxTypes`, which the connect of each
    /// transaction reads for the outputs it adds, where dcrd's
    /// `AddTxOuts` classifies each transaction itself.  Without it each
    /// transaction is classified as it is connected.
    ///
    /// With `journal_starts` and `stxos`, where each transaction's entries
    /// begin in the spend journal is recorded as the trees connect, for
    /// the filter the attach loop builds from the journal
    /// (`crate::journalscripts`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn connect_block_with_hashes(
        &mut self,
        params: &Params,
        block: &MsgBlock,
        tx_hashes: &crate::blockhashes::BlockTxHashes,
        tx_types: Option<&crate::blockhashes::BlockTxTypes>,
        journal_starts: Option<&mut crate::journalscripts::BlockJournalStarts>,
        parent: &MsgBlock,
        parent_stxos: impl FnOnce(bool) -> Result<Vec<SpentTxOut>, RuleError>,
        resolver: &impl UtxoResolver,
        stxos: Option<&mut Vec<SpentTxOut>>,
        is_treasury_enabled: bool,
        is_parent_treasury_enabled: bool,
    ) -> Result<(), RuleError> {
        self.connect_block_with_lookup_typed(
            &sbss_violation_lookup(params),
            block,
            tx_hashes,
            tx_types,
            journal_starts,
            parent,
            parent_stxos,
            resolver,
            stxos,
            is_treasury_enabled,
            is_parent_treasury_enabled,
        )
    }

    /// [`Self::connect_block_with_hashes`] over the given lookup of
    /// the grandfathered same-block stake spends, classifying each
    /// transaction as it is connected: the tests' way in.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn connect_block_with_lookup(
        &mut self,
        sbss_violation: &impl Fn(i64) -> Option<Hash>,
        block: &MsgBlock,
        tx_hashes: &crate::blockhashes::BlockTxHashes,
        parent: &MsgBlock,
        parent_stxos: impl FnOnce(bool) -> Result<Vec<SpentTxOut>, RuleError>,
        resolver: &impl UtxoResolver,
        stxos: Option<&mut Vec<SpentTxOut>>,
        is_treasury_enabled: bool,
        is_parent_treasury_enabled: bool,
    ) -> Result<(), RuleError> {
        self.connect_block_with_lookup_typed(
            sbss_violation,
            block,
            tx_hashes,
            None,
            None,
            parent,
            parent_stxos,
            resolver,
            stxos,
            is_treasury_enabled,
            is_parent_treasury_enabled,
        )
    }

    /// [`Self::connect_block_with_hashes`] over the given lookup of
    /// the grandfathered same-block stake spends.
    #[allow(clippy::too_many_arguments)]
    fn connect_block_with_lookup_typed(
        &mut self,
        sbss_violation: &impl Fn(i64) -> Option<Hash>,
        block: &MsgBlock,
        tx_hashes: &crate::blockhashes::BlockTxHashes,
        tx_types: Option<&crate::blockhashes::BlockTxTypes>,
        journal_starts: Option<&mut crate::journalscripts::BlockJournalStarts>,
        parent: &MsgBlock,
        parent_stxos: impl FnOnce(bool) -> Result<Vec<SpentTxOut>, RuleError>,
        resolver: &impl UtxoResolver,
        mut stxos: Option<&mut Vec<SpentTxOut>>,
        is_treasury_enabled: bool,
        is_parent_treasury_enabled: bool,
    ) -> Result<(), RuleError> {
        tx_hashes.assert_for(block);
        if let Some(tx_types) = tx_types {
            tx_types.assert_for(block);
        }
        if !crate::validate::header_approves_parent(&block.header) {
            let parent_stxos = parent_stxos(is_parent_treasury_enabled)?;
            self.disconnect_disapproved_block(
                parent,
                &parent_stxos,
                resolver,
                is_parent_treasury_enabled,
            )?;
        }
        self.add_sbss_violations_with(
            sbss_violation,
            block,
            tx_hashes.regular(),
            is_treasury_enabled,
        );
        self.fetch_input_utxos(block, tx_hashes.regular(), resolver, is_treasury_enabled);
        let (stake_starts, regular_starts) = match journal_starts {
            Some(starts) => (Some(&mut starts.stake), Some(&mut starts.regular)),
            None => (None, None),
        };
        self.connect_stake_transactions_typed(
            block,
            tx_hashes.stake(),
            tx_types.map(crate::blockhashes::BlockTxTypes::stake),
            stxos.as_deref_mut(),
            stake_starts,
            is_treasury_enabled,
        );
        self.connect_regular_transactions_typed(
            block,
            tx_hashes.regular(),
            tx_types.map(crate::blockhashes::BlockTxTypes::regular),
            stxos,
            regular_starts,
            is_treasury_enabled,
        );
        self.set_best_hash(block.header.block_hash());
        Ok(())
    }

    /// Update the view to represent disconnecting the passed block,
    /// marking spent again the output a grandfathered same-block stake
    /// spend restored, and reconnecting the parent's regular
    /// transactions when the block disapproved them (dcrd
    /// `disconnectBlock`).  The parent's are redone with its own
    /// treasury flag, `is_parent_treasury_enabled`, which differs from
    /// the block's own at the treasury agenda activation boundary
    /// (`utxoviewpoint.go:1058-1069`).
    #[allow(clippy::too_many_arguments)]
    pub fn disconnect_block(
        &mut self,
        params: &Params,
        block: &MsgBlock,
        parent: &MsgBlock,
        stxos: &[SpentTxOut],
        resolver: &impl UtxoResolver,
        is_treasury_enabled: bool,
        is_parent_treasury_enabled: bool,
    ) -> Result<(), RuleError> {
        self.disconnect_block_with_lookup(
            &sbss_violation_lookup(params),
            block,
            parent,
            stxos,
            resolver,
            is_treasury_enabled,
            is_parent_treasury_enabled,
        )
    }

    /// [`Self::disconnect_block`] over the given lookup of the
    /// grandfathered same-block stake spends.
    #[allow(clippy::too_many_arguments)]
    fn disconnect_block_with_lookup(
        &mut self,
        sbss_violation: &impl Fn(i64) -> Option<Hash>,
        block: &MsgBlock,
        parent: &MsgBlock,
        stxos: &[SpentTxOut],
        resolver: &impl UtxoResolver,
        is_treasury_enabled: bool,
        is_parent_treasury_enabled: bool,
    ) -> Result<(), RuleError> {
        assert_eq!(
            stxos.len(),
            count_spent_outputs(block),
            "provided stxos do not match the outputs the block spends"
        );
        let regular_tx_hashes = collect_tx_hashes(&block.transactions);
        let stake_tx_hashes = collect_tx_hashes(&block.stransactions);
        self.fetch_input_utxos(block, &regular_tx_hashes, resolver, is_treasury_enabled);
        self.disconnect_transactions(block, &regular_tx_hashes, stxos, false, is_treasury_enabled)?;
        self.disconnect_transactions(block, &stake_tx_hashes, stxos, true, is_treasury_enabled)?;
        self.remove_sbss_violations_with(sbss_violation, block, &regular_tx_hashes);
        if !crate::validate::header_approves_parent(&block.header) {
            let parent_regular_tx_hashes = collect_tx_hashes(&parent.transactions);
            self.fetch_regular_input_utxos(parent, &parent_regular_tx_hashes, resolver);
            self.connect_regular_transactions(
                parent,
                &parent_regular_tx_hashes,
                None,
                is_parent_treasury_enabled,
            );
        }
        self.set_best_hash(block.header.prev_block);
        Ok(())
    }
}

/// The number of inputs of the block's transactions in both trees: at
/// least as many as [`UtxoView::fetch_input_utxos`] queues, since each
/// input queues at most one outpoint, so the queue is given room for
/// this many once rather than grown as the inputs are queued.  A block's
/// queue used to grow from four outpoints by doubling, with a
/// reallocation at each step, which copies what the queue held unless
/// the allocator can extend it where it is.
fn block_input_count(block: &MsgBlock) -> usize {
    block
        .transactions
        .iter()
        .chain(&block.stransactions)
        .map(|tx| tx.tx_in.len())
        .sum()
}

/// The lookup of the grandfathered same-block stake spends on the
/// given network, by height.
fn sbss_violation_lookup(params: &Params) -> impl Fn(i64) -> Option<Hash> + '_ {
    |height| crate::validate::sbss_violation_hash(params, height).copied()
}

/// Sorted index of outpoints spent and created by a block's regular
/// tree, and optionally those spent by its stake tree when connecting
/// a block that disapproves its parent (dcrd `outpointIndex`,
/// `utxoviewpoint.go:239-346`, since `64ae2d17`).
/// Return whether any non-coinbase regular transaction in `block`
/// spends an output whose transaction hash belongs to `block`'s regular
/// tree.  When `false` (the overwhelming majority of blocks), no
/// same-block regular spend exists and [`OutpointIndex`] need not be
/// built or sorted for [`UtxoView::assert_block_connected`].
fn has_same_block_regular_spend(
    block: &MsgBlock,
    regular_tx_hashes: &[Hash],
    hash_set: &mut TxHashSet,
) -> bool {
    if block.transactions.len() <= 1 {
        return false;
    }
    if regular_tx_hashes.len() <= 16 {
        for tx in &block.transactions[1..] {
            for tx_in in &tx.tx_in {
                if tx_in.previous_out_point.tree == dcroxide_wire::TX_TREE_REGULAR
                    && regular_tx_hashes.contains(&tx_in.previous_out_point.hash)
                {
                    return true;
                }
            }
        }
        return false;
    }
    hash_set.clear();
    for h in regular_tx_hashes {
        hash_set.insert(h.0);
    }
    for tx in &block.transactions[1..] {
        for tx_in in &tx.tx_in {
            if tx_in.previous_out_point.tree == dcroxide_wire::TX_TREE_REGULAR
                && hash_set.contains(&tx_in.previous_out_point.hash.0)
            {
                return true;
            }
        }
    }
    false
}

struct OutpointIndex {
    spent_outs: Vec<(UtxoKey, u32)>,
    stake_spent_outs: Vec<UtxoKey>,
    created_outs: Vec<(UtxoKey, u32)>,
}

impl OutpointIndex {
    fn new(
        block: &MsgBlock,
        regular_tx_hashes: &[Hash],
        is_treasury_enabled: bool,
        mut spent_outs: Vec<(UtxoKey, u32)>,
        mut created_outs: Vec<(UtxoKey, u32)>,
    ) -> Self {
        spent_outs.clear();
        spent_outs.reserve(count_spent_regular_outputs(block));
        created_outs.clear();
        for (tx_idx, (tx, tx_hash)) in block.transactions.iter().zip(regular_tx_hashes).enumerate()
        {
            let is_coin_base = tx_idx == 0;
            if is_coin_base && !dcroxide_standalone::is_coin_base_tx(tx, is_treasury_enabled) {
                panic!(
                    "block {} first tx {} is not a coinbase",
                    block.header.block_hash(),
                    regular_tx_hashes[0]
                );
            }
            for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
                if is_coin_base && tx_in_idx == 0 {
                    continue;
                }
                spent_outs.push((key(&tx_in.previous_out_point), tx_idx as u32));
            }
            for (tx_out_idx, tx_out) in tx.tx_out.iter().enumerate() {
                if dcroxide_txscript::is_unspendable(tx_out.value, &tx_out.pk_script) {
                    continue;
                }
                let outpoint = OutPoint {
                    hash: *tx_hash,
                    index: tx_out_idx as u32,
                    tree: dcroxide_wire::TX_TREE_REGULAR,
                };
                created_outs.push((key(&outpoint), tx_idx as u32));
            }
        }
        spent_outs.sort_unstable();
        created_outs.sort_unstable();
        OutpointIndex {
            spent_outs,
            stake_spent_outs: Vec::new(),
            created_outs,
        }
    }

    fn add_stake_spends(&mut self, block: &MsgBlock) {
        self.stake_spent_outs.clear();
        for tx in &block.stransactions {
            for tx_in in &tx.tx_in {
                let prev_out = &tx_in.previous_out_point;
                if crate::validate::is_null_outpoint(prev_out) {
                    continue;
                }
                self.stake_spent_outs.push(key(prev_out));
            }
        }
        self.stake_spent_outs.sort_unstable();
        self.stake_spent_outs.dedup();
    }

    fn spender(&self, outpoint: &UtxoKey) -> Option<u32> {
        let end = self
            .spent_outs
            .partition_point(|(spent, _)| spent <= outpoint);
        let (spent, spender) = self.spent_outs.get(end.checked_sub(1)?)?;
        (spent == outpoint).then_some(*spender)
    }

    fn creator(&self, outpoint: &UtxoKey) -> Option<u32> {
        let end = self
            .created_outs
            .partition_point(|(created, _)| created <= outpoint);
        let (created, creator) = self.created_outs.get(end.checked_sub(1)?)?;
        (created == outpoint).then_some(*creator)
    }

    fn modifies(&self, outpoint: &UtxoKey) -> bool {
        self.spender(outpoint).is_some()
            || self.stake_spent_outs.binary_search(outpoint).is_ok()
            || self.creator(outpoint).is_some()
    }
}

/// Stateful asserter verifying a [`UtxoView`] against a block connect
/// or disconnect transition (dcrd `blockUtxoViewAsserter`,
/// `utxoviewpoint.go:351-981`, since `64ae2d17`..`6853ba82`).
struct BlockUtxoViewAsserter<'a, F: Fn(i64) -> Option<Hash>> {
    view: &'a mut UtxoView,
    sbss_violation: &'a F,
    block: &'a MsgBlock,
    regular_hashes: &'a [Hash],
    stake_hashes: &'a [Hash],
    stake_types: &'a [TxType],
    outpoint_idx: Option<&'a OutpointIndex>,
    decided_by_idx: Option<&'a OutpointIndex>,
    is_treasury_enabled: bool,
    is_disconnect: bool,
    want_data: &'a mut Vec<u8>,
}

impl<F: Fn(i64) -> Option<Hash>> BlockUtxoViewAsserter<'_, F> {
    fn assert_tree_inputs(&mut self, stake_tree: bool) {
        let block = self.block;
        let height = i64::from(block.header.height);
        let block_hash = || block.header.block_hash();
        let (tree_name, transactions, hashes) = if stake_tree {
            ("stake", block.stransactions.as_slice(), self.stake_hashes)
        } else {
            (
                "regular",
                block.transactions.as_slice(),
                self.regular_hashes,
            )
        };

        for (tx_idx, (tx, tx_hash)) in transactions.iter().zip(hashes).enumerate() {
            let tx_type = if stake_tree {
                self.stake_types[tx_idx]
            } else {
                TxType::Regular
            };
            let is_coin_base = !stake_tree && tx_idx == 0;
            for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
                let prev_out = &tx_in.previous_out_point;
                let want_null_out = tx_in_idx == 0
                    && (is_coin_base
                        || matches!(
                            tx_type,
                            TxType::SSGen | TxType::TreasuryBase | TxType::TSpend
                        ));
                let got_null = crate::validate::is_null_outpoint(prev_out);
                if got_null != want_null_out {
                    let spends = if got_null {
                        alloc::string::String::from("null outpoint")
                    } else {
                        alloc::format!("non-null outpoint {prev_out} (tree {})", prev_out.tree)
                    };
                    panic!(
                        "block {} {tree_name} tree idx {tx_idx}: tx {tx_hash}:{tx_in_idx} spends \
                         {spends}",
                        block_hash()
                    );
                }
                if want_null_out {
                    continue;
                }

                let is_historical_sbss = stake_tree
                    && prev_out.index == 0
                    && prev_out.tree == dcroxide_wire::TX_TREE_REGULAR
                    && (self.sbss_violation)(height) == Some(prev_out.hash);
                if !is_historical_sbss {
                    self.view
                        .expect_utxo_set_delta(self.is_disconnect, tx_in.value_in);
                }

                let prev_key = key(prev_out);
                if self.is_disconnect
                    && self
                        .decided_by_idx
                        .is_some_and(|idx| idx.modifies(&prev_key))
                {
                    continue;
                }

                let input = || {
                    alloc::format!(
                        "block {} {tree_name} tree idx {tx_idx}: tx {tx_hash}:{tx_in_idx} \
                         spending input {prev_out} (tree {})",
                        block_hash(),
                        prev_out.tree
                    )
                };

                if !stake_tree
                    && prev_out.tree == dcroxide_wire::TX_TREE_REGULAR
                    && let Some(creator_idx) =
                        self.outpoint_idx.and_then(|idx| idx.creator(&prev_key))
                {
                    if creator_idx >= tx_idx as u32 {
                        panic!(
                            "{}: input spends output created by tx idx {creator_idx} that is not \
                             earlier in the regular tree",
                            input()
                        );
                    }
                    if self.is_disconnect {
                        continue;
                    }
                }
                if self.is_disconnect && is_historical_sbss {
                    continue;
                }

                let Some(ve) = self.view.entries.get_mut(&prev_key) else {
                    panic!("{}: input is missing from utxo view", input());
                };
                let entry = &ve.entry;
                let want_spent = !self.is_disconnect;
                if entry.is_spent() != want_spent && !is_historical_sbss {
                    panic!(
                        "{}: spent state mismatch (entry {}, want {want_spent})",
                        input(),
                        entry.is_spent()
                    );
                }

                let is_modified = entry.is_modified();
                let entry_amount = entry.amount();
                let entry_height = entry.block_height();
                let entry_index = entry.block_index();

                if let Some(ca) = &mut self.view.commit_assertions
                    && !ve.asserted
                {
                    ve.asserted = true;
                    ca.expected_modified_count = ca.expected_modified_count.saturating_add(1);
                }
                if !is_modified {
                    panic!("{}: utxo is not marked modified", input());
                }
                if entry_amount != tx_in.value_in {
                    panic!(
                        "{}: utxo amount mismatch (entry {entry_amount}, input witness {})",
                        input(),
                        tx_in.value_in
                    );
                }
                if entry_height != i64::from(tx_in.block_height) {
                    panic!(
                        "{}: utxo block height mismatch (entry {entry_height}, input witness {})",
                        input(),
                        tx_in.block_height
                    );
                }
                if entry_index != tx_in.block_index {
                    panic!(
                        "{}: utxo block index mismatch (entry {entry_index}, input witness {})",
                        input(),
                        tx_in.block_index
                    );
                }
                if stake_tree && i64::from(tx_in.block_height) == height && !is_historical_sbss {
                    panic!("{}: stake tx spends output from same block", input());
                }
            }
        }
    }

    fn assert_regular_inputs(&mut self) {
        self.assert_tree_inputs(false);
    }

    fn assert_stake_inputs(&mut self) {
        self.assert_tree_inputs(true);
    }

    fn assert_tree_outputs(&mut self, stake_tree: bool) {
        let block = self.block;
        let height = i64::from(block.header.height);
        let block_hash = || block.header.block_hash();
        let (tx_tree, tree_name, transactions, hashes) = if stake_tree {
            (
                dcroxide_wire::TX_TREE_STAKE,
                "stake",
                block.stransactions.as_slice(),
                self.stake_hashes,
            )
        } else {
            (
                dcroxide_wire::TX_TREE_REGULAR,
                "regular",
                block.transactions.as_slice(),
                self.regular_hashes,
            )
        };

        for (tx_idx, (tx, tx_hash)) in transactions.iter().zip(hashes).enumerate() {
            let tx_type = if stake_tree {
                self.stake_types[tx_idx]
            } else {
                TxType::Regular
            };

            // Treasurybase transactions create no UTXOs, so their
            // outputs must not have entries (`c1f44ac6`).
            if stake_tree && self.is_treasury_enabled && tx_idx == 0 {
                for tx_out_idx in 0..tx.tx_out.len() as u32 {
                    let outpoint = OutPoint {
                        hash: *tx_hash,
                        index: tx_out_idx,
                        tree: tx_tree,
                    };
                    if self.view.entries.contains_key(&key(&outpoint)) {
                        panic!(
                            "block {} {tree_name} tree idx {tx_idx}: output {outpoint}: \
                             unexpected treasurybase output exists in utxo view",
                            block_hash()
                        );
                    }
                }
                continue;
            }

            let is_coin_base = !stake_tree && tx_idx == 0;
            let has_expiry = tx.expiry != dcroxide_wire::NO_EXPIRY_VALUE;
            let want_packed_flags = encode_utxo_flags(is_coin_base, has_expiry, tx_type);

            for (tx_out_idx, tx_out) in tx.tx_out.iter().enumerate() {
                let tx_out_idx = tx_out_idx as u32;
                let outpoint = OutPoint {
                    hash: *tx_hash,
                    index: tx_out_idx,
                    tree: tx_tree,
                };
                let out_key = key(&outpoint);
                let output = || {
                    alloc::format!(
                        "block {} {tree_name} tree idx {tx_idx}: output {outpoint}",
                        block_hash()
                    )
                };

                // Treasury adds and provably unspendable outputs are
                // never represented as UTXOs, so they must not have
                // entries (`c1f44ac6`).
                let is_tadd_out = is_treasury_add_output(tx_type, tx_out_idx);
                if is_tadd_out || dcroxide_txscript::is_unspendable(tx_out.value, &tx_out.pk_script)
                {
                    if self.view.entries.contains_key(&out_key) {
                        let output_name = if is_tadd_out {
                            "treasury add"
                        } else {
                            "unspendable"
                        };
                        panic!("{}: {output_name} output exists in utxo view", output());
                    }
                    continue;
                }

                self.view
                    .expect_utxo_set_delta(!self.is_disconnect, tx_out.value);

                if self.is_disconnect
                    && self
                        .decided_by_idx
                        .is_some_and(|idx| idx.modifies(&out_key))
                {
                    continue;
                }

                let Some(ve) = self.view.entries.get_mut(&out_key) else {
                    panic!("{}: output is missing from utxo view", output());
                };
                let entry = &ve.entry;

                let spent = !stake_tree
                    && self
                        .outpoint_idx
                        .and_then(|idx| idx.spender(&out_key))
                        .is_some_and(|spender| spender > tx_idx as u32);
                let want_spent = self.is_disconnect || spent;
                if entry.is_spent() != want_spent {
                    panic!(
                        "{}: spent state mismatch (entry {}, want {want_spent})",
                        output(),
                        entry.is_spent()
                    );
                }

                let is_modified = entry.is_modified();
                if !is_modified {
                    panic!("{}: utxo is not marked modified", output());
                }
                if entry.amount() != tx_out.value {
                    panic!(
                        "{}: amount mismatch (entry {}, tx output {})",
                        output(),
                        entry.amount(),
                        tx_out.value
                    );
                }
                if entry.script_version() != tx_out.version {
                    panic!(
                        "{}: script version mismatch (entry {}, tx output {})",
                        output(),
                        entry.script_version(),
                        tx_out.version
                    );
                }
                if entry.pk_script() != tx_out.pk_script.as_slice() {
                    panic!(
                        "{}: public key script mismatch (entry {}, tx output {})",
                        output(),
                        crate::validate::hex_string(entry.pk_script()),
                        crate::validate::hex_string(&tx_out.pk_script)
                    );
                }
                if entry.block_height() != height {
                    panic!(
                        "{}: block height mismatch (entry {}, block {height})",
                        output(),
                        entry.block_height()
                    );
                }
                if entry.block_index() != tx_idx as u32 {
                    panic!(
                        "{}: block index mismatch (entry {}, tx idx {tx_idx})",
                        output(),
                        entry.block_index()
                    );
                }
                if entry.packed_flags != want_packed_flags {
                    panic!(
                        "{}: packed flags mismatch (entry {:x}, want {want_packed_flags:x})",
                        output(),
                        entry.packed_flags
                    );
                }

                let want_min_outs = is_ticket_submission_output(tx_type as u8, tx_out_idx);
                let min_outs = entry.ticket_minimal_outputs_data();
                if min_outs.is_some() != want_min_outs {
                    panic!(
                        "{}: ticket minimal outputs presence mismatch (entry present {}, want \
                         {want_min_outs})",
                        output(),
                        min_outs.is_some()
                    );
                }
                if let Some(min_outs) = min_outs.filter(|_| want_min_outs) {
                    self.want_data.clear();
                    self.want_data
                        .resize(crate::chainio::serialize_size_for_minimal_outputs(tx), 0);
                    let written = crate::chainio::put_tx_to_minimal_outputs(self.want_data, tx);
                    if written != self.want_data.len() {
                        panic!(
                            "{}: ticket minimal outputs serialization size mismatch (written \
                             {written}, expected {})",
                            output(),
                            self.want_data.len()
                        );
                    }
                    if min_outs != self.want_data.as_slice() {
                        panic!(
                            "{}: ticket minimal outputs data mismatch (entry size {}, expected \
                             size {})",
                            output(),
                            min_outs.len(),
                            self.want_data.len()
                        );
                    }
                }

                // Mark expected modified after the entry checks pass
                // (we already checked `is_modified` above so panics stay
                // identical to dcrd).
                if let Some(ca) = &mut self.view.commit_assertions
                    && !ve.asserted
                {
                    ve.asserted = true;
                    ca.expected_modified_count = ca.expected_modified_count.saturating_add(1);
                }
            }
        }
    }

    fn assert_regular_outputs(&mut self) {
        self.assert_tree_outputs(false);
    }

    fn assert_stake_outputs(&mut self) {
        self.assert_tree_outputs(true);
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "test arithmetic over small fixed values"
)]
mod tests {
    use super::*;

    use core::cell::RefCell;
    use dcroxide_testutil::SplitMix64;
    use dcroxide_wire::{BlockHeader, TxIn, TxOut};

    /// A block with the given stake tree and an empty regular tree.
    fn stake_block(stransactions: Vec<MsgTx>) -> MsgBlock {
        let (header, _) = BlockHeader::from_bytes(&[0u8; 180]).expect("zero header");
        MsgBlock {
            header,
            transactions: Vec::new(),
            stransactions,
        }
    }

    /// The null outpoint a treasurybase spends.
    fn null_outpoint() -> OutPoint {
        OutPoint {
            hash: Hash::ZERO,
            index: u32::MAX,
            tree: 0,
        }
    }

    /// A treasurybase whose first output carries the given script
    /// version.  Version 0 is a real treasurybase; any other version
    /// still passes the minimal standalone check, which ignores script
    /// versions, but fails dcrd's strict `stake.IsTreasuryBase`.
    fn treasury_base(first_output_version: u16) -> MsgTx {
        let mut op_return = alloc::vec![0x6a, 0x0c]; // OP_RETURN OP_DATA_12
        op_return.extend_from_slice(&[0u8; 12]);
        MsgTx {
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: alloc::vec![TxIn {
                previous_out_point: null_outpoint(),
                sequence: u32::MAX,
                value_in: 1_000,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: Vec::new(),
            }],
            tx_out: alloc::vec![
                TxOut {
                    value: 1_000,
                    version: first_output_version,
                    pk_script: alloc::vec![0xc1], // OP_TADD
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: op_return,
                },
            ],
            ..MsgTx::default()
        }
    }

    #[test]
    fn malformed_treasury_base_fixture_splits_the_two_checks() {
        let good = treasury_base(0);
        assert!(dcroxide_standalone::is_treasury_base(&good));
        assert!(dcroxide_stake::is_treasury_base(&good));
        let bad = treasury_base(1);
        assert!(dcroxide_standalone::is_treasury_base(&bad));
        assert!(!dcroxide_stake::is_treasury_base(&bad));
        assert!(!dcroxide_stake::is_ssgen(&bad) && !dcroxide_stake::is_tspend(&bad));
        assert!(!dcroxide_stake::is_tadd(&bad));
    }

    /// dcrd `dbPutTreasuryBalance` records a treasurybase value only for
    /// what the strict `stake.IsTreasuryBase` accepts (treasury.go:424),
    /// so a stake transaction that merely passes the minimal check adds
    /// nothing to the block's treasury state.
    #[test]
    fn treasury_state_uses_the_strict_treasury_base_check() {
        use crate::treasurydb::{TreasuryValue, TreasuryValueType, treasury_state_for_block};

        let good = treasury_state_for_block(&stake_block(alloc::vec![treasury_base(0)]), 0);
        assert_eq!(
            good.values,
            alloc::vec![TreasuryValue {
                typ: TreasuryValueType::TBase,
                amount: 1_000,
            }]
        );
        let bad = treasury_state_for_block(&stake_block(alloc::vec![treasury_base(1)]), 0);
        assert!(bad.values.is_empty(), "{:?}", bad.values);
    }

    /// dcrd `countSpentStakeOutputs` skips only what the strict
    /// `stake.IsTreasuryBase` accepts (chain.go:966), so a stake
    /// transaction that merely passes the minimal check has its input
    /// counted.
    #[test]
    fn count_spent_stake_outputs_uses_the_strict_treasury_base_check() {
        assert_eq!(
            count_spent_stake_outputs(&stake_block(alloc::vec![treasury_base(0)])),
            0
        );
        assert_eq!(
            count_spent_stake_outputs(&stake_block(alloc::vec![treasury_base(1)])),
            1
        );
    }

    /// dcrd `fetchInputUtxos` skips the stake-tree input set only for
    /// what the strict `stake.IsTreasuryBase` accepts
    /// (utxoviewpoint.go:1266), so the input of a transaction that
    /// merely passes the minimal check is requested from the backend.
    #[test]
    fn fetch_input_utxos_uses_the_strict_treasury_base_check() {
        for (version, want) in [(0u16, Vec::new()), (1, alloc::vec![null_outpoint()])] {
            let block = stake_block(alloc::vec![treasury_base(version)]);
            let requested = RefCell::new(Vec::new());
            let resolver = |op: &OutPoint| -> Option<UtxoEntry> {
                requested.borrow_mut().push(*op);
                None
            };
            let mut view = UtxoView::new();
            view.fetch_input_utxos(&block, &[], &resolver, true);
            assert_eq!(
                requested.into_inner(),
                want,
                "output 0 script version {version}"
            );
        }
    }

    /// A value in `0..n`.
    fn below(rng: &mut SplitMix64, n: usize) -> usize {
        rng.below(n as u64) as usize
    }

    fn random_hash(rng: &mut SplitMix64) -> [u8; 32] {
        let mut hash = [0u8; 32];
        rng.fill(&mut hash);
        hash
    }

    /// Indexes and trees on both sides of every signed and unsigned
    /// boundary of their types.
    const EDGE_INDEXES: [u32; 6] = [0, 1, 2, 0x7fff_ffff, 0x8000_0000, u32::MAX];
    const EDGE_TREES: [i8; 5] = [i8::MIN, -1, 0, 1, i8::MAX];

    /// Keys chosen to separate the tuple order from every near miss of
    /// it, then random ones.
    fn order_test_keys() -> Vec<OutPointKey> {
        let mut keys: Vec<OutPointKey> = Vec::new();
        // One byte set to each boundary value at each position of an
        // all-zero and an all-one hash.  A pair of these differs in one
        // or two bytes, so it tells a big-endian word from a
        // little-endian one, an unsigned byte from a signed one, and
        // the first word from the last.
        for base in [0x00u8, 0xff] {
            for position in 0..32 {
                for value in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                    let mut hash = [base; 32];
                    hash[position] = value;
                    keys.push((hash, 0, 0));
                }
            }
        }
        // Equal hashes, so the index and then the tree decide.
        for hash in [[0x00u8; 32], [0x5a; 32], [0xff; 32]] {
            for index in EDGE_INDEXES {
                for tree in EDGE_TREES {
                    keys.push((hash, index, tree));
                }
            }
        }
        // Random keys, half of them sharing a prefix of random length
        // with the key before, so later words and the tie-breakers
        // decide as often as the first word does.
        let mut rng = SplitMix64::from_entropy("utxo map key order");
        for _ in 0..600 {
            let mut hash = random_hash(&mut rng);
            if below(&mut rng, 2) == 0 {
                let previous = keys.last().expect("keys above").0;
                let shared = below(&mut rng, 33);
                hash[..shared].copy_from_slice(&previous[..shared]);
            }
            let index = match below(&mut rng, 3) {
                0 => EDGE_INDEXES[below(&mut rng, EDGE_INDEXES.len())],
                1 => below(&mut rng, 4) as u32,
                _ => rng.next_u64() as u32,
            };
            let tree = match below(&mut rng, 3) {
                0 => EDGE_TREES[below(&mut rng, EDGE_TREES.len())],
                1 => below(&mut rng, 2) as i8,
                _ => rng.next_u64() as i8,
            };
            keys.push((hash, index, tree));
        }
        keys
    }

    /// The UTXO maps are walked in key order, by the commit of a view
    /// into the cache and by a flush of the cache, so the key they are
    /// held under must order exactly as the outpoint tuple does.
    #[test]
    fn the_map_key_orders_exactly_as_the_outpoint_tuple() {
        let keys = order_test_keys();
        let mut decided_by = [0usize; 3];
        for a in &keys {
            for b in &keys {
                let want = a.cmp(b);
                let (ka, kb) = (UtxoKey(*a), UtxoKey(*b));
                assert_eq!(ka.cmp(&kb), want, "{a:?} against {b:?}");
                assert_eq!(ka.partial_cmp(&kb), Some(want), "{a:?} against {b:?}");
                assert_eq!(ka == kb, a == b, "{a:?} against {b:?}");
                if a.0 != b.0 {
                    decided_by[0] += 1;
                } else if a.1 != b.1 {
                    decided_by[1] += 1;
                } else if a.2 != b.2 {
                    decided_by[2] += 1;
                }
            }
        }
        // Each part of the key decided some of the pairs.
        assert!(
            decided_by.iter().all(|&pairs| pairs >= 500),
            "{decided_by:?}"
        );

        // And so the maps iterate alike.
        let by_tuple: BTreeMap<OutPointKey, usize> =
            keys.iter().enumerate().map(|(i, k)| (*k, i)).collect();
        let by_key: BTreeMap<UtxoKey, usize> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| (UtxoKey(*k), i))
            .collect();
        assert!(by_tuple.len() > 900, "{} distinct keys", by_tuple.len());
        assert!(
            by_tuple
                .iter()
                .map(|(k, v)| (*k, *v))
                .eq(by_key.iter().map(|(k, v)| (k.0, *v))),
            "the two maps iterate in different orders"
        );
    }

    /// The commit as it was before it stopped searching the view: copy
    /// the keys, then look each entry up again and remove it.
    fn commit_by_search(view: &mut UtxoView) -> Vec<(OutPointKey, UtxoEntry)> {
        let mut updates = Vec::new();
        let mut keys: Vec<UtxoKey> = view.entries.keys().copied().collect();
        keys.sort_unstable();
        for key in keys {
            let entry = &view.entries[&key];
            if !entry.is_modified() {
                continue;
            }
            if entry.is_spent_by_zero_conf() {
                assert!(
                    entry.is_spent(),
                    "zero confirmation spend not also marked spent"
                );
                view.entries.remove(&key);
                continue;
            }
            let entry = view.entries.remove(&key).expect("present").entry;
            updates.push((key.0, entry));
        }
        updates
    }

    /// Every state a view entry reaches a commit in.
    const COMMIT_STATES: [u8; 9] = [
        // Loaded and left alone, as it was or as a spent tombstone.
        0,
        UTXO_STATE_SPENT,
        UTXO_STATE_SPENT | UTXO_STATE_SPENT_BY_ZERO_CONF,
        // Created or restored.
        UTXO_STATE_MODIFIED,
        UTXO_STATE_MODIFIED | crate::utxoentry::UTXO_STATE_FRESH,
        // Spent.
        UTXO_STATE_MODIFIED | UTXO_STATE_SPENT,
        UTXO_STATE_MODIFIED | UTXO_STATE_SPENT | crate::utxoentry::UTXO_STATE_FRESH,
        // Created and spent within the block.
        UTXO_STATE_MODIFIED | UTXO_STATE_SPENT | UTXO_STATE_SPENT_BY_ZERO_CONF,
        UTXO_STATE_MODIFIED
            | UTXO_STATE_SPENT
            | UTXO_STATE_SPENT_BY_ZERO_CONF
            | crate::utxoentry::UTXO_STATE_FRESH,
    ];

    /// A view of `len` entries over random keys, each in the state
    /// `state_of` picks from [`COMMIT_STATES`] and each distinguishable
    /// from the others.
    fn commit_test_view(
        len: usize,
        rng: &mut SplitMix64,
        state_of: impl Fn(&mut SplitMix64) -> u8,
    ) -> UtxoView {
        let mut view = UtxoView::new();
        view.set_best_hash(Hash([0x77; 32]));
        while view.entries.len() < len {
            let n = view.entries.len();
            let mut hash = random_hash(rng);
            // A few outputs of one transaction, so keys differ in the
            // index and the tree alone too.
            if n > 0 && below(rng, 4) == 0 {
                hash = view.entries.keys().max().expect("an entry").0.0;
            }
            let outpoint = OutPoint {
                hash: Hash(hash),
                index: below(rng, 6) as u32,
                tree: below(rng, 2) as i8,
            };
            let mut entry = UtxoEntry::new(
                n as i64,
                alloc::vec![0x51; 1 + n % 40],
                n as u32,
                below(rng, 8) as u32,
                0,
                false,
                false,
                TxType::Regular,
                None,
            );
            entry.set_state_bits(state_of(rng));
            view.insert_entry(&outpoint, entry);
        }
        view
    }

    /// The commit hands the cache the same entries in the same order,
    /// and leaves the same entries in the view, as the commit that
    /// looked every key up again (dcrd `UtxoCache.Commit`,
    /// `utxocache.go:552-634`: unmodified entries are skipped and stay,
    /// zero-confirmation spends are deleted from the view, the rest are
    /// spent or added in the cache and deleted from the view).
    #[test]
    fn commit_drains_the_view_as_the_searching_commit_did() {
        let mut rng = SplitMix64::from_entropy("utxo view commit");
        let any = |rng: &mut SplitMix64| COMMIT_STATES[below(rng, COMMIT_STATES.len())];
        let modified = |rng: &mut SplitMix64| COMMIT_STATES[3 + below(rng, 4)];
        let unmodified = |rng: &mut SplitMix64| COMMIT_STATES[below(rng, 3)];
        let mut tally = [0usize; 3];
        for round in 0..60 {
            let len = [0, 1, 2, 3, 17, 150, 400][round % 7];
            let mut view = match round % 4 {
                // The shape of a connected block: everything modified.
                0 => commit_test_view(len, &mut rng, modified),
                1 => commit_test_view(len, &mut rng, unmodified),
                _ => commit_test_view(len, &mut rng, any),
            };
            let mut reference = view.clone();
            let before = view.entries.len();

            let got = view.commit(no_cache_entry);
            let want = commit_by_search(&mut reference);
            assert_eq!(got, want, "round {round}: the changes and their order");
            assert!(
                view.entries().eq(reference.entries()),
                "round {round}: what stays in the view"
            );
            assert_eq!(view.best_hash(), reference.best_hash(), "round {round}");
            assert!(
                got.windows(2).all(|pair| pair[0].0 < pair[1].0),
                "round {round}: the changes are in outpoint key order"
            );
            assert!(
                view.entries().all(|(_, entry)| !entry.is_modified()),
                "round {round}: only unmodified entries stay"
            );
            tally[0] += got.len();
            tally[1] += view.entries.len();
            tally[2] += before - got.len() - view.entries.len();

            // What stayed is still a working view: a second commit has
            // nothing to hand over and removes nothing.
            let stayed = view.clone();
            assert!(
                view.commit(no_cache_entry).is_empty(),
                "round {round}: a second commit"
            );
            assert!(view.entries().eq(stayed.entries()), "round {round}");
        }
        // Changes handed over, entries kept, zero-confirmation spends
        // dropped: the rounds exercised all three.
        assert!(tally.iter().all(|&entries| entries >= 300), "{tally:?}");
    }

    /// dcrd panics at the commit of a zero-confirmation spend that is
    /// not marked spent, with this text (`utxocache.go:594-601`, since
    /// `e60cedc5`); the commit still checks every such entry.
    #[test]
    fn commit_refuses_a_zero_conf_spend_that_is_not_spent() {
        let mut rng = SplitMix64(3);
        let mut view = commit_test_view(20, &mut rng, |_| UTXO_STATE_MODIFIED);
        let last = *view.entries.keys().max().expect("an entry");
        view.entries
            .get_mut(&last)
            .expect("the entry")
            .set_state_bits(UTXO_STATE_MODIFIED | UTXO_STATE_SPENT_BY_ZERO_CONF);
        let (hash, index, tree) = last.0;
        let outpoint = OutPoint {
            hash: Hash(hash),
            index,
            tree,
        };
        let want = alloc::format!(
            "output {outpoint} (tree {tree}) from view@{} is simultaneously marked spent by a \
             transaction later in the same block and not spent",
            Hash([0x77; 32])
        );
        assert_eq!(panic_text(|| drop(view.commit(no_cache_entry))), want);
    }

    /// The probe of an empty cache.
    fn no_cache_entry(_: &OutPointKey) -> bool {
        false
    }

    /// dcrd also panics at the commit of a zero-confirmation spend the
    /// cache holds an unspent entry for, with this text
    /// (`utxocache.go:602-606`, since `22fd2431`).  The commit asks the
    /// cache about zero-confirmation spends alone, and only once each
    /// is known to be spent.
    #[test]
    fn commit_refuses_a_zero_conf_spend_the_cache_holds_unspent() {
        let mut rng = SplitMix64(5);
        let zero_conf = UTXO_STATE_MODIFIED | UTXO_STATE_SPENT | UTXO_STATE_SPENT_BY_ZERO_CONF;
        let mut view = commit_test_view(20, &mut rng, |rng| COMMIT_STATES[below(rng, 7)]);
        let mut keys: Vec<UtxoKey> = view.entries.keys().copied().collect();
        keys.sort_unstable();
        let (first, last) = (keys[0], keys[keys.len() - 1]);
        for key in [first, last] {
            view.entries
                .get_mut(&key)
                .expect("the entry")
                .set_state_bits(zero_conf);
        }

        // A cache that holds neither: both leave the view, and the cache
        // was asked about those two alone.
        let asked = RefCell::new(Vec::new());
        let mut copy = view.clone();
        copy.commit(|key| {
            asked.borrow_mut().push(*key);
            false
        });
        assert_eq!(asked.into_inner(), [first.0, last.0]);
        assert!(copy.lookup_entry(&outpoint_of(first)).is_none());
        assert!(copy.lookup_entry(&outpoint_of(last)).is_none());

        // A cache holding the last unspent.
        let outpoint = outpoint_of(last);
        let want = alloc::format!(
            "output {outpoint} (tree {}) from view@{} is marked as only having ever existed in \
             the view, but has an unspent cache entry",
            outpoint.tree,
            Hash([0x77; 32])
        );
        assert_eq!(panic_text(|| drop(view.commit(|key| *key == last.0))), want);
    }

    /// The outpoint a view key names.
    fn outpoint_of(key: UtxoKey) -> OutPoint {
        let (hash, index, tree) = key.0;
        OutPoint {
            hash: Hash(hash),
            index,
            tree,
        }
    }

    /// The text of the panic `f` raises.
    fn panic_text(f: impl FnOnce()) -> String {
        let payload =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).expect_err("the call panics");
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .expect("a text payload")
    }

    /// dcrd `utxoEntryToSpentTxOut` encodes `encodeFlags(IsCoinBase(),
    /// HasExpiry(), TransactionType())` with `TransactionType` an
    /// unchecked cast of the raw bits 2-5, so type values 7-15 reach
    /// the journal unchanged and bits 6-7 are dropped.
    #[test]
    fn spent_tx_out_keeps_the_raw_transaction_type_bits() {
        let mut entry = UtxoEntry::new(
            1_000,
            alloc::vec![0x51],
            10,
            1,
            0,
            false,
            false,
            TxType::Regular,
            None,
        );
        for tx_type in 0u8..16 {
            for (coin_base, has_expiry) in [(false, false), (true, false), (false, true)] {
                let mut want = tx_type << 2;
                if coin_base {
                    want |= 1;
                }
                if has_expiry {
                    want |= 2;
                }
                entry.set_packed_flags_bits(want | 0xc0);
                let stxo = entry_to_spent_tx_out(&entry);
                assert_eq!(
                    stxo.packed_flags, want,
                    "type {tx_type}, coinbase {coin_base}, expiry {has_expiry}"
                );
                assert_eq!(stxo.transaction_type(), tx_type);
            }
        }
    }

    /// The fetch queue's size is every input of both trees, which no
    /// fetch can queue more outpoints than.
    #[test]
    fn the_fetch_queue_is_sized_by_every_input_of_the_block() {
        let spend = |byte: u8, inputs: u32| MsgTx {
            tx_in: (0..inputs)
                .map(|index| {
                    let outpoint = OutPoint {
                        hash: Hash([byte; 32]),
                        index,
                        tree: 0,
                    };
                    input_spending(outpoint, 1_000, 100, 1)
                })
                .collect(),
            tx_out: alloc::vec![op_true_out(1_000)],
            ..MsgTx::default()
        };
        let ticket_input = OutPoint {
            hash: Hash([0x44; 32]),
            index: 3,
            tree: 1,
        };
        let mut block = stake_block(alloc::vec![ticket_spending(ticket_input, 5_000, 100, 1)]);
        block.transactions = alloc::vec![spend(0x01, 1), spend(0x02, 3), spend(0x03, 2)];
        assert_eq!(block_input_count(&block), 7);
        let hashes = collect_tx_hashes(&block.transactions);
        let mut view = UtxoView::new();
        let mut needed = Vec::new();
        view.needed_regular_input_utxos(&block, &hashes, &mut needed);
        view.queue_stake_input_utxos(&block, &mut needed, false);
        // The first transaction is taken for the coinbase.
        assert_eq!(needed.len(), 6);
        assert!(needed.len() <= block_input_count(&block));
        assert_eq!(block_input_count(&stake_block(Vec::new())), 0);
    }

    /// A ticket's submission output spent in a block and restored from
    /// that block's spend journal, over a view that no longer holds it,
    /// comes back with the script and the minimal outputs it was
    /// created with.
    #[test]
    fn a_ticket_restored_from_the_journal_keeps_its_script_and_minimal_outputs() {
        let ticket_input = OutPoint {
            hash: Hash([0x44; 32]),
            index: 3,
            tree: 1,
        };
        let ticket = ticket_spending(ticket_input, 5_000, 100, 1);
        let submission = OutPoint {
            hash: ticket.tx_hash(),
            index: 0,
            tree: 1,
        };
        let mut created = UtxoView::new();
        created.add_tx_outs(&ticket, 100, 1, false);
        let entry = created
            .lookup_entry(&submission)
            .expect("submission")
            .clone();
        let min_outs = entry
            .ticket_minimal_outputs_data()
            .expect("minimal outputs");
        assert!(!min_outs.is_empty());
        assert!(entry.pk_script.is_inline(), "a stake-tagged script");

        // Spend it in the stake tree of a block, recording the journal.
        let spender = MsgTx {
            tx_in: alloc::vec![input_spending(submission, 5_000, 100, 1)],
            tx_out: alloc::vec![op_true_out(4_000)],
            ..MsgTx::default()
        };
        let mut block = stake_block(alloc::vec![spender.clone()]);
        block.transactions = alloc::vec![MsgTx {
            tx_out: alloc::vec![op_true_out(1)],
            ..MsgTx::default()
        }];
        let mut connected = UtxoView::new();
        connected.insert_entry(&submission, entry.clone());
        let mut stxos = Vec::new();
        connected.connect_stake_transaction(
            &spender,
            &spender.tx_hash(),
            120,
            1,
            Some(&mut stxos),
            false,
        );
        assert_eq!(stxos.len(), 1);

        // Disconnect it over a view without the output.
        let mut view = UtxoView::new();
        view.disconnect_transactions(&block, &[spender.tx_hash()], &stxos, true, false)
            .expect("disconnect");
        let restored = view.lookup_entry(&submission).expect("restored");
        assert!(!restored.is_spent());
        assert_eq!(restored.amount(), entry.amount());
        assert_eq!(restored.pk_script(), entry.pk_script());
        assert_eq!(restored.ticket_minimal_outputs_data(), Some(min_outs));
        assert_eq!(restored.block_height(), entry.block_height());
        assert_eq!(restored.block_index(), entry.block_index());
        assert_eq!(restored.script_version(), entry.script_version());
        assert_eq!(restored.packed_flags, entry.packed_flags);
    }

    /// Scripts too long to be held in place (one byte over the
    /// capacity, a compressed and an uncompressed pay-to-pubkey, and a
    /// long raw script) reach the spend journal, its serialized bytes
    /// and a disconnect's rebuild whole.
    #[test]
    fn scripts_on_the_heap_survive_the_journal_and_a_disconnect() {
        // The secp256k1 generator, a key the compressor accepts.
        let x = dcroxide_testutil::unhex(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        );
        let y = dcroxide_testutil::unhex(
            "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        );
        let scripts = [
            alloc::vec![0x51; crate::PkScript::INLINE_CAPACITY + 1],
            [&[0x21, 0x02][..], &x, &[0xac]].concat(),
            [&[0x41, 0x04][..], &x, &y, &[0xac]].concat(),
            alloc::vec![0x52; 300],
        ];
        let funding = MsgTx {
            tx_in: alloc::vec![input_spending(
                OutPoint {
                    hash: Hash([0x09; 32]),
                    index: 0,
                    tree: 0,
                },
                1_000,
                40,
                1,
            )],
            tx_out: scripts
                .iter()
                .map(|script| TxOut {
                    value: 1_000,
                    version: 0,
                    pk_script: script.clone(),
                })
                .collect(),
            ..MsgTx::default()
        };
        let mut created = UtxoView::new();
        created.add_tx_outs(&funding, 50, 1, false);
        let outpoints: Vec<OutPoint> = (0..scripts.len())
            .map(|index| OutPoint {
                hash: funding.tx_hash(),
                index: index as u32,
                tree: 0,
            })
            .collect();
        let entries: Vec<UtxoEntry> = outpoints
            .iter()
            .map(|outpoint| created.lookup_entry(outpoint).expect("output").clone())
            .collect();

        // Spend them in the regular tree of a block, recording the
        // journal, and round trip the journal through its bytes.
        let spender = MsgTx {
            tx_in: outpoints
                .iter()
                .map(|outpoint| input_spending(*outpoint, 1_000, 50, 1))
                .collect(),
            tx_out: alloc::vec![op_true_out(3_000)],
            ..MsgTx::default()
        };
        let mut connected = created.clone();
        let mut stxos = Vec::new();
        connected.connect_regular_transaction(
            &spender,
            &spender.tx_hash(),
            51,
            1,
            Some(&mut stxos),
            false,
        );
        assert_eq!(stxos.len(), scripts.len());
        let journal = crate::chainio::serialize_spend_journal_entry(&stxos).expect("journal");
        let decoded = crate::chainio::deserialize_spend_journal_entry(&journal, &[&spender])
            .expect("journal decodes");
        assert_eq!(decoded, stxos);
        for (stxo, script) in stxos.iter().zip(&scripts) {
            assert_eq!(stxo.pk_script, *script);
            assert!(!stxo.pk_script.is_inline());
        }

        // Disconnect the block over a view without the outputs.
        let mut block = stake_block(Vec::new());
        block.transactions = alloc::vec![
            MsgTx {
                tx_out: alloc::vec![op_true_out(1)],
                ..MsgTx::default()
            },
            spender.clone(),
        ];
        let hashes = collect_tx_hashes(&block.transactions);
        let mut view = UtxoView::new();
        view.disconnect_transactions(&block, &hashes, &decoded, false, false)
            .expect("disconnect");
        for (outpoint, entry) in outpoints.iter().zip(&entries) {
            let restored = view.lookup_entry(outpoint).expect("restored");
            assert!(!restored.is_spent());
            assert_eq!(restored.pk_script(), entry.pk_script());
            assert!(!restored.pk_script.is_inline());
            assert_eq!(restored.amount(), entry.amount());
            assert_eq!(restored.block_height(), entry.block_height());
            assert_eq!(restored.block_index(), entry.block_index());
            assert_eq!(restored.packed_flags, entry.packed_flags);
        }
    }

    /// An output the view already holds takes the script of the
    /// transaction that adds it again, also when the two scripts have
    /// the same length.
    #[test]
    fn a_re_added_output_takes_the_new_script_of_the_same_length() {
        let tx = MsgTx {
            tx_in: alloc::vec![input_spending(
                OutPoint {
                    hash: Hash([0x07; 32]),
                    index: 0,
                    tree: 0,
                },
                1_000,
                40,
                1,
            )],
            tx_out: alloc::vec![TxOut {
                value: 1_000,
                version: 0,
                pk_script: alloc::vec![0x51, 0x52, 0x53],
            }],
            ..MsgTx::default()
        };
        let outpoint = OutPoint {
            hash: tx.tx_hash(),
            index: 0,
            tree: 0,
        };
        let mut view = UtxoView::new();
        view.insert_entry(
            &outpoint,
            UtxoEntry::new(
                5,
                alloc::vec![0x60, 0x61, 0x62],
                9,
                9,
                0,
                false,
                false,
                TxType::Regular,
                None,
            ),
        );
        view.add_tx_outs(&tx, 50, 1, false);
        let entry = view.lookup_entry(&outpoint).expect("output");
        assert_eq!(entry.pk_script(), &[0x51, 0x52, 0x53]);
        assert_eq!(entry.amount(), 1_000);
    }

    /// The height the grandfathered same-block stake spend of the
    /// tests below sits at.  No network has one there; the tests hand
    /// the view their own lookup of the violating transaction by
    /// height, as the network tables are looked up in production.
    const SBSS_HEIGHT: u32 = 4_242;

    /// An output paying `value` to an anyone-can-spend script.
    fn op_true_out(value: i64) -> TxOut {
        TxOut {
            value,
            version: 0,
            pk_script: alloc::vec![0x51],
        }
    }

    /// An input spending `outpoint`, with fraud proof data for an
    /// output of `value` created at `height` by the transaction at
    /// `index` of its block.
    fn input_spending(outpoint: OutPoint, value: i64, height: u32, index: u32) -> TxIn {
        TxIn {
            previous_out_point: outpoint,
            sequence: u32::MAX,
            value_in: value,
            block_height: height,
            block_index: index,
            signature_script: Vec::new(),
        }
    }

    /// A ticket purchase spending `outpoint`, worth `value`: the
    /// stake-tagged payment, its commitment and its change.
    fn ticket_spending(outpoint: OutPoint, value: i64, height: u32, index: u32) -> MsgTx {
        let p2pkh = |opcode: u8| {
            let mut script = alloc::vec![opcode, 0x76, 0xa9, 0x14];
            script.extend_from_slice(&[0x11; 20]);
            script.extend_from_slice(&[0x88, 0xac]);
            script
        };
        let mut commitment = alloc::vec![0x6a, 0x1e];
        commitment.extend_from_slice(&[0x22; 20]);
        commitment.extend_from_slice(&value.to_le_bytes());
        commitment.extend_from_slice(&[0x00, 0x58]);
        MsgTx {
            tx_in: alloc::vec![input_spending(outpoint, value, height, index)],
            tx_out: alloc::vec![
                TxOut {
                    value,
                    version: 0,
                    pk_script: p2pkh(0xba),
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: commitment,
                },
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: p2pkh(0xbd),
                },
            ],
            ..MsgTx::default()
        }
    }

    /// The output the block's regular transaction spends, confirmed
    /// long before, and its entry.
    fn sbss_external() -> (OutPoint, UtxoEntry) {
        let outpoint = OutPoint {
            hash: Hash([0xee; 32]),
            index: 0,
            tree: 0,
        };
        let entry = UtxoEntry::new(
            5_000,
            alloc::vec![0x51],
            100,
            1,
            0,
            false,
            false,
            TxType::Regular,
            None,
        );
        (outpoint, entry)
    }

    /// A block at [`SBSS_HEIGHT`] that approves its parent, with the
    /// regular tree `[coinbase, origin]` and a ticket in the stake tree
    /// that spends output 0 of `origin`, as the grandfathered blocks
    /// do.  Returns the block and the hash of `origin`.
    fn sbss_block() -> (MsgBlock, Hash) {
        let (external, _) = sbss_external();
        let coinbase = test_coinbase(0);
        let origin = MsgTx {
            tx_in: alloc::vec![input_spending(external, 5_000, 100, 1)],
            tx_out: alloc::vec![op_true_out(3_000), op_true_out(2_000)],
            ..MsgTx::default()
        };
        let origin_hash = origin.tx_hash();
        let origin_out = OutPoint {
            hash: origin_hash,
            index: 0,
            tree: 0,
        };
        let ticket = ticket_spending(origin_out, 3_000, SBSS_HEIGHT, 1);
        assert_eq!(dcroxide_stake::determine_tx_type(&ticket), TxType::SStx);
        let (mut header, _) = BlockHeader::from_bytes(&[0u8; 180]).expect("zero header");
        header.height = SBSS_HEIGHT;
        header.vote_bits = 1;
        let block = MsgBlock {
            header,
            transactions: alloc::vec![coinbase, origin],
            stransactions: alloc::vec![ticket],
        };
        (block, origin_hash)
    }

    /// The lookup naming `hash` at `height` and nothing anywhere else.
    fn violation_at(height: u32, hash: Hash) -> impl Fn(i64) -> Option<Hash> {
        move |h| (h == i64::from(height)).then_some(hash)
    }

    fn no_violation(_: i64) -> Option<Hash> {
        None
    }

    fn origin_out(origin_hash: Hash, index: u32) -> OutPoint {
        OutPoint {
            hash: origin_hash,
            index,
            tree: 0,
        }
    }

    /// dcrd `addSBSSViolations` (`utxoviewpoint.go:616-634`): for a
    /// block at a height with a violation, output 0 of the regular
    /// transaction it names is added, at the block's height and the
    /// transaction's index; nothing else, and nothing for any other
    /// height or a block without that transaction.
    #[test]
    fn the_grandfathered_output_is_added_for_its_height_alone() {
        let (block, origin_hash) = sbss_block();
        let hashes = collect_tx_hashes(&block.transactions);

        let mut view = UtxoView::new();
        view.add_sbss_violations_with(
            &violation_at(SBSS_HEIGHT, origin_hash),
            &block,
            &hashes,
            false,
        );
        let added: Vec<_> = view.entries().map(|(key, _)| *key).collect();
        assert_eq!(added, alloc::vec![(origin_hash.0, 0, 0)]);
        let entry = view
            .lookup_entry(&origin_out(origin_hash, 0))
            .expect("added");
        assert_eq!(entry.amount(), 3_000);
        assert_eq!(entry.block_height(), i64::from(SBSS_HEIGHT));
        assert_eq!(entry.block_index(), 1);
        assert_eq!(entry.state_bits(), UTXO_STATE_MODIFIED);

        for lookup in [
            violation_at(SBSS_HEIGHT + 1, origin_hash),
            violation_at(SBSS_HEIGHT, Hash([0x33; 32])),
        ] {
            let mut view = UtxoView::new();
            view.add_sbss_violations_with(&lookup, &block, &hashes, false);
            assert_eq!(view.entries().count(), 0);
        }
        let mut view = UtxoView::new();
        view.add_sbss_violations_with(&no_violation, &block, &hashes, false);
        assert_eq!(view.entries().count(), 0);
    }

    /// Write a committed view to a backend map, as a flush would, with
    /// nothing left in a cache.
    fn commit_to(backend: &mut BTreeMap<OutPointKey, UtxoEntry>, view: &mut UtxoView) {
        for (key, entry) in view.commit(no_cache_entry) {
            if entry.is_spent() {
                backend.remove(&key);
            } else {
                let mut entry = entry;
                entry.set_state_bits(0);
                backend.insert(key, entry);
            }
        }
    }

    /// dcrd `connectBlock` adds the grandfathered output before the
    /// fetch (`utxoviewpoint.go:951-961`), so the ticket finds the
    /// output it spends.  The regular tree, connected after the stake
    /// tree, then adds the output back unspent, which is what the
    /// historical chain holds.  Without the lookup the ticket's input
    /// is missing from the view.
    #[test]
    fn a_block_with_a_grandfathered_spend_connects_through_the_lookup() {
        let (block, origin_hash) = sbss_block();
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(&block);
        let parent = stake_block(Vec::new());
        let (external, external_entry) = sbss_external();
        let backend = move |op: &OutPoint| (*op == external).then(|| external_entry.clone());

        let text = panic_text(|| {
            let _ = UtxoView::new().connect_block_with_lookup(
                &no_violation,
                &block,
                &tx_hashes,
                &parent,
                |_| Ok(Vec::new()),
                &backend,
                None,
                false,
                false,
            );
        });
        assert_eq!(
            text,
            alloc::format!("view missing input {origin_hash}:0 (tree 0)"),
            "the ticket's input is missing without the lookup"
        );

        let mut view = UtxoView::new();
        let mut stxos = Vec::new();
        view.connect_block_with_lookup(
            &violation_at(SBSS_HEIGHT, origin_hash),
            &block,
            &tx_hashes,
            &parent,
            |_| Ok(Vec::new()),
            &backend,
            Some(&mut stxos),
            false,
            false,
        )
        .expect("connect");
        let entry = view
            .lookup_entry(&origin_out(origin_hash, 0))
            .expect("in the view");
        assert!(!entry.is_spent(), "the regular tree adds it back unspent");
        // The ticket's spend is journaled first, with the output's own
        // height and index, then the regular transaction's.
        assert_eq!(stxos.len(), 2);
        assert_eq!(
            (stxos[0].amount, stxos[0].block_height, stxos[0].block_index),
            (3_000, SBSS_HEIGHT, 1)
        );
        assert_eq!(stxos[1].amount, 5_000);
    }

    /// dcrd `disconnectBlock` marks the grandfathered output spent once
    /// both trees are disconnected (`removeSBSSViolations`,
    /// `utxoviewpoint.go:1055`): the stake tree's disconnect restores it
    /// as the ticket's input, and without the lookup it is left unspent
    /// in a view of the parent, where it never existed.
    #[test]
    fn disconnecting_the_block_spends_the_grandfathered_output_again() {
        let (block, origin_hash) = sbss_block();
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(&block);
        let parent = stake_block(Vec::new());
        let (external, external_entry) = sbss_external();
        let lookup = violation_at(SBSS_HEIGHT, origin_hash);

        let mut backend = BTreeMap::new();
        backend.insert((external.hash.0, 0, 0), external_entry);
        let mut view = UtxoView::new();
        let mut stxos = Vec::new();
        {
            let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();
            view.connect_block_with_lookup(
                &lookup,
                &block,
                &tx_hashes,
                &parent,
                |_| Ok(Vec::new()),
                &resolve,
                Some(&mut stxos),
                false,
                false,
            )
            .expect("connect");
        }
        commit_to(&mut backend, &mut view);
        assert!(backend.contains_key(&(origin_hash.0, 0, 0)));

        for (lookup, want_spent) in [
            (&lookup as &dyn Fn(i64) -> Option<Hash>, true),
            (&no_violation, false),
        ] {
            let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();
            let mut view = UtxoView::new();
            view.disconnect_block_with_lookup(
                &lookup, &block, &parent, &stxos, &resolve, false, false,
            )
            .expect("disconnect");
            let entry = view
                .lookup_entry(&origin_out(origin_hash, 0))
                .expect("in the view");
            assert_eq!(entry.is_spent(), want_spent, "the grandfathered output");
            assert!(entry.is_modified());
            assert!(
                view.lookup_entry(&origin_out(origin_hash, 1))
                    .expect("in the view")
                    .is_spent()
            );
            assert!(!view.lookup_entry(&external).expect("restored").is_spent());
        }
    }

    /// dcrd panics when the grandfathered output is missing from the
    /// view after the disconnect (`utxoviewpoint.go:998-1003`), with
    /// this text.
    #[test]
    fn a_grandfathered_output_missing_after_a_disconnect_panics() {
        let (block, origin_hash) = sbss_block();
        let hashes = collect_tx_hashes(&block.transactions);
        let lookup = violation_at(SBSS_HEIGHT, origin_hash);
        let want = alloc::format!(
            "SBS spend violation output {origin_hash}:0 for block {} (height {SBSS_HEIGHT}) \
             is missing from the view after disconnecting it",
            block.header.block_hash()
        );
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            UtxoView::new().remove_sbss_violations_with(&lookup, &block, &hashes);
        }))
        .expect_err("a missing output panics");
        assert_eq!(panic.downcast_ref::<String>(), Some(&want));

        // Another height or a block without the transaction is left
        // alone.
        UtxoView::new().remove_sbss_violations_with(
            &violation_at(SBSS_HEIGHT + 1, origin_hash),
            &block,
            &hashes,
        );
        UtxoView::new().remove_sbss_violations_with(
            &violation_at(SBSS_HEIGHT, Hash([0x33; 32])),
            &block,
            &hashes,
        );
    }

    /// A coinbase whose input commits to `subsidy` and which pays
    /// nothing spendable.
    fn test_coinbase(subsidy: i64) -> MsgTx {
        MsgTx {
            tx_in: alloc::vec![TxIn {
                previous_out_point: null_outpoint(),
                sequence: u32::MAX,
                value_in: subsidy,
                block_height: 0,
                block_index: u32::MAX,
                signature_script: alloc::vec![0x01, 0x02],
            }],
            tx_out: alloc::vec![op_true_out(0)],
            ..MsgTx::default()
        }
    }

    /// The height of the blocks the zero-confirmation tests below
    /// build, on the simulation network.
    const ZERO_CONF_HEIGHT: u32 = 120;

    const SPENT: u8 = UTXO_STATE_MODIFIED | UTXO_STATE_SPENT;
    const SPENT_BY_ZERO_CONF: u8 =
        UTXO_STATE_MODIFIED | UTXO_STATE_SPENT | UTXO_STATE_SPENT_BY_ZERO_CONF;

    /// A block at [`ZERO_CONF_HEIGHT`] approving its parent, with the
    /// regular tree `[coinbase, A, spends...]`: A spends the external
    /// output into two outputs, and each later transaction spends the
    /// output of A at the given index.  Returns the block and A's hash.
    fn zero_conf_block(spends: &[u32]) -> (MsgBlock, Hash) {
        let params = dcroxide_chaincfg::simnet_params();
        let mut subsidy_cache = dcroxide_standalone::SubsidyCache::new(&params);
        let height = i64::from(ZERO_CONF_HEIGHT);
        let subsidy = subsidy_cache.calc_work_subsidy_v3(
            height,
            0,
            dcroxide_standalone::SubsidySplitVariant::Original,
        ) + subsidy_cache.calc_treasury_subsidy(height, 0, false);
        let (external, _) = sbss_external();
        let a = MsgTx {
            tx_in: alloc::vec![input_spending(external, 5_000, 100, 1)],
            tx_out: alloc::vec![op_true_out(3_000), op_true_out(2_000)],
            ..MsgTx::default()
        };
        let a_hash = a.tx_hash();
        let mut transactions = alloc::vec![test_coinbase(subsidy), a];
        for &index in spends {
            let value = [3_000, 2_000][index as usize];
            transactions.push(MsgTx {
                tx_in: alloc::vec![input_spending(
                    origin_out(a_hash, index),
                    value,
                    ZERO_CONF_HEIGHT,
                    1,
                )],
                tx_out: alloc::vec![op_true_out(value)],
                ..MsgTx::default()
            });
        }
        let (mut header, _) = BlockHeader::from_bytes(&[0u8; 180]).expect("zero header");
        header.height = ZERO_CONF_HEIGHT;
        header.vote_bits = 1;
        let block = MsgBlock {
            header,
            transactions,
            stransactions: Vec::new(),
        };
        (block, a_hash)
    }

    /// The backend holding the external output alone.
    fn external_backend() -> BTreeMap<OutPointKey, UtxoEntry> {
        let (external, entry) = sbss_external();
        let mut backend = BTreeMap::new();
        backend.insert((external.hash.0, external.index, external.tree), entry);
        backend
    }

    fn state_of(view: &UtxoView, outpoint: &OutPoint) -> u8 {
        view.lookup_entry(outpoint)
            .expect("in the view")
            .state_bits()
    }

    /// A view keeps its queue of outpoints to resolve from one fetch to
    /// the next, whichever of the two fetches fills it: after a fetch
    /// that queued an outpoint the queue is empty and has an allocation,
    /// and a second fetch leaves it the same one.
    #[test]
    fn a_view_keeps_its_fetch_queue_from_one_fetch_to_the_next() {
        let (block, _) = zero_conf_block(&[0, 1]);
        let hashes = collect_tx_hashes(&block.transactions);
        let backend = external_backend();
        let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();

        for both_trees in [false, true] {
            let fetch = |view: &mut UtxoView| {
                if both_trees {
                    view.fetch_input_utxos(&block, &hashes, &resolve, false);
                } else {
                    view.fetch_regular_input_utxos(&block, &hashes, &resolve);
                }
            };
            let mut view = UtxoView::new();
            fetch(&mut view);
            let (name, _, capacity, len) = view.scratch.allocations()[0];
            assert_eq!(name, "needed");
            assert!(capacity > 0, "both trees {both_trees}: the queue is kept");
            assert_eq!(len, 0, "both trees {both_trees}: the queue is empty");

            let kept = view.scratch.allocations()[0];
            fetch(&mut view);
            assert_eq!(
                view.scratch.allocations()[0],
                kept,
                "both trees {both_trees}"
            );
        }
    }

    /// A resolver that does not write into the buffer it is handed
    /// still replaces what the buffer held with its batch's results.
    #[test]
    fn a_batch_resolved_into_a_buffer_replaces_what_the_buffer_held() {
        let (external, entry) = sbss_external();
        let backend = external_backend();
        let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();
        let outpoints = [origin_out(Hash([7; 32]), 0), external];

        let mut results = alloc::vec![Some(entry.clone()); 5];
        resolve.resolve_batch_into(&outpoints, &mut results);
        assert_eq!(results, alloc::vec![None, Some(entry)]);
        assert_eq!(results, resolve.resolve_batch(&outpoints));
    }

    /// dcrd decides eligibility once per creating transaction, before
    /// any of its outputs is added to the view, and keeps the answer
    /// for later spends of its other outputs
    /// (`utxoviewpoint.go:1170-1181`): spends of A:0 and A:1 by two
    /// later transactions are both zero-confirmation spends, although
    /// the first adds A:0 to the view before the second is looked at.
    #[test]
    fn eligibility_is_decided_once_per_creating_transaction() {
        let (block, a_hash) = zero_conf_block(&[0, 1]);
        let hashes = collect_tx_hashes(&block.transactions);
        let backend = external_backend();
        let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();

        let mut view = UtxoView::new();
        view.fetch_input_utxos(&block, &hashes, &resolve, false);
        view.connect_regular_transactions(&block, &hashes, None, false);
        for index in 0..2 {
            assert_eq!(
                state_of(&view, &origin_out(a_hash, index)),
                SPENT_BY_ZERO_CONF,
                "A:{index}"
            );
        }
    }

    /// dcrd's `hasAnyRegularTxOut` looks at every output of the
    /// creating transaction (`utxoviewpoint.go:1110-1122`).  A's output
    /// 0 is provably unspendable, so no view holds it; a view that holds
    /// A:1 before the fetch, as the undo of a disapproved parent that
    /// confirmed A leaves it, makes the spend of A:1 later in the block
    /// an ordinary spend, and a view that holds neither makes it a
    /// zero-confirmation spend.
    #[test]
    fn eligibility_looks_at_every_output_of_the_creating_transaction() {
        let (mut block, _) = zero_conf_block(&[]);
        block.transactions[1].tx_out[0] = TxOut {
            value: 0,
            version: 0,
            pk_script: alloc::vec![0x6a],
        };
        let a_hash = block.transactions[1].tx_hash();
        block.transactions.push(MsgTx {
            tx_in: alloc::vec![input_spending(
                origin_out(a_hash, 1),
                2_000,
                ZERO_CONF_HEIGHT,
                1
            )],
            tx_out: alloc::vec![op_true_out(2_000)],
            ..MsgTx::default()
        });
        let hashes = collect_tx_hashes(&block.transactions);
        let backend = external_backend();
        let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();

        for (holds_a1, want) in [(true, SPENT), (false, SPENT_BY_ZERO_CONF)] {
            let mut view = UtxoView::new();
            if holds_a1 {
                let mut a1 = UtxoEntry::new(
                    2_000,
                    alloc::vec![0x51],
                    ZERO_CONF_HEIGHT - 1,
                    1,
                    0,
                    false,
                    false,
                    TxType::Regular,
                    None,
                );
                a1.spend();
                view.insert_entry(&origin_out(a_hash, 1), a1);
            }
            view.fetch_input_utxos(&block, &hashes, &resolve, false);
            view.connect_regular_transactions(&block, &hashes, None, false);
            assert!(
                view.lookup_entry(&origin_out(a_hash, 0)).is_none(),
                "no view holds A:0"
            );
            assert_eq!(
                state_of(&view, &origin_out(a_hash, 1)),
                want,
                "the view held A:1 before the fetch: {holds_a1}"
            );
        }
    }

    /// The disconnect marks a spend inside the block when its creating
    /// transaction is eligible against the view the disconnect fetched
    /// into (`utxoviewpoint.go:498-502`): a view holding none of A's
    /// outputs marks A:0, re-created spent, and the view the block was
    /// connected in, which still holds them, does not.
    #[test]
    fn the_disconnect_marks_the_in_block_spends_that_are_eligible() {
        let (block, a_hash) = zero_conf_block(&[0]);
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(&block);
        let parent = stake_block(Vec::new());
        let mut backend = external_backend();

        let mut view = UtxoView::new();
        let mut stxos = Vec::new();
        {
            let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();
            view.connect_block_with_lookup(
                &no_violation,
                &block,
                &tx_hashes,
                &parent,
                |_| Ok(Vec::new()),
                &resolve,
                Some(&mut stxos),
                false,
                false,
            )
            .expect("connect");
        }
        assert_eq!(state_of(&view, &origin_out(a_hash, 0)), SPENT_BY_ZERO_CONF);
        let mut connected = view.clone();
        commit_to(&mut backend, &mut view);
        let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();

        let mut fresh = UtxoView::new();
        fresh
            .disconnect_block_with_lookup(
                &no_violation,
                &block,
                &parent,
                &stxos,
                &resolve,
                false,
                false,
            )
            .expect("disconnect");
        assert_eq!(state_of(&fresh, &origin_out(a_hash, 0)), SPENT_BY_ZERO_CONF);
        assert_eq!(state_of(&fresh, &origin_out(a_hash, 1)), SPENT);

        connected
            .disconnect_block_with_lookup(
                &no_violation,
                &block,
                &parent,
                &stxos,
                &resolve,
                false,
                false,
            )
            .expect("disconnect");
        assert_eq!(state_of(&connected, &origin_out(a_hash, 0)), SPENT);
    }

    /// The zero-confirmation set lives from the fetch of a block's
    /// inputs until its regular tree is connected or disconnected:
    /// `connectRegularTransactions`, `disconnectRegularTransactions` and
    /// the regular tree of `checkTransactionsAndConnect` clear it
    /// (`utxoviewpoint.go:396`, `:562`, `validate.go:4092-4094`), the
    /// stake tree's leave it, and a copy of the view does not carry it
    /// (`utxoviewpoint.go:1291-1304`).
    #[test]
    fn the_zero_conf_set_lasts_from_the_fetch_to_its_regular_tree() {
        let (block, a_hash) = zero_conf_block(&[0]);
        let hashes = collect_tx_hashes(&block.transactions);
        let backend = external_backend();
        let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();
        let a0 = key(&origin_out(a_hash, 0));

        let mut view = UtxoView::new();
        view.fetch_input_utxos(&block, &hashes, &resolve, false);
        assert!(view.zero_conf_outs.iter().eq([&a0]));
        assert!(view.clone().zero_conf_outs.is_empty(), "a copy has none");
        view.connect_stake_transactions(&block, &[], None, false);
        assert!(!view.zero_conf_outs.is_empty(), "the stake tree leaves it");
        let mut stxos = Vec::new();
        view.connect_regular_transactions(&block, &hashes, Some(&mut stxos), false);
        assert!(view.zero_conf_outs.is_empty(), "the connect clears it");

        let mut view = UtxoView::new();
        view.fetch_input_utxos(&block, &hashes, &resolve, false);
        view.disconnect_transactions(&block, &[], &stxos, true, false)
            .expect("disconnect stake");
        assert!(!view.zero_conf_outs.is_empty(), "the stake tree leaves it");
        view.disconnect_transactions(&block, &hashes, &stxos, false, false)
            .expect("disconnect regular");
        assert!(view.zero_conf_outs.is_empty(), "the disconnect clears it");

        let params = dcroxide_chaincfg::simnet_params();
        let mut subsidy_cache = dcroxide_standalone::SubsidyCache::new(&params);
        let (mut prev_header, _) = BlockHeader::from_bytes(&[0u8; 180]).expect("zero header");
        prev_header.height = ZERO_CONF_HEIGHT - 1;
        let mut view = UtxoView::new();
        view.fetch_input_utxos(&block, &hashes, &resolve, false);
        crate::validate::check_transactions_and_connect(
            &mut subsidy_cache,
            0,
            i64::from(ZERO_CONF_HEIGHT),
            Hash::default(),
            0,
            &prev_header,
            &block.stransactions,
            &[],
            &mut view,
            None,
            true,
            false,
            false,
            dcroxide_standalone::SubsidySplitVariant::Original,
            &params,
        )
        .expect("the stake tree checks");
        assert!(!view.zero_conf_outs.is_empty(), "the stake tree leaves it");
        crate::validate::check_transactions_and_connect(
            &mut subsidy_cache,
            0,
            i64::from(ZERO_CONF_HEIGHT),
            Hash::default(),
            0,
            &prev_header,
            &block.transactions,
            &hashes,
            &mut view,
            None,
            false,
            false,
            false,
            dcroxide_standalone::SubsidySplitVariant::Original,
            &params,
        )
        .expect("the regular tree checks");
        assert_eq!(state_of(&view, &origin_out(a_hash, 0)), SPENT_BY_ZERO_CONF);
        assert!(view.zero_conf_outs.is_empty(), "the check clears it");
    }

    /// dcrd adds the grandfathered output before the fetch, so it is in
    /// the view when eligibility is decided (`utxoviewpoint.go:1239-1243`,
    /// `:951-961`): a later regular transaction's spend of another
    /// output of the listed transaction is then not a zero-confirmation
    /// spend.
    #[test]
    fn the_grandfathered_output_is_in_the_view_when_eligibility_is_decided() {
        let (mut block, origin_hash) = sbss_block();
        block.transactions.push(MsgTx {
            tx_in: alloc::vec![input_spending(
                origin_out(origin_hash, 1),
                2_000,
                SBSS_HEIGHT,
                1
            )],
            tx_out: alloc::vec![op_true_out(2_000)],
            ..MsgTx::default()
        });
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(&block);
        let parent = stake_block(Vec::new());
        let (external, external_entry) = sbss_external();
        let backend = move |op: &OutPoint| (*op == external).then(|| external_entry.clone());

        let mut view = UtxoView::new();
        view.connect_block_with_lookup(
            &violation_at(SBSS_HEIGHT, origin_hash),
            &block,
            &tx_hashes,
            &parent,
            |_| Ok(Vec::new()),
            &backend,
            None,
            false,
            false,
        )
        .expect("connect");
        assert_eq!(state_of(&view, &origin_out(origin_hash, 1)), SPENT);
    }

    /// dcrd panics when the view lacks an input a transaction spends,
    /// in either tree, with this text (`utxoviewpoint.go:274-280`,
    /// `:342-348`, since `e60cedc5`), where it returned an
    /// `AssertError`.
    #[test]
    fn a_missing_input_panics_in_both_trees() {
        let (block, origin_hash) = zero_conf_block(&[]);
        let a = &block.transactions[1];
        let (external, _) = sbss_external();
        let text = panic_text(|| {
            UtxoView::new().connect_regular_transaction(a, &origin_hash, 120, 1, None, false);
        });
        assert_eq!(
            text,
            alloc::format!("view missing input {external} (tree 0)")
        );

        let ticket_input = OutPoint {
            hash: Hash([0x44; 32]),
            index: 3,
            tree: 1,
        };
        let ticket = ticket_spending(ticket_input, 3_000, 100, 2);
        let text = panic_text(|| {
            UtxoView::new().connect_stake_transaction(
                &ticket,
                &ticket.tx_hash(),
                120,
                1,
                None,
                false,
            );
        });
        assert_eq!(
            text,
            alloc::format!("view missing input {ticket_input} (tree 1)")
        );
    }

    /// dcrd panics when a transaction spends an input the view holds
    /// already spent, in either tree, with this text
    /// (`utxoviewpoint.go:281-284`, `:349-352`, since `22fd2431`).
    #[test]
    fn an_input_the_view_holds_spent_panics_in_both_trees() {
        let (block, origin_hash) = zero_conf_block(&[]);
        let a = &block.transactions[1];
        let (external, mut external_entry) = sbss_external();
        external_entry.spend();
        let mut view = UtxoView::new();
        view.insert_entry(&external, external_entry.clone());
        let text = panic_text(|| {
            view.connect_regular_transaction(a, &origin_hash, 120, 1, None, false);
        });
        assert_eq!(
            text,
            alloc::format!("attempt to spend already spent output {external} (tree 0)")
        );

        let ticket_input = OutPoint {
            hash: Hash([0x44; 32]),
            index: 3,
            tree: 1,
        };
        let ticket = ticket_spending(ticket_input, 5_000, 100, 1);
        let mut view = UtxoView::new();
        view.insert_entry(&ticket_input, external_entry);
        let text = panic_text(|| {
            view.connect_stake_transaction(&ticket, &ticket.tx_hash(), 120, 1, None, false);
        });
        assert_eq!(
            text,
            alloc::format!("attempt to spend already spent output {ticket_input} (tree 1)")
        );
    }

    /// A block's second connect over the same view spends its inputs a
    /// second time.
    #[test]
    #[should_panic(expected = "attempt to spend already spent output")]
    fn connecting_a_regular_transaction_twice_panics() {
        let (block, a_hash) = zero_conf_block(&[]);
        let a = &block.transactions[1];
        let (external, external_entry) = sbss_external();
        let mut view = UtxoView::new();
        view.insert_entry(&external, external_entry);
        view.connect_regular_transaction(a, &a_hash, 120, 1, None, false);
        view.connect_regular_transaction(a, &a_hash, 120, 1, None, false);
    }

    /// The stake tree's counterpart.
    #[test]
    #[should_panic(expected = "attempt to spend already spent output")]
    fn connecting_a_stake_transaction_twice_panics() {
        let (external, external_entry) = sbss_external();
        let ticket = ticket_spending(external, 5_000, 100, 1);
        let ticket_hash = ticket.tx_hash();
        let mut view = UtxoView::new();
        view.insert_entry(&external, external_entry);
        view.connect_stake_transaction(&ticket, &ticket_hash, 120, 1, None, false);
        view.connect_stake_transaction(&ticket, &ticket_hash, 120, 1, None, false);
    }

    /// The output the ticket of [`asserted_block`] spends, confirmed
    /// long before, and its entry.
    fn ticket_external() -> (OutPoint, UtxoEntry) {
        let outpoint = OutPoint {
            hash: Hash([0xdd; 32]),
            index: 0,
            tree: 0,
        };
        let entry = UtxoEntry::new(
            3_000,
            alloc::vec![0x51],
            100,
            2,
            0,
            false,
            false,
            TxType::Regular,
            None,
        );
        (outpoint, entry)
    }

    /// A block at [`ZERO_CONF_HEIGHT`] with the regular tree
    /// `[coinbase, A, B]` and the stake tree `[ticket]`: the coinbase pays
    /// a spendable output and a provably unspendable one, A spends the
    /// external output into two outputs, B spends A's first, and the
    /// ticket spends [`ticket_external`].
    fn asserted_block() -> MsgBlock {
        let (mut block, a_hash) = zero_conf_block(&[0]);
        block.transactions[0].tx_out = alloc::vec![
            op_true_out(1_000),
            TxOut {
                value: 0,
                version: 0,
                pk_script: alloc::vec![0x6a, 0x01, 0x07],
            },
        ];
        assert_eq!(
            block.transactions[2].tx_in[0].previous_out_point,
            origin_out(a_hash, 0)
        );
        let (external, _) = ticket_external();
        block.stransactions = alloc::vec![ticket_spending(external, 3_000, 100, 2)];
        block
    }

    /// The view [`asserted_block`] leaves once it is connected, with the
    /// given lookup of the grandfathered spends and treasury flag.
    fn asserted_view(
        block: &MsgBlock,
        sbss_violation: &impl Fn(i64) -> Option<Hash>,
        external_entries: &[(OutPoint, UtxoEntry)],
        is_treasury_enabled: bool,
    ) -> UtxoView {
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(block);
        let parent = stake_block(Vec::new());
        let resolve = |op: &OutPoint| {
            external_entries
                .iter()
                .find(|(outpoint, _)| outpoint == op)
                .map(|(_, entry)| entry.clone())
        };
        let mut view = UtxoView::new();
        view.connect_block_with_lookup(
            sbss_violation,
            block,
            &tx_hashes,
            &parent,
            |_| Ok(Vec::new()),
            &resolve,
            None,
            is_treasury_enabled,
            is_treasury_enabled,
        )
        .expect("connect");
        view
    }

    fn asserted_externals() -> Vec<(OutPoint, UtxoEntry)> {
        alloc::vec![sbss_external(), ticket_external()]
    }

    /// The text `assert_block_connected` panics with over the view and
    /// block with the given treasury flag, or `None` when it holds.
    fn assertion_text(
        view: &UtxoView,
        block: &MsgBlock,
        is_treasury_enabled: bool,
    ) -> Option<String> {
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(block);
        let parent = stake_block(Vec::new());
        let text_with = |scratch: &mut AssertScratch| {
            let mut v = view.clone();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                v.assert_block_connected_with(
                    &no_violation,
                    block,
                    &tx_hashes,
                    &crate::blockhashes::BlockTxTypes::compute(block),
                    &parent,
                    is_treasury_enabled,
                    false,
                    scratch,
                );
            }))
            .err()
            .map(|payload| {
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .expect("a text payload")
            })
        };
        let text = text_with(&mut AssertScratch::default());

        // The assertion's buffers are kept from block to block, and what
        // an earlier block left in them must not reach this one.  Here
        // they are left holding a later spender and creator for every
        // output the block's regular tree creates, which would make each
        // of them read as spent, and bytes no ticket serializes to.
        let mut left_over = AssertScratch {
            spent_regular_outs: block
                .transactions
                .iter()
                .zip(tx_hashes.regular())
                .flat_map(|(tx, hash)| {
                    (0..tx.tx_out.len() as u32).map(|index| {
                        let created = OutPoint {
                            hash: *hash,
                            index,
                            tree: dcroxide_wire::TX_TREE_REGULAR,
                        };
                        (key(&created), u32::MAX)
                    })
                })
                .collect(),
            created_regular_outs: block
                .transactions
                .iter()
                .zip(tx_hashes.regular())
                .flat_map(|(tx, hash)| {
                    (0..tx.tx_out.len() as u32).map(|index| {
                        let created = OutPoint {
                            hash: *hash,
                            index,
                            tree: dcroxide_wire::TX_TREE_REGULAR,
                        };
                        (key(&created), u32::MAX)
                    })
                })
                .collect(),
            want_data: alloc::vec![0xff; 4096],
            regular_tx_hashes: TxHashSet::default(),
        };
        assert_eq!(
            text_with(&mut left_over),
            text,
            "what the buffers held changed the assertion"
        );
        text
    }

    /// dcrd `assertBlockUtxoView` (`utxoviewpoint.go:636-920`, since
    /// `22fd2431`): the view a block leaves once connected holds, and
    /// each family of its checks panics with dcrd's text when the view,
    /// or the block, is changed in the one way that check catches.
    #[test]
    fn the_block_utxo_view_assertions_panic_with_dcrds_texts() {
        let block = asserted_block();
        let view = asserted_view(&block, &no_violation, &asserted_externals(), false);
        assert_eq!(
            assertion_text(&view, &block, false),
            None,
            "the connected view holds"
        );

        let block_hash = block.header.block_hash();
        let hashes = crate::blockhashes::BlockTxHashes::compute(&block);
        let (coinbase, a, b) = (
            hashes.regular()[0],
            hashes.regular()[1],
            hashes.regular()[2],
        );
        let ticket = hashes.stake()[0];
        let (external, _) = sbss_external();
        let (ticket_input, _) = ticket_external();
        let coinbase_out = origin_out(coinbase, 0);
        let a_out = origin_out(a, 0);
        let ticket_out = OutPoint {
            hash: ticket,
            index: 0,
            tree: 1,
        };
        let a_input = alloc::format!(
            "block {block_hash} regular tree idx 1: tx {a}:0 spending input {external} (tree 0)"
        );
        let ticket_spend = alloc::format!(
            "block {block_hash} stake tree idx 0: tx {ticket}:0 spending input {ticket_input} \
             (tree 0)"
        );
        let coinbase_output =
            alloc::format!("block {block_hash} regular tree idx 0: output {coinbase}:0");
        let ticket_output =
            alloc::format!("block {block_hash} stake tree idx 0: output {ticket}:0");
        let min_outs_len = view
            .lookup_entry(&ticket_out)
            .and_then(UtxoEntry::ticket_minimal_outputs_data)
            .expect("the ticket's minimal outputs")
            .len();

        type Change = Box<dyn Fn(&mut MsgBlock, &mut UtxoView)>;
        let cases: Vec<(&str, Change, String)> = alloc::vec![
            (
                "the first transaction is not a coinbase",
                Box::new(|block: &mut MsgBlock, _: &mut UtxoView| block.transactions.swap(0, 1)),
                alloc::format!("block {block_hash} first tx {a} is not a coinbase"),
            ),
            (
                "a real input spends the null outpoint",
                Box::new(|block: &mut MsgBlock, _: &mut UtxoView| {
                    block.transactions[2].tx_in[0].previous_out_point = null_outpoint();
                }),
                {
                    let mut changed = block.clone();
                    changed.transactions[2].tx_in[0].previous_out_point = null_outpoint();
                    let b = changed.transactions[2].tx_hash();
                    alloc::format!(
                        "block {block_hash} regular tree idx 2: tx {b}:0 spends null outpoint"
                    )
                },
            ),
            (
                "a coinbase input is not the null outpoint",
                Box::new(|block: &mut MsgBlock, _: &mut UtxoView| {
                    block.transactions[0].tx_in[0].previous_out_point.tree = 1;
                }),
                {
                    let mut changed = block.clone();
                    changed.transactions[0].tx_in[0].previous_out_point.tree = 1;
                    let cb = changed.transactions[0].tx_hash();
                    let prev = changed.transactions[0].tx_in[0].previous_out_point;
                    alloc::format!(
                        "block {block_hash} regular tree idx 0: tx {cb}:0 spends non-null outpoint \
                         {prev} (tree 1)"
                    )
                },
            ),
            (
                "an input is missing",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| view.remove_entry(&external)),
                alloc::format!("{a_input}: input is missing from utxo view"),
            ),
            (
                "an input is not spent",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries.get_mut(&key(&external)).expect("input").state =
                        UTXO_STATE_MODIFIED;
                }),
                alloc::format!("{a_input}: spent state mismatch (entry false, want true)"),
            ),
            (
                "an input is not modified",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries.get_mut(&key(&external)).expect("input").state = UTXO_STATE_SPENT;
                }),
                alloc::format!("{a_input}: utxo is not marked modified"),
            ),
            (
                "an input's amount differs from its witness",
                Box::new(|block: &mut MsgBlock, _: &mut UtxoView| {
                    block.transactions[1].tx_in[0].value_in = 4_999;
                }),
                alloc::format!("{a_input}: utxo amount mismatch (entry 5000, input witness 4999)"),
            ),
            (
                "an input's height differs from its witness",
                Box::new(|block: &mut MsgBlock, _: &mut UtxoView| {
                    block.transactions[1].tx_in[0].block_height = 99;
                }),
                alloc::format!(
                    "{a_input}: utxo block height mismatch (entry 100, input witness 99)"
                ),
            ),
            (
                "an input's index differs from its witness",
                Box::new(|block: &mut MsgBlock, _: &mut UtxoView| {
                    block.transactions[1].tx_in[0].block_index = 2;
                }),
                alloc::format!("{a_input}: utxo block index mismatch (entry 1, input witness 2)"),
            ),
            (
                "a stake input is not spent",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&ticket_input))
                        .expect("input")
                        .state = UTXO_STATE_MODIFIED;
                }),
                alloc::format!("{ticket_spend}: spent state mismatch (entry false, want true)"),
            ),
            (
                "a stake input was created in the same block",
                Box::new(move |block: &mut MsgBlock, view: &mut UtxoView| {
                    block.stransactions[0].tx_in[0].block_height = ZERO_CONF_HEIGHT;
                    view.entries
                        .get_mut(&key(&ticket_input))
                        .expect("input")
                        .block_height = ZERO_CONF_HEIGHT;
                }),
                alloc::format!("{ticket_spend}: stake tx spends output from same block"),
            ),
            (
                "an output is missing",
                Box::new(
                    move |_: &mut MsgBlock, view: &mut UtxoView| view.remove_entry(&coinbase_out)
                ),
                alloc::format!("{coinbase_output}: output is missing from utxo view"),
            ),
            (
                "an output no later transaction spends is spent",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&coinbase_out))
                        .expect("output")
                        .spend();
                }),
                alloc::format!("{coinbase_output}: spent state mismatch (entry true, want false)"),
            ),
            // The inputs are checked first, so an output a later
            // transaction spends and the view holds unspent fails as
            // that transaction's input.
            (
                "an output a later transaction spends is not spent",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries.get_mut(&key(&a_out)).expect("output").state = UTXO_STATE_MODIFIED;
                }),
                alloc::format!(
                    "block {block_hash} regular tree idx 2: tx {b}:0 spending input {a_out} \
                     (tree 0): spent state mismatch (entry false, want true)"
                ),
            ),
            (
                "an output is not modified",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&coinbase_out))
                        .expect("output")
                        .state = 0;
                }),
                alloc::format!("{coinbase_output}: utxo is not marked modified"),
            ),
            (
                "an output's amount differs",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&coinbase_out))
                        .expect("output")
                        .amount = 999;
                }),
                alloc::format!("{coinbase_output}: amount mismatch (entry 999, tx output 1000)"),
            ),
            (
                "an output's script version differs",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&coinbase_out))
                        .expect("output")
                        .script_version = 1;
                }),
                alloc::format!("{coinbase_output}: script version mismatch (entry 1, tx output 0)"),
            ),
            (
                "an output's script differs",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&coinbase_out))
                        .expect("output")
                        .pk_script = crate::PkScript::from(&[0x52, 0x0a][..]);
                }),
                alloc::format!(
                    "{coinbase_output}: public key script mismatch (entry 520a, tx output 51)"
                ),
            ),
            (
                "an output's height differs",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&coinbase_out))
                        .expect("output")
                        .block_height = 119;
                }),
                alloc::format!("{coinbase_output}: block height mismatch (entry 119, block 120)"),
            ),
            (
                "an output's index differs",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&coinbase_out))
                        .expect("output")
                        .block_index = 3;
                }),
                alloc::format!("{coinbase_output}: block index mismatch (entry 3, tx idx 0)"),
            ),
            (
                "an output's packed flags differ",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&ticket_out))
                        .expect("output")
                        .packed_flags = 0x1a;
                }),
                alloc::format!("{ticket_output}: packed flags mismatch (entry 1a, want 4)"),
            ),
            (
                "a ticket submission output lacks its minimal outputs",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&ticket_out))
                        .expect("output")
                        .ticket_min_outs = None;
                }),
                alloc::format!(
                    "{ticket_output}: ticket minimal outputs presence mismatch (entry present \
                     false, want true)"
                ),
            ),
            (
                "another output carries minimal outputs",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&coinbase_out))
                        .expect("output")
                        .ticket_min_outs = Some(alloc::sync::Arc::new(Box::default()));
                }),
                alloc::format!(
                    "{coinbase_output}: ticket minimal outputs presence mismatch (entry present \
                     true, want false)"
                ),
            ),
            (
                "a ticket's minimal outputs differ",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    let entry = view.entries.get_mut(&key(&ticket_out)).expect("output");
                    alloc::sync::Arc::make_mut(
                        entry.ticket_min_outs.as_mut().expect("minimal outputs"),
                    )[0] ^= 1;
                }),
                alloc::format!(
                    "{ticket_output}: ticket minimal outputs data mismatch (entry size \
                     {min_outs_len}, expected size {min_outs_len})"
                ),
            ),
        ];
        for (name, change, want) in &cases {
            let mut changed_block = block.clone();
            let mut changed_view = view.clone();
            change(&mut changed_block, &mut changed_view);
            assert_eq!(
                assertion_text(&changed_view, &changed_block, false).as_deref(),
                Some(want.as_str()),
                "{name}"
            );
        }
    }

    /// A treasury add spending [`ticket_external`], paying 2_000 to the
    /// treasury and 900 to its change.
    fn treasury_add() -> MsgTx {
        let (external, _) = ticket_external();
        let mut change = alloc::vec![0xbd, 0x76, 0xa9, 0x14]; // OP_SSTXCHANGE p2pkh
        change.extend_from_slice(&[0x11; 20]);
        change.extend_from_slice(&[0x88, 0xac]);
        MsgTx {
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: alloc::vec![input_spending(external, 3_000, 100, 2)],
            tx_out: alloc::vec![
                TxOut {
                    value: 2_000,
                    version: 0,
                    pk_script: alloc::vec![0xc1], // OP_TADD
                },
                TxOut {
                    value: 900,
                    version: 0,
                    pk_script: change,
                },
            ],
            ..MsgTx::default()
        }
    }

    /// A treasury spend paying 1_500 from the treasury.
    fn treasury_spend() -> MsgTx {
        let mut signature_script = alloc::vec![0x40]; // OP_DATA_64
        signature_script.extend_from_slice(&[0x55; 64]);
        signature_script.extend_from_slice(&[0x21, 0x02]); // OP_DATA_33, even key
        signature_script.extend_from_slice(&[0x66; 32]);
        signature_script.push(0xc2); // OP_TSPEND
        let mut op_return = alloc::vec![0x6a, 0x20]; // OP_RETURN OP_DATA_32
        op_return.extend_from_slice(&[0x77; 32]);
        let mut payee = alloc::vec![0xc3, 0x76, 0xa9, 0x14]; // OP_TGEN p2pkh
        payee.extend_from_slice(&[0x12; 20]);
        payee.extend_from_slice(&[0x88, 0xac]);
        MsgTx {
            version: dcroxide_stake::TX_VERSION_TREASURY,
            tx_in: alloc::vec![TxIn {
                previous_out_point: null_outpoint(),
                sequence: u32::MAX,
                value_in: 1_600,
                block_height: 0,
                block_index: u32::MAX,
                signature_script,
            }],
            tx_out: alloc::vec![
                TxOut {
                    value: 0,
                    version: 0,
                    pk_script: op_return,
                },
                TxOut {
                    value: 1_500,
                    version: 0,
                    pk_script: payee,
                },
            ],
            expiry: ZERO_CONF_HEIGHT + 10,
            ..MsgTx::default()
        }
    }

    /// [`asserted_block`] under the treasury agenda: a version 3
    /// coinbase, and the stake tree `[treasurybase, treasury add,
    /// treasury spend]` in place of the ticket, the treasurybase paying
    /// 1_000 at output 0.
    fn asserted_treasury_block() -> MsgBlock {
        let mut block = asserted_block();
        block.transactions[0].version = dcroxide_stake::TX_VERSION_TREASURY;
        block.stransactions = alloc::vec![treasury_base(0), treasury_add(), treasury_spend()];
        let types: Vec<TxType> = block
            .stransactions
            .iter()
            .map(dcroxide_stake::determine_tx_type)
            .collect();
        assert_eq!(
            types,
            alloc::vec![TxType::TreasuryBase, TxType::TAdd, TxType::TSpend]
        );
        block
    }

    /// dcrd `assertBlockUtxoView` under the treasury agenda: a
    /// treasurybase's outputs never enter the view and are not checked,
    /// a treasury spend's first input is a null outpoint, and a treasury
    /// add's output 0 is not a utxo (`utxoviewpoint.go:708-710`,
    /// `:807-809`, `:820-821`).  The view a block with all three leaves
    /// holds; the treasurybase is skipped only with the agenda active,
    /// and the other parts of those transactions are checked as any
    /// other transaction's.
    #[test]
    fn the_block_utxo_view_assertions_cover_the_treasury_transactions() {
        let block = asserted_treasury_block();
        let view = asserted_view(&block, &no_violation, &asserted_externals(), true);
        assert_eq!(
            assertion_text(&view, &block, true),
            None,
            "the connected view holds"
        );

        let block_hash = block.header.block_hash();
        let hashes = crate::blockhashes::BlockTxHashes::compute(&block);
        let (treasury_base_hash, tadd, tspend) =
            (hashes.stake()[0], hashes.stake()[1], hashes.stake()[2]);
        let (ticket_input, _) = ticket_external();
        let stake_out = |hash: Hash, index: u32| OutPoint {
            hash,
            index,
            tree: 1,
        };
        assert_eq!(
            assertion_text(&view, &block, false),
            Some(alloc::format!(
                "block {block_hash} stake tree idx 0: output {treasury_base_hash}:0: output is \
                 missing from utxo view"
            )),
            "without the agenda the treasurybase's output 0 must be a utxo"
        );

        let not_null = OutPoint {
            hash: Hash([0x99; 32]),
            index: 0,
            tree: 0,
        };
        let mut changed_tspend = block.stransactions[2].clone();
        changed_tspend.tx_in[0].previous_out_point = not_null;
        type Change = Box<dyn Fn(&mut MsgBlock, &mut UtxoView)>;
        let cases: Vec<(&str, Change, String)> = alloc::vec![
            (
                "a treasury spend's input is not the null outpoint",
                Box::new(move |block: &mut MsgBlock, _: &mut UtxoView| {
                    block.stransactions[2].tx_in[0].previous_out_point = not_null;
                }),
                alloc::format!(
                    "block {block_hash} stake tree idx 2: tx {}:0 spends non-null outpoint \
                     {not_null} (tree 0)",
                    changed_tspend.tx_hash()
                ),
            ),
            (
                "a treasury add's input is not spent",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.entries
                        .get_mut(&key(&ticket_input))
                        .expect("input")
                        .state = UTXO_STATE_MODIFIED;
                }),
                alloc::format!(
                    "block {block_hash} stake tree idx 1: tx {tadd}:0 spending input \
                     {ticket_input} (tree 0): spent state mismatch (entry false, want true)"
                ),
            ),
            (
                "a treasury add's change is missing",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.remove_entry(&stake_out(tadd, 1));
                }),
                alloc::format!(
                    "block {block_hash} stake tree idx 1: output {tadd}:1: output is missing \
                     from utxo view"
                ),
            ),
            (
                "a treasury spend's payment is missing",
                Box::new(move |_: &mut MsgBlock, view: &mut UtxoView| {
                    view.remove_entry(&stake_out(tspend, 1));
                }),
                alloc::format!(
                    "block {block_hash} stake tree idx 2: output {tspend}:1: output is missing \
                     from utxo view"
                ),
            ),
        ];
        for (name, change, want) in &cases {
            let mut changed_block = block.clone();
            let mut changed_view = view.clone();
            change(&mut changed_block, &mut changed_view);
            assert_eq!(
                assertion_text(&changed_view, &changed_block, true).as_deref(),
                Some(want.as_str()),
                "{name}"
            );
        }
    }

    /// Which of a block's outputs must be spent follows dcrd's map of
    /// the regular tree's spends, which the last spender of an output
    /// writes (`utxoviewpoint.go:651-677`, `:834-842`): an output of the
    /// regular tree is spent when that spender comes after its creator,
    /// and an output of the stake tree never is.  Validation refuses
    /// every block below before its view is built, so the views are laid
    /// out, or changed, here by hand.
    #[test]
    fn the_spent_state_an_output_needs_follows_its_last_spender() {
        let (external, external_entry) = sbss_external();
        let (other, other_entry) = ticket_external();
        let spending = |outpoint: OutPoint, value: i64, height: u32, index: u32| MsgTx {
            tx_in: alloc::vec![input_spending(outpoint, value, height, index)],
            tx_out: alloc::vec![op_true_out(value)],
            ..MsgTx::default()
        };
        let laid_out = |transactions: Vec<MsgTx>| {
            let (mut header, _) = BlockHeader::from_bytes(&[0u8; 180]).expect("zero header");
            header.height = ZERO_CONF_HEIGHT;
            header.vote_bits = 1;
            let mut coinbase = test_coinbase(0);
            coinbase.tx_out = alloc::vec![op_true_out(1_000)];
            let mut regular = alloc::vec![coinbase];
            regular.extend(transactions);
            let block = MsgBlock {
                header,
                transactions: regular,
                stransactions: Vec::new(),
            };
            let hashes = crate::blockhashes::BlockTxHashes::compute(&block);
            let mut view = UtxoView::new();
            for (outpoint, mut entry) in [
                (external, external_entry.clone()),
                (other, other_entry.clone()),
            ] {
                entry.spend();
                view.insert_entry(&outpoint, entry);
            }
            for (idx, (tx, hash)) in block.transactions.iter().zip(hashes.regular()).enumerate() {
                view.add_tx_outs_with_hash(
                    tx,
                    hash,
                    i64::from(ZERO_CONF_HEIGHT),
                    idx as u32,
                    false,
                );
            }
            for tx in &block.transactions[1..] {
                view.lookup_entry_mut(&tx.tx_in[0].previous_out_point)
                    .expect("spent output")
                    .spend();
            }
            (block, view)
        };

        // B's output is spent by A, which comes before B: since `08c5b039`
        // `assertTreeInputs` explicitly rejects regular inputs spending
        // outputs created at or after their position in the regular tree.
        let b = spending(external, 5_000, 100, 1);
        let b_out = origin_out(b.tx_hash(), 0);
        let a = spending(b_out, 5_000, ZERO_CONF_HEIGHT, 2);
        let a_hash = a.tx_hash();
        let (block, view) = laid_out(alloc::vec![a, b]);
        assert_eq!(
            assertion_text(&view, &block, false),
            Some(alloc::format!(
                "block {} regular tree idx 1: tx {a_hash}:0 spending input {b_out} (tree 0): \
                 input spends output created by tx idx 2 that is not earlier in the regular tree",
                block.header.block_hash()
            ))
        );

        // A's output is spent by P before A and by Q after it: P is
        // rejected first by `08c5b039`'s spend-order assertion.
        let a = spending(other, 3_000, 100, 2);
        let a_out = origin_out(a.tx_hash(), 0);
        let p = spending(a_out, 3_000, ZERO_CONF_HEIGHT, 2);
        let p_hash = p.tx_hash();
        let mut q = spending(a_out, 3_000, ZERO_CONF_HEIGHT, 2);
        q.tx_out[0].value = 2_999;
        let (block, view) = laid_out(alloc::vec![p, a, q]);
        assert_eq!(
            assertion_text(&view, &block, false),
            Some(alloc::format!(
                "block {} regular tree idx 1: tx {p_hash}:0 spending input {a_out} (tree 0): \
                 input spends output created by tx idx 2 that is not earlier in the regular tree",
                block.header.block_hash()
            ))
        );

        // The ticket's payment is spent by C after it, in the regular
        // tree, and the view holds it spent: an output of the stake tree
        // must be unspent whatever the regular tree spends.
        let mut block = asserted_block();
        let mut view = asserted_view(&block, &no_violation, &asserted_externals(), false);
        let ticket = crate::blockhashes::BlockTxHashes::compute(&block).stake()[0];
        let ticket_out = OutPoint {
            hash: ticket,
            index: 0,
            tree: 1,
        };
        let c = spending(ticket_out, 3_000, ZERO_CONF_HEIGHT, 0);
        let c_index = block.transactions.len() as u32;
        view.add_tx_outs_with_hash(
            &c,
            &c.tx_hash(),
            i64::from(ZERO_CONF_HEIGHT),
            c_index,
            false,
        );
        view.lookup_entry_mut(&ticket_out)
            .expect("the ticket's payment")
            .spend();
        block.transactions.push(c);
        assert_eq!(
            assertion_text(&view, &block, false),
            Some(alloc::format!(
                "block {} stake tree idx 0: output {ticket}:0: spent state mismatch (entry true, \
                 want false)",
                block.header.block_hash()
            ))
        );
    }

    /// The grandfathered spends are the assertion's one exception: in
    /// the view a grandfathered block leaves, the ticket's input is
    /// unspent and was created in the same block, which passes with the
    /// lookup and fails without it, as dcrd's comment says the
    /// assertion would have caught those spends.  The exception covers
    /// output 0 of the regular transaction the lookup names, spent from
    /// the stake tree, and nothing else (`utxoviewpoint.go:741-743`).
    #[test]
    fn the_grandfathered_spend_is_the_assertions_one_exception() {
        let (block, origin_hash) = sbss_block();
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(&block);
        let parent = stake_block(Vec::new());
        let (external, external_entry) = sbss_external();
        let backend = move |op: &OutPoint| (*op == external).then(|| external_entry.clone());
        let lookup = violation_at(SBSS_HEIGHT, origin_hash);
        let mut view = UtxoView::new();
        view.connect_block_with_lookup(
            &lookup,
            &block,
            &tx_hashes,
            &parent,
            |_| Ok(Vec::new()),
            &backend,
            None,
            false,
            false,
        )
        .expect("connect");

        let tx_types = crate::blockhashes::BlockTxTypes::compute(&block);
        view.assert_block_connected_with(
            &lookup,
            &block,
            &tx_hashes,
            &tx_types,
            &parent,
            false,
            false,
            &mut AssertScratch::default(),
        );

        let ticket = tx_hashes.stake()[0];
        let text = panic_text(|| {
            let mut v = view.clone();
            v.assert_block_connected_with(
                &no_violation,
                &block,
                &tx_hashes,
                &tx_types,
                &parent,
                false,
                false,
                &mut AssertScratch::default(),
            );
        });
        assert_eq!(
            text,
            alloc::format!(
                "block {} stake tree idx 0: tx {ticket}:0 spending input {origin_hash}:0 (tree 0): \
                 spent state mismatch (entry false, want true)",
                block.header.block_hash()
            )
        );

        // The exception is the stake tree's alone: a regular transaction
        // spending the same output, which the view holds unspent, fails.
        let mut regular_spend = block.clone();
        regular_spend.transactions.push(MsgTx {
            tx_in: alloc::vec![input_spending(
                origin_out(origin_hash, 0),
                3_000,
                SBSS_HEIGHT,
                1
            )],
            tx_out: alloc::vec![op_true_out(3_000)],
            ..MsgTx::default()
        });
        let spend_hashes = crate::blockhashes::BlockTxHashes::compute(&regular_spend);
        let spender = spend_hashes.regular()[2];
        let text = panic_text(|| {
            let mut v = view.clone();
            v.assert_block_connected_with(
                &lookup,
                &regular_spend,
                &spend_hashes,
                &crate::blockhashes::BlockTxTypes::compute(&regular_spend),
                &parent,
                false,
                false,
                &mut AssertScratch::default(),
            );
        });
        assert_eq!(
            text,
            alloc::format!(
                "block {} regular tree idx 2: tx {spender}:0 spending input {origin_hash}:0 \
                 (tree 0): spent state mismatch (entry false, want true)",
                block.header.block_hash()
            )
        );

        // Nor is any other output of the transaction the lookup names: a
        // ticket spending its output 1, which the view holds unspent,
        // fails with the lookup.
        let spending_instead = |outpoint: OutPoint, value: i64| {
            let mut changed = block.clone();
            changed.stransactions[0].tx_in[0] = input_spending(outpoint, value, SBSS_HEIGHT, 1);
            changed
        };
        let changed = spending_instead(origin_out(origin_hash, 1), 2_000);
        let changed_hashes = crate::blockhashes::BlockTxHashes::compute(&changed);
        let changed_ticket = changed_hashes.stake()[0];
        let text = panic_text(|| {
            let mut v = view.clone();
            v.assert_block_connected_with(
                &lookup,
                &changed,
                &changed_hashes,
                &crate::blockhashes::BlockTxTypes::compute(&changed),
                &parent,
                false,
                false,
                &mut AssertScratch::default(),
            );
        });
        assert_eq!(
            text,
            alloc::format!(
                "block {} stake tree idx 0: tx {changed_ticket}:0 spending input {origin_hash}:1 \
                 (tree 0): spent state mismatch (entry false, want true)",
                block.header.block_hash()
            )
        );

        // Nor is output 0 of the stake tree under that hash, given to the
        // view here unspent.
        let stake_out = OutPoint {
            hash: origin_hash,
            index: 0,
            tree: 1,
        };
        let mut stake_view = view.clone();
        stake_view.insert_entry(
            &stake_out,
            UtxoEntry::new(
                3_000,
                alloc::vec![0x51],
                SBSS_HEIGHT,
                1,
                0,
                false,
                false,
                TxType::Regular,
                None,
            ),
        );
        let changed = spending_instead(stake_out, 3_000);
        let changed_hashes = crate::blockhashes::BlockTxHashes::compute(&changed);
        let changed_ticket = changed_hashes.stake()[0];
        let text = panic_text(|| {
            let mut v = stake_view.clone();
            v.assert_block_connected_with(
                &lookup,
                &changed,
                &changed_hashes,
                &crate::blockhashes::BlockTxTypes::compute(&changed),
                &parent,
                false,
                false,
                &mut AssertScratch::default(),
            );
        });
        assert_eq!(
            text,
            alloc::format!(
                "block {} stake tree idx 0: tx {changed_ticket}:0 spending input {origin_hash}:0 \
                 (tree 1): spent state mismatch (entry false, want true)",
                block.header.block_hash()
            )
        );
    }

    /// A disconnect records every output it marks spent, whether it
    /// builds it or finds it in the view, and not the inputs it
    /// restores; a connect records nothing, a copy keeps the record and
    /// a commit clears it.  The block is `[coinbase, A, B]` with B
    /// spending A:0, connected over the external output and committed.
    #[test]
    fn a_disconnect_records_the_outputs_it_marks_spent_until_the_commit() {
        let (block, a_hash) = zero_conf_block(&[0]);
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(&block);
        let parent = stake_block(Vec::new());
        let (external, _) = sbss_external();
        let mut backend = external_backend();

        let mut view = UtxoView::new();
        let mut stxos = Vec::new();
        {
            let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();
            view.connect_block_with_lookup(
                &no_violation,
                &block,
                &tx_hashes,
                &parent,
                |_| Ok(Vec::new()),
                &resolve,
                Some(&mut stxos),
                false,
                false,
            )
            .expect("connect");
        }
        assert!(
            view.disconnected_outs.is_empty(),
            "a connect records nothing"
        );
        commit_to(&mut backend, &mut view);
        let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();

        let mut view = UtxoView::new();
        view.disconnect_block_with_lookup(
            &no_violation,
            &block,
            &parent,
            &stxos,
            &resolve,
            false,
            false,
        )
        .expect("disconnect");
        let b_hash = tx_hashes.regular()[2];
        let want: BTreeSet<UtxoKey> = [
            key(&origin_out(a_hash, 0)),
            key(&origin_out(a_hash, 1)),
            key(&origin_out(b_hash, 0)),
        ]
        .into_iter()
        .collect();
        assert_eq!(view.disconnected_outs, want, "A's and B's outputs");
        assert!(
            !view.disconnected_outs.contains(&key(&external)),
            "the input the disconnect restored is not recorded"
        );
        assert_eq!(
            view.clone().disconnected_outs,
            want,
            "a copy keeps the record"
        );
        drop(view.commit(no_cache_entry));
        assert!(view.disconnected_outs.is_empty(), "the commit clears it");
    }

    /// `c1f44ac6` & `1b65df19`: non-existence assertions catch spurious
    /// treasurybase, treasury-add, and provably-unspendable entries in
    /// the view, and `assert_block_disconnected` validates a disconnected
    /// view and rejects unspent removed outputs or spent restored inputs.
    #[test]
    fn non_existence_and_disconnect_assertions_panic_with_dcrds_texts() {
        let block = asserted_treasury_block();
        let mut view = asserted_view(&block, &no_violation, &asserted_externals(), true);
        let block_hash = block.header.block_hash();
        let hashes = crate::blockhashes::BlockTxHashes::compute(&block);
        let (tbase, tadd) = (hashes.stake()[0], hashes.stake()[1]);

        let dummy_entry = UtxoEntry::new(
            1,
            alloc::vec![0x51],
            ZERO_CONF_HEIGHT,
            0,
            0,
            false,
            false,
            TxType::Regular,
            None,
        );
        // Spurious treasurybase output in view panics.
        let mut v = view.clone();
        v.insert_entry(
            &OutPoint {
                hash: tbase,
                index: 0,
                tree: 1,
            },
            dummy_entry.clone(),
        );
        assert_eq!(
            assertion_text(&v, &block, true),
            Some(alloc::format!(
                "block {block_hash} stake tree idx 0: output {tbase}:0: unexpected treasurybase \
                 output exists in utxo view"
            ))
        );

        // Spurious treasury-add output 0 in view panics.
        let mut v = view.clone();
        v.insert_entry(
            &OutPoint {
                hash: tadd,
                index: 0,
                tree: 1,
            },
            dummy_entry.clone(),
        );
        assert_eq!(
            assertion_text(&v, &block, true),
            Some(alloc::format!(
                "block {block_hash} stake tree idx 1: output {tadd}:0: treasury add output \
                 exists in utxo view"
            ))
        );

        // Spurious unspendable output (tspend OP_RETURN output 0) panics.
        let tspend = hashes.stake()[2];
        let mut v = view.clone();
        v.insert_entry(
            &OutPoint {
                hash: tspend,
                index: 0,
                tree: 1,
            },
            dummy_entry,
        );
        assert_eq!(
            assertion_text(&v, &block, true),
            Some(alloc::format!(
                "block {block_hash} stake tree idx 2: output {tspend}:0: unspendable output \
                 exists in utxo view"
            ))
        );

        // Disconnect assertion (`1b65df19`): connect then disconnect
        // `asserted_block` and verify `assert_block_disconnected` passes,
        // and panics when a restored input is still spent or a removed
        // output is still unspent.
        let block = asserted_block();
        let parent = stake_block(Vec::new());
        let mut backend: BTreeMap<OutPointKey, UtxoEntry> = asserted_externals()
            .into_iter()
            .map(|(op, e)| ((op.hash.0, op.index, op.tree), e))
            .collect();
        let mut stxos = Vec::new();
        let tx_hashes = crate::blockhashes::BlockTxHashes::compute(&block);
        let tx_types = crate::blockhashes::BlockTxTypes::compute(&block);
        view = UtxoView::new();
        {
            let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();
            view.connect_block_with_lookup(
                &no_violation,
                &block,
                &tx_hashes,
                &parent,
                |_| Ok(Vec::new()),
                &resolve,
                Some(&mut stxos),
                false,
                false,
            )
            .expect("connect");
        }
        commit_to(&mut backend, &mut view);
        let resolve = |op: &OutPoint| backend.get(&(op.hash.0, op.index, op.tree)).cloned();
        let mut disc_view = UtxoView::new();
        disc_view
            .disconnect_block_with_lookup(
                &no_violation,
                &block,
                &parent,
                &stxos,
                &resolve,
                false,
                false,
            )
            .expect("disconnect");
        disc_view.assert_block_disconnected_with(
            &no_violation,
            &block,
            &tx_hashes,
            &tx_types,
            &parent,
            false,
            false,
            &mut AssertScratch::default(),
        );

        let (external, _) = sbss_external();
        let mut broken = disc_view.clone();
        broken
            .entries
            .get_mut(&key(&external))
            .expect("restored input")
            .spend();
        let text = panic_text(|| {
            broken.assert_block_disconnected_with(
                &no_violation,
                &block,
                &tx_hashes,
                &tx_types,
                &parent,
                false,
                false,
                &mut AssertScratch::default(),
            );
        });
        assert_eq!(
            text,
            alloc::format!(
                "block {} regular tree idx 1: tx {}:0 spending input {external} (tree 0): spent \
                 state mismatch (entry true, want false)",
                block.header.block_hash(),
                tx_hashes.regular()[1]
            )
        );
    }

    #[test]
    fn has_same_block_regular_spend_detects_intra_block_spends_only() {
        let mut scratch = TxHashSet::default();
        let coinbase = MsgTx {
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash::ZERO,
                    index: u32::MAX,
                    tree: 0,
                },
                ..TxIn::default()
            }],
            ..MsgTx::default()
        };
        let tx1 = MsgTx {
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x11; 32]),
                    index: 0,
                    tree: 0,
                },
                ..TxIn::default()
            }],
            ..MsgTx::default()
        };
        let tx1_hash = tx1.tx_hash();
        let tx2_external = MsgTx {
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0x22; 32]),
                    index: 0,
                    tree: 0,
                },
                ..TxIn::default()
            }],
            ..MsgTx::default()
        };
        let tx2_same_block = MsgTx {
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: tx1_hash,
                    index: 0,
                    tree: 0,
                },
                ..TxIn::default()
            }],
            ..MsgTx::default()
        };

        let header = dcroxide_wire::BlockHeader::from_bytes(&[0u8; 180])
            .expect("zero header")
            .0;
        let normal_block = MsgBlock {
            header,
            transactions: vec![coinbase.clone(), tx1.clone(), tx2_external],
            stransactions: Vec::new(),
        };
        let normal_hashes: Vec<Hash> = normal_block
            .transactions
            .iter()
            .map(MsgTx::tx_hash)
            .collect();
        assert!(!has_same_block_regular_spend(
            &normal_block,
            &normal_hashes,
            &mut scratch
        ));

        let chained_block = MsgBlock {
            header,
            transactions: vec![coinbase, tx1, tx2_same_block],
            stransactions: Vec::new(),
        };
        let chained_hashes: Vec<Hash> = chained_block
            .transactions
            .iter()
            .map(MsgTx::tx_hash)
            .collect();
        assert!(has_same_block_regular_spend(
            &chained_block,
            &chained_hashes,
            &mut scratch
        ));
    }
}
