// SPDX-License-Identifier: ISC

//! The transaction memory pool from dcrd's `internal/mempool`
//! `mempool.go`: the main, orphan, and stage pools with their
//! outpoint indexes, vote and treasury spend tracking, the full
//! acceptance gauntlet (`maybeAcceptTransaction`), orphan processing,
//! and the pruning surface.  The mining view, the exists-address hook,
//! the vote receiver, and the fee estimator hook are wired as optional
//! sinks the daemon installs; dcrd's locks are unnecessary under Rust
//! ownership.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use dcroxide_blockchain::sequencelock::SequenceLock;
use dcroxide_blockchain::utxoview::UtxoView;
use dcroxide_blockchain::validate::{
    AgendaFlags, check_transaction, check_transaction_inputs, count_total_sig_ops, is_expired_tx,
    sequence_lock_active, validate_transaction_scripts_with_hash, verify_tspend_signature,
};
use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_stake::TxType;
use dcroxide_standalone::{SubsidyCache, SubsidySplitVariant};
use dcroxide_txscript::ScriptFlags;
use dcroxide_wire::{BlockHeader, MsgTx, OutPoint};

use crate::error::{
    ErrorKind, PoolError, RuleError, chain_rule_error, tx_rule_error, wrap_tx_rule_error,
};
use crate::log::{Logger, debugf, pick_noun, tracef};
use crate::policy::calc_min_required_tx_relay_fee;
use crate::{check_inputs_standard, check_transaction_standard};
use dcroxide_mining::TxMiningView;
pub use dcroxide_mining::{TxDesc, UNMINED_HEIGHT, VoteDesc};

/// The factor that fees per kB are disallowed above the minimum
/// transaction fee (dcrd `maxRelayFeeMultiplier`).
const MAX_RELAY_FEE_MULTIPLIER: i64 = 10000;

/// The maximum number of blocks ahead of the current best chain tip that
/// a vote is allowed to reference (dcrd `maxFutureVoteAge`,
/// `mempool.go:34-43`).
///
/// A legitimate vote on a block beyond the tip should normally be only one
/// block ahead, when it arrives before the block's announcement has been
/// seen or fully processed; the larger limit leaves room for latency, poor
/// connectivity and slow processing.
const MAX_FUTURE_VOTE_AGE: i64 = 5;

/// The maximum number of vote double spends allowed in the pool (dcrd
/// `maxVoteDoubleSpends`).
const MAX_VOTE_DOUBLE_SPENDS: usize = 5;

/// The number of blocks to pass in terms of height before old tickets
/// are pruned (dcrd `heightDiffToPruneTicket`).
const HEIGHT_DIFF_TO_PRUNE_TICKET: i64 = 288;

/// The number of blocks to pass in terms of height before votes are
/// pruned (dcrd `heightDiffToPruneVotes`): a vote transaction counts from
/// the height it was accepted at, and the metadata of a block's votes
/// from the height the first of them claims
/// ([`VoteTracker::prune_old_votes`]).
const HEIGHT_DIFF_TO_PRUNE_VOTES: i64 = 10;

/// The maximum amount of time an orphan is allowed to stay in the
/// orphan pool before it expires, in nanoseconds (dcrd `orphanTTL`).
const ORPHAN_TTL_NANOS: i64 = 15 * 60 * 1_000_000_000;

/// The minimum amount of time between scans of the orphan pool to
/// evict expired transactions, in nanoseconds (dcrd
/// `orphanExpireScanInterval`).
const ORPHAN_EXPIRE_SCAN_INTERVAL_NANOS: i64 = 5 * 60 * 1_000_000_000;

/// The maximum number of concurrent treasury spends allowed in the
/// mempool (dcrd `MempoolMaxConcurrentTSpends`).
pub const MEMPOOL_MAX_CONCURRENT_TSPENDS: usize = 7;

/// The null block index sentinel (wire `NullBlockIndex`).
const NULL_BLOCK_INDEX: u32 = 0xffffffff;

/// An identifier for tagging orphan transactions, commonly a peer ID
/// (dcrd `Tag`).
pub type Tag = u64;

/// The chain state and callbacks the pool needs, standing in for the
/// closures of dcrd's mempool `Config` (the fee estimator and
/// notification callbacks are integration plumbing and are not part
/// of this interface; the exists address index attaches through
/// [`UnconfirmedAddrIndexer`]).
pub trait PoolChain {
    /// The stake difficulty for the block after the current best block
    /// (dcrd `Config.NextStakeDifficulty`).
    fn next_stake_difficulty(&self) -> Result<i64, String>;
    /// Unspent output information for the transaction's inputs and its
    /// own outputs from the point of view of the main chain tip (dcrd
    /// `Config.FetchUtxoView`).
    fn fetch_utxo_view(
        &self,
        tx: &MsgTx,
        tx_hash: &Hash,
        tree: i8,
        tree_valid: bool,
    ) -> Result<UtxoView, String>;
    /// Atomically inspect the current tip hash with `is_disapproved` and
    /// fetch the matching UTXO view under one chain lock so disapproval
    /// cannot invert across a concurrent block connect.
    fn fetch_utxo_view_for_tip(
        &self,
        tx: &MsgTx,
        tx_hash: &Hash,
        tree: i8,
        is_disapproved: &dyn Fn(&Hash) -> bool,
    ) -> Result<UtxoView, String> {
        let known_disapproved = is_disapproved(&self.best_hash());
        self.fetch_utxo_view(tx, tx_hash, tree, !known_disapproved)
    }
    /// The current best block hash (dcrd `Config.BestHash`).
    fn best_hash(&self) -> Hash;
    /// The current best block height (dcrd `Config.BestHeight`).
    fn best_height(&self) -> i64;
    /// The winning tickets for the given block hash: the tickets the
    /// lottery selected to vote on it (dcrd
    /// `Config.WinningTicketsByHash`, which `newServer` answers from
    /// `LotteryDataForBlock`, `server.go:4082-4088`).  An error is a plain
    /// failure, never a rule violation.
    fn winning_tickets_by_hash(&self, hash: &Hash) -> Result<Vec<Hash>, String>;
    /// The header for the given block hash, from the main chain or any
    /// side chain, or `None` when the chain does not know the block (dcrd
    /// `Config.HeaderByHash`).
    ///
    /// dcrd's real lookup answers from the block index and fails only
    /// with `ErrUnknownBlock` (`internal/blockchain/chain.go:1676-1683`),
    /// so `None` is that failure; the pool has no other one to tell apart.
    fn header_by_hash(&self, hash: &Hash) -> Option<BlockHeader>;
    /// The median time of the current chain tip as unix seconds (dcrd
    /// `Config.PastMedianTime`).
    fn past_median_time(&self) -> i64;
    /// The sequence lock for the transaction using the given view
    /// (dcrd `Config.CalcSequenceLock`).
    fn calc_sequence_lock(
        &self,
        tx: &MsgTx,
        tx_hash: &Hash,
        view: &UtxoView,
    ) -> Result<SequenceLock, PoolError>;
    /// Whether the treasury agenda is active (dcrd
    /// `Config.IsTreasuryAgendaActive`).
    fn is_treasury_agenda_active(&self) -> Result<bool, String>;
    /// Whether the automatic ticket revocations agenda is active (dcrd
    /// `Config.IsAutoRevocationsAgendaActive`).
    fn is_auto_revocations_agenda_active(&self) -> Result<bool, String>;
    /// Whether the modified subsidy split agenda is active (dcrd
    /// `Config.IsSubsidySplitAgendaActive`).
    fn is_subsidy_split_agenda_active(&self) -> Result<bool, String>;
    /// Whether the modified subsidy split round 2 agenda is active
    /// (dcrd `Config.IsSubsidySplitR2AgendaActive`).
    fn is_subsidy_split_r2_agenda_active(&self) -> Result<bool, String>;
    /// Read all four agenda activation flags atomically against one
    /// consistent tip.
    fn agenda_flags(&self) -> Result<AgendaFlags, String> {
        let mut flags = AgendaFlags::EXPLICIT_VER_UPGRADES.0;
        if self.is_treasury_agenda_active()? {
            flags |= AgendaFlags::TREASURY_ENABLED.0;
        }
        if self.is_auto_revocations_agenda_active()? {
            flags |= AgendaFlags::AUTO_REVOCATIONS_ENABLED.0;
        }
        if self.is_subsidy_split_agenda_active()? {
            flags |= AgendaFlags::SUBSIDY_SPLIT_ENABLED.0;
        }
        if self.is_subsidy_split_r2_agenda_active()? {
            flags |= AgendaFlags::SUBSIDY_SPLIT_R2_ENABLED.0;
        }
        Ok(AgendaFlags(flags))
    }
    /// An error when the given treasury spend was mined on an ancestor
    /// block (dcrd `Config.TSpendMinedOnAncestor`).
    fn tspend_mined_on_ancestor(&self, tspend: &Hash) -> Result<(), String>;
    /// The script verification flags for the block after the current
    /// best block (dcrd `Policy.StandardVerifyFlags`).
    fn standard_verify_flags(&self) -> Result<ScriptFlags, String>;
    /// The current wall clock as unix seconds (dcrd's direct
    /// `time.Now()` calls where the result is kept or reported as a
    /// Unix time, injected for determinism).
    fn now_unix(&self) -> i64;
    /// A monotonic clock reading in nanoseconds from an arbitrary
    /// origin: the monotonic half of dcrd's `time.Now()`, which the
    /// orphan expiration compares (`expiration: time.Now().Add(orphanTTL)`
    /// and `now.After(otx.expiration)` over two `time.Now()` readings,
    /// `internal/mempool/mempool.go:554-566, :612`), so a wall-clock
    /// step moves neither the orphan TTL nor the expiry-scan interval.
    /// Injected for determinism, like [`PoolChain::now_unix`].
    fn now_mono_nanos(&self) -> i64;
    /// A random draw, standing in for the per-process randomness of
    /// Go's map iteration order.
    ///
    /// dcrd reaches for that randomness implicitly, by taking the first
    /// entry of a `range` over a map; this port stores the same data in
    /// ordered containers, so the equivalent unpredictability has to be
    /// asked for.  It is injected rather than drawn in-crate to keep
    /// this crate free of an entropy dependency and to leave the draw
    /// deterministic under test.  Production implementations must use a
    /// CSPRNG: see `TxPool::limit_num_orphans` for what an attacker
    /// does with a predictable draw.
    ///
    /// Both consumers reduce this by modulo, so the contract is on the
    /// whole value rather than on its high half: every bit must be
    /// unpredictable.  Nothing in this crate rejects a draw, so no
    /// return value is forbidden and a scripted implementation cannot
    /// stall a caller -- which is what the `PoolChain` doubles in this
    /// crate's tests and in `tests/common/mod.rs` rely on.  A reduction
    /// that rejected and redrew (dcrd's `Uint64N`,
    /// `crypto/rand/uniform.go:143-145`) would not terminate against a
    /// constant source for any non-power-of-two bound, and the default
    /// `max_orphan_txs` of 100 is not one.
    fn random_u64(&self) -> u64;
    /// The chain's shared signature verification cache, threaded into
    /// the acceptance-path script validation so successful mempool
    /// verifications are reused when the block connects (dcrd wires
    /// `s.sigCache` into `mempool.Config.SigCache`).  Defaults to no
    /// cache, which verifies every signature directly.
    fn sig_cache(&self) -> Option<Arc<dcroxide_txscript::SigCache>> {
        None
    }
}

/// The mempool policy configuration (dcrd `Policy`; the standard
/// verify flags closure lives on [`PoolChain`] and the ancestor
/// tracking toggle belongs to the mining view).
#[derive(Clone, Debug)]
pub struct Policy {
    /// Whether to accept non-standard transactions (dcrd
    /// `AcceptNonStd`).
    pub accept_non_std: bool,
    /// The maximum number of orphan transactions that can be queued
    /// (dcrd `MaxOrphanTxs`).
    pub max_orphan_txs: i64,
    /// The maximum size allowed for orphan transactions (dcrd
    /// `MaxOrphanTxSize`).
    pub max_orphan_tx_size: i64,
    /// The maximum number of signature operations in a single
    /// transaction (dcrd `MaxSigOpsPerTx`).
    pub max_sig_ops_per_tx: i64,
    /// The minimum transaction fee in atoms per 1000 bytes (dcrd
    /// `MinRelayTxFee`).
    pub min_relay_tx_fee: i64,
    /// Whether votes on old blocks are admitted and relayed (dcrd
    /// `AllowOldVotes`).
    pub allow_old_votes: bool,
    /// The number of blocks from the next block height for which votes
    /// are accepted when old votes are disallowed (dcrd `MaxVoteAge`).
    pub max_vote_age: u16,
    /// Whether the mining view tracks transaction relationships in
    /// the mempool (dcrd `EnableAncestorTracking`).
    pub enable_ancestor_tracking: bool,
}

/// An orphan transaction with its eviction metadata (dcrd
/// `orphanTx`).
#[derive(Clone)]
struct OrphanTx {
    tx: Arc<MsgTx>,
    tx_hash: Hash,
    tag: Tag,
    /// The monotonic reading after which the orphan expires
    /// ([`PoolChain::now_mono_nanos`]).
    expiration_mono: i64,
    /// The orphan's position in the pool's eviction slots, which the
    /// random eviction draws from ([`TxPool::limit_num_orphans`]).
    slot: usize,
}

/// A map key for outpoints.
type OutKey = ([u8; 32], u32, i8);

fn out_key(op: &OutPoint) -> OutKey {
    (op.hash.0, op.index, op.tree)
}

/// One pending transaction in the iterative redeemer cascade of
/// [`TxPool::remove_transaction`], holding exactly the state a
/// recursive call frame would have: which transaction is to be
/// removed once its outputs have all been scanned, and how far the
/// scan has progressed.
struct RemovalFrame {
    /// The hash of the transaction this frame removes.
    tx_hash: Hash,
    /// The tree its outputs live in, from its transaction type.
    tree: i8,
    /// The number of outputs to scan for redeemers.
    num_outputs: u32,
    /// The next output index to scan.
    next_output: u32,
}

impl RemovalFrame {
    /// A frame positioned at the first output of the transaction.
    fn new(tx: &MsgTx, tx_hash: &Hash) -> RemovalFrame {
        let tx_type = dcroxide_stake::determine_tx_type(tx);
        RemovalFrame {
            tx_hash: *tx_hash,
            tree: tree_for_type(tx_type),
            num_outputs: tx.tx_out.len() as u32,
            next_output: 0,
        }
    }
}

/// One pending orphan in the iterative redeemer cascade of
/// [`TxPool::remove_orphan`]: the output scan of a [`RemovalFrame`]
/// plus the redeemers of the output scanned last that are still to be
/// removed, which is the loop state a recursive call frame of dcrd's
/// `removeOrphan` holds.
struct OrphanRemovalFrame {
    /// The orphan and how far the scan of its outputs has progressed.
    scan: RemovalFrame,
    /// The orphans redeeming the output scanned last, not yet removed,
    /// in reverse visiting order.
    redeemers: Vec<Hash>,
}

impl OrphanRemovalFrame {
    /// A frame positioned at the first output of the orphan.
    fn new(otx: &OrphanTx) -> OrphanRemovalFrame {
        OrphanRemovalFrame {
            scan: RemovalFrame::new(&otx.tx, &otx.tx_hash),
            redeemers: Vec::new(),
        }
    }
}

/// The transaction tree for the given transaction type.
fn tree_for_type(tx_type: TxType) -> i8 {
    if tx_type == TxType::Regular {
        dcroxide_wire::TX_TREE_REGULAR
    } else {
        dcroxide_wire::TX_TREE_STAKE
    }
}

/// The optional fee-estimator hook (dcrd mempool `Config`'s
/// `AddTxToFeeEstimation`/`RemoveTxFromFeeEstimation` closures): the
/// pool notifies the estimator as transactions enter and leave the
/// mempool.
pub trait FeeEstimatorSink: Send {
    /// Record a transaction added to the mempool (dcrd
    /// `AddMemPoolTransaction`).
    fn add_mem_pool_transaction(&mut self, tx_hash: &Hash, fee: i64, size: i64, tx_type: TxType);
    /// Record a transaction removed from the mempool (dcrd
    /// `RemoveMemPoolTransaction`).
    fn remove_mem_pool_transaction(&mut self, tx_hash: &Hash);
}

/// The optional exists-address index hook (dcrd mempool `Config`'s
/// `ExistsAddrIndex` field): the pool records every added unconfirmed
/// transaction's addresses when the index is enabled.
pub trait UnconfirmedAddrIndexer: Send {
    /// Record the unconfirmed transaction's addresses (dcrd
    /// `AddUnconfirmedTx`).
    fn add_unconfirmed_tx(&mut self, tx: &MsgTx);
}

/// The mixpool's view of which outpoints are reserved by a current pair
/// request and which are controlled by a misbehaving mixing peer (dcrd's
/// mempool config carrying `NonMixSpendsPairRequest` and
/// `MisbehavingMixSpend`, `mempool.go:181-188`).
///
/// `None` on the pool means "no" to both, matching dcrd's nil-closure
/// guards at `mempool.go:1549` and `:1557`.  dcrd's two closures can be
/// nil independently, but `newServer` always sets both
/// (`server.go:4129-4134`), so one probe answers both questions.
///
/// **Lock order.** The implementation takes the mixpool lock, and the pool
/// calls it while holding its own, creating a tx-pool -> mixpool edge. The
/// reverse edge must not exist: `chainntfns.rs:23-28` records that the
/// mixpool never calls into the tx pool while holding its own lock, and
/// RVW-001's fix (consulting mempool spentness during pair-request
/// acceptance) must therefore do so BEFORE taking the mixpool lock, which
/// is also how dcrd structures it -- `checkAcceptPR` runs ahead of
/// `p.mtx.Lock()` at `mixpool.go:1222-1227`.
pub trait MixpoolProbe: Send {
    /// Whether a NON-mix transaction spends an outpoint a current pair
    /// request depends on (dcrd `NonMixSpendsPairRequest`).
    fn non_mix_spends_pair_request(&self, tx: &MsgTx) -> bool;

    /// Whether a transaction that is not a known mix transaction spends
    /// an outpoint flagged for mixing misbehavior (dcrd
    /// `MisbehavingMixSpend`, wired to the observer's `MisbehavingTx`).
    fn misbehaving_mix_spend(&self, tx: &MsgTx) -> bool;
}

/// The optional tspend-received hook (dcrd mempool `Config`'s
/// `OnTSpendReceived` callback, wired to the RPC server's
/// `NotifyTSpend`): the pool forwards every accepted treasury spend so
/// subscribed websocket clients get their `tspendnew` notification.
pub trait TSpendReceiver: Send {
    /// A treasury spend was accepted into the pool (dcrd's
    /// `OnTSpendReceived` firing `rpcServer.NotifyTSpend`).
    fn tspend_received(&mut self, tspend: &MsgTx);
}

/// The optional vote-received hook (dcrd mempool `Config`'s
/// `OnVoteReceived` callback, wired to the background template
/// generator's `VoteReceived`): the pool forwards every accepted vote
/// so the generator can react to it as votes propagate.
pub trait VoteReceiver: Send {
    /// A vote (SSGen) was accepted into the pool (dcrd's
    /// `OnVoteReceived` firing `s.bg.VoteReceived`).
    fn vote_received(&mut self, vote: &MsgTx);
}

/// Shuffle in place with Fisher-Yates, drawing from `draw`.
///
/// Used for the trial order of rival orphans; see the call site for why
/// the order must not follow hash order.  Fewer than two elements need
/// no draw, so a caller with nothing to decide costs nothing.
///
/// The index is reduced by modulo, and that is not a shortfall against
/// upstream: dcrd orders these by ranging over a Go map and reduces
/// nothing.  What is required is that every rival can reach the front
/// and that no submitter can predict which does.  Modulo over a CSPRNG
/// draw supplies both, costs exactly one draw per position, and --
/// unlike `crypto/rand`'s multiply-shift
/// (`crypto/rand/uniform.go:102-148`) -- never rejects, so a constant
/// draw source terminates here.  Every `PoolChain` double in this
/// repository is such a source.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "i < items.len() <= isize::MAX, so i as u64 + 1 neither overflows nor is zero"
)]
fn shuffle_trial_order<T>(items: &mut [T], mut draw: impl FnMut() -> u64) {
    for i in (1..items.len()).rev() {
        let j = (draw() % (i as u64 + 1)) as usize;
        items.swap(i, j);
    }
}

/// The metadata of the recently accepted votes on one block (dcrd
/// `trackedVotes`, `mempool.go:258-265`).
#[derive(Clone, Debug)]
struct TrackedVotes {
    /// The known good height of the block: the height the first vote
    /// tracked for it claims, which `check_vote_block` has compared with
    /// the block's header by then (dcrd `blockHeight`).
    block_height: i64,
    /// The metadata of the votes, one per ticket, in acceptance order.
    votes: Vec<VoteDesc>,
}

/// The metadata of votes that may or may not also be in the pool, keyed
/// by the block they vote on (dcrd `voteTracker`, `mempool.go:267-396`).
///
/// It is not kept in sync with pool membership, as in dcrd: code outside
/// the pool looks recent votes up by block hash whatever their current
/// membership, and [`TxPool::check_vote_double_spend`] checks membership
/// itself.  An entry lives until the stake pruning runs at a height more
/// than [`HEIGHT_DIFF_TO_PRUNE_VOTES`] past the one its first vote
/// claims.  dcrd guards the tracker with its own lock; here it sits under
/// the pool's.
#[derive(Clone, Debug, Default)]
struct VoteTracker {
    votes: BTreeMap<[u8; 32], TrackedVotes>,
}

impl VoteTracker {
    /// Track the vote for the block it votes on, unless a vote by the
    /// same ticket is already tracked for that block (dcrd `AddVote`).
    fn add_vote(&mut self, vote: &MsgTx, vote_hash: &Hash, logger: Option<&Logger>) {
        let (voted_hash, voted_height) = dcroxide_stake::ssgen_block_voted_on(vote);
        let ticket_hash = vote.tx_in[1].previous_out_point.hash;

        // Nothing to do if a vote for the ticket is already known.
        if self
            .votes
            .get(&voted_hash.0)
            .is_some_and(|tracked| tracked.votes.iter().any(|vt| vt.ticket_hash == ticket_hash))
        {
            return;
        }

        // The first vote tracked for a block records its height.
        let tracked = self
            .votes
            .entry(voted_hash.0)
            .or_insert_with(|| TrackedVotes {
                block_height: i64::from(voted_height),
                votes: Vec::new(),
            });
        let vote_bits = dcroxide_stake::ssgen_vote_bits(vote);
        let approves_parent = vote_bits & 0x0001 != 0;
        tracked.votes.push(VoteDesc {
            vote_hash: *vote_hash,
            ticket_hash,
            approves_parent,
        });

        let approves = if approves_parent { "yes" } else { "no" };
        debugf(
            logger,
            format_args!(
                "Accepted {approves} vote {vote_hash} for block hash {voted_hash} (height \
                 {voted_height})"
            ),
        );
    }

    /// The metadata tracked for the block, empty when none is.
    fn votes_on(&self, block_hash: &Hash) -> &[VoteDesc] {
        self.votes
            .get(&block_hash.0)
            .map_or(&[], |tracked| tracked.votes.as_slice())
    }

    /// Drop the metadata of every block whose first vote claims a height
    /// more than [`HEIGHT_DIFF_TO_PRUNE_VOTES`] below the given height
    /// (dcrd `PruneOldVotes`), logging each block's at debug as dcrd
    /// does; dcrd ranges over a Go map, so its lines come in no set
    /// order, and these in hash order.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "block_height is a u32 claimed height widened to i64, so adding 10 cannot overflow"
    )]
    fn prune_old_votes(&mut self, height: i64, logger: Option<&Logger>) {
        self.votes.retain(|block_hash, tracked| {
            let keep = tracked.block_height + HEIGHT_DIFF_TO_PRUNE_VOTES >= height;
            if !keep {
                debugf(
                    logger,
                    format_args!(
                        "Pruning {} tracked votes for block {} (height {})",
                        tracked.votes.len(),
                        Hash(*block_hash),
                        tracked.block_height
                    ),
                );
            }
            keep
        });
    }
}

/// The transaction memory pool (dcrd `TxPool`).
pub struct TxPool<C: PoolChain> {
    /// The chain backend.
    pub chain: C,
    /// The pool policy.
    pub policy: Policy,
    params: Params,
    subsidy_cache: SubsidyCache<Params>,
    last_updated_unix: i64,

    pool: BTreeMap<[u8; 32], Arc<TxDesc>>,
    /// Stake transactions (`SStx`, `SSGen`, `SSRtx`) currently in `pool` so
    /// per-block stake pruning skips scanning regular transactions.
    pool_stake_txs: BTreeSet<[u8; 32]>,
    /// Transactions in `pool` with a nonzero `expiry`, ordered by
    /// `(expiry, tx_hash)` so per-block expiry pruning is O(expired) instead
    /// of cloning and scanning the whole mempool.
    pool_expiring: BTreeSet<(u32, [u8; 32])>,
    /// Number of votes currently in `pool` spending each ticket outpoint.
    pool_votes_by_ticket: BTreeMap<OutKey, usize>,
    /// Number of revocations currently in `pool` spending each ticket outpoint.
    pool_revocations_by_ticket: BTreeMap<OutKey, usize>,
    orphans: BTreeMap<[u8; 32], OrphanTx>,
    /// The hashes of the orphans in `orphans`, one slot each, so the
    /// random eviction picks its victim by index in constant time where
    /// walking the ordered map to an index is linear (dcrd takes the
    /// first entry of a Go map `range`, also constant time).
    orphan_slots: Vec<[u8; 32]>,
    orphans_by_prev: BTreeMap<OutKey, BTreeMap<[u8; 32], Arc<MsgTx>>>,
    outpoints: BTreeMap<OutKey, Arc<TxDesc>>,
    staged: BTreeMap<[u8; 32], Arc<TxDesc>>,
    /// Stake transactions (`SStx`, `SSGen`, `SSRtx`) currently in `staged`.
    staged_stake_txs: BTreeSet<[u8; 32]>,
    /// Transactions in `staged` with a nonzero `expiry`, ordered by
    /// `(expiry, tx_hash)`.
    staged_expiring: BTreeSet<(u32, [u8; 32])>,
    staged_outpoints: BTreeMap<OutKey, Arc<TxDesc>>,
    transient: BTreeMap<[u8; 32], MsgTx>,
    mining_view: TxMiningView,
    vote_track: VoteTracker,
    tspends: BTreeSet<[u8; 32]>,
    /// The monotonic reading after which the next orphan expiry scan may
    /// run ([`PoolChain::now_mono_nanos`]).
    next_expire_scan_mono: i64,
    exists_addr_index: Option<Box<dyn UnconfirmedAddrIndexer>>,
    vote_receiver: Option<Box<dyn VoteReceiver>>,
    tspend_receiver: Option<Box<dyn TSpendReceiver>>,
    fee_estimator: Option<Box<dyn FeeEstimatorSink>>,
    mixpool_probe: Option<Box<dyn MixpoolProbe>>,
    /// The height a block event's maintenance stamps on the descriptors
    /// it creates, in place of the chain's best height (see
    /// [`TxPool::with_event_height`]).
    event_height: Option<i64>,
    /// The package logger (see [`TxPool::set_logger`]); `None` logs
    /// nothing, dcrd's `slog.Disabled` default.
    logger: Option<Logger>,
}

impl<C: PoolChain> TxPool<C> {
    /// A new memory pool for validating and storing standalone
    /// transactions until they are mined into a block (dcrd `New`).
    pub fn new(chain: C, policy: Policy, params: &Params) -> TxPool<C> {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "now_mono_nanos counts nanoseconds from a process-wide origin, so it stays below i64::MAX - ORPHAN_EXPIRE_SCAN_INTERVAL_NANOS for about 292 years of uptime"
        )]
        let next_expire_scan_mono = chain.now_mono_nanos() + ORPHAN_EXPIRE_SCAN_INTERVAL_NANOS;
        let mining_view = TxMiningView::new(policy.enable_ancestor_tracking);
        TxPool {
            chain,
            policy,
            params: params.clone(),
            subsidy_cache: SubsidyCache::new(params.clone()),
            last_updated_unix: 0,
            pool: BTreeMap::new(),
            pool_stake_txs: BTreeSet::new(),
            pool_expiring: BTreeSet::new(),
            pool_votes_by_ticket: BTreeMap::new(),
            pool_revocations_by_ticket: BTreeMap::new(),
            orphans: BTreeMap::new(),
            orphan_slots: Vec::new(),
            orphans_by_prev: BTreeMap::new(),
            outpoints: BTreeMap::new(),
            staged: BTreeMap::new(),
            staged_stake_txs: BTreeSet::new(),
            staged_expiring: BTreeSet::new(),
            staged_outpoints: BTreeMap::new(),
            transient: BTreeMap::new(),
            mining_view,
            vote_track: VoteTracker::default(),
            tspends: BTreeSet::new(),
            next_expire_scan_mono,
            exists_addr_index: None,
            vote_receiver: None,
            tspend_receiver: None,
            fee_estimator: None,
            mixpool_probe: None,
            event_height: None,
            logger: None,
        }
    }

    /// Install the package logger the pool logs through (dcrd
    /// `mempool.UseLogger`, which the daemon calls with its `TXMP` logger
    /// at init, `log.go:91`).  Until one is installed the pool logs
    /// nothing, as dcrd's `slog.Disabled` package default does.
    pub fn set_logger(&mut self, logger: Logger) {
        self.logger = Some(logger);
    }

    /// Run `f` with the descriptors of the transactions the pool accepts
    /// recording `height` rather than the chain's current best height.
    ///
    /// dcrd runs its block-notification handlers with the chain tip at
    /// the block the event produced -- the block itself for a connect,
    /// its parent for a disconnect (`internal/blockchain/chain.go:735,
    /// :764` and `:917, :932`) -- so a transaction a handler admits
    /// records that height (`mp.newTxDesc(tx, txType, bestHeight, ...)`,
    /// `internal/mempool/mempool.go:1936`).  The daemon runs those
    /// handlers after the whole processing call, with the tip already
    /// final, and passes each event's height here, so the recorded
    /// height, which `getrawmempool` reports and the stake prunes key on,
    /// is the one dcrd records.  Every check still reads the chain as it
    /// now is.
    pub fn with_event_height<R>(&mut self, height: i64, f: impl FnOnce(&mut Self) -> R) -> R {
        let outer = self.event_height.replace(height);
        let result = f(self);
        self.event_height = outer;
        result
    }

    /// Run `f` with `txns` in the transient map, where
    /// [`maybe_accept_transactions`](TxPool::maybe_accept_transactions)
    /// keeps the not-yet-readmitted transactions of its own batch, and
    /// hand the map back afterwards.
    ///
    /// dcrd readmits a disconnected block's transactions with the chain
    /// tip at that block's parent (`internal/blockchain/chain.go:917,
    /// :931-937`), so the outputs of the blocks the same reorganization
    /// disconnects next, and of the fork block's regular tree when the
    /// first new block disapproves it, are still chain outputs when it
    /// does.  The daemon readmits after the whole processing call, with
    /// those blocks already gone from the chain and that tree already
    /// disapproved, and passes their transactions here, so a transaction
    /// spending one of them finds its parent, as in dcrd, instead of
    /// being dropped as an orphan no pool keeps.  They enter the view as
    /// unmined outputs, where dcrd's are chain outputs with their block
    /// height and index.  The map is empty outside such a call, so no
    /// other caller sees these entries.
    pub fn with_transient<R>(
        &mut self,
        txns: &mut BTreeMap<[u8; 32], MsgTx>,
        f: impl FnOnce(&mut Self) -> R,
    ) -> R {
        debug_assert!(
            self.transient.is_empty(),
            "the transient map is only filled inside a readmission"
        );
        core::mem::swap(&mut self.transient, txns);
        let result = f(self);
        core::mem::swap(&mut self.transient, txns);
        result
    }

    /// Install the optional exists-address index the pool notifies of
    /// added unconfirmed transactions (dcrd's mempool config carrying
    /// `ExistsAddrIndex`).
    pub fn set_exists_addr_index(&mut self, index: Box<dyn UnconfirmedAddrIndexer>) {
        self.exists_addr_index = Some(index);
    }

    /// Install the optional vote-received hook the pool notifies of
    /// every accepted vote (dcrd's mempool config carrying
    /// `OnVoteReceived`).
    pub fn set_vote_receiver(&mut self, receiver: Box<dyn VoteReceiver>) {
        self.vote_receiver = Some(receiver);
    }

    /// Install the optional tspend-received hook the pool notifies of
    /// every accepted treasury spend (dcrd's mempool config carrying
    /// `OnTSpendReceived`).
    pub fn set_tspend_receiver(&mut self, receiver: Box<dyn TSpendReceiver>) {
        self.tspend_receiver = Some(receiver);
    }

    /// Install the optional fee estimator the pool notifies as
    /// transactions enter and leave (dcrd's mempool config carrying
    /// the fee-estimation closures).
    pub fn set_fee_estimator(&mut self, estimator: Box<dyn FeeEstimatorSink>) {
        self.fee_estimator = Some(estimator);
    }

    /// Whether a mixpool probe is installed, and so whether the
    /// acceptance gauntlet actually runs its `NonMixSpendsPairRequest`
    /// and `MisbehavingMixSpend` steps.
    ///
    /// A pool without one skips both steps silently, which is the way
    /// they fail: correct in the gauntlet, never reached in the daemon.
    /// Exposed so the node side can assert its wiring rather than trust
    /// it.
    pub fn has_mixpool_probe(&self) -> bool {
        self.mixpool_probe.is_some()
    }

    /// Install the mixpool probe the acceptance gauntlet consults for
    /// dcrd's `NonMixSpendsPairRequest` and `MisbehavingMixSpend` steps.
    ///
    /// Installed after construction because the mixpool is built later in
    /// daemon startup than the tx pool; without this call both steps are
    /// inert and the gauntlet silently admits what they would refuse.
    pub fn set_mixpool_probe(&mut self, probe: Box<dyn MixpoolProbe>) {
        self.mixpool_probe = Some(probe);
    }

    /// The hashes for all recently accepted votes on the provided block
    /// hash (dcrd `VoteHashesForBlock`).
    ///
    /// A vote stays listed after it leaves the pool, until the stake
    /// pruning passes ten blocks beyond the height the first vote on its
    /// block claims.
    pub fn vote_hashes_for_block(&self, block_hash: &Hash) -> Vec<Hash> {
        self.vote_track
            .votes_on(block_hash)
            .iter()
            .map(|vt| vt.vote_hash)
            .collect()
    }

    /// The recently accepted vote metadata for all votes on the provided
    /// block hashes (dcrd `VotesForBlocks`).
    pub fn votes_for_blocks(&self, hashes: &[Hash]) -> Vec<Vec<VoteDesc>> {
        hashes
            .iter()
            .map(|hash| self.vote_track.votes_on(hash).to_vec())
            .collect()
    }

    /// The hashes of all tracked treasury spends (dcrd
    /// `TSpendHashes`).
    pub fn tspend_hashes(&self) -> Vec<Hash> {
        self.tspends.iter().map(|h| Hash(*h)).collect()
    }

    /// Remove the orphan and, when requested, all orphans that redeem
    /// its outputs (dcrd `removeOrphan`).
    ///
    /// dcrd recurses into the redeemers, which is safe there because
    /// Go grows goroutine stacks on demand.  Rust threads have a fixed
    /// stack and overflowing it aborts the process, so the cascade runs
    /// off an explicit worklist, as [`Self::remove_transaction`] does.
    /// A chain of orphans costs a peer nothing to relay, its depth is
    /// bounded only by `--maxorphantx`, and peer disconnects, the
    /// expiry scan, the double-spend removal and rejected orphans all
    /// drive this cascade.  Each orphan is unlinked from the previous
    /// orphan index on the way down and dropped from the orphan pool
    /// once all of its outputs have been scanned, exactly where the
    /// recursive form did both, so the set removed is identical.
    fn remove_orphan(&mut self, tx_hash: &Hash, remove_redeemers: bool) {
        // Nothing to do if the passed tx does not exist in the orphan
        // pool.
        let Some(otx) = self.unlink_orphan(tx_hash) else {
            return;
        };

        if !remove_redeemers {
            // Remove the transaction from the orphan pool.
            self.drop_orphan_entry(tx_hash);
            return;
        }

        // Remove any orphans that redeem outputs from this one, depth
        // first.  The redeemers of an output are listed when the scan
        // reaches it, as the recursive form listed them, and one that
        // an earlier branch of the cascade already removed is skipped.
        let mut frames = vec![OrphanRemovalFrame::new(&otx)];
        while let Some(frame) = frames.last_mut() {
            if let Some(orphan_hash) = frame.redeemers.pop() {
                if let Some(redeemer) = self.unlink_orphan(&orphan_hash) {
                    frames.push(OrphanRemovalFrame::new(&redeemer));
                }
                continue;
            }

            let scan = &mut frame.scan;
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "next_output < num_outputs <= u32::MAX is the condition"
            )]
            if scan.next_output < scan.num_outputs {
                let key = (scan.tx_hash.0, scan.next_output, scan.tree);
                scan.next_output += 1;
                // Reversed so that popping visits them in the index's
                // order.
                frame.redeemers = self
                    .orphans_by_prev
                    .get(&key)
                    .map(|m| m.keys().rev().map(|k| Hash(*k)).collect())
                    .unwrap_or_default();
                continue;
            }

            // Every output has been scanned: remove the transaction
            // from the orphan pool.
            let done = scan.tx_hash;
            frames.pop();
            self.drop_orphan_entry(&done);
        }
    }

    /// Drop the orphan from the orphan pool and its eviction slot,
    /// moving the last slot's orphan into the freed one.
    fn drop_orphan_entry(&mut self, tx_hash: &Hash) {
        let Some(otx) = self.orphans.remove(&tx_hash.0) else {
            return;
        };
        self.orphan_slots.swap_remove(otx.slot);
        if let Some(moved) = self.orphan_slots.get(otx.slot)
            && let Some(moved) = self.orphans.get_mut(moved)
        {
            moved.slot = otx.slot;
        }
    }

    /// Whether the eviction slots name every orphan exactly once, each
    /// at the slot its entry records.
    #[cfg(test)]
    fn orphan_slots_consistent(&self) -> bool {
        self.orphan_slots.len() == self.orphans.len()
            && self
                .orphans
                .iter()
                .all(|(hash, otx)| self.orphan_slots.get(otx.slot) == Some(hash))
    }

    /// The head of dcrd `removeOrphan`: look the orphan up and remove
    /// its references from the previous orphan index, leaving the
    /// orphan pool itself untouched.  `None` when it is not an orphan.
    fn unlink_orphan(&mut self, tx_hash: &Hash) -> Option<OrphanTx> {
        let otx = self.orphans.get(&tx_hash.0).cloned()?;

        tracef(
            self.logger.as_ref(),
            format_args!("Removing orphan transaction {tx_hash}"),
        );

        // Remove the reference from the previous orphan index.
        for tx_in in &otx.tx.tx_in {
            let key = out_key(&tx_in.previous_out_point);
            if let Some(orphans) = self.orphans_by_prev.get_mut(&key) {
                orphans.remove(&tx_hash.0);

                // Remove the map entry altogether if there are no
                // longer any orphans which depend on it.
                if orphans.is_empty() {
                    self.orphans_by_prev.remove(&key);
                }
            }
        }
        Some(otx)
    }

    /// Remove the passed orphan transaction from the orphan pool (dcrd
    /// `RemoveOrphan`).
    pub fn remove_orphan_pub(&mut self, tx_hash: &Hash) {
        self.remove_orphan(tx_hash, false);
    }

    /// Remove all orphan transactions tagged with the provided
    /// identifier (dcrd `RemoveOrphansByTag`).
    pub fn remove_orphans_by_tag(&mut self, tag: Tag) -> u64 {
        let mut num_evicted = 0u64;
        let tagged: Vec<Hash> = self
            .orphans
            .values()
            .filter(|otx| otx.tag == tag)
            .map(|otx| otx.tx_hash)
            .collect();
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "counts the entries of tagged, so at most tagged.len()"
        )]
        for hash in tagged {
            self.remove_orphan(&hash, true);
            num_evicted += 1;
        }
        num_evicted
    }

    /// Limit the number of orphans by evicting expired entries and, if
    /// still needed, a uniformly chosen orphan (dcrd
    /// `limitNumOrphans`).
    ///
    /// dcrd evicts by taking the first entry of a `range` over its
    /// orphan map, and its comment argues the order does not matter
    /// because "an adversary would have to be able to pull off preimage
    /// attacks on the hashing function in order to target eviction of
    /// specific entries."  That holds for a Go map, whose iteration
    /// order is randomized per process and whose buckets are keyed by a
    /// seeded hash.  It does **not** hold for the `BTreeMap` this port
    /// stores orphans in: the first entry is always the numerically
    /// smallest transaction hash, and grinding a *large* hash is a few
    /// milliseconds of work rather than a preimage attack.  Taking the
    /// first entry would therefore let an attacker make their own
    /// orphans effectively immune to eviction while honest low-hash
    /// orphans churn — the opposite of dcrd's property.
    ///
    /// The choice is drawn from the chain's random source instead,
    /// which restores what dcrd's map iteration provides: a selection
    /// the submitter cannot steer.  Any arbitrary choice is conformant
    /// here, since dcrd's own is explicitly unspecified.
    ///
    /// Uniformity is deliberately not the target, because dcrd's own
    /// selection is not uniform and its comment is inaccurate about
    /// why.  Go randomises the starting *slot*, not the starting
    /// *entry*: `Iter.Init` seeds `entryOffset` and `dirOffset` from
    /// `rand()` and `Iter.Next` scans forward from there past empty
    /// control bytes (`internal/runtime/maps/table.go:710`, `:757-758`,
    /// `:1025`), so an entry is yielded first in proportion to the run
    /// of empty slots preceding it, and the table is at most 7/8 full
    /// (`maps/group.go:20`).  Measured over 300,000 ranges of a
    /// 100-entry map, the favoured entry came first about 5.5x more
    /// often than uniform and the least favoured about 0.75x.  Eight
    /// entries is the one size that comes out uniform, because eight
    /// fill a group exactly -- which is what confirms the mechanism.
    ///
    /// So dcrd's eviction is off uniform by a factor of several, while
    /// the modulo here is off by about one part in `2^57`.  What dcrd
    /// supplies is full support and a placement no submitter can steer,
    /// following a per-map hash seed it cannot observe; modulo over a
    /// CSPRNG draw supplies both, so rejection sampling would buy
    /// distance from a distribution upstream does not have.  It would
    /// also put a redrawing loop behind `PoolChain::random_u64`, which
    /// the test doubles answer with a constant.
    fn limit_num_orphans(&mut self) {
        // Scan through the orphan pool and remove any expired orphans
        // when it's time.  dcrd compares `time.Now()` readings here, so
        // on Go's monotonic clock.
        let now = self.chain.now_mono_nanos();
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "now_mono_nanos counts nanoseconds from a process-wide origin, so it stays below i64::MAX - ORPHAN_EXPIRE_SCAN_INTERVAL_NANOS for about 292 years of uptime"
        )]
        if now > self.next_expire_scan_mono {
            let orig_num_orphans = self.orphans.len();
            let expired: Vec<Hash> = self
                .orphans
                .values()
                .filter(|otx| now > otx.expiration_mono)
                .map(|otx| otx.tx_hash)
                .collect();
            for hash in expired {
                // Remove redeemers too because the missing parents are
                // very unlikely to ever materialize.
                self.remove_orphan(&hash, true);
            }

            // Set next expiration scan to occur after the scan
            // interval.
            self.next_expire_scan_mono = now + ORPHAN_EXPIRE_SCAN_INTERVAL_NANOS;

            let num_orphans = self.orphans.len();
            let num_expired = orig_num_orphans.saturating_sub(num_orphans);
            if num_expired > 0 {
                debugf(
                    self.logger.as_ref(),
                    format_args!(
                        "Expired {num_expired} {} (remaining: {num_orphans})",
                        pick_noun(num_expired as u64, "orphan", "orphans")
                    ),
                );
            }
        }

        // Nothing to do if adding another orphan will not cause the
        // pool to exceed the limit (dcrd's len+1 <= max shape).
        #[allow(clippy::int_plus_one)]
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "self.orphans.len() counts live orphans, far below i64::MAX"
        )]
        if (self.orphans.len() as i64) + 1 <= self.policy.max_orphan_txs {
            return;
        }

        // Evict a uniformly chosen orphan.  Don't remove redeemers in
        // the case of a random eviction since it is quite possible it
        // might be needed again shortly.  The draw indexes the eviction
        // slots, which hold every orphan once.
        let len = self.orphan_slots.len();
        if len > 0 {
            // Modulo rather than `crypto/rand`'s multiply-shift: there
            // is no upstream reduction to match (dcrd draws nothing
            // here) and modulo is the total one.  Lemire rejects and
            // redraws, which turns the scripted `PoolChain` doubles
            // this crate tests through into non-terminating sources.
            // See this function's doc comment and PARITY.md's orphan
            // eviction row.
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "len > 0 was checked above, and u64 % len cannot overflow"
            )]
            let index = (self.chain.random_u64() % len as u64) as usize;
            if let Some(&hash) = self.orphan_slots.get(index) {
                self.remove_orphan(&Hash(hash), false);
            }
        }
    }

    /// Add an orphan transaction to the orphan pool (dcrd
    /// `addOrphan`).
    fn add_orphan(&mut self, tx: &MsgTx, tx_hash: &Hash, tag: Tag) {
        // Nothing to do if no orphans are allowed.
        if self.policy.max_orphan_txs <= 0 {
            return;
        }

        // Limit the number of orphan transactions to prevent memory
        // exhaustion.
        self.limit_num_orphans();

        let tx = Arc::new(tx.clone());
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "orphan_slots was just pushed to, so its len() >= 1"
        )]
        let slot = match self.orphans.get(&tx_hash.0) {
            Some(existing) => existing.slot,
            None => {
                self.orphan_slots.push(tx_hash.0);
                self.orphan_slots.len() - 1
            }
        };
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "now_mono_nanos counts nanoseconds from a process-wide origin, so it stays below i64::MAX - ORPHAN_TTL_NANOS for about 292 years of uptime"
        )]
        self.orphans.insert(
            tx_hash.0,
            OrphanTx {
                tx: tx.clone(),
                tx_hash: *tx_hash,
                tag,
                expiration_mono: self.chain.now_mono_nanos() + ORPHAN_TTL_NANOS,
                slot,
            },
        );
        for tx_in in &tx.tx_in {
            self.orphans_by_prev
                .entry(out_key(&tx_in.previous_out_point))
                .or_default()
                .insert(tx_hash.0, tx.clone());
        }

        debugf(
            self.logger.as_ref(),
            format_args!(
                "Stored orphan transaction {tx_hash} (total: {})",
                self.orphans.len()
            ),
        );
    }

    /// Potentially add an orphan to the orphan pool (dcrd
    /// `maybeAddOrphan`).
    fn maybe_add_orphan(&mut self, tx: &MsgTx, tx_hash: &Hash, tag: Tag) -> Result<(), RuleError> {
        // Ignore orphan transactions that are too large to help avoid
        // memory exhaustion attacks.
        let serialized_len = tx.serialize_size() as i64;
        if serialized_len > self.policy.max_orphan_tx_size {
            let str = format!(
                "orphan transaction size of {serialized_len} bytes is larger \
                 than max allowed size of {} bytes",
                self.policy.max_orphan_tx_size
            );
            return Err(tx_rule_error(ErrorKind::OrphanPolicyViolation, str));
        }

        // Add the orphan if the none of the above disqualified it.
        self.add_orphan(tx, tx_hash, tag);
        Ok(())
    }

    /// Remove all orphans which spend outputs spent by the passed
    /// transaction, recursively (dcrd `removeOrphanDoubleSpends`).
    fn remove_orphan_double_spends(&mut self, tx: &MsgTx) {
        for tx_in in &tx.tx_in {
            let key = out_key(&tx_in.previous_out_point);
            let orphans: Vec<Hash> = self
                .orphans_by_prev
                .get(&key)
                .map(|m| m.keys().map(|k| Hash(*k)).collect())
                .unwrap_or_default();
            for orphan_hash in orphans {
                self.remove_orphan(&orphan_hash, true);
            }
        }
    }

    /// Whether the transaction exists in the main pool (dcrd
    /// `isTransactionInPool`).
    pub fn is_transaction_in_pool(&self, hash: &Hash) -> bool {
        self.pool.contains_key(&hash.0)
    }

    /// Whether the transaction exists in the orphan pool (dcrd
    /// `isOrphanInPool`).
    pub fn is_orphan_in_pool(&self, hash: &Hash) -> bool {
        self.orphans.contains_key(&hash.0)
    }

    /// Whether the transaction exists in the stage pool (dcrd
    /// `isTransactionStaged`).
    pub fn is_transaction_staged(&self, hash: &Hash) -> bool {
        self.staged.contains_key(&hash.0)
    }

    /// Add the provided transaction to the stage pool (dcrd
    /// `stageTransaction`).
    fn stage_transaction(&mut self, tx_desc: Arc<TxDesc>) {
        if let Some(replaced) = self.staged.insert(tx_desc.tx_hash.0, tx_desc.clone()) {
            self.staged_stake_txs.remove(&replaced.tx_hash.0);
            if replaced.tx.expiry != dcroxide_wire::NO_EXPIRY_VALUE {
                self.staged_expiring
                    .remove(&(replaced.tx.expiry, replaced.tx_hash.0));
            }
        }
        if matches!(
            tx_desc.tx_type,
            TxType::SStx | TxType::SSGen | TxType::SSRtx
        ) {
            self.staged_stake_txs.insert(tx_desc.tx_hash.0);
        }
        if tx_desc.tx.expiry != dcroxide_wire::NO_EXPIRY_VALUE {
            self.staged_expiring
                .insert((tx_desc.tx.expiry, tx_desc.tx_hash.0));
        }
        for tx_in in &tx_desc.tx.tx_in {
            self.staged_outpoints
                .insert(out_key(&tx_in.previous_out_point), tx_desc.clone());
        }
    }

    /// Remove the provided transaction from the stage pool (dcrd
    /// `removeStagedTransaction`).
    fn remove_staged_transaction(&mut self, staged: &TxDesc) {
        if let Some(removed) = self.staged.remove(&staged.tx_hash.0) {
            self.staged_stake_txs.remove(&removed.tx_hash.0);
            if removed.tx.expiry != dcroxide_wire::NO_EXPIRY_VALUE {
                self.staged_expiring
                    .remove(&(removed.tx.expiry, removed.tx_hash.0));
            }
        }
        for tx_in in &staged.tx.tx_in {
            self.staged_outpoints
                .remove(&out_key(&tx_in.previous_out_point));
        }
    }

    /// Whether the provided transaction has an input in the main pool
    /// (dcrd `hasMempoolInput`).
    fn has_mempool_input(&self, tx: &MsgTx) -> bool {
        tx.tx_in
            .iter()
            .any(|tx_in| self.is_transaction_in_pool(&tx_in.previous_out_point.hash))
    }

    /// The descriptors in the given outpoint index that redeem outputs
    /// of the given regular transaction (the shared body of dcrd's
    /// `forEachRedeemer` helpers, collected to satisfy borrows).
    fn collect_redeemers(
        outpoints: &BTreeMap<OutKey, Arc<TxDesc>>,
        tx: &MsgTx,
        tx_hash: &Hash,
    ) -> Vec<Arc<TxDesc>> {
        let tree = dcroxide_wire::TX_TREE_REGULAR;
        let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut result = Vec::new();
        for i in 0..tx.tx_out.len() as u32 {
            let Some(redeemer) = outpoints.get(&(tx_hash.0, i, tree)) else {
                continue;
            };

            // Skip previously seen redeemers.
            if !seen.insert(redeemer.tx_hash.0) {
                continue;
            }
            result.push(redeemer.clone());
        }
        result
    }

    /// Whether the transaction exists in the main, orphan, or stage
    /// pools (dcrd `haveTransaction`).
    pub fn have_transaction(&self, hash: &Hash) -> bool {
        self.is_transaction_in_pool(hash)
            || self.is_orphan_in_pool(hash)
            || self.is_transaction_staged(hash)
    }

    /// Per-hash existence over the main, orphan, and stage pools (dcrd
    /// `HaveTransactions`).
    pub fn have_transactions(&self, hashes: &[Hash]) -> Vec<bool> {
        hashes.iter().map(|h| self.have_transaction(h)).collect()
    }

    /// Whether all of the passed transaction hashes exist in the main
    /// pool (dcrd `HaveAllTransactions`).
    pub fn have_all_transactions(&self, hashes: &[Hash]) -> bool {
        hashes.iter().all(|h| self.pool.contains_key(&h.0))
    }

    /// Remove the transaction and, when requested, all transactions
    /// that redeem its outputs (dcrd `removeTransaction`).
    ///
    /// dcrd recurses into the redeemers, which is safe there because
    /// Go grows goroutine stacks on demand.  Rust threads have a
    /// fixed stack and overflowing it aborts the process instead of
    /// unwinding, so the redeemer cascade runs off an explicit
    /// worklist (the pattern `process_orphans_internal` uses).  There
    /// is no limit on the length of a chain of unconfirmed
    /// transactions, and both the expiry pruning and the double-spend
    /// removal on every connected block drive this cascade with
    /// relayed, attacker-chosen data.  The removal order, and the set
    /// of transactions removed, are identical to the recursive form.
    pub fn remove_transaction(&mut self, tx: &MsgTx, tx_hash: &Hash, remove_redeemers: bool) {
        if !remove_redeemers {
            // Nothing depends on this removal, so the descendants
            // left behind keep accurate statistics.
            self.remove_pool_transaction(tx_hash, true);
            return;
        }

        // Remove any transactions which rely on this one, depth
        // first: a transaction is removed only once every one of its
        // outputs has been scanned for redeemers, exactly where the
        // recursive form removed it on the way back up.  The scan is
        // deliberately re-done against the live index at each output,
        // because removing a redeemer clears the outpoint entries of
        // every output it spent.
        let mut frames: Vec<RemovalFrame> = vec![RemovalFrame::new(tx, tx_hash)];
        while let Some(frame) = frames.last_mut() {
            let frame_hash = frame.tx_hash;
            let output = frame.next_output;
            let exhausted = output >= frame.num_outputs;
            if !exhausted {
                frame.next_output = output.saturating_add(1);
            }

            if exhausted {
                frames.pop();
                // Every transaction reached through the cascade has
                // redeemers of its own being removed, so descendant
                // stats are not updated for any of them.
                self.remove_pool_transaction(&frame_hash, false);
                continue;
            }

            let key = (frame_hash.0, output, frame.tree);
            if let Some(redeemer) = self.outpoints.get(&key).cloned() {
                frames.push(RemovalFrame::new(&redeemer.tx, &redeemer.tx_hash));
                continue;
            }
            if let Some(redeemer) = self.staged_outpoints.get(&key).cloned() {
                // dcrd names the outpoint's hash here, the transaction
                // whose output the staged one spends, not the staged one
                // it removes (QK-0030).
                tracef(
                    self.logger.as_ref(),
                    format_args!("Removing staged transaction {frame_hash}"),
                );
                self.remove_staged_transaction(&redeemer);
            }
        }
    }

    /// Record a vote or revocation's spent ticket outpoint in the secondary
    /// indices used by `maybe_accept_transaction`.
    fn index_pool_stake_tx(&mut self, tx_desc: &TxDesc) {
        if matches!(
            tx_desc.tx_type,
            TxType::SStx | TxType::SSGen | TxType::SSRtx
        ) {
            self.pool_stake_txs.insert(tx_desc.tx_hash.0);
        }
        if tx_desc.tx.expiry != dcroxide_wire::NO_EXPIRY_VALUE {
            self.pool_expiring
                .insert((tx_desc.tx.expiry, tx_desc.tx_hash.0));
        }
        match tx_desc.tx_type {
            TxType::SSGen => {
                if let Some(ticket_in) = tx_desc.tx.tx_in.get(1) {
                    let count = self
                        .pool_votes_by_ticket
                        .entry(out_key(&ticket_in.previous_out_point))
                        .or_insert(0);
                    *count = count.saturating_add(1);
                }
            }
            TxType::SSRtx => {
                if let Some(ticket_in) = tx_desc.tx.tx_in.first() {
                    let count = self
                        .pool_revocations_by_ticket
                        .entry(out_key(&ticket_in.previous_out_point))
                        .or_insert(0);
                    *count = count.saturating_add(1);
                }
            }
            _ => {}
        }
    }

    /// Remove a vote or revocation's spent ticket outpoint from the secondary
    /// indices used by `maybe_accept_transaction`.
    fn unindex_pool_stake_tx(&mut self, tx_desc: &TxDesc) {
        self.pool_stake_txs.remove(&tx_desc.tx_hash.0);
        if tx_desc.tx.expiry != dcroxide_wire::NO_EXPIRY_VALUE {
            self.pool_expiring
                .remove(&(tx_desc.tx.expiry, tx_desc.tx_hash.0));
        }
        match tx_desc.tx_type {
            TxType::SSGen => {
                if let Some(ticket_in) = tx_desc.tx.tx_in.get(1) {
                    let key = out_key(&ticket_in.previous_out_point);
                    if let Some(count) = self.pool_votes_by_ticket.get_mut(&key) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            self.pool_votes_by_ticket.remove(&key);
                        }
                    }
                }
            }
            TxType::SSRtx => {
                if let Some(ticket_in) = tx_desc.tx.tx_in.first() {
                    let key = out_key(&ticket_in.previous_out_point);
                    if let Some(count) = self.pool_revocations_by_ticket.get_mut(&key) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            self.pool_revocations_by_ticket.remove(&key);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Drop the transaction from the main pool and every index that
    /// tracks it, when it is there (the tail of dcrd
    /// `removeTransaction`).
    fn remove_pool_transaction(&mut self, tx_hash: &Hash, update_descendant_stats: bool) {
        // Remove the transaction if needed.
        if let Some(tx_desc) = self.pool.remove(&tx_hash.0) {
            self.unindex_pool_stake_tx(&tx_desc);
            tracef(
                self.logger.as_ref(),
                format_args!("Removing transaction {tx_hash}"),
            );

            // Mark the referenced outpoints as unspent by the pool.
            for tx_in in &tx_desc.tx.tx_in {
                self.outpoints.remove(&out_key(&tx_in.previous_out_point));
            }

            // Stop tracking this transaction in the mining view.  If
            // redeeming transactions are going to be removed from the
            // graph, then do not update their stats.
            self.mining_view
                .remove_transaction(tx_hash, update_descendant_stats);

            self.last_updated_unix = self.chain.now_unix();

            // Stop tracking if it's a tspend.
            self.tspends.remove(&tx_hash.0);

            // Inform the fee estimator the transaction has left the
            // mempool (dcrd's `RemoveTxFromFeeEstimation`).
            if let Some(estimator) = &mut self.fee_estimator {
                estimator.remove_mem_pool_transaction(tx_hash);
            }
        }
    }

    /// Remove all transactions which spend outputs spent by the passed
    /// transaction, recursively (dcrd `RemoveDoubleSpends`).
    pub fn remove_double_spends(&mut self, tx: &MsgTx, tx_hash: &Hash) {
        for tx_in in &tx.tx_in {
            let key = out_key(&tx_in.previous_out_point);
            if let Some(redeemer) = self.outpoints.get(&key).cloned()
                && redeemer.tx_hash != *tx_hash
            {
                self.remove_transaction(&redeemer.tx, &redeemer.tx_hash, true);
            }
            if let Some(redeemer) = self.staged_outpoints.get(&key).cloned()
                && redeemer.tx_hash != *tx_hash
            {
                // dcrd names the passed transaction here, not the staged
                // one it removes (QK-0030).
                debugf(
                    self.logger.as_ref(),
                    format_args!("Removing double spend transaction {tx_hash} from stage pool"),
                );
                self.remove_staged_transaction(&redeemer);
            }
        }
    }

    /// Add the passed transaction to the memory pool without
    /// validation (dcrd `addTransaction`).
    fn add_transaction(&mut self, tx_desc: Arc<TxDesc>) {
        // Notify about the vote first, before the transaction is in the
        // pool at all.  dcrd fires `OnVoteReceived` as the opening
        // statement of `addTransaction` (`mempool.go:996-999`) and
        // inserts afterwards, so a synchronous receiver -- the port's
        // is a direct call, where dcrd's reaches the background template
        // generator -- observes the pool without this vote.  Firing it
        // from the tail of `maybe_accept_transaction` instead, as this
        // did, showed the receiver a pool that already contained it.
        if dcroxide_stake::determine_tx_type(&tx_desc.tx) == TxType::SSGen
            && let Some(receiver) = &mut self.vote_receiver
        {
            receiver.vote_received(&tx_desc.tx);
        }

        // Add the transaction to the pool and mark the referenced
        // outpoints as spent by the pool.  The mining view is updated
        // between the two, matching dcrd's call order, so the
        // redeemer scan sees only previously tracked outpoints.
        if let Some(replaced) = self.pool.insert(tx_desc.tx_hash.0, tx_desc.clone()) {
            self.unindex_pool_stake_tx(&replaced);
        }
        self.index_pool_stake_tx(&tx_desc);
        let pool = &self.pool;
        let outpoints = &self.outpoints;
        self.mining_view
            .add_transaction(&tx_desc, &|hash| pool.get(&hash.0).cloned(), &|tx, f| {
                let tree = dcroxide_wire::TX_TREE_REGULAR;
                for i in 0..tx.tx.tx_out.len() as u32 {
                    if let Some(redeemer) = outpoints.get(&(tx.tx_hash.0, i, tree)) {
                        f(redeemer.clone());
                    }
                }
            });
        for tx_in in &tx_desc.tx.tx_in {
            self.outpoints
                .insert(out_key(&tx_in.previous_out_point), tx_desc.clone());
        }
        self.last_updated_unix = self.chain.now_unix();

        // Add unconfirmed exists address index entries associated
        // with the transaction if enabled (dcrd's hook right after
        // the last-updated bump).
        if let Some(index) = &mut self.exists_addr_index {
            index.add_unconfirmed_tx(&tx_desc.tx);
        }

        // Inform the fee estimator that a new transaction has been
        // added to the mempool (dcrd's `AddTxToFeeEstimation`).
        if let Some(estimator) = &mut self.fee_estimator {
            estimator.add_mem_pool_transaction(
                &tx_desc.tx_hash,
                tx_desc.fee,
                tx_desc.tx_size,
                tx_desc.tx_type,
            );
        }
    }

    /// Whether the transaction attempts to spend coins already spent
    /// by transactions in the pool (dcrd `checkPoolDoubleSpend`).
    fn check_pool_double_spend(
        &self,
        tx: &MsgTx,
        tx_type: TxType,
        is_treasury_enabled: bool,
    ) -> Result<(), RuleError> {
        for (i, tx_in) in tx.tx_in.iter().enumerate() {
            // We don't care about double spends of stake bases.
            if i == 0 && (tx_type == TxType::SSGen || tx_type == TxType::SSRtx) {
                continue;
            }

            // Ignore treasury bases.
            if is_treasury_enabled
                && i == 0
                && (tx_type == TxType::TreasuryBase || tx_type == TxType::TSpend)
            {
                continue;
            }

            let key = out_key(&tx_in.previous_out_point);
            if let Some(desc) = self.outpoints.get(&key) {
                let str = format!(
                    "transaction {} in the pool already spends the same coins",
                    desc.tx_hash
                );
                return Err(tx_rule_error(ErrorKind::MempoolDoubleSpend, str));
            }
            if let Some(desc) = self.staged_outpoints.get(&key) {
                let str = format!(
                    "transaction {} in the stage pool already spends the same coins",
                    desc.tx_hash
                );
                return Err(tx_rule_error(ErrorKind::MempoolDoubleSpend, str));
            }
        }
        Ok(())
    }

    /// Whether the vote is for a block that already has a pool vote
    /// spending the same ticket (dcrd `checkVoteDoubleSpend`).
    fn check_vote_double_spend(&self, vote: &MsgTx, vote_hash: &Hash) -> Result<(), RuleError> {
        let ticket_spent = vote.tx_in[1].previous_out_point.hash;
        let (hash_voted_on, height_voted_on) = dcroxide_stake::ssgen_block_voted_on(vote);
        for existing in self.vote_track.votes_on(&hash_voted_on) {
            if existing.ticket_hash == ticket_spent {
                // Ensure the vote is still actually in the mempool
                // since the tracked votes are not kept in sync with the
                // contents of the pool.
                if !self.pool.contains_key(&existing.vote_hash.0) {
                    continue;
                }

                let str = format!(
                    "vote {vote_hash} spending ticket {ticket_spent} already votes \
                     on block {hash_voted_on} (height {height_voted_on})"
                );
                return Err(tx_rule_error(ErrorKind::AlreadyVoted, str));
            }
        }
        Ok(())
    }

    /// Reject a vote whose voted block height is too old or too far in
    /// the future for the tip at the given height (dcrd
    /// `checkVoteHeightPolicy`, `mempool.go:1104-1134`).
    ///
    /// The vote must already be known to be a vote.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "best_height is the chain tip's height, a u32 header field widened to i64, and max_vote_age is a u16, so neither the sums nor the difference can overflow"
    )]
    fn check_vote_height_policy(
        &self,
        vote: &MsgTx,
        vote_hash: &Hash,
        best_height: i64,
    ) -> Result<(), RuleError> {
        // Reject votes on blocks that are too old.
        let next_block_height = best_height + 1;
        let (_, voted_height) = dcroxide_stake::ssgen_block_voted_on(vote);
        let min_voted_height = next_block_height - i64::from(self.policy.max_vote_age);
        if i64::from(voted_height) < min_voted_height && !self.policy.allow_old_votes {
            let str = format!(
                "vote {vote_hash} references old block height {voted_height} which is \
                 before the current cutoff height of {min_voted_height}"
            );
            return Err(tx_rule_error(ErrorKind::OldVote, str));
        }

        // Reject votes on blocks that are too far in the future.
        let max_voted_height = best_height + MAX_FUTURE_VOTE_AGE;
        if i64::from(voted_height) > max_voted_height {
            let str = format!(
                "vote {vote_hash} references block height {voted_height} which is \
                 after the maximum permitted future height {max_voted_height}"
            );
            return Err(tx_rule_error(ErrorKind::FutureVote, str));
        }

        Ok(())
    }

    /// Reject a vote on a block the chain does not know, or one that
    /// claims a height other than the block's (dcrd `checkVoteBlock`,
    /// `mempool.go:1136-1164`).
    ///
    /// dcrd passes any failure of the lookup other than an unknown block
    /// through as a plain error; the chain seam has none, so the port
    /// has no such branch.  A block known only by its header passes, as
    /// in dcrd, whose lookup answers from the block index.
    fn check_vote_block(&self, vote: &MsgTx, vote_hash: &Hash) -> Result<(), RuleError> {
        let (voted_hash, voted_height) = dcroxide_stake::ssgen_block_voted_on(vote);
        let Some(header) = self.chain.header_by_hash(&voted_hash) else {
            let str = format!("vote {vote_hash} votes on unknown block {voted_hash}");
            return Err(tx_rule_error(ErrorKind::VoteBlockUnknown, str));
        };
        if voted_height != header.height {
            let str = format!(
                "vote {vote_hash} votes on block {voted_hash} (height {}) with \
                 incorrect height {voted_height}",
                header.height
            );
            return Err(tx_rule_error(ErrorKind::VoteBlockHeight, str));
        }
        Ok(())
    }

    /// Reject a recent enough vote whose ticket is not one of the winning
    /// tickets of the block it votes on (dcrd `checkVoteTicket`,
    /// `mempool.go:1166-1203`).
    ///
    /// Only votes at or above the maximum vote age policy's cutoff are
    /// checked, since finding the winners can be expensive for older
    /// blocks; older votes reach here only when old votes are allowed,
    /// and then consensus refuses an ineligible ticket when a block holds
    /// it.  A failed lookup is a plain error, as dcrd's
    /// `wrapChainRuleError` passes every failure of
    /// `LotteryDataForBlock` through: among them that of a block known
    /// only by its header, whose ticket data has not arrived.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "best_height is the chain tip's height, a u32 header field widened to i64, and max_vote_age is a u16, so neither the sum nor the difference can overflow"
    )]
    fn check_vote_ticket(
        &self,
        vote: &MsgTx,
        vote_hash: &Hash,
        best_height: i64,
    ) -> Result<(), PoolError> {
        let next_block_height = best_height + 1;
        let (voted_hash, voted_height) = dcroxide_stake::ssgen_block_voted_on(vote);
        let min_voted_height = next_block_height - i64::from(self.policy.max_vote_age);
        if i64::from(voted_height) < min_voted_height {
            return Ok(());
        }

        // Reject votes that do not vote on a winning ticket for the block
        // that is being voted on.
        let winning_tickets = self
            .chain
            .winning_tickets_by_hash(&voted_hash)
            .map_err(PoolError::Other)?;
        let ticket_spent = vote.tx_in[1].previous_out_point.hash;
        if !winning_tickets.contains(&ticket_spent) {
            let str = format!(
                "vote {vote_hash} votes on block {voted_hash} (height {voted_height}) \
                 with ineligible ticket {ticket_spent}"
            );
            return Err(tx_rule_error(ErrorKind::IneligibleTicketVote, str).into());
        }
        Ok(())
    }

    /// Whether the regular tree of the block with the provided hash is
    /// known to be disapproved by the pool's votes (dcrd
    /// `IsRegTxTreeKnownDisapproved`).
    pub fn is_reg_tx_tree_known_disapproved(&self, hash: &Hash) -> bool {
        let vts = self.vote_track.votes_on(hash);

        // There are not possibly enough votes to tell if the regular
        // transaction tree is approved or not, so assume it's valid.
        if vts.len() <= usize::from(self.params.tickets_per_block / 2) {
            return false;
        }

        // Otherwise, tally the votes and determine if it's approved or
        // not.
        let mut yes = 0usize;
        let mut no = 0usize;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "yes and no count the entries of vts, so each is at most vts.len()"
        )]
        for vote in vts {
            if vote.approves_parent {
                yes += 1;
            } else {
                no += 1;
            }
        }
        yes <= no
    }

    /// Load utxo details for the inputs of the passed transaction from
    /// the main chain and adjust them with the contents of the pool
    /// (dcrd `fetchInputUtxos`).
    fn fetch_input_utxos(
        &self,
        tx: &MsgTx,
        tx_hash: &Hash,
        tree: i8,
        is_treasury_enabled: bool,
    ) -> Result<UtxoView, PoolError> {
        let mut view = self
            .chain
            .fetch_utxo_view_for_tip(tx, tx_hash, tree, &|tip_hash| {
                self.is_reg_tx_tree_known_disapproved(tip_hash)
            })
            .map_err(PoolError::Other)?;

        // Attempt to populate any missing inputs from the transaction
        // pool.
        //
        // The parent's hash is the outpoint's hash, the key each map
        // found it under.  It is passed along rather than recomputed
        // per input: dcrd's `AddTxOut` reads the hash its `dcrutil.Tx`
        // memoizes, and re-serializing the parent for every input that
        // spends it would cost O(inputs x parent size) before any fee
        // or script check rejects the candidate.
        for tx_in in &tx.tx_in {
            let prev_out = &tx_in.previous_out_point;
            if view.lookup_entry(prev_out).is_some_and(|e| !e.is_spent()) {
                continue;
            }

            if let Some(pool_desc) = self.pool.get(&prev_out.hash.0) {
                view.add_tx_out_with_hash(
                    &pool_desc.tx,
                    &prev_out.hash,
                    prev_out.index,
                    UNMINED_HEIGHT,
                    NULL_BLOCK_INDEX,
                    is_treasury_enabled,
                );
            }

            if let Some(staged_desc) = self.staged.get(&prev_out.hash.0) {
                view.add_tx_out_with_hash(
                    &staged_desc.tx,
                    &prev_out.hash,
                    prev_out.index,
                    UNMINED_HEIGHT,
                    NULL_BLOCK_INDEX,
                    is_treasury_enabled,
                );
            }

            if let Some(transient_tx) = self.transient.get(&prev_out.hash.0) {
                view.add_tx_out_with_hash(
                    transient_tx,
                    &prev_out.hash,
                    prev_out.index,
                    UNMINED_HEIGHT,
                    NULL_BLOCK_INDEX,
                    is_treasury_enabled,
                );
            }
        }

        Ok(view)
    }

    /// Whether the outpoint is spent by any transaction in the main or
    /// stage pools (dcrd `IsSpent`).
    pub fn is_spent(&self, outpoint: &OutPoint) -> bool {
        let key = out_key(outpoint);
        self.outpoints.contains_key(&key) || self.staged_outpoints.contains_key(&key)
    }

    /// The requested transaction from the main or stage pools,
    /// excluding orphans (dcrd `FetchTransaction`).
    pub fn fetch_transaction(&self, tx_hash: &Hash) -> Option<MsgTx> {
        self.pool
            .get(&tx_hash.0)
            .or_else(|| self.staged.get(&tx_hash.0))
            .map(|desc| desc.tx.clone())
    }

    /// Attempt to bring a staged transaction into the main pool (dcrd
    /// `maybeUnstageTransaction`).
    fn maybe_unstage_transaction(
        &mut self,
        tx_desc: Arc<TxDesc>,
        is_treasury_enabled: bool,
    ) -> Result<(), PoolError> {
        if tx_desc.tx_type == TxType::SStx && !self.has_mempool_input(&tx_desc.tx) {
            tracef(
                self.logger.as_ref(),
                format_args!(
                    "Removing ticket {} with no mempool dependencies from stage pool",
                    tx_desc.tx_hash
                ),
            );

            // Remove the dependent transaction and attempt to add it
            // to the main pool.  In the event of an error, the
            // transaction will be discarded.
            self.remove_staged_transaction(&tx_desc);
            self.fetch_input_utxos(
                &tx_desc.tx,
                &tx_desc.tx_hash,
                tx_desc.tree,
                is_treasury_enabled,
            )?;
            self.add_transaction(tx_desc);
        }
        Ok(())
    }

    /// Accept any staged dependents of the passed transaction to the
    /// mempool, returning those added (dcrd `MaybeAcceptDependents`).
    pub fn maybe_accept_dependents(
        &mut self,
        tx: &MsgTx,
        tx_hash: &Hash,
        is_treasury_enabled: bool,
    ) -> Vec<Hash> {
        let mut accepted = Vec::new();
        for redeemer in Self::collect_redeemers(&self.staged_outpoints, tx, tx_hash) {
            let redeemer_hash = redeemer.tx_hash;
            if let Err(err) = self.maybe_unstage_transaction(redeemer, is_treasury_enabled) {
                debugf(
                    self.logger.as_ref(),
                    format_args!(
                        "Failed to add previously staged ticket {redeemer_hash} to pool: {err}"
                    ),
                );
            }
            if self.is_transaction_in_pool(&redeemer_hash) {
                accepted.push(redeemer_hash);
            }
        }
        accepted
    }

    /// The flags to use when checking transactions based on the active
    /// agendas (dcrd `determineCheckTxFlags`).
    pub fn determine_check_tx_flags(&self) -> Result<AgendaFlags, PoolError> {
        self.chain.agenda_flags().map_err(PoolError::Other)
    }

    /// The internal acceptance gauntlet (dcrd
    /// `maybeAcceptTransaction`): returns the missing parents when the
    /// transaction is an orphan.
    ///
    /// `tx_hash` is the transaction's hash, which every caller already
    /// holds, standing in for the hash dcrd's `dcrutil.Tx` memoizes.
    /// The transaction is borrowed until the fraud proof data has to be
    /// rewritten, where dcrd also switches to a copy
    /// (`dcrutil.NewTxDeepTxIns`), so a duplicate or an early rejection
    /// costs no copy and no rehash.
    fn maybe_accept_transaction(
        &mut self,
        tx: &MsgTx,
        tx_hash: &Hash,
        is_new: bool,
        allow_high_fees: bool,
        reject_dup_orphans: bool,
        check_tx_flags: AgendaFlags,
    ) -> Result<Vec<OutPoint>, PoolError> {
        let tx_hash = *tx_hash;

        // Don't accept the transaction if it already exists in the
        // pool.  This applies to orphan transactions as well when the
        // reject duplicate orphans flag is set.
        if self.is_transaction_in_pool(&tx_hash)
            || self.is_transaction_staged(&tx_hash)
            || (reject_dup_orphans && self.is_orphan_in_pool(&tx_hash))
        {
            let str = format!("already have transaction {tx_hash}");
            return Err(tx_rule_error(ErrorKind::Duplicate, str).into());
        }

        // Perform preliminary validation checks on the transaction
        // using the invariant rules from the chain.
        check_transaction(tx, &self.params, check_tx_flags)
            .map_err(|e| PoolError::Rule(chain_rule_error(e)))?;

        // Determine active agendas based on flags.
        let is_treasury_enabled = check_tx_flags.is_treasury_enabled();
        let is_auto_revocations_enabled = check_tx_flags.is_auto_revocations_enabled();
        let is_subsidy_enabled = check_tx_flags.is_subsidy_split_enabled();
        let is_subsidy_r2_enabled = check_tx_flags.is_subsidy_split_r2_enabled();

        // Determine which subsidy split variant to use depending on
        // the active agendas.
        let subsidy_split_variant = if is_subsidy_r2_enabled {
            SubsidySplitVariant::Dcp0012
        } else if is_subsidy_enabled {
            SubsidySplitVariant::Dcp0010
        } else {
            SubsidySplitVariant::Original
        };

        // Determine the type of transaction and its tree.
        let tx_type = dcroxide_stake::determine_tx_type(tx);
        let tree = tree_for_type(tx_type);

        // A standalone transaction must not be a treasurybase
        // transaction.
        if is_treasury_enabled && tx_type == TxType::TreasuryBase {
            let str = format!("transaction {tx_hash} is an individual treasurybase");
            return Err(tx_rule_error(ErrorKind::Treasurybase, str).into());
        }

        // A standalone transaction must not be a coinbase transaction.
        if dcroxide_standalone::is_coin_base_tx(tx, is_treasury_enabled) {
            let str = format!("transaction {tx_hash} is an individual coinbase");
            return Err(tx_rule_error(ErrorKind::Coinbase, str).into());
        }

        // A standalone transaction will be mined into the next block
        // at best, so its height is at least one more than the current
        // height.
        let best_height = self.chain.best_height();
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "best_height is the chain tip's height, a u32 header field widened to i64"
        )]
        let next_block_height = best_height + 1;

        // Don't accept transactions that will be expired as of the
        // next block.
        if is_expired_tx(tx, next_block_height) {
            let str = format!("transaction {tx_hash} expired at height {}", tx.expiry);
            return Err(tx_rule_error(ErrorKind::Expired, str).into());
        }

        // Reject votes and treasury spends before stake validation
        // height.
        let is_vote = tx_type == TxType::SSGen;
        let is_tspend = is_treasury_enabled && tx_type == TxType::TSpend;
        let stake_validation_height = self.params.stake_validation_height;
        if (is_vote || is_tspend) && next_block_height < stake_validation_height {
            let str_type = if is_tspend {
                "treasury spends"
            } else {
                "votes"
            };
            let str = format!(
                "{str_type} are not valid until block height {stake_validation_height} \
                 (next block height {next_block_height})"
            );
            return Err(tx_rule_error(ErrorKind::Invalid, str).into());
        }

        // Reject votes on blocks that are too old or too far in the future,
        // votes on unknown blocks, and votes that claim an incorrect block
        // height (dcrd `mempool.go:1492-1502`).  These run right after the
        // stake validation height gate, ahead of the revocation gate and
        // every later check, so a vote that fails one of them is reported
        // for it even when it is also, say, non-standard or over the
        // five-vote limit.
        if is_vote {
            self.check_vote_height_policy(tx, &tx_hash, best_height)?;
            self.check_vote_block(tx, &tx_hash)?;
        }

        // Reject revocations before they can possibly be valid.
        let is_revocation = tx_type == TxType::SSRtx;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "stake_validation_height is a network parameter (4096 on mainnet), far below i64::MAX"
        )]
        if is_revocation && next_block_height < stake_validation_height + 1 {
            let str = format!(
                "revocations are not valid until block height {} (next block \
                 height {next_block_height})",
                stake_validation_height + 1
            );
            return Err(tx_rule_error(ErrorKind::Invalid, str).into());
        }

        // Don't allow non-standard transactions if the mempool config
        // forbids their acceptance and relaying.
        let median_time = self.chain.past_median_time();
        if !self.policy.accept_non_std
            && let Err(err) = check_transaction_standard(
                tx,
                tx_type,
                next_block_height,
                median_time,
                self.policy.min_relay_tx_fee,
            )
        {
            let str = format!("transaction {tx_hash} is not standard: {}", err.description);
            return Err(wrap_tx_rule_error(ErrorKind::NonStandard, str, &err).into());
        }

        // If the transaction is a ticket, ensure that it meets the
        // next stake difficulty.
        let is_ticket = tx_type == TxType::SStx;
        if is_ticket {
            let sdiff = self
                .chain
                .next_stake_difficulty()
                .map_err(PoolError::Other)?;
            if tx.tx_out[0].value < sdiff {
                let str = format!(
                    "transaction {tx_hash} has not enough funds to meet stake \
                     difficulty (ticket diff {} < next diff {sdiff})",
                    tx.tx_out[0].value
                );
                return Err(tx_rule_error(ErrorKind::InsufficientFee, str).into());
            }
        }

        // A non-mix transaction may not spend an output a current mixpool
        // pair request depends on (dcrd `mempool.go:1547-1553`). Applies to
        // every transaction type, so it sits ahead of the vote/revocation
        // branch rather than inside it.
        if let Some(mix) = &self.mixpool_probe
            && mix.non_mix_spends_pair_request(tx)
        {
            let str =
                format!("non-mix transaction {tx_hash} spends current mixpool pair request UTXOs");
            return Err(tx_rule_error(ErrorKind::MixpoolDoubleSpend, str).into());
        }

        // Nor may it spend an output controlled by a misbehaving mixing
        // peer (dcrd `mempool.go:1555-1561`), for every transaction type
        // too.
        if let Some(mix) = &self.mixpool_probe
            && mix.misbehaving_mix_spend(tx)
        {
            let str = format!(
                "non-mix transaction {tx_hash} spends outputs controlled by a \
                 misbehaving mixing peer"
            );
            return Err(tx_rule_error(ErrorKind::MixingMisbehavior, str).into());
        }

        // Aside from a few exceptions for votes and revocations, the
        // transaction may not use any of the same outputs as other
        // transactions already in the pool.
        if !is_vote && !is_revocation {
            self.check_pool_double_spend(tx, tx_type, is_treasury_enabled)?;
        } else if is_vote {
            // Reject votes on blocks that already have a vote that
            // spends the same ticket available.
            self.check_vote_double_spend(tx, &tx_hash)?;

            let vote_already_found = self
                .pool_votes_by_ticket
                .get(&out_key(&tx.tx_in[1].previous_out_point))
                .copied()
                .unwrap_or(0);
            if vote_already_found >= MAX_VOTE_DOUBLE_SPENDS {
                let str = format!(
                    "transaction {} in the pool with more than \
                     {MAX_VOTE_DOUBLE_SPENDS} votes",
                    tx.tx_in[1].previous_out_point
                );
                return Err(tx_rule_error(ErrorKind::TooManyVotes, str).into());
            }
        } else if is_revocation
            && self
                .pool_revocations_by_ticket
                .contains_key(&out_key(&tx.tx_in[0].previous_out_point))
        {
            let str = format!(
                "transaction {} in the pool as a revocation. Only one \
                 revocation is allowed.",
                tx.tx_in[0].previous_out_point
            );
            return Err(tx_rule_error(ErrorKind::DuplicateRevocation, str).into());
        }

        // Fetch all of the unspent transaction outputs referenced by
        // the inputs to this transaction along with the transaction
        // itself for duplicate detection.
        let mut utxo_view = self.fetch_input_utxos(tx, &tx_hash, tree, is_treasury_enabled)?;

        // Don't allow the transaction if it exists in the main chain
        // and is not already fully spent.
        for tx_out_idx in 0..tx.tx_out.len() as u32 {
            let outpoint = OutPoint {
                hash: tx_hash,
                index: tx_out_idx,
                tree,
            };
            if utxo_view
                .lookup_entry(&outpoint)
                .is_some_and(|e| !e.is_spent())
            {
                return Err(
                    tx_rule_error(ErrorKind::AlreadyExists, "transaction already exists").into(),
                );
            }
            utxo_view.remove_entry(&outpoint);
        }

        // Transaction is an orphan if any of the referenced
        // transaction outputs don't exist or are already spent.
        let mut missing_parents: Vec<OutPoint> = Vec::new();
        let mut update_fraud_proof = false;
        for (i, tx_in) in tx.tx_in.iter().enumerate() {
            if (i == 0 && is_vote) || is_tspend {
                continue;
            }

            match utxo_view.lookup_entry(&tx_in.previous_out_point) {
                None => {
                    missing_parents.push(tx_in.previous_out_point);
                    tracef(
                        self.logger.as_ref(),
                        format_args!(
                            "Transaction {tx_hash} uses unknown input {} and will be \
                             considered an orphan",
                            tx_in.previous_out_point
                        ),
                    );
                }
                Some(entry) if entry.is_spent() => {
                    missing_parents.push(tx_in.previous_out_point);
                    tracef(
                        self.logger.as_ref(),
                        format_args!(
                            "Transaction {tx_hash} uses spent input {} and will be \
                             considered an orphan",
                            tx_in.previous_out_point
                        ),
                    );
                }
                Some(entry) => {
                    // Check the fraud proof data.  If anything does not
                    // match, flag the update.
                    if i64::from(tx_in.block_height) != entry.block_height()
                        || tx_in.block_index != entry.block_index()
                        || tx_in.value_in != entry.amount()
                    {
                        update_fraud_proof = true;
                    }
                }
            }
        }

        if !missing_parents.is_empty() {
            return Ok(missing_parents);
        }

        // Update the fraud proof data on the transaction inputs as
        // necessary so it is correct when relaying the transaction.
        let mut tx = Cow::Borrowed(tx);
        if update_fraud_proof {
            // Copy the transaction so the caller's is left as it was
            // (dcrd `dcrutil.NewTxDeepTxIns`).
            for (i, tx_in) in tx.to_mut().tx_in.iter_mut().enumerate() {
                // Skip stakebase inputs and treasury spends.
                if (i == 0 && is_vote) || is_tspend {
                    continue;
                }

                let Some(entry) = utxo_view
                    .lookup_entry(&tx_in.previous_out_point)
                    .filter(|e| !e.is_spent())
                else {
                    continue;
                };

                // Set the fraud proof data on the transaction input.
                tx_in.value_in = entry.amount();
                tx_in.block_height = entry.block_height() as u32;
                tx_in.block_index = entry.block_index();
            }
        }

        // Don't allow the transaction into the mempool unless its
        // sequence lock is active.  Sequence locks do not apply to
        // votes or treasury spends since they do not involve spending
        // normal utxos.
        let check_seq_locks = !is_vote && !is_tspend;
        if check_seq_locks {
            let seq_lock = self.chain.calc_sequence_lock(&tx, &tx_hash, &utxo_view)?;
            if !sequence_lock_active(&seq_lock, next_block_height, median_time) {
                let str = "transaction sequence locks on inputs not met";
                return Err(tx_rule_error(ErrorKind::SeqLockUnmet, str).into());
            }
        }

        // Perform several checks on the transaction inputs using the
        // invariant rules from the chain.  Also returns the fees
        // associated with the transaction.
        let best_hash = self.chain.best_hash();
        let best_header = self
            .chain
            .header_by_hash(&best_hash)
            .ok_or_else(|| PoolError::Other(format!("block {best_hash} is not known")))?;
        let tx_fee = check_transaction_inputs(
            &mut self.subsidy_cache,
            &tx,
            next_block_height,
            |op| utxo_view.lookup_entry(op),
            true,
            &self.params,
            &best_header,
            is_treasury_enabled,
            is_auto_revocations_enabled,
            subsidy_split_variant,
        )
        .map_err(|e| PoolError::Rule(chain_rule_error(e)))?;

        // Don't allow transactions with non-standard inputs if the
        // mempool config forbids their acceptance and relaying.
        if !self.policy.accept_non_std
            && let Err(err) = check_inputs_standard(
                &tx,
                tx_type,
                |op| {
                    utxo_view
                        .lookup_entry(op)
                        .map(|e| (e.script_version(), e.pk_script()))
                },
                is_treasury_enabled,
            )
        {
            let str = format!(
                "transaction {tx_hash} has a non-standard input: {}",
                err.description
            );
            return Err(wrap_tx_rule_error(ErrorKind::NonStandard, str, &err).into());
        }

        // Don't allow transactions with an excessive number of
        // signature operations which would result in making it
        // impossible to mine.
        // dcrd 2.2 consolidated the regular and P2SH counting into
        // CountTotalSigOps.
        let total_sig_ops = count_total_sig_ops(
            &tx,
            false,
            is_vote,
            |op| utxo_view.lookup_entry(op),
            is_treasury_enabled,
        )
        .map_err(|e| PoolError::Rule(chain_rule_error(e)))?;
        // dcrd compares against uint32(MaxSigOpsPerTx); mirror the
        // truncating conversion exactly.
        if total_sig_ops > self.policy.max_sig_ops_per_tx as u32 {
            let str = format!(
                "transaction {tx_hash} has too many sigops: {total_sig_ops} > {}",
                self.policy.max_sig_ops_per_tx
            );
            return Err(tx_rule_error(ErrorKind::NonStandard, str).into());
        }

        // Don't allow transactions with fees too low to get into a
        // mined block.  This only applies to regular transactions,
        // ticket purchases, treasury spends, and treasury adds; the
        // types integral to block production are required to be
        // feeless.
        let is_treasury_add = is_treasury_enabled && tx_type == TxType::TAdd;
        let serialized_size = tx.serialize_size() as i64;
        let min_fee = calc_min_required_tx_relay_fee(serialized_size, self.policy.min_relay_tx_fee);
        if tx_fee < min_fee
            && (tx_type == TxType::Regular || is_ticket || is_treasury_add || is_tspend)
        {
            let tx_type_str = match () {
                _ if tx_type == TxType::Regular => "regular ",
                _ if is_ticket => "ticket purchase ",
                _ if is_treasury_add => "treasury add ",
                _ if is_tspend => "treasury spend ",
                _ => "",
            };
            let str = format!(
                "{tx_type_str}transaction {tx_hash} pays a fee of {tx_fee} atoms \
                 which is under the required fee of {min_fee} atoms for a \
                 {serialized_size}-byte transaction"
            );
            return Err(tx_rule_error(ErrorKind::InsufficientFee, str).into());
        }

        // Make sure the current fee is sensible unless high fees are
        // explicitly allowed.
        if !allow_high_fees {
            let max_fee = calc_min_required_tx_relay_fee(
                serialized_size.wrapping_mul(MAX_RELAY_FEE_MULTIPLIER),
                self.policy.min_relay_tx_fee,
            );
            if tx_fee > max_fee {
                let str = format!(
                    "transaction {tx_hash} has {tx_fee} fee which is above the \
                     allowHighFee check threshold amount of {max_fee}"
                );
                return Err(tx_rule_error(ErrorKind::FeeTooHigh, str).into());
            }
        }

        // Verify crypto signatures for each input and reject the
        // transaction if any don't verify.  The chain's signature
        // cache remembers the successful verifications so the block
        // connect skips them (dcrd passes its `sigCache` here).
        let flags = self
            .chain
            .standard_verify_flags()
            .map_err(PoolError::Other)?;
        let sig_cache = self.chain.sig_cache();
        validate_transaction_scripts_with_hash(
            &tx,
            Some(&tx_hash),
            |op| utxo_view.lookup_entry(op),
            flags,
            sig_cache.as_deref(),
            is_auto_revocations_enabled,
        )
        .map_err(|e| PoolError::Rule(chain_rule_error(e)))?;

        // Reject recent votes that do not vote on a winning ticket for the
        // block that is being voted on (dcrd `mempool.go:1849-1861`).  This
        // runs after the signatures are checked, so an unsigned vote cannot
        // make the pool look winners up, which can be expensive for older
        // blocks.
        if is_vote {
            self.check_vote_ticket(&tx, &tx_hash, best_height)?;
        }

        // Only allow treasury spends that have a valid expiry.
        if is_treasury_enabled && is_tspend {
            self.check_tspend_policy(&tx, &tx_hash, next_block_height)?;
            // dcrd notifies here, inside the policy block and before the
            // transaction is added (`mempool.go:1926-1929`), so a tspend
            // that clears policy is announced even if a later step keeps
            // it out of the pool.
            if let Some(receiver) = &mut self.tspend_receiver {
                receiver.tspend_received(&tx);
            }

            tracef(
                self.logger.as_ref(),
                format_args!(
                    "TSpend allowed in mempool: nbh {next_block_height} expiry {} tvi {} tvim \
                     {} tspends {}",
                    tx.expiry,
                    self.params.treasury_vote_interval,
                    self.params.treasury_vote_interval_multiplier,
                    self.tspends.len()
                ),
            );
        }

        let tx_desc = Arc::new(TxDesc {
            tx: tx.into_owned(),
            tx_hash,
            tree,
            tx_type,
            added_unix: self.chain.now_unix(),
            height: self.event_height.unwrap_or(best_height),
            fee: tx_fee,
            total_sig_ops: i64::from(total_sig_ops),
            tx_size: serialized_size,
        });

        // Tickets cannot be included in a block until all inputs have
        // been approved by stakeholders, so tickets with mempool
        // inputs are placed in a separate stage pool.
        if tx_type == TxType::SStx && self.has_mempool_input(&tx_desc.tx) {
            debugf(
                self.logger.as_ref(),
                format_args!("Adding ticket {tx_hash} with mempool dependency to stage pool"),
            );
            self.stage_transaction(tx_desc);
            return Ok(Vec::new());
        }

        // Add to transaction pool.
        self.add_transaction(tx_desc.clone());
        let tx = &tx_desc.tx;

        // A regular transaction entering the mempool causes mempool
        // tickets that redeem it to move to the stage pool.
        if !is_new && tx_type == TxType::Regular {
            for redeemer in Self::collect_redeemers(&self.outpoints, tx, &tx_hash) {
                if redeemer.tx_type == TxType::SStx {
                    let redeemer_hash = redeemer.tx_hash;
                    self.remove_transaction(&redeemer.tx, &redeemer_hash, true);
                    self.stage_transaction(redeemer);
                    debugf(
                        self.logger.as_ref(),
                        format_args!(
                            "Moved ticket {redeemer_hash} dependent on {tx_hash} into stage pool"
                        ),
                    );
                }
            }
        }

        // Keep track of votes separately.
        if is_vote {
            self.vote_track.add_vote(tx, &tx_hash, self.logger.as_ref());
        }

        // Keep track of tspends separately.
        if is_tspend {
            self.tspends.insert(tx_hash.0);
        }

        debugf(
            self.logger.as_ref(),
            format_args!(
                "Accepted transaction {tx_hash} (pool size: {})",
                self.pool.len()
            ),
        );

        Ok(Vec::new())
    }

    /// The treasury spend policy checks from the tail of dcrd's
    /// `maybeAcceptTransaction`: expiry sanity, the concurrent tspend
    /// limit, the Pi key signature, and the mined-on-ancestor check.
    fn check_tspend_policy(
        &self,
        tx: &MsgTx,
        tx_hash: &Hash,
        next_block_height: i64,
    ) -> Result<(), PoolError> {
        let tvi = self.params.treasury_vote_interval;
        let mul = self.params.treasury_vote_interval_multiplier;

        // Ensure the tspend expiry isn't too far in the future, before
        // its voting is supposed to start: the vote starting greater
        // than or equal to two full voting windows in the future.
        let vote_start = match dcroxide_standalone::calc_tspend_window(tx.expiry, tvi, mul) {
            Ok((vote_start, _)) => vote_start,
            Err(err) => {
                let str = format!("Invalid tspend expiry {}: {err} ", tx.expiry);
                return Err(tx_rule_error(ErrorKind::TSpendInvalidExpiry, str).into());
            }
        };
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "tvi and mul are network parameters (288 and 12 on mainnet), so 2 * tvi * mul is small"
        )]
        let vote_start_thresh = (2 * tvi * mul) as i64;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "vote_start is a u32 and next_block_height a chain height within u32 range plus one, so the difference cannot overflow i64"
        )]
        let blocks_to_vote_start = i64::from(vote_start) - next_block_height;
        let vote_start_distant_future =
            i64::from(vote_start) > next_block_height && blocks_to_vote_start >= vote_start_thresh;
        if vote_start_distant_future {
            let str = format!(
                "Tspend voting too far in the future: voting starts in \
                 {blocks_to_vote_start} blocks while the voting threshold is \
                 {vote_start_thresh} blocks"
            );
            return Err(tx_rule_error(ErrorKind::TSpendInvalidExpiry, str).into());
        }

        // Only allow up to the maximum number of concurrent tspends in
        // the mempool.
        if self.tspends.len() >= MEMPOOL_MAX_CONCURRENT_TSPENDS {
            let str = format!(
                "Mempool can only hold {MEMPOOL_MAX_CONCURRENT_TSPENDS} concurrent \
                 TSpend transactions"
            );
            return Err(tx_rule_error(ErrorKind::TooManyTSpends, str).into());
        }

        // Verify that this tspend uses a well-known Pi key and that
        // the signature is valid.
        let (signature, pub_key) = match dcroxide_stake::check_tspend(tx) {
            Ok(parts) => parts,
            Err(err) => {
                let str = format!("Mempool invalid TSpend: {err}");
                return Err(tx_rule_error(ErrorKind::Invalid, str).into());
            }
        };
        if !self.params.pi_key_exists(&pub_key) {
            let str = format!("Unknown Pi Key: {}", hex_string(&pub_key));
            return Err(tx_rule_error(ErrorKind::Invalid, str).into());
        }
        if let Err(err) = verify_tspend_signature(tx, &signature, &pub_key) {
            let str = format!("Mempool invalid TSpend signature: {err}");
            return Err(tx_rule_error(ErrorKind::Invalid, str).into());
        }

        // Verify that this tspend hash has not been included in an
        // ancestor block yet.
        if let Err(err) = self.chain.tspend_mined_on_ancestor(tx_hash) {
            return Err(tx_rule_error(ErrorKind::TSpendMinedOnAncestor, err).into());
        }

        Ok(())
    }

    /// The public acceptance entry point (dcrd
    /// `MaybeAcceptTransaction`).
    pub fn maybe_accept_transaction_pub(
        &mut self,
        tx: &MsgTx,
        is_new: bool,
    ) -> Result<Vec<OutPoint>, PoolError> {
        let check_tx_flags = self.determine_check_tx_flags()?;
        self.maybe_accept_transaction(tx, &tx.tx_hash(), is_new, true, true, check_tx_flags)
    }

    /// Handle the insertion of a set of not new transactions that may
    /// have dependencies within the set, provided in block order (dcrd
    /// `MaybeAcceptTransactions`; the errors dcrd folds into a
    /// `MultiError` are returned as a list).
    pub fn maybe_accept_transactions(&mut self, txns: &[MsgTx]) -> Vec<PoolError> {
        let check_tx_flags = match self.determine_check_tx_flags() {
            Ok(flags) => flags,
            Err(err) => return vec![err],
        };

        let hashes: Vec<Hash> = txns.iter().map(|tx| tx.tx_hash()).collect();
        for (tx, hash) in txns.iter().zip(&hashes).take(txns.len().saturating_sub(1)) {
            self.transient.insert(hash.0, tx.clone());
        }
        let mut errors = Vec::new();
        for (tx, hash) in txns.iter().zip(&hashes).rev() {
            self.transient.remove(&hash.0);
            if let Err(err) =
                self.maybe_accept_transaction(tx, hash, false, true, true, check_tx_flags)
            {
                if !is_double_spend_or_duplicate_error(&err) {
                    self.remove_transaction(tx, hash, true);
                    continue;
                }
                errors.push(err);
            }
        }
        errors
    }

    /// Whether dcrd, with its tip still at the block whose maintenance
    /// is running, finds every input of `tx`, an orphan a later block of
    /// the batch mined (dcrd `fetchInputUtxos`,
    /// `internal/mempool/mempool.go:1240-1276`).  An input whose
    /// transaction was mined no later than this block is a chain output
    /// there, since nothing before the later block spends it.  One whose
    /// transaction a later block mined is there only when the pool or
    /// stage pool holds that transaction, or it is one of the orphans
    /// `mined_here` taken as accepted at this block.
    fn inputs_held_before(
        &self,
        tx: &MsgTx,
        mined_here: &[Hash],
        mined_later: &dyn Fn(&Hash) -> bool,
    ) -> bool {
        tx.tx_in.iter().all(|tx_in| {
            let parent = &tx_in.previous_out_point.hash;
            !mined_later(parent)
                || self.pool.contains_key(&parent.0)
                || self.staged.contains_key(&parent.0)
                || mined_here.contains(parent)
        })
    }

    /// Accept orphans that depended on the passed transaction,
    /// repeating for newly accepted transactions (dcrd
    /// `processOrphans`).  `mined_later` names the transactions a later
    /// block of the same drained batch mined (see
    /// [`process_orphans_accepted_in_batch`](TxPool::process_orphans_accepted_in_batch));
    /// every other caller names none.
    fn process_orphans_internal(
        &mut self,
        accepted_tx: &MsgTx,
        accepted_hash: &Hash,
        check_tx_flags: AgendaFlags,
        mined_later: &dyn Fn(&Hash) -> bool,
    ) -> Vec<(Hash, MsgTx)> {
        // With no orphans there is nothing to redeem the passed
        // transaction's outputs or to double spend its inputs, so dcrd's
        // loop below would find nothing and remove nothing.  Return
        // before the work it does per output: the connected-block
        // maintenance runs this for every transaction of every block.
        if self.orphans.is_empty() {
            return Vec::new();
        }

        let mut accepted_txns: Vec<(Hash, MsgTx)> = Vec::new();
        // Every orphan taken as accepted, shared with the orphan pool's
        // copies, for the double-spend removal below.
        let mut accepted_msgs: Vec<Arc<MsgTx>> = Vec::new();
        // The orphans a later block of the batch mined that are taken as
        // accepted here, as dcrd's pool holds them at this block.
        let mut mined_here: Vec<Hash> = Vec::new();

        // Start with processing at least the passed transaction, which
        // the list borrows (`None`); the orphans queued after it are
        // shared with the orphan pool's copies rather than cloned, as
        // dcrd's list holds `*dcrutil.Tx` pointers.
        let mut process_list: VecDeque<(Option<Arc<MsgTx>>, Hash)> =
            VecDeque::from([(None, *accepted_hash)]);
        while let Some((process_orphan, process_hash)) = process_list.pop_front() {
            let process_item: &MsgTx = process_orphan.as_deref().unwrap_or(accepted_tx);

            let tx_type = dcroxide_stake::determine_tx_type(process_item);
            let tree = tree_for_type(tx_type);

            for tx_out_idx in 0..process_item.tx_out.len() as u32 {
                // Look up all orphans that redeem the output that is
                // now available.
                let key = (process_hash.0, tx_out_idx, tree);
                let mut orphans: Vec<(Hash, Arc<MsgTx>)> = self
                    .orphans_by_prev
                    .get(&key)
                    .map(|m| m.iter().map(|(k, v)| (Hash(*k), v.clone())).collect())
                    .unwrap_or_default();

                // Try them in a random order.  Only one child of a
                // given output can be accepted -- the loop below takes
                // the first that succeeds and breaks -- so whatever
                // decides this order decides which of several rival
                // spends of the same outpoint enters the pool.  dcrd
                // ranges over a Go map, so its choice is unpredictable
                // per execution, and it treats tracking several
                // children of one output as anti-griefing machinery
                // (`mempool.go:2155-2177`).  `orphans_by_prev`'s inner
                // map is a `BTreeMap` keyed by child hash, so iterating
                // it would hand the win to the numerically smallest
                // hash every time, which an attacker reaches by
                // grinding a nonce for a handful of tries.  Drawing the
                // order restores the property dcrd relies on, the same
                // way the eviction source above does; both are recorded
                // in PARITY.md's divergences table.
                shuffle_trial_order(&mut orphans, || self.chain.random_u64());

                // Potentially accept an orphan into the tx pool.
                for (orphan_hash, orphan_tx) in orphans {
                    let result = self.maybe_accept_transaction(
                        &orphan_tx,
                        &orphan_hash,
                        true,
                        true,
                        false,
                        check_tx_flags,
                    );

                    // An orphan a later block of the batch mined is a
                    // duplicate of a chain transaction here or, when
                    // the batch spent all its outputs too, an orphan of
                    // its own spent inputs.  dcrd, whose tip is still
                    // this block, sees neither: it accepts the orphan
                    // when its chain or pool holds every input at this
                    // block, and the later block then removes it alone
                    // (`RemoveTransaction(tx, false)`).  Take it as
                    // accepted without pooling it, so its redeemers are
                    // processed here as in dcrd, or else leave it an
                    // orphan, as dcrd does.
                    let mined = match &result {
                        Err(err) => is_already_exists_error(err),
                        Ok(missing) => !missing.is_empty(),
                    } && mined_later(&orphan_hash);
                    if mined {
                        if !self.inputs_held_before(&orphan_tx, &mined_here, mined_later) {
                            continue;
                        }
                        accepted_msgs.push(orphan_tx.clone());
                        mined_here.push(orphan_hash);
                        self.remove_orphan(&orphan_hash, false);
                        process_list.push_back((Some(orphan_tx), orphan_hash));
                        break;
                    }

                    match result {
                        Err(_) => {
                            // The orphan is now invalid, so there is no
                            // way any other orphans which redeem any of
                            // its outputs can be accepted.  Remove
                            // them.
                            self.remove_orphan(&orphan_hash, true);
                            break;
                        }
                        Ok(missing) if !missing.is_empty() => {
                            // Transaction is still an orphan.  Try the
                            // next orphan which redeems this output.
                            continue;
                        }
                        Ok(_) => {
                            // Transaction was accepted into the main
                            // pool.  Add it to the accepted list,
                            // remove it from the orphan pool, and
                            // process any orphans that depend on it
                            // too.  Only one transaction for this
                            // outpoint can be accepted.
                            accepted_txns.push((orphan_hash, (*orphan_tx).clone()));
                            accepted_msgs.push(orphan_tx.clone());
                            self.remove_orphan(&orphan_hash, false);
                            process_list.push_back((Some(orphan_tx), orphan_hash));
                            break;
                        }
                    }
                }
            }
        }

        // Recursively remove any orphans that also redeem any outputs
        // redeemed by the accepted transactions since those are now
        // definitive double spends.
        self.remove_orphan_double_spends(accepted_tx);
        for tx in &accepted_msgs {
            self.remove_orphan_double_spends(tx);
        }

        accepted_txns
    }

    /// The public orphan processing entry point (dcrd
    /// `ProcessOrphans`).  `accepted_hash` is the hash of `accepted_tx`,
    /// which dcrd's `*dcrutil.Tx` carries cached.
    pub fn process_orphans(
        &mut self,
        accepted_tx: &MsgTx,
        accepted_hash: &Hash,
        check_tx_flags: AgendaFlags,
    ) -> Vec<Hash> {
        self.process_orphans_accepted(accepted_tx, accepted_hash, check_tx_flags)
            .into_iter()
            .map(|(hash, _)| hash)
            .collect()
    }

    /// The same, keeping each accepted transaction alongside its hash.
    ///
    /// dcrd's `ProcessOrphans` hands back the `*dcrutil.Tx` values and
    /// its callers announce from those, so nothing has to look a
    /// transaction up again after accepting it -- and nothing can miss
    /// one that left the pool in between.
    pub fn process_orphans_accepted(
        &mut self,
        accepted_tx: &MsgTx,
        accepted_hash: &Hash,
        check_tx_flags: AgendaFlags,
    ) -> Vec<(Hash, MsgTx)> {
        self.process_orphans_internal(accepted_tx, accepted_hash, check_tx_flags, &|_| false)
    }

    /// [`process_orphans_accepted`](TxPool::process_orphans_accepted) for
    /// a connected block whose maintenance runs in a batch after later
    /// blocks connected too; `mined_later` names the transactions those
    /// later blocks mined.
    ///
    /// dcrd processes a connected block's orphans with the chain tip at
    /// that block (`server.go:3046-3053`), so an orphan a later block
    /// mines is not in the chain yet: it is accepted, and the orphans
    /// redeeming it with it, and the later block then removes it alone
    /// (`RemoveTransaction(tx, false)`).  Processed with the tip already
    /// at the later block, that orphan exists in the chain and fails as
    /// a duplicate, or as an orphan of its own spent inputs when the
    /// batch spent all its outputs too, and discarding it as an invalid
    /// orphan would discard every orphan redeeming it.  When its inputs
    /// are ones dcrd's chain or pool holds at this block, it is taken as
    /// accepted instead: dropped alone from the orphan pool, not pooled
    /// or returned, since it is mined, and processed for its redeemers,
    /// which are accepted and returned here, as dcrd accepts and
    /// announces them at this block.  An orphan whose inputs dcrd would
    /// still miss stays an orphan, as in dcrd.
    pub fn process_orphans_accepted_in_batch(
        &mut self,
        accepted_tx: &MsgTx,
        accepted_hash: &Hash,
        check_tx_flags: AgendaFlags,
        mined_later: &dyn Fn(&Hash) -> bool,
    ) -> Vec<(Hash, MsgTx)> {
        self.process_orphans_internal(accepted_tx, accepted_hash, check_tx_flags, mined_later)
    }

    /// The main workhorse for handling insertion of new free-standing
    /// transactions, returning the hashes accepted to the main pool
    /// with the passed transaction first (dcrd `ProcessTransaction`).
    pub fn process_transaction(
        &mut self,
        tx: &MsgTx,
        allow_orphan: bool,
        allow_high_fees: bool,
        tag: Tag,
    ) -> Result<Vec<Hash>, PoolError> {
        Ok(self
            .process_transaction_accepted(tx, allow_orphan, allow_high_fees, tag)?
            .into_iter()
            .map(|(hash, _)| hash)
            .collect())
    }

    /// The same, keeping each accepted transaction alongside its hash
    /// so callers announce from the values rather than looking them up
    /// again (dcrd `ProcessTransaction`, whose result carries the
    /// `*dcrutil.Tx` values).
    pub fn process_transaction_accepted(
        &mut self,
        tx: &MsgTx,
        allow_orphan: bool,
        allow_high_fees: bool,
        tag: Tag,
    ) -> Result<Vec<(Hash, MsgTx)>, PoolError> {
        let check_tx_flags = self.determine_check_tx_flags()?;
        let tx_hash = tx.tx_hash();

        // Potentially accept the transaction to the memory pool.
        let missing_parents = self
            .maybe_accept_transaction(tx, &tx_hash, true, allow_high_fees, true, check_tx_flags)
            .inspect_err(|err| self.log_process_failure(&tx_hash, err))?;

        if missing_parents.is_empty() {
            // Accept any orphan transactions that depend on this
            // transaction and repeat for those accepted transactions
            // until there are no more.
            let new_txs = self.process_orphans_internal(tx, &tx_hash, check_tx_flags, &|_| false);
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "new_txs.len() counts live transactions, far below usize::MAX"
            )]
            let mut accepted = Vec::with_capacity(new_txs.len() + 1);

            // Add the parent transaction first so remote nodes do not
            // add orphans.
            accepted.push((tx_hash, tx.clone()));
            accepted.extend(new_txs);
            return Ok(accepted);
        }

        // The transaction is an orphan.  Reject it if the flag to
        // allow orphans is not set.
        if !allow_orphan {
            // Only use the first missing parent transaction in the
            // error message.
            let str = format!(
                "orphan transaction {tx_hash} references output {} of unknown \
                 or fully-spent transaction",
                missing_parents[0]
            );
            return Err(tx_rule_error(ErrorKind::Orphan, str).into());
        }

        // Potentially add the orphan transaction to the orphan pool.
        if let Err(err) = self.maybe_add_orphan(tx, &tx_hash, tag) {
            let err = PoolError::from(err);
            self.log_process_failure(&tx_hash, &err);
            return Err(err);
        }
        Ok(Vec::new())
    }

    /// The trace line dcrd's `ProcessTransaction` defers for a failure
    /// (`mempool.go:2371-2375`).  The deferred function reads the
    /// function's `err` variable, which holds the errors of the
    /// acceptance and of adding the orphan; the agenda lookup fails
    /// before the function is deferred, and the refusal of an orphan
    /// when orphans are not allowed is returned without passing through
    /// the variable, so neither is logged (QK-0030).
    fn log_process_failure(&self, tx_hash: &Hash, err: &PoolError) {
        tracef(
            self.logger.as_ref(),
            format_args!("Failed to process transaction {tx_hash}: {err}"),
        );
    }

    /// Prune tickets, votes, and revocations that can no longer be
    /// mined (dcrd `pruneStakeTx`).
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "tx_desc.height is a chain height within u32 range and the prune distances are at most 288, so the sums cannot overflow i64"
    )]
    fn prune_stake_tx_internal(
        &mut self,
        required_stake_difficulty: i64,
        height: i64,
        is_auto_revocations_enabled: bool,
    ) {
        if !self.pool_stake_txs.is_empty() {
            let pool_descs: Vec<Arc<TxDesc>> = self
                .pool_stake_txs
                .iter()
                .filter_map(|hash| self.pool.get(hash).cloned())
                .collect();
            for tx_desc in pool_descs {
                let tx_type = tx_desc.tx_type;
                if tx_type == TxType::SStx && tx_desc.height + HEIGHT_DIFF_TO_PRUNE_TICKET < height
                {
                    self.remove_transaction(&tx_desc.tx, &tx_desc.tx_hash, true);
                    continue;
                }
                if tx_type == TxType::SStx && tx_desc.tx.tx_out[0].value < required_stake_difficulty
                {
                    self.remove_transaction(&tx_desc.tx, &tx_desc.tx_hash, true);
                    continue;
                }
                if (tx_type == TxType::SSRtx || tx_type == TxType::SSGen)
                    && tx_desc.height + HEIGHT_DIFF_TO_PRUNE_VOTES < height
                {
                    self.remove_transaction(&tx_desc.tx, &tx_desc.tx_hash, true);
                    continue;
                }
                if is_auto_revocations_enabled && tx_type == TxType::SSRtx {
                    // When the automatic ticket revocations agenda is
                    // active, any revocations that remain in the mempool
                    // are no longer valid after a new block.
                    self.remove_transaction(&tx_desc.tx, &tx_desc.tx_hash, true);
                    continue;
                }
            }
        }
        if !self.staged_stake_txs.is_empty() {
            let staged_descs: Vec<Arc<TxDesc>> = self
                .staged_stake_txs
                .iter()
                .filter_map(|hash| self.staged.get(hash).cloned())
                .collect();
            for tx_desc in staged_descs {
                let tx_type = tx_desc.tx_type;
                if tx_type == TxType::SStx && tx_desc.tx.tx_out[0].value < required_stake_difficulty
                {
                    debugf(
                        self.logger.as_ref(),
                        format_args!(
                            "Pruning ticket {} with insufficient stake difficulty from stage pool",
                            tx_desc.tx_hash
                        ),
                    );
                    self.remove_staged_transaction(&tx_desc);
                    continue;
                }
                if tx_type == TxType::SStx && tx_desc.height + HEIGHT_DIFF_TO_PRUNE_TICKET < height
                {
                    debugf(
                        self.logger.as_ref(),
                        format_args!(
                            "Pruning old ticket {} added at height {} from stage pool",
                            tx_desc.tx_hash, tx_desc.height
                        ),
                    );
                    self.remove_staged_transaction(&tx_desc);
                    continue;
                }
                if is_auto_revocations_enabled && tx_type == TxType::SSRtx {
                    self.remove_transaction(&tx_desc.tx, &tx_desc.tx_hash, true);
                    continue;
                }
            }
        }

        // Prune old votes from the map of per-block votes (dcrd
        // `mempool.go:2269-2270`).  The vote transactions above go by the
        // height they were accepted at and the metadata by the height the
        // first vote on the block claims, so a vote accepted late can
        // outlive its metadata, and while it does, a second vote by its
        // ticket on the same block passes `check_vote_double_spend`, up to
        // the five-vote cap, as in dcrd.
        self.vote_track
            .prune_old_votes(height, self.logger.as_ref());
    }

    /// Prune stake transactions that are no longer deemed relevant for
    /// the given parameters, which are expected to be relative to the
    /// best chain tip: it is meant to run each time a block is added to
    /// the main chain (dcrd `PruneStakeTx`).
    ///
    /// It prunes ticket purchases accepted more than 288 blocks before the
    /// height or below the given required stake difficulty, votes and
    /// revocations accepted more than ten blocks before it (every
    /// revocation while the automatic revocations agenda is active), and
    /// the vote metadata of blocks whose first vote claims a height more
    /// than ten blocks below it.  Nothing
    /// is pruned when the agenda cannot be read.
    pub fn prune_stake_tx(&mut self, required_stake_difficulty: i64, height: i64) {
        let Ok(is_auto_revocations_enabled) = self.chain.is_auto_revocations_agenda_active() else {
            return;
        };
        self.prune_stake_tx_internal(
            required_stake_difficulty,
            height,
            is_auto_revocations_enabled,
        );
    }

    /// Prune expired transactions from the main and stage pools (dcrd
    /// `PruneExpiredTx`); the height is the current best chain tip
    /// height.
    pub fn prune_expired_tx(&mut self, height: i64) {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "height is the chain tip's height, a u32 header field widened to i64"
        )]
        let next_block_height = height + 1;
        if next_block_height <= 0 {
            return;
        }
        let limit = u32::try_from(next_block_height).unwrap_or(u32::MAX);

        // dcrd ranges over the map it removes from, which never yields
        // an entry removed before the range reaches it (the Go spec's
        // `for` statements), so one an earlier expiry took along as a
        // redeemer is neither logged nor removed again.
        if self
            .pool_expiring
            .first()
            .is_some_and(|&(exp, _)| exp <= limit)
        {
            let mut expired_hashes: Vec<[u8; 32]> = self
                .pool_expiring
                .range(..=(limit, [0xff; 32]))
                .map(|&(_, hash)| hash)
                .collect();
            expired_hashes.sort_unstable();
            for hash in expired_hashes {
                let Some(tx_desc) = self.pool.get(&hash).cloned() else {
                    continue;
                };
                if is_expired_tx(&tx_desc.tx, next_block_height) {
                    debugf(
                        self.logger.as_ref(),
                        format_args!(
                            "Pruning expired transaction {} from the mempool",
                            tx_desc.tx_hash
                        ),
                    );
                    self.remove_transaction(&tx_desc.tx, &tx_desc.tx_hash, true);
                }
            }
        }

        if self
            .staged_expiring
            .first()
            .is_some_and(|&(exp, _)| exp <= limit)
        {
            let mut expired_hashes: Vec<[u8; 32]> = self
                .staged_expiring
                .range(..=(limit, [0xff; 32]))
                .map(|&(_, hash)| hash)
                .collect();
            expired_hashes.sort_unstable();
            for hash in expired_hashes {
                let Some(tx_desc) = self.staged.get(&hash).cloned() else {
                    continue;
                };
                if is_expired_tx(&tx_desc.tx, next_block_height) {
                    debugf(
                        self.logger.as_ref(),
                        format_args!(
                            "Pruning expired transaction {} from the stage pool",
                            tx_desc.tx_hash
                        ),
                    );
                    self.remove_staged_transaction(&tx_desc);
                }
            }
        }
    }

    /// The number of transactions in the main pool (dcrd `Count`).
    pub fn count(&self) -> usize {
        self.pool.len()
    }

    /// Whether the main pool, stage pool, and orphan pool are all empty.
    /// Used by connected-block notifications during IBD to skip per-transaction
    /// pool maintenance in O(1) when nothing can match.
    pub fn is_empty_with_orphans(&self) -> bool {
        self.pool.is_empty() && self.staged.is_empty() && self.orphans.is_empty()
    }

    /// The hashes of all transactions in the main pool (dcrd
    /// `TxHashes`).
    pub fn tx_hashes(&self) -> Vec<Hash> {
        self.pool.keys().map(|k| Hash(*k)).collect()
    }

    /// Descriptors for all transactions in the main pool (dcrd
    /// `TxDescs`).
    pub fn tx_descs(&self) -> Vec<Arc<TxDesc>> {
        self.pool.values().cloned().collect()
    }

    /// The hashes of all orphans in the orphan pool.
    pub fn orphan_hashes(&self) -> Vec<Hash> {
        self.orphans.keys().map(|k| Hash(*k)).collect()
    }

    /// The hashes of all transactions in the stage pool.
    pub fn staged_hashes(&self) -> Vec<Hash> {
        self.staged.keys().map(|k| Hash(*k)).collect()
    }

    /// Mining descriptors for all transactions in the pool (dcrd
    /// `miningDescs`).
    pub fn mining_descs(&self) -> Vec<Arc<TxDesc>> {
        self.pool.values().cloned().collect()
    }

    /// A snapshot of the pool's transactions and their relationships
    /// (dcrd `MiningView`, part of the mining `TxSource` contract).
    pub fn mining_view(&self) -> TxMiningView {
        let pool = &self.pool;
        self.mining_view
            .clone_view(self.mining_descs(), &|hash| pool.get(&hash.0).cloned())
    }

    /// The last time a transaction was added to or removed from the
    /// main pool, as unix seconds (dcrd `LastUpdated`).
    pub fn last_updated_unix(&self) -> i64 {
        self.last_updated_unix
    }
}

/// Whether the error indicates a transaction was rejected due to a
/// double spend or already existing (dcrd
/// `isDoubleSpendOrDuplicateError`).
fn is_double_spend_or_duplicate_error(err: &PoolError) -> bool {
    match err {
        PoolError::Rule(rule) => match &rule.err {
            crate::RuleErrorSource::Mempool(kind) => {
                matches!(kind, ErrorKind::Duplicate | ErrorKind::AlreadyExists)
            }
            crate::RuleErrorSource::Chain(chain_err) => {
                chain_err.kind == dcroxide_blockchain::RuleErrorKind::MissingTxOut
            }
        },
        PoolError::Other(_) => false,
    }
}

/// Whether the error is the rejection of a transaction whose outputs
/// already exist unspent in the chain (dcrd `ErrAlreadyExists`).
fn is_already_exists_error(err: &PoolError) -> bool {
    matches!(
        err,
        PoolError::Rule(RuleError {
            err: crate::RuleErrorSource::Mempool(ErrorKind::AlreadyExists),
            ..
        })
    )
}

fn hex_string(bytes: &[u8]) -> String {
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "bytes.len() <= isize::MAX, so bytes.len() * 2 <= usize::MAX - 1"
    )]
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

impl<C: PoolChain> dcroxide_mining::TemplateTxSource for TxPool<C> {
    fn mining_view(&self) -> dcroxide_mining::TxMiningView {
        TxPool::mining_view(self)
    }

    fn have_transaction(&self, hash: &Hash) -> bool {
        TxPool::have_transaction(self, hash)
    }

    fn have_all_transactions(&self, hashes: &[Hash]) -> bool {
        TxPool::have_all_transactions(self, hashes)
    }

    fn vote_hashes_for_block(&self, hash: &Hash) -> Vec<Hash> {
        TxPool::vote_hashes_for_block(self, hash)
    }

    fn votes_for_blocks(&self, hashes: &[Hash]) -> Vec<Vec<VoteDesc>> {
        TxPool::votes_for_blocks(self, hashes)
    }

    fn is_reg_tx_tree_known_disapproved(&self, hash: &Hash) -> bool {
        TxPool::is_reg_tx_tree_known_disapproved(self, hash)
    }
}

#[cfg(test)]
mod send_tests {
    use super::*;

    /// The daemon shares the pool behind a mutex across its peer and
    /// RPC threads, which requires `Send`.
    #[test]
    fn the_pool_is_send() {
        struct NeverChain;
        impl PoolChain for NeverChain {
            fn next_stake_difficulty(&self) -> Result<i64, String> {
                unimplemented!()
            }
            fn fetch_utxo_view(
                &self,
                _tx: &MsgTx,
                _tx_hash: &Hash,
                _tree: i8,
                _tree_valid: bool,
            ) -> Result<UtxoView, String> {
                unimplemented!()
            }
            fn best_hash(&self) -> Hash {
                unimplemented!()
            }
            fn best_height(&self) -> i64 {
                unimplemented!()
            }
            fn winning_tickets_by_hash(&self, _hash: &Hash) -> Result<Vec<Hash>, String> {
                unimplemented!()
            }
            fn header_by_hash(&self, _hash: &Hash) -> Option<BlockHeader> {
                unimplemented!()
            }
            fn past_median_time(&self) -> i64 {
                unimplemented!()
            }
            fn calc_sequence_lock(
                &self,
                _tx: &MsgTx,
                _tx_hash: &Hash,
                _view: &UtxoView,
            ) -> Result<SequenceLock, PoolError> {
                unimplemented!()
            }
            fn is_treasury_agenda_active(&self) -> Result<bool, String> {
                unimplemented!()
            }
            fn is_auto_revocations_agenda_active(&self) -> Result<bool, String> {
                unimplemented!()
            }
            fn is_subsidy_split_agenda_active(&self) -> Result<bool, String> {
                unimplemented!()
            }
            fn is_subsidy_split_r2_agenda_active(&self) -> Result<bool, String> {
                unimplemented!()
            }
            fn tspend_mined_on_ancestor(&self, _tspend: &Hash) -> Result<(), String> {
                unimplemented!()
            }
            fn standard_verify_flags(&self) -> Result<ScriptFlags, String> {
                unimplemented!()
            }
            fn now_unix(&self) -> i64 {
                unimplemented!()
            }
            fn now_mono_nanos(&self) -> i64 {
                unimplemented!()
            }
            fn random_u64(&self) -> u64 {
                unimplemented!()
            }
        }
        fn assert_send<T: Send>() {}
        assert_send::<TxPool<NeverChain>>();
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "test arithmetic over small fixed values"
)]
mod removal_cascade_tests {
    use super::*;

    use dcroxide_wire::{TX_TREE_REGULAR, TxIn, TxOut};
    use std::sync::Mutex;

    /// The stack size the cascade tests run their bodies under.  A
    /// recursive redeemer walk needs a frame per link of the chain
    /// built below, so reintroducing the recursion overflows the
    /// guard page and aborts the test binary instead of quietly
    /// passing.
    const CASCADE_STACK_BYTES: usize = 512 * 1024;

    /// The length of the unconfirmed chain the depth tests build.  A
    /// peer can relay a chain of this length for free; there is no
    /// package, ancestor, or descendant limit in the pool.
    const DEEP_CHAIN_LEN: usize = 50_000;

    /// The outpoint the head of every chain built here spends,
    /// standing in for a confirmed output.
    const SEED_HASH: Hash = Hash([7u8; 32]);

    /// A chain backend answering only the wall-clock question the
    /// removal paths ask, and the tip and the refused utxo view an
    /// unstaging meets.
    struct StubChain;

    /// The error the stub's utxo view fetch returns.
    const STUB_VIEW_ERR: &str = "no utxo view";

    impl PoolChain for StubChain {
        fn next_stake_difficulty(&self) -> Result<i64, String> {
            unimplemented!()
        }
        fn fetch_utxo_view(
            &self,
            _tx: &MsgTx,
            _tx_hash: &Hash,
            _tree: i8,
            _tree_valid: bool,
        ) -> Result<UtxoView, String> {
            Err(String::from(STUB_VIEW_ERR))
        }
        fn best_hash(&self) -> Hash {
            Hash::ZERO
        }
        fn best_height(&self) -> i64 {
            unimplemented!()
        }
        fn winning_tickets_by_hash(&self, _hash: &Hash) -> Result<Vec<Hash>, String> {
            unimplemented!()
        }
        fn header_by_hash(&self, _hash: &Hash) -> Option<BlockHeader> {
            unimplemented!()
        }
        fn past_median_time(&self) -> i64 {
            unimplemented!()
        }
        fn calc_sequence_lock(
            &self,
            _tx: &MsgTx,
            _tx_hash: &Hash,
            _view: &UtxoView,
        ) -> Result<SequenceLock, PoolError> {
            unimplemented!()
        }
        fn is_treasury_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_auto_revocations_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_subsidy_split_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_subsidy_split_r2_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn tspend_mined_on_ancestor(&self, _tspend: &Hash) -> Result<(), String> {
            unimplemented!()
        }
        fn standard_verify_flags(&self) -> Result<ScriptFlags, String> {
            unimplemented!()
        }
        fn now_unix(&self) -> i64 {
            1751800000
        }
        fn now_mono_nanos(&self) -> i64 {
            0
        }
        /// Fixed so eviction is reproducible in these tests; the
        /// eviction-uniformity property is pinned separately, by a
        /// test that drives the draw itself.
        fn random_u64(&self) -> u64 {
            0
        }
    }

    /// A fee estimator sink that records the order transactions leave
    /// the pool, which is the observable removal order of the
    /// cascade.
    struct RemovalLog(Arc<Mutex<Vec<Hash>>>);

    impl FeeEstimatorSink for RemovalLog {
        fn add_mem_pool_transaction(
            &mut self,
            _tx_hash: &Hash,
            _fee: i64,
            _size: i64,
            _tx_type: TxType,
        ) {
        }
        fn remove_mem_pool_transaction(&mut self, tx_hash: &Hash) {
            self.0.lock().expect("lock").push(*tx_hash);
        }
    }

    /// A pool with ancestor tracking on, as the daemon runs it.
    fn new_pool() -> TxPool<StubChain> {
        let params = dcroxide_chaincfg::mainnet_params();
        let policy = Policy {
            accept_non_std: false,
            max_orphan_txs: 100,
            max_orphan_tx_size: 5000,
            max_sig_ops_per_tx: 1000,
            min_relay_tx_fee: 10000,
            allow_old_votes: false,
            max_vote_age: params.coinbase_maturity,
            enable_ancestor_tracking: true,
        };
        TxPool::new(StubChain, policy, &params)
    }

    /// A one-in one-out regular transaction spending the given
    /// outpoint, with a pay-to-pubkey-hash shaped output.
    fn linked_tx(prev: OutPoint, expiry: u32) -> MsgTx {
        let mut pk_script = vec![0x76, 0xa9, 0x14];
        pk_script.extend_from_slice(&[0u8; 20]);
        pk_script.extend_from_slice(&[0x88, 0xac]);
        MsgTx {
            tx_in: vec![TxIn {
                previous_out_point: prev,
                sequence: 0xffff_ffff,
                value_in: 1_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 900_000,
                version: 0,
                pk_script,
            }],
            expiry,
            ..MsgTx::default()
        }
    }

    /// Insert a chain of `len` transactions into the pool, each
    /// spending the single output of the one before it, and return
    /// their hashes in chain order.  Only the head carries an expiry,
    /// which is all an attacker needs to have the entire chain pruned
    /// two blocks after it is accepted.
    fn fill_chain(pool: &mut TxPool<StubChain>, len: usize, head_expiry: u32) -> Vec<Hash> {
        let mut hashes = Vec::with_capacity(len);
        let mut prev = OutPoint {
            hash: SEED_HASH,
            index: 0,
            tree: TX_TREE_REGULAR,
        };
        for i in 0..len {
            let expiry = if i == 0 { head_expiry } else { 0 };
            let tx = linked_tx(prev, expiry);
            let tx_hash = tx.tx_hash();
            // The cascade keys redeemer lookups off the tree derived
            // from the type, so the chain is only linked if these
            // classify as regular.
            assert_eq!(dcroxide_stake::determine_tx_type(&tx), TxType::Regular);
            pool.add_transaction(Arc::new(TxDesc {
                tx: tx.clone(),
                tx_hash,
                tree: TX_TREE_REGULAR,
                tx_type: TxType::Regular,
                added_unix: pool.chain.now_unix(),
                height: 1,
                fee: 100_000,
                total_sig_ops: 1,
                tx_size: 200,
            }));
            hashes.push(tx_hash);
            prev = OutPoint {
                hash: tx_hash,
                index: 0,
                tree: TX_TREE_REGULAR,
            };
        }
        hashes
    }

    /// Run the body on a thread with a stack far too small for one
    /// recursive frame per link of a [`DEEP_CHAIN_LEN`] chain.
    fn on_a_small_stack<T: Send + 'static>(body: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(CASCADE_STACK_BYTES)
            .spawn(body)
            .expect("spawn")
            .join()
            .expect("join")
    }

    #[test]
    fn a_long_redeemer_chain_is_removed_without_consuming_the_stack() {
        let state = on_a_small_stack(|| {
            let mut pool = new_pool();
            let hashes = fill_chain(&mut pool, DEEP_CHAIN_LEN, 0);
            assert_eq!(pool.count(), DEEP_CHAIN_LEN);

            let head = pool.pool.get(&hashes[0].0).cloned().expect("head in pool");
            pool.remove_transaction(&head.tx, &head.tx_hash, true);
            (
                pool.count(),
                pool.outpoints.len(),
                pool.mining_view.children(&hashes[0]).len(),
                pool.mining_view.has_parents(&hashes[DEEP_CHAIN_LEN - 1]),
            )
        });

        // The head and every transaction that redeems it, directly or
        // through the chain, are gone along with their index entries.
        assert_eq!(state, (0, 0, 0, false));
    }

    #[test]
    fn expiry_pruning_cascades_without_consuming_the_stack() {
        let count = on_a_small_stack(|| {
            let mut pool = new_pool();
            fill_chain(&mut pool, DEEP_CHAIN_LEN, 12);
            assert_eq!(pool.count(), DEEP_CHAIN_LEN);

            // The tip is at 11, so the next block is 12 and the head
            // has expired; pruning it removes the whole chain.
            pool.prune_expired_tx(11);
            pool.count()
        });

        assert_eq!(count, 0);
    }

    #[test]
    fn double_spend_removal_cascades_without_consuming_the_stack() {
        let count = on_a_small_stack(|| {
            let mut pool = new_pool();
            fill_chain(&mut pool, DEEP_CHAIN_LEN, 0);
            assert_eq!(pool.count(), DEEP_CHAIN_LEN);

            // A block confirms a transaction spending the same seed
            // output as the head of the chain, which is what every
            // connected block runs against the pool.
            let conflict = linked_tx(
                OutPoint {
                    hash: SEED_HASH,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                7,
            );
            let conflict_hash = conflict.tx_hash();
            pool.remove_double_spends(&conflict, &conflict_hash);
            pool.count()
        });

        assert_eq!(count, 0);
    }

    #[test]
    fn the_cascade_removes_redeemers_before_their_parents() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut pool = new_pool();
        pool.set_fee_estimator(Box::new(RemovalLog(log.clone())));
        let hashes = fill_chain(&mut pool, 4, 0);

        let head = pool.pool.get(&hashes[0].0).cloned().expect("head in pool");
        pool.remove_transaction(&head.tx, &head.tx_hash, true);

        // dcrd recurses into the redeemers before removing the
        // transaction itself, so the deepest redeemer leaves the pool
        // first and the head leaves last.
        let removed = log.lock().expect("lock").clone();
        assert_eq!(removed, vec![hashes[3], hashes[2], hashes[1], hashes[0]]);
        assert_eq!(pool.count(), 0);
    }

    #[test]
    fn removing_without_redeemers_leaves_the_rest_of_the_chain() {
        let mut pool = new_pool();
        let hashes = fill_chain(&mut pool, 3, 0);

        let middle = pool
            .pool
            .get(&hashes[1].0)
            .cloned()
            .expect("middle in pool");
        pool.remove_transaction(&middle.tx, &middle.tx_hash, false);

        assert_eq!(pool.count(), 2);
        assert!(pool.is_transaction_in_pool(&hashes[0]));
        assert!(!pool.is_transaction_in_pool(&hashes[1]));
        assert!(pool.is_transaction_in_pool(&hashes[2]));
    }

    /// A ticket purchase spending the given outpoint, staged as one with
    /// a mempool input is, accepted at `height`.
    fn stage_ticket(pool: &mut TxPool<StubChain>, prev: OutPoint, height: i64) -> Hash {
        let tx = linked_tx(prev, 0);
        let tx_hash = tx.tx_hash();
        pool.stage_transaction(Arc::new(TxDesc {
            tx,
            tx_hash,
            tree: dcroxide_wire::TX_TREE_STAKE,
            tx_type: TxType::SStx,
            added_unix: 0,
            height,
            fee: 0,
            total_sig_ops: 0,
            tx_size: 200,
        }));
        tx_hash
    }

    /// Removing a transaction a staged ticket spends logs at trace the
    /// staged removal and then its own, the first naming the outpoint's
    /// transaction, which is the one being removed, rather than the
    /// staged ticket (`mempool.go:897-908`, QK-0030).  Neither shows at
    /// debug.
    #[test]
    fn a_staged_redeemer_removal_names_the_spent_transaction() {
        use crate::log::{Capture, LogLevel};

        for (level, logged) in [(LogLevel::Trace, true), (LogLevel::Debug, false)] {
            let capture = Capture::at(level);
            let mut pool = new_pool();
            pool.set_logger(capture.logger.clone());
            let hashes = fill_chain(&mut pool, 1, 0);
            let ticket = stage_ticket(
                &mut pool,
                OutPoint {
                    hash: hashes[0],
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                1,
            );
            let head = pool.pool.get(&hashes[0].0).cloned().expect("in pool");
            pool.remove_transaction(&head.tx, &head.tx_hash, true);
            assert!(!pool.is_transaction_staged(&ticket));
            let want = if logged {
                vec![
                    (
                        LogLevel::Trace,
                        format!("Removing staged transaction {}", hashes[0]),
                    ),
                    (
                        LogLevel::Trace,
                        format!("Removing transaction {}", hashes[0]),
                    ),
                ]
            } else {
                Vec::new()
            };
            assert_eq!(capture.take(), want, "{level:?}");
        }
    }

    /// A connected block's transaction double spending a staged ticket
    /// logs the staged removal at debug, naming the block's transaction
    /// rather than the staged ticket it removes (`mempool.go:963-970`,
    /// QK-0030).
    #[test]
    fn a_staged_double_spend_removal_names_the_spending_transaction() {
        use crate::log::{Capture, LogLevel};

        let capture = Capture::at(LogLevel::Debug);
        let mut pool = new_pool();
        pool.set_logger(capture.logger.clone());
        let seed = OutPoint {
            hash: SEED_HASH,
            index: 0,
            tree: TX_TREE_REGULAR,
        };
        let ticket = stage_ticket(&mut pool, seed, 1);
        let conflict = linked_tx(seed, 9);
        let conflict_hash = conflict.tx_hash();
        pool.remove_double_spends(&conflict, &conflict_hash);
        assert!(!pool.is_transaction_staged(&ticket));
        assert_eq!(
            capture.take(),
            [(
                LogLevel::Debug,
                format!("Removing double spend transaction {conflict_hash} from stage pool")
            )]
        );
    }

    /// A staged ticket whose mempool input was mined is taken out of the
    /// stage pool with dcrd's trace line, and, when its inputs cannot be
    /// fetched, dropped with the debug line `MaybeAcceptDependents` logs
    /// for the error (`mempool.go:1345-1346`, `:1378-1379`).  Neither
    /// shows at info.
    #[test]
    fn a_failed_unstaging_is_logged_as_dcrd_logs_it() {
        use crate::log::{Capture, LogLevel};

        for level in [LogLevel::Trace, LogLevel::Debug, LogLevel::Info] {
            let capture = Capture::at(level);
            let mut pool = new_pool();
            pool.set_logger(capture.logger.clone());
            let mined = linked_tx(
                OutPoint {
                    hash: SEED_HASH,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                0,
            );
            let mined_hash = mined.tx_hash();
            let ticket = stage_ticket(
                &mut pool,
                OutPoint {
                    hash: mined_hash,
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                1,
            );
            let accepted = pool.maybe_accept_dependents(&mined, &mined_hash, false);
            assert!(accepted.is_empty(), "{level:?}");
            assert!(!pool.is_transaction_staged(&ticket), "{level:?}");
            let removing = (
                LogLevel::Trace,
                format!("Removing ticket {ticket} with no mempool dependencies from stage pool"),
            );
            let failed = (
                LogLevel::Debug,
                format!("Failed to add previously staged ticket {ticket} to pool: {STUB_VIEW_ERR}"),
            );
            let want = match level {
                LogLevel::Trace => vec![removing, failed],
                LogLevel::Debug => vec![failed],
                _ => Vec::new(),
            };
            assert_eq!(capture.take(), want, "{level:?}");
        }
    }

    /// The stake pruning logs each ticket it takes from the stage pool at
    /// debug, for its price or its age (`mempool.go:2244-2257`), and the
    /// expiry pruning each transaction it takes from either pool
    /// (`mempool.go:2302-2316`).  A transaction an earlier expiry took
    /// along as a redeemer is not logged again, as dcrd's range over the
    /// pool never reaches an entry removed before it.
    #[test]
    fn the_prunes_log_dcrds_lines() {
        use crate::log::{Capture, LogLevel};

        let capture = Capture::at(LogLevel::Debug);
        let mut pool = new_pool();
        pool.set_logger(capture.logger.clone());
        let outpoint = |index: u32| OutPoint {
            hash: Hash([0x33; 32]),
            index,
            tree: TX_TREE_REGULAR,
        };
        let sorted = |mut lines: Vec<(LogLevel, String)>| {
            lines.sort();
            lines
        };

        // linked_tx's ticket output is 900,000 atoms: under a price of
        // 1,000,000, both go for their price, the old one too, since the
        // price is checked first.
        let recent = stage_ticket(&mut pool, outpoint(1), 400);
        let old = stage_ticket(&mut pool, outpoint(2), 10);
        pool.prune_stake_tx_internal(1_000_000, 400, false);
        assert_eq!(
            sorted(capture.take()),
            sorted(vec![
                (
                    LogLevel::Debug,
                    format!(
                        "Pruning ticket {recent} with insufficient stake difficulty from stage \
                         pool"
                    )
                ),
                (
                    LogLevel::Debug,
                    format!(
                        "Pruning ticket {old} with insufficient stake difficulty from stage pool"
                    )
                ),
            ])
        );

        // At its price, a ticket staged more than 288 blocks ago goes for
        // its age, and a recent one stays.
        let recent = stage_ticket(&mut pool, outpoint(3), 400);
        let old = stage_ticket(&mut pool, outpoint(4), 10);
        pool.prune_stake_tx_internal(900_000, 400, false);
        assert!(pool.is_transaction_staged(&recent));
        assert_eq!(
            capture.take(),
            [(
                LogLevel::Debug,
                format!("Pruning old ticket {old} added at height 10 from stage pool")
            )]
        );

        // Two expiring transactions, the second spending the first, and
        // an expiring staged ticket.  The pool is walked in hash order:
        // the child is logged only when it comes first, before its
        // parent's removal takes it along.
        let head = linked_tx(
            OutPoint {
                hash: SEED_HASH,
                index: 0,
                tree: TX_TREE_REGULAR,
            },
            12,
        );
        let head_hash = head.tx_hash();
        let child = linked_tx(
            OutPoint {
                hash: head_hash,
                index: 0,
                tree: TX_TREE_REGULAR,
            },
            12,
        );
        let child_hash = child.tx_hash();
        for (tx, tx_hash) in [(head, head_hash), (child, child_hash)] {
            pool.add_transaction(Arc::new(TxDesc {
                tx,
                tx_hash,
                tree: TX_TREE_REGULAR,
                tx_type: TxType::Regular,
                added_unix: 0,
                height: 1,
                fee: 100_000,
                total_sig_ops: 1,
                tx_size: 200,
            }));
        }
        let mut staged = linked_tx(outpoint(5), 12);
        staged.tx_out[0].value = 1;
        let staged_hash = staged.tx_hash();
        pool.stage_transaction(Arc::new(TxDesc {
            tx: staged,
            tx_hash: staged_hash,
            tree: dcroxide_wire::TX_TREE_STAKE,
            tx_type: TxType::SStx,
            added_unix: 0,
            height: 1,
            fee: 0,
            total_sig_ops: 0,
            tx_size: 200,
        }));
        pool.prune_expired_tx(11);
        assert_eq!(pool.count(), 0);
        let mut want = Vec::new();
        if child_hash.0 < head_hash.0 {
            want.push((
                LogLevel::Debug,
                format!("Pruning expired transaction {child_hash} from the mempool"),
            ));
        }
        want.push((
            LogLevel::Debug,
            format!("Pruning expired transaction {head_hash} from the mempool"),
        ));
        want.push((
            LogLevel::Debug,
            format!("Pruning expired transaction {staged_hash} from the stage pool"),
        ));
        assert_eq!(capture.take(), want);
    }

    /// The tag every orphan of the orphan cascade tests is filed under,
    /// standing in for the relaying peer.
    const ORPHAN_TAG: Tag = 7;

    /// Add a chain of `len` orphans to the orphan pool, the head
    /// spending the missing seed output and each later link the single
    /// output of the one before it, and return their hashes in chain
    /// order.  None of them reaches the main pool: a peer relays such a
    /// chain for the cost of reaching the missing-parents return.
    fn fill_orphan_chain(pool: &mut TxPool<StubChain>, len: usize) -> Vec<Hash> {
        pool.policy.max_orphan_txs = len as i64 + 1;
        let mut hashes = Vec::with_capacity(len);
        let mut prev = OutPoint {
            hash: SEED_HASH,
            index: 0,
            tree: TX_TREE_REGULAR,
        };
        for _ in 0..len {
            let tx = linked_tx(prev, 0);
            let tx_hash = tx.tx_hash();
            pool.add_orphan(&tx, &tx_hash, ORPHAN_TAG);
            hashes.push(tx_hash);
            prev = OutPoint {
                hash: tx_hash,
                index: 0,
                tree: TX_TREE_REGULAR,
            };
        }
        hashes
    }

    #[test]
    fn a_long_orphan_chain_is_removed_without_consuming_the_stack() {
        let state = on_a_small_stack(|| {
            let mut pool = new_pool();
            let hashes = fill_orphan_chain(&mut pool, DEEP_CHAIN_LEN);
            assert_eq!(pool.orphans.len(), DEEP_CHAIN_LEN);

            // Removing the head with its redeemers walks the whole
            // chain, as a rejected orphan or the expiry scan does.
            pool.remove_orphan(&hashes[0], true);
            (pool.orphans.len(), pool.orphans_by_prev.len())
        });

        assert_eq!(state, (0, 0));
    }

    #[test]
    fn a_disconnecting_peer_orphan_chain_is_removed_without_consuming_the_stack() {
        let state = on_a_small_stack(|| {
            let mut pool = new_pool();
            fill_orphan_chain(&mut pool, DEEP_CHAIN_LEN);

            // The peer-disconnect path, which reaches the chain at
            // whichever link has the smallest hash.
            pool.remove_orphans_by_tag(ORPHAN_TAG);
            (pool.orphans.len(), pool.orphans_by_prev.len())
        });

        assert_eq!(state, (0, 0));
    }

    /// A deterministic xorshift draw for shaping the orphan graph.
    fn next_draw(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// The orphans that dcrd's recursive `removeOrphan(root, true)`
    /// removes: the root and everything reachable from it through
    /// orphans spending an output of an orphan already reached.
    fn reachable_orphans(pool: &TxPool<StubChain>, root: &Hash) -> BTreeSet<[u8; 32]> {
        let mut reached = BTreeSet::from([root.0]);
        let mut pending = vec![root.0];
        while let Some(parent) = pending.pop() {
            for otx in pool.orphans.values() {
                let spends_parent = otx
                    .tx
                    .tx_in
                    .iter()
                    .any(|tx_in| tx_in.previous_out_point.hash.0 == parent);
                if spends_parent && reached.insert(otx.tx_hash.0) {
                    pending.push(otx.tx_hash.0);
                }
            }
        }
        reached
    }

    /// The previous orphan index rebuilt from the orphans in the pool,
    /// which the cascade must leave the index equal to.
    fn rebuilt_orphan_index(pool: &TxPool<StubChain>) -> BTreeMap<OutKey, BTreeSet<[u8; 32]>> {
        let mut index: BTreeMap<OutKey, BTreeSet<[u8; 32]>> = BTreeMap::new();
        for otx in pool.orphans.values() {
            for tx_in in &otx.tx.tx_in {
                index
                    .entry(out_key(&tx_in.previous_out_point))
                    .or_default()
                    .insert(otx.tx_hash.0);
            }
        }
        index
    }

    /// The worklist removes exactly the orphans dcrd's recursion does
    /// on a branching graph: orphans with several outputs, several
    /// redeemers per output, and redeemers reachable along more than
    /// one path, and it leaves the previous orphan index consistent.
    #[test]
    fn the_orphan_cascade_removes_what_the_recursion_removes() {
        let mut draw_state = 0x9e37_79b9_7f4a_7c15u64;
        for round in 0..20 {
            let mut pool = new_pool();
            pool.policy.max_orphan_txs = 1_000;
            let mut outputs: Vec<OutPoint> = Vec::new();
            let mut hashes: Vec<Hash> = Vec::new();
            for i in 0..60u32 {
                // Each orphan spends one to three outputs of earlier
                // orphans, or a missing parent when there are none yet
                // or the draw says so.
                let num_in = 1 + next_draw(&mut draw_state) % 3;
                let mut tx_in = Vec::new();
                for j in 0..num_in {
                    let pick = next_draw(&mut draw_state);
                    let prev = if outputs.is_empty() || pick.is_multiple_of(5) {
                        OutPoint {
                            hash: Hash([0xee; 32]),
                            index: i * 4 + j as u32,
                            tree: TX_TREE_REGULAR,
                        }
                    } else {
                        outputs[(pick / 5) as usize % outputs.len()]
                    };
                    if tx_in.iter().any(|t: &TxIn| t.previous_out_point == prev) {
                        continue;
                    }
                    tx_in.push(linked_tx(prev, 0).tx_in.remove(0));
                }
                let num_out = 1 + next_draw(&mut draw_state) % 3;
                let template = linked_tx(outputs.first().copied().unwrap_or_default(), 0);
                let tx = MsgTx {
                    tx_in,
                    tx_out: (0..num_out)
                        .map(|k| TxOut {
                            value: 1_000 + k as i64,
                            ..template.tx_out[0].clone()
                        })
                        .collect(),
                    ..template
                };
                assert_eq!(dcroxide_stake::determine_tx_type(&tx), TxType::Regular);
                let tx_hash = tx.tx_hash();
                pool.add_orphan(&tx, &tx_hash, ORPHAN_TAG);
                for k in 0..num_out as u32 {
                    outputs.push(OutPoint {
                        hash: tx_hash,
                        index: k,
                        tree: TX_TREE_REGULAR,
                    });
                }
                hashes.push(tx_hash);
            }

            let root = hashes[(next_draw(&mut draw_state) % 20) as usize];
            let removed = reachable_orphans(&pool, &root);
            let expected: BTreeSet<[u8; 32]> = pool
                .orphans
                .keys()
                .filter(|hash| !removed.contains(*hash))
                .copied()
                .collect();

            pool.remove_orphan(&root, true);

            let left: BTreeSet<[u8; 32]> = pool.orphans.keys().copied().collect();
            assert_eq!(left, expected, "round {round}: orphans left behind");
            assert!(
                pool.orphan_slots_consistent(),
                "round {round}: eviction slots"
            );
            let index: BTreeMap<OutKey, BTreeSet<[u8; 32]>> = pool
                .orphans_by_prev
                .iter()
                .map(|(key, orphans)| (*key, orphans.keys().copied().collect()))
                .collect();
            assert_eq!(index, rebuilt_orphan_index(&pool), "round {round}: index");

            // Without redeemers only the orphan itself goes.
            if let Some(&survivor) = left.iter().next() {
                pool.remove_orphan(&Hash(survivor), false);
                assert_eq!(pool.orphans.len(), left.len() - 1, "round {round}");
                assert!(!pool.is_orphan_in_pool(&Hash(survivor)));
                assert!(
                    pool.orphan_slots_consistent(),
                    "round {round}: eviction slots"
                );
            }
        }
    }
}

#[cfg(test)]
mod orphan_eviction_tests {
    use super::*;

    use core::cell::Cell;
    use dcroxide_wire::{TX_TREE_REGULAR, TxIn, TxOut};

    /// A chain backend answering only the injected questions the orphan
    /// limiter asks, with the random draw and both clocks under the
    /// test's control.
    struct DrawChain {
        draw: Cell<u64>,
        wall: Cell<i64>,
        mono: Cell<i64>,
    }

    impl PoolChain for DrawChain {
        fn next_stake_difficulty(&self) -> Result<i64, String> {
            unimplemented!()
        }
        fn fetch_utxo_view(
            &self,
            _tx: &MsgTx,
            _tx_hash: &Hash,
            _tree: i8,
            _tree_valid: bool,
        ) -> Result<UtxoView, String> {
            unimplemented!()
        }
        fn best_hash(&self) -> Hash {
            unimplemented!()
        }
        fn best_height(&self) -> i64 {
            unimplemented!()
        }
        fn winning_tickets_by_hash(&self, _hash: &Hash) -> Result<Vec<Hash>, String> {
            unimplemented!()
        }
        fn header_by_hash(&self, _hash: &Hash) -> Option<BlockHeader> {
            unimplemented!()
        }
        fn past_median_time(&self) -> i64 {
            unimplemented!()
        }
        fn calc_sequence_lock(
            &self,
            _tx: &MsgTx,
            _tx_hash: &Hash,
            _view: &UtxoView,
        ) -> Result<SequenceLock, PoolError> {
            unimplemented!()
        }
        fn is_treasury_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_auto_revocations_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_subsidy_split_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_subsidy_split_r2_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn tspend_mined_on_ancestor(&self, _tspend: &Hash) -> Result<(), String> {
            unimplemented!()
        }
        fn standard_verify_flags(&self) -> Result<ScriptFlags, String> {
            unimplemented!()
        }
        fn now_unix(&self) -> i64 {
            self.wall.get()
        }
        fn now_mono_nanos(&self) -> i64 {
            self.mono.get()
        }
        fn random_u64(&self) -> u64 {
            self.draw.get()
        }
    }

    /// A distinct orphan whose hash the caller chooses, so the test can
    /// reason about hash order directly.
    fn orphan_with_hash(pool: &mut TxPool<DrawChain>, byte: u8) -> Hash {
        let hash = Hash([byte; 32]);
        let tx = MsgTx {
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0xee; 32]),
                    index: u32::from(byte),
                    tree: TX_TREE_REGULAR,
                },
                sequence: 0xffff_ffff,
                value_in: 0,
                block_height: 0,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: vec![TxOut {
                value: 1,
                version: 0,
                pk_script: vec![0x51],
            }],
            ..Default::default()
        };
        pool.add_orphan(&tx, &hash, 0);
        hash
    }

    fn pool_capped_at(max_orphan_txs: i64, draw: u64) -> TxPool<DrawChain> {
        let params = dcroxide_chaincfg::mainnet_params();
        let policy = Policy {
            accept_non_std: false,
            max_orphan_txs,
            max_orphan_tx_size: 5000,
            max_sig_ops_per_tx: 1000,
            min_relay_tx_fee: 10000,
            allow_old_votes: false,
            max_vote_age: params.coinbase_maturity,
            enable_ancestor_tracking: true,
        };
        TxPool::new(
            DrawChain {
                draw: Cell::new(draw),
                wall: Cell::new(1751800000),
                mono: Cell::new(0),
            },
            policy,
            &params,
        )
    }

    /// GAP07#3: dcrd stamps an orphan's expiration and schedules the
    /// expiry scan with `time.Now()` and compares them with `now.After`,
    /// all monotonic readings, so a wall-clock step moves neither.  A
    /// forward step used to expire every orphan at the next admission,
    /// and a backward one to keep them past their TTL.
    #[test]
    fn orphan_expiry_follows_the_monotonic_clock() {
        const SECOND: i64 = 1_000_000_000;
        let mut pool = pool_capped_at(10, 0);
        let first = orphan_with_hash(&mut pool, 1);

        // The wall clock jumps forward 20 minutes while a second passes:
        // the next admission runs no scan and the first orphan stays.
        pool.chain.wall.set(pool.chain.wall.get() + 20 * 60);
        pool.chain.mono.set(SECOND);
        let second = orphan_with_hash(&mut pool, 2);
        assert!(pool.orphans.contains_key(&first.0), "one second old");
        assert!(pool.orphans.contains_key(&second.0));

        // The wall clock steps back an hour while 16 minutes pass: both
        // orphans are past their 15-minute TTL and the scan is due.
        pool.chain.wall.set(pool.chain.wall.get() - 60 * 60);
        pool.chain.mono.set(16 * 60 * SECOND + SECOND);
        let third = orphan_with_hash(&mut pool, 3);
        assert!(!pool.orphans.contains_key(&first.0), "16 minutes old");
        assert!(!pool.orphans.contains_key(&second.0), "16 minutes old");
        assert!(pool.orphans.contains_key(&third.0));
    }

    /// The expiry scan logs at debug how many orphans it took and how
    /// many are left, the noun following dcrd's `pickNoun`
    /// (`mempool.go:566-572`), ahead of the line for the orphan whose
    /// admission ran the scan (`mempool.go:622-623`); each orphan
    /// removed is logged at trace (`mempool.go:482`).
    #[test]
    fn the_expiry_scan_logs_dcrds_lines() {
        use crate::log::{Capture, LogLevel};

        const SECOND: i64 = 1_000_000_000;
        let capture = Capture::at(LogLevel::Trace);
        let mut pool = pool_capped_at(10, 0);
        pool.set_logger(capture.logger.clone());
        let first = orphan_with_hash(&mut pool, 1);
        let second = orphan_with_hash(&mut pool, 2);
        assert_eq!(
            capture.take(),
            [
                (
                    LogLevel::Debug,
                    format!("Stored orphan transaction {first} (total: 1)")
                ),
                (
                    LogLevel::Debug,
                    format!("Stored orphan transaction {second} (total: 2)")
                ),
            ]
        );

        pool.chain.mono.set(16 * 60 * SECOND);
        let third = orphan_with_hash(&mut pool, 3);
        assert_eq!(
            capture.take(),
            [
                (
                    LogLevel::Trace,
                    format!("Removing orphan transaction {first}")
                ),
                (
                    LogLevel::Trace,
                    format!("Removing orphan transaction {second}")
                ),
                (
                    LogLevel::Debug,
                    "Expired 2 orphans (remaining: 0)".to_string()
                ),
                (
                    LogLevel::Debug,
                    format!("Stored orphan transaction {third} (total: 1)")
                ),
            ]
        );

        // One orphan expiring at the next scan takes the singular.
        pool.chain.mono.set(32 * 60 * SECOND);
        orphan_with_hash(&mut pool, 4);
        assert!(capture.take().contains(&(
            LogLevel::Debug,
            "Expired 1 orphan (remaining: 0)".to_string()
        )));
    }

    /// Eviction stays reachable at a pool size the reduction does not
    /// divide exactly.
    ///
    /// The eviction tests below cap the pool at four, where `% 4` is a
    /// mask and every reduction of a full-width draw agrees, so none
    /// of them can see the reduction at all.  Three is the smallest
    /// size that separates them: `crypto/rand`'s multiply-shift would
    /// evict the same orphan for all three draws here, where modulo
    /// evicts a different one each time.
    #[test]
    fn eviction_is_reachable_at_a_non_power_of_two_pool_size() {
        for (draw, survives_removed) in [(0u64, 1u8), (1, 2), (2, 3)] {
            let mut pool = pool_capped_at(3, draw);
            for byte in 1..=3u8 {
                orphan_with_hash(&mut pool, byte);
            }
            assert_eq!(pool.orphans.len(), 3, "the pool filled to its cap");

            orphan_with_hash(&mut pool, 4);
            assert_eq!(pool.orphans.len(), 3, "the cap still holds");
            assert!(
                !pool.orphans.contains_key(&Hash([survives_removed; 32]).0),
                "draw {draw} must evict orphan {survives_removed} at cap 3"
            );
        }
    }

    /// The shuffle consumes exactly one draw per position it fills.
    ///
    /// One draw per position is what keeps a constant draw source
    /// usable, and every `PoolChain` double in this repository is one.
    ///
    /// What this actually catches, stated rather than overstated: a
    /// reduction that rejected *this* draw would push the count past
    /// two and fail here.  It does not catch every rejection scheme --
    /// a zone-and-retry over a constant zero accepts on the first try,
    /// so its count is two as well -- and it does not catch
    /// `crypto/rand`'s multiply-shift at all, because that one does not
    /// fail against a constant zero, it hangs: `2^64 mod 3` is 1, so a
    /// zero product never clears the threshold and the loop never ends.
    /// The guard against that is the trait contract on
    /// `PoolChain::random_u64`, not this assertion.
    #[test]
    fn the_shuffle_draws_once_per_position() {
        let mut rivals = [1u8, 2, 3];
        let mut calls = 0usize;
        shuffle_trial_order(&mut rivals, || {
            calls += 1;
            0
        });
        assert_eq!(calls, 2, "one draw per position, no rejection");
    }

    /// The orphan evicted under pressure must be the one the random
    /// draw selects, not the numerically smallest hash.
    ///
    /// dcrd evicts the first entry of a `range` over a Go map, which is
    /// unpredictable per process.  Reading the first entry of this
    /// port's `BTreeMap` instead would always evict the smallest hash,
    /// and an attacker grinds a large hash in milliseconds to make
    /// their own orphans permanently resident while honest ones churn.
    /// This pins the draw as the thing that decides.
    #[test]
    fn eviction_follows_the_random_draw_not_the_hash_order() {
        // Four orphans, hashes ascending: 0x01 < 0x02 < 0x03 < 0x04.
        // The draw selects index 2, so the third-smallest goes.
        let mut pool = pool_capped_at(4, 2);
        for byte in 1..=4u8 {
            orphan_with_hash(&mut pool, byte);
        }
        assert_eq!(pool.orphans.len(), 4);

        orphan_with_hash(&mut pool, 5);

        assert_eq!(pool.orphans.len(), 4, "the cap still holds");
        assert!(
            !pool.orphans.contains_key(&[3u8; 32]),
            "the draw selected index 2, so the third-smallest hash must go"
        );
        assert!(
            pool.orphans.contains_key(&[1u8; 32]),
            "the smallest hash must survive -- evicting it unconditionally is \
             the grindable behaviour this guards against"
        );
    }

    /// The rival-orphan trial order follows the draw, not hash order.
    ///
    /// Only one child of a given output can be accepted, so whatever
    /// orders the candidates decides which rival spend wins.  Iterating
    /// `orphans_by_prev`'s inner `BTreeMap` would always try the
    /// smallest child hash first, which an attacker reaches by grinding
    /// a nonce; dcrd's Go map order is unpredictable per execution.
    ///
    /// This pins the shuffle itself.  It does not exercise
    /// `process_orphans_internal` end to end: that needs two rival
    /// transactions the fake chain will accept, and no such scenario
    /// exists in the replayed dcrd corpus yet.
    #[test]
    fn trial_order_follows_the_draw_not_the_input_order() {
        // Two rivals, ascending like the BTreeMap would yield them.
        // With one element to place, the draw decides directly:
        // an odd draw keeps the order, an even draw reverses it.
        for (draw, want) in [(1u64, ["low", "high"]), (0, ["high", "low"])] {
            let mut rivals = ["low", "high"];
            shuffle_trial_order(&mut rivals, || draw);
            assert_eq!(rivals, want, "draw {draw} must decide the order");
        }
    }

    /// Every rival can reach the front, so none is structurally
    /// unable to win.  A shuffle that could not place some element
    /// first would still pass the test above while leaving that
    /// element permanently last.
    #[test]
    fn every_rival_can_be_tried_first() {
        let mut seen_first = std::collections::BTreeSet::new();
        for draw in 0..24u64 {
            let mut rivals = [1u8, 2, 3];
            let mut calls = 0u64;
            shuffle_trial_order(&mut rivals, || {
                calls += 1;
                draw / calls
            });
            seen_first.insert(rivals[0]);
        }
        assert_eq!(
            seen_first,
            [1u8, 2, 3].into_iter().collect(),
            "each rival must be reachable at the front"
        );
    }

    /// The shuffle is a permutation: it neither drops nor duplicates a
    /// rival.  Losing one would silently discard a spend.
    #[test]
    fn the_shuffle_preserves_every_rival() {
        for draw in 0..8u64 {
            let mut rivals = [1u8, 2, 3, 4, 5];
            shuffle_trial_order(&mut rivals, || draw);
            let mut sorted = rivals;
            sorted.sort_unstable();
            assert_eq!(
                sorted,
                [1, 2, 3, 4, 5],
                "draw {draw} lost or duplicated a rival"
            );
        }
    }

    /// M1-p#3: the eviction draw indexes a slot vector rather than
    /// walking the ordered map to the drawn index, so a removal must
    /// hand its slot to the orphan moved into it.  Removing the first
    /// of three orphans moves the third into slot 0; after two more
    /// admissions the draw's slot 1 still names the second orphan, and
    /// every orphan remains named by exactly one slot throughout.
    #[test]
    fn eviction_slots_follow_removals() {
        let mut pool = pool_capped_at(4, 1);
        for byte in 1..=3u8 {
            orphan_with_hash(&mut pool, byte);
        }
        pool.remove_orphan(&Hash([1; 32]), false);
        assert!(pool.orphan_slots_consistent(), "after the removal");
        assert_eq!(pool.orphan_slots, [[3; 32], [2; 32]]);

        orphan_with_hash(&mut pool, 4);
        orphan_with_hash(&mut pool, 5);
        assert_eq!(pool.orphans.len(), 4);
        assert!(pool.orphan_slots_consistent(), "after refilling");

        orphan_with_hash(&mut pool, 6);
        assert_eq!(pool.orphans.len(), 4, "the cap still holds");
        assert!(
            !pool.orphans.contains_key(&[2; 32]),
            "the draw names slot 1, which the second orphan holds"
        );
        assert!(pool.orphan_slots_consistent(), "after the eviction");
    }

    /// Every index the draw can name is reachable, so no orphan is
    /// structurally immune to eviction.
    #[test]
    fn every_orphan_is_reachable_by_some_draw() {
        for (draw, expected) in [(0u64, 1u8), (1, 2), (2, 3), (3, 4)] {
            let mut pool = pool_capped_at(4, draw);
            for byte in 1..=4u8 {
                orphan_with_hash(&mut pool, byte);
            }
            orphan_with_hash(&mut pool, 5);
            assert!(
                !pool.orphans.contains_key(&[expected; 32]),
                "draw {draw} must evict the orphan at that index"
            );
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "test arithmetic over small fixed values"
)]
mod fetch_input_utxos_tests {
    use super::*;

    use dcroxide_wire::{TX_TREE_REGULAR, TxIn, TxOut};

    /// A chain backend with no confirmed outputs, so every input of a
    /// candidate falls through to the pool, staged and transient maps.
    struct EmptyChain;

    impl PoolChain for EmptyChain {
        fn next_stake_difficulty(&self) -> Result<i64, String> {
            unimplemented!()
        }
        fn fetch_utxo_view(
            &self,
            _tx: &MsgTx,
            _tx_hash: &Hash,
            _tree: i8,
            _tree_valid: bool,
        ) -> Result<UtxoView, String> {
            Ok(UtxoView::new())
        }
        fn best_hash(&self) -> Hash {
            Hash::ZERO
        }
        fn best_height(&self) -> i64 {
            unimplemented!()
        }
        fn winning_tickets_by_hash(&self, _hash: &Hash) -> Result<Vec<Hash>, String> {
            unimplemented!()
        }
        fn header_by_hash(&self, _hash: &Hash) -> Option<BlockHeader> {
            unimplemented!()
        }
        fn past_median_time(&self) -> i64 {
            unimplemented!()
        }
        fn calc_sequence_lock(
            &self,
            _tx: &MsgTx,
            _tx_hash: &Hash,
            _view: &UtxoView,
        ) -> Result<SequenceLock, PoolError> {
            unimplemented!()
        }
        fn is_treasury_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_auto_revocations_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_subsidy_split_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_subsidy_split_r2_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn tspend_mined_on_ancestor(&self, _tspend: &Hash) -> Result<(), String> {
            unimplemented!()
        }
        fn standard_verify_flags(&self) -> Result<ScriptFlags, String> {
            unimplemented!()
        }
        fn now_unix(&self) -> i64 {
            1751800000
        }
        fn now_mono_nanos(&self) -> i64 {
            0
        }
        fn random_u64(&self) -> u64 {
            0
        }
    }

    fn new_pool() -> TxPool<EmptyChain> {
        let params = dcroxide_chaincfg::mainnet_params();
        let policy = Policy {
            accept_non_std: false,
            max_orphan_txs: 100,
            max_orphan_tx_size: 5000,
            max_sig_ops_per_tx: 1000,
            min_relay_tx_fee: 10000,
            allow_old_votes: false,
            max_vote_age: params.coinbase_maturity,
            enable_ancestor_tracking: true,
        };
        TxPool::new(EmptyChain, policy, &params)
    }

    /// An unconfirmed parent with two spendable outputs whose values
    /// derive from `tag`, so each parent's entries are recognizable.
    fn parent(tag: u8) -> MsgTx {
        MsgTx {
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([tag; 32]),
                    index: 0,
                    tree: TX_TREE_REGULAR,
                },
                sequence: 0xffff_ffff,
                value_in: 1_000_000,
                block_height: 1,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: (0..2i64)
                .map(|i| TxOut {
                    value: i64::from(tag) * 1_000 + i,
                    version: 0,
                    pk_script: vec![0x51],
                })
                .collect(),
            ..MsgTx::default()
        }
    }

    fn desc(tx: MsgTx, tx_hash: Hash) -> Arc<TxDesc> {
        Arc::new(TxDesc {
            tx,
            tx_hash,
            tree: TX_TREE_REGULAR,
            tx_type: TxType::Regular,
            added_unix: 1751800000,
            height: 1,
            fee: 100_000,
            total_sig_ops: 1,
            tx_size: 200,
        })
    }

    /// The pool's parents are added to the view under the outpoint's
    /// hash, the key each map found them under, and are never
    /// re-serialized and re-hashed per input (dcrd `fetchInputUtxos`
    /// passes `AddTxOut` a `dcrutil.Tx` whose hash is memoized).
    ///
    /// Each parent here is filed under a key that is not its own hash,
    /// which no real pool does, so the child's inputs only resolve if
    /// the view entry is keyed by the outpoint hash.  Recomputing the
    /// parent's hash per input keys the entry by the parent's real hash
    /// instead, and every lookup below misses.
    #[test]
    fn fetch_input_utxos_takes_parent_hashes_from_the_map_keys() {
        let mut pool = new_pool();
        let pool_parent = parent(1);
        let staged_parent = parent(2);
        let transient_parent = parent(3);
        let pool_key = Hash([0xa1; 32]);
        let staged_key = Hash([0xa2; 32]);
        let transient_key = Hash([0xa3; 32]);
        pool.pool
            .insert(pool_key.0, desc(pool_parent.clone(), pool_key));
        pool.staged
            .insert(staged_key.0, desc(staged_parent.clone(), staged_key));
        pool.transient
            .insert(transient_key.0, transient_parent.clone());

        let spends = [
            (pool_key, 1u32, &pool_parent),
            (staged_key, 0, &staged_parent),
            (transient_key, 1, &transient_parent),
        ];
        let child = MsgTx {
            tx_in: spends
                .iter()
                .map(|&(hash, index, _)| TxIn {
                    previous_out_point: OutPoint {
                        hash,
                        index,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: 0xffff_ffff,
                    value_in: 0,
                    block_height: 0,
                    block_index: 0,
                    signature_script: Vec::new(),
                })
                .collect(),
            tx_out: vec![TxOut {
                value: 1,
                version: 0,
                pk_script: vec![0x51],
            }],
            ..MsgTx::default()
        };

        let view = pool
            .fetch_input_utxos(&child, &child.tx_hash(), TX_TREE_REGULAR, false)
            .expect("view");
        for (hash, index, parent) in spends {
            let outpoint = OutPoint {
                hash,
                index,
                tree: TX_TREE_REGULAR,
            };
            let entry = view
                .lookup_entry(&outpoint)
                .unwrap_or_else(|| panic!("{outpoint} must be added under the map key"));
            assert_eq!(entry.amount(), parent.tx_out[index as usize].value);
            assert!(!entry.is_spent());
            let rehashed = OutPoint {
                hash: parent.tx_hash(),
                ..outpoint
            };
            assert!(
                view.lookup_entry(&rehashed).is_none(),
                "{rehashed}: the parent must not be re-hashed"
            );
        }
    }
}
/// A vote by the ticket with the given hash on the block with the given
/// hash and claimed height, for the unit tests: only its shape is real,
/// and nothing checks its scripts or amounts.
#[cfg(test)]
fn test_vote(block: [u8; 32], height: u32, ticket: [u8; 32], bits: u16) -> MsgTx {
    use dcroxide_wire::{TX_TREE_REGULAR, TX_TREE_STAKE, TxIn, TxOut};

    let mut block_ref = vec![0x6a, 0x24];
    block_ref.extend_from_slice(&block);
    block_ref.extend_from_slice(&height.to_le_bytes());
    let mut vote_bits = vec![0x6a, 0x02];
    vote_bits.extend_from_slice(&bits.to_le_bytes());
    let mut reward = vec![dcroxide_txscript::OP_SSGEN, 0x76, 0xa9, 0x14];
    reward.extend_from_slice(&[0x11; 20]);
    reward.extend_from_slice(&[0x88, 0xac]);
    let tx = MsgTx {
        tx_in: vec![
            TxIn {
                previous_out_point: OutPoint {
                    hash: Hash([0; 32]),
                    index: u32::MAX,
                    tree: TX_TREE_REGULAR,
                },
                sequence: u32::MAX,
                value_in: 1,
                block_height: 0,
                block_index: NULL_BLOCK_INDEX,
                signature_script: vec![0x00, 0x00],
            },
            TxIn {
                previous_out_point: OutPoint {
                    hash: Hash(ticket),
                    index: 0,
                    tree: TX_TREE_STAKE,
                },
                sequence: u32::MAX,
                value_in: 1,
                block_height: 1,
                block_index: 0,
                signature_script: vec![0x51],
            },
        ],
        tx_out: vec![
            TxOut {
                value: 0,
                version: 0,
                pk_script: block_ref,
            },
            TxOut {
                value: 0,
                version: 0,
                pk_script: vote_bits,
            },
            TxOut {
                value: 2,
                version: 0,
                pk_script: reward,
            },
        ],
        ..MsgTx::default()
    };
    assert_eq!(dcroxide_stake::determine_tx_type(&tx), TxType::SSGen);
    tx
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "test arithmetic over small fixed heights"
)]
mod vote_tracker_tests {
    use super::*;

    use dcroxide_wire::TX_TREE_STAKE;

    /// The height of the block every vote here votes on, dcrd's in
    /// `TestVoteTrackerPruneOldVotesBoundary`.
    const BLOCK_HEIGHT: u32 = 12345;

    /// A chain backend answering only the clock and draw questions that
    /// adding, removing and pruning transactions ask, and the automatic
    /// revocations agenda query, which fails while the agenda is set
    /// unreadable.
    struct ClockChain {
        agenda_unreadable: bool,
    }

    impl PoolChain for ClockChain {
        fn next_stake_difficulty(&self) -> Result<i64, String> {
            unimplemented!()
        }
        fn fetch_utxo_view(
            &self,
            _tx: &MsgTx,
            _tx_hash: &Hash,
            _tree: i8,
            _tree_valid: bool,
        ) -> Result<UtxoView, String> {
            unimplemented!()
        }
        fn best_hash(&self) -> Hash {
            unimplemented!()
        }
        fn best_height(&self) -> i64 {
            unimplemented!()
        }
        fn winning_tickets_by_hash(&self, _hash: &Hash) -> Result<Vec<Hash>, String> {
            unimplemented!()
        }
        fn header_by_hash(&self, _hash: &Hash) -> Option<BlockHeader> {
            unimplemented!()
        }
        fn past_median_time(&self) -> i64 {
            unimplemented!()
        }
        fn calc_sequence_lock(
            &self,
            _tx: &MsgTx,
            _tx_hash: &Hash,
            _view: &UtxoView,
        ) -> Result<SequenceLock, PoolError> {
            unimplemented!()
        }
        fn is_treasury_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_auto_revocations_agenda_active(&self) -> Result<bool, String> {
            if self.agenda_unreadable {
                return Err("the agenda state cannot be read".into());
            }
            Ok(false)
        }
        fn is_subsidy_split_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_subsidy_split_r2_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn tspend_mined_on_ancestor(&self, _tspend: &Hash) -> Result<(), String> {
            unimplemented!()
        }
        fn standard_verify_flags(&self) -> Result<ScriptFlags, String> {
            unimplemented!()
        }
        fn now_unix(&self) -> i64 {
            1751800000
        }
        fn now_mono_nanos(&self) -> i64 {
            0
        }
        fn random_u64(&self) -> u64 {
            0
        }
    }

    fn new_pool() -> TxPool<ClockChain> {
        let params = dcroxide_chaincfg::mainnet_params();
        let policy = Policy {
            accept_non_std: false,
            max_orphan_txs: 100,
            max_orphan_tx_size: 5000,
            max_sig_ops_per_tx: 1000,
            min_relay_tx_fee: 10000,
            allow_old_votes: false,
            max_vote_age: params.coinbase_maturity,
            enable_ancestor_tracking: true,
        };
        let chain = ClockChain {
            agenda_unreadable: false,
        };
        TxPool::new(chain, policy, &params)
    }

    /// Put the vote in the pool as accepted at the given height, and in
    /// the tracker, as acceptance does.
    fn accept(pool: &mut TxPool<ClockChain>, vote: &MsgTx, accepted_at: i64) -> Hash {
        let tx_hash = vote.tx_hash();
        pool.add_transaction(Arc::new(TxDesc {
            tx: vote.clone(),
            tx_hash,
            tree: TX_TREE_STAKE,
            tx_type: TxType::SSGen,
            added_unix: 1751800000,
            height: accepted_at,
            fee: 0,
            total_sig_ops: 0,
            tx_size: vote.serialize_size() as i64,
        }));
        pool.vote_track.add_vote(vote, &tx_hash, None);
        tx_hash
    }

    /// dcrd `TestVoteTrackerPruneOldVotesBoundary`
    /// (`internal/mempool/mempool_test.go:2566-2615`): a block's metadata
    /// is kept by a prune at its height plus nine and plus ten, and
    /// dropped at plus eleven.
    #[test]
    fn metadata_is_kept_through_ten_blocks_past_the_block() {
        let block = Hash([0x01; 32]);
        let height = i64::from(BLOCK_HEIGHT);
        for (prune_height, want_pruned) in [
            (height + HEIGHT_DIFF_TO_PRUNE_VOTES - 1, false),
            (height + HEIGHT_DIFF_TO_PRUNE_VOTES, false),
            (height + HEIGHT_DIFF_TO_PRUNE_VOTES + 1, true),
        ] {
            let mut tracker = VoteTracker::default();
            let tracked = test_vote(block.0, BLOCK_HEIGHT, [0x71; 32], 0x0001);
            tracker.add_vote(&tracked, &tracked.tx_hash(), None);
            tracker.prune_old_votes(prune_height, None);
            assert_eq!(
                tracker.votes_on(&block).is_empty(),
                want_pruned,
                "prune at {prune_height}"
            );
        }
    }

    /// The first vote tracked for a block sets the height its metadata
    /// is pruned by (dcrd `AddVote` sets `blockHeight` only for a new
    /// entry), and a second vote by the same ticket on the block is not
    /// tracked.
    #[test]
    fn the_first_vote_on_a_block_sets_its_height_and_a_ticket_counts_once() {
        let block = Hash([0x02; 32]);
        let mut tracker = VoteTracker::default();
        let first = test_vote(block.0, BLOCK_HEIGHT, [0x71; 32], 0x0001);
        let again = test_vote(block.0, BLOCK_HEIGHT, [0x71; 32], 0x0000);
        let later = test_vote(block.0, BLOCK_HEIGHT + 100, [0x72; 32], 0x0001);
        tracker.add_vote(&first, &first.tx_hash(), None);
        tracker.add_vote(&again, &again.tx_hash(), None);
        tracker.add_vote(&later, &later.tx_hash(), None);
        let hashes: Vec<Hash> = tracker
            .votes_on(&block)
            .iter()
            .map(|v| v.vote_hash)
            .collect();
        assert_eq!(hashes, vec![first.tx_hash(), later.tx_hash()]);

        tracker.prune_old_votes(
            i64::from(BLOCK_HEIGHT) + HEIGHT_DIFF_TO_PRUNE_VOTES + 1,
            None,
        );
        assert!(tracker.votes_on(&block).is_empty());
    }

    /// The two clocks of dcrd's stake pruning (`d54099ad`): a vote
    /// accepted three blocks after the block it votes on stays in the pool
    /// until ten blocks past its acceptance, but its metadata goes ten
    /// blocks past the block.  In between, nothing records that its
    /// ticket already votes on that block, so a second vote by the
    /// ticket on the block passes the double-vote check.
    #[test]
    fn a_late_vote_outlives_its_metadata_and_its_ticket_may_vote_again() {
        let block = [0x03; 32];
        let ticket = [0x71; 32];
        let height = i64::from(BLOCK_HEIGHT);
        let mut pool = new_pool();
        let first = test_vote(block, BLOCK_HEIGHT, ticket, 0x0001);
        let first_hash = accept(&mut pool, &first, height + 3);
        let second = test_vote(block, BLOCK_HEIGHT, ticket, 0x0000);
        let second_hash = second.tx_hash();
        let already_voted = |pool: &TxPool<ClockChain>| {
            pool.check_vote_double_spend(&second, &second_hash)
                .map_err(|e| e.err)
        };
        assert_eq!(
            already_voted(&pool),
            Err(crate::RuleErrorSource::Mempool(ErrorKind::AlreadyVoted))
        );

        // Ten blocks past the block: both kept.
        pool.prune_stake_tx(0, height + 10);
        assert!(pool.is_transaction_in_pool(&first_hash));
        assert_eq!(pool.vote_hashes_for_block(&Hash(block)), vec![first_hash]);
        assert!(already_voted(&pool).is_err());

        // Eleven past: the metadata goes and the vote stays.
        pool.prune_stake_tx(0, height + 11);
        assert!(pool.is_transaction_in_pool(&first_hash));
        assert!(pool.vote_hashes_for_block(&Hash(block)).is_empty());
        assert_eq!(already_voted(&pool), Ok(()));

        // The vote goes once the pruning is more than ten blocks past
        // its acceptance.
        pool.prune_stake_tx(0, height + 13);
        assert!(pool.is_transaction_in_pool(&first_hash));
        pool.prune_stake_tx(0, height + 14);
        assert!(!pool.is_transaction_in_pool(&first_hash));
    }

    /// dcrd's `PruneStakeTx` returns before pruning anything when the
    /// automatic revocations agenda cannot be read (`mempool.go:2281-2285`),
    /// and `PruneOldVotes` runs at the end of `pruneStakeTx`
    /// (`:2269-2270`), so the vote metadata is kept as well.
    #[test]
    fn nothing_is_pruned_while_the_agenda_cannot_be_read() {
        let block = [0x04; 32];
        let height = i64::from(BLOCK_HEIGHT);
        let mut pool = new_pool();
        let tracked = test_vote(block, BLOCK_HEIGHT, [0x71; 32], 0x0001);
        let tracked_hash = accept(&mut pool, &tracked, height);
        let past_both = height + HEIGHT_DIFF_TO_PRUNE_VOTES + 1;

        pool.chain.agenda_unreadable = true;
        pool.prune_stake_tx(0, past_both);
        assert!(pool.is_transaction_in_pool(&tracked_hash));
        assert_eq!(pool.vote_hashes_for_block(&Hash(block)), vec![tracked_hash]);

        // Once the agenda can be read, the same pruning takes both.
        pool.chain.agenda_unreadable = false;
        pool.prune_stake_tx(0, past_both);
        assert!(!pool.is_transaction_in_pool(&tracked_hash));
        assert!(pool.vote_hashes_for_block(&Hash(block)).is_empty());
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "test arithmetic over small fixed heights"
)]
mod vote_check_tests {
    use super::*;

    /// The tip's height in these tests, stake validation height on
    /// mainnet.
    const TIP: i64 = 4096;

    /// A chain backend that knows the headers it is given and answers the
    /// winners lookup with a fixed result, or panics when it is asked
    /// for winners it was not given.
    struct LookupChain {
        headers: BTreeMap<[u8; 32], BlockHeader>,
        winners: Option<Result<Vec<Hash>, String>>,
    }

    impl PoolChain for LookupChain {
        fn next_stake_difficulty(&self) -> Result<i64, String> {
            unimplemented!()
        }
        fn fetch_utxo_view(
            &self,
            _tx: &MsgTx,
            _tx_hash: &Hash,
            _tree: i8,
            _tree_valid: bool,
        ) -> Result<UtxoView, String> {
            unimplemented!()
        }
        fn best_hash(&self) -> Hash {
            unimplemented!()
        }
        fn best_height(&self) -> i64 {
            TIP
        }
        fn winning_tickets_by_hash(&self, _hash: &Hash) -> Result<Vec<Hash>, String> {
            self.winners
                .clone()
                .expect("the winners are not to be read")
        }
        fn header_by_hash(&self, hash: &Hash) -> Option<BlockHeader> {
            self.headers.get(&hash.0).cloned()
        }
        fn past_median_time(&self) -> i64 {
            unimplemented!()
        }
        fn calc_sequence_lock(
            &self,
            _tx: &MsgTx,
            _tx_hash: &Hash,
            _view: &UtxoView,
        ) -> Result<SequenceLock, PoolError> {
            unimplemented!()
        }
        fn is_treasury_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_auto_revocations_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_subsidy_split_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn is_subsidy_split_r2_agenda_active(&self) -> Result<bool, String> {
            unimplemented!()
        }
        fn tspend_mined_on_ancestor(&self, _tspend: &Hash) -> Result<(), String> {
            unimplemented!()
        }
        fn standard_verify_flags(&self) -> Result<ScriptFlags, String> {
            unimplemented!()
        }
        fn now_unix(&self) -> i64 {
            1751800000
        }
        fn now_mono_nanos(&self) -> i64 {
            0
        }
        fn random_u64(&self) -> u64 {
            0
        }
    }

    const BLOCK: [u8; 32] = [0xb1; 32];
    const TICKET: [u8; 32] = [0x71; 32];

    /// A pool whose chain knows `BLOCK` at the given height and answers
    /// the winners lookup as given.
    fn pool(
        block_height: u32,
        winners: Option<Result<Vec<Hash>, String>>,
        allow_old_votes: bool,
    ) -> TxPool<LookupChain> {
        let params = dcroxide_chaincfg::mainnet_params();
        let (mut header, _) = BlockHeader::from_bytes(&[0; 180]).expect("a zero header");
        header.height = block_height;
        let chain = LookupChain {
            headers: BTreeMap::from([(BLOCK, header)]),
            winners,
        };
        let policy = Policy {
            accept_non_std: false,
            max_orphan_txs: 100,
            max_orphan_tx_size: 5000,
            max_sig_ops_per_tx: 1000,
            min_relay_tx_fee: 10000,
            allow_old_votes,
            max_vote_age: params.coinbase_maturity,
            enable_ancestor_tracking: true,
        };
        TxPool::new(chain, policy, &params)
    }

    fn kind(err: RuleError) -> ErrorKind {
        match err.err {
            crate::RuleErrorSource::Mempool(kind) => kind,
            crate::RuleErrorSource::Chain(err) => panic!("chain error {err:?}"),
        }
    }

    /// dcrd `checkVoteHeightPolicy`: the cutoff is the next block's
    /// height less the maximum vote age (256 on mainnet), and the
    /// future limit the tip's height plus five; allowing old votes lifts
    /// the first and not the second.
    #[test]
    fn the_height_policy_bounds_are_dcrds() {
        let cutoff = (TIP + 1 - 256) as u32;
        let future = (TIP + 5) as u32;
        for (height, allow_old, want) in [
            (cutoff - 1, false, Some(ErrorKind::OldVote)),
            (cutoff, false, None),
            (cutoff - 1, true, None),
            (future, false, None),
            (future + 1, false, Some(ErrorKind::FutureVote)),
            (future + 1, true, Some(ErrorKind::FutureVote)),
        ] {
            let pool = pool(height, None, allow_old);
            let vote = test_vote(BLOCK, height, TICKET, 1);
            let got = pool
                .check_vote_height_policy(&vote, &vote.tx_hash(), TIP)
                .err()
                .map(kind);
            assert_eq!(got, want, "height {height}, old votes allowed {allow_old}");
        }
    }

    /// dcrd `checkVoteBlock`: a block the chain does not know, and a
    /// height other than the block's header's, are refused; a header the
    /// chain knows at the claimed height passes.
    #[test]
    fn the_voted_block_must_be_known_at_the_claimed_height() {
        let pool = pool(4090, None, false);
        let on = |block: [u8; 32], height: u32| {
            let vote = test_vote(block, height, TICKET, 1);
            pool.check_vote_block(&vote, &vote.tx_hash())
                .err()
                .map(kind)
        };
        assert_eq!(on(BLOCK, 4090), None);
        assert_eq!(on(BLOCK, 4091), Some(ErrorKind::VoteBlockHeight));
        assert_eq!(on([0xb2; 32], 4090), Some(ErrorKind::VoteBlockUnknown));
    }

    /// dcrd `checkVoteTicket`: the ticket must be one of the block's
    /// winners; a failed lookup is a plain error, as dcrd passes it
    /// through (a block known only by its header fails it so); and a
    /// vote below the cutoff, which only allowed old votes reach, is not
    /// looked up at all.
    #[test]
    fn the_ticket_must_be_a_winner_of_a_recent_block() {
        let check = |winners: Option<Result<Vec<Hash>, String>>, block_height: u32| {
            let vote = test_vote(BLOCK, block_height, TICKET, 1);
            pool(block_height, winners, true).check_vote_ticket(&vote, &vote.tx_hash(), TIP)
        };
        assert_eq!(
            check(Some(Ok(vec![Hash([1; 32]), Hash(TICKET)])), 4090),
            Ok(())
        );
        let ineligible = check(Some(Ok(vec![Hash([1; 32])])), 4090);
        assert!(
            matches!(
                ineligible,
                Err(PoolError::Rule(RuleError {
                    err: crate::RuleErrorSource::Mempool(ErrorKind::IneligibleTicketVote),
                    ..
                }))
            ),
            "{ineligible:?}"
        );
        assert_eq!(
            check(Some(Err("no block data".into())), 4090),
            Err(PoolError::Other("no block data".into()))
        );
        // At the cutoff, 4097 less 256, the winners are read, so a ticket
        // that is not among them is refused; below it they are not read.
        let at_cutoff = check(Some(Ok(vec![Hash([1; 32])])), 3841);
        assert!(
            matches!(
                at_cutoff,
                Err(PoolError::Rule(RuleError {
                    err: crate::RuleErrorSource::Mempool(ErrorKind::IneligibleTicketVote),
                    ..
                }))
            ),
            "{at_cutoff:?}"
        );
        assert_eq!(check(None, 3840), Ok(()));
    }

    #[test]
    fn ticket_vote_and_revocation_indices_stay_in_sync_with_pool() {
        let mut p = pool(4090, None, false);
        let mut added_votes = Vec::new();
        for bits in 1u16..=(MAX_VOTE_DOUBLE_SPENDS as u16) {
            let vote = test_vote(BLOCK, 4090, TICKET, bits);
            let hash = vote.tx_hash();
            let desc = Arc::new(TxDesc {
                tx: vote,
                tx_hash: hash,
                tx_type: TxType::SSGen,
                added_unix: 0,
                height: 4090,
                fee: 0,
                tree: dcroxide_wire::TX_TREE_STAKE,
                total_sig_ops: 0,
                tx_size: 100,
            });
            p.add_transaction(desc);
            added_votes.push(hash);
        }
        let ticket_key = (TICKET, 0, dcroxide_wire::TX_TREE_STAKE);
        assert_eq!(
            p.pool_votes_by_ticket.get(&ticket_key).copied(),
            Some(MAX_VOTE_DOUBLE_SPENDS)
        );
        // Re-inserting an existing vote hash must not double-count.
        let dup_vote = test_vote(BLOCK, 4090, TICKET, 1);
        p.add_transaction(Arc::new(TxDesc {
            tx_hash: dup_vote.tx_hash(),
            tx: dup_vote,
            tx_type: TxType::SSGen,
            added_unix: 0,
            height: 4090,
            fee: 0,
            tree: dcroxide_wire::TX_TREE_STAKE,
            total_sig_ops: 0,
            tx_size: 100,
        }));
        assert_eq!(
            p.pool_votes_by_ticket.get(&ticket_key).copied(),
            Some(MAX_VOTE_DOUBLE_SPENDS)
        );
        for hash in added_votes {
            p.remove_pool_transaction(&hash, false);
        }
        assert!(p.pool_votes_by_ticket.is_empty());

        // Revocation add/remove tracking.
        let rev = MsgTx {
            ser_type: dcroxide_wire::TxSerializeType::Full,
            version: 1,
            tx_in: vec![dcroxide_wire::TxIn {
                previous_out_point: OutPoint {
                    hash: Hash(TICKET),
                    index: 0,
                    tree: dcroxide_wire::TX_TREE_STAKE,
                },
                sequence: 0,
                value_in: 0,
                block_height: 0,
                block_index: 0,
                signature_script: Vec::new(),
            }],
            tx_out: Vec::new(),
            lock_time: 0,
            expiry: 0,
        };
        let rev_hash = rev.tx_hash();
        p.add_transaction(Arc::new(TxDesc {
            tx: rev,
            tx_hash: rev_hash,
            tx_type: TxType::SSRtx,
            added_unix: 0,
            height: 4090,
            fee: 0,
            tree: dcroxide_wire::TX_TREE_STAKE,
            total_sig_ops: 0,
            tx_size: 100,
        }));
        assert_eq!(
            p.pool_revocations_by_ticket.get(&ticket_key).copied(),
            Some(1)
        );
        p.remove_pool_transaction(&rev_hash, false);
        assert!(p.pool_revocations_by_ticket.is_empty());
    }
}
