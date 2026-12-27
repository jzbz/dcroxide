// SPDX-License-Identifier: ISC
//! The sync manager (dcrd internal/netsync `manager.go`).

// Counter and height arithmetic mirrors Go.
#![allow(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use dcroxide_chainhash::Hash;
use dcroxide_containers::{apbf, lru};
use dcroxide_peer::{MAX_KNOWN_INVENTORY, MAX_KNOWN_INVENTORY_TTL};
use dcroxide_uint256::Uint256;
use dcroxide_wire::{
    BlockHeader, BlockLocator, CurrencyNet, INIT_STATE_HEAD_BLOCK_VOTES, INIT_STATE_HEAD_BLOCKS,
    INIT_STATE_TSPENDS, INIT_STATE_VERSION, InvType, InvVect, MAX_BLOCK_HEADERS_PER_MSG,
    MAX_INV_PER_MSG, Message, MsgBlock, MsgGetData, MsgGetHeaders, MsgGetInitState, MsgHeaders,
    MsgInv, MsgNotFound, MsgTx, ServiceFlag,
};

/// The minimum number of blocks that should be in the request queue
/// before requesting more (dcrd `minInFlightBlocks`).
///
/// Under [`BlockWindow::Budget`] more are requested above it as well,
/// once a refill's worth fits; below it, whatever fits is requested.
pub const MIN_IN_FLIGHT_BLOCKS: usize = 10;

/// The maximum number of blocks to allow in the sync peer request
/// queue (dcrd `maxInFlightBlocks`).
///
/// Under [`BlockWindow::Budget`] it is not the maximum but the floor:
/// the number of blocks requested whatever their sizes come to, and the
/// count that window is never narrowed below.
pub const MAX_IN_FLIGHT_BLOCKS: usize = 16;

/// The most blocks the budgeted download window
/// ([`BlockWindow::Budget`]) keeps requested from the sync peer unless
/// told otherwise.
///
/// The stall detector gives every requested block one deadline from the
/// moment its request is written and forgives the node's own processing
/// for the latest check interval only (dcrd `peer/peer.go:1106-1123`,
/// `:1260-1279`), and a block settles its deadline only once every block
/// ahead of it has been processed, when the peer's input loop takes it,
/// however early it was read off the socket.  So each block ahead of a
/// request is time against its deadline.  This count keeps that time
/// small on a slow host.
pub const BUDGET_WINDOW_BLOCKS: usize = 256;

/// The most blocks the budgeted download window may be set to keep
/// requested: the largest getdata that costs its sender no ban score.
///
/// dcrd charges `numNewReqs*99/wire.MaxInvPerMsg` per getdata in integer
/// division (`server.go:1433-1436`), which is zero up to this many items,
/// and the port's server charges the same.  The window never asks for
/// more than its count in one message.  The requests of a departing
/// peer that move to another peer known to hold the data go out in one
/// message, blocks, transactions and mixing messages together, as in
/// dcrd (`internal/netsync/manager.go:917-939`), and that message is not
/// held to the count.
pub const MAX_BUDGET_WINDOW_BLOCKS: usize = (MAX_INV_PER_MSG / 99) as usize;

/// The most bytes the budgeted download window keeps requested from the
/// sync peer once the floor of [`MAX_IN_FLIGHT_BLOCKS`] blocks is met,
/// whatever the network: eight maximum-size main network blocks
/// (8 x 393,216 bytes).
///
/// dcrd's window already asks a link for sixteen consecutive blocks
/// inside one stall deadline, and on the main network the heaviest
/// sixteen come to 5,876,343 bytes (heights 1,025,094 to 1,025,109).
/// The budget stays under that, so a window of small blocks never asks
/// a link for more inside one deadline than the chain's heaviest blocks
/// already do.  It asks for that much far more often: taking, at every
/// height of the main network up to 1,116,035, the window that starts
/// there by the sizes in the headers, the budgeted window at its
/// defaults has more than 2 MiB requested at 52.6% of heights, and
/// dcrd's at 0.09% ([`BlockWindow::Budget`] says what that costs).  The
/// main network is the only one the budget was checked against, so the
/// others do not get a larger one from their larger blocks.
pub const MAX_BUDGET_WINDOW_BYTES: u64 = 24 * 1024 * 1024;

/// The number of maximum-size blocks the byte budget of the budgeted
/// download window comes to (64 * 393,216 = 24 MiB on mainnet).
const BUDGET_WINDOW_FULL_BLOCKS: usize = 64;

/// The fewest blocks the budgeted download window asks for while at
/// least [`MIN_IN_FLIGHT_BLOCKS`] are requested: the batch dcrd's own
/// rule sends when it tops nine requested blocks back up to
/// [`MAX_IN_FLIGHT_BLOCKS`].
const REFILL_BATCH_BLOCKS: usize = MAX_IN_FLIGHT_BLOCKS - MIN_IN_FLIGHT_BLOCKS + 1;

/// How many times the most blocks a budgeted download window may keep
/// requested one sync peer has to have accepted, for each time the
/// window has been narrowed so far, before a narrowed window is widened
/// by one step again: 2,048 blocks at [`BUDGET_WINDOW_BLOCKS`] after the
/// first narrowing, 4,096 after the second, and so on.
///
/// A widened window that the path cannot carry costs a sync peer.  This
/// many blocks are at least sixteen windows of the width being tried,
/// counted in blocks, whichever of its two limits binds.  While the
/// blocks that follow are no lighter than those of the window that was
/// lost, a path too slow to deliver that window inside the 30-second
/// stall deadline takes more than eight minutes to deliver them, and
/// each attempt that fails puts the next further off.  Where they are
/// light enough for the next attempt to come sooner than that, a window
/// of them is lighter than the one that was lost, for as long as the
/// blocks stay as light.  A sync peer lost to the node not reading its
/// socket has no such bound in time, only this one in blocks.
///
/// Arithmetic over the header sizes of the main network's blocks up to
/// height 1,116,035, for a link of a constant rate with processing
/// taking no time, puts the sync peers lost to the 30-second deadline
/// over the whole chain at 220 under dcrd's window and 234 under this
/// rule at 50 kB/s, and at 122 and 134 at 70 kB/s.  With the same
/// 2,048 blocks after every narrowing it puts them at 595 and 486, and
/// with no narrowing at all at 11,293 and 6,967.  No sync has been run
/// at such a rate.
pub const WINDOW_RECOVERY_WINDOWS: usize = 16;

/// How many blocks the sync manager keeps requested from the sync peer
/// during the initial chain sync, and when it asks for more.
///
/// A new manager uses [`BlockWindow::Dcrd`];
/// [`SyncManager::with_block_window`] selects the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockWindow {
    /// dcrd's window: at most [`MAX_IN_FLIGHT_BLOCKS`] blocks requested
    /// from the sync peer, topped back up once fewer than
    /// [`MIN_IN_FLIGHT_BLOCKS`] are requested in all, from a list of
    /// [`NEXT_BLOCKS_BUF_SIZE`] needed blocks that is rebuilt when one to
    /// nine remain (`internal/netsync/manager.go:434-448`, `:490-546`,
    /// `:1360-1372`).
    Dcrd,
    /// A window budgeted in bytes, which dcrd does not have.
    ///
    /// Under dcrd's window a sync over a link with a round trip of tens
    /// of milliseconds is paced by the round trip: 12.2 to 13.6 blocks
    /// each at 20 to 150 ms, measured through a delaying relay on
    /// 2026-10-11.  This window keeps blocks requested from the sync
    /// peer while the sizes their headers carry, summed over the blocks
    /// requested from it, stay within `max_bytes` and their number
    /// within `max_blocks`.  Below [`MAX_IN_FLIGHT_BLOCKS`] requested
    /// blocks the bytes are not consulted, so a run of large blocks is
    /// requested exactly as dcrd requests it.
    ///
    /// A getdata goes out when fewer than [`MIN_IN_FLIGHT_BLOCKS`] blocks
    /// are requested from the sync peer or when at least dcrd's refill of
    /// seven more fit, after every block the sync peer delivers rather
    /// than only once fewer than ten are requested, so the requests
    /// follow the deliveries instead of waiting for the window to drain.
    /// The list of needed blocks is [`NEXT_BLOCKS_BUF_SIZE`] plus twice
    /// `max_blocks` long, is rebuilt once fewer than `max_blocks` remain
    /// (none included) unless it already ran to the best known header,
    /// and is rebuilt whenever a block request is forgotten (its peer
    /// left, reported the block not found, or was never sent the
    /// request), so the forgotten blocks are the next ones asked for.
    ///
    /// What it costs is two deadlines that a wide window runs into far
    /// more often than dcrd's does.  Both are read from the code; neither
    /// has been measured.
    ///
    /// The node's own: a requested block is given 30 seconds from the
    /// moment its request is written, checked every 15 with the node's
    /// own handling credited for the latest check only, and a block is
    /// read only after every block ahead of it has been processed (dcrd
    /// `peer/peer.go:1106-1123`, `:1260-1279`).  The last block of a
    /// window therefore has to be delivered and reached 30 to 45 seconds
    /// after it was asked for.  A path that carries less than `max_bytes`
    /// in that time (70 to 105 kB/s at [`MAX_BUDGET_WINDOW_BYTES`], the
    /// sync peer's uplink counting as much as the node's own link), or a
    /// host that processes fewer than `max_blocks` blocks in it (3 to 4
    /// a second at [`BUDGET_WINDOW_BLOCKS`]), has its sync peer dropped
    /// as stalled while the peer is still delivering.
    ///
    /// The serving peer's: dcrd since its commit `62fd529a`, and this
    /// port, give every message they write 20 seconds plus one for each
    /// 256 KiB and disconnect when that passes (`peer/peer.go:86-96`,
    /// `:1032-1040`).  A node that does not read its sync peer's socket
    /// for that long, through a long cache flush for one, while more of
    /// the window is unsent than the socket buffers of the two ends hold,
    /// is disconnected by such a peer, and neither end logs a stall.
    /// By the count [`MAX_BUDGET_WINDOW_BYTES`] describes, over the main
    /// network's heights up to 1,116,035, more than 512 KiB is requested
    /// at 98.0% of heights under this window at its defaults and at 5.3%
    /// under dcrd's; 512 KiB stands in here for what the socket buffers
    /// hold, which the host decides.
    ///
    /// Either way the node loses its sync peer with most of a window
    /// requested, and nothing else the manager is told says the window
    /// was too wide, so that is what narrows it.  When the sync peer
    /// leaves with more than [`MAX_IN_FLIGHT_BLOCKS`] blocks requested
    /// from it, whichever path requested them, both limits are halved,
    /// the count never below [`MAX_IN_FLIGHT_BLOCKS`], at which the bytes
    /// are no longer consulted and as many blocks are requested as under
    /// dcrd's window (three halvings from [`BUDGET_WINDOW_BLOCKS`]).  A
    /// window narrowed that far is still not dcrd's rule: its refill
    /// counts the sync peer's requests alone, and its list of needed
    /// blocks keeps its own length and is rebuilt as before.
    ///
    /// A halving is undone once one sync peer has had
    /// [`WINDOW_RECOVERY_WINDOWS`] times `max_blocks` blocks accepted
    /// since the window last changed, times the number of times the
    /// window has been narrowed so far, so each window lost puts the next
    /// wider one further off.  Both are counts of what the manager is
    /// told, not times, so the manager stays free of clocks.  A node that
    /// cannot carry the window loses one sync peer for each halving it
    /// needs and one more each time a wider window is tried again;
    /// [`BlockWindow::Dcrd`] is the window that never tries.
    ///
    /// The width in force and the number of narrowings belong to the
    /// manager, and only selecting a window again puts them back
    /// ([`SyncManager::with_block_window`]).  The blocks that undo a
    /// halving are those the sync peer delivers, and while the chain is
    /// current a block is asked of whichever peer announces it, so only
    /// the blocks the sync peer is the first to announce count then.  At
    /// the main network's target of 288 blocks a day the 2,048 that undo
    /// the first halving of the default window are at least a week of
    /// them, so a window still narrowed when a sync ends is not widened
    /// for at least that long, short of another sync.
    Budget {
        /// The most bytes of blocks to keep requested from the sync peer
        /// once [`MAX_IN_FLIGHT_BLOCKS`] blocks are.
        max_bytes: u64,
        /// The most blocks to keep requested from the sync peer, from
        /// [`MAX_IN_FLIGHT_BLOCKS`] to [`MAX_BUDGET_WINDOW_BLOCKS`].
        max_blocks: usize,
    },
}

impl BlockWindow {
    /// The budgeted window for a network whose blocks are at most
    /// `max_block_size` bytes, keeping at most `max_blocks` blocks
    /// requested.
    ///
    /// The byte budget is eight maximum-size blocks and never more than
    /// [`MAX_BUDGET_WINDOW_BYTES`].  The count is brought into
    /// [`MAX_IN_FLIGHT_BLOCKS`] to [`MAX_BUDGET_WINDOW_BLOCKS`].
    pub fn budget(max_block_size: usize, max_blocks: usize) -> BlockWindow {
        let max_bytes = (BUDGET_WINDOW_FULL_BLOCKS as u64)
            .saturating_mul(max_block_size as u64)
            .min(MAX_BUDGET_WINDOW_BYTES);
        BlockWindow::Budget {
            max_bytes,
            max_blocks: clamp_window_blocks(max_blocks),
        }
    }

    /// The window with both limits of a budgeted one halved `halvings`
    /// times, the count never below [`MAX_IN_FLIGHT_BLOCKS`].  dcrd's
    /// window has nothing to halve.
    fn narrowed(self, halvings: u32) -> BlockWindow {
        match self {
            BlockWindow::Dcrd => BlockWindow::Dcrd,
            BlockWindow::Budget {
                max_bytes,
                max_blocks,
            } => BlockWindow::Budget {
                max_bytes: max_bytes.checked_shr(halvings).unwrap_or(0),
                max_blocks: max_blocks
                    .checked_shr(halvings)
                    .unwrap_or(0)
                    .max(MAX_IN_FLIGHT_BLOCKS),
            },
        }
    }

    /// Whether the window halved `halvings` times still keeps more
    /// blocks requested than dcrd's does, so that halving it once more
    /// changes something.
    fn can_narrow(self, halvings: u32) -> bool {
        match self {
            BlockWindow::Dcrd => false,
            BlockWindow::Budget { max_blocks, .. } => {
                max_blocks.checked_shr(halvings).unwrap_or(0) > MAX_IN_FLIGHT_BLOCKS
            }
        }
    }
}

/// The count of a budgeted window brought into its bounds: never fewer
/// blocks than dcrd's window, and never a getdata that costs ban score.
fn clamp_window_blocks(max_blocks: usize) -> usize {
    max_blocks.clamp(MAX_IN_FLIGHT_BLOCKS, MAX_BUDGET_WINDOW_BLOCKS)
}

/// Whether the list of the next needed blocks is to be rebuilt from the
/// chain before blocks are taken from it, given whether the best known
/// header changed since the list was built, how many entries remain, and
/// whether the list ends at the best known header.
///
/// dcrd rebuilds a list that is "not empty, is getting short, and does
/// not already end at the best known header"
/// (`internal/netsync/manager.go:441-443`).  A list drained to exactly
/// nothing is therefore never rebuilt until the best header moves.  Its
/// batches of sixteen and then seven leave six of 512, so dcrd reaches
/// that only after an interruption; a window whose batches vary can take
/// the whole list, so the budgeted window rebuilds an empty list too, and
/// earlier: as soon as fewer blocks remain than its widest window holds.
fn next_blocks_need_update(
    window: BlockWindow,
    best_header_changed: bool,
    num_needed: usize,
    ends_at_best_header: bool,
) -> bool {
    if best_header_changed {
        return true;
    }
    match window {
        BlockWindow::Dcrd => {
            num_needed > 0 && num_needed < MIN_IN_FLIGHT_BLOCKS && !ends_at_best_header
        }
        BlockWindow::Budget { max_blocks, .. } => num_needed < max_blocks && !ends_at_best_header,
    }
}

/// The maximum number of recently rejected transactions to track
/// (dcrd `maxRejectedTxns`).
pub const MAX_REJECTED_TXNS: u32 = 62500;

/// The false positive rate for the rejected transactions APBF (dcrd
/// `rejectedTxnsFPRate`).
pub const REJECTED_TXNS_FP_RATE: f64 = 0.0000001;

/// The maximum number of recently rejected mixing messages to track
/// (dcrd `maxRejectedMixMsgs`).
pub const MAX_REJECTED_MIX_MSGS: u32 = MAX_REJECTED_TXNS;

/// The false positive rate for the rejected mixing messages APBF
/// (dcrd `rejectedMixMsgsFPRate`).
pub const REJECTED_MIX_MSGS_FP_RATE: f64 = REJECTED_TXNS_FP_RATE;

/// The maximum number of requested block hashes to store in memory
/// (dcrd `maxRequestedBlocks`).
pub const MAX_REQUESTED_BLOCKS: usize = MAX_INV_PER_MSG as usize;

/// The maximum number of requested transaction hashes to store in
/// memory (dcrd `maxRequestedTxns`).
pub const MAX_REQUESTED_TXNS: usize = MAX_INV_PER_MSG as usize;

/// The maximum number of hashes of in-flight mixing messages (dcrd
/// `maxRequestedMixMsgs`).
pub const MAX_REQUESTED_MIX_MSGS: usize = MAX_INV_PER_MSG as usize;

/// The maximum number of headers in a single message that is expected
/// when determining when the message appears to be announcing new
/// blocks (dcrd `maxExpectedHeaderAnnouncementsPerMsg`).
pub const MAX_EXPECTED_HEADER_ANNOUNCEMENTS_PER_MSG: usize = 12;

/// The maximum number of consecutive header messages that contain
/// headers which do not connect a peer can send before it is deemed
/// to have diverged so far it is no longer useful (dcrd
/// `maxConsecutiveOrphanHeaders`).
pub const MAX_CONSECUTIVE_ORPHAN_HEADERS: i64 = 10;

/// The number of seconds to wait for progress during the header sync
/// process before stalling the sync and disconnecting the peer (dcrd
/// `headerSyncStallTimeoutSecs`).
pub const HEADER_SYNC_STALL_TIMEOUT_SECS: u64 = (3 + MAX_BLOCK_HEADERS_PER_MSG / 1000) * 2;

/// The size of the lookahead buffer for the next needed blocks (the
/// length of dcrd's `nextBlocksBuf` backing array).
///
/// Under [`BlockWindow::Budget`] the list is longer by twice the most
/// blocks that window requests.
pub const NEXT_BLOCKS_BUF_SIZE: usize = 512;

/// The number of blocks from the sync height within which the final
/// header of a headers message causes the initial header sync to be
/// considered complete (dcrd `syncHeightFetchOffset`).
const SYNC_HEIGHT_FETCH_OFFSET: i64 = 6;

/// The log level a sync log line carries (the dcrd `slog` levels the
/// netsync manager uses on its sync-status paths).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// dcrd `log.Infof`.
    Info,
    /// dcrd `log.Warnf`.
    Warn,
    /// dcrd `log.Errorf`.
    Error,
}

/// An external effect decided by the manager: a message for the
/// daemon to queue to a peer, a peer to disconnect, a sync log line
/// or progress accumulation, or a change to the header sync progress
/// stall timer (dcrd queues messages, disconnects peers, and logs
/// directly, and owns a `time.Timer`).
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // Message mirrors dcrd's queued values.
pub enum Action {
    /// Queue the message to the peer (dcrd `peer.QueueMessage`).
    QueueMessage {
        /// The unique id of the peer to send to.
        peer: i32,
        /// The message to send.
        message: Message,
    },
    /// Disconnect the peer (dcrd `peer.Disconnect`).
    Disconnect {
        /// The unique id of the peer to disconnect.
        peer: i32,
    },
    /// Emit a fully formatted sync log line under the daemon's SYNC
    /// subsystem tag (the `log.Infof`/`Warnf`/`Errorf` calls of dcrd's
    /// netsync manager; the pure manager cannot log directly).
    Log {
        /// The level dcrd logs the line at.
        level: LogLevel,
        /// The formatted line, byte-for-byte dcrd's.  The two lines about
        /// the budgeted download window being narrowed and widened are
        /// the exception: dcrd has neither the window nor the lines
        /// ([`BlockWindow::Budget`]).
        message: String,
    },
    /// Accumulate a processed block into the periodic sync progress
    /// logger (dcrd `progressLogger.LogProgress`); the daemon owns the
    /// ten-second throttle and renders the line when it fires.
    LogBlockProgress {
        /// The number of regular transactions in the block (dcrd
        /// `len(block.Transactions)`).
        num_txs: u64,
        /// The number of fresh tickets (`header.FreshStake`).
        num_tickets: u64,
        /// The number of votes (`header.Voters`).
        num_votes: u64,
        /// The number of revocations (`header.Revocations`).
        num_revocations: u64,
        /// The block height for the `height` portion of the line.
        height: u32,
        /// Bypass the ten-second throttle (dcrd's `forceLog`).
        force: bool,
        /// The chain verification progress percentage at this call
        /// (dcrd evaluates `chain.VerifyProgress` when printing; the
        /// value travels with the action instead).
        verify_progress: f64,
    },
    /// Accumulate processed headers into the periodic sync progress
    /// logger (dcrd `progressLogger.LogHeaderProgress`).
    LogHeaderProgress {
        /// The number of headers in the processed message.
        count: u64,
        /// Bypass the ten-second throttle (dcrd's `forceLog`).
        force: bool,
        /// The header sync progress percentage at this call (dcrd
        /// evaluates `m.headerSyncProgress` when printing).
        progress: f64,
    },
    /// Reset the progress logger's last-log time to now (dcrd
    /// `progressLogger.SetLastLogTime(time.Now())` at the header sync
    /// to chain sync transition).
    ResetProgressLogTime,
    /// Mark the inventory as known to the peer in the daemon's relay
    /// registry (the daemon-side mirror of the manager's own
    /// known-inventory cache; dcrd's single `peer.AddKnownInventory`
    /// in the headers processing loop feeds both consumers at once).
    MarkKnownInventory {
        /// The unique id of the peer that announced the inventory.
        peer: i32,
        /// The inventory vectors now known to the peer.
        invs: Vec<InvVect>,
    },
    /// (Re)arm the header sync progress stall timer for
    /// [`HEADER_SYNC_STALL_TIMEOUT_SECS`] (dcrd
    /// `headerSyncState.ResetStallTimeout`).
    ResetHeaderSyncStallTimeout,
    /// Prevent the header sync progress stall timer from firing (dcrd
    /// `headerSyncState.StopStallTimeout`).
    StopHeaderSyncStallTimeout,
    /// Raise the peer's last known block height in the daemon's peer
    /// record, which `getpeerinfo` reports as `currentheight`.
    ///
    /// dcrd's `netsync.Peer` embeds the `*peer.Peer`, so its
    /// `UpdateLastBlockHeight` calls (`maybeUpdateBestAnnouncedBlock`
    /// and the orphan-header path of `OnHeaders`) move the one
    /// `lastBlock` field that `StatsSnapshot` reads.  The port keeps
    /// the manager's copy in [`Peer`], so each rise is emitted for the
    /// daemon to mirror.
    UpdateLastBlockHeight {
        /// The unique id of the peer.
        peer: i32,
        /// The new last known block height (always higher than the
        /// previous one; dcrd ignores anything lower).
        height: i64,
    },
}

/// The best chain snapshot fields the manager consumes (a subset of
/// dcrd's `blockchain.BestState`).
#[derive(Debug, Clone)]
pub struct BestSnapshot {
    /// The hash of the best block.
    pub hash: Hash,
    /// The height of the best block.
    pub height: i64,
    /// The next stake difficulty.
    pub next_stake_diff: i64,
}

/// A block or header processing failure (the error from dcrd
/// `blockchain.ProcessBlock` or `ProcessBlockHeader` with the
/// classification the manager needs).
#[derive(Debug, Clone)]
pub struct ProcessBlockFailure {
    /// Whether the failure is dcrd `blockchain.ErrDuplicateBlock`
    /// (header processing never reports one).
    pub is_duplicate_block: bool,
    /// Whether the failure is a `blockchain.RuleError` (a rejected
    /// block or header) as opposed to an internal processing error;
    /// selects between dcrd's `Rejected block` info line and its
    /// `Failed to process block` error line, and whether a header
    /// failure gets dcrd's `Failed to process block header` error line.
    pub is_rule_error: bool,
    /// Whether the failure is dcrd `database.ErrCorruption` or
    /// `blockchain.ErrUtxoBackendCorruption`, which dcrd additionally
    /// logs as a critical failure.
    pub is_corruption: bool,
    /// The error text (log only).
    pub message: String,
}

/// A transaction processing failure (the error from dcrd
/// `mempool.ProcessTransaction` with the classification the manager
/// needs).
#[derive(Debug, Clone)]
pub struct ProcessTxFailure {
    /// Whether the failure is a `mempool.RuleError` (a rejected
    /// transaction) as opposed to an internal processing error, which
    /// dcrd logs as `Failed to process transaction` at the error level.
    pub is_rule_error: bool,
    /// The error text (log only).
    pub message: String,
}

/// The chain operations the manager performs (the used surface of
/// dcrd's `*blockchain.BlockChain` config field).
pub trait SyncChain {
    /// A block as the chain takes it: the block the peer's message was
    /// decoded into, shared by reference count, with whatever the chain
    /// wants carried beside it (dcrd passes one `*dcrutil.Block`, which
    /// also holds the hashes computed from it).  The manager reads the
    /// block through it, asks [`Self::block_hash`] for its hash and
    /// never looks at the rest.  A block from a local source is wrapped
    /// with `From`.
    type Block: core::ops::Deref<Target = MsgBlock> + From<Arc<MsgBlock>>;

    /// The hash of the block's header, which `on_block` asks for once
    /// (dcrd `block.Hash()` in `OnBlock`,
    /// `internal/netsync/manager.go:1222`: a `dcrutil.Block` computes
    /// its hash as it is made and hands that out from then on,
    /// `dcrutil/block.go:92-94`, `:288-293`).  The default hashes the
    /// header.  A chain whose block type carries the hash computed from
    /// that very block returns that one, and it must be the hash the
    /// default would give.
    fn block_hash(block: &Self::Block) -> Hash {
        block.header.block_hash()
    }

    /// The hash and height of the current best known header (dcrd
    /// `BestHeader`).
    fn best_header(&mut self) -> (Hash, i64);
    /// The header with the given hash regardless of chain (dcrd
    /// `HeaderByHash`; `None` stands for the error return).
    fn header_by_hash(&mut self, hash: &Hash) -> Option<BlockHeader>;
    /// A block locator for the block with the given hash (dcrd
    /// `BlockLocatorFromHash`).
    fn block_locator_from_hash(&mut self, hash: &Hash) -> Vec<Hash>;
    /// Up to `max_results` hashes of the next blocks needed to make
    /// progress towards the best known header (dcrd
    /// `PutNextNeededBlocks`).
    fn put_next_needed_blocks(&mut self, max_results: usize) -> Vec<Hash>;
    /// The best chain snapshot (dcrd `BestSnapshot`).
    fn best_snapshot(&mut self) -> BestSnapshot;
    /// Whether the chain believes it is current (dcrd `IsCurrent`).
    fn is_current(&mut self) -> bool;
    /// The current network time as a unix timestamp for the header
    /// sync progress estimate (dcrd `cfg.TimeSource.AdjustedTime()`;
    /// the daemon's time source stands in the system clock for the
    /// median-adjusted time, like its is-current checks).
    fn adjusted_time_unix(&mut self) -> i64;
    /// Potentially flip the chain's is-current latch (dcrd
    /// `MaybeUpdateIsCurrent`).
    fn maybe_update_is_current(&mut self);
    /// The cumulative work of the block with the given hash (dcrd
    /// `ChainWork`; `None` stands for the error return).
    fn chain_work(&mut self, hash: &Hash) -> Option<Uint256>;
    /// Whether the header is known to the chain (dcrd `HaveHeader`).
    fn have_header(&mut self, hash: &Hash) -> bool;
    /// Whether the block data is available (dcrd `HaveBlock`).
    fn have_block(&mut self, hash: &Hash) -> bool;
    /// Process the header (dcrd `ProcessBlockHeader`; the failure
    /// only feeds logs, so it is classified like a block's).
    fn process_block_header(&mut self, header: &BlockHeader) -> Result<(), ProcessBlockFailure>;
    /// Process a connected slice of headers whose block hashes have already
    /// been computed, returning `(failing_index, failure)` on the first error.
    fn process_block_headers(
        &mut self,
        headers: &[BlockHeader],
        _header_hashes: &[Hash],
    ) -> Result<(), (usize, ProcessBlockFailure)> {
        for (idx, header) in headers.iter().enumerate() {
            self.process_block_header(header).map_err(|e| (idx, e))?;
        }
        Ok(())
    }
    /// Process the block, returning the fork length on success (dcrd
    /// `ProcessBlock`).  The block is shared by reference count, as
    /// dcrd's is a `*dcrutil.Block`, so a chain that keeps it keeps the
    /// caller's allocation and copies nothing.
    fn process_block(&mut self, block: &Self::Block) -> Result<i64, ProcessBlockFailure>;
}

/// The transaction pool operations the manager performs (the used
/// surface of dcrd's `*mempool.TxPool` config field).
pub trait SyncTxPool {
    /// Validate and potentially accept the transaction along with any
    /// orphans it redeems, returning each accepted transaction alongside
    /// its hash (dcrd `ProcessTransaction`).
    ///
    /// dcrd's announce path works from the `*dcrutil.Tx` values its
    /// process result carries, so a transaction that leaves the pool
    /// between acceptance and announcement is still announced.  A
    /// hash-only result forces the caller to look each one up again and
    /// silently lose the ones already gone.
    ///
    /// The failure keeps dcrd's rule/non-rule split, which selects
    /// whether [`SyncManager::on_tx`] logs it as an error.
    fn process_transaction_accepted(
        &mut self,
        tx: &MsgTx,
        allow_orphan: bool,
        allow_high_fees: bool,
        tag: u64,
    ) -> Result<Vec<(Hash, MsgTx)>, ProcessTxFailure>;
    /// Whether the pool already has the transaction, main or orphan
    /// (dcrd `HaveTransaction`).
    fn have_transaction(&mut self, hash: &Hash) -> bool;
    /// Batch membership check for [`Self::have_transaction`] so an `inv`
    /// message with up to 50,000 vectors takes the mempool lock once.
    fn have_transactions(&mut self, hashes: &[Hash]) -> Vec<bool> {
        hashes.iter().map(|h| self.have_transaction(h)).collect()
    }
    /// Prune stake transactions below the difficulty or height gates
    /// (dcrd `PruneStakeTx`).
    fn prune_stake_tx(&mut self, required_stake_difficulty: i64, height: i64);
    /// Prune expired transactions (dcrd `PruneExpiredTx`).
    fn prune_expired_tx(&mut self, height: i64);
}

/// The mixing pool operations the manager performs (the used surface
/// of dcrd's `*mixpool.Pool` config field).
pub trait SyncMixPool {
    /// The mixing message type.
    type Msg;
    /// The acceptance error type (dcrd's mixpool error values): the
    /// server inspects the returned error for the missing-own-PR
    /// request and the bannable check, so the pool's structured error
    /// passes through [`SyncManager::on_mix_msg`] intact.
    type Err;
    /// The mixing message hash (dcrd `mixing.Message.Hash`).
    fn mix_hash(&mut self, msg: &Self::Msg) -> Hash;
    /// Validate and potentially accept the message along with any
    /// orphans it satisfies (dcrd `AcceptMessage`).
    fn accept_message(&mut self, msg: &Self::Msg, source: u64)
    -> Result<Vec<Self::Msg>, Self::Err>;
    /// Whether the message is currently or was recently in the pool
    /// (dcrd `RecentMessage` presence).
    fn recent_message(&mut self, hash: &Hash) -> bool;
    /// Batch membership check for [`Self::recent_message`] so an `inv`
    /// message with up to 50,000 vectors takes the mixpool lock once.
    fn recent_messages(&mut self, hashes: &[Hash]) -> Vec<bool> {
        hashes.iter().map(|h| self.recent_message(h)).collect()
    }
    /// Remove pair requests spent by the given transactions (dcrd
    /// `RemoveSpentPRs`).
    fn remove_spent_prs(&mut self, txs: &[MsgTx]);
    /// Expire messages by height (dcrd `ExpireMessagesInBackground`).
    fn expire_messages_in_background(&mut self, height: u32);
}

/// The singular or plural form of a noun depending on the count
/// (dcrd netsync's `pickNoun`).
fn pick_noun<'a>(n: u64, singular: &'a str, plural: &'a str) -> &'a str {
    if n == 1 { singular } else { plural }
}

/// A whole-second duration rendered like Go's `time.Duration.String`
/// (the `New block` interval is rounded to the second first, so only
/// the hour/minute/second forms are reachable): `45s`, `5m0s`,
/// `1h2m5s`, `0s`, with a leading `-` for negative intervals.
fn go_interval_string(secs: i64) -> String {
    let neg = secs < 0;
    let s = secs.unsigned_abs();
    let (hours, rem) = (s / 3600, s % 3600);
    let (mins, secs) = (rem / 60, rem % 60);
    let body = if hours > 0 {
        format!("{hours}h{mins}m{secs}s")
    } else if mins > 0 {
        format!("{mins}m{secs}s")
    } else {
        format!("{secs}s")
    };
    if neg { format!("-{body}") } else { body }
}

/// A peer as the manager tracks it: the netsync-specific state from
/// dcrd's `netsync.Peer` plus the facts and small state machines the
/// manager reads from the embedded `peer.Peer` (id, direction,
/// services, protocol version, last known block, the known inventory
/// cache, and the getheaders duplicate filter).  The daemon keeps
/// these in step with its real peers.
pub struct Peer {
    id: i32,
    /// The peer's address string for log display (dcrd
    /// `p.remoteAddr` via `Peer.String`).
    addr: String,
    inbound: bool,
    protocol_version: u32,
    connected: bool,
    last_block: i64,
    /// Whether the peer is capable of serving data (dcrd
    /// `servesData`); set at creation from the services.
    serves_data: bool,
    request_initial_state_done: bool,
    /// Whether the peer's outbound queue refused the initial state
    /// request, which is then made again with the peer's next inventory
    /// or headers message ([`SyncManager::on_request_not_sent`]).
    request_initial_state_refused: bool,
    num_consecutive_orphan_headers: i64,
    announced_orphan_block: Option<Hash>,
    best_announced_block: Option<Hash>,
    best_announced_work: Option<Uint256>,
    known_inventory: lru::Set<InvVect>,
    prev_get_hdrs_begin: Option<Hash>,
    prev_get_hdrs_stop: Option<Hash>,
}

impl Peer {
    /// A new peer wrapping the provided facts (dcrd `NewPeer`).
    pub fn new(
        id: i32,
        addr: String,
        inbound: bool,
        services: ServiceFlag,
        protocol_version: u32,
        last_block: i64,
    ) -> Peer {
        let serves_data = services.0 & ServiceFlag::NODE_NETWORK.0 == ServiceFlag::NODE_NETWORK.0;
        Peer {
            id,
            addr,
            inbound,
            protocol_version,
            connected: true,
            last_block,
            serves_data,
            request_initial_state_done: false,
            request_initial_state_refused: false,
            num_consecutive_orphan_headers: 0,
            announced_orphan_block: None,
            best_announced_block: None,
            best_announced_work: None,
            known_inventory: lru::Set::new_with_default_ttl(
                MAX_KNOWN_INVENTORY,
                MAX_KNOWN_INVENTORY_TTL,
            ),
            prev_get_hdrs_begin: None,
            prev_get_hdrs_stop: None,
        }
    }

    /// The peer's unique id.
    pub fn id(&self) -> i32 {
        self.id
    }

    /// The peer rendered the way dcrd formats a `%v` of its peer
    /// (`Peer.String`: the address and the connection direction).
    pub fn display(&self) -> String {
        let direction = if self.inbound { "inbound" } else { "outbound" };
        format!("{} ({})", self.addr, direction)
    }

    /// Whether the manager still considers the peer connected (dcrd
    /// `peer.Connected`; flips false once the manager decides to
    /// disconnect it).
    pub fn connected(&self) -> bool {
        self.connected
    }

    /// The latest block height the peer is known to have.
    pub fn last_block(&self) -> i64 {
        self.last_block
    }

    /// The hash of the most recently announced block that did not
    /// connect to any known headers at announcement time.
    pub fn announced_orphan_block(&self) -> Option<&Hash> {
        self.announced_orphan_block.as_ref()
    }

    /// The hash of the block with the most cumulative proof of work
    /// the peer has announced that is known to the local chain.
    pub fn best_announced_block(&self) -> Option<&Hash> {
        self.best_announced_block.as_ref()
    }

    /// The consecutive count of header messages that did not connect.
    pub fn num_consecutive_orphan_headers(&self) -> i64 {
        self.num_consecutive_orphan_headers
    }

    /// Mark the peer's known inventory (dcrd
    /// `peer.AddKnownInventory`).
    pub fn add_known_inventory(&mut self, inv_vect: InvVect) {
        self.known_inventory.put(inv_vect);
    }

    /// Whether the inventory is known to the peer (dcrd
    /// `peer.IsKnownInventory`).
    pub fn is_known_inventory(&mut self, inv_vect: &InvVect) -> bool {
        self.known_inventory.contains(inv_vect)
    }

    /// Update the last known block height when it is greater (dcrd
    /// `peer.UpdateLastBlockHeight`).
    pub fn update_last_block_height(&mut self, new_height: i64) {
        if new_height <= self.last_block {
            return;
        }
        self.last_block = new_height;
    }

    /// [`Self::update_last_block_height`], emitting a rise as an
    /// [`Action::UpdateLastBlockHeight`] so the daemon's peer record,
    /// the one field dcrd's embedded `*peer.Peer` shares with netsync,
    /// follows it.
    fn raise_last_block_height(&mut self, new_height: i64, actions: &mut Vec<Action>) {
        let before = self.last_block;
        self.update_last_block_height(new_height);
        if self.last_block != before {
            actions.push(Action::UpdateLastBlockHeight {
                peer: self.id,
                height: self.last_block,
            });
        }
    }

    /// The getheaders push with dcrd `peer.PushGetHeadersMsg`'s
    /// duplicate-request filter: the message is suppressed when both
    /// the begin and stop hashes match the previous request.
    fn push_get_headers_msg(&mut self, locator: Vec<Hash>, stop_hash: &Hash) -> Option<Message> {
        let begin_hash = locator.first().copied();

        // Filter duplicate getheaders requests.
        if let (Some(prev_stop), Some(prev_begin), Some(begin)) = (
            &self.prev_get_hdrs_stop,
            &self.prev_get_hdrs_begin,
            &begin_hash,
        ) && stop_hash == prev_stop
            && begin == prev_begin
        {
            return None;
        }

        // Construct the getheaders request.  Note that dcrd's
        // NewMsgGetHeaders leaves the locator protocol version zero.
        let msg = Message::GetHeaders(MsgGetHeaders(BlockLocator {
            protocol_version: 0,
            block_locator_hashes: locator,
            hash_stop: *stop_hash,
        }));

        // Update the previous getheaders request information for
        // filtering duplicates.
        self.prev_get_hdrs_begin = begin_hash;
        self.prev_get_hdrs_stop = Some(*stop_hash);
        Some(msg)
    }

    /// The initial state request message, at most once per peer and
    /// only while connected (dcrd `maybeRequestInitialState`).
    fn maybe_request_initial_state(&mut self, include_mining_state: bool) -> Option<Message> {
        // Don't request the initial state more than once or when the
        // peer is in the process of being removed.
        if !self.connected {
            return None;
        }
        if self.request_initial_state_done {
            return None;
        }
        self.request_initial_state_done = true;

        // Choose which initial state sync p2p messages to use based on
        // the protocol version.
        //
        // Protocol versions prior to the init state version use
        // getminingstate and miningstate while those after use
        // getinitstate and initstate.
        if self.protocol_version < INIT_STATE_VERSION {
            if include_mining_state {
                return Some(Message::GetMiningState);
            }
            return None;
        }

        // Always request treasury spends for newer protocol versions.
        let mut types = Vec::with_capacity(3);
        types.push(INIT_STATE_TSPENDS.to_string());
        if include_mining_state {
            types.push(INIT_STATE_HEAD_BLOCKS.to_string());
            types.push(INIT_STATE_HEAD_BLOCK_VOTES.to_string());
        }
        Some(Message::GetInitState(MsgGetInitState { types }))
    }
}

/// Whether the peer is a sync peer candidate: it must serve data and its
/// latest known block height must be at least as high as the best known
/// header height (dcrd `isSyncPeerCandidate`).
fn is_sync_peer_candidate(peer: &Peer, best_height: i64) -> bool {
    peer.serves_data && peer.last_block >= best_height
}

/// The configuration options for the sync manager (dcrd `Config`;
/// the chain parameter fields the manager consumes are copied out so
/// the traits stay decoupled).  dcrd's `MaxPeers` hint is not used by
/// any manager logic and has no equivalent here.
pub struct Config<C, T, M> {
    /// The chain instance to use for processing blocks and headers.
    pub chain: C,
    /// The mempool to use for processing transactions.
    pub tx_mem_pool: T,
    /// The mixing pool to use for transient mixing messages.
    pub mix_pool: M,
    /// The network's minimum known chain work (dcrd
    /// `chaincfg.Params.MinKnownChainWork`).
    pub min_known_chain_work: Option<Uint256>,
    /// The network identifier (dcrd `chaincfg.Params.Net`).
    pub net: CurrencyNet,
    /// The network's target time per block in seconds (dcrd
    /// `chaincfg.Params.TargetTimePerBlock`).
    pub target_time_per_block_secs: i64,
    /// Whether the initial mining state synchronization is disabled
    /// (dcrd `NoMiningStateSync`).
    pub no_mining_state_sync: bool,
    /// The maximum number of outbound peers the server is expected to
    /// be connected with (dcrd `MaxOutboundPeers`).
    pub max_outbound_peers: u64,
    /// The maximum number of orphan transactions the pool supports
    /// (dcrd `MaxOrphanTxs`).
    pub max_orphan_txs: usize,
    /// A size limited set tracking the most recently confirmed
    /// transactions (dcrd `RecentlyConfirmedTxns`).  Shared with the
    /// daemon exactly as dcrd shares the server's filter with the
    /// netsync config: the chain handler records confirmations while
    /// the manager consults it.
    pub recently_confirmed_txns: std::sync::Arc<std::sync::Mutex<apbf::Filter>>,
}

/// The concurrency-free core of dcrd's `SyncManager`.
pub struct SyncManager<C, T, M: SyncMixPool> {
    cfg: Config<C, T, M>,
    min_known_work: Option<Uint256>,

    rejected_txns: apbf::Filter,
    rejected_mix_msgs: apbf::Filter,

    /// Pending requests for data from all peers, keyed by hash with
    /// the id of the peer the data was requested from.
    requested_txns: RequestMap,
    requested_blocks: RequestMap,
    requested_mix_msgs: RequestMap,

    sync_peer: Option<i32>,
    warn_on_no_sync: bool,

    /// The peers available to the sync manager by id.  dcrd keys the
    /// set by pointer with random iteration order; iteration here is
    /// by ascending id (the decisions that depend on the order are
    /// documented at their sites).
    peers: BTreeMap<i32, Peer>,

    headers_synced: bool,
    is_initial_chain_sync_done: bool,

    sync_height: Arc<AtomicI64>,
    is_current: Arc<AtomicBool>,

    /// The block download window selected ([`Self::with_block_window`]).
    block_window: BlockWindow,
    /// How many times the limits of a budgeted window are halved at
    /// present ([`Self::narrow_block_window`]); always zero under dcrd's.
    window_halvings: u32,
    /// How many times the window has been narrowed since it was
    /// selected, which is what the blocks needed to widen it grow with.
    window_narrowings: usize,
    /// The sync peer whose accepted blocks are being counted toward
    /// widening a narrowed window, with the count so far
    /// ([`Self::maybe_widen_block_window`]).
    window_proving: Option<(i32, usize)>,

    next_blocks_header: Hash,
    /// Whether the list of needed blocks, as the chain last returned it
    /// to the budgeted window, ran to the best known header: it came back
    /// shorter than asked for or its last hash was that header's.  Asking
    /// again then adds nothing until the header changes or a request is
    /// forgotten.  dcrd reads the same from the last entry of its list,
    /// which an emptied list no longer has.
    next_blocks_reach_best_header: bool,
    /// The next blocks to request, in order, each with the size its
    /// header carries (zero, and unread, under dcrd's window).
    next_needed_blocks: VecDeque<(Hash, u32)>,

    /// Monotonic generation bumped whenever a header-sync stall timer
    /// reset or stop action is emitted, so a late stall-timer wakeup
    /// cannot disconnect a peer after progress, sync-peer handoff, or
    /// initial header sync completion.
    header_sync_stall_epoch: u64,

    shutdown: bool,
}

impl<C: SyncChain, T: SyncTxPool, M: SyncMixPool> SyncManager<C, T, M> {
    /// A new sync manager (dcrd `New`).
    pub fn new(mut cfg: Config<C, T, M>) -> SyncManager<C, T, M> {
        let min_known_work = cfg.min_known_chain_work;
        let sync_height = Arc::new(AtomicI64::new(cfg.chain.best_snapshot().height));
        let is_current = Arc::new(AtomicBool::new(cfg.chain.is_current()));
        SyncManager {
            cfg,
            min_known_work,
            rejected_txns: apbf::new_filter(MAX_REJECTED_TXNS, REJECTED_TXNS_FP_RATE),
            rejected_mix_msgs: apbf::new_filter(MAX_REJECTED_MIX_MSGS, REJECTED_MIX_MSGS_FP_RATE),
            requested_txns: RequestMap::default(),
            requested_blocks: RequestMap::default(),
            requested_mix_msgs: RequestMap::default(),
            sync_peer: None,
            warn_on_no_sync: true,
            peers: BTreeMap::new(),
            headers_synced: false,
            is_initial_chain_sync_done: false,
            sync_height,
            is_current,
            block_window: BlockWindow::Dcrd,
            window_halvings: 0,
            window_narrowings: 0,
            window_proving: None,
            next_blocks_header: Hash([0u8; 32]),
            next_blocks_reach_best_header: false,
            next_needed_blocks: VecDeque::new(),
            header_sync_stall_epoch: 0,
            shutdown: false,
        }
    }

    /// The manager with the given block download window in place of
    /// dcrd's, which [`Self::new`] selects.
    ///
    /// The count of a budgeted window is brought into its bounds, as
    /// [`BlockWindow::budget`] brings it, so a window built by hand
    /// cannot send a getdata that costs ban score.  The list of needed
    /// blocks is emptied so the next fetch builds it under the new
    /// window's rule, with the sizes the budgeted window reads, and the
    /// window starts at its full width.
    pub fn with_block_window(mut self, window: BlockWindow) -> SyncManager<C, T, M> {
        self.block_window = match window {
            BlockWindow::Dcrd => BlockWindow::Dcrd,
            BlockWindow::Budget {
                max_bytes,
                max_blocks,
            } => BlockWindow::Budget {
                max_bytes,
                max_blocks: clamp_window_blocks(max_blocks),
            },
        };
        self.window_halvings = 0;
        self.window_narrowings = 0;
        self.window_proving = None;
        self.next_blocks_header = Hash([0u8; 32]);
        self.next_blocks_reach_best_header = false;
        self.next_needed_blocks.clear();
        self
    }

    /// The block download window selected, at its full width.
    pub fn block_window(&self) -> BlockWindow {
        self.block_window
    }

    /// The block download window as it is applied at present: the one
    /// selected, with the limits of a budgeted window halved once for
    /// each time it was narrowed and has not been widened again
    /// ([`BlockWindow::Budget`]).
    pub fn block_window_in_force(&self) -> BlockWindow {
        self.block_window.narrowed(self.window_halvings)
    }

    /// Halve the budgeted window after the sync peer left with
    /// `num_requested` blocks requested from it, when that is more than
    /// [`MAX_IN_FLIGHT_BLOCKS`], the most dcrd's window itself asks of a
    /// sync peer.
    ///
    /// Every block requested from the peer counts, whichever path asked
    /// for it: the window, the requests of a departed peer that moved to
    /// it, the blocks it announced once the chain was current, and
    /// [`Self::request_from_peer`].  The last three are dcrd's
    /// (`internal/netsync/manager.go:876-894`, `:1752-1777`,
    /// `:2087-2121`) and can leave its sync peer with more than sixteen
    /// requested as well, so a sync peer the window asked for sixteen
    /// blocks or fewer can narrow the window by leaving.
    ///
    /// The manager is not told why a peer left.  A sync peer dropped as
    /// stalled with a window it could not deliver in time, and one that
    /// hung up on a node that was not reading its socket, both arrive
    /// here; so does a peer that left for a reason of its own, and so
    /// does each of several sync peers lost one after another with
    /// nothing delivered in between, as when the node's own link goes
    /// down.  Every one of them narrows the window, and each narrowing
    /// is undone like any other ([`Self::maybe_widen_block_window`]).
    fn narrow_block_window(&mut self, num_requested: usize, actions: &mut Vec<Action>) {
        if num_requested <= MAX_IN_FLIGHT_BLOCKS
            || !self.block_window.can_narrow(self.window_halvings)
        {
            return;
        }
        self.window_halvings += 1;
        self.window_narrowings = self.window_narrowings.saturating_add(1);
        self.window_proving = None;
        if let BlockWindow::Budget { max_blocks, .. } = self.block_window_in_force() {
            actions.push(Action::Log {
                level: LogLevel::Info,
                message: format!(
                    "Block download window narrowed to at most {max_blocks} blocks in flight: \
                     the sync peer left with {num_requested} requested"
                ),
            });
        }
    }

    /// Count a block accepted from the sync peer toward widening a
    /// narrowed budgeted window, and undo one halving once that peer has
    /// had [`WINDOW_RECOVERY_WINDOWS`] times the window's full count
    /// accepted since the window last changed, for each time the window
    /// has been narrowed so far.
    ///
    /// The count belongs to one sync peer and starts again with another:
    /// what is being shown is that the path to this peer carries the
    /// window as it is.  It grows with every narrowing because a wider
    /// window that fails costs a sync peer each time it is tried, and a
    /// path that failed it before is the likeliest to fail it again.
    fn maybe_widen_block_window(&mut self, peer_id: i32, actions: &mut Vec<Action>) {
        let BlockWindow::Budget {
            max_blocks: full_blocks,
            ..
        } = self.block_window
        else {
            return;
        };
        if self.window_halvings == 0 {
            return;
        }
        let num_accepted = match self.window_proving {
            Some((from, count)) if from == peer_id => count + 1,
            _ => 1,
        };
        let num_needed = WINDOW_RECOVERY_WINDOWS
            .saturating_mul(full_blocks)
            .saturating_mul(self.window_narrowings);
        if num_accepted < num_needed {
            self.window_proving = Some((peer_id, num_accepted));
            return;
        }
        self.window_halvings -= 1;
        self.window_proving = None;
        if let BlockWindow::Budget { max_blocks, .. } = self.block_window_in_force() {
            actions.push(Action::Log {
                level: LogLevel::Info,
                message: format!(
                    "Block download window widened to at most {max_blocks} blocks in flight \
                     after {num_needed} blocks from the sync peer"
                ),
            });
        }
    }

    /// Mark the manager shut down; every handler becomes a no-op
    /// (dcrd closes `quit` when its run context is cancelled).
    pub fn request_shutdown(&mut self) {
        self.shutdown = true;
    }

    /// The peer with the given id, when tracked.
    pub fn peer(&self, id: i32) -> Option<&Peer> {
        self.peers.get(&id)
    }

    /// How many block requests are outstanding, for the bound at
    /// [`MAX_REQUESTED_BLOCKS`].
    pub fn requested_block_count(&self) -> usize {
        self.requested_blocks.len()
    }

    /// Whether the peer is known to hold the inventory, which is what
    /// the disconnect sweep consults when re-requesting.
    pub fn peer_holds(&mut self, id: i32, inv: &InvVect) -> bool {
        self.peers
            .get_mut(&id)
            .is_some_and(|peer| peer.is_known_inventory(inv))
    }

    /// The registered peer with the given id, mutably (the
    /// known-inventory cache updates recency on lookup).
    pub fn peer_mut(&mut self, id: i32) -> Option<&mut Peer> {
        self.peers.get_mut(&id)
    }

    /// The chain instance (for daemon queries).
    pub fn chain_mut(&mut self) -> &mut C {
        &mut self.cfg.chain
    }

    /// A handle on the mempool the manager validates transactions
    /// against, for a caller that runs [`SyncManager::begin_tx`] and
    /// [`SyncManager::finish_tx`] around its own call into the pool
    /// with the manager's lock released.
    pub fn tx_mem_pool_handle(&self) -> T
    where
        T: Clone,
    {
        self.cfg.tx_mem_pool.clone()
    }

    /// A handle on the mixpool the manager accepts mixing messages
    /// into, for a caller that runs [`SyncManager::begin_mix_msg`] and
    /// [`SyncManager::finish_mix_msg`] around its own call into the
    /// pool with the manager's lock released.
    pub fn mix_pool_handle(&self) -> M
    where
        M: Clone,
    {
        self.cfg.mix_pool.clone()
    }

    /// The recently confirmed transactions filter (shared with the
    /// daemon, which records confirmations).
    pub fn recently_confirmed_txns(&self) -> std::sync::Arc<std::sync::Mutex<apbf::Filter>> {
        std::sync::Arc::clone(&self.cfg.recently_confirmed_txns)
    }

    /// The hashes and requesting peers of the in-flight requests, for
    /// inspection (sorted by hash).
    pub fn requested_snapshot(&self) -> [Vec<(Hash, i32)>; 3] {
        let sorted = |m: &RequestMap| {
            let mut v: Vec<(Hash, i32)> = m.iter().map(|(h, p)| (*h, *p)).collect();
            v.sort_unstable_by_key(|e| e.0.0);
            v
        };
        [
            sorted(&self.requested_txns),
            sorted(&self.requested_blocks),
            sorted(&self.requested_mix_msgs),
        ]
    }

    /// Whether the transaction is in the recently rejected filter
    /// (for daemon queries and parity probes).
    pub fn rejected_txns_contains(&self, hash: &Hash) -> bool {
        self.rejected_txns.contains(&hash.0)
    }

    /// Whether the mixing message is in the recently rejected filter
    /// (for daemon queries and parity probes).
    pub fn rejected_mix_msgs_contains(&self, hash: &Hash) -> bool {
        self.rejected_mix_msgs.contains(&hash.0)
    }

    /// The latest known block height being synced to (dcrd
    /// `SyncHeight`).
    pub fn sync_height(&self) -> i64 {
        self.sync_height.load(Ordering::SeqCst)
    }

    /// Shared handles to the is-current flag and the sync height, so
    /// the daemon can evaluate dcrd `SyncManager.IsCurrent` without
    /// taking the manager lock (dcrd's `isCurrent` is an `atomic.Bool`
    /// readable from any goroutine for the same reason).
    pub fn current_state_handles(&self) -> (Arc<AtomicBool>, Arc<AtomicI64>) {
        (Arc::clone(&self.is_current), Arc::clone(&self.sync_height))
    }

    /// Whether the initial header sync process is complete (dcrd
    /// `headerSyncState.InitialHeaderSyncDone`).
    pub fn initial_header_sync_done(&self) -> bool {
        self.headers_synced
    }

    /// Whether the initial chain sync process is complete.
    pub fn initial_chain_sync_done(&self) -> bool {
        self.is_initial_chain_sync_done
    }

    /// Atomically raise the sync height to the provided value (dcrd
    /// `maybeUpdateSyncHeight`).
    fn maybe_update_sync_height(&mut self, new_height: i64) {
        if new_height > self.sync_height() {
            self.sync_height.store(new_height, Ordering::SeqCst);
        }
    }

    /// Potentially update the list of the next blocks to download in
    /// the branch leading up to the best known header (dcrd
    /// `maybeUpdateNextNeededBlocks`).
    fn maybe_update_next_needed_blocks(&mut self) {
        // Update the list if the best known header changed since the
        // last time it was updated or it is not empty, is getting
        // short, and does not already end at the best known header.
        //
        // The budgeted window keeps a longer list, rebuilds it once a
        // full window can no longer be taken from what remains, an
        // emptied list included, and reads whether the list ran to the
        // best known header from what the chain returned
        // (`next_blocks_need_update`).  Both go by the window's full
        // count, whether or not it is narrowed at present.
        let (best_header, _) = self.cfg.chain.best_header();
        let ends_at_best_header = match self.block_window {
            BlockWindow::Dcrd => self
                .next_needed_blocks
                .back()
                .is_some_and(|(last, _)| *last == best_header),
            BlockWindow::Budget { .. } => self.next_blocks_reach_best_header,
        };
        let needs_update = next_blocks_need_update(
            self.block_window,
            self.next_blocks_header != best_header,
            self.next_needed_blocks.len(),
            ends_at_best_header,
        );
        if !needs_update {
            return;
        }
        match self.block_window {
            BlockWindow::Dcrd => {
                self.next_needed_blocks = self
                    .cfg
                    .chain
                    .put_next_needed_blocks(NEXT_BLOCKS_BUF_SIZE)
                    .into_iter()
                    .map(|hash| (hash, 0))
                    .collect();
            }
            BlockWindow::Budget { max_blocks, .. } => {
                // Twice the window beyond dcrd's list: up to one window
                // of what the chain returns is already requested from the
                // sync peer and dropped below, and the list is rebuilt
                // with up to one window left, so more than dcrd's 512
                // blocks are requested before the list next runs short,
                // whatever the window is set to.
                let max_results = NEXT_BLOCKS_BUF_SIZE + 2 * max_blocks;
                let hashes = self.cfg.chain.put_next_needed_blocks(max_results);
                self.next_blocks_reach_best_header =
                    hashes.len() < max_results || hashes.last() == Some(&best_header);

                // Blocks that are still requested are dropped here, so
                // every entry is one to ask for, and each entry carries
                // the size its header gives the block.  Consensus
                // requires that field to equal the serialized size (dcrd
                // `validate.go:910-914`), so a header that misstates it
                // is for a block that is rejected.  A size the chain
                // cannot supply counts as the largest, so such a block is
                // only ever requested under the floor of the window.
                let mut needed = VecDeque::with_capacity(hashes.len());
                for hash in hashes {
                    if self.requested_blocks.contains_key(&hash) {
                        continue;
                    }
                    let size = self
                        .cfg
                        .chain
                        .header_by_hash(&hash)
                        .map_or(u32::MAX, |header| header.size);
                    needed.push_back((hash, size));
                }
                self.next_needed_blocks = needed;
            }
        }
        self.next_blocks_header = best_header;
    }

    /// Create and record a request to the provided peer for the next
    /// blocks to be downloaded based on the current headers (dcrd
    /// `fetchNextBlocks`).
    fn fetch_next_blocks(&mut self, peer_id: i32, actions: &mut Vec<Action>) {
        // The budgeted window decides what to request by its own rule,
        // within its limits as they are narrowed at present; the rest of
        // this function is dcrd's.
        if let BlockWindow::Budget {
            max_bytes,
            max_blocks,
        } = self.block_window_in_force()
        {
            self.fetch_next_blocks_budgeted(peer_id, max_bytes, max_blocks, actions);
            return;
        }

        // Nothing to do if the target maximum number of blocks to
        // request from the peer at the same time are already in flight.
        let num_in_flight = self
            .requested_blocks
            .values()
            .filter(|&&from| from == peer_id)
            .count();
        if num_in_flight >= MAX_IN_FLIGHT_BLOCKS {
            return;
        }

        // Potentially update the list of the next blocks to download in
        // the branch leading up to the best known header.
        self.maybe_update_next_needed_blocks();

        // Build and send a getdata request for the needed blocks.
        let num_needed = self.next_needed_blocks.len();
        if num_needed == 0 {
            return;
        }
        let max_needed = MAX_IN_FLIGHT_BLOCKS - num_in_flight;
        let num_needed = num_needed.min(max_needed);
        let mut inv_list = Vec::with_capacity(num_needed);
        for _ in 0..num_needed {
            if inv_list.len() >= MAX_INV_PER_MSG as usize {
                break;
            }
            // The block is either going to be skipped because it has
            // already been requested or it will be requested, but in
            // either case, the block is no longer needed for future
            // iterations.
            let Some((hash, _)) = self.next_needed_blocks.pop_front() else {
                break;
            };

            // Skip blocks that have already been requested.  The needed
            // blocks might have been updated above thereby potentially
            // repopulating some blocks that are still in flight.
            if self.requested_blocks.contains_key(&hash) {
                continue;
            }

            self.requested_blocks.insert(hash, peer_id);
            inv_list.push(InvVect {
                inv_type: InvType::BLOCK,
                hash,
            });
        }
        if !inv_list.is_empty() {
            actions.push(Action::QueueMessage {
                peer: peer_id,
                message: Message::GetData(MsgGetData { inv_list }),
            });
        }
    }

    /// [`Self::fetch_next_blocks`] under [`BlockWindow::Budget`], which
    /// dcrd does not have: request the next needed blocks from the peer
    /// while the blocks requested from it stay within `max_blocks` and,
    /// past [`MAX_IN_FLIGHT_BLOCKS`] of them, their header sizes within
    /// `max_bytes`.
    ///
    /// Both totals are counted from the request map on every call, so no
    /// path that removes a request can leave a stale total behind.  A
    /// block requested outside the window (one announced once the chain
    /// is current, or one asked for through
    /// [`Self::request_from_peer`]) counts as one block of no bytes.
    fn fetch_next_blocks_budgeted(
        &mut self,
        peer_id: i32,
        max_bytes: u64,
        max_blocks: usize,
        actions: &mut Vec<Action>,
    ) {
        // Nothing to do when the most blocks the window allows are
        // already requested from the peer.
        let (num_in_flight, bytes_in_flight) = self.requested_blocks.outstanding_from(peer_id);
        if num_in_flight >= max_blocks {
            return;
        }

        // Potentially update the list of the next blocks to download in
        // the branch leading up to the best known header.
        self.maybe_update_next_needed_blocks();

        // Take blocks from the front of the list, in order, until one
        // does not fit.  Below dcrd's window the bytes are not consulted:
        // the stall deadline of a request has to cover the blocks ahead
        // of it, and up to fifteen blocks of any size are ahead of a
        // request under dcrd's rule already.
        let mut num_walked = 0;
        let mut num_requested = num_in_flight;
        let mut bytes_requested = bytes_in_flight;
        let mut batch = Vec::new();
        for &(hash, size) in &self.next_needed_blocks {
            // A block requested since the list was built is passed over
            // without being counted: it is already counted under the
            // peer it was requested from.
            if self.requested_blocks.contains_key(&hash) {
                num_walked += 1;
                continue;
            }
            if num_requested >= max_blocks {
                break;
            }
            let bytes_with_block = bytes_requested.saturating_add(u64::from(size));
            if num_requested >= MAX_IN_FLIGHT_BLOCKS && bytes_with_block > max_bytes {
                break;
            }
            batch.push((hash, size));
            num_walked += 1;
            num_requested += 1;
            bytes_requested = bytes_with_block;
        }

        // Ask now when the peer is running short of requests, as dcrd
        // does below its minimum, or when at least the batch dcrd's own
        // refill sends fits.  Anything less waits, with the list left as
        // it is, for a later block to make room: at least the minimum
        // are still requested from the peer, and every one of them that
        // is accepted comes back here.  That keeps the number of getdata
        // messages at about one for every seven blocks, as under dcrd's
        // window, instead of one for every block.
        if batch.is_empty()
            || (num_in_flight >= MIN_IN_FLIGHT_BLOCKS && batch.len() < REFILL_BATCH_BLOCKS)
        {
            return;
        }

        self.next_needed_blocks.drain(..num_walked);
        let mut inv_list = Vec::with_capacity(batch.len());
        for (hash, size) in batch {
            self.requested_blocks.insert_sized(hash, peer_id, size);
            inv_list.push(InvVect {
                inv_type: InvType::BLOCK,
                hash,
            });
        }
        actions.push(Action::QueueMessage {
            peer: peer_id,
            message: Message::GetData(MsgGetData { inv_list }),
        });
    }

    /// Request headers from the provided peer starting from the parent
    /// of the best known header for the local chain (dcrd
    /// `fetchNextHeaders`).
    fn fetch_next_headers(&mut self, peer_id: i32, actions: &mut Vec<Action>) {
        let (mut parent_hash, _) = self.cfg.chain.best_header();
        if let Some(header) = self.cfg.chain.header_by_hash(&parent_hash) {
            parent_hash = header.prev_block;
        }
        let locator = self.cfg.chain.block_locator_from_hash(&parent_hash);
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            return;
        };
        if let Some(msg) = peer.push_get_headers_msg(locator, &Hash([0u8; 32])) {
            actions.push(Action::QueueMessage {
                peer: peer_id,
                message: msg,
            });
        }
    }

    /// Update the sync peer to be the candidate with the highest known
    /// block height, and the is-current belief when there are no
    /// candidates (dcrd `updateSyncPeerState`).
    fn update_sync_peer_state(&mut self, actions: &mut Vec<Action>) {
        let (_, best_header_height) = self.cfg.chain.best_header();

        // Determine the best sync peer and number of outbound peers.
        // dcrd iterates its peer set in random map order, so a tie in
        // the last block height between candidates is broken
        // arbitrarily there; iteration here is by ascending peer id.
        let mut best_peer: Option<(i32, i64)> = None;
        let mut num_outbound: u64 = 0;
        for (id, peer) in &self.peers {
            if !peer.inbound {
                num_outbound += 1;
            }

            // Skip peers that are not sync candidates.
            if !is_sync_peer_candidate(peer, best_header_height) {
                continue;
            }

            // The best sync candidate is the most updated peer.
            match best_peer {
                Some((_, best_last)) if best_last >= peer.last_block => {}
                _ => best_peer = Some((*id, peer.last_block)),
            }
        }

        if best_peer.is_none() {
            self.is_current
                .store(self.cfg.chain.is_current(), Ordering::SeqCst);

            // A sync peer already being assigned prior to calling
            // implies it was disconnected or otherwise is no longer a
            // suitable candidate; no sync peer assigned implies there
            // were no suitable candidates at all, which is only worth a
            // warning at the max expected outbound connections.
            let had_sync_peer = self.sync_peer.is_some();
            let has_max_outbound = num_outbound >= self.cfg.max_outbound_peers;
            if self.warn_on_no_sync && (had_sync_peer || has_max_outbound) {
                actions.push(Action::Log {
                    level: LogLevel::Warn,
                    message: "No sync peer candidates available".to_string(),
                });
                self.warn_on_no_sync = false;
            }
        } else {
            // Ensure future warnings are eligible to be shown when no
            // sync peer candidates are available.
            self.warn_on_no_sync = true;
        }

        self.sync_peer = best_peer.map(|(id, _)| id);
    }

    /// Find the best header sync candidate and start or continue the
    /// initial header sync process with it (dcrd
    /// `startInitialHeaderSync`).
    fn start_initial_header_sync(&mut self, actions: &mut Vec<Action>) {
        self.update_sync_peer_state(actions);
        let Some(sync_peer) = self.sync_peer else {
            self.header_sync_stall_epoch = self.header_sync_stall_epoch.wrapping_add(1);
            actions.push(Action::StopHeaderSyncStallTimeout);
            return;
        };

        let sync_height = self.peers[&sync_peer].last_block;
        actions.push(Action::Log {
            level: LogLevel::Info,
            message: format!(
                "Syncing headers to block height {} from peer {}",
                sync_height,
                self.peers[&sync_peer].display()
            ),
        });

        // The chain is not synced whenever the current best chain
        // height is not within a couple of blocks of the height to sync
        // to.
        let best_height = self.cfg.chain.best_snapshot().height;
        if best_height + 2 < sync_height {
            self.is_current.store(false, Ordering::SeqCst);
        }

        // Request headers starting from the parent of the best known
        // header for the local chain from the sync peer.
        self.fetch_next_headers(sync_peer, actions);

        // Update the sync height to the height claimed by the new sync
        // peer, but no lower than the best known header.
        //
        // dcrd `17dd9f45` made this a store where it was a raise
        // (`internal/netsync/manager.go:679-682` at `382ff4dd`), so the
        // sync height can fall here.  A sync peer that claimed a height
        // the chain has not reached, up to `math.MaxInt32`, used to
        // leave that height behind when the stall timeout dropped it,
        // and the initial header sync then waited for a header within
        // `SYNC_HEIGHT_FETCH_OFFSET` of it.  A candidate claims at least
        // the best header height when it is selected, so the floor binds
        // only when the best header moves after that read, as a call on
        // another thread that takes only the chain's lock, such as
        // `reconsiderblock`, can make it.
        let (_, best_header_height) = self.cfg.chain.best_header();
        self.sync_height
            .store(sync_height.max(best_header_height), Ordering::SeqCst);

        // Start the header sync progress stall timeout.
        self.header_sync_stall_epoch = self.header_sync_stall_epoch.wrapping_add(1);
        actions.push(Action::ResetHeaderSyncStallTimeout);
    }

    /// Find a peer to sync the chain from and start or continue the
    /// blockchain sync process with it (dcrd `startChainSync`).
    fn start_chain_sync(&mut self, actions: &mut Vec<Action>) {
        self.update_sync_peer_state(actions);
        let Some(sync_peer) = self.sync_peer else {
            return;
        };

        // Download any blocks needed to catch the local chain up to the
        // best known header (if any).
        self.fetch_next_blocks(sync_peer, actions);
    }

    /// The initial chain sync completion transition (dcrd
    /// `onInitialChainSyncDone`).
    fn on_initial_chain_sync_done(&mut self, actions: &mut Vec<Action>) {
        // Prevent multiple invocations.
        if self.is_initial_chain_sync_done {
            return;
        }
        self.is_initial_chain_sync_done = true;

        let best = self.cfg.chain.best_snapshot();
        actions.push(Action::Log {
            level: LogLevel::Info,
            message: format!(
                "Initial chain sync complete (hash {}, height {})",
                best.hash, best.height
            ),
        });

        // Request initial state from all peers that still need it now
        // that the initial chain sync is done.
        let include_mining_state = !self.cfg.no_mining_state_sync;
        for (id, peer) in self.peers.iter_mut() {
            if let Some(msg) = peer.maybe_request_initial_state(include_mining_state) {
                actions.push(Action::QueueMessage {
                    peer: *id,
                    message: msg,
                });
            }
        }
    }

    /// Track a peer that has gone through version negotiation and is
    /// suitable for participating in syncing (dcrd `OnPeerConnected`).
    pub fn on_peer_connected(&mut self, peer: Peer) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.shutdown {
            return actions;
        }

        let peer_id = peer.id;
        self.peers.insert(peer_id, peer);

        // Attempt to find a peer to sync headers from when there isn't
        // already one and the initial headers sync process is still in
        // progress.
        if !self.headers_synced {
            if self.sync_peer.is_none() {
                self.start_initial_header_sync(&mut actions);
            }
            return actions;
        }

        // The initial headers sync process is done at this point.

        // Request headers starting from the parent of the best known
        // header for the local chain immediately when the initial
        // headers sync process is complete and the peer potentially
        // serves useful data.
        if self.peers[&peer_id].serves_data {
            self.fetch_next_headers(peer_id, &mut actions);
        }

        // Attempt to find a sync peer and start syncing the chain from
        // it when there isn't already one.
        if self.sync_peer.is_none() {
            self.start_chain_sync(&mut actions);
        }

        // Potentially request the initial state from this peer now when
        // the manager believes the chain is fully synced.  Otherwise,
        // it will be requested when the initial chain sync process is
        // complete.
        if self.is_current() {
            let include_mining_state = !self.cfg.no_mining_state_sync;
            if let Some(peer) = self.peers.get_mut(&peer_id)
                && let Some(msg) = peer.maybe_request_initial_state(include_mining_state)
            {
                actions.push(Action::QueueMessage {
                    peer: peer_id,
                    message: msg,
                });
            }
        }

        actions
    }

    /// Remove a disconnected peer as a sync candidate, re-request its
    /// in-flight data from other announcing peers, and potentially
    /// select a new sync peer (dcrd `OnPeerDisconnected`).
    pub fn on_peer_disconnected(&mut self, peer_id: i32) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.shutdown {
            return actions;
        }

        // Remove the peer from the list of candidate peers.
        self.peers.remove(&peer_id);

        // Attempt to find a new peer to sync headers from when the
        // quitting peer is the sync peer and the initial headers sync
        // process is still in progress.  Also, skip the rest of the
        // logic below before the headers are synced since no requests
        // for the data being checked are made prior to that point nor
        // can the chain sync be started.
        if !self.headers_synced {
            if self.sync_peer == Some(peer_id) {
                self.start_initial_header_sync(&mut actions);
            }
            return actions;
        }

        // The initial headers sync process is done at this point.

        // How many blocks the peer leaves with requested from it, before
        // they are moved or forgotten.  For the sync peer this is what
        // narrows the budgeted window below.
        let num_requested_from_peer = self.requested_blocks.outstanding_from(peer_id).0;

        // Re-request in-flight blocks and transactions that were not
        // received by the disconnected peer if the data was announced
        // by another peer.  Remove the data from the request maps if no
        // other peers have announced the data.
        //
        // dcrd walks each request map and its peer set in random map
        // order, so when several other peers announced the same data
        // the replacement choice is arbitrary there, as is the entry
        // order within each rebuilt getdata message; here both walks
        // are in deterministic order (the request map's entry order for
        // the requests, ascending id for the peers).
        let mut request_queues: BTreeMap<i32, Vec<InvVect>> = BTreeMap::new();
        let mut requeue = |requested: &mut RequestMap,
                           peers: &mut BTreeMap<i32, Peer>,
                           inv_type: InvType| {
            let hashes: Vec<Hash> = requested
                .iter()
                .filter(|&(_, from)| *from == peer_id)
                .map(|(h, _)| *h)
                .collect();
            // Same trade-off as `on_request_not_sent`: when a peer leaves
            // with more in-flight items than one known-inventory cache
            // holds, walk each remaining peer's cache once to find the
            // first holder in ascending peer-id order instead of probing
            // every peer for every hash.
            let walked: Option<HashMap<Hash, i32>> = (hashes.len() > MAX_KNOWN_INVENTORY as usize)
                .then(|| {
                    let pending: std::collections::HashSet<Hash> = hashes.iter().copied().collect();
                    let mut first_holders = HashMap::new();
                    for (id, pp) in peers.iter() {
                        for inv in pp.known_inventory.items() {
                            if inv.inv_type == inv_type && pending.contains(&inv.hash) {
                                first_holders.entry(inv.hash).or_insert(*id);
                            }
                        }
                    }
                    first_holders
                });
            for hash in hashes {
                let inv = InvVect { inv_type, hash };
                let holder = match walked.as_ref().map(|first| first.get(&hash).copied()) {
                    // No remaining peer's cache holds it.
                    Some(None) => None,
                    Some(Some(id))
                        if peers
                            .get_mut(&id)
                            .is_some_and(|pp| pp.is_known_inventory(&inv)) =>
                    {
                        Some(id)
                    }
                    _ => peers
                        .iter_mut()
                        .find_map(|(id, pp)| pp.is_known_inventory(&inv).then_some(*id)),
                };
                match holder {
                    Some(id) => {
                        request_queues.entry(id).or_default().push(inv);
                        requested.insert(hash, id);
                    }
                    None => {
                        // No peers found that have announced this data.
                        requested.remove(&hash);
                    }
                }
            }
        };
        requeue(&mut self.requested_txns, &mut self.peers, InvType::TX);
        let num_requested_blocks = self.requested_blocks.len();
        requeue(&mut self.requested_blocks, &mut self.peers, InvType::BLOCK);
        let forgot_block = self.requested_blocks.len() < num_requested_blocks;
        requeue(&mut self.requested_mix_msgs, &mut self.peers, InvType::MIX);

        // A forgotten block was taken from the needed-blocks list when
        // it was requested.  dcrd leaves the list as it is, so the next
        // sync peer is first asked for the blocks after the forgotten
        // ones, which the chain stores without being able to connect
        // them, and for the forgotten ones when the list is next
        // rebuilt (`internal/netsync/manager.go:876-894`, `:941-946`).
        // The budgeted window forgets up to a whole window here, so it
        // rebuilds the list on the next fetch and asks for the lowest
        // missing block first.
        if forgot_block && matches!(self.block_window, BlockWindow::Budget { .. }) {
            self.next_blocks_header = Hash([0u8; 32]);
        }
        for (pp, request_queue) in request_queues {
            let mut inv_list = Vec::new();
            for inv in request_queue {
                inv_list.push(inv);
                if inv_list.len() == MAX_INV_PER_MSG as usize {
                    actions.push(Action::QueueMessage {
                        peer: pp,
                        message: Message::GetData(MsgGetData {
                            inv_list: std::mem::take(&mut inv_list),
                        }),
                    });
                }
            }
            if !inv_list.is_empty() {
                actions.push(Action::QueueMessage {
                    peer: pp,
                    message: Message::GetData(MsgGetData { inv_list }),
                });
            }
        }

        // Attempt to find a new peer to sync the chain from when the
        // quitting peer is the sync peer.  If it left with more blocks
        // requested from it than dcrd's window asks of a sync peer, a
        // budgeted window is halved first, so the next sync peer is
        // asked for half as much.
        if self.sync_peer == Some(peer_id) {
            self.narrow_block_window(num_requested_from_peer, &mut actions);
            self.start_chain_sync(&mut actions);
        }

        actions
    }

    /// Record that a peer holds the inventory it just sent us (dcrd's
    /// `sp.AddKnownInventory` in the `OnTx`, `OnBlock` and `OnMixMsg`
    /// handlers, `server.go:1338`, `:1363`, `:1764`).
    ///
    /// The disconnect sweep re-requests a departing peer's outstanding
    /// data from whoever else is known to hold it, and it reads this
    /// cache.  Marking only on announcement made the source set a
    /// strict subset of dcrd's, so a leg the peer sent unannounced --
    /// which is every leg it sent because we asked -- could be dropped
    /// instead of re-requested.
    fn mark_peer_holds(&mut self, peer_id: i32, inv_type: InvType, hash: Hash) {
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            peer.add_known_inventory(InvVect { inv_type, hash });
        }
    }

    /// Process a transaction received from a remote peer, returning
    /// the transactions accepted to the mempool with their hashes (dcrd
    /// `OnTx`), and the actions to execute: dcrd's error line for a
    /// failure that is not a rule error.
    ///
    /// The pool is asked between [`SyncManager::begin_tx`] and
    /// [`SyncManager::finish_tx`]; a caller sharing the manager behind a
    /// lock runs the three itself so the validation holds only the
    /// pool's own lock, as dcrd's does.
    pub fn on_tx(&mut self, peer_id: i32, tx: &MsgTx) -> (Vec<(Hash, MsgTx)>, Vec<Action>) {
        let tx_hash = tx.tx_hash();
        let Some(allow_orphans) = self.begin_tx(peer_id, &tx_hash) else {
            return (Vec::new(), Vec::new());
        };
        let result = self.cfg.tx_mem_pool.process_transaction_accepted(
            tx,
            allow_orphans,
            true,
            peer_id as u64,
        );
        self.finish_tx(&tx_hash, result)
    }

    /// The part of dcrd `OnTx` that runs before the mempool is asked:
    /// the shutdown check, recording that the peer holds the
    /// transaction, and the previously-rejected filter.  Returns `None`
    /// when the transaction is to be ignored, and otherwise whether the
    /// pool may keep it as an orphan (dcrd's `allowOrphans`), for the
    /// caller to pass to the pool's `process_transaction_accepted`
    /// with the peer id as the tag before calling
    /// [`SyncManager::finish_tx`].
    ///
    /// dcrd holds no manager-wide lock across `ProcessTransaction`:
    /// the mempool validates under its own mutex, and only the
    /// request-map delete afterwards takes `requestMtx`
    /// (`internal/netsync/manager.go:995-1004`).
    pub fn begin_tx(&mut self, peer_id: i32, tx_hash: &Hash) -> Option<bool> {
        if self.shutdown {
            return None;
        }

        // There is deliberately no check to disconnect peers for
        // sending unsolicited transactions (legacy interoperability).
        self.mark_peer_holds(peer_id, InvType::TX, *tx_hash);

        // Ignore transactions that have already been rejected.  The
        // transaction was unsolicited if it was already previously
        // rejected.
        if self.rejected_txns.contains(&tx_hash.0) {
            return None;
        }

        // Process the transaction to include validation, insertion in
        // the memory pool, orphan handling, etc.
        Some(self.cfg.max_orphan_txs > 0)
    }

    /// The part of dcrd `OnTx` that runs after the mempool answered:
    /// the request-map removal and, on failure, the rejected-filter add
    /// and the error log for a failure that is not a rule error.
    pub fn finish_tx(
        &mut self,
        tx_hash: &Hash,
        result: Result<Vec<(Hash, MsgTx)>, ProcessTxFailure>,
    ) -> (Vec<(Hash, MsgTx)>, Vec<Action>) {
        let mut actions = Vec::new();

        // Remove transaction from request maps.  Either the
        // mempool/chain already knows about it and as such we
        // shouldn't have any more instances of trying to fetch it, or
        // we failed to insert and thus we'll retry next time we get an
        // inv.
        self.requested_txns.remove(tx_hash);

        match result {
            Ok(accepted_txns) => (accepted_txns, actions),
            Err(failure) => {
                // Do not request this transaction again until a new
                // block has been processed.
                self.rejected_txns.add(&tx_hash.0);

                // A rule error means the transaction was simply
                // rejected as opposed to something actually going
                // wrong (dcrd logs that at the debug level, which is
                // not ported).  Otherwise, something really did go
                // wrong, so log it as an actual error.
                if !failure.is_rule_error {
                    actions.push(Action::Log {
                        level: LogLevel::Error,
                        message: format!(
                            "Failed to process transaction {tx_hash}: {}",
                            failure.message
                        ),
                    });
                }
                (Vec::new(), actions)
            }
        }
    }

    /// Process a mixing message received from a remote peer, returning
    /// the messages accepted to the mixpool or the pool's structured
    /// acceptance error (dcrd `OnMixMsg`), which the server inspects
    /// for the missing-own-PR request and the bannable check.
    ///
    /// The pool is asked between [`SyncManager::begin_mix_msg`] and
    /// [`SyncManager::finish_mix_msg`], which a caller sharing the
    /// manager behind a lock runs itself, as with [`SyncManager::on_tx`].
    pub fn on_mix_msg(&mut self, peer_id: i32, msg: &M::Msg) -> Result<Vec<M::Msg>, M::Err> {
        let Some(mix_hash) = self.begin_mix_msg(peer_id, msg) else {
            return Ok(Vec::new());
        };
        let result = self.cfg.mix_pool.accept_message(msg, peer_id as u64);
        self.finish_mix_msg(&mix_hash, result)
    }

    /// The part of dcrd `OnMixMsg` that runs before the mixpool is
    /// asked: the shutdown check, recording that the peer holds the
    /// message, and the previously-rejected filter.  Returns the
    /// message hash when the pool is to be asked (with the peer id as
    /// the source) before calling [`SyncManager::finish_mix_msg`], and
    /// `None` when the message is to be ignored.
    ///
    /// dcrd holds no manager-wide lock across `AcceptMessage`, only
    /// `requestMtx` around the request-map delete afterwards
    /// (`internal/netsync/manager.go:1061-1069`).
    pub fn begin_mix_msg(&mut self, peer_id: i32, msg: &M::Msg) -> Option<Hash> {
        if self.shutdown {
            return None;
        }

        // Ignore mix messages that have already been rejected.  The
        // message was unsolicited if it was already previously
        // rejected.
        let mix_hash = self.cfg.mix_pool.mix_hash(msg);
        self.mark_peer_holds(peer_id, InvType::MIX, mix_hash);
        if self.rejected_mix_msgs.contains(&mix_hash.0) {
            return None;
        }
        Some(mix_hash)
    }

    /// The part of dcrd `OnMixMsg` that runs after the mixpool
    /// answered: the request-map removal and, on failure, the
    /// rejected-filter add.  The pool's result passes through.
    pub fn finish_mix_msg(
        &mut self,
        mix_hash: &Hash,
        result: Result<Vec<M::Msg>, M::Err>,
    ) -> Result<Vec<M::Msg>, M::Err> {
        // Remove message from request maps.  Either the mixpool
        // already knows about it and as such we shouldn't have any
        // more instances of trying to fetch it, or we failed to insert
        // and thus we'll retry next time we get an inv.
        self.requested_mix_msgs.remove(mix_hash);

        match result {
            Ok(accepted) => Ok(accepted),
            Err(err) => {
                // Do not request this message again until a new block
                // has been processed.
                self.rejected_mix_msgs.add(&mix_hash.0);
                Err(err)
            }
        }
    }

    /// Potentially update the manager to signal it believes the chain
    /// is considered synced (dcrd `maybeUpdateIsCurrent`).
    fn maybe_update_is_current(&mut self) {
        // Nothing to do when already considered synced.
        if self.is_current.load(Ordering::SeqCst) {
            return;
        }

        // The chain is considered synced once both the blockchain
        // believes it is current and the sync height is reached or
        // exceeded.
        let best_height = self.cfg.chain.best_snapshot().height;
        if best_height >= self.sync_height() && self.cfg.chain.is_current() {
            self.is_current.store(true, Ordering::SeqCst);
        }
    }

    /// Potentially update the block with the most cumulative proof of
    /// work announced by the peer (dcrd
    /// `maybeUpdateBestAnnouncedBlock`).
    fn maybe_update_best_announced_block(
        &mut self,
        peer_id: i32,
        hash: &Hash,
        header: &BlockHeader,
        actions: &mut Vec<Action>,
    ) {
        let Some(work_sum) = self.cfg.chain.chain_work(hash) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            return;
        };

        // Update the best block and associated values when the
        // cumulative work for the given block exceeds that of the
        // current best known block for the peer.
        let exceeds = match &peer.best_announced_work {
            None => true,
            Some(best) => work_sum > *best,
        };
        if exceeds {
            peer.best_announced_block = Some(*hash);
            peer.best_announced_work = Some(work_sum);
            peer.raise_last_block_height(header.height as i64, actions);
        }
    }

    /// Potentially resolve the most recently announced block by the
    /// peer that did not connect to any known headers at announcement
    /// time (dcrd `maybeResolveOrphanBlock`).
    fn maybe_resolve_orphan_block(&mut self, peer_id: i32, actions: &mut Vec<Action>) {
        // Nothing to do if there isn't a pending orphan block
        // announcement that has not yet been resolved or the block
        // still isn't known.
        let Some(block_hash) = self
            .peers
            .get(&peer_id)
            .and_then(|p| p.announced_orphan_block)
        else {
            return;
        };
        if !self.cfg.chain.have_header(&block_hash) {
            return;
        }

        // The block has now been resolved, so potentially make it the
        // block with the most cumulative proof of work announced by
        // the peer.
        let Some(header) = self.cfg.chain.header_by_hash(&block_hash) else {
            return;
        };
        self.maybe_update_best_announced_block(peer_id, &block_hash, &header, actions);
    }

    /// Process the provided block using the internal chain instance
    /// (dcrd unexported `processBlock`).
    fn process_block_internal(&mut self, block: &C::Block) -> Result<i64, ProcessBlockFailure> {
        // Process the block to include validation, best chain
        // selection, etc.
        let fork_len = self.cfg.chain.process_block(block)?;

        // Update the sync height when the block is higher than the
        // currently best known value and it extends the main chain.
        let on_main_chain = fork_len == 0;
        if on_main_chain {
            self.maybe_update_sync_height(block.header.height as i64);
        }

        self.maybe_update_is_current();

        Ok(fork_len)
    }

    /// Process a block received from a remote peer (dcrd `OnBlock`).
    ///
    /// The block is the allocation the message was decoded into, shared
    /// by reference count, and it is handed to the chain as it is, with
    /// whatever the chain's block type carries beside it: no step
    /// between the peer and the chain copies it.
    pub fn on_block(&mut self, peer_id: i32, block: &C::Block) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.shutdown {
            return actions;
        }

        // The remote peer is misbehaving when the block was not
        // requested.
        let block_hash = C::block_hash(block);
        self.mark_peer_holds(peer_id, InvType::BLOCK, block_hash);
        let requested = self.requested_blocks.get(&block_hash) == Some(&peer_id);
        if !requested {
            let peer_display = self
                .peers
                .get(&peer_id)
                .map_or_else(|| peer_id.to_string(), Peer::display);
            actions.push(Action::Log {
                level: LogLevel::Warn,
                message: format!(
                    "Got unrequested block {block_hash} from {peer_display} -- disconnecting"
                ),
            });
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                peer.connected = false;
            }
            actions.push(Action::Disconnect { peer: peer_id });
            return actions;
        }

        // Save the current best header prior to processing the block
        // for use below.
        let (cur_best_header_hash, _) = self.cfg.chain.best_header();

        // Process the block to include validation, best chain
        // selection, etc.  Also, remove the block from the request maps
        // once it has been processed.  This ensures chain is aware of
        // the block before it is removed from the maps in order to
        // help prevent duplicate requests.
        let result = self.process_block_internal(block);
        self.requested_blocks.remove(&block_hash);
        let fork_len = match result {
            Ok(fork_len) => fork_len,
            Err(failure) => {
                // Ideally there should never be any requests for
                // duplicate blocks, but ignore any that manage to make
                // it through.
                if failure.is_duplicate_block {
                    return actions;
                }

                // A rule error means the block was simply rejected as
                // opposed to something actually going wrong.  Orphan
                // blocks are never requested so there is no need to
                // test for that rule error separately.
                if failure.is_rule_error {
                    let peer_display = self
                        .peers
                        .get(&peer_id)
                        .map_or_else(|| peer_id.to_string(), Peer::display);
                    actions.push(Action::Log {
                        level: LogLevel::Info,
                        message: format!(
                            "Rejected block {block_hash} from {peer_display}: {}",
                            failure.message
                        ),
                    });
                } else {
                    actions.push(Action::Log {
                        level: LogLevel::Error,
                        message: format!(
                            "Failed to process block {block_hash}: {}",
                            failure.message
                        ),
                    });
                }
                if failure.is_corruption {
                    actions.push(Action::Log {
                        level: LogLevel::Error,
                        message: format!("Critical failure: {}", failure.message),
                    });
                }

                // Request headers from all peers that serve data to
                // discover any new blocks that are not already known
                // starting from the parent of the new best known
                // header for the local chain when the header that was
                // previously believed to be the best candidate is
                // rejected.  Also, reset the sync height to whatever
                // the chain reports as the new best header height
                // since it is now very likely less than the tip that
                // was just rejected.
                let is_block_for_best_header = cur_best_header_hash == block_hash;
                if is_block_for_best_header {
                    let (_, new_best_header_height) = self.cfg.chain.best_header();
                    self.sync_height
                        .store(new_best_header_height, Ordering::SeqCst);

                    self.maybe_update_is_current();

                    let peer_ids: Vec<i32> = self
                        .peers
                        .iter()
                        .filter(|(_, p)| p.serves_data)
                        .map(|(id, _)| *id)
                        .collect();
                    for id in peer_ids {
                        self.fetch_next_headers(id, &mut actions);
                    }
                }

                return actions;
            }
        };

        // Log information about the block: through the periodic
        // progress logger before the initial chain sync is done and
        // individually after (dcrd `progressLogger.LogProgress` and
        // the `New block` line).
        let header = &block.header;
        if !self.is_initial_chain_sync_done {
            let is_chain_current = self.cfg.chain.is_current();
            let force = header.height as i64 >= self.sync_height() || is_chain_current;
            let verify_progress = self.verify_progress();
            actions.push(Action::LogBlockProgress {
                num_txs: block.transactions.len() as u64,
                num_tickets: u64::from(header.fresh_stake),
                num_votes: u64::from(header.voters),
                num_revocations: u64::from(header.revocations),
                height: header.height,
                force,
                verify_progress,
            });
            if is_chain_current {
                self.on_initial_chain_sync_done(&mut actions);
            }
        } else {
            let interval = match self.cfg.chain.header_by_hash(&header.prev_block) {
                Some(prev) => {
                    let diff = header.timestamp as i64 - prev.timestamp as i64;
                    format!(", interval {}", go_interval_string(diff))
                }
                None => String::new(),
            };

            let num_txs = block.transactions.len() as u64;
            let num_tickets = u64::from(header.fresh_stake);
            let num_votes = u64::from(header.voters);
            let num_revokes = u64::from(header.revocations);
            actions.push(Action::Log {
                level: LogLevel::Info,
                message: format!(
                    "New block {} ({} {}, {} {}, {} {}, {} {}, height {}{})",
                    block_hash,
                    num_txs,
                    pick_noun(num_txs, "transaction", "transactions"),
                    num_tickets,
                    pick_noun(num_tickets, "ticket", "tickets"),
                    num_votes,
                    pick_noun(num_votes, "vote", "votes"),
                    num_revokes,
                    pick_noun(num_revokes, "revocation", "revocations"),
                    header.height,
                    interval
                ),
            });
        }

        // Perform some additional processing when the block extended
        // the main chain.
        let on_main_chain = fork_len == 0;
        if on_main_chain {
            // Prune invalidated transactions.
            let best = self.cfg.chain.best_snapshot();
            self.cfg
                .tx_mem_pool
                .prune_stake_tx(best.next_stake_diff, best.height);
            self.cfg.tx_mem_pool.prune_expired_tx(best.height);

            // Clear the rejected transactions.
            self.rejected_txns.reset();

            // Remove expired pair requests and completed mixes from
            // the mixpool.
            self.cfg.mix_pool.remove_spent_prs(&block.transactions);
            self.cfg.mix_pool.remove_spent_prs(&block.stransactions);
            self.cfg
                .mix_pool
                .expire_messages_in_background(header.height);
        }

        // Request more blocks using the headers when the request queue
        // is getting short.  The budgeted window asks after every block
        // from the sync peer and decides there whether enough fits to be
        // worth a request (`fetch_next_blocks_budgeted`); the block also
        // counts toward widening the window if it is narrowed.
        if self.sync_peer == Some(peer_id) {
            let request_more = match self.block_window {
                BlockWindow::Dcrd => self.requested_blocks.len() < MIN_IN_FLIGHT_BLOCKS,
                BlockWindow::Budget { .. } => {
                    self.maybe_widen_block_window(peer_id, &mut actions);
                    true
                }
            };
            if request_more {
                self.fetch_next_blocks(peer_id, &mut actions);
            }
        }

        actions
    }

    /// A guess of the progress of the chain verification process
    /// (dcrd `blockchain.VerifyProgress`, evaluated through the chain
    /// seam for the periodic block progress line).  dcrd defers the
    /// evaluation to print time inside its progress logger; the pure
    /// manager evaluates per emission and ships the value in the
    /// action — the printed value is the same one dcrd would compute
    /// for the printing call, at the cost of two extra chain reads on
    /// a path that already makes several per block.
    fn verify_progress(&mut self) -> f64 {
        let (_, best_header_height) = self.cfg.chain.best_header();
        if best_header_height == 0 {
            return 0.0;
        }
        let tip_height = self.cfg.chain.best_snapshot().height;
        (tip_height as f64 / best_header_height as f64).min(1.0) * 100.0
    }

    /// A guess of the header sync progress percentage based on the
    /// expected total number of headers given the target time per
    /// block (dcrd `guessHeaderSyncProgress`); only suitable for the
    /// main and test networks.
    pub fn guess_header_sync_progress(
        &self,
        header: &BlockHeader,
        cur_adjusted_time_unix: i64,
    ) -> f64 {
        // Calculate the expected total number of blocks to reach the
        // current time by considering the number there already are
        // plus the expected number of remaining ones there should be
        // in the time interval since the provided best known header
        // and the current time given the target block time.
        let target_secs_per_block = self.cfg.target_time_per_block_secs;
        let remaining = (cur_adjusted_time_unix - header.timestamp as i64) / target_secs_per_block;
        let expected_total = header.height as i64 + remaining;

        // Finally the progress guess is simply the ratio of the
        // current number of known headers to the total expected number
        // of headers.
        (header.height as f64 / expected_total as f64).min(1.0) * 100.0
    }

    /// A guess of the progress of the header sync process (dcrd
    /// `headerSyncProgress`; the adjusted time stands in for dcrd's
    /// median time source).
    pub fn header_sync_progress(&mut self, cur_adjusted_time_unix: i64) -> f64 {
        let (hash, _) = self.cfg.chain.best_header();
        let Some(header) = self.cfg.chain.header_by_hash(&hash) else {
            return 0.0;
        };

        // Use an algorithm that considers the total number of expected
        // headers based on the target time per block of the network
        // for the main and test networks; it assumes consistent
        // mining, which is not the case on all networks.
        let net = self.cfg.net;
        if net == CurrencyNet::MAIN_NET || net == CurrencyNet::TEST_NET3 {
            return self.guess_header_sync_progress(&header, cur_adjusted_time_unix);
        }

        // Fall back to using the sync height reported by the remote
        // peer otherwise.
        let sync_height = self.sync_height();
        if sync_height == 0 {
            return 0.0;
        }
        (header.height as f64 / sync_height as f64).min(1.0) * 100.0
    }

    /// The initial header sync completion transition (dcrd
    /// `onInitialHeaderSyncDone`).
    fn on_initial_header_sync_done(&mut self, hash: &Hash, height: i64, actions: &mut Vec<Action>) {
        self.header_sync_stall_epoch = self.header_sync_stall_epoch.wrapping_add(1);
        actions.push(Action::StopHeaderSyncStallTimeout);

        // Prevent multiple invocations.
        if self.headers_synced {
            return;
        }
        self.headers_synced = true;

        actions.push(Action::Log {
            level: LogLevel::Info,
            message: format!(
                "Initial headers sync complete (best header hash {hash}, height {height})"
            ),
        });
        actions.push(Action::Log {
            level: LogLevel::Info,
            message: "Performing initial chain sync...".to_string(),
        });
        actions.push(Action::ResetProgressLogTime);

        // Request headers starting from the parent of the best known
        // header for the local chain from any peers that potentially
        // serve useful data and have not yet had their best known
        // block discovered now that the initial headers sync process
        // is complete.
        let peer_ids: Vec<i32> = self.peers.keys().copied().collect();
        for id in peer_ids {
            self.maybe_resolve_orphan_block(id, actions);
            let Some(peer) = self.peers.get(&id) else {
                continue;
            };
            let needs_best_header = peer.serves_data && peer.best_announced_block.is_none();
            if !needs_best_header {
                continue;
            }
            self.fetch_next_headers(id, actions);
        }

        // Potentially update whether the chain believes it is current
        // now that the headers are synced.
        self.cfg.chain.maybe_update_is_current();
        if self.cfg.chain.is_current() {
            self.on_initial_chain_sync_done(actions);
        }
    }

    /// Speculatively build the next Stage-0 `getheaders` message for a full
    /// `MAX_BLOCK_HEADERS_PER_MSG` batch from the active sync peer before
    /// `on_headers` validates and persists the batch, overlapping network RTT
    /// with local PoW and block-index validation.
    ///
    /// Records `prev_get_hdrs_begin` on the peer so `on_headers`'s own
    /// follow-up `push_get_headers_msg` deduplicates cleanly.
    pub fn speculative_next_getheaders(
        &mut self,
        peer_id: i32,
        headers_msg: &MsgHeaders,
    ) -> Option<Message> {
        if self.shutdown || self.headers_synced || self.sync_peer != Some(peer_id) {
            return None;
        }
        let headers = &headers_msg.headers;
        if headers.len() != MAX_BLOCK_HEADERS_PER_MSG as usize {
            return None;
        }
        let first = &headers[0];
        if !self.cfg.chain.have_header(&first.prev_block) {
            return None;
        }
        let last = headers.last()?;
        let expected_last_height = first
            .height
            .wrapping_add(u32::try_from(headers.len().saturating_sub(1)).ok()?);
        if last.height != expected_last_height {
            return None;
        }
        let final_hash = last.block_hash();
        let mut locator = Vec::with_capacity(3);
        locator.push(final_hash);
        locator.push(first.prev_block);
        let (best_hash, _) = self.cfg.chain.best_header();
        if best_hash != first.prev_block {
            locator.push(best_hash);
        }
        let peer = self.peers.get_mut(&peer_id)?;
        peer.push_get_headers_msg(locator, &Hash([0u8; 32]))
    }

    /// Process a headers message received from a remote peer (dcrd
    /// `OnHeaders`).
    pub fn on_headers(&mut self, peer_id: i32, headers_msg: &MsgHeaders) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.shutdown {
            return actions;
        }
        self.retry_refused_initial_state(peer_id, &mut actions);

        // Nothing to do for an empty headers message as it means the
        // sending peer does not have any additional headers for the
        // requested block locator.
        let headers = &headers_msg.headers;
        let num_headers = headers.len();
        if num_headers == 0 {
            return actions;
        }

        // Handle the case where the first header does not connect to
        // any known headers specially.
        let first_header = &headers[0];
        let first_header_hash = first_header.block_hash();
        let first_header_connects = self.cfg.chain.have_header(&first_header.prev_block);
        let mut headers_synced = self.headers_synced;
        if !first_header_connects {
            // Attempt to detect block announcements which do not
            // connect to any known headers and request any headers
            // starting from the best header the local chain knows in
            // order to (hopefully) discover the missing headers unless
            // the initial headers sync process is still in progress.
            //
            // Meanwhile, also keep track of how many times the peer
            // has consecutively sent a headers message that looks like
            // an announcement that does not connect and disconnect it
            // once the max allowed threshold has been reached.
            if num_headers < MAX_EXPECTED_HEADER_ANNOUNCEMENTS_PER_MSG {
                let num_consecutive = {
                    let Some(peer) = self.peers.get_mut(&peer_id) else {
                        return actions;
                    };
                    peer.num_consecutive_orphan_headers += 1;
                    peer.num_consecutive_orphan_headers
                };
                if num_consecutive >= MAX_CONSECUTIVE_ORPHAN_HEADERS {
                    if let Some(peer) = self.peers.get_mut(&peer_id) {
                        peer.connected = false;
                    }
                    actions.push(Action::Disconnect { peer: peer_id });
                    return actions;
                }

                if headers_synced {
                    let (best_header_hash, _) = self.cfg.chain.best_header();
                    let locator = self.cfg.chain.block_locator_from_hash(&best_header_hash);
                    if let Some(peer) = self.peers.get_mut(&peer_id)
                        && let Some(msg) = peer.push_get_headers_msg(locator, &Hash([0u8; 32]))
                    {
                        actions.push(Action::QueueMessage {
                            peer: peer_id,
                            message: msg,
                        });
                    }
                }

                // Track the final announced header as the most recently
                // announced block by the peer that does not connect to
                // any headers known to the local chain since there is a
                // good chance it will eventually become known either
                // from this peer or others.
                let final_header = &headers[headers.len() - 1];
                let final_header_hash = final_header.block_hash();
                self.maybe_resolve_orphan_block(peer_id, &mut actions);
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.announced_orphan_block = Some(final_header_hash);

                    // Update the latest block height for the peer to
                    // avoid stale heights when looking for future
                    // potential header sync node candidacy when the
                    // initial headers sync process is still in
                    // progress.
                    if !headers_synced {
                        peer.raise_last_block_height(final_header.height as i64, &mut actions);
                    }
                }
                return actions;
            }

            // Disconnect the peer when the initial headers sync
            // process is done and this does not appear to be a block
            // announcement.
            if headers_synced {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.connected = false;
                }
                actions.push(Action::Disconnect { peer: peer_id });
                return actions;
            }

            // Ignore headers that do not connect to any known headers
            // when the initial headers sync is taking place.  It is
            // expected that headers will be announced that are not yet
            // known.
            return actions;
        }

        // Ensure all of the received headers connect the previous one
        // before attempting to perform any further processing on any
        // of them.
        let mut header_hashes = Vec::with_capacity(headers.len());
        header_hashes.push(first_header_hash);
        let tail = &headers[1..];
        let (chunks, rem) = tail.as_chunks::<8>();
        let mut base = 0usize;
        for chunk in chunks {
            for (lane, header) in chunk.iter().enumerate() {
                let prev_height = headers[base.saturating_add(lane)].height;
                if header.height != prev_height.wrapping_add(1) {
                    if let Some(peer) = self.peers.get_mut(&peer_id) {
                        peer.connected = false;
                    }
                    actions.push(Action::Disconnect { peer: peer_id });
                    return actions;
                }
            }
            let chunk_hashes = BlockHeader::block_hashes_x8(chunk);
            for (lane, header) in chunk.iter().enumerate() {
                let prev_hash = &header_hashes[base.saturating_add(lane)];
                if header.prev_block != *prev_hash {
                    if let Some(peer) = self.peers.get_mut(&peer_id) {
                        peer.connected = false;
                    }
                    actions.push(Action::Disconnect { peer: peer_id });
                    return actions;
                }
                header_hashes.push(chunk_hashes[lane]);
            }
            base = base.saturating_add(8);
        }
        for (off, header) in rem.iter().enumerate() {
            let prev_idx = base.saturating_add(off);
            let prev_hash = &header_hashes[prev_idx];
            let prev_height = headers[prev_idx].height;
            // The height is the peer's and unvalidated here: Go's
            // uint32 addition wraps, where a checked `+` would panic
            // under the manager lock in builds with overflow checks.
            if header.prev_block != *prev_hash || header.height != prev_height.wrapping_add(1) {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.connected = false;
                }
                actions.push(Action::Disconnect { peer: peer_id });
                return actions;
            }
            header_hashes.push(header.block_hash());
        }

        let is_sync_peer = self.sync_peer == Some(peer_id);

        // Save the current best known header height prior to
        // processing the headers so the code later is able to
        // determine if any new useful headers were provided.
        let (_, prev_best_header_height) = self.cfg.chain.best_header();

        // Process all of the received headers.
        let batch_res = self
            .cfg
            .chain
            .process_block_headers(headers, &header_hashes);
        let accepted_len = match &batch_res {
            Ok(()) => headers.len(),
            Err((idx, _)) => *idx,
        };
        let mut processed_invs: Vec<InvVect> = Vec::with_capacity(accepted_len);
        for &hash in &header_hashes[..accepted_len] {
            let inv_vect = InvVect {
                inv_type: InvType::BLOCK,
                hash,
            };
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                peer.add_known_inventory(inv_vect);
            }
            processed_invs.push(inv_vect);
        }
        if let Err((idx, failure)) = batch_res {
            // Update the sync height when the sync peer fails to
            // process any headers since that chain is invalid from
            // the local point of view and thus whatever the best
            // known good header is becomes the new sync height
            // unless a better one is discovered from the new sync
            // peer.
            if !headers_synced && is_sync_peer {
                let (_, new_best_header_height) = self.cfg.chain.best_header();
                self.sync_height
                    .store(new_best_header_height, Ordering::SeqCst);
            }

            // The successfully processed prefix was already added
            // to the peer's known inventory before the failure.
            if !processed_invs.is_empty() {
                actions.push(Action::MarkKnownInventory {
                    peer: peer_id,
                    invs: processed_invs,
                });
            }

            // A rule error means the header was simply rejected
            // (dcrd logs that at the debug level, which is not
            // ported); anything else really went wrong, so it is
            // logged as an actual error.  There is no need to check
            // for an orphan header here because they were already
            // verified to connect above.
            if !failure.is_rule_error {
                let peer_display = self
                    .peers
                    .get(&peer_id)
                    .map_or_else(|| peer_id.to_string(), Peer::display);
                actions.push(Action::Log {
                    level: LogLevel::Error,
                    message: format!(
                        "Failed to process block header {} from peer {peer_display}: {} \
                         -- disconnecting",
                        header_hashes[idx], failure.message
                    ),
                });
            }
            // dcrd's header path spells this line `Criticial`
            // (`manager.go:1648`), unlike the block path's.  It
            // tests only `database.ErrCorruption`; header
            // processing never reaches the UTXO backend, so the
            // combined flag is the same test here.
            if failure.is_corruption {
                actions.push(Action::Log {
                    level: LogLevel::Error,
                    message: format!("Criticial failure: {}", failure.message),
                });
            }

            if let Some(peer) = self.peers.get_mut(&peer_id) {
                peer.connected = false;
            }
            actions.push(Action::Disconnect { peer: peer_id });
            return actions;
        }
        actions.push(Action::MarkKnownInventory {
            peer: peer_id,
            invs: processed_invs,
        });

        // All of the headers were either accepted or already known
        // valid at this point.

        // Reset the header sync progress stall timeout when the
        // headers are not already synced and progress was made.
        let (new_best_header_hash, new_best_header_height) = self.cfg.chain.best_header();
        if !headers_synced && is_sync_peer && new_best_header_height > prev_best_header_height {
            self.header_sync_stall_epoch = self.header_sync_stall_epoch.wrapping_add(1);
            actions.push(Action::ResetHeaderSyncStallTimeout);
        }

        // Reset the count of consecutive headers messages that
        // contained headers which do not connect.  Note that this is
        // intentionally only done when all of the provided headers are
        // successfully processed above.
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            peer.num_consecutive_orphan_headers = 0;
        }

        // Potentially resolve a previously unknown announced block and
        // then update the block with the most cumulative proof of work
        // the peer has announced to the final announced header if
        // needed.
        let final_header = &headers[headers.len() - 1];
        let final_received_hash = header_hashes[header_hashes.len() - 1];
        self.maybe_resolve_orphan_block(peer_id, &mut actions);
        self.maybe_update_best_announced_block(
            peer_id,
            &final_received_hash,
            final_header,
            &mut actions,
        );

        // Update the sync height if the new best known header height
        // exceeds it.
        self.maybe_update_sync_height(new_best_header_height);

        // Disconnect outbound peers that have less cumulative work
        // than the minimum value already known to have been achieved
        // on the network a priori while the initial sync is still
        // underway.  This is determined by noting that a peer only
        // sends fewer than the maximum number of headers per message
        // when it has reached its best known header.
        let mut is_chain_current = self.cfg.chain.is_current();
        let received_max_headers = headers.len() == MAX_BLOCK_HEADERS_PER_MSG as usize;
        let peer_inbound = self.peers.get(&peer_id).is_some_and(|p| p.inbound);
        if !is_chain_current
            && !peer_inbound
            && !received_max_headers
            && let Some(min_known_work) = &self.min_known_work
            && let Some(work_sum) = self.cfg.chain.chain_work(&final_received_hash)
            && work_sum < *min_known_work
        {
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                peer.connected = false;
            }
            actions.push(Action::Disconnect { peer: peer_id });
            return actions;
        }

        // Request more headers when the peer announced the maximum
        // number of headers that can be sent in a single message since
        // it probably has more.
        if received_max_headers {
            let locator = self.cfg.chain.block_locator_from_hash(&final_received_hash);
            if let Some(peer) = self.peers.get_mut(&peer_id)
                && let Some(msg) = peer.push_get_headers_msg(locator, &Hash([0u8; 32]))
            {
                actions.push(Action::QueueMessage {
                    peer: peer_id,
                    message: msg,
                });
            }
        }

        // Consider the headers synced once the sync peer sends a
        // message with a final header that is within a few blocks of
        // the sync height, logging the header progress along the way
        // (dcrd `progressLogger.LogHeaderProgress` in both branches,
        // forced once the headers are synced).
        if !headers_synced && is_sync_peer {
            if final_header.height as i64 + SYNC_HEIGHT_FETCH_OFFSET > self.sync_height() {
                headers_synced = true;

                let now = self.cfg.chain.adjusted_time_unix();
                let progress = self.header_sync_progress(now);
                actions.push(Action::LogHeaderProgress {
                    count: headers.len() as u64,
                    force: headers_synced,
                    progress,
                });
                self.on_initial_header_sync_done(
                    &new_best_header_hash,
                    new_best_header_height,
                    &mut actions,
                );

                // Update the local var that tracks whether the chain
                // believes it is current since it might have been
                // updated now that the headers are synced.
                is_chain_current = self.cfg.chain.is_current();
            } else {
                let now = self.cfg.chain.adjusted_time_unix();
                let progress = self.header_sync_progress(now);
                actions.push(Action::LogHeaderProgress {
                    count: headers.len() as u64,
                    force: headers_synced,
                    progress,
                });
            }
        }

        // Immediately download blocks associated with the announced
        // headers once the chain is current.  This allows downloading
        // from whichever peer announces it first and also ensures any
        // side chain blocks are downloaded for vote consideration.
        if is_chain_current {
            let mut inv_list = Vec::with_capacity(headers.len());
            for hash in &header_hashes {
                // Skip the block when it has already been requested or
                // is otherwise already known.
                if self.requested_blocks.contains_key(hash) || self.cfg.chain.have_block(hash) {
                    continue;
                }

                // Stop requesting when the request would exceed the max
                // size of the map used to track requests.
                if self.requested_blocks.len() + 1 > MAX_REQUESTED_BLOCKS {
                    break;
                }

                self.requested_blocks.insert(*hash, peer_id);
                inv_list.push(InvVect {
                    inv_type: InvType::BLOCK,
                    hash: *hash,
                });
            }
            if !inv_list.is_empty() {
                actions.push(Action::QueueMessage {
                    peer: peer_id,
                    message: Message::GetData(MsgGetData { inv_list }),
                });
            }
        }

        // Download any blocks needed to catch the local chain up to
        // the best known header (if any) once the initial headers sync
        // is done.
        if headers_synced && let Some(sync_peer) = self.sync_peer {
            self.fetch_next_blocks(sync_peer, &mut actions);
        }

        actions
    }

    /// Remove reported items from the request maps so they can
    /// eventually be requested from elsewhere (dcrd `OnNotFound`).
    // The per-type arms mirror dcrd's switch.
    #[allow(clippy::collapsible_match)]
    pub fn on_not_found(&mut self, peer_id: i32, not_found: &MsgNotFound) {
        if self.shutdown {
            return;
        }

        for inv in &not_found.inv_list {
            // Verify the hash was actually announced by the peer
            // before deleting from the request maps.
            match inv.inv_type {
                InvType::BLOCK => {
                    if self.requested_blocks.get(&inv.hash) == Some(&peer_id) {
                        self.requested_blocks.remove(&inv.hash);

                        // The block left the needed-blocks list when it
                        // was requested, and dcrd asks for it again only
                        // when the list is next rebuilt.  The budgeted
                        // window rebuilds it on the next fetch, so the
                        // block is asked for again before the ones that
                        // build on it.
                        if matches!(self.block_window, BlockWindow::Budget { .. }) {
                            self.next_blocks_header = Hash([0u8; 32]);
                        }
                    }
                }
                InvType::TX => {
                    if self.requested_txns.get(&inv.hash) == Some(&peer_id) {
                        self.requested_txns.remove(&inv.hash);
                    }
                }
                InvType::MIX => {
                    if self.requested_mix_msgs.get(&inv.hash) == Some(&peer_id) {
                        self.requested_mix_msgs.remove(&inv.hash);
                    }
                }
                _ => {}
            }
        }
    }

    /// Undo the bookkeeping of a request the daemon could not hand to
    /// the peer because its bounded outbound queue refused it, so the
    /// data is never stranded on a peer that was not asked for it.
    ///
    /// dcrd has no counterpart: its `QueueMessage` cannot refuse, so a
    /// recorded request is always sent, and a peer that never answers
    /// is disconnected by its stall handler, whereupon
    /// `OnPeerDisconnected` re-requests the data from another announcer
    /// and, for the sync peer, starts the chain sync with the next
    /// candidate.  A request the port's queue refused (PARITY *Per-peer
    /// outbound queue*) is never written, so it arms no stall deadline;
    /// left alone it would stay attributed to the peer until the peer
    /// left, and every other announcement of the same item would be
    /// skipped because a request is already pending.
    ///
    /// The refused inventory is therefore swept the way
    /// [`Self::on_peer_disconnected`] sweeps a departing peer's
    /// requests: each item still attributed to the peer is re-requested
    /// from another peer known to hold it, or forgotten when there is
    /// none, and a forgotten block makes the next fetch rebuild the list
    /// of needed blocks so the block is requested again.  Peers in
    /// `exclude` are never chosen; the daemon passes every peer that
    /// refused during the same dispatch, which bounds the retries.  A
    /// sync peer that gave back a block request, re-requested elsewhere
    /// or forgotten, and has no blocks left in flight hands the chain
    /// sync to the best candidate that has not refused, as
    /// `startChainSync` would pick with the refusing peers gone, without
    /// disconnecting it.
    /// A refused getheaders clears the peer's duplicate-request filter,
    /// so the identical request is not suppressed the next time it is
    /// made, and a refused initial state request is made again with the
    /// peer's next inventory or headers message.
    pub fn on_request_not_sent(
        &mut self,
        peer_id: i32,
        message: &Message,
        exclude: &BTreeSet<i32>,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.shutdown {
            return actions;
        }

        let inv_list = match message {
            Message::GetData(get_data) => &get_data.inv_list,
            Message::GetHeaders(_) => {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.prev_get_hdrs_begin = None;
                    peer.prev_get_hdrs_stop = None;
                }
                return actions;
            }
            // The flag that makes the request once per peer was set when
            // it was queued, but the request was never sent.
            Message::GetInitState(_) | Message::GetMiningState => {
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.request_initial_state_done = false;
                    peer.request_initial_state_refused = true;
                }
                return actions;
            }
            _ => return actions,
        };

        // The first other peer known to hold each item, in ascending id
        // order as the disconnect sweep walks them.  Probing every peer's
        // known inventory for every item costs items x peers lookups
        // under the manager lock, and a transaction getdata carries up to
        // 50,000 items nobody else may hold.  Past the size of one known
        // inventory cache, walking each candidate's cache once is cheaper
        // and finds the same first holders; the chosen holder is still
        // probed, which marks the item recently used there as the probe
        // does, and should the entry have expired in between the item
        // falls back to the probe.
        let walked: Option<HashMap<InvVect, i32>> = (inv_list.len() > MAX_KNOWN_INVENTORY as usize)
            .then(|| {
                let refused: std::collections::HashSet<&InvVect> = inv_list.iter().collect();
                let mut first_holders = HashMap::new();
                for (id, pp) in &self.peers {
                    if *id == peer_id || exclude.contains(id) {
                        continue;
                    }
                    for inv in pp.known_inventory.items() {
                        if refused.contains(&inv) {
                            first_holders.entry(inv).or_insert(*id);
                        }
                    }
                }
                first_holders
            });

        let mut request_queues: BTreeMap<i32, Vec<InvVect>> = BTreeMap::new();
        let mut gave_back_block = false;
        let mut forgot_block = false;
        for inv in inv_list {
            let requested = match inv.inv_type {
                InvType::BLOCK => &mut self.requested_blocks,
                InvType::TX => &mut self.requested_txns,
                InvType::MIX => &mut self.requested_mix_msgs,
                _ => continue,
            };

            // Only a request still attributed to the peer is its to give
            // back; one reassigned since belongs to another peer.
            if requested.get(&inv.hash) != Some(&peer_id) {
                continue;
            }
            gave_back_block |= inv.inv_type == InvType::BLOCK;

            let holder = match walked.as_ref().map(|first| first.get(inv).copied()) {
                // No candidate's cache holds it.
                Some(None) => None,
                Some(Some(id))
                    if self
                        .peers
                        .get_mut(&id)
                        .is_some_and(|pp| pp.is_known_inventory(inv)) =>
                {
                    Some(id)
                }
                _ => self.peers.iter_mut().find_map(|(id, pp)| {
                    (*id != peer_id && !exclude.contains(id) && pp.is_known_inventory(inv))
                        .then_some(*id)
                }),
            };
            match holder {
                Some(id) => {
                    requested.insert(inv.hash, id);
                    request_queues.entry(id).or_default().push(*inv);
                }
                None => {
                    requested.remove(&inv.hash);
                    forgot_block |= inv.inv_type == InvType::BLOCK;
                }
            }
        }

        // The forgotten block was popped from the needed-blocks list
        // when it was requested, so force the list to be rebuilt from
        // the chain on the next fetch, which puts it back in order.
        if forgot_block {
            self.next_blocks_header = Hash([0u8; 32]);
        }

        for (pp, request_queue) in request_queues {
            for chunk in request_queue.chunks(MAX_INV_PER_MSG as usize) {
                actions.push(Action::QueueMessage {
                    peer: pp,
                    message: Message::GetData(MsgGetData {
                        inv_list: chunk.to_vec(),
                    }),
                });
            }
        }

        // A sync peer with no blocks left in flight has stalled the
        // chain sync: until the chain is current, blocks are fetched from
        // the sync peer alone, and only a block it delivers asks for
        // more, so a block re-requested from another holder does not
        // either.  dcrd's stall handler disconnects a sync peer that
        // never delivers, and `OnPeerDisconnected` then runs
        // `startChainSync` whether its blocks were re-requested or
        // forgotten, which picks the next candidate and fetches from it.
        // The refusing peer stays connected here, so the chain sync moves
        // to the best candidate among the peers that have not refused;
        // with none, the sync peer is kept and the next fetch asks it
        // again.
        if gave_back_block
            && self.headers_synced
            && self.sync_peer == Some(peer_id)
            && !self.requested_blocks.values().any(|&from| from == peer_id)
            && let Some(next) = self.next_sync_candidate(peer_id, exclude)
        {
            self.sync_peer = Some(next);
            self.fetch_next_blocks(next, &mut actions);
        }
        actions
    }

    /// The sync peer candidate with the highest known block height other
    /// than the given peer and the excluded ones, chosen as dcrd's
    /// `updateSyncPeerState` chooses among the peers that remain.
    fn next_sync_candidate(&mut self, peer_id: i32, exclude: &BTreeSet<i32>) -> Option<i32> {
        let (_, best_header_height) = self.cfg.chain.best_header();
        let mut best_peer: Option<(i32, i64)> = None;
        for (id, peer) in &self.peers {
            if *id == peer_id
                || exclude.contains(id)
                || !is_sync_peer_candidate(peer, best_header_height)
            {
                continue;
            }
            // The best sync candidate is the most updated peer.
            match best_peer {
                Some((_, best_last)) if best_last >= peer.last_block => {}
                _ => best_peer = Some((*id, peer.last_block)),
            }
        }
        best_peer.map(|(id, _)| id)
    }

    /// Make again an initial state request the peer's outbound queue
    /// refused ([`Self::on_request_not_sent`]).  dcrd's `QueueMessage`
    /// cannot refuse, so its once-per-peer request is always sent; the
    /// port sends it once the peer is heard from again, when its queue
    /// has had the chance to drain.
    fn retry_refused_initial_state(&mut self, peer_id: i32, actions: &mut Vec<Action>) {
        let include_mining_state = !self.cfg.no_mining_state_sync;
        if let Some(peer) = self.peers.get_mut(&peer_id)
            && std::mem::take(&mut peer.request_initial_state_refused)
            && let Some(msg) = peer.maybe_request_initial_state(include_mining_state)
        {
            actions.push(Action::QueueMessage {
                peer: peer_id,
                message: msg,
            });
        }
    }

    /// Whether the transaction needs to be downloaded (dcrd `needTx`).
    fn need_tx(&mut self, hash: &Hash) -> bool {
        // No need for transactions that have already been rejected.
        if self.rejected_txns.contains(&hash.0) {
            return false;
        }

        // No need for transactions that are already available in the
        // transaction memory pool (main pool or orphan).
        if self.cfg.tx_mem_pool.have_transaction(hash) {
            return false;
        }

        // No need for transactions that were recently confirmed.
        if self
            .cfg
            .recently_confirmed_txns
            .lock()
            .expect("recently confirmed filter poisoned")
            .contains(&hash.0)
        {
            return false;
        }

        true
    }

    /// Whether the mixing message needs to be downloaded (dcrd
    /// `needMixMsg`).
    fn need_mix_msg(&mut self, hash: &Hash) -> bool {
        if self.rejected_mix_msgs.contains(&hash.0) {
            return false;
        }

        // No need for mix messages that are already available in the
        // mixing pool or were recently removed.
        if self.cfg.mix_pool.recent_message(hash) {
            return false;
        }

        true
    }

    /// Learn about the inventory advertised by the remote peer and
    /// decide what associated data to request from it (dcrd `OnInv`).
    pub fn on_inv(&mut self, peer_id: i32, inv: &MsgInv) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.shutdown {
            return actions;
        }
        self.retry_refused_initial_state(peer_id, &mut actions);

        let is_current = self.is_current();

        // Update state information regarding per-peer known inventory
        // and determine what inventory to request based on factors
        // such as the current sync state and whether or not the data
        // is already available.  Also, keep track of the final
        // announced block (when there is one) so the peer can be
        // updated with that information accordingly.
        let mut last_block: Option<InvVect> = None;
        let mut tx_candidates: Vec<(usize, Hash)> = Vec::new();
        let mut mix_candidates: Vec<(usize, Hash)> = Vec::new();
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            for iv in &inv.inv_list {
                if matches!(iv.inv_type, InvType::BLOCK | InvType::TX | InvType::MIX) {
                    peer.add_known_inventory(*iv);
                }
            }
        }
        for (idx, iv) in inv.inv_list.iter().enumerate() {
            match iv.inv_type {
                InvType::BLOCK => {
                    // All block announcements are made via headers, so
                    // there is no need to request anything here; the
                    // known inventory state was updated above.
                    last_block = Some(*iv);
                }
                InvType::TX
                    if is_current
                        && !self.rejected_txns.contains(&iv.hash.0)
                        && !self.requested_txns.contains_key(&iv.hash) =>
                {
                    tx_candidates.push((idx, iv.hash));
                }
                InvType::MIX
                    if is_current
                        && !self.rejected_mix_msgs.contains(&iv.hash.0)
                        && !self.requested_mix_msgs.contains_key(&iv.hash) =>
                {
                    mix_candidates.push((idx, iv.hash));
                }
                _ => {}
            }
        }

        let mut needed = vec![false; inv.inv_list.len()];
        if !tx_candidates.is_empty() {
            let hashes: Vec<Hash> = tx_candidates.iter().map(|(_, h)| *h).collect();
            let in_pool = self.cfg.tx_mem_pool.have_transactions(&hashes);
            let recent = self
                .cfg
                .recently_confirmed_txns
                .lock()
                .expect("recently confirmed filter poisoned");
            for ((idx, hash), has) in tx_candidates.iter().zip(in_pool) {
                if !has && !recent.contains(&hash.0) {
                    needed[*idx] = true;
                }
            }
        }
        if !mix_candidates.is_empty() {
            let hashes: Vec<Hash> = mix_candidates.iter().map(|(_, h)| *h).collect();
            let in_mix = self.cfg.mix_pool.recent_messages(&hashes);
            for ((idx, _), has) in mix_candidates.iter().zip(in_mix) {
                if !has {
                    needed[*idx] = true;
                }
            }
        }

        let mut request_queue: Vec<InvVect> = Vec::new();
        for (iv, want) in inv.inv_list.iter().zip(needed) {
            if !want {
                continue;
            }
            match iv.inv_type {
                InvType::TX if !self.requested_txns.contains_key(&iv.hash) => {
                    limit_add(
                        &mut self.requested_txns,
                        iv.hash,
                        peer_id,
                        MAX_REQUESTED_TXNS,
                    );
                    request_queue.push(*iv);
                }
                InvType::MIX if !self.requested_mix_msgs.contains_key(&iv.hash) => {
                    limit_add(
                        &mut self.requested_mix_msgs,
                        iv.hash,
                        peer_id,
                        MAX_REQUESTED_MIX_MSGS,
                    );
                    request_queue.push(*iv);
                }
                _ => {}
            }
        }

        if let Some(last_block) = last_block {
            // Determine if the final announced block is already known
            // to the local chain and then either track it as the most
            // recently announced block by the peer that does not
            // connect to any headers known to the local chain or
            // potentially make it the block with the most cumulative
            // proof of work announced by the peer when it is already
            // known.
            if !self.cfg.chain.have_header(&last_block.hash) {
                self.maybe_resolve_orphan_block(peer_id, &mut actions);
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.announced_orphan_block = Some(last_block.hash);
                }
            } else if let Some(header) = self.cfg.chain.header_by_hash(&last_block.hash) {
                self.maybe_resolve_orphan_block(peer_id, &mut actions);
                self.maybe_update_best_announced_block(
                    peer_id,
                    &last_block.hash,
                    &header,
                    &mut actions,
                );
            }
        }

        // Request as much as possible at once.
        let mut inv_list = Vec::new();
        for iv in request_queue {
            inv_list.push(iv);
            if inv_list.len() == MAX_INV_PER_MSG as usize {
                // Send full getdata message and reset.
                actions.push(Action::QueueMessage {
                    peer: peer_id,
                    message: Message::GetData(MsgGetData {
                        inv_list: std::mem::take(&mut inv_list),
                    }),
                });
            }
        }
        if !inv_list.is_empty() {
            actions.push(Action::QueueMessage {
                peer: peer_id,
                message: Message::GetData(MsgGetData { inv_list }),
            });
        }

        actions
    }

    /// Current monotonic header-sync stall timer generation, incremented
    /// whenever the manager emits [`Action::ResetHeaderSyncStallTimeout`]
    /// or [`Action::StopHeaderSyncStallTimeout`].
    pub fn header_sync_stall_epoch(&self) -> u64 {
        self.header_sync_stall_epoch
    }

    /// The header sync stall timeout firing: disconnect the sync peer
    /// to ensure clean recovery from stalls (the body of dcrd's
    /// `stallHandler` timer case; the daemon invokes this when the
    /// timer armed by [`Action::ResetHeaderSyncStallTimeout`] fires).
    pub fn on_header_sync_stall_timeout(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.shutdown || self.headers_synced {
            return actions;
        }
        if let Some(sync_peer) = self.sync_peer {
            if let Some(peer) = self.peers.get_mut(&sync_peer) {
                peer.connected = false;
            }
            actions.push(Action::Disconnect { peer: sync_peer });
        }
        actions
    }

    /// The id of the current sync peer, or 0 if there is none (dcrd
    /// `SyncPeerID`).
    pub fn sync_peer_id(&self) -> i32 {
        if self.shutdown {
            return 0;
        }
        self.sync_peer.unwrap_or(0)
    }

    /// Request any combination of blocks, votes, and treasury spends
    /// from the given peer, tracking the requests so the peer is not
    /// banned for sending unrequested data when it responds (dcrd
    /// `RequestFromPeer`).
    pub fn request_from_peer(
        &mut self,
        peer_id: i32,
        blocks: &[Hash],
        vote_hashes: &[Hash],
        tspend_hashes: &[Hash],
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.shutdown {
            return actions;
        }

        // Request as many needed blocks as possible at once.
        let mut inv_list = Vec::new();
        for block_hash in blocks {
            // The pending-request map is bounded (dcrd `manager.go:2108`).
            // The on-headers path already honours this; this one did not,
            // so a peer could grow the map past the cap that exists to
            // bound it.
            if self.requested_blocks.len() + 1 > MAX_REQUESTED_BLOCKS {
                break;
            }

            // Skip the block when it has already been requested or is
            // already known.
            if self.requested_blocks.contains_key(block_hash)
                || self.cfg.chain.have_block(block_hash)
            {
                continue;
            }

            inv_list.push(InvVect {
                inv_type: InvType::BLOCK,
                hash: *block_hash,
            });
            self.requested_blocks.insert(*block_hash, peer_id);
            if inv_list.len() == MAX_INV_PER_MSG as usize {
                // Send full getdata message and reset.
                actions.push(Action::QueueMessage {
                    peer: peer_id,
                    message: Message::GetData(MsgGetData {
                        inv_list: std::mem::take(&mut inv_list),
                    }),
                });
            }
        }

        // Request as many needed votes and treasury spend transactions
        // as possible at once.
        for hashes in [vote_hashes, tspend_hashes] {
            for tx_hash in hashes {
                // Bounded the same way (dcrd `manager.go:2137`).
                if self.requested_txns.len() + 1 > MAX_REQUESTED_TXNS {
                    break;
                }

                // Skip the transaction when it has already been
                // requested or is otherwise not needed.
                if self.requested_txns.contains_key(tx_hash) || !self.need_tx(tx_hash) {
                    continue;
                }

                inv_list.push(InvVect {
                    inv_type: InvType::TX,
                    hash: *tx_hash,
                });
                self.requested_txns.insert(*tx_hash, peer_id);
                if inv_list.len() == MAX_INV_PER_MSG as usize {
                    // Send full getdata message and reset.
                    actions.push(Action::QueueMessage {
                        peer: peer_id,
                        message: Message::GetData(MsgGetData {
                            inv_list: std::mem::take(&mut inv_list),
                        }),
                    });
                }
            }
        }

        if !inv_list.is_empty() {
            actions.push(Action::QueueMessage {
                peer: peer_id,
                message: Message::GetData(MsgGetData { inv_list }),
            });
        }

        actions
    }

    /// Request the specified mix message from the given peer, tracking
    /// the request so the peer is not banned for sending unrequested
    /// data when it responds (dcrd `RequestMixMsgFromPeer`).
    pub fn request_mix_msg_from_peer(&mut self, peer_id: i32, mix_hash: &Hash) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.shutdown {
            return actions;
        }

        // Enforce the same pending-request cap as `on_inv` and
        // `request_from_peer`.
        if self.requested_mix_msgs.len() >= MAX_REQUESTED_MIX_MSGS {
            return actions;
        }

        // Skip mix messages that have already been requested or are
        // otherwise not needed.
        if self.requested_mix_msgs.contains_key(mix_hash) || !self.need_mix_msg(mix_hash) {
            return actions;
        }

        let inv_list = vec![InvVect {
            inv_type: InvType::MIX,
            hash: *mix_hash,
        }];
        self.requested_mix_msgs.insert(*mix_hash, peer_id);
        actions.push(Action::QueueMessage {
            peer: peer_id,
            message: Message::GetData(MsgGetData { inv_list }),
        });
        actions
    }

    /// Process a block from a local source such as the RPC server or
    /// the CPU miner through the same code paths as blocks received
    /// from the network (dcrd `ProcessBlock`).
    ///
    /// The caller keeps its block, so the chain is handed a copy of it:
    /// the one copy a local block costs, which the chain made itself
    /// before it took blocks by reference count.
    pub fn process_block(&mut self, block: &MsgBlock) -> Result<(), ProcessBlockFailure> {
        if self.shutdown {
            return Ok(());
        }

        let fork_len = self.process_block_internal(&C::Block::from(Arc::new(block.clone())))?;

        let on_main_chain = fork_len == 0;
        if on_main_chain {
            // Prune invalidated transactions.
            let best = self.cfg.chain.best_snapshot();
            self.cfg
                .tx_mem_pool
                .prune_stake_tx(best.next_stake_diff, best.height);
            self.cfg.tx_mem_pool.prune_expired_tx(best.height);
        }

        Ok(())
    }

    /// Whether the manager believes it is synced with the connected
    /// peers (dcrd `IsCurrent`).
    pub fn is_current(&mut self) -> bool {
        self.maybe_update_is_current();
        self.is_current.load(Ordering::SeqCst)
    }
}

/// A request map (dcrd's `map[chainhash.Hash]*Peer` request maps,
/// holding peer ids) that can also name a uniformly random entry in
/// constant time, which [`limit_add`]'s random eviction needs.
///
/// The entries live densely in a vector indexed by hash, so a removal
/// swaps the last entry into the hole.  Iteration follows the vector,
/// an order no caller depends on (dcrd's is random).
///
/// Each entry also carries the size of the requested item in bytes, for
/// the budgeted block download window ([`BlockWindow::Budget`]): the
/// size its header gives a block the window requested, and zero for
/// everything else.
#[derive(Default)]
struct RequestMap {
    index: HashMap<Hash, usize>,
    entries: Vec<(Hash, i32, u32)>,
    /// The number of eviction victims drawn so far, the counter each
    /// draw hashes.
    draws: u64,
}

impl RequestMap {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn get(&self, hash: &Hash) -> Option<&i32> {
        let idx = *self.index.get(hash)?;
        self.entries.get(idx).map(|(_, peer, _)| peer)
    }

    fn contains_key(&self, hash: &Hash) -> bool {
        self.index.contains_key(hash)
    }

    /// Map the hash to the peer, replacing (in place) any existing
    /// mapping and returning the peer it held.  A new entry has no size;
    /// a replaced one keeps its size, which belongs to the item and not
    /// to the peer asked for it.
    fn insert(&mut self, hash: Hash, peer: i32) -> Option<i32> {
        if let Some(&idx) = self.index.get(&hash) {
            return self
                .entries
                .get_mut(idx)
                .map(|entry| std::mem::replace(&mut entry.1, peer));
        }
        self.index.insert(hash, self.entries.len());
        self.entries.push((hash, peer, 0));
        None
    }

    /// [`Self::insert`] for an item of a known size in bytes, which
    /// replaces the size of an existing mapping as well.
    fn insert_sized(&mut self, hash: Hash, peer: i32, size: u32) -> Option<i32> {
        let previous = self.insert(hash, peer);
        if let Some(entry) = self
            .index
            .get(&hash)
            .and_then(|&idx| self.entries.get_mut(idx))
        {
            entry.2 = size;
        }
        previous
    }

    /// How many items are requested from the peer and the sum of their
    /// sizes in bytes, in one pass over the entries.
    fn outstanding_from(&self, peer: i32) -> (usize, u64) {
        self.entries
            .iter()
            .filter(|(_, from, _)| *from == peer)
            .fold((0, 0), |(count, bytes), (_, _, size)| {
                (count + 1, bytes + u64::from(*size))
            })
    }

    /// Remove the hash, returning the peer it mapped to.
    fn remove(&mut self, hash: &Hash) -> Option<i32> {
        let idx = self.index.remove(hash)?;
        let (_, peer, _) = self.entries.swap_remove(idx);
        if let Some((moved, _, _)) = self.entries.get(idx) {
            self.index.insert(*moved, idx);
        }
        Some(peer)
    }

    fn iter(&self) -> impl Iterator<Item = (&Hash, &i32)> {
        self.entries.iter().map(|(hash, peer, _)| (hash, peer))
    }

    fn values(&self) -> impl Iterator<Item = &i32> {
        self.entries.iter().map(|(_, peer, _)| peer)
    }

    /// A uniformly random entry's hash, `None` when empty.
    ///
    /// The draw is the index's own SipHash, keyed per instance from
    /// the OS by its `RandomState`, over a counter: a keyed function an
    /// attacker can neither compute nor steer, as dcrd's comment on
    /// `limitAdd` requires, and independent of where the entries sit.
    fn random_key(&mut self) -> Option<Hash> {
        use std::hash::BuildHasher;

        if self.entries.is_empty() {
            return None;
        }
        self.draws = self.draws.wrapping_add(1);
        let draw = self.index.hasher().hash_one(self.draws);
        // The modulo bias over a 64-bit draw is negligible at these
        // sizes (at most `MAX_INV_PER_MSG` entries).
        let idx = (draw % self.entries.len() as u64) as usize;
        self.entries.get(idx).map(|(hash, _, _)| *hash)
    }
}

/// Add to a request map bounded by a maximum limit, evicting a random
/// entry when adding the new value would overflow it (dcrd
/// `limitAdd`, which evicts a random entry via Go's map iteration
/// order).
///
/// The victim is drawn uniformly ([`RequestMap::random_key`]).  Taking
/// the first key of a `HashMap` instead, as the port once did, is not
/// random in the sense that matters: hashbrown iterates from its lowest
/// occupied bucket, so once the map has churned at capacity the
/// survivors pack into the high buckets and nearly every new entry
/// lands below them and is the next victim.  A peer holding the map
/// full with announcements it never serves would then make the node
/// forget each honest request as soon as the next one was recorded,
/// and request the same data again from every announcer.  Under dcrd's
/// random eviction an entry survives about `limit` adds.
fn limit_add(m: &mut RequestMap, hash: Hash, peer: i32, limit: usize) {
    // Replace existing entries.
    if m.contains_key(&hash) {
        m.insert(hash, peer);
        return;
    }
    if m.len() + 1 > limit
        && let Some(victim) = m.random_key()
    {
        m.remove(&victim);
    }
    m.insert(hash, peer);
}

#[cfg(test)]
mod tests {
    use super::{
        BUDGET_WINDOW_BLOCKS, BlockWindow, Hash, MAX_BUDGET_WINDOW_BLOCKS, MAX_BUDGET_WINDOW_BYTES,
        MAX_IN_FLIGHT_BLOCKS, MIN_IN_FLIGHT_BLOCKS, REFILL_BATCH_BLOCKS, RequestMap,
        WINDOW_RECOVERY_WINDOWS, go_interval_string, limit_add, next_blocks_need_update,
    };

    /// A distinct hash per counter value.
    fn key(n: u64) -> Hash {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&n.to_le_bytes());
        bytes[8..16].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
        Hash(bytes)
    }

    /// A bounded request map that has churned at capacity still evicts
    /// at random (dcrd `limitAdd`), so a new entry survives about
    /// `limit` further adds.  Evicting the first key of a `HashMap`
    /// instead evicted every one of these markers with the very next
    /// add: hashbrown iterates from its lowest occupied bucket, and
    /// churn packs the survivors above where new entries land.
    #[test]
    fn limit_add_evicts_at_random_after_churn() {
        const LIMIT: usize = 1000;
        let mut m = RequestMap::default();
        let mut n = 0u64;
        for _ in 0..LIMIT * 3 {
            limit_add(&mut m, key(n), 1, LIMIT);
            n += 1;
        }
        assert_eq!(m.len(), LIMIT);

        let trials = 200;
        let mut evicted_next = 0;
        for _ in 0..trials {
            let marker = key(n);
            n += 1;
            limit_add(&mut m, marker, 2, LIMIT);
            limit_add(&mut m, key(n), 1, LIMIT);
            n += 1;
            if !m.contains_key(&marker) {
                evicted_next += 1;
            }
        }
        // Uniform eviction expects 200 / 1000 = 0.2 of them.
        assert!(
            evicted_next < 20,
            "{evicted_next} of {trials} new entries were evicted by the next add"
        );
        assert_eq!(m.len(), LIMIT);
    }

    /// The request map keeps its index consistent across replacement,
    /// removal from any position, and random eviction.
    #[test]
    fn request_map_index_stays_consistent() {
        let mut m = RequestMap::default();
        for i in 0..10 {
            assert_eq!(m.insert(key(i), i as i32), None);
        }
        assert_eq!(m.insert(key(3), 33), Some(3), "replaced in place");
        assert_eq!(m.len(), 10);
        assert_eq!(m.remove(&key(0)), Some(0), "the last entry fills the hole");
        assert_eq!(m.remove(&key(9)), Some(9));
        assert_eq!(m.remove(&key(0)), None);
        for _ in 0..3 {
            let victim = m.random_key().expect("non-empty");
            assert!(m.remove(&victim).is_some());
        }
        assert_eq!(m.len(), 5);
        for (hash, peer) in m.iter() {
            assert_eq!(m.get(hash), Some(peer));
        }
        assert_eq!(m.values().count(), 5);
    }

    /// The size of a request stays with its hash: through the peer being
    /// replaced, as the disconnect and refusal sweeps replace it, and
    /// through a removal moving the last entry into the hole.  The
    /// budgeted window counts what is requested from one peer only.
    #[test]
    fn request_map_sizes_follow_their_entries() {
        let mut m = RequestMap::default();
        assert_eq!(m.insert_sized(key(1), 7, 100), None);
        assert_eq!(m.insert_sized(key(2), 7, 20), None);
        assert_eq!(m.insert_sized(key(3), 8, 3_000), None);
        assert_eq!(m.insert(key(4), 7), None, "no size of its own");
        assert_eq!(m.insert_sized(key(5), 7, 5), None);
        assert_eq!(m.outstanding_from(7), (4, 125));
        assert_eq!(m.outstanding_from(8), (1, 3_000));
        assert_eq!(m.outstanding_from(9), (0, 0));

        // Moving a request to another peer moves its size with it.
        assert_eq!(m.insert(key(1), 8), Some(7));
        assert_eq!(m.outstanding_from(7), (3, 25));
        assert_eq!(m.outstanding_from(8), (2, 3_100));

        // Removing the first entry swaps the last one into its place;
        // every remaining size is still its own hash's.
        assert_eq!(m.remove(&key(1)), Some(8));
        assert_eq!(m.outstanding_from(8), (1, 3_000));
        assert_eq!(m.outstanding_from(7), (3, 25));
        assert_eq!(m.remove(&key(5)), Some(7));
        assert_eq!(m.outstanding_from(7), (2, 20));
        assert_eq!(m.remove(&key(2)), Some(7));
        assert_eq!(m.outstanding_from(7), (1, 0));

        // A sized insert over an existing entry replaces peer and size.
        assert_eq!(m.insert_sized(key(3), 7, 40), Some(8));
        assert_eq!(m.outstanding_from(7), (2, 40));
        assert_eq!(m.outstanding_from(8), (0, 0));
        assert_eq!(m.len(), 2);
    }

    /// The byte budget is half of dcrd's sixteen blocks at the network's
    /// maximum size and never more than eight main network blocks, and
    /// the count stays between dcrd's window and the largest getdata
    /// that costs no ban score.
    #[test]
    fn budget_is_half_of_sixteen_maximum_blocks_and_the_count_is_clamped() {
        assert_eq!(MAX_BUDGET_WINDOW_BLOCKS, 505);
        assert_eq!(MAX_BUDGET_WINDOW_BYTES, 64 * 393_216);
        assert_eq!(REFILL_BATCH_BLOCKS, 7);
        assert_eq!(
            BlockWindow::budget(393_216, BUDGET_WINDOW_BLOCKS),
            BlockWindow::Budget {
                max_bytes: 25_165_824,
                max_blocks: 256,
            }
        );
        // A network of smaller blocks gets 64 of its own.
        assert_eq!(
            BlockWindow::budget(100_000, 256),
            BlockWindow::Budget {
                max_bytes: 6_400_000,
                max_blocks: 256,
            }
        );
        // A network of larger blocks gets no more than the main network.
        for max_block_size in [393_217, 1_000_000, 1_310_720, usize::MAX] {
            assert_eq!(
                BlockWindow::budget(max_block_size, 256),
                BlockWindow::Budget {
                    max_bytes: MAX_BUDGET_WINDOW_BYTES,
                    max_blocks: 256,
                },
                "{max_block_size}"
            );
        }

        let count = |max_blocks| match BlockWindow::budget(393_216, max_blocks) {
            BlockWindow::Budget { max_blocks, .. } => max_blocks,
            BlockWindow::Dcrd => unreachable!("a budget was asked for"),
        };
        for (asked, want) in [
            (0, 16),
            (15, 16),
            (16, 16),
            (17, 17),
            (504, 504),
            (505, 505),
            (506, 505),
            (usize::MAX, 505),
        ] {
            assert_eq!(count(asked), want, "{asked}");
        }
    }

    /// Halving a budgeted window halves its bytes and its count, the
    /// count never below dcrd's 16, where there is nothing more to
    /// narrow.  dcrd's window is never narrowed.
    #[test]
    fn a_budgeted_window_is_halved_down_to_dcrds_count() {
        assert_eq!(WINDOW_RECOVERY_WINDOWS, 16);
        let window = |max_bytes, max_blocks| BlockWindow::Budget {
            max_bytes,
            max_blocks,
        };

        let default = BlockWindow::budget(393_216, BUDGET_WINDOW_BLOCKS);
        // (halvings, bytes, blocks, whether a further halving narrows it)
        let steps = [
            (0, 25_165_824, 256, true),
            (1, 12_582_912, 128, true),
            (2, 6_291_456, 64, true),
            (3, 3_145_728, 32, true),
            (4, 1_572_864, 16, false),
            (5, 786_432, 16, false),
        ];
        for (halvings, max_bytes, max_blocks, further) in steps {
            assert_eq!(
                default.narrowed(halvings),
                window(max_bytes, max_blocks),
                "{halvings}"
            );
            assert_eq!(default.can_narrow(halvings), further, "{halvings}");
        }

        let widest = BlockWindow::budget(393_216, MAX_BUDGET_WINDOW_BLOCKS);
        for (halvings, max_blocks, further) in [
            (0, 505, true),
            (1, 252, true),
            (2, 126, true),
            (3, 63, true),
            (4, 31, true),
            (5, 16, false),
        ] {
            assert_eq!(
                widest.narrowed(halvings),
                window(25_165_824 >> halvings, max_blocks),
                "{halvings}"
            );
            assert_eq!(widest.can_narrow(halvings), further, "{halvings}");
        }

        // A count of 16 has nothing to narrow, and 17 has one step.
        let narrowest = BlockWindow::budget(393_216, 16);
        assert!(!narrowest.can_narrow(0));
        let seventeen = BlockWindow::budget(393_216, 17);
        assert!(seventeen.can_narrow(0));
        assert!(!seventeen.can_narrow(1));
        assert_eq!(seventeen.narrowed(1), window(12_582_912, 16));

        // More halvings than the limits have bits leave the floor.
        for halvings in [63, 64, 65, u32::MAX] {
            assert_eq!(default.narrowed(halvings), window(0, 16), "{halvings}");
            assert!(!default.can_narrow(halvings), "{halvings}");
        }

        assert_eq!(BlockWindow::Dcrd.narrowed(3), BlockWindow::Dcrd);
        assert!(!BlockWindow::Dcrd.can_narrow(0));
    }

    /// When the list of needed blocks is rebuilt.  dcrd's rule leaves a
    /// list drained to nothing alone until the best header moves
    /// (`manager.go:441-443`); the budgeted window rebuilds it, and any
    /// list a full window can no longer be taken from, unless the list
    /// already ran to the best known header.
    #[test]
    fn the_needed_blocks_list_is_rebuilt_before_a_window_can_run_dry() {
        let dcrd = BlockWindow::Dcrd;
        let budget = BlockWindow::budget(393_216, BUDGET_WINDOW_BLOCKS);
        assert_eq!(MIN_IN_FLIGHT_BLOCKS, 10);
        assert_eq!(MAX_IN_FLIGHT_BLOCKS, 16);

        // (window, best header changed, entries left, ends at the best
        // header) and whether the list is rebuilt.
        let cases = [
            // A changed best header always rebuilds.
            (dcrd, true, 0, false, true),
            (dcrd, true, 300, true, true),
            (budget, true, 0, true, true),
            (budget, true, 700, false, true),
            // dcrd: only a list of one to nine entries that stops short
            // of the best header.
            (dcrd, false, 0, false, false),
            (dcrd, false, 1, false, true),
            (dcrd, false, 9, false, true),
            (dcrd, false, 10, false, false),
            (dcrd, false, 9, true, false),
            (dcrd, false, 1, true, false),
            // Budget: fewer entries than the window holds, none included.
            (budget, false, 0, false, true),
            (budget, false, 1, false, true),
            (budget, false, 255, false, true),
            (budget, false, 256, false, false),
            (budget, false, 640, false, false),
            // Nothing more to learn from the chain.
            (budget, false, 0, true, false),
            (budget, false, 255, true, false),
        ];
        for (window, changed, left, at_best, want) in cases {
            assert_eq!(
                next_blocks_need_update(window, changed, left, at_best),
                want,
                "{window:?}, changed {changed}, {left} left, at best {at_best}"
            );
        }

        // The threshold follows the window's count.
        let wide = BlockWindow::budget(393_216, MAX_BUDGET_WINDOW_BLOCKS);
        assert!(next_blocks_need_update(wide, false, 504, false));
        assert!(!next_blocks_need_update(wide, false, 505, false));
    }

    /// Whole-second intervals render exactly like Go's
    /// `time.Duration.String` (table generated from Go).
    #[test]
    fn interval_strings_match_go() {
        let cases: [(i64, &str); 18] = [
            (0, "0s"),
            (1, "1s"),
            (45, "45s"),
            (59, "59s"),
            (60, "1m0s"),
            (61, "1m1s"),
            (90, "1m30s"),
            (300, "5m0s"),
            (3599, "59m59s"),
            (3600, "1h0m0s"),
            (3601, "1h0m1s"),
            (3725, "1h2m5s"),
            (86400, "24h0m0s"),
            (90061, "25h1m1s"),
            (-1, "-1s"),
            (-45, "-45s"),
            (-150, "-2m30s"),
            (-3725, "-1h2m5s"),
        ];
        for (secs, want) in cases {
            assert_eq!(go_interval_string(secs), want, "{secs}");
        }
    }
}
