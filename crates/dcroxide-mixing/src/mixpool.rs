// SPDX-License-Identifier: ISC
//! An in-memory pool of mixing messages for full nodes that relay
//! these messages and mixing wallets that send and receive them (dcrd
//! `mixing/mixpool`), including the misbehavior observer.
//!
//! dcrd guards the pool with mutexes, delivers `Receive` results by
//! blocking on a broadcast channel, and runs background expiry and
//! observer goroutines; this port is synchronous and makes dcrd's state
//! transitions except for three deliberate divergences, each documented
//! where it lives: the per-identity key exchange cap
//! ([`MAX_KES_PER_IDENTITY`]), the one-message-per-type rule applied to
//! un-orphaned messages as well (`reconsider_orphans`), and the expiry
//! latch that keeps the newest height and is drained on the daemon's
//! epoch ticker ([`Pool::expire_messages_in_background`]).  `receive`
//! collects what is currently accepted, as dcrd's `Receive` does with a
//! pre-cancelled context, the path dcrd's own observer reads the pool
//! through; this port's observer reads only the senders' identities,
//! through `session_senders`.
//! The wall and monotonic clocks are injectable so expiration behavior
//! is fully deterministic under test.

// Bounded pool arithmetic mirrors Go; genuinely wrapping math uses
// explicit wrapping operations.
#![allow(clippy::arithmetic_side_effects)]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_containers::lru;
use dcroxide_txscript::stdaddr::hash160;
use dcroxide_txscript::stdscript;
use dcroxide_wire::{
    MixVect, MsgMixCiphertexts, MsgMixConfirm, MsgMixDCNet, MsgMixFactoredPoly, MsgMixKeyExchange,
    MsgMixPairReq, MsgMixSecrets, MsgMixSlotReserve, MsgTx, OutPoint, ServiceFlag,
    var_int_serialize_size,
};

use crate::signatures::MixMessage;
use crate::{
    MAX_MCOUNT, MAX_MIX_AMOUNT, MAX_MIX_TX_SERIALIZE_SIZE, MAX_MTOT, MAX_PEERS, MIN_PEERS,
    SCRIPT_CLASS_P2PKH_V0, max_expiry, validate_secp256k1_p2pkh, validate_session,
    verify_signed_message,
};

const MINCONF: i64 = 1;
const FEE_RATE: i64 = 10_000; // 0.0001e8
const MAX_RELAY_FEE_MULTIPLIER: i64 = 10_000; // 1e4
const EARLY_KE_DURATION_NANOS: i64 = 5_000_000_000; // 5 seconds
const LATE_KE_DURATION_NANOS: i64 = 20 * 60 * 1_000_000_000; // 20 minutes

/// The maximum number of orphans allowed in the orphan pool at one
/// time (dcrd `maxOrphans`).
pub const MAX_ORPHANS: usize = 250;

/// The maximum number of orphans to keep in the pool after a forced
/// eviction occurs: 75% of the overall max limit (dcrd
/// `maxPostEvictionOrphans`).
pub const MAX_POST_EVICTION_ORPHANS: usize = MAX_ORPHANS * 3 / 4;

// Recently removed mix message cache parameters (dcrd
// `maxRecentlyRemovedMixMsgs`, `maxRecentMixMsgsTTL`).
const MAX_RECENTLY_REMOVED_MIX_MSGS: u32 = 8_500;
const MAX_RECENT_MIX_MSGS_TTL_NANOS: i64 = 60_000_000_000; // 1 minute

const STRIKE_LIMIT: usize = 2;

/// The orphan receive-time and key-exchange epoch expiration cutoff
/// (20 minutes, in nanoseconds).
const ORPHAN_EXPIRY_NANOS: i64 = 20 * 60 * 1_000_000_000;

const NANOS_PER_SEC: i64 = 1_000_000_000;

/// Seconds from Go's internal time origin, January 1 of year 1, to the
/// Unix epoch (Go `unixToInternal`).  `time.Unix` adds it to the
/// caller's seconds in plain, wrapping int64 arithmetic.
const UNIX_TO_INTERNAL: i64 = 62_135_596_800;

/// A Unix-nanosecond wall reading as Go's internal seconds and
/// nanosecond remainder (the `sec()`/`nsec()` pair `Before` and `Sub`
/// compare).
fn go_wall(now: i64) -> (i64, i64) {
    (
        now.div_euclid(NANOS_PER_SEC) + UNIX_TO_INTERNAL,
        now.rem_euclid(NANOS_PER_SEC),
    )
}

/// Go's `time.Now().Add(d).Before(time.Unix(secs, 0))` for a wall
/// reading `now`.  The comparison is on the wall clock, since the
/// `time.Unix` operand carries no monotonic reading, and on Go's
/// internal seconds, so a `secs` whose offset overflows int64 wraps to
/// the far past exactly as it does in dcrd.
fn go_before_unix(now: i64, d: i64, secs: i64) -> bool {
    let (t_sec, _) = go_wall(now.saturating_add(d));
    // time.Unix(secs, 0) has a zero nanosecond part, so only the seconds
    // decide.
    t_sec < secs.wrapping_add(UNIX_TO_INTERNAL)
}

/// Go's `time.Now().Add(d).After(time.Unix(secs, 0))` for a wall
/// reading `now`, compared like [`go_before_unix`]: on the wall clock and
/// in Go's internal seconds, then nanoseconds, of which `time.Unix(secs,
/// 0)` has none.
fn go_after_unix(now: i64, d: i64, secs: i64) -> bool {
    let (t_sec, t_nsec) = go_wall(now.saturating_add(d));
    let u_sec = secs.wrapping_add(UNIX_TO_INTERNAL);
    t_sec > u_sec || (t_sec == u_sec && t_nsec > 0)
}

/// Whether Go's `t.Sub(t.Truncate(time.Minute))` is nonzero for `t =
/// time.Unix(secs, 0)`.  `Truncate` counts from Go's zero time, a whole
/// number of minutes before the Unix epoch, on the absolute value of the
/// internal seconds, so with no nanoseconds the remainder is zero
/// exactly when those seconds are a multiple of 60, whatever their sign,
/// with one exception.  At internal second -(2**63-1) `Truncate`'s
/// `Add` of the negative remainder saturates and leaves `t` as it was,
/// so Go reports a whole minute where this answers off the minute.  The
/// late gate refuses that epoch, as it does every epoch whose internal
/// seconds wrap, before the minute rule is reached.
fn go_unix_off_minute(secs: i64) -> bool {
    secs.wrapping_add(UNIX_TO_INTERNAL).rem_euclid(60) != 0
}

/// Go's `time.Since(time.Unix(secs, 0))` for a wall reading `now`: the
/// wall-clock difference in nanoseconds, saturated to the Duration
/// range as `Time.Sub` does when it overflows.
fn go_since_unix(now: i64, secs: i64) -> i64 {
    let (t_sec, t_nsec) = go_wall(now);
    let u_sec = secs.wrapping_add(UNIX_TO_INTERNAL);
    let d =
        (i128::from(t_sec) - i128::from(u_sec)) * i128::from(NANOS_PER_SEC) + i128::from(t_nsec);
    i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
}

/// The maximum number of messages the pool accepts from a single mixing
/// identity over its pair request's life (dcrd `maxMessagesPerIdentity`,
/// `mixing/mixpool/mixpool.go:46-51`): seven messages a session (KE, CT,
/// SR, DC, FP, CM, RS), two ten-minute epochs in twenty minutes, and
/// [`MAX_PEERS`].
///
/// What is counted is the identity's message index, as dcrd counts
/// `messagesByIdentity`: its pair request seeds it, every message
/// accepted for the identity grows it, and only the pair request's
/// removal clears it, so a message removed from the pool still counts.
/// An identity at the limit gets nothing further accepted, on the
/// direct path, as a key exchange (not even as an orphan) or when its
/// orphans are reconsidered, until its pair request goes; a message
/// whose session holds no key exchange of the identity's is still
/// orphaned first, as in dcrd, and then stays an orphan.  The refusal
/// is a rule error that is not bannable.
pub const MAX_MESSAGES_PER_IDENTITY: usize = 7 * 2 * MAX_PEERS as usize;

/// The maximum number of key exchange messages the pool holds at one
/// time for a single mixing identity.
///
/// This is a deliberate divergence from dcrd, which bounds an identity
/// more loosely.  A key exchange creates a session keyed by a session ID
/// the sender derives from the pair request hashes it claims to have
/// seen, and only the sender's own pair request has to be known to the
/// pool -- every other referenced hash may be arbitrary -- so one
/// accepted pair request can mint sessions, each holding messages of the
/// identity's until the pair request expires.  dcrd allows one key
/// exchange per identity and session (`ffb42adf`) and
/// [`MAX_MESSAGES_PER_IDENTITY`] messages over the pair request's life
/// (`38811b0b`), both enforced here too, which leave room for 128
/// sessions' worth; its refusal of key exchanges whose epoch is not a
/// whole minute of the last twenty (`3ce5cc41`, `874f6772`) bounds when
/// they can be minted, not how many.  With the one-message-per-type
/// rule below a session holds at most about 1 MiB of one identity's
/// messages (a slot reservation alone may be 512 KiB), so this cap
/// holds an identity to about 65 MiB, where dcrd's limit admits about
/// 447 MiB, mostly slot reservations un-orphaned into a session in
/// bulk.  Both figures are arithmetic from the message limits, not
/// measurements.
///
/// The bound counts session *runs*, not epochs, and is set for the
/// headroom honest use needs.  A wallet broadcasts one key exchange per
/// run; dcrd's client forms a run on every epoch tick for as long as the
/// pair request lives, and does so deliberately even when it already
/// knows too few peers to mix, because "a run is still formed so that
/// KEs can be broadcast" (`mixing/mixclient/client.go:965-968`); and it
/// reruns inside the epoch, under a freshly derived session ID, on blame
/// or when the agreed pair requests exceed the coinjoin limits.  A pair
/// request may not outlive roughly an hour of blocks (`max_expiry`):
/// 13 mainnet blocks, about six and a half epochs of ten minutes, each
/// with room for about four runs of five 30-second stages, and 31
/// testnet3 blocks, about 20 epochs of three minutes, each with room
/// for about three runs since the client's testnet3 stages became 10
/// seconds (`55892be8`).  That is up to about 26 and 60 runs, again by
/// arithmetic rather than observation; the cap was 32 before that
/// client change.
///
/// Nothing reclaims an abandoned run before the pair request itself
/// goes away.  `removeSession`'s callers are `RemoveSession`,
/// `RemoveConfirmedMixes`, `RemoveSpentPRs` and `removePR`
/// (`mixing/mixpool/mixpool.go:629`, `:731`, `:746`, `:1374`); of those
/// a daemon runs `RemoveSpentPRs` over every connected block
/// (`internal/netsync/manager.go:1355-1356`, mirrored here) and
/// `removePR` on height expiry, both of which retire the pair request
/// and all its sessions together rather than reclaiming one abandoned
/// run.  Capacity is a live-state limit, not a lifetime count like
/// dcrd's, but in practice it is released only when the pair request
/// goes.
///
/// Refusal is not a ban: `rule_other` is not bannable, so the message
/// is dropped and not relayed rather than costing the sender its
/// connection.
///
/// The cap bounds the identity's other messages only because each is
/// accepted into a session the identity holds a key exchange in, and at
/// most one of each type per identity and session.  dcrd enforces that
/// second rule on the direct path alone: when a key exchange un-orphans
/// the identity's waiting messages it accepts every one of them for the
/// session until the identity reaches its message limit
/// (`reconsiderOrphans`, `mixing/mixpool/mixpool.go:1605-1654`), so a
/// sender can park an orphan pool's worth of one message type before its
/// key exchange and have them all pooled and relayed at once.  The port
/// applies the same-type conflict check there too, after dcrd's limit so
/// that the two agree wherever the limit decides, keeping the
/// earliest-received message and dropping the rest -- also a divergence,
/// and one honest senders never reach, since they send one message of
/// each type per session.
pub const MAX_KES_PER_IDENTITY: usize = 64;

type IdPubKey = [u8; 33];
type OutPointKey = ([u8; 32], u32, i8);
type ActivePeers = HashMap<IdPubKey, (MsgMixPairReq, Vec<MsgMixKeyExchange>)>;

fn op_key(op: &OutPoint) -> OutPointKey {
    (op.hash.0, op.index, op.tree)
}

/// The non-PR message type tags (dcrd `msgtype`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MsgType {
    /// A key exchange.
    KE,
    /// Ciphertexts.
    CT,
    /// A slot reservation.
    SR,
    /// A DC-net broadcast.
    DC,
    /// A confirmation.
    CM,
    /// A factored polynomial.
    FP,
    /// Revealed secrets.
    RS,
}

impl core::fmt::Display for MsgType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            MsgType::KE => "KE",
            MsgType::CT => "CT",
            MsgType::SR => "SR",
            MsgType::DC => "DC",
            MsgType::CM => "CM",
            MsgType::FP => "FP",
            MsgType::RS => "RS",
        };
        f.write_str(s)
    }
}

/// Any mixing message accepted by the pool (dcrd passes
/// `mixing.Message` interface values; the closed set is modeled as an
/// enum).
#[derive(Clone)]
pub enum PoolMessage {
    /// A pair request.
    PR(MsgMixPairReq),
    /// A key exchange.
    KE(Box<MsgMixKeyExchange>),
    /// Ciphertexts.
    CT(MsgMixCiphertexts),
    /// A slot reservation.
    SR(MsgMixSlotReserve),
    /// A DC-net broadcast.
    DC(MsgMixDCNet),
    /// A confirmation.
    CM(MsgMixConfirm),
    /// A factored polynomial.
    FP(MsgMixFactoredPoly),
    /// Revealed secrets.
    RS(MsgMixSecrets),
}

impl PoolMessage {
    fn as_mix_message(&self) -> &dyn MixMessage {
        match self {
            PoolMessage::PR(m) => m,
            PoolMessage::KE(m) => &**m,
            PoolMessage::CT(m) => m,
            PoolMessage::SR(m) => m,
            PoolMessage::DC(m) => m,
            PoolMessage::CM(m) => m,
            PoolMessage::FP(m) => m,
            PoolMessage::RS(m) => m,
        }
    }

    /// The mixing message identity hash.
    pub fn mix_hash(&self) -> Result<Hash, PoolError> {
        self.as_mix_message()
            .mix_hash()
            .map_err(|err| PoolError::Other(format!("unable to hash message: {err}")))
    }

    /// The message sender's public key identity.
    pub fn identity(&self) -> IdPubKey {
        let mut id = [0u8; 33];
        id.copy_from_slice(self.as_mix_message().pub_key());
        id
    }

    /// The session ID, when the message carries one.
    pub fn sid(&self) -> Option<[u8; 32]> {
        self.as_mix_message().sid()
    }

    /// The run number.
    pub fn run(&self) -> u32 {
        self.as_mix_message().run()
    }

    fn msgtype(&self) -> Option<MsgType> {
        match self {
            PoolMessage::PR(_) => None,
            PoolMessage::KE(_) => Some(MsgType::KE),
            PoolMessage::CT(_) => Some(MsgType::CT),
            PoolMessage::SR(_) => Some(MsgType::SR),
            PoolMessage::DC(_) => Some(MsgType::DC),
            PoolMessage::CM(_) => Some(MsgType::CM),
            PoolMessage::FP(_) => Some(MsgType::FP),
            PoolMessage::RS(_) => Some(MsgType::RS),
        }
    }
}

/// A mixing message together with what dcrd works out once per received
/// message: its identity hash, which `peer.readMessage` caches on the
/// message (`WriteHash`) and every later `Hash()` call returns, and its
/// signature verdict, which `AcceptMessage` computes with
/// `mixing.VerifySignedMessage` before it takes the pool's mutex
/// (`mixing/mixpool/mixpool.go:1214`).
///
/// Build it before taking the sync manager's and the pool's locks, with
/// [`HashedMessage::with_hash`] when the hash was already computed as the
/// message was read, or [`HashedMessage::new`] otherwise.  Serializing
/// and hashing a message is proportional to its size (a DC-net may be
/// megabytes), and without the cache the sync manager and the pool each
/// re-derived the hash under their own mutexes.
///
/// The signature is verified lazily, once, where dcrd verifies it: after
/// netsync's rejected-message filter, the rerun check and the pool's
/// already-accepted check, so a replay of a rejected or pooled message
/// costs dcrd's lookups and no Schnorr verify.  The daemon verifies with
/// [`HashedMessage::verify`] outside the pool's guard once
/// [`Pool::needs_signature_check`] says dcrd would, as dcrd verifies
/// between its read-locked already-accepted check and taking the write
/// lock; a caller that does not is verified under the guard instead.
#[derive(Clone)]
pub struct HashedMessage {
    msg: PoolMessage,
    hash: Result<Hash, PoolError>,
    sig_valid: std::sync::OnceLock<bool>,
}

impl HashedMessage {
    /// Hash the message; its signature is verified later, on demand.
    pub fn new(msg: PoolMessage) -> HashedMessage {
        let hash = msg.mix_hash();
        HashedMessage {
            msg,
            hash,
            sig_valid: std::sync::OnceLock::new(),
        }
    }

    /// Carry a message whose identity hash the caller already computed
    /// from this same message, as dcrd's `peer.readMessage` does once,
    /// right after decoding, with `WriteHash`.  `hash` must be what
    /// [`PoolMessage::mix_hash`] returns for `msg`: the pool keys the
    /// message by it.  Debug builds check that.
    pub fn with_hash(msg: PoolMessage, hash: Hash) -> HashedMessage {
        debug_assert!(
            msg.mix_hash() == Ok(hash),
            "precomputed mix hash does not match the message"
        );
        HashedMessage {
            msg,
            hash: Ok(hash),
            sig_valid: std::sync::OnceLock::new(),
        }
    }

    /// A message the pool accepted: its hash is the pool's key for it,
    /// and its signature was verified before it was pooled or orphaned.
    fn accepted(msg: PoolMessage, hash: Hash) -> HashedMessage {
        HashedMessage {
            msg,
            hash: Ok(hash),
            sig_valid: std::sync::OnceLock::from(true),
        }
    }

    /// Whether the message is signed by its presented identity (dcrd
    /// `mixing.VerifySignedMessage`), verified on the first call and
    /// cached for every later one.
    pub fn verify(&self) -> bool {
        *self
            .sig_valid
            .get_or_init(|| verify_signed_message(self.msg.as_mix_message()))
    }

    /// Whether the signature has been verified yet; exposed for tests.
    #[doc(hidden)]
    pub fn signature_checked(&self) -> bool {
        self.sig_valid.get().is_some()
    }

    /// The message.
    pub fn message(&self) -> &PoolMessage {
        &self.msg
    }

    /// The message, consuming the carrier.
    pub fn into_message(self) -> PoolMessage {
        self.msg
    }

    /// The cached identity hash (dcrd `Hash`), or the error hashing it
    /// failed with.
    pub fn hash(&self) -> Result<Hash, PoolError> {
        self.hash.clone()
    }
}

/// The bannable rule violations (dcrd's named bannable errors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleKind {
    /// A pair request's change amount is dust (dcrd `ErrChangeDust`).
    ChangeDust,
    /// A pair request's mix amount value is dust (dcrd `ErrMixDust`).
    MixDust,
    /// Not enough input value, or too low fee (dcrd `ErrLowInput`).
    LowInput,
    /// Too much contributed fee (dcrd `ErrHighFee`).
    HighFee,
    /// An invalid pair request message count (dcrd
    /// `ErrInvalidMessageCount`).
    InvalidMessageCount,
    /// An invalid script (dcrd `ErrInvalidScript`).
    InvalidScript,
    /// An invalid session ID (dcrd `ErrInvalidSessionID`).
    InvalidSessionID,
    /// The message is not properly signed for the claimed identity
    /// (dcrd `ErrInvalidSignature`).
    InvalidSignature,
    /// The product of message count and mix amount exceeds the total
    /// input value (dcrd `ErrInvalidTotalMixAmount`).
    InvalidTotalMixAmount,
    /// A pair request fails to prove ownership of each UTXO (dcrd
    /// `ErrInvalidUTXOProof`).
    InvalidUTXOProof,
    /// A pair request references no UTXOs (dcrd `ErrMissingUTXOs`).
    MissingUTXOs,
    /// A peer position outside the seen PRs bounds (dcrd
    /// `ErrPeerPositionOutOfBounds`).
    PeerPositionOutOfBounds,
    /// Any other rule violation (dcrd's ad hoc `fmt.Errorf` rule
    /// errors); not bannable.
    Other(String),
}

impl RuleKind {
    /// The peer service capabilities that make this rule violation an
    /// automatic bannable offense (dcrd's `bannableError.services`);
    /// `None` for non-bannable ad hoc violations.
    fn bannable_services(&self) -> Option<ServiceFlag> {
        match self {
            RuleKind::InvalidUTXOProof => Some(ServiceFlag::NODE_NETWORK),
            RuleKind::Other(_) => None,
            _ => Some(ServiceFlag(0)),
        }
    }

    fn message(&self) -> String {
        match self {
            RuleKind::ChangeDust => "change output is dust".into(),
            RuleKind::MixDust => "mix output is dust".into(),
            RuleKind::LowInput => "not enough input value, or too low fee".into(),
            RuleKind::HighFee => "too high fee".into(),
            RuleKind::InvalidMessageCount => "message count must be positive".into(),
            RuleKind::InvalidScript => "invalid script".into(),
            RuleKind::InvalidSessionID => "invalid session ID".into(),
            RuleKind::InvalidSignature => "invalid message signature".into(),
            RuleKind::InvalidTotalMixAmount => "invalid total mix amount".into(),
            RuleKind::InvalidUTXOProof => "invalid UTXO ownership proof".into(),
            RuleKind::MissingUTXOs => "pair request contains no UTXOs".into(),
            RuleKind::PeerPositionOutOfBounds => {
                "peer position cannot be a valid seen PRs index".into()
            }
            RuleKind::Other(msg) => msg.clone(),
        }
    }
}

/// Errors surfaced by the pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolError {
    /// A mixpool rule violation (dcrd `RuleError`).
    Rule(RuleKind),
    /// A key exchange does not reference the owner's own pair
    /// request; the KE is recorded as an orphan and may be processed
    /// later (dcrd `MissingOwnPRError`).
    MissingOwnPR(Hash),
    /// A message was not found (dcrd `errMessageNotFound`).
    MessageNotFound,
    /// Any peer unexpectedly revealed their secrets during a run
    /// stage (dcrd `ErrSecretsRevealed`).
    SecretsRevealed,
    /// A UTXO fetch failure (dcrd propagates the fetcher's error).
    UtxoFetch(String),
    /// Any other failure.
    Other(String),
}

impl PoolError {
    /// Whether the error condition is such that the peer with
    /// capabilities defined by services who sent the message should
    /// be immediately banned (dcrd `IsBannable`).
    pub fn is_bannable(&self, services: ServiceFlag) -> bool {
        match self {
            PoolError::Rule(kind) => match kind.bannable_services() {
                Some(required) => required.0 & services.0 == required.0,
                None => false,
            },
            _ => false,
        }
    }
}

impl core::fmt::Display for PoolError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PoolError::Rule(kind) => f.write_str(&kind.message()),
            PoolError::MissingOwnPR(_) => {
                f.write_str("KE identity's own PR is missing from mixpool")
            }
            PoolError::MessageNotFound => f.write_str("message not found"),
            PoolError::SecretsRevealed => f.write_str("secrets revealed by peer"),
            PoolError::UtxoFetch(msg) | PoolError::Other(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for PoolError {}

fn rule(kind: RuleKind) -> PoolError {
    PoolError::Rule(kind)
}

fn rule_other(msg: impl Into<String>) -> PoolError {
    PoolError::Rule(RuleKind::Other(msg.into()))
}

/// Details regarding unspent transaction outputs (dcrd mixpool
/// `UtxoEntry`).
pub trait MixUtxoEntry {
    /// Whether the output is spent.
    fn is_spent(&self) -> bool;
    /// The public key script.
    fn pk_script(&self) -> &[u8];
    /// The script version.
    fn script_version(&self) -> u16;
    /// The height of the block containing the output.
    fn block_height(&self) -> i64;
    /// The output value.
    fn amount(&self) -> i64;
}

/// Methods used to validate unspent transaction outputs in the pair
/// request message (dcrd `UtxoFetcher`).  It is optional, but should
/// be implemented by full nodes to detect and stop relay of spam.
pub trait MixUtxoFetcher {
    /// Fetch unspent transaction output information.
    fn fetch_utxo_entry(&self, op: &OutPoint) -> Result<Box<dyn MixUtxoEntry>, String>;
}

/// Queries the current status of the blockchain (dcrd mixpool
/// `BlockChain`); implementable by both full nodes and SPV wallets.
pub trait MixBlockChain {
    /// The chain parameters the mixing pool is associated with.
    fn chain_params(&self) -> &Params;
    /// The hash and height of the current tip block.
    fn current_tip(&self) -> (Hash, i64);
}

/// A non-PR message accepted to the pool (dcrd `entry`).
struct Entry {
    sid: [u8; 32],
    recv_time: i64,
    msg: PoolMessage,
    msgtype: MsgType,
}

struct OrphanMsg {
    message: PoolMessage,
    src: u64,
    /// The monotonic clock reading when the orphan was stored (dcrd's
    /// `time.Now()`, whose monotonic reading `time.Since` uses).
    accepted: i64,
}

struct Session {
    sid: [u8; 32],
    prs: Vec<Hash>,
    counts: [u32; 7],
    hashes: HashSet<[u8; 32]>,
    expiry: u32,
}

impl Session {
    fn count_for(&self, t: MsgType) -> u32 {
        self.counts[t as usize]
    }
    fn increment_count_for(&mut self, t: MsgType) {
        self.counts[t as usize] += 1;
    }
}

type StrikeSetRef = Arc<Mutex<StrikeSet>>;

struct StrikeSet {
    set: HashSet<OutPointKey>,
    strikes: Vec<u64>,
}

/// Sort and remove duplicates of all epoch strike times (dcrd
/// `sortUniq`).
fn sort_uniq(mut strikes: Vec<u64>) -> Vec<u64> {
    strikes.sort_unstable();
    strikes.dedup();
    strikes
}

/// In-memory mix messages that have been broadcast over the
/// peer-to-peer network (dcrd `Pool`), including the misbehavior
/// observer state (dcrd `Observer`).
pub struct Pool<B: MixBlockChain> {
    prs: HashMap<[u8; 32], MsgMixPairReq>,
    out_points: HashMap<OutPointKey, Hash>,
    pool: HashMap<[u8; 32], Entry>,
    orphans: HashMap<[u8; 32], Arc<OrphanMsg>>,
    orphans_by_id: HashMap<IdPubKey, HashMap<[u8; 32], Arc<OrphanMsg>>>,
    messages_by_identity: HashMap<IdPubKey, Vec<Hash>>,
    latest_ke: HashMap<IdPubKey, MsgMixKeyExchange>,
    sessions: HashMap<[u8; 32], Session>,
    // Maps mix transaction hashes to session IDs; dcrd retains stale
    // entries for removed sessions and so does this port.
    sessions_by_tx_hash: HashMap<[u8; 32], [u8; 32]>,
    epoch_secs: i64,
    expire_height: u32,

    // Shared pointers, as dcrd's cache holds `mixing.Message` interface
    // values: a presence probe or a hit then copies no message.
    recent_mix_msgs: lru::Map<[u8; 32], Arc<PoolMessage>>,

    blockchain: B,
    utxo_fetcher: Option<Arc<dyn MixUtxoFetcher + Send + Sync>>,
    fee_rate: i64,

    // Observer state (dcrd `Observer.strikes`).
    strikes: HashMap<OutPointKey, StrikeSetRef>,

    /// The wall clock, in Unix nanoseconds: the key exchange epoch
    /// comparisons, which dcrd makes against `time.Unix` values that
    /// carry no monotonic reading, and the recently-removed cache's TTL,
    /// which dcrd's `container/lru` stores and compares as `UnixNano()`
    /// (`container/lru/map.go:175, :228`).
    now_fn: lru::Clock,
    /// The monotonic clock, in nanoseconds from an arbitrary origin: the
    /// orphan age, which dcrd measures with `time.Since` over a
    /// `time.Now()` reading and so on Go's monotonic clock.
    mono_fn: lru::Clock,
}

/// Whether the transaction memory pool already spends an outpoint
/// (dcrd `mempool.TxPool.IsSpent`, consulted by `mixpoolChain
/// .FetchUtxoEntry` at `server.go:3752-3754`).
///
/// A predicate rather than a pool handle on purpose.  dcrd asks this from
/// its utxo fetcher inside `checkAcceptPR`, which `AcceptMessage` runs
/// before it takes the mixpool's mutex
/// (`mixing/mixpool/mixpool.go:1222-1226`).  Here the whole acceptance
/// runs under the mixpool guard, so asking from inside would take the
/// tx-pool lock while holding the mixpool's, closing an AB-BA against the
/// acceptance gauntlet's mixpool probe, which takes them the other way
/// round.  The caller answers it before taking the guard and passes the
/// answer in.
pub type MempoolSpent<'a> = &'a dyn Fn(&OutPoint) -> bool;

/// The answer for a pool with no transaction memory pool behind it
/// (dcrd's wallet-side pools, built without the `mixpoolChain` wrapper).
pub fn no_mempool_spent(_: &OutPoint) -> bool {
    false
}

impl<B: MixBlockChain> Pool<B> {
    /// A new mixing pool that accepts and validates mixing messages
    /// required for distributed transaction mixing (dcrd `NewPool`).
    /// Pass a fetcher when UTXO validation capability is available
    /// (dcrd type-asserts this from the blockchain).
    pub fn new(
        blockchain: B,
        utxo_fetcher: Option<Arc<dyn MixUtxoFetcher + Send + Sync>>,
    ) -> Pool<B> {
        // Go's time.Now() carries a monotonic reading that time.Since
        // uses; Instant is its counterpart.  The origin is arbitrary:
        // only differences are taken.
        let origin = std::time::Instant::now();
        Pool::new_with_clocks(
            blockchain,
            utxo_fetcher,
            // The LRU clock must be Send + Sync, so it is an `Arc`
            // rather than the plain closure the rest of the pool uses.
            std::sync::Arc::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as i64)
                    .unwrap_or_default()
            }),
            std::sync::Arc::new(move || {
                i64::try_from(origin.elapsed().as_nanos()).unwrap_or(i64::MAX)
            }),
        )
    }

    /// [`new`](Pool::new) with one injectable clock serving as both the
    /// wall and the monotonic clock; exposed so tests can control
    /// expiration deterministically.
    #[doc(hidden)]
    pub fn new_with_clock(
        blockchain: B,
        utxo_fetcher: Option<Arc<dyn MixUtxoFetcher + Send + Sync>>,
        now_fn: lru::Clock,
    ) -> Pool<B> {
        Pool::new_with_clocks(blockchain, utxo_fetcher, now_fn.clone(), now_fn)
    }

    /// [`new`](Pool::new) with separately injectable wall and monotonic
    /// clocks; exposed so tests can step the wall clock alone.
    #[doc(hidden)]
    pub fn new_with_clocks(
        blockchain: B,
        utxo_fetcher: Option<Arc<dyn MixUtxoFetcher + Send + Sync>>,
        now_fn: lru::Clock,
        mono_fn: lru::Clock,
    ) -> Pool<B> {
        // XXX (dcrd): mainnet epoch; add to chainparams.
        let mut epoch_secs = 10 * 60;
        if blockchain.chain_params().net == dcroxide_wire::CurrencyNet::TEST_NET3 {
            epoch_secs = 3 * 60;
        }
        Pool {
            prs: HashMap::new(),
            out_points: HashMap::new(),
            pool: HashMap::new(),
            orphans: HashMap::new(),
            orphans_by_id: HashMap::new(),
            messages_by_identity: HashMap::new(),
            latest_ke: HashMap::new(),
            sessions: HashMap::new(),
            sessions_by_tx_hash: HashMap::new(),
            epoch_secs,
            expire_height: 0,
            // dcrd's lru expires items on the wall clock: it stores
            // `now.Add(ttl).UnixNano()` and compares `now.UnixNano()`,
            // which drops the monotonic reading.  (Only its lazy
            // expiry-scan schedule compares monotonic readings; this
            // port's lru runs that on the same clock, which moves when the
            // expired items are reclaimed, never whether they are found.)
            recent_mix_msgs: lru::Map::new_with_default_ttl_and_clock(
                MAX_RECENTLY_REMOVED_MIX_MSGS,
                MAX_RECENT_MIX_MSGS_TTL_NANOS,
                now_fn.clone(),
            ),
            blockchain,
            utxo_fetcher,
            fee_rate: FEE_RATE,
            strikes: HashMap::new(),
            now_fn,
            mono_fn,
        }
    }

    /// The duration between mix epochs, in seconds (dcrd `Epoch`).
    pub fn epoch_secs(&self) -> i64 {
        self.epoch_secs
    }

    /// Search the mixing pool for a message by its hash (dcrd
    /// `Message`).
    pub fn message(&self, query: &Hash) -> Result<PoolMessage, PoolError> {
        if let Some(pr) = self.prs.get(&query.0) {
            return Ok(PoolMessage::PR(pr.clone()));
        }
        match self.pool.get(&query.0) {
            Some(e) => Ok(e.msg.clone()),
            None => Err(PoolError::MessageNotFound),
        }
    }

    /// Whether the mixing pool contains a message by its hash (dcrd
    /// `HaveMessage`).
    pub fn have_message(&self, query: &Hash) -> bool {
        self.pool.contains_key(&query.0) || self.prs.contains_key(&query.0)
    }

    /// Attempt to find a message by its hash in both the mixing pool
    /// and the cache of recently removed messages (dcrd
    /// `RecentMessage`).
    pub fn recent_message(&mut self, query: &Hash) -> Option<PoolMessage> {
        if let Some(pr) = self.prs.get(&query.0) {
            return Some(PoolMessage::PR(pr.clone()));
        }
        if let Some(e) = self.pool.get(&query.0) {
            return Some(e.msg.clone());
        }
        self.recent_mix_msgs
            .get(&query.0)
            .map(|msg| PoolMessage::clone(&msg))
    }

    /// Whether [`recent_message`](Pool::recent_message) finds the message,
    /// without copying it out: the presence test netsync's `needMixMsg`
    /// makes of dcrd's `RecentMessage`, which returns a pointer.  The
    /// recently-removed cache is consulted with `Get`, as there, so a hit
    /// still refreshes the entry's recency and counts toward the hit
    /// ratio; the cache holds shared pointers, so that costs no copy.
    pub fn have_recent_message(&mut self, query: &Hash) -> bool {
        self.prs.contains_key(&query.0)
            || self.pool.contains_key(&query.0)
            || self.recent_mix_msgs.get(&query.0).is_some()
    }

    /// All pair request messages, excluding any expired PRs that are
    /// still internally tracked for ongoing sessions (dcrd `MixPRs`).
    pub fn mix_prs(&mut self) -> Vec<MsgMixPairReq> {
        self.remove_confirmed_sessions();

        self.prs
            .values()
            .filter(|pr| pr.expiry > self.expire_height)
            .cloned()
            .collect()
    }

    /// All pair request messages with pairing descriptions matching
    /// the parameter, ordered lexicographically by hash (dcrd
    /// `CompatiblePRs`).
    pub fn compatible_prs(&self, pairing: &[u8]) -> Vec<MsgMixPairReq> {
        let mut res: Vec<&MsgMixPairReq> = self
            .prs
            .values()
            .filter(|pr| pr.pairing() == pairing)
            .collect();

        // Sort by decreasing expiries and remove any PRs double
        // spending an output with an earlier expiry.
        res.sort_by_key(|pr| core::cmp::Reverse(pr.expiry));
        let mut seen: HashMap<OutPointKey, u32> = HashMap::new();
        let mut keep = vec![true; res.len()];
        for (i, pr) in res.iter().enumerate() {
            for utxo in &pr.utxos {
                match seen.get(&op_key(&utxo.out_point)) {
                    None => {
                        seen.insert(op_key(&utxo.out_point), pr.expiry);
                    }
                    Some(&prev_expiry) if pr.expiry < prev_expiry => keep[i] = false,
                    Some(_) => {}
                }
            }
        }
        let mut filtered: Vec<MsgMixPairReq> = res
            .into_iter()
            .zip(&keep)
            .filter(|(_, k)| **k)
            .map(|(pr, _)| pr.clone())
            .collect();

        // Sort again lexicographically by hash.
        filtered.sort_by_key(|pr| pr.mix_hash().map(|h| h.0).unwrap_or_default());
        filtered
    }

    /// Latch the height for a scheduled expiry (dcrd
    /// `ExpireMessagesInBackground`, which additionally schedules
    /// [`expire_scheduled_messages`](Pool::expire_scheduled_messages)
    /// to run after the current epoch ends; the daemon phase owns
    /// that timer and drives the pass on its epoch ticker).
    ///
    /// The latch keeps the newest height it has been armed with.  dcrd
    /// instead keeps the first (`if p.expireHeight == 0`) and clears it
    /// in the goroutine that runs the pass, so the height it expires
    /// against is at most one epoch stale.  Here the driver is a single
    /// shared epoch ticker that can coalesce several block connects
    /// into one pass, and a first-wins latch would then expire against
    /// a stale height, retaining pair requests that the tip has already
    /// expired.  Tracking the newest height only ever removes a
    /// superset -- the pass removes pair requests whose expiry is at or
    /// below the height, and any such pair request is already unusable
    /// at that tip (`check_accept_pr` rejects `cur_height >= expiry`).
    ///
    /// The timing differs too, and that is part of the same divergence.
    /// dcrd's goroutine sleeps until the second epoch boundary after the
    /// call (`waitForExpiry`, `now.Truncate(p.epoch).Add(2 * p.epoch)`,
    /// `mixing/mixpool/mixpool.go:447-452`), so an expired pair request
    /// survives at least one full epoch after the block that expired it.
    /// The daemon's ticker drains the latch at the next boundary, which
    /// can be seconds after that block, so such a pair request -- and the
    /// sessions built on it -- can go up to an epoch sooner here.  dcrd's
    /// own mix client expires its pool on every epoch tick with the latest
    /// height (`mixing/mixclient/client.go:938`, `:1108-1109`), so wallets
    /// stop pairing it at that same boundary.
    pub fn expire_messages_in_background(&mut self, height: u32) {
        if height > self.expire_height {
            self.expire_height = height;
        }
    }

    /// Perform the expiry that dcrd's background task runs after its
    /// epoch sleep, draining the latch armed by
    /// [`expire_messages_in_background`](Pool::expire_messages_in_background).
    ///
    /// The daemon calls this from its epoch ticker.  Nothing having
    /// armed the latch is not a reason to skip the pass: the height
    /// based removals are then no-ops (no accepted pair request or
    /// session can expire at or below height zero), while the orphan
    /// sweep is purely time based and still reclaims.
    pub fn expire_scheduled_messages(&mut self) {
        let height = self.expire_height;
        self.expire_height = 0;
        self.expire_messages_now(height);
    }

    /// Immediately expire all pair requests and sessions built from
    /// them that indicate expiry at or after a block height (dcrd
    /// `ExpireMessages`).
    pub fn expire_messages(&mut self, height: u32) {
        self.expire_messages_now(height);
        self.expire_height = 0;
    }

    fn expire_messages_now(&mut self, height: u32) {
        // Expire sessions and their messages.  `accept_ke` folds each
        // referenced pair request's expiry into the session's running
        // minimum, so a session can die here on its own -- the earlier
        // behaviour, where every session carried the maximum expiry,
        // was dcrd's own bug and is retired (QK-0002).
        let expired_sids: Vec<[u8; 32]> = self
            .sessions
            .iter()
            .filter(|(_, ses)| ses.expiry <= height)
            .map(|(sid, _)| *sid)
            .collect();
        for sid in expired_sids {
            if let Some(ses) = self.sessions.remove(&sid) {
                for hash in &ses.hashes {
                    self.remove_message_by_hash(hash);
                }
            }
        }

        // Expire PRs and remove identity tracking.
        let expired_prs: Vec<MsgMixPairReq> = self
            .prs
            .values()
            .filter(|pr| pr.expiry <= height)
            .cloned()
            .collect();
        for pr in expired_prs {
            self.remove_pr(&pr);
        }

        // Expire orphans with old receive times, and in the case of
        // any orphan KE, expire those with old epochs.
        let now = (self.now_fn)();
        let mono_now = (self.mono_fn)();
        let expired_orphans: Vec<([u8; 32], IdPubKey)> = self
            .orphans
            .iter()
            .filter(|(_, o)| {
                // time.Since(o.accepted): both readings carry Go's
                // monotonic clock, so a wall-clock step moves neither,
                // and subMono saturates.
                let mut expire = mono_now.saturating_sub(o.accepted) >= ORPHAN_EXPIRY_NANOS;
                if !expire && let PoolMessage::KE(ke) = &o.message {
                    // time.Since(time.Unix(int64(ke.Epoch), 0)): wall
                    // clock, since time.Unix has no monotonic reading.
                    expire = go_since_unix(now, ke.epoch as i64) >= ORPHAN_EXPIRY_NANOS;
                }
                expire
            })
            .map(|(hash, o)| (*hash, o.message.identity()))
            .collect();
        for (hash, id) in expired_orphans {
            self.remove_orphan(&hash, &id);
        }
    }

    /// Remove the message associated with the passed hash from the
    /// pool and add it to the cache of recently removed mix messages
    /// (dcrd `removeMessage`).
    fn remove_message_by_hash(&mut self, hash: &[u8; 32]) {
        if let Some(e) = self.pool.remove(hash) {
            self.recent_mix_msgs.put(*hash, Arc::new(e.msg));
        }
    }

    /// Remove the message from the orphan pool and orphans-by-ID
    /// index (dcrd `removeOrphan`).
    fn remove_orphan(&mut self, hash: &[u8; 32], id: &IdPubKey) {
        self.orphans.remove(hash);
        if let Some(by_id) = self.orphans_by_id.get_mut(id) {
            by_id.remove(hash);
            if by_id.is_empty() {
                self.orphans_by_id.remove(id);
            }
        }
    }

    /// Remove up to the maximum specified number of orphan messages
    /// associated with the provided source ID (dcrd
    /// `removeOrphansBySourceID`).
    fn remove_orphans_by_source_id(&mut self, src_id: u64, max_to_evict: u64) -> u64 {
        let mut num_evicted = 0u64;
        let candidates: Vec<([u8; 32], IdPubKey)> = self
            .orphans
            .iter()
            .filter(|(_, o)| o.src == src_id)
            .map(|(hash, o)| (*hash, o.message.identity()))
            .collect();
        for (hash, id) in candidates {
            if num_evicted >= max_to_evict {
                break;
            }
            self.remove_orphan(&hash, &id);
            num_evicted += 1;
        }
        num_evicted
    }

    /// Remove a message that was rejected by the network (dcrd
    /// `RemoveMessage`).
    pub fn remove_message(&mut self, msg: &PoolMessage) -> Result<(), PoolError> {
        let msg_hash = msg.mix_hash()?;
        self.remove_message_by_hash(&msg_hash.0);
        if let PoolMessage::PR(pr) = msg {
            self.remove_pr(pr);
        }
        if let PoolMessage::KE(ke) = msg {
            self.latest_ke.remove(&ke.identity);
        }
        Ok(())
    }

    /// Remove the PRs and all session messages involving them from a
    /// completed session (dcrd `RemoveSession`).
    pub fn remove_session(&mut self, sid: [u8; 32]) {
        self.remove_session_internal(sid, None, true);
    }

    fn remove_session_internal(&mut self, sid: [u8; 32], tx_hash: Option<Hash>, success: bool) {
        // Always purge any caller-supplied tx_hash mapping even if the
        // session entry was already dropped earlier (e.g. by
        // remove_confirmed_sessions or expire_messages_now).
        let Some(ses) = self.sessions.remove(&sid) else {
            if let Some(tx_hash) = tx_hash {
                self.sessions_by_tx_hash.remove(&tx_hash.0);
            }
            return;
        };

        // Delete PRs used to form the final run.
        let remove_prs: Vec<Hash> = if success { ses.prs.clone() } else { Vec::new() };

        let mut tx_hash = tx_hash;
        if tx_hash.is_some() || success {
            if tx_hash.is_none() {
                for h in &ses.hashes {
                    if let Some(e) = self.pool.get(h)
                        && let PoolMessage::CM(cm) = &e.msg
                    {
                        tx_hash = Some(cm.mix.tx_hash());
                        break;
                    }
                }
            }
            if let Some(tx_hash) = &tx_hash {
                self.sessions_by_tx_hash.remove(&tx_hash.0);
            }
        }

        for hash in &ses.hashes {
            self.remove_message_by_hash(hash);
        }

        for pr_hash in &remove_prs {
            self.remove_message_by_hash(&pr_hash.0);
            if let Some(pr) = self.prs.get(&pr_hash.0).cloned() {
                self.remove_pr(&pr);
            }
        }
    }

    /// Remove all messages including pair requests from runs which
    /// ended in each peer sending a confirm mix message (dcrd
    /// `RemoveConfirmedSessions`).
    pub fn remove_confirmed_sessions(&mut self) {
        let complete: Vec<[u8; 32]> = self
            .sessions
            .iter()
            .filter(|(_, ses)| ses.prs.len() as u32 == ses.count_for(MsgType::CM))
            .map(|(sid, _)| *sid)
            .collect();
        for sid in complete {
            let Some(ses) = self.sessions.remove(&sid) else {
                continue;
            };
            for hash in &ses.hashes {
                self.remove_message_by_hash(hash);
            }
            for pr_hash in &ses.prs {
                self.remove_message_by_hash(&pr_hash.0);
                if let Some(pr) = self.prs.get(&pr_hash.0).cloned() {
                    self.remove_pr(&pr);
                }
            }
        }
    }

    /// Remove sessions and messages belonging to a completed session
    /// that resulted in published or mined transactions (dcrd
    /// `RemoveConfirmedMixes`).
    pub fn remove_confirmed_mixes(&mut self, tx_hashes: &[Hash]) {
        for hash in tx_hashes {
            let Some(sid) = self.sessions_by_tx_hash.get(&hash.0).copied() else {
                continue;
            };
            self.remove_session_internal(sid, Some(*hash), true);
        }
    }

    /// Remove all pair requests that are spent by any transaction
    /// input (dcrd `RemoveSpentPRs`).
    ///
    /// dcrd hashes every transaction up front.  Here a transaction is
    /// hashed only when a session could match it and its inputs are
    /// scanned only when a pair request could match them, which finds
    /// the same sessions and pair requests: netsync calls this for both
    /// trees of every main-chain block, and throughout initial sync the
    /// pool is empty.
    pub fn remove_spent_prs(&mut self, txs: &[MsgTx]) {
        for tx in txs {
            if !self.sessions_by_tx_hash.is_empty() {
                let tx_hash = tx.tx_hash();
                if let Some(sid) = self.sessions_by_tx_hash.get(&tx_hash.0).copied() {
                    if self.sessions.contains_key(&sid) {
                        self.remove_strikes_for_mix(tx);
                    }
                    self.remove_session_internal(sid, Some(tx_hash), true);
                }
            }

            if self.out_points.is_empty() {
                continue;
            }
            for tx_in in &tx.tx_in {
                let Some(pr_hash) = self.out_points.get(&op_key(&tx_in.previous_out_point)) else {
                    continue;
                };
                if let Some(pr) = self.prs.get(&pr_hash.0).cloned() {
                    self.remove_pr(&pr);
                }
            }
        }
    }

    /// Whether a transaction that is not known to be the mix tx for
    /// any confirmed session spends a current pair request UTXO (dcrd
    /// `NonMixSpendsPR`).
    ///
    /// The inputs are scanned before the transaction is hashed, the
    /// reverse of dcrd's order: the answer is the same, and the hash is
    /// only needed for the rare transaction that spends one.
    pub fn non_mix_spends_pr(&self, tx: &MsgTx) -> bool {
        let spends_pr = tx.tx_in.iter().any(|tx_in| {
            self.out_points
                .contains_key(&op_key(&tx_in.previous_out_point))
        });
        spends_pr && !self.sessions_by_tx_hash.contains_key(&tx.tx_hash().0)
    }

    /// The most recently received run-0 KE messages by a peer that
    /// reference PRs of a particular pairing and epoch (dcrd
    /// `ReceiveKEsByPairing`).
    pub fn receive_kes_by_pairing(&self, pairing: &[u8], epoch: u64) -> Vec<MsgMixKeyExchange> {
        let mut kes = Vec::new();
        for (id, ke) in &self.latest_ke {
            if ke.epoch != epoch {
                continue;
            }
            let Some(hashes) = self.messages_by_identity.get(id) else {
                continue;
            };
            let Some(pr) = self.prs.get(&hashes[0].0) else {
                continue;
            };
            if pr.pairing() == pairing {
                kes.push(ke.clone());
            }
        }
        kes
    }

    /// Collect the messages currently accepted for a session (dcrd
    /// `Receive`, which additionally blocks until all expected
    /// messages arrive; this synchronous port matches dcrd's
    /// pre-cancelled-context behavior of returning immediately, the
    /// path dcrd's misbehavior observer takes).  This port's observer
    /// reads the senders through `session_senders` instead, and nothing
    /// in the daemon calls this.
    pub fn receive(&self, r: &mut Received) -> Result<(), PoolError> {
        let ses = self
            .sessions
            .get(&r.sid)
            .ok_or_else(|| PoolError::Other(format!("unknown session {}", hex(&r.sid))))?;

        let mut cap_slices = 0;
        for has in [
            r.kes.is_some(),
            r.cts.is_some(),
            r.srs.is_some(),
            r.dcs.is_some(),
            r.cms.is_some(),
            r.fps.is_some(),
            r.rss.is_some(),
        ] {
            if has {
                cap_slices += 1;
            }
        }
        if cap_slices != 1 && !r.receive_all {
            return Err(PoolError::Other(
                "mixpool: exactly one Received slice must have non-zero capacity".into(),
            ));
        }

        let mut err = Ok(());
        for hash in &ses.hashes {
            let Some(e) = self.pool.get(hash) else {
                continue;
            };
            match &e.msg {
                PoolMessage::KE(m) => {
                    if let Some(kes) = &mut r.kes {
                        kes.push((**m).clone());
                    }
                }
                PoolMessage::CT(m) => {
                    if let Some(cts) = &mut r.cts {
                        cts.push(m.clone());
                    }
                }
                PoolMessage::SR(m) => {
                    if let Some(srs) = &mut r.srs {
                        srs.push(m.clone());
                    }
                }
                PoolMessage::DC(m) => {
                    if let Some(dcs) = &mut r.dcs {
                        dcs.push(m.clone());
                    }
                }
                PoolMessage::CM(m) => {
                    if let Some(cms) = &mut r.cms {
                        cms.push(m.clone());
                    }
                }
                PoolMessage::FP(m) => {
                    if let Some(fps) = &mut r.fps {
                        fps.push(m.clone());
                    }
                }
                PoolMessage::RS(m) => match &mut r.rss {
                    Some(rss) => rss.push(m.clone()),
                    None => err = Err(PoolError::SecretsRevealed),
                },
                PoolMessage::PR(_) => {}
            }
        }
        err
    }

    /// Limit the number of orphan mixing messages by evicting a
    /// subset of the existing orphans when adding a new one would
    /// cause it to overflow the max allowed (dcrd `limitNumOrphans`).
    fn limit_num_orphans(&mut self) {
        if self.orphans.len() < MAX_ORPHANS {
            return;
        }

        // Remove all of the orphans associated with each source in
        // descending count order until the pool has reached the
        // target maximum number of post-eviction orphans.
        let mut src_counters: HashMap<u64, i64> = HashMap::new();
        for o in self.orphans.values() {
            *src_counters.entry(o.src).or_default() += 1;
        }
        let mut src_counts: Vec<(u64, i64)> = src_counters.into_iter().collect();
        src_counts.sort_by_key(|(_, count)| core::cmp::Reverse(*count));
        let mut num_orphans = self.orphans.len() as u64;
        let mut idx = 0;
        while num_orphans > MAX_POST_EVICTION_ORPHANS as u64 && idx < src_counts.len() {
            let src_id = src_counts[idx].0;
            let max_to_evict = num_orphans - MAX_POST_EVICTION_ORPHANS as u64;
            let num_evicted = self.remove_orphans_by_source_id(src_id, max_to_evict);
            num_orphans -= num_evicted;
            idx += 1;
        }
    }

    /// Add the passed message to the orphan pool when it is not
    /// already present (dcrd `addOrphan`).
    fn add_orphan(&mut self, msg: &PoolMessage, hash: &[u8; 32], id: &IdPubKey, src: u64) {
        if let Some(by_id) = self.orphans_by_id.get(id)
            && by_id.contains_key(hash)
        {
            // Already an orphan.
            return;
        }

        self.limit_num_orphans();

        let orphan = Arc::new(OrphanMsg {
            message: msg.clone(),
            src,
            accepted: (self.mono_fn)(),
        });
        self.orphans.insert(*hash, orphan.clone());
        self.orphans_by_id
            .entry(*id)
            .or_default()
            .insert(*hash, orphan);
    }

    /// Accept a mixing message to the pool (dcrd `AcceptMessage`).
    ///
    /// Messages must contain the mixing participant's identity and a
    /// valid signature committing to all non-signature fields.  PR
    /// messages will not be accepted if they reference an unknown
    /// UTXO or if not enough fee is contributed; any other message
    /// will not be accepted if it references previous messages that
    /// are not recorded by the pool.
    ///
    /// All newly accepted messages, including any orphans that were
    /// processed after processing missing previous messages, are
    /// returned.
    pub fn accept_message(
        &mut self,
        msg: &PoolMessage,
        src: u64,
        mempool_spent: MempoolSpent<'_>,
    ) -> Result<Vec<PoolMessage>, PoolError> {
        let accepted = self.accept_inner(msg, None, src, mempool_spent)?;
        Ok(accepted
            .into_iter()
            .map(HashedMessage::into_message)
            .collect())
    }

    /// [`accept_message`](Pool::accept_message) for a message whose hash
    /// was worked out before the pool's guard was taken, returning the
    /// accepted messages with their hashes.  This is the daemon's intake
    /// path: nothing here re-serializes the message, and a signature the
    /// caller already verified (see [`Pool::needs_signature_check`]) is
    /// not verified again.
    pub fn accept_hashed(
        &mut self,
        msg: &HashedMessage,
        src: u64,
        mempool_spent: MempoolSpent<'_>,
    ) -> Result<Vec<HashedMessage>, PoolError> {
        self.accept_inner(&msg.msg, Some(msg), src, mempool_spent)
    }

    /// Whether dcrd's `AcceptMessage` would go on to verify the message's
    /// signature: it is a run-0 message with a hash, and the pool has not
    /// already accepted it (`mixing/mixpool/mixpool.go:1188-1214`, whose
    /// already-accepted check runs under the read lock and returns before
    /// `VerifySignedMessage`).  The daemon asks this under a brief guard
    /// and verifies with the guard released, as dcrd does between its
    /// read and write locks; [`accept_hashed`](Pool::accept_hashed)
    /// repeats the checks under the guard, so a message another thread
    /// pooled in between costs only the one verify.
    pub fn needs_signature_check(&self, msg: &HashedMessage) -> bool {
        msg.msg.run() == 0
            && match &msg.hash {
                Ok(hash) => !self.have_message(hash),
                Err(_) => false,
            }
    }

    /// dcrd `AcceptMessage`.  `pre` carries the hash and the lazily
    /// verified signature when the caller already has the message
    /// hashed; otherwise both are derived here, at the points where dcrd
    /// derives them.
    fn accept_inner(
        &mut self,
        msg: &PoolMessage,
        pre: Option<&HashedMessage>,
        src: u64,
        mempool_spent: MempoolSpent<'_>,
    ) -> Result<Vec<HashedMessage>, PoolError> {
        if msg.run() != 0 {
            return Err(rule_other("nonzero reruns are unsupported"));
        }

        let hash = match pre {
            Some(pre) => pre.hash.clone()?,
            None => msg.mix_hash()?,
        };

        // Check if already accepted.
        if self.pool.contains_key(&hash.0) || self.prs.contains_key(&hash.0) {
            return Ok(Vec::new());
        }

        // Require message to be signed by the presented identity.
        let sig_valid = match pre {
            Some(pre) => pre.verify(),
            None => verify_signed_message(msg.as_mix_message()),
        };
        if !sig_valid {
            return Err(rule(RuleKind::InvalidSignature));
        }
        let id = msg.identity();

        let msgtype = match msg {
            PoolMessage::PR(pr) => {
                self.check_accept_pr(pr, mempool_spent)?;

                let accepted = self.accept_pr(pr, &hash, &id)?;
                if !accepted {
                    return Ok(Vec::new());
                }
                return Ok(self.reconsider_orphans(msg.clone(), &hash, &id));
            }
            PoolMessage::KE(ke) => {
                self.check_accept_ke(ke)?;

                let accepted = self.accept_ke(ke, &hash, &id, src)?;
                if !accepted {
                    return Ok(Vec::new());
                }
                return Ok(self.reconsider_orphans(msg.clone(), &hash, &id));
            }
            PoolMessage::CT(ct) => {
                check_ct_limits(ct)?;
                MsgType::CT
            }
            PoolMessage::SR(sr) => {
                check_sr_limits(sr)?;
                MsgType::SR
            }
            PoolMessage::DC(dc) => {
                check_dc_limits(dc)?;
                MsgType::DC
            }
            PoolMessage::CM(cm) => {
                check_cm_limits(cm)?;
                MsgType::CM
            }
            PoolMessage::FP(fp) => {
                check_fp_limits(fp)?;
                MsgType::FP
            }
            PoolMessage::RS(rs) => {
                check_rs_limits(rs)?;
                MsgType::RS
            }
        };

        let Some(sid) = msg.sid() else {
            return Err(rule(RuleKind::InvalidSessionID));
        };

        // Check that a message from this identity does not conflict
        // with a different message of the same type in the session.
        let mut have_ke = false;
        if let Some(hashes) = self.messages_by_identity.get(&id) {
            for prev_hash in hashes {
                let Some(e) = self.pool.get(&prev_hash.0) else {
                    continue;
                };
                if e.msgtype == msgtype && e.msg.sid() == Some(sid) {
                    return Err(rule_other(format!(
                        "message {} by identity {} in session {} conflicts with \
                         already accepted message {}",
                        hash,
                        hex(&id),
                        hex(&sid),
                        prev_hash
                    )));
                }
                if !have_ke && e.msgtype == MsgType::KE && e.msg.sid() == Some(sid) {
                    have_ke = true;
                }
            }
        }
        // Save as an orphan if their KE is not (yet) accepted.
        if !have_ke {
            self.add_orphan(msg, &hash.0, &id, src);
            return Ok(Vec::new());
        }

        // dcrd `38811b0b` (`mixing/mixpool/mixpool.go:1333-1335`).
        self.check_identity_message_limit(&id)?;

        if !self.sessions.contains_key(&sid) {
            return Err(rule_other(format!(
                "{msgtype} {hash} belongs to unknown session {}",
                hex(&sid)
            )));
        }

        self.accept_entry(msg.clone(), msgtype, &hash, &id, &sid);
        Ok(vec![HashedMessage::accepted(msg.clone(), hash)])
    }

    /// Remove a pair request message and all other messages and
    /// sessions that the peer sent and was involved in (dcrd
    /// `removePR`).
    fn remove_pr(&mut self, pr: &MsgMixPairReq) {
        let Ok(pr_hash) = pr.mix_hash() else {
            return;
        };

        self.prs.remove(&pr_hash.0);
        self.recent_mix_msgs
            .put(pr_hash.0, Arc::new(PoolMessage::PR(pr.clone())));

        let hashes = self
            .messages_by_identity
            .get(&pr.identity)
            .cloned()
            .unwrap_or_default();
        for hash in hashes {
            let ke_sid = match self.pool.get(&hash.0) {
                Some(e) => match &e.msg {
                    PoolMessage::KE(ke) => Some(ke.session_id),
                    _ => None,
                },
                None => continue,
            };
            if let Some(sid) = ke_sid {
                self.remove_session_internal(sid, None, false);
            }
            self.remove_message_by_hash(&hash.0);
        }
        self.messages_by_identity.remove(&pr.identity);
        self.latest_ke.remove(&pr.identity);
        let orphan_hashes: Vec<[u8; 32]> = self
            .orphans_by_id
            .get(&pr.identity)
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default();
        for orphan_hash in orphan_hashes {
            self.remove_orphan(&orphan_hash, &pr.identity);
        }
        // Match dcrd `removePR` unconditionally removing each PR outpoint
        // (pinned by `mixpool_vectors.txt`).
        for utxo in &pr.utxos {
            self.out_points.remove(&op_key(&utxo.out_point));
        }
    }

    fn check_accept_pr(
        &self,
        pr: &MsgMixPairReq,
        mempool_spent: MempoolSpent<'_>,
    ) -> Result<(), PoolError> {
        check_pr_limits(pr)?;

        let mut input_value = pr.input_value;
        if let Some(change) = &pr.change {
            if change.value < 0 || is_dust_amount(change.value, P2PKHV0_PK_SCRIPT_SIZE, FEE_RATE) {
                return Err(rule(RuleKind::ChangeDust));
            }

            if change.value > input_value {
                return Err(rule(RuleKind::LowInput));
            }
            input_value -= change.value;

            if change.version != 0 {
                return Err(rule_other("unrecognized script version"));
            }
            if change.version == 0
                && !stdscript::is_pub_key_hash_script_v0(&change.pk_script)
                && !stdscript::is_script_hash_script_v0(&change.pk_script)
            {
                return Err(rule(RuleKind::InvalidScript));
            }
        }
        if pr.utxos.is_empty() {
            // Require at least one utxo.
            return Err(rule(RuleKind::MissingUTXOs));
        }
        if pr.message_count == 0 {
            // Require at least one mixed message.
            return Err(rule(RuleKind::InvalidMessageCount));
        }
        if is_dust_amount(pr.mix_amount, P2PKHV0_PK_SCRIPT_SIZE, FEE_RATE) {
            return Err(rule(RuleKind::MixDust));
        }
        // Go's int64 product wraps; a negative mix amount the dust check
        // above lets through (its product wraps too) can overflow here.
        if input_value < i64::from(pr.message_count).wrapping_mul(pr.mix_amount) {
            return Err(rule(RuleKind::InvalidTotalMixAmount));
        }

        // Check that expiry has not been reached, nor that it is too
        // far into the future.  This limits replay attacks.
        let (_, cur_height) = self.blockchain.current_tip();
        let max_expiry = max_expiry(cur_height as u32, self.blockchain.chain_params());
        if cur_height as u32 >= pr.expiry {
            return Err(rule_other("message has expired"));
        }
        if pr.expiry > max_expiry {
            return Err(rule_other("expiry is too far into future"));
        }

        // Require known script classes.
        if pr.script_class != SCRIPT_CLASS_P2PKH_V0 {
            return Err(rule_other("unsupported mixing script class"));
        }

        // Require enough fee contributed from this mixing participant.
        check_fee(pr, self.fee_rate)?;

        // Check that UTXOs exist, have confirmations, the sum of UTXO
        // values matches the input value, and proof of ownership is
        // valid.
        let mut total_value = 0i64;
        let mut outpoints: HashSet<OutPointKey> = HashSet::new();
        for utxo in &pr.utxos {
            if !outpoints.insert(op_key(&utxo.out_point)) {
                return Err(rule(RuleKind::InvalidUTXOProof));
            }

            if !utxo.script.is_empty() {
                return Err(rule_other("P2SH inputs are unsupported"));
            }

            if let Some(fetcher) = &self.utxo_fetcher {
                // dcrd asks the memory pool before the chain
                // (`server.go:3752-3754`) and returns a nil entry when it
                // answers yes, which `mixpool.go:1468` folds into the
                // same rejection as a spent one.  A pair request whose
                // output an unmined transaction already spends is
                // therefore refused rather than pooled and relayed.
                if mempool_spent(&utxo.out_point) {
                    return Err(rule_other(format!(
                        "output {} is not unspent",
                        op_string(&utxo.out_point)
                    )));
                }
                let entry = fetcher
                    .fetch_utxo_entry(&utxo.out_point)
                    .map_err(PoolError::UtxoFetch)?;
                if entry.is_spent() {
                    return Err(rule_other(format!(
                        "output {} is not unspent",
                        op_string(&utxo.out_point)
                    )));
                }
                let height = entry.block_height();
                if !confirmed(MINCONF, height, cur_height) {
                    return Err(rule_other(format!(
                        "output {} is unconfirmed",
                        op_string(&utxo.out_point)
                    )));
                }
                if entry.script_version() != 0 {
                    return Err(rule_other(format!(
                        "output {} does not use script version 0",
                        op_string(&utxo.out_point)
                    )));
                }

                // Check proof of key ownership and ability to sign
                // coinjoin inputs.
                let extract: fn(&[u8]) -> Option<&[u8]> = match utxo.opcode {
                    0 => stdscript::extract_pub_key_hash_v0,
                    dcroxide_txscript::OP_SSGEN => stdscript::extract_stake_gen_pub_key_hash_v0,
                    dcroxide_txscript::OP_SSRTX => {
                        stdscript::extract_stake_revocation_pub_key_hash_v0
                    }
                    dcroxide_txscript::OP_TGEN => stdscript::extract_treasury_gen_pub_key_hash_v0,
                    _ => {
                        return Err(rule_other(format!(
                            "unsupported output script for UTXO {}",
                            op_string(&utxo.out_point)
                        )));
                    }
                };
                let valid = validate_owner_proof_p2pkh_v0(
                    extract,
                    entry.pk_script(),
                    &utxo.pub_key,
                    &utxo.signature,
                    pr.expires(),
                );
                if !valid {
                    return Err(rule(RuleKind::InvalidUTXOProof));
                }

                let amt = entry.amount();
                if amt <= 0 {
                    return Err(rule(RuleKind::InvalidUTXOProof));
                }
                total_value = total_value
                    .checked_add(amt)
                    .ok_or_else(|| rule(RuleKind::InvalidUTXOProof))?;
            }
        }
        if self.utxo_fetcher.is_some() && total_value != pr.input_value {
            return Err(rule(RuleKind::InvalidUTXOProof));
        }

        Ok(())
    }

    fn accept_pr(
        &mut self,
        pr: &MsgMixPairReq,
        hash: &Hash,
        id: &IdPubKey,
    ) -> Result<bool, PoolError> {
        // Check if already accepted.
        if self.prs.contains_key(&hash.0) {
            return Ok(false);
        }

        // Discourage identity reuse.  PRs should be the first message
        // sent by this identity, and there should only be one PR per
        // identity.
        if self
            .messages_by_identity
            .get(id)
            .is_some_and(|v| !v.is_empty())
        {
            return Err(rule_other("identity reused for a PR message"));
        }

        // Only accept PRs that double spend outpoints if they expire
        // later than existing PRs.  Otherwise, reject this PR message.
        for utxo in &pr.utxos {
            let Some(other_pr_hash) = self.out_points.get(&op_key(&utxo.out_point)) else {
                continue;
            };
            let Some(other_pr) = self.prs.get(&other_pr_hash.0) else {
                continue;
            };
            if other_pr.expiry >= pr.expiry {
                return Err(rule_other(
                    "PR double spends outpoints of already-accepted PR message \
                     without increasing expiry",
                ));
            }
        }

        // Accept the PR.
        self.prs.insert(hash.0, pr.clone());
        for utxo in &pr.utxos {
            self.out_points.insert(op_key(&utxo.out_point), *hash);
        }
        self.messages_by_identity.insert(*id, vec![*hash]);

        self.merge_accepted_pr_strikes(pr);

        Ok(true)
    }

    /// Reconsider any messages that are currently saved as orphans
    /// due to a missing previous PR message (in the case of KE
    /// orphans) or missing the identity's KE in a matching session
    /// (for all other messages) (dcrd `reconsiderOrphans`).
    ///
    /// Un-orphaned messages other than key exchanges are held to
    /// dcrd's [`MAX_MESSAGES_PER_IDENTITY`] first, as there, and then to
    /// the direct path's one-message-per-type rule, which dcrd does not
    /// apply here; see [`MAX_KES_PER_IDENTITY`].
    fn reconsider_orphans(
        &mut self,
        accepted: PoolMessage,
        hash: &Hash,
        id: &IdPubKey,
    ) -> Vec<HashedMessage> {
        let mut accepted_messages = vec![HashedMessage::accepted(accepted.clone(), *hash)];

        let mut kes: Vec<MsgMixKeyExchange> = Vec::new();
        if let PoolMessage::KE(ke) = &accepted {
            kes.push((**ke).clone());
        }

        // If the accepted message was a PR, there may be KE orphans
        // that can be accepted now.
        if let PoolMessage::PR(_) = &accepted {
            let pr_hash = *hash;
            // The orphan's key is its hash, which dcrd reads from the
            // message's cache (`orphanKE.Hash()`).
            let orphan_kes: Vec<([u8; 32], MsgMixKeyExchange, u64)> = self
                .orphans_by_id
                .get(id)
                .map(|by_id| {
                    by_id
                        .iter()
                        .filter_map(|(orphan_hash, o)| match &o.message {
                            PoolMessage::KE(ke) if ke.seen_prs.contains(&pr_hash) => {
                                Some((*orphan_hash, (**ke).clone(), o.src))
                            }
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();

            for (orphan_ke_hash, orphan_ke, src) in orphan_kes {
                let orphan_ke_hash = Hash(orphan_ke_hash);
                match self.accept_ke(&orphan_ke, &orphan_ke_hash, &orphan_ke.identity, src) {
                    Ok(_) => {}
                    Err(_) => continue,
                }

                kes.push(orphan_ke.clone());
                self.remove_orphan(&orphan_ke_hash.0, id);

                accepted_messages.push(HashedMessage::accepted(
                    PoolMessage::KE(Box::new(orphan_ke)),
                    orphan_ke_hash,
                ));
            }
            if self.orphans_by_id.get(id).is_none_or(|m| m.is_empty()) {
                return accepted_messages;
            }
        }

        // For any KE that has been accepted following reconsideration
        // after accepting a PR, other orphan messages may be
        // potentially accepted as well.
        for ke in kes {
            if !self.sessions.contains_key(&ke.session_id) {
                continue;
            }

            // Earliest received first, so the one-per-type rule below
            // keeps the message the direct path would have kept; the
            // hash breaks ties.
            let mut orphan_entries: Vec<(i64, [u8; 32], PoolMessage)> = self
                .orphans_by_id
                .get(id)
                .map(|by_id| {
                    by_id
                        .iter()
                        .filter(|(_, o)| o.message.sid() == Some(ke.session_id))
                        .map(|(hash, o)| (o.accepted, *hash, o.message.clone()))
                        .collect()
                })
                .unwrap_or_default();
            orphan_entries.sort_by_key(|e| (e.0, e.1));

            // The message types this identity already holds in the
            // session (the direct path's conflict check, `accept_message`).
            let mut held = [false; 7];
            if let Some(hashes) = self.messages_by_identity.get(id) {
                for e in hashes.iter().filter_map(|h| self.pool.get(&h.0)) {
                    if e.sid == ke.session_id {
                        held[e.msgtype as usize] = true;
                    }
                }
            }

            for (_, orphan_hash, orphan) in orphan_entries {
                // dcrd's type switch has no key exchange case: an
                // orphan KE sharing the session ID falls to `default`,
                // is logged, and stays an orphan until its own PR
                // arrives and `accept_ke` judges it.
                let msgtype = match orphan.msgtype() {
                    None | Some(MsgType::KE) => continue,
                    Some(msgtype) => msgtype,
                };

                // An identity at its message limit leaves the orphan where
                // it is (dcrd `38811b0b`,
                // `mixing/mixpool/mixpool.go:1641-1644`).  Checked before
                // the port's own drop below, so the two agree whenever the
                // limit decides.
                if self.identity_at_message_limit(id) {
                    continue;
                }

                // A second message of a type the identity already holds
                // in this session is what the direct path refuses as a
                // conflict; drop it rather than pool it.
                if held[msgtype as usize] {
                    self.remove_orphan(&orphan_hash, id);
                    continue;
                }
                held[msgtype as usize] = true;

                self.accept_entry(
                    orphan.clone(),
                    msgtype,
                    &Hash(orphan_hash),
                    id,
                    &ke.session_id,
                );

                accepted_messages.push(HashedMessage::accepted(orphan, Hash(orphan_hash)));
                self.remove_orphan(&orphan_hash, id);
            }
            if self.orphans_by_id.get(id).is_none_or(|m| m.is_empty()) {
                return accepted_messages;
            }
        }

        accepted_messages
    }

    fn check_accept_ke(&self, ke: &MsgMixKeyExchange) -> Result<(), PoolError> {
        // Unlike the other message types, a key exchange has no limits
        // check: dcrd dropped its `MAX_PEERS` bound on the seen pair
        // requests in `6b65e0d1`, leaving the wire's 512
        // (`mixing/mixpool/mixpool.go:1669-1673`).  A wallet narrows a
        // larger pairing to `MAX_PEERS` only after the key exchanges
        // have agreed on it, so the bound had stalled those mixes.

        // Validate PR order and session ID.  These wrap the mixing
        // package's plain errors, which are not bannable, unlike the
        // pool's own named ErrInvalidSessionID.
        if let Err(err) = validate_session(ke) {
            return Err(rule_other(err.to_string()));
        }

        if ke.pos as usize >= ke.seen_prs.len() {
            return Err(rule(RuleKind::PeerPositionOutOfBounds));
        }

        // now.Add(earlyKEDuration).Before(time.Unix(int64(ke.Epoch), 0)),
        // compared in Go's internal seconds rather than as nanoseconds,
        // which would overflow for epochs past the year 2262.
        let now = (self.now_fn)();
        let epoch = ke.epoch as i64;
        if go_before_unix(now, EARLY_KE_DURATION_NANOS, epoch) {
            return Err(rule_other("KE received too early for stated epoch"));
        }

        // dcrd `3ce5cc41` and `874f6772`
        // (`mixing/mixpool/mixpool.go:1685-1692`): an epoch more than
        // twenty minutes past, or not on a whole minute, is refused.  An
        // epoch at or above 2**63 is a negative int64 there, in the far
        // past, and so too late; dcrd accepted it before.  Once both
        // gates pass, the epoch's internal seconds are within minutes of
        // now, so the minute rule is the Unix epoch's remainder by 60.
        if go_after_unix(now, -LATE_KE_DURATION_NANOS, epoch) {
            return Err(rule_other("KE received too late for stated epoch"));
        }
        if go_unix_off_minute(epoch) {
            return Err(rule_other("KE epoch is not a multiple of one minute"));
        }

        Ok(())
    }

    /// Whether an identity's message index has reached
    /// [`MAX_MESSAGES_PER_IDENTITY`] (dcrd's
    /// `len(p.messagesByIdentity[*id]) >= maxMessagesPerIdentity`).
    fn identity_at_message_limit(&self, id: &IdPubKey) -> bool {
        self.messages_by_identity.get(id).map_or(0, Vec::len) >= MAX_MESSAGES_PER_IDENTITY
    }

    /// dcrd's refusal of a message from an identity at its message
    /// limit.
    fn check_identity_message_limit(&self, id: &IdPubKey) -> Result<(), PoolError> {
        if self.identity_at_message_limit(id) {
            return Err(rule_other(format!(
                "identity {} has exceeded maximum message limit",
                hex(id)
            )));
        }
        Ok(())
    }

    /// The number of key exchange messages the pool currently holds
    /// for an identity; the quantity bounded by
    /// [`MAX_KES_PER_IDENTITY`].  Non-key-exchange messages are
    /// bounded by it too: every other message type is only accepted
    /// into a session the identity already has an accepted key
    /// exchange in, and at most one message of each type per identity
    /// and session, on the direct path and when un-orphaned alike
    /// (`reconsider_orphans`).
    fn identity_ke_count(&self, id: &IdPubKey) -> usize {
        let Some(hashes) = self.messages_by_identity.get(id) else {
            return 0;
        };
        hashes
            .iter()
            .filter(|hash| {
                self.pool
                    .get(&hash.0)
                    .is_some_and(|e| e.msgtype == MsgType::KE)
            })
            .count()
    }

    fn accept_ke(
        &mut self,
        ke: &MsgMixKeyExchange,
        hash: &Hash,
        id: &IdPubKey,
        src: u64,
    ) -> Result<bool, PoolError> {
        // Check if already accepted.
        if self.pool.contains_key(&hash.0) {
            return Ok(false);
        }

        // Check the KE does not conflict with an already accepted KE
        // message by the same identity for the same session (dcrd
        // `ffb42adf`, `mixing/mixpool/mixpool.go:1703-1722`).  A hash the
        // session records but the pool no longer holds, which only
        // `remove_message` leaves, is a plain error.  dcrd walks the
        // session's hashes in Go's map order and returns at the first of
        // either; here the hash smallest in internal byte order decides
        // (the bytes as held, the reverse of the displayed hex), so the
        // answer is fixed when both are present.
        if let Some(ses) = self.sessions.get(&ke.session_id) {
            let mut first: Option<(&[u8; 32], bool)> = None;
            for prev in &ses.hashes {
                let missing = match self.pool.get(prev) {
                    None => true,
                    Some(e) => match &e.msg {
                        PoolMessage::KE(ses_ke) if ses_ke.identity == ke.identity => false,
                        _ => continue,
                    },
                };
                if first.is_none_or(|(h, _)| prev < h) {
                    first = Some((prev, missing));
                }
            }
            if let Some((prev, missing)) = first {
                let prev = Hash(*prev);
                if missing {
                    return Err(PoolError::Other(format!(
                        "unknown message {prev} recorded by session {}",
                        hex(&ke.session_id)
                    )));
                }
                return Err(rule_other(format!(
                    "message {} by identity {} in session {} conflicts with \
                     already accepted message {}",
                    hash,
                    hex(id),
                    hex(&ke.session_id),
                    prev
                )));
            }
        }

        // dcrd `38811b0b` (`mixing/mixpool/mixpool.go:1724-1726`), before
        // the own pair request lookup: an identity at its message limit
        // cannot leave orphan key exchanges either.
        self.check_identity_message_limit(id)?;

        // While KEs are allowed to reference unknown PRs, they must
        // at least reference the PR submitted by their own identity.
        // If not, the KE is saved as an orphan and may be processed
        // later.  Of all PRs that are known, their pairing types must
        // be compatible.
        let mut missing_own_pr: Option<Hash> = None;
        let mut pairing: Option<Vec<u8>> = None;
        // The new session's expiry is the minimum expiry over the
        // referenced pair requests that are actually known, folded in as
        // the loop walks them (dcrd `acceptKE`, fixed in `d11ae7af`).
        let mut expiry = u32::MAX;
        for (i, seen_pr) in ke.seen_prs.iter().enumerate() {
            let Some(pr) = self.prs.get(&seen_pr.0) else {
                if i as u32 == ke.pos {
                    missing_own_pr = Some(*seen_pr);
                }
                continue;
            };
            expiry = expiry.min(pr.expires());
            if i as u32 == ke.pos && pr.identity != ke.identity {
                // This cannot be a bannable rule error: one peer may
                // have sent an orphan KE first, then another peer the
                // PR.
                return Err(rule_other(
                    "KE identity does not match own PR at unmixed position",
                ));
            }
            match &pairing {
                None => pairing = Some(pr.pairing()),
                Some(first) => {
                    if *first != pr.pairing() {
                        // Likewise not bannable: peers may relay a KE
                        // without knowing any but the identity's own
                        // PR.
                        return Err(rule_other("referenced PRs are incompatible"));
                    }
                }
            }
        }
        if let Some(missing) = missing_own_pr {
            self.add_orphan(&PoolMessage::KE(Box::new(ke.clone())), &hash.0, id, src);
            return Err(PoolError::MissingOwnPR(missing));
        }

        // Bound the sessions and pool entries a single identity can
        // hold at once (see MAX_KES_PER_IDENTITY; a divergence from
        // dcrd, which bounds them only through the identity's lifetime
        // message limit above).  This is not a bannable rule violation:
        // the peer that relayed the message is not necessarily the
        // identity that authored it, and the capacity is released again
        // by the expiry pass.
        if self.identity_ke_count(id) >= MAX_KES_PER_IDENTITY {
            return Err(rule_other(format!(
                "identity {} already has the maximum of {} accepted key exchanges",
                hex(id),
                MAX_KES_PER_IDENTITY
            )));
        }

        let sid = ke.session_id;

        // Create a session for the first KE, with the minimum expiry
        // folded above.  A KE that references no known pair request at
        // all leaves `u32::MAX`, which is dcrd's behaviour too — the
        // fold has nothing to reduce.
        self.sessions.entry(sid).or_insert_with(|| Session {
            sid,
            prs: ke.seen_prs.clone(),
            counts: [0; 7],
            hashes: HashSet::new(),
            expiry,
        });

        self.accept_entry(
            PoolMessage::KE(Box::new(ke.clone())),
            MsgType::KE,
            hash,
            id,
            &sid,
        );
        self.latest_ke.insert(*id, ke.clone());
        Ok(true)
    }

    fn accept_entry(
        &mut self,
        msg: PoolMessage,
        msgtype: MsgType,
        hash: &Hash,
        id: &IdPubKey,
        sid: &[u8; 32],
    ) {
        let Some(ses) = self.sessions.get_mut(sid) else {
            return;
        };
        ses.hashes.insert(hash.0);
        if let PoolMessage::CM(cm) = &msg {
            self.sessions_by_tx_hash.insert(cm.mix.tx_hash().0, *sid);
        }
        ses.increment_count_for(msgtype);

        let e = Entry {
            sid: *sid,
            recv_time: (self.now_fn)(),
            msg,
            msgtype,
        };
        let _ = e.recv_time;
        self.pool.insert(hash.0, e);
        self.messages_by_identity
            .entry(*id)
            .or_default()
            .push(*hash);
    }

    // ----------------------------------------------------------------
    // The misbehavior observer (dcrd `Observer`).
    // ----------------------------------------------------------------

    /// All key exchange messages that were received for a particular
    /// epoch from peers who formed sessions (as indicated by a
    /// received CT), and their pair requests (dcrd `activeInEpoch`,
    /// `mixing/mixpool/mixpool.go:810-868`).
    ///
    /// One pass over the pool gathers the epoch's key exchanges and the
    /// identity and session of every ciphertexts message, and a key
    /// exchange is kept when its own identity and session are among
    /// them (`70485d9e`).  A ciphertexts message is pooled under an
    /// identity exactly when its hash is in that identity's index, so
    /// this keeps what the earlier walk of each key exchange's index
    /// kept, without a pass over an identity's messages per key
    /// exchange.
    fn active_in_epoch(&self, epoch: u64) -> ActivePeers {
        let mut epoch_kes: Vec<&MsgMixKeyExchange> = Vec::new();
        let mut id_pairs: HashSet<(IdPubKey, [u8; 32])> = HashSet::new();
        for e in self.pool.values() {
            match e.msgtype {
                MsgType::KE => {
                    if let PoolMessage::KE(ke) = &e.msg
                        && ke.epoch == epoch
                    {
                        epoch_kes.push(ke);
                    }
                }
                MsgType::CT => {
                    id_pairs.insert((e.msg.identity(), e.sid));
                }
                _ => {}
            }
        }

        // Select only the key exchanges of peers that formed a session.
        let mut active_kes: HashMap<IdPubKey, Vec<MsgMixKeyExchange>> = HashMap::new();
        for ke in epoch_kes {
            if id_pairs.contains(&(ke.identity, ke.session_id)) {
                active_kes.entry(ke.identity).or_default().push(ke.clone());
            }
        }
        let mut active = HashMap::new();
        for pr in self.prs.values() {
            if let Some(kes) = active_kes.remove(&pr.identity) {
                active.insert(pr.identity, (pr.clone(), kes));
            }
        }

        active
    }

    /// Remove pair requests of unresponsive peers that did not
    /// provide any key exchange messages during the epoch in which a
    /// mix occurred (dcrd `RemoveUnresponsiveDuringEpoch`).
    pub fn remove_unresponsive_during_epoch(&mut self, prs: &[MsgMixPairReq], epoch: u64) {
        'pr_loop: for pr in prs {
            if let Some(hashes) = self.messages_by_identity.get(&pr.identity) {
                for msg_hash in hashes {
                    if let Some(e) = self.pool.get(&msg_hash.0)
                        && let PoolMessage::KE(ke) = &e.msg
                        && ke.epoch == epoch
                    {
                        continue 'pr_loop;
                    }
                }
            }

            self.remove_pr(pr);
        }
    }

    /// Check for timeout misbehavior in the previous epoch (dcrd
    /// `Observer.CheckPrevEpoch`; dcrd's `Run` drives this on the
    /// epoch ticker in a goroutine, which the daemon phase owns).
    pub fn check_prev_epoch(&mut self, prev_epoch: u64) -> Result<(), PoolError> {
        // Gather all attempted session formations, and those sessions
        // which ended in a pairings mix.
        let mut pairings: HashMap<Vec<u8>, HashMap<[u8; 32], Vec<MsgMixKeyExchange>>> =
            HashMap::new();
        let mut completed: HashMap<[u8; 32], Vec<MsgMixKeyExchange>> = HashMap::new();
        let mut pr_by_ke: HashMap<[u8; 32], MsgMixPairReq> = HashMap::new();
        let mut timed_out: HashMap<Vec<u8>, HashSet<IdPubKey>> = HashMap::new();
        let mut active = self.active_in_epoch(prev_epoch);
        let mut size_limited: HashMap<IdPubKey, Vec<u8>> = HashMap::new();

        for (pr, kes) in active.values() {
            let pairing = pr.pairing();
            let ses = pairings.entry(pairing).or_default();
            for ke in kes {
                ses.entry(ke.session_id).or_default().push(ke.clone());
                let Ok(ke_hash) = ke.mix_hash() else {
                    continue;
                };
                pr_by_ke.insert(ke_hash.0, pr.clone());
            }
        }

        for (pairing, ses) in &pairings {
            for (sid, ses_kes) in ses {
                // Sessions formed with fewer than the required
                // minimum peer count can't be used to discover
                // misbehavior.
                if (ses_kes.len() as u32) < MIN_PEERS {
                    continue;
                }

                // dcrd `Receive` with the CT, SR, DC, CM and RS slices
                // requested and its error ignored; see session_senders.
                let [cts, srs, dcs, cms, rss] = self.session_senders(sid);

                // When no ciphertext messages were received, a
                // session was not formed, and timeout can not be
                // observed.  Mark all peers in this session as
                // potentially size limited.
                if cts.is_empty() {
                    for ke in ses_kes {
                        size_limited.insert(ke.identity, pairing.clone());
                    }
                    continue;
                }

                // If secrets were revealed, then clients would have
                // blamed peers for non-timeout misbehavior, which is
                // out of scope for this observer.
                if !rss.is_empty() {
                    continue;
                }

                if cms.len() == ses_kes.len() {
                    completed.insert(*sid, ses_kes.clone());
                    continue;
                }

                // If a session was fully formed but later messages in
                // the protocol were never received, peers may have
                // intentionally timed out.  Don't blame peers if all
                // messages are missing.
                if ses_kes[0].seen_prs.len() != ses_kes.len() {
                    continue;
                }
                let mut ids: HashSet<IdPubKey> = ses_kes.iter().map(|ke| ke.identity).collect();
                if cts.is_empty() {
                    continue;
                } else if cts.len() < ses_kes.len() {
                    for id in &cts {
                        ids.remove(id);
                    }
                } else if srs.is_empty() {
                    continue;
                } else if srs.len() < ses_kes.len() {
                    for id in &srs {
                        ids.remove(id);
                    }
                } else if dcs.is_empty() {
                    continue;
                } else if dcs.len() < ses_kes.len() {
                    for id in &dcs {
                        ids.remove(id);
                    }
                } else if cms.is_empty() {
                    continue;
                } else if cms.len() < ses_kes.len() {
                    for id in &cms {
                        ids.remove(id);
                    }
                }
                let timed_out_ids = timed_out.entry(pairing.clone()).or_default();
                for id in ids {
                    timed_out_ids.insert(id);
                }
            }
        }

        // Remove identities that were included in a completed mix and
        // record the completed pairings.
        let mut completed_pairings: HashSet<Vec<u8>> = HashSet::new();
        for kes in completed.values() {
            for ke in kes {
                active.remove(&ke.identity);
            }
            let Ok(ke_hash) = kes[0].mix_hash() else {
                continue;
            };
            if let Some(pr) = pr_by_ke.get(&ke_hash.0) {
                completed_pairings.insert(pr.pairing());
            }
        }

        // Remove identities when no successful mix occurred for the
        // pairing, unless they timed out for the pairing.
        let ids: Vec<IdPubKey> = active.keys().copied().collect();
        for id in ids {
            let Some((_, kes)) = active.get(&id) else {
                continue;
            };
            let Ok(ke_hash) = kes[0].mix_hash() else {
                continue;
            };
            let Some(pr) = pr_by_ke.get(&ke_hash.0) else {
                continue;
            };
            let pairing = pr.pairing();
            if !completed_pairings.contains(&pairing) {
                if let Some(timed_out_ids) = timed_out.get(&pairing)
                    && timed_out_ids.contains(&id)
                {
                    continue;
                }
                active.remove(&id);
            }
        }

        // Remove identities that were in abandoned sessions exceeding
        // the mix limits, unless they also timed out.
        for (id, pairing) in &size_limited {
            if let Some(timed_out_ids) = timed_out.get(pairing)
                && timed_out_ids.contains(id)
            {
                continue;
            }
            active.remove(id);
        }

        self.update_strikes(prev_epoch, &active, &pr_by_ke, &completed);

        Ok(())
    }

    /// The senders of a session's pooled CT, SR, DC, CM and RS
    /// messages, in that order: what the observer reads from dcrd's
    /// `Receive` with those slices requested (`CheckPrevEpoch`).  It
    /// only counts the messages and reads their identities, so this
    /// collects the identities instead of copying every body, which
    /// [`receive`](Pool::receive) would do where dcrd appends pointers.
    /// An unknown session yields nothing, as the observer's ignored
    /// `Receive` error leaves its slices empty.
    fn session_senders(&self, sid: &[u8; 32]) -> [Vec<IdPubKey>; 5] {
        let mut senders: [Vec<IdPubKey>; 5] = Default::default();
        let Some(ses) = self.sessions.get(sid) else {
            return senders;
        };
        for hash in &ses.hashes {
            let Some(e) = self.pool.get(hash) else {
                continue;
            };
            let slot = match e.msgtype {
                MsgType::CT => 0,
                MsgType::SR => 1,
                MsgType::DC => 2,
                MsgType::CM => 3,
                MsgType::RS => 4,
                MsgType::KE | MsgType::FP => continue,
            };
            senders[slot].push(e.msg.identity());
        }
        senders
    }

    fn update_strikes(
        &mut self,
        epoch: u64,
        misbehaving: &ActivePeers,
        pr_by_ke: &HashMap<[u8; 32], MsgMixPairReq>,
        completed: &HashMap<[u8; 32], Vec<MsgMixKeyExchange>>,
    ) {
        // Add a strike for any active identity that was not included
        // in a completed mix last epoch.  Strikes are increased for
        // all UTXOs associated with the misbehaving identity; UTXO
        // sets sharing any outpoint establish common ownership and
        // merge.
        for (pr, _) in misbehaving.values() {
            let mut ss: Vec<StrikeSetRef> = Vec::new();
            for utxo in &pr.utxos {
                if let Some(s) = self.strikes.get(&op_key(&utxo.out_point))
                    && !ss.iter().any(|other| Arc::ptr_eq(other, s))
                {
                    ss.push(s.clone());
                }
            }
            let merged: StrikeSetRef = match ss.first() {
                Some(first) => {
                    for other in &ss[1..] {
                        let other_set = other.lock().expect("strike set poisoned");
                        let mut first_mut = first.lock().expect("strike set poisoned");
                        for op in &other_set.set {
                            first_mut.set.insert(*op);
                        }
                        let mut strikes = first_mut.strikes.clone();
                        strikes.extend_from_slice(&other_set.strikes);
                        first_mut.strikes = sort_uniq(strikes);
                    }
                    first.clone()
                }
                None => Arc::new(Mutex::new(StrikeSet {
                    set: HashSet::new(),
                    strikes: Vec::new(),
                })),
            };
            merged
                .lock()
                .expect("strike set poisoned")
                .strikes
                .push(epoch);
            for utxo in &pr.utxos {
                self.strikes.insert(op_key(&utxo.out_point), merged.clone());
            }
        }

        // Remove strikes for UTXOs spent by completed mixes.
        for kes in completed.values() {
            for ke in kes {
                let Ok(ke_hash) = ke.mix_hash() else {
                    continue;
                };
                let Some(pr) = pr_by_ke.get(&ke_hash.0) else {
                    continue;
                };
                for utxo in &pr.utxos {
                    self.strikes.remove(&op_key(&utxo.out_point));
                }
            }
        }

        // Remove strikes if none occurred in the past 24h.
        let cutoff = epoch.wrapping_sub(60 * 60 * 24);
        self.strikes.retain(|_, s| {
            let s = s.lock().expect("strike set poisoned");
            s.strikes.last().copied().unwrap_or_default() > cutoff
        });
    }

    /// Merge observed common UTXO ownership of newly-accepted PRs
    /// with current strikes recorded for an overlapping set of UTXOs,
    /// without adding any new strikes (dcrd
    /// `mergeAcceptedPRStrikes`).
    fn merge_accepted_pr_strikes(&mut self, pr: &MsgMixPairReq) {
        for utxo in &pr.utxos {
            let Some(s) = self.strikes.get(&op_key(&utxo.out_point)) else {
                continue;
            };
            let mut s = s.lock().expect("strike set poisoned");
            for other in &pr.utxos {
                s.set.insert(op_key(&other.out_point));
            }
            return;
        }
    }

    fn remove_strikes_for_mix(&mut self, tx: &MsgTx) {
        for tx_in in &tx.tx_in {
            self.strikes.remove(&op_key(&tx_in.previous_out_point));
        }
    }

    /// Whether any transaction in the block spends an output that was
    /// flagged as submitted by a misbehaving mixing peer (dcrd
    /// `MisbehavingBlock`).
    pub fn misbehaving_block(&self, block: &dcroxide_wire::MsgBlock) -> bool {
        block
            .transactions
            .iter()
            .chain(block.stransactions.iter())
            .any(|tx| self.misbehaving_tx_internal(tx))
    }

    /// Whether any transaction output was flagged as submitted by a
    /// misbehaving mixing peer (dcrd `MisbehavingTx`).
    pub fn misbehaving_tx(&self, tx: &MsgTx) -> bool {
        self.misbehaving_tx_internal(tx)
    }

    /// dcrd `misbehavingTx`, with the inputs scanned before the
    /// transaction is hashed: the answer is the same, and the hash is
    /// only needed for a transaction spending a flagged output.
    fn misbehaving_tx_internal(&self, tx: &MsgTx) -> bool {
        let flagged = tx.tx_in.iter().any(|tx_in| {
            self.strikes
                .get(&op_key(&tx_in.previous_out_point))
                .is_some_and(|s| {
                    s.lock().expect("strike set poisoned").strikes.len() >= STRIKE_LIMIT
                })
        });
        flagged && !self.sessions_by_tx_hash.contains_key(&tx.tx_hash().0)
    }

    /// A slice of pair request messages excluding any which spend
    /// previously-flagged misbehaving outputs (dcrd `ExcludePRs`).
    pub fn exclude_prs(&self, prs: &[MsgMixPairReq]) -> Vec<MsgMixPairReq> {
        let mut out = Vec::with_capacity(prs.len());
        'prs: for pr in prs {
            for utxo in &pr.utxos {
                let Some(s) = self.strikes.get(&op_key(&utxo.out_point)) else {
                    continue;
                };
                if s.lock().expect("strike set poisoned").strikes.len() >= STRIKE_LIMIT {
                    continue 'prs;
                }
            }
            out.push(pr.clone());
        }
        out
    }

    /// The strike counts per outpoint; exposed for tests.
    #[doc(hidden)]
    pub fn strike_counts(&self) -> Vec<(OutPoint, usize)> {
        self.strikes
            .iter()
            .map(|((hash, index, tree), s)| {
                (
                    OutPoint {
                        hash: Hash(*hash),
                        index: *index,
                        tree: *tree,
                    },
                    s.lock().expect("strike set poisoned").strikes.len(),
                )
            })
            .collect()
    }

    /// The sizes of every unbounded-by-construction map the pool
    /// keeps: pair requests, pool entries, orphans, sessions, tracked
    /// identities, and the total number of message hashes indexed by
    /// identity.  Exposed so tests can assert that the expiry pass
    /// actually reclaims.
    #[doc(hidden)]
    pub fn state_sizes(&self) -> (usize, usize, usize, usize, usize, usize) {
        (
            self.prs.len(),
            self.pool.len(),
            self.orphans.len(),
            self.sessions.len(),
            self.messages_by_identity.len(),
            self.messages_by_identity.values().map(Vec::len).sum(),
        )
    }

    /// The number of key exchanges the pool holds for an identity;
    /// exposed so tests can assert the [`MAX_KES_PER_IDENTITY`] cap.
    #[doc(hidden)]
    pub fn identity_key_exchange_count(&self, id: &[u8; 33]) -> usize {
        self.identity_ke_count(id)
    }

    /// The height currently latched for the scheduled expiry, zero
    /// when the pass has drained it; exposed so tests can assert that
    /// the daemon's epoch ticker actually drives the pass.
    #[doc(hidden)]
    pub fn scheduled_expire_height(&self) -> u32 {
        self.expire_height
    }

    /// A snapshot of the internal state; exposed for tests.
    #[doc(hidden)]
    #[allow(clippy::type_complexity)]
    pub fn state_snapshot(
        &self,
    ) -> (
        Vec<[u8; 32]>,
        Vec<([u8; 32], MsgType, [u8; 32])>,
        Vec<[u8; 32]>,
        Vec<([u8; 32], u32, Vec<u32>, usize)>,
        usize,
        usize,
    ) {
        let prs = self.prs.keys().copied().collect();
        let pool = self
            .pool
            .iter()
            .map(|(hash, e)| (*hash, e.msgtype, e.sid))
            .collect();
        let orphans = self.orphans.keys().copied().collect();
        let sessions = self
            .sessions
            .values()
            .map(|ses| (ses.sid, ses.expiry, ses.counts.to_vec(), ses.hashes.len()))
            .collect();
        (
            prs,
            pool,
            orphans,
            sessions,
            self.out_points.len(),
            self.latest_ke.len(),
        )
    }
}

/// The result carrier for [`Pool::receive`] (dcrd `Received`): fields
/// set to `Some` indicate which message types to collect, mirroring
/// dcrd's non-nil slices.  Unless `receive_all` is set, exactly one
/// field must be `Some`.
pub struct Received {
    /// The session to receive messages for.
    pub sid: [u8; 32],
    /// Collected key exchanges.
    pub kes: Option<Vec<MsgMixKeyExchange>>,
    /// Collected ciphertexts.
    pub cts: Option<Vec<MsgMixCiphertexts>>,
    /// Collected slot reservations.
    pub srs: Option<Vec<MsgMixSlotReserve>>,
    /// Collected DC-net broadcasts.
    pub dcs: Option<Vec<MsgMixDCNet>>,
    /// Collected confirmations.
    pub cms: Option<Vec<MsgMixConfirm>>,
    /// Collected factored polynomials.
    pub fps: Option<Vec<MsgMixFactoredPoly>>,
    /// Collected revealed secrets.
    pub rss: Option<Vec<MsgMixSecrets>>,
    /// Collect every message type.
    pub receive_all: bool,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn op_string(op: &OutPoint) -> String {
    format!("{}:{}", op.hash, op.index)
}

fn validate_owner_proof_p2pkh_v0(
    extract: fn(&[u8]) -> Option<&[u8]>,
    pkscript: &[u8],
    pubkey: &[u8],
    sig: &[u8],
    expires: u32,
) -> bool {
    let pubkey_hash160 = hash160(pubkey);
    if extract(pkscript) != Some(&pubkey_hash160[..]) {
        return false;
    }

    validate_secp256k1_p2pkh(pubkey, sig, expires)
}

fn confirmed(min_conf: i64, tx_height: i64, cur_height: i64) -> bool {
    confirms(tx_height, cur_height) >= min_conf
}

fn confirms(tx_height: i64, cur_height: i64) -> i64 {
    if tx_height == -1 || tx_height > cur_height {
        0
    } else {
        cur_height - tx_height + 1
    }
}

/// Whether a transaction output value and script length would cause
/// the output to be considered dust (dcrd mixpool `isDustAmount`).
fn is_dust_amount(amount: i64, script_size: usize, relay_fee_per_kb: i64) -> bool {
    let total_size = 8 + 2 + var_int_serialize_size(script_size as u64) + script_size + 165;

    amount.wrapping_mul(1000) / (3 * total_size as i64) < relay_fee_per_kb
}

fn check_fee(pr: &MsgMixPairReq, fee_rate: i64) -> Result<(), PoolError> {
    // Go's int64 arithmetic wraps, and an input value near the maximum
    // less a negative total mix amount overflows.
    let mut fee = pr
        .input_value
        .wrapping_sub(i64::from(pr.message_count).wrapping_mul(pr.mix_amount));
    if let Some(change) = &pr.change {
        fee = fee.wrapping_sub(change.value);
    }

    let estimated_size = estimate_p2pkh_v0_serialize_size(
        pr.utxos.len(),
        pr.message_count as usize,
        pr.change.is_some(),
    );
    let required_fee = fee_for_serialize_size(fee_rate, estimated_size);
    if fee < required_fee {
        return Err(rule(RuleKind::LowInput));
    }
    let max_fee = fee_for_serialize_size(
        fee_rate,
        estimated_size.wrapping_mul(MAX_RELAY_FEE_MULTIPLIER as usize),
    );
    if fee > max_fee {
        return Err(rule(RuleKind::HighFee));
    }

    Ok(())
}

fn fee_for_serialize_size(relay_fee_per_kb: i64, tx_serialize_size: usize) -> i64 {
    let mut fee = relay_fee_per_kb.wrapping_mul(tx_serialize_size as i64) / 1000;

    if fee == 0 && relay_fee_per_kb > 0 {
        fee = relay_fee_per_kb;
    }

    const MAX_AMOUNT: i64 = 21_000_000 * 100_000_000;
    if !(0..=MAX_AMOUNT).contains(&fee) {
        fee = MAX_AMOUNT;
    }

    fee
}

const REDEEM_P2PKHV0_SIG_SCRIPT_SIZE: usize = 1 + 73 + 1 + 33;
const P2PKHV0_PK_SCRIPT_SIZE: usize = 1 + 1 + 1 + 20 + 1 + 1;

fn estimate_p2pkh_v0_serialize_size(inputs: usize, outputs: usize, has_change: bool) -> usize {
    // Sum the estimated sizes of the inputs and outputs.
    let tx_ins_size = inputs * estimate_input_size(REDEEM_P2PKHV0_SIG_SCRIPT_SIZE);
    let tx_outs_size = outputs * estimate_output_size(P2PKHV0_PK_SCRIPT_SIZE);

    let mut outputs = outputs;
    let mut change_size = 0;
    if has_change {
        change_size = estimate_output_size(P2PKHV0_PK_SCRIPT_SIZE);
        outputs += 1;
    }

    // 12 additional bytes are for version, locktime and expiry.
    12 + (2 * var_int_serialize_size(inputs as u64))
        + var_int_serialize_size(outputs as u64)
        + tx_ins_size
        + tx_outs_size
        + change_size
}

/// The worst case serialize size estimate for a tx input (dcrd
/// mixpool `estimateInputSize`).
fn estimate_input_size(script_size: usize) -> usize {
    32 + 4 + 1 + 8 + 4 + 4 + var_int_serialize_size(script_size as u64) + script_size + 4
}

/// The worst case serialize size estimate for a tx output (dcrd
/// mixpool `estimateOutputSize`).
fn estimate_output_size(script_size: usize) -> usize {
    8 + 2 + var_int_serialize_size(script_size as u64) + script_size
}

fn check_pr_limits(pr: &MsgMixPairReq) -> Result<(), PoolError> {
    if pr.mix_amount > MAX_MIX_AMOUNT {
        return Err(rule_other(format!(
            "mixed output value {} exceeds max {}",
            pr.mix_amount, MAX_MIX_AMOUNT
        )));
    }
    if pr.message_count > MAX_MCOUNT {
        return Err(rule_other(format!(
            "message count {} exceeds max {}",
            pr.message_count, MAX_MCOUNT
        )));
    }

    Ok(())
}

fn check_ct_limits(ct: &MsgMixCiphertexts) -> Result<(), PoolError> {
    if ct.ciphertexts.len() as u32 > MAX_PEERS {
        return Err(rule_other(format!(
            "{} ciphertexts exceeds max peers {}",
            ct.ciphertexts.len(),
            MAX_PEERS
        )));
    }
    if ct.seen_key_exchanges.len() as u32 > MAX_PEERS {
        return Err(rule_other(format!(
            "{} referenced KEs exceeds max peers {}",
            ct.seen_key_exchanges.len(),
            ct.ciphertexts.len()
        )));
    }

    Ok(())
}

fn check_sr_limits(sr: &MsgMixSlotReserve) -> Result<(), PoolError> {
    if sr.dc_mix.len() as u32 > MAX_MCOUNT {
        return Err(rule_other(format!(
            "outer DC-mix dimension size {} exceeds max message count {}",
            sr.dc_mix.len(),
            MAX_MCOUNT
        )));
    }
    for row in &sr.dc_mix {
        if row.len() as u32 > MAX_MTOT {
            return Err(rule_other(format!(
                "inner DC-mix dimension size {} exceeds max session message total {}",
                row.len(),
                MAX_MTOT
            )));
        }
    }
    if sr.seen_ciphertexts.len() as u32 > MAX_PEERS {
        return Err(rule_other(format!(
            "{} referenced CTs exceeds max peers {}",
            sr.seen_ciphertexts.len(),
            MAX_PEERS
        )));
    }

    Ok(())
}

fn check_dc_limits(dc: &MsgMixDCNet) -> Result<(), PoolError> {
    if dc.dc_net.len() as u32 > MAX_MCOUNT {
        return Err(rule_other(format!(
            "outer DC-net dimension size {} exceeds max message count {}",
            dc.dc_net.len(),
            MAX_MCOUNT
        )));
    }
    for vect in &dc.dc_net {
        if vect.len() as u32 > MAX_MTOT {
            return Err(rule_other(format!(
                "inner DC-net dimension size {} exceeds max session message total {}",
                vect.len(),
                MAX_MTOT
            )));
        }
    }
    if dc.seen_slot_reserves.len() as u32 > MAX_PEERS {
        return Err(rule_other(format!(
            "{} referenced SRs exceeds max peers {}",
            dc.seen_slot_reserves.len(),
            MAX_PEERS
        )));
    }

    Ok(())
}

fn check_cm_limits(cm: &MsgMixConfirm) -> Result<(), PoolError> {
    let sz = cm.mix.serialize_size();
    if sz as u32 > MAX_MIX_TX_SERIALIZE_SIZE {
        return Err(rule_other(format!(
            "mix transaction serialize size {sz} exceeds maximum size {MAX_MIX_TX_SERIALIZE_SIZE}"
        )));
    }
    if cm.seen_dc_nets.len() as u32 > MAX_PEERS {
        return Err(rule_other(format!(
            "{} referenced DCs exceeds max peers {}",
            cm.seen_dc_nets.len(),
            MAX_PEERS
        )));
    }

    Ok(())
}

fn check_fp_limits(fp: &MsgMixFactoredPoly) -> Result<(), PoolError> {
    if fp.roots.len() as u32 > MAX_MTOT {
        return Err(rule_other(format!(
            "{} solved roots exceeds max session message total {}",
            fp.roots.len(),
            MAX_MTOT
        )));
    }
    if fp.seen_slot_reserves.len() as u32 > MAX_PEERS {
        return Err(rule_other(format!(
            "{} referenced SRs exceeds max peers {}",
            fp.seen_slot_reserves.len(),
            MAX_PEERS
        )));
    }

    Ok(())
}

fn check_rs_limits(rs: &MsgMixSecrets) -> Result<(), PoolError> {
    if rs.slot_reserve_msgs.len() as u32 > MAX_MCOUNT {
        return Err(rule_other(format!(
            "{} unpadded SR messages exceeds max message count {}",
            rs.slot_reserve_msgs.len(),
            MAX_MCOUNT
        )));
    }
    let dc_net_msgs: &MixVect = &rs.dc_net_msgs;
    if dc_net_msgs.len() as u32 > MAX_MCOUNT {
        return Err(rule_other(format!(
            "{} unpadded DC messages exceeds max message count {}",
            dc_net_msgs.len(),
            MAX_MCOUNT
        )));
    }
    if rs.seen_secrets.len() as u32 > MAX_PEERS {
        return Err(rule_other(format!(
            "{} referenced RSs exceeds max peers {}",
            rs.seen_secrets.len(),
            MAX_PEERS
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    // Test-harness arithmetic over bounded values.
    #![allow(clippy::arithmetic_side_effects)]

    use super::*;
    use crate::{sign_message, sort_prs_for_session};
    use dcroxide_dcrec::secp256k1::PrivateKey;

    /// A whole minute, so key exchanges stating it are in dcrd's window.
    const NOW_SECS: u64 = 1_699_999_980;

    struct Tip(Params);

    impl MixBlockChain for Tip {
        fn chain_params(&self) -> &Params {
            &self.0
        }
        fn current_tip(&self) -> (Hash, i64) {
            (Hash([0; 32]), 100)
        }
    }

    fn pool() -> Pool<Tip> {
        Pool::new_with_clock(
            Tip(dcroxide_chaincfg::simnet_params()),
            None,
            Arc::new(|| NOW_SECS as i64 * NANOS_PER_SEC),
        )
    }

    fn key(seed: u8) -> (PrivateKey, IdPubKey) {
        let mut bytes = [0x31; 32];
        bytes[31] = seed;
        let k = PrivateKey::from_bytes(&bytes).expect("private key");
        let id = k.public_key().serialize_compressed();
        (k, id)
    }

    fn pair_request(k: &PrivateKey, id: IdPubKey, seed: u8) -> MsgMixPairReq {
        let mut pr = MsgMixPairReq {
            signature: [0; 64],
            identity: id,
            expiry: 110,
            mix_amount: 10_000_000,
            script_class: crate::SCRIPT_CLASS_P2PKH_V0.to_string(),
            tx_version: 1,
            lock_time: 0,
            message_count: 1,
            input_value: 10_100_000,
            utxos: vec![dcroxide_wire::MixPairReqUTXO {
                out_point: OutPoint {
                    hash: Hash([seed; 32]),
                    index: 0,
                    tree: 0,
                },
                script: Vec::new(),
                pub_key: Vec::new(),
                signature: Vec::new(),
                opcode: 0,
            }],
            change: None,
            flags: 0,
            pairing_flags: 0,
        };
        sign_message(&mut pr, k).expect("sign");
        pr
    }

    fn key_exchange(
        k: &PrivateKey,
        id: IdPubKey,
        prs: &[&MsgMixPairReq],
        own: &MsgMixPairReq,
        epoch: u64,
    ) -> MsgMixKeyExchange {
        let mut sorted: Vec<MsgMixPairReq> = prs.iter().map(|pr| (*pr).clone()).collect();
        let session_id = sort_prs_for_session(&mut sorted, epoch);
        let seen_prs: Vec<Hash> = sorted
            .iter()
            .map(|pr| pr.mix_hash().expect("hash"))
            .collect();
        let own = own.mix_hash().expect("hash");
        let pos = seen_prs.iter().position(|h| *h == own).expect("own") as u32;
        let mut ke = MsgMixKeyExchange {
            signature: [0; 64],
            identity: id,
            session_id,
            epoch,
            run: 0,
            pos,
            ecdh: [0; 33],
            pqpk: [0; 1218],
            commitment: [0; 32],
            seen_prs,
        };
        sign_message(&mut ke, k).expect("sign");
        ke
    }

    fn ciphertexts(k: &PrivateKey, id: IdPubKey, ke: &MsgMixKeyExchange) -> MsgMixCiphertexts {
        let mut ct = MsgMixCiphertexts {
            signature: [0; 64],
            identity: id,
            session_id: ke.session_id,
            run: 0,
            ciphertexts: vec![[0; 1047]],
            seen_key_exchanges: vec![ke.mix_hash().expect("hash")],
        };
        sign_message(&mut ct, k).expect("sign");
        ct
    }

    fn slot_reserve(k: &PrivateKey, id: IdPubKey, ke: &MsgMixKeyExchange) -> MsgMixSlotReserve {
        let mut sr = MsgMixSlotReserve {
            signature: [0; 64],
            identity: id,
            session_id: ke.session_id,
            run: 0,
            dc_mix: vec![vec![vec![1]]],
            seen_ciphertexts: Vec::new(),
        };
        sign_message(&mut sr, k).expect("sign");
        sr
    }

    fn factored_poly(k: &PrivateKey, id: IdPubKey, ke: &MsgMixKeyExchange) -> MsgMixFactoredPoly {
        let mut fp = MsgMixFactoredPoly {
            signature: [0; 64],
            identity: id,
            session_id: ke.session_id,
            run: 0,
            roots: vec![vec![1]],
            seen_slot_reserves: Vec::new(),
        };
        sign_message(&mut fp, k).expect("sign");
        fp
    }

    fn accept(pool: &mut Pool<Tip>, msg: PoolMessage) {
        let accepted = pool
            .accept_message(&msg, 1, &no_mempool_spent)
            .unwrap_or_else(|err| panic!("accepted: {err}"));
        assert_eq!(accepted.len(), 1);
    }

    /// Go's `t.Sub(t.Truncate(time.Minute)) != 0` for `t =
    /// time.Unix(secs, 0)`, as Go prints it for these seconds, those
    /// whose internal seconds wrap included, and the one value where the
    /// answer is not Go's, which the late gate refuses first.
    #[test]
    fn the_minute_rule_answers_as_gos_truncate() {
        let cases: [(i64, bool); 16] = [
            (0, false),
            (-1, true),
            (-60, false),
            (59, true),
            (60, false),
            (1_699_999_980, false),
            (1_699_999_950, true),
            (1_699_999_981, true),
            (i64::MAX, true),
            (i64::MIN, true),
            (i64::MAX - UNIX_TO_INTERNAL + 1, true),
            (i64::MIN + 30, true),
            (((1u64 << 63) + 4_000_000_000) as i64, true),
            (((1u64 << 63) + 4_000_000_020) as i64, true),
            (-UNIX_TO_INTERNAL, false),
            (-UNIX_TO_INTERNAL - 1, true),
        ];
        for (secs, off) in cases {
            assert_eq!(go_unix_off_minute(secs), off, "{secs}");
        }

        // Internal second -(2**63-1), where Go's `Truncate` saturates and
        // Go prints false.
        let secs = i64::MAX - UNIX_TO_INTERNAL + 2;
        assert_eq!(secs.wrapping_add(UNIX_TO_INTERNAL), i64::MIN + 1);
        assert!(go_unix_off_minute(secs));
        let now = NOW_SECS as i64 * NANOS_PER_SEC;
        assert!(go_after_unix(now, -LATE_KE_DURATION_NANOS, secs));
    }

    /// Go's `time.Unix(0, now).Add(d).After(time.Unix(secs, 0))`, as Go
    /// prints it: a reading on the second is not after it, a nanosecond
    /// past is, and an epoch whose internal seconds wrap is in the far
    /// past.
    #[test]
    fn the_late_gate_compares_as_gos_after() {
        let now = NOW_SECS as i64 * NANOS_PER_SEC;
        let late = -LATE_KE_DURATION_NANOS;
        let edge = NOW_SECS as i64 - 1200;
        let cases: [(i64, i64, i64, bool); 9] = [
            (now, late, edge, false),
            (now + 1, late, edge, true),
            (now - 1, late, edge, false),
            (now, late, edge - 60, true),
            (now, late, ((1u64 << 63) + 4_000_000_000) as i64, true),
            (now, late, i64::MAX, true),
            (now, late, i64::MIN, true),
            (-1, 0, -1, true),
            (-1, 0, -2, true),
        ];
        for (now, d, secs, after) in cases {
            assert_eq!(go_after_unix(now, d, secs), after, "{now} {d} {secs}");
        }
    }

    /// Go's `Time.Sub` saturates, so the orphan sweep's `time.Since` of
    /// an epoch at or above 2**63, an int64 in the far past, is the
    /// largest duration rather than an overflow.  Since the late gate no
    /// such key exchange is orphaned, but the sweep keeps Go's answer.
    #[test]
    fn time_since_a_far_past_epoch_saturates() {
        let now = NOW_SECS as i64 * NANOS_PER_SEC;
        let far_past = ((1u64 << 63) + 10_000_000_000) as i64;
        assert_eq!(go_since_unix(now, far_past), i64::MAX);
        assert_eq!(go_since_unix(now, NOW_SECS as i64 - 60), 60 * NANOS_PER_SEC);
        assert_eq!(go_since_unix(now + 7, NOW_SECS as i64), 7);
    }

    /// `70485d9e`: a key exchange counts as active in its epoch when its
    /// own identity sent a ciphertexts message in its own session -- not
    /// one in another session, not another identity's in its session,
    /// and not a message of another type, which dcrd's switch passes over
    /// (`mixing/mixpool/mixpool.go:830-843`).  The first two are what a
    /// lookup keyed on only one of identity and session would get wrong.
    #[test]
    fn active_peers_pair_a_key_exchange_with_its_own_ciphertexts() {
        let mut pool = pool();
        let epoch = NOW_SECS;
        let other_epoch = NOW_SECS - 60;
        let [a, b, c, d, e, f] = [1, 2, 3, 4, 5, 6].map(key);
        let prs: Vec<MsgMixPairReq> = [&a, &b, &c, &d, &e, &f]
            .iter()
            .zip(1u8..)
            .map(|((k, id), seed)| pair_request(k, *id, seed))
            .collect();
        for pr in &prs {
            accept(&mut pool, PoolMessage::PR(pr.clone()));
        }
        let [pa, pb, pc, pd, pe, pf] = [&prs[0], &prs[1], &prs[2], &prs[3], &prs[4], &prs[5]];

        // A: one session in the epoch, with its ciphertexts.
        let ke = key_exchange(&a.0, a.1, &[pa], pa, epoch);
        accept(&mut pool, PoolMessage::KE(Box::new(ke.clone())));
        accept(&mut pool, PoolMessage::CT(ciphertexts(&a.0, a.1, &ke)));

        // B: a key exchange in the epoch without ciphertexts, and
        // ciphertexts in its session of another epoch.
        let ke = key_exchange(&b.0, b.1, &[pb], pb, epoch);
        accept(&mut pool, PoolMessage::KE(Box::new(ke)));
        let ke = key_exchange(&b.0, b.1, &[pb], pb, other_epoch);
        accept(&mut pool, PoolMessage::KE(Box::new(ke.clone())));
        accept(&mut pool, PoolMessage::CT(ciphertexts(&b.0, b.1, &ke)));

        // C and D share a session; only D sends ciphertexts.
        let ke_c = key_exchange(&c.0, c.1, &[pc, pd], pc, epoch);
        let ke_d = key_exchange(&d.0, d.1, &[pc, pd], pd, epoch);
        assert_eq!(ke_c.session_id, ke_d.session_id);
        accept(&mut pool, PoolMessage::KE(Box::new(ke_c)));
        accept(&mut pool, PoolMessage::KE(Box::new(ke_d.clone())));
        accept(&mut pool, PoolMessage::CT(ciphertexts(&d.0, d.1, &ke_d)));

        // E: two sessions in the epoch, each with its ciphertexts.
        for other in [pa, pb] {
            let ke = key_exchange(&e.0, e.1, &[pe, other], pe, epoch);
            accept(&mut pool, PoolMessage::KE(Box::new(ke.clone())));
            accept(&mut pool, PoolMessage::CT(ciphertexts(&e.0, e.1, &ke)));
        }

        // F: a slot reservation and a factored polynomial in its session
        // of the epoch, but no ciphertexts.
        let ke = key_exchange(&f.0, f.1, &[pf], pf, epoch);
        accept(&mut pool, PoolMessage::KE(Box::new(ke.clone())));
        accept(&mut pool, PoolMessage::SR(slot_reserve(&f.0, f.1, &ke)));
        accept(&mut pool, PoolMessage::FP(factored_poly(&f.0, f.1, &ke)));

        let active = pool.active_in_epoch(epoch);
        let mut got: Vec<(IdPubKey, usize)> = active
            .iter()
            .map(|(id, (pr, kes))| {
                assert_eq!(pr.identity, *id);
                assert!(kes.iter().all(|ke| ke.identity == *id && ke.epoch == epoch));
                (*id, kes.len())
            })
            .collect();
        got.sort();
        let mut want = vec![(a.1, 1), (d.1, 1), (e.1, 2)];
        want.sort();
        assert_eq!(got, want);

        // The other epoch has B's one session.
        let active = pool.active_in_epoch(other_epoch);
        assert_eq!(active.len(), 1);
        assert_eq!(active[&b.1].1.len(), 1);
    }

    /// Regression test for dcrd `mixing/mixpool/observer.go:367-435`:
    /// - `merge_accepted_pr_strikes` records co-owned outpoints only in
    ///   the first matched `StrikeSet::set` without writing `self.strikes`
    ///   or merging distinct strike sets before misbehavior occurs.
    /// - `update_strikes` writes only `pr.utxos` into `self.strikes` so
    ///   outpoints previously cleared by `remove_strikes_for_mix` or a
    ///   completed mix are never resurrected from `StrikeSet::set`.
    #[test]
    fn observer_strikes_match_dcrd_without_premature_merge_or_resurrection() {
        let mut pool = pool();
        let (k, id) = key(10);
        let op = |tag: u8| OutPoint {
            hash: Hash([tag; 32]),
            index: 0,
            tree: 0,
        };
        let utxo = |o: OutPoint| dcroxide_wire::MixPairReqUTXO {
            out_point: o,
            script: Vec::new(),
            pub_key: vec![0x02; 33],
            signature: vec![0x30; 64],
            opcode: 0,
        };
        let spend = |o: OutPoint| MsgTx {
            tx_in: vec![dcroxide_wire::TxIn {
                previous_out_point: o,
                ..dcroxide_wire::TxIn::default()
            }],
            ..MsgTx::default()
        };

        // Case 1: merge_accepted_pr_strikes must not insert co-owned
        // clean outpoints into self.strikes or merge two 1-strike sets
        // before misbehavior happens.
        let op_a = op(1);
        let op_b = op(2);
        let op_x = op(3);
        let op_y = op(4);
        let strike_a = Arc::new(Mutex::new(StrikeSet {
            set: HashSet::from([op_key(&op_a)]),
            strikes: vec![NOW_SECS - 30, NOW_SECS - 20],
        }));
        pool.strikes.insert(op_key(&op_a), Arc::clone(&strike_a));

        let mut pr_ab = pair_request(&k, id, 1);
        pr_ab.utxos = vec![utxo(op_a), utxo(op_b)];
        pool.merge_accepted_pr_strikes(&pr_ab);

        assert!(pool.misbehaving_tx(&spend(op_a)));
        assert!(
            !pool.misbehaving_tx(&spend(op_b)),
            "accepting a PR must not insert clean co-owned op_b into self.strikes"
        );
        assert!(
            strike_a.lock().expect("lock").set.contains(&op_key(&op_b)),
            "dcrd mergeAcceptedPRStrikes still records op_b in s.set"
        );

        let strike_x = Arc::new(Mutex::new(StrikeSet {
            set: HashSet::new(),
            strikes: vec![NOW_SECS - 30],
        }));
        let strike_y = Arc::new(Mutex::new(StrikeSet {
            set: HashSet::new(),
            strikes: vec![NOW_SECS - 20],
        }));
        pool.strikes.insert(op_key(&op_x), strike_x);
        pool.strikes.insert(op_key(&op_y), strike_y);
        let mut pr_xy = pair_request(&k, id, 2);
        pr_xy.utxos = vec![utxo(op_x), utxo(op_y)];
        pool.merge_accepted_pr_strikes(&pr_xy);
        assert!(
            !pool.misbehaving_tx(&spend(op_x)) && !pool.misbehaving_tx(&spend(op_y)),
            "accepting a PR must not merge two 1-strike sets into a 2-strike ban"
        );

        // Case 2: once op_a is cleared by a mined mix, subsequent PR
        // acceptance or misbehavior involving a sibling from the same
        // StrikeSet must not resurrect op_a.
        let op_c = op(5);
        pool.strikes.insert(op_key(&op_b), Arc::clone(&strike_a));
        pool.remove_strikes_for_mix(&spend(op_a));
        assert!(!pool.misbehaving_tx(&spend(op_a)));

        let mut pr_bc = pair_request(&k, id, 3);
        pr_bc.utxos = vec![utxo(op_b), utxo(op_c)];
        pool.merge_accepted_pr_strikes(&pr_bc);
        assert!(
            !pool.misbehaving_tx(&spend(op_a)),
            "merge_accepted_pr_strikes must not resurrect cleared op_a"
        );

        let mut misbehaving = ActivePeers::new();
        misbehaving.insert([9u8; 33], (pr_bc, Vec::new()));
        pool.update_strikes(NOW_SECS, &misbehaving, &HashMap::new(), &HashMap::new());
        assert!(
            !pool.misbehaving_tx(&spend(op_a)),
            "update_strikes must not resurrect cleared op_a from s.set"
        );
        assert!(
            pool.misbehaving_tx(&spend(op_b)) && pool.misbehaving_tx(&spend(op_c)),
            "misbehaving PR UTXOs op_b and op_c both get the merged strike set"
        );
    }
}
