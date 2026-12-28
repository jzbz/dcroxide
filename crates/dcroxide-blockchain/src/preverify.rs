// SPDX-License-Identifier: ISC
//! Signature pre-verification: the signatures of blocks the chain has
//! not reached yet, checked on the script pool's helpers so that the
//! signature cache already holds them when the chain connects the
//! blocks.  dcrd does not do this (PARITY.md, *Signature
//! pre-verification ahead of the block thread*).
//!
//! # What enters the cache
//!
//! Nothing but what the script engine puts there.  Each input is run
//! through the public engine against a guessed public key script, with
//! the cache and the transaction's hash attached, exactly as a connect
//! check runs it against the script the input spends.  The engine adds
//! an entry only after its own parse and verify of that signature hash,
//! signature and public key succeeded, and a connect check hits only the
//! identical three, so every entry made here is a signature that
//! verifies, and a hit at connect skips only a verify that would have
//! succeeded.  A wrong guess gives another signature hash: the verify
//! fails and nothing is added, or an entry is added under a hash no
//! connect check of that input computes.  The script flags do not enter
//! a signature-cache entry, the verify reading none of them, so the
//! guessed scripts run under every agenda's (`FLAGS`).  On a successful
//! full `Engine::execute()`, the helper also records the verified guess
//! in a lock-free `PreverifiedBlock` table attached to `BlockTxHashes`
//! (holding `Weak` allocation handles so no reference cycle is formed).
//! Connect-time `check_block_scripts_inner` skips re-running `Engine`
//! for an input only when both allocation pointers match (`Arc::ptr_eq`),
//! `script_flags == FLAGS`, `script_version == 0`, and the spent UTXO's
//! `pk_script` matches the verified guess byte for byte (re-verifying
//! uncached under `debug_assertions`).
//!
//! # The guess
//!
//! Two bounded `SigHashAll` templates get a guess:
//!
//! 1. **Pay-to-pubkey-hash:** a signature script of two canonical pushes, a
//!    signature of 1 to 75 bytes whose last byte is `SigHashAll`, and a
//!    public key of 33 or 65 bytes -> pay to `Hash160(pubkey)` behind the
//!    stake opcode the spent output most likely carries.
//! 2. **Bounded pay-to-script-hash multisig (including VSPD 1-of-2 stake
//!    scripts):** a signature script of at most 384 bytes consisting of
//!    `m` canonical signature pushes (`1 <= m <= 3`, each 1 to 75 bytes
//!    ending in `SigHashAll`) followed by one canonical push of a standard
//!    `m`-of-`n` multisig redeem script (`1 <= m <= n <= 3`, 33- or
//!    65-byte public keys, ending in `OP_CHECKMULTISIG`) -> pay to
//!    `Hash160(redeem_script)` (`OP_HASH160 <20> OP_EQUAL`) behind the
//!    same guessed stake opcode.
//!
//! The outpoint's tree and index and the spender decide the stake opcode:
//!
//! - an output of the regular tree: no stake opcode;
//! - output 0 of a stake transaction, spent from the stake tree by a
//!   transaction that is not a ticket purchase (a vote or a revocation
//!   spending its ticket): `OP_SSTX`;
//! - outputs 0 and 1 otherwise: `OP_SSRTX`, a revocation's payouts;
//! - outputs 2 and up: `OP_SSGEN`, a vote's payouts.
//!
//! The last two are guesses; a ticket's change and a treasury spend's
//! payouts are missed.  Each candidate input gets one guess and costs the
//! lane at most three signature verifications (`n <= 3`), whatever the
//! block holds.  Under `SigHashAll` the signature hash takes the
//! transaction's prefix from its hash, which the reader computed, and
//! hashes afresh the transaction's witness serialization (linear in the
//! transaction's input count, so `candidates` skips transactions with
//! excessive inputs and caps total candidates per block at
//! `MAX_SIG_OPS_PER_BLOCK`); any other hash type serializes and hashes
//! the whole prefix again for each input, which a block the chain would
//! refuse for its size before running any script could make cost the
//! square of its inputs.  Arbitrary P2SH scripts and multisig thresholds
//! above `n = 3` remain excluded so one input cannot make the lane verify
//! up to twenty signatures ahead of connect-time sig-op checks.
//!
//! # Where it runs
//!
//! A `Preverifier` owns a lane of the process-wide script pool
//! (`crate::scriptpool`): its blocks are checked by helpers no batch of
//! a connected block wants, at most `Preverifier::helpers` at once,
//! and a helper leaves a block for a batch queued meanwhile once the
//! input it holds is done.  Its owner
//! submits a block (`Preverifier::submit`) and withdraws it once the
//! chain is about to process it (`Preverifier::withdraw_through`);
//! from then on the connect checks verify whatever the lane did not
//! reach.  Blocks at or below the floor (`Preverifier::set_floor`),
//! whose scripts the chain will not check, are not taken.  The
//! pre-verifier needs threads: without the `std` feature the crate has
//! none, and only the checks of one input and of one block on the
//! calling thread are here ([`preverify_input`], [`preverify_block`]).

#[cfg(any(test, feature = "std"))]
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
#[cfg(any(test, feature = "std"))]
use core::sync::atomic::{
    AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use dcroxide_chainhash::Hash;
use dcroxide_txscript::{
    CanonicalP2pkhItem, CanonicalP2pkhKind, Engine, OP_1, OP_2, OP_3, OP_CHECKMULTISIG,
    OP_CHECKSIG, OP_CHECKSIGALT, OP_DATA_1, OP_DATA_20, OP_DATA_33, OP_DATA_65, OP_DATA_75, OP_DUP,
    OP_EQUAL, OP_EQUALVERIFY, OP_HASH160, OP_PUSHDATA1, OP_SSGEN, OP_SSRTX, OP_SSTX, OP_SSTXCHANGE,
    SIG_HASH_ALL, ScriptFlags, SigCache, verify_canonical_p2pkh_batch,
};
use dcroxide_wire::{CurrencyNet, MsgBlock, MsgTx, OutPoint, TX_TREE_REGULAR, TX_TREE_STAKE};

use crate::blockhashes::BlockTxHashes;
#[cfg(any(test, feature = "std"))]
use crate::blockhashes::HashedBlock;
#[cfg(any(test, feature = "std"))]
use crate::scriptpool::{LaneHandle, LaneJob, Pool, Refusal};

/// The flags the guessed scripts run under: those of a block connected
/// with every agenda active (`validate::consensus_script_verify_flags`).
/// Connect-time script checks only reuse a pre-verified verdict when the
/// block's active consensus flags equal `FLAGS` and the output script
/// version is 0.
pub(crate) const FLAGS: ScriptFlags = ScriptFlags(
    ScriptFlags::VERIFY_CLEAN_STACK.0
        | ScriptFlags::VERIFY_CHECK_LOCK_TIME_VERIFY.0
        | ScriptFlags::VERIFY_CHECK_SEQUENCE_VERIFY.0
        | ScriptFlags::VERIFY_SHA256.0
        | ScriptFlags::VERIFY_TREASURY.0,
);

/// Expected consensus `ScriptFlags` for a block at `height` on `net`,
/// derived from the historical activation heights of `lnfeatures` (DCP0002/3)
/// and `treasury` (DCP0006).  Used only to choose the flags speculative
/// pre-verification runs under; connect-time validation always requires exact
/// equality (`PreverifiedBlock::matches_flags`) against the chain's actual
/// `consensus_script_verify_flags`.
pub fn expected_script_flags(net: CurrencyNet, height: u32) -> ScriptFlags {
    const BASE: u32 =
        ScriptFlags::VERIFY_CLEAN_STACK.0 | ScriptFlags::VERIFY_CHECK_LOCK_TIME_VERIFY.0;
    const LN: u32 = ScriptFlags::VERIFY_CHECK_SEQUENCE_VERIFY.0 | ScriptFlags::VERIFY_SHA256.0;
    const TREASURY: u32 = ScriptFlags::VERIFY_TREASURY.0;
    match net {
        CurrencyNet::MAIN_NET => {
            let mut f = BASE;
            if height >= 189_568 {
                f |= LN;
            }
            if height >= 552_448 {
                f |= TREASURY;
            }
            ScriptFlags(f)
        }
        CurrencyNet::TEST_NET3 => {
            let mut f = BASE | LN;
            if height >= 560_208 {
                f |= TREASURY;
            }
            ScriptFlags(f)
        }
        _ => FLAGS,
    }
}

/// The length of an ECDSA pay-to-pubkey-hash script.
const P2PKH_LEN: usize = 25;

/// The length of a Schnorr (`OP_2 OP_CHECKSIGALT`) pay-to-pubkey-hash script.
const P2PKH_SCHNORR_LEN: usize = 26;

/// The length of a pay-to-script-hash script.
const P2SH_LEN: usize = 23;

/// Number of non-Schnorr candidates claimed per worker step in [`BlockJob`] to
/// feed 32-wide batched ECDSA Montgomery inversion (`Scalar::batch_inv_var`)
/// and 8-lane SIMD `hash160_33_x8`.
const PREVERIFY_BATCH_CLAIM: usize = 32;

/// Number of Schnorr candidates claimed per worker step (matches
/// `dcroxide_secp256k1_vartime::MAX_BATCH_POINTS / 2 = 16`).
#[cfg(any(test, feature = "std"))]
const SCHNORR_BATCH_CLAIM: usize = 16;

/// When a primary block yields fewer than this many Schnorr tasks, a worker
/// opportunistically gathers additional Schnorr tasks from queued frontier
/// blocks so StakeShuffle-era blocks still hit multi-scalar batch verification.
#[cfg(any(test, feature = "std"))]
const MIN_CROSS_SCHNORR_TRIGGER: usize = 4;

/// Maximum blocks combined into a single cross-block Schnorr batch (primary +
/// up to 3 frontier donors).
#[cfg(any(test, feature = "std"))]
const MAX_CROSS_BLOCKS: usize = 4;

/// Maximum queued frontier entries scanned per cross-block Schnorr gather.
#[cfg(any(test, feature = "std"))]
const MAX_CROSS_FRONTIER_SCAN: usize = 16;

/// Hard upper bound on a `signature_script` considered for bounded P2SH
/// multisig pre-verification (3 DER `SigHashAll` signatures + 3-key redeem
/// script fit comfortably under 384 bytes).
const MAX_P2SH_SIG_SCRIPT_LEN: usize = 384;

/// Which standard template a [`Guess`] encodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuessKind {
    EcdsaP2pkh,
    P2sh,
    SchnorrP2pkh,
}

/// A script guessed for an input: ECDSA P2PKH, Schnorr P2PKH, or P2SH,
/// behind a stake opcode or not.
#[derive(Clone, Copy)]
struct Guess {
    bytes: [u8; P2PKH_SCHNORR_LEN + 1],
    tagged: bool,
    kind: GuessKind,
}

impl Guess {
    /// Build a P2PKH or P2SH guess from an already-computed 20-byte hash.
    fn from_hash(tag: Option<u8>, hash: &[u8; 20], kind: GuessKind) -> Guess {
        let mut bytes = [0u8; P2PKH_SCHNORR_LEN + 1];
        let (head, body) = bytes.split_at_mut(1);
        head[0] = tag.unwrap_or(0);
        match kind {
            GuessKind::EcdsaP2pkh => {
                body[0] = OP_DUP;
                body[1] = OP_HASH160;
                body[2] = OP_DATA_20;
                body[3..23].copy_from_slice(hash);
                body[23] = OP_EQUALVERIFY;
                body[24] = OP_CHECKSIG;
            }
            GuessKind::SchnorrP2pkh => {
                body[0] = OP_DUP;
                body[1] = OP_HASH160;
                body[2] = OP_DATA_20;
                body[3..23].copy_from_slice(hash);
                body[23] = OP_EQUALVERIFY;
                body[24] = OP_2;
                body[25] = OP_CHECKSIGALT;
            }
            GuessKind::P2sh => {
                body[0] = OP_HASH160;
                body[1] = OP_DATA_20;
                body[2..22].copy_from_slice(hash);
                body[22] = OP_EQUAL;
            }
        }
        Guess {
            bytes,
            tagged: tag.is_some(),
            kind,
        }
    }

    /// Pay to the hash of `key` (ECDSA), behind `tag` when there is one.
    fn new(tag: Option<u8>, key: &[u8]) -> Guess {
        let hash = dcroxide_txscript::stdaddr::hash160(key);
        Self::from_hash(tag, &hash, GuessKind::EcdsaP2pkh)
    }

    /// Pay to the hash of `key` (Schnorr `OP_2 OP_CHECKSIGALT`), behind `tag`
    /// when there is one.
    fn new_schnorr(tag: Option<u8>, key: &[u8]) -> Guess {
        let hash = dcroxide_txscript::stdaddr::hash160(key);
        Self::from_hash(tag, &hash, GuessKind::SchnorrP2pkh)
    }

    /// Pay to the script hash of `redeem_script`, behind `tag` when there is
    /// one.
    fn new_p2sh(tag: Option<u8>, redeem_script: &[u8]) -> Guess {
        let hash = dcroxide_txscript::stdaddr::hash160(redeem_script);
        Self::from_hash(tag, &hash, GuessKind::P2sh)
    }

    /// Replace the leading stake opcode tag in place without recomputing hash160.
    #[inline]
    fn set_tag(&mut self, tag: u8) {
        self.bytes[0] = tag;
        self.tagged = true;
    }

    fn script(&self) -> &[u8] {
        let end = match self.kind {
            GuessKind::EcdsaP2pkh => P2PKH_LEN + 1,
            GuessKind::SchnorrP2pkh => P2PKH_SCHNORR_LEN + 1,
            GuessKind::P2sh => P2SH_LEN + 1,
        };
        if self.tagged {
            &self.bytes[..end]
        } else {
            &self.bytes[1..end]
        }
    }

    #[cfg(any(test, feature = "std"))]
    fn hash_bytes(&self) -> &[u8] {
        match self.kind {
            GuessKind::EcdsaP2pkh | GuessKind::SchnorrP2pkh => &self.bytes[4..24],
            GuessKind::P2sh => &self.bytes[3..23],
        }
    }
}

/// Whether `(sig, key)` from [`sig_and_key`] looks like a 64-byte raw Schnorr
/// signature + `SIG_HASH_ALL` (65 bytes) with a 33-byte compressed pubkey,
/// rather than a 65-byte DER ECDSA signature (`0x30 0x3e 0x02 ...`).
#[inline]
fn is_likely_schnorr_p2pkh(sig: &[u8], key: &[u8]) -> bool {
    sig.len() == 65 && key.len() == 33 && !(sig[0] == 0x30 && sig[1] == 62 && sig[2] == 0x02)
}

/// The signature and the public key of a signature script that is
/// exactly two canonical pushes: a signature of 1 to 75 bytes whose
/// last byte, its hash type, is `SigHashAll`, and a public key of 33 or
/// 65 bytes.
fn sig_and_key(sig_script: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&sig_op, rest) = sig_script.split_first()?;
    if !(OP_DATA_1..=OP_DATA_75).contains(&sig_op) {
        return None;
    }
    let (sig, rest) = rest.split_at_checked(usize::from(sig_op))?;
    // Only `SigHashAll`, whose signature hash reuses the transaction's
    // hash for its prefix (see the module documentation).
    if sig.last() != Some(&SIG_HASH_ALL.0) {
        return None;
    }
    let (&key_op, key) = rest.split_first()?;
    if (key_op != OP_DATA_33 && key_op != OP_DATA_65) || key.len() != usize::from(key_op) {
        return None;
    }
    Some((sig, key))
}

/// Extract the redeem script from a bounded `SigHashAll` P2SH multisig
/// signature script: `m` canonical signature pushes (`1 <= m <= 3`, each
/// `1..=75` bytes ending in `SIG_HASH_ALL`) followed by one canonical push of
/// a `m`-of-`n` `OP_CHECKMULTISIG` redeem script (`m <= n <= 3`, 33- or
/// 65-byte public keys).
fn p2sh_multisig_redeem(sig_script: &[u8]) -> Option<&[u8]> {
    if sig_script.len() < 40
        || sig_script.len() > MAX_P2SH_SIG_SCRIPT_LEN
        || sig_script.last() != Some(&OP_CHECKMULTISIG)
    {
        return None;
    }

    let mut rest = sig_script;
    let mut sig_count = 0usize;
    while let Some((&op, after_op)) = rest.split_first() {
        // A push that does not consume the remainder of `sig_script` must be
        // one of the `m` leading `SigHashAll` signatures.
        if (OP_DATA_1..=OP_DATA_75).contains(&op) && after_op.len() > usize::from(op) {
            if sig_count >= 3 {
                return None;
            }
            let (sig, rem) = after_op.split_at_checked(usize::from(op))?;
            if sig.last() != Some(&SIG_HASH_ALL.0) {
                return None;
            }
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "sig_count < 3 is checked immediately above"
            )]
            {
                sig_count += 1;
            }
            rest = rem;
        } else {
            break;
        }
    }
    if sig_count == 0 {
        return None;
    }

    // The final push must be canonical and consume `rest` to the end.
    let (&push_op, after_push) = rest.split_first()?;
    let redeem = if (OP_DATA_1..=OP_DATA_75).contains(&push_op) {
        if after_push.len() != usize::from(push_op) {
            return None;
        }
        after_push
    } else if push_op == OP_PUSHDATA1 {
        let (&len_byte, data) = after_push.split_first()?;
        let len = usize::from(len_byte);
        if len < usize::from(OP_PUSHDATA1) || data.len() != len {
            return None;
        }
        data
    } else {
        return None;
    };

    // Validate `redeem` is `OP_m <pk_1> .. <pk_n> OP_n OP_CHECKMULTISIG` with
    // `m == sig_count` and `1 <= m <= n <= 3`.
    let (&m_op, mut r) = redeem.split_first()?;
    if !(OP_1..=OP_3).contains(&m_op) {
        return None;
    }
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "m_op is in OP_1..=OP_3, so m_op - OP_1 + 1 is in 1..=3"
    )]
    let m = usize::from(m_op - OP_1 + 1);
    if m != sig_count {
        return None;
    }

    let mut n = 0usize;
    while let Some((&pk_op, after_pk)) = r.split_first() {
        if pk_op == OP_DATA_33 || pk_op == OP_DATA_65 {
            if n >= 3 {
                return None;
            }
            let (_, rem) = after_pk.split_at_checked(usize::from(pk_op))?;
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "n < 3 is checked immediately above"
            )]
            {
                n += 1;
            }
            r = rem;
        } else {
            break;
        }
    }
    if n < m || r.len() != 2 {
        return None;
    }
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "n is in 1..=3, so OP_1 + (n as u8 - 1) is in OP_1..=OP_3"
    )]
    let expected_n_op = OP_1 + (n as u8 - 1);
    if r[0] != expected_n_op || r[1] != OP_CHECKMULTISIG {
        return None;
    }
    Some(redeem)
}

/// Classify `sig_script` into a supported speculative pre-verification template.
#[inline]
fn classify_candidate(sig_script: &[u8]) -> Option<GuessKind> {
    if let Some((sig, key)) = sig_and_key(sig_script) {
        return Some(if is_likely_schnorr_p2pkh(sig, key) {
            GuessKind::SchnorrP2pkh
        } else {
            GuessKind::EcdsaP2pkh
        });
    }
    p2sh_multisig_redeem(sig_script).map(|_| GuessKind::P2sh)
}

/// Build the [`Guess`] for `sig_script` under `tag`, if it matches any
/// supported template (ECDSA P2PKH, Schnorr P2PKH, or bounded P2SH multisig).
#[inline]
fn guess_for_sig_script(tag: Option<u8>, sig_script: &[u8]) -> Option<Guess> {
    if let Some((sig, key)) = sig_and_key(sig_script) {
        return Some(if is_likely_schnorr_p2pkh(sig, key) {
            Guess::new_schnorr(tag, key)
        } else {
            Guess::new(tag, key)
        });
    }
    p2sh_multisig_redeem(sig_script).map(|redeem| Guess::new_p2sh(tag, redeem))
}

/// The stake opcode the script guessed for an input of `spender`
/// spending `prev` goes behind: `Some(None)` for none, and `None` when
/// no script is guessed (see the module documentation).
///
/// For stake-tree outputs at index `>= 2`: odd indices in an `SStx` are
/// unspendable `OP_RETURN` commitments, so odd indices `>= 3` can only be vote
/// payouts (`OP_SSGEN`), while an `SStx` ticket purchase spending an even index
/// `>= 2` most frequently spends `OP_SSTXCHANGE` change from an earlier ticket.
fn guessed_tag(spender: &MsgTx, prev: &OutPoint, stake_tree: bool) -> Option<Option<u8>> {
    match prev.tree {
        TX_TREE_REGULAR => Some(None),
        TX_TREE_STAKE => {
            let buys_ticket =
                spender.tx_out.first().and_then(|out| out.pk_script.first()) == Some(&OP_SSTX);
            Some(Some(match prev.index {
                0 if stake_tree && !buys_ticket => OP_SSTX,
                0 | 1 => OP_SSRTX,
                idx if idx.is_multiple_of(2) && stake_tree && buys_ticket => OP_SSTXCHANGE,
                _ => OP_SSGEN,
            }))
        }
        _ => None,
    }
}

/// Optional fallback stake tag tried lazily only when the primary guessed tag
/// fails verification: even stake-tree outputs `>= 2` may be either `OP_SSGEN`
/// or `OP_SSTXCHANGE`, whereas odd indices `>= 3` never carry `OP_SSTXCHANGE`.
#[inline]
fn fallback_tag(primary: Option<u8>, prev_index: u32) -> Option<u8> {
    match primary {
        Some(OP_SSTXCHANGE) => Some(OP_SSGEN),
        Some(OP_SSGEN) if prev_index >= 2 && prev_index.is_multiple_of(2) => Some(OP_SSTXCHANGE),
        _ => None,
    }
}

/// Run a single P2SH guess through `Engine`.
#[allow(clippy::too_many_arguments)]
fn check_p2sh_engine(
    tx: &MsgTx,
    tx_in_idx: usize,
    tx_hash: &Hash,
    guess: &Guess,
    script_flags: ScriptFlags,
    sig_cache: &SigCache,
    write_sig_cache: bool,
) -> bool {
    let Ok(mut engine) = Engine::new(guess.script(), tx, tx_in_idx, script_flags, 0) else {
        return false;
    };
    engine.set_sig_cache(sig_cache);
    engine.set_write_sig_cache(write_sig_cache);
    engine.set_tx_hash(tx_hash);
    engine.execute().is_ok()
}

/// Run input `tx_in_idx` of `tx` against the script guessed for it,
/// under `tag` (with optional even-index `OP_SSGEN`/`OP_SSTXCHANGE` fallback),
/// with the cache and the transaction's hash attached.
/// `None` when the input has no guess; `Some(Some(guess))` when the
/// guessed script verified; `Some(None)` when the guess failed.
fn check_input_guess(
    tx: &MsgTx,
    tx_in_idx: usize,
    tx_hash: &Hash,
    tag: Option<u8>,
    alt_tag: Option<u8>,
    sig_cache: &SigCache,
) -> Option<Option<Guess>> {
    let tx_in = tx.tx_in.get(tx_in_idx)?;
    let mut guess = guess_for_sig_script(tag, &tx_in.signature_script)?;
    if check_p2sh_engine(tx, tx_in_idx, tx_hash, &guess, FLAGS, sig_cache, true) {
        return Some(Some(guess));
    }
    if let Some(alt) = alt_tag {
        guess.set_tag(alt);
        if check_p2sh_engine(tx, tx_in_idx, tx_hash, &guess, FLAGS, sig_cache, true) {
            return Some(Some(guess));
        }
    }
    Some(None)
}

/// Run input `tx_in_idx` of `tx` against the script guessed for it,
/// under `tag`, with the cache and the transaction's hash attached.
/// `None` when the input has no guess, and otherwise whether the run
/// succeeded.
fn check_input(
    tx: &MsgTx,
    tx_in_idx: usize,
    tx_hash: &Hash,
    tag: Option<u8>,
    alt_tag: Option<u8>,
    sig_cache: &SigCache,
) -> Option<bool> {
    check_input_guess(tx, tx_in_idx, tx_hash, tag, alt_tag, sig_cache).map(|res| res.is_some())
}

/// Pre-verify input `tx_in_idx` of `tx`, a transaction of the stake tree
/// when `stake_tree` is set, on the calling thread: run it against the
/// script guessed for it with `sig_cache` attached, as the lane does.
/// `tx_hash` must be the transaction's hash.  `None` when the input is
/// coinbase-style or gets no guess, and otherwise whether the run
/// succeeded.
pub fn preverify_input(
    tx: &MsgTx,
    tx_in_idx: usize,
    tx_hash: &Hash,
    stake_tree: bool,
    sig_cache: &SigCache,
) -> Option<bool> {
    let prev = &tx.tx_in.get(tx_in_idx)?.previous_out_point;
    if prev.index == u32::MAX {
        return None;
    }
    let tag = guessed_tag(tx, prev, stake_tree)?;
    let alt_tag = fallback_tag(tag, prev.index);
    check_input(tx, tx_in_idx, tx_hash, tag, alt_tag, sig_cache)
}

/// An input a script is guessed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Candidate {
    stake: bool,
    kind: GuessKind,
    tag: Option<u8>,
    alt_tag: Option<u8>,
    tx_idx: u32,
    tx_in_idx: u32,
}

/// Maximum candidate inputs pre-verified per block (bounded by the
/// consensus block signature-operation limit).
const MAX_PREVERIFY_CANDIDATES: usize = crate::validate::MAX_SIG_OPS_PER_BLOCK as usize;

/// Maximum input count of a single transaction eligible for speculative
/// pre-verification, bounding O(N^2) `SigHashAll` witness hashing ahead
/// of connect-time checks.
const MAX_PREVERIFY_TX_INPUTS: usize = 1024;

/// The inputs of `block` that get a guess, the stake tree's first, in
/// the order the connect checks run them.
fn candidates(block: &MsgBlock) -> Vec<Candidate> {
    let mut found = Vec::new();
    'trees: for (stake, txs) in [(true, &block.stransactions), (false, &block.transactions)] {
        for (tx_idx, tx) in txs.iter().enumerate() {
            if tx.tx_in.len() > MAX_PREVERIFY_TX_INPUTS {
                continue;
            }
            for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
                let prev = &tx_in.previous_out_point;
                if prev.index == u32::MAX {
                    continue;
                }
                let Some(kind) = classify_candidate(&tx_in.signature_script) else {
                    continue;
                };
                let Some(tag) = guessed_tag(tx, prev, stake) else {
                    continue;
                };
                let alt_tag = fallback_tag(tag, prev.index);
                let (Ok(tx_idx), Ok(tx_in_idx)) = (u32::try_from(tx_idx), u32::try_from(tx_in_idx))
                else {
                    continue;
                };
                found.push(Candidate {
                    stake,
                    kind,
                    tag,
                    alt_tag,
                    tx_idx,
                    tx_in_idx,
                });
                if found.len() >= MAX_PREVERIFY_CANDIDATES {
                    break 'trees;
                }
            }
        }
    }
    found
}

/// Partition candidate indices by template kind: `[0..schnorr_end)` Schnorr,
/// `[schnorr_end..ecdsa_end)` ECDSA, `[ecdsa_end..)` P2SH, while keeping
/// `candidates` itself in ascending `(stake, tx_idx, tx_in_idx)` order for
/// `PreverifiedCursor`.
#[cfg(any(test, feature = "std"))]
fn build_kind_partition(candidates: &[Candidate]) -> (Vec<u32>, usize) {
    let mut schnorr_n = 0usize;
    let mut ecdsa_n = 0usize;
    for c in candidates {
        match c.kind {
            GuessKind::SchnorrP2pkh => schnorr_n = schnorr_n.wrapping_add(1),
            GuessKind::EcdsaP2pkh => ecdsa_n = ecdsa_n.wrapping_add(1),
            GuessKind::P2sh => {}
        }
    }
    let mut order = alloc::vec![0u32; candidates.len()];
    let mut s_cur = 0usize;
    let mut e_cur = schnorr_n;
    let mut p_cur = schnorr_n.wrapping_add(ecdsa_n);
    for (idx, c) in candidates.iter().enumerate() {
        let idx_u32 = idx as u32;
        match c.kind {
            GuessKind::SchnorrP2pkh => {
                order[s_cur] = idx_u32;
                s_cur = s_cur.wrapping_add(1);
            }
            GuessKind::EcdsaP2pkh => {
                order[e_cur] = idx_u32;
                e_cur = e_cur.wrapping_add(1);
            }
            GuessKind::P2sh => {
                order[p_cur] = idx_u32;
                p_cur = p_cur.wrapping_add(1);
            }
        }
    }
    (order, schnorr_n)
}

/// Check up to [`PREVERIFY_BATCH_CLAIM`] `(block, tx_hashes, candidate)` items
/// at once using 8-lane SIMD `hash160_33_x8` for 33-byte pubkeys and 32-wide
/// batched ECDSA / 16-wide batched Schnorr verification
/// (`verify_canonical_p2pkh_batch`) with zero heap allocations.
#[allow(clippy::too_many_arguments)]
fn check_candidate_refs(
    items: &[(&MsgBlock, &BlockTxHashes, Candidate)],
    script_flags: ScriptFlags,
    sig_cache: &SigCache,
    write_sig_cache: bool,
    out: &mut [Option<Guess>; PREVERIFY_BATCH_CLAIM],
) {
    debug_assert!(items.len() <= PREVERIFY_BATCH_CLAIM);
    for slot in &mut out[..items.len()] {
        *slot = None;
    }

    // Per-slot extracted P2PKH metadata for batch hashing + batch verify.
    struct P2pkhSlot<'a> {
        chunk_idx: usize,
        tx: &'a MsgTx,
        tx_hash: &'a Hash,
        tx_in_idx: usize,
        sig_bytes: &'a [u8],
        pk_bytes: &'a [u8],
        kind: CanonicalP2pkhKind,
        tag: Option<u8>,
        alt_tag: Option<u8>,
    }

    let mut p2pkh_slots: [Option<P2pkhSlot<'_>>; PREVERIFY_BATCH_CLAIM] =
        [const { None }; PREVERIFY_BATCH_CLAIM];
    let mut p2pkh_len = 0usize;
    let mut pk33_bufs = [[0u8; 33]; PREVERIFY_BATCH_CLAIM];
    let mut pk33_slot_idx = [0usize; PREVERIFY_BATCH_CLAIM];
    let mut pk33_len = 0usize;
    let mut hashes20 = [[0u8; 20]; PREVERIFY_BATCH_CLAIM];

    for (chunk_idx, &(block, tx_hashes, candidate)) in items.iter().enumerate() {
        let (txs, hashes) = if candidate.stake {
            (&block.stransactions, tx_hashes.stake())
        } else {
            (&block.transactions, tx_hashes.regular())
        };
        let tx_idx = candidate.tx_idx as usize;
        let tx_in_idx = candidate.tx_in_idx as usize;
        let (Some(tx), Some(tx_hash)) = (txs.get(tx_idx), hashes.get(tx_idx)) else {
            continue;
        };
        let Some(tx_in) = tx.tx_in.get(tx_in_idx) else {
            continue;
        };
        let sig_script = &tx_in.signature_script;
        if let Some((sig, key)) = sig_and_key(sig_script) {
            let slot_idx = p2pkh_len;
            p2pkh_len = p2pkh_len.wrapping_add(1);
            let kind = if is_likely_schnorr_p2pkh(sig, key) {
                CanonicalP2pkhKind::Schnorr
            } else {
                CanonicalP2pkhKind::Ecdsa
            };
            if key.len() == 33 {
                pk33_bufs[pk33_len].copy_from_slice(key);
                pk33_slot_idx[pk33_len] = slot_idx;
                pk33_len = pk33_len.wrapping_add(1);
            } else {
                hashes20[slot_idx] = dcroxide_txscript::stdaddr::hash160(key);
            }
            p2pkh_slots[slot_idx] = Some(P2pkhSlot {
                chunk_idx,
                tx,
                tx_hash,
                tx_in_idx,
                sig_bytes: &sig[..sig.len().wrapping_sub(1)],
                pk_bytes: key,
                kind,
                tag: candidate.tag,
                alt_tag: candidate.alt_tag,
            });
        } else if let Some(redeem) = p2sh_multisig_redeem(sig_script) {
            let mut guess = Guess::new_p2sh(candidate.tag, redeem);
            if check_p2sh_engine(
                tx,
                tx_in_idx,
                tx_hash,
                &guess,
                script_flags,
                sig_cache,
                write_sig_cache,
            ) {
                out[chunk_idx] = Some(guess);
            } else if let Some(alt) = candidate.alt_tag {
                guess.set_tag(alt);
                if check_p2sh_engine(
                    tx,
                    tx_in_idx,
                    tx_hash,
                    &guess,
                    script_flags,
                    sig_cache,
                    write_sig_cache,
                ) {
                    out[chunk_idx] = Some(guess);
                }
            }
        }
    }

    if p2pkh_len == 0 {
        return;
    }

    // Batch-hash 33-byte pubkeys 8 or 4 at a time via SIMD RIPEMD-160(SHA-256).
    let mut off = 0usize;
    while pk33_len.wrapping_sub(off) >= 8 {
        let pks: [[u8; 33]; 8] = core::array::from_fn(|j| pk33_bufs[off.wrapping_add(j)]);
        let h8 = dcroxide_txscript::stdaddr::hash160_33_x8(&pks);
        for (j, h) in h8.into_iter().enumerate() {
            hashes20[pk33_slot_idx[off.wrapping_add(j)]] = h;
        }
        off = off.wrapping_add(8);
    }
    while pk33_len.wrapping_sub(off) >= 4 {
        let pks: [[u8; 33]; 4] = core::array::from_fn(|j| pk33_bufs[off.wrapping_add(j)]);
        let h4 = dcroxide_txscript::stdaddr::hash160_33_x4(&pks);
        for (j, h) in h4.into_iter().enumerate() {
            hashes20[pk33_slot_idx[off.wrapping_add(j)]] = h;
        }
        off = off.wrapping_add(4);
    }
    while off < pk33_len {
        hashes20[pk33_slot_idx[off]] = dcroxide_txscript::stdaddr::hash160(&pk33_bufs[off]);
        off = off.wrapping_add(1);
    }

    // Build primary guessed scripts on the stack.
    let mut guesses: [Option<Guess>; PREVERIFY_BATCH_CLAIM] = [None; PREVERIFY_BATCH_CLAIM];
    for i in 0..p2pkh_len {
        let slot = p2pkh_slots[i].as_ref().expect("populated p2pkh slot");
        let gkind = match slot.kind {
            CanonicalP2pkhKind::Ecdsa => GuessKind::EcdsaP2pkh,
            CanonicalP2pkhKind::Schnorr => GuessKind::SchnorrP2pkh,
        };
        guesses[i] = Some(Guess::from_hash(slot.tag, &hashes20[i], gkind));
    }

    let mut valid = [false; PREVERIFY_BATCH_CLAIM];
    {
        let s0 = p2pkh_slots[0].as_ref().expect("populated first slot");
        let g0 = guesses[0].as_ref().expect("populated first guess");
        let first_item = CanonicalP2pkhItem {
            tx: s0.tx,
            tx_idx: s0.tx_in_idx,
            tx_hash: s0.tx_hash,
            pk_script: g0.script(),
            sig_bytes: s0.sig_bytes,
            pk_bytes: s0.pk_bytes,
            kind: s0.kind,
        };
        let mut batch_items = [first_item; PREVERIFY_BATCH_CLAIM];
        for i in 1..p2pkh_len {
            let slot = p2pkh_slots[i].as_ref().expect("populated p2pkh slot");
            let guess = guesses[i].as_ref().expect("populated guess");
            batch_items[i] = CanonicalP2pkhItem {
                tx: slot.tx,
                tx_idx: slot.tx_in_idx,
                tx_hash: slot.tx_hash,
                pk_script: guess.script(),
                sig_bytes: slot.sig_bytes,
                pk_bytes: slot.pk_bytes,
                kind: slot.kind,
            };
        }
        verify_canonical_p2pkh_batch(
            &batch_items[..p2pkh_len],
            Some(sig_cache),
            write_sig_cache,
            &mut valid[..p2pkh_len],
        );
    }

    // Record primary winners and collect any even-index `OP_SSGEN <-> OP_SSTXCHANGE` retries.
    let mut retry_slots = [0usize; PREVERIFY_BATCH_CLAIM];
    let mut retry_len = 0usize;
    for i in 0..p2pkh_len {
        let slot = p2pkh_slots[i].as_ref().expect("populated p2pkh slot");
        if valid[i] {
            out[slot.chunk_idx] = guesses[i];
        } else if let Some(alt) = slot.alt_tag {
            guesses[i].as_mut().expect("populated guess").set_tag(alt);
            retry_slots[retry_len] = i;
            retry_len = retry_len.wrapping_add(1);
        }
    }

    if retry_len > 0 {
        let mut retry_valid = [false; PREVERIFY_BATCH_CLAIM];
        {
            let i0 = retry_slots[0];
            let s0 = p2pkh_slots[i0].as_ref().expect("populated retry slot");
            let g0 = guesses[i0].as_ref().expect("populated retry guess");
            let first_item = CanonicalP2pkhItem {
                tx: s0.tx,
                tx_idx: s0.tx_in_idx,
                tx_hash: s0.tx_hash,
                pk_script: g0.script(),
                sig_bytes: s0.sig_bytes,
                pk_bytes: s0.pk_bytes,
                kind: s0.kind,
            };
            let mut retry_items = [first_item; PREVERIFY_BATCH_CLAIM];
            for (r, &idx) in retry_slots[1..retry_len].iter().enumerate() {
                let slot = p2pkh_slots[idx].as_ref().expect("populated p2pkh slot");
                let guess = guesses[idx].as_ref().expect("populated guess");
                retry_items[r.wrapping_add(1)] = CanonicalP2pkhItem {
                    tx: slot.tx,
                    tx_idx: slot.tx_in_idx,
                    tx_hash: slot.tx_hash,
                    pk_script: guess.script(),
                    sig_bytes: slot.sig_bytes,
                    pk_bytes: slot.pk_bytes,
                    kind: slot.kind,
                };
            }
            verify_canonical_p2pkh_batch(
                &retry_items[..retry_len],
                Some(sig_cache),
                write_sig_cache,
                &mut retry_valid[..retry_len],
            );
        }
        for (r, &idx) in retry_slots[..retry_len].iter().enumerate() {
            if retry_valid[r] {
                let slot = p2pkh_slots[idx].as_ref().expect("populated p2pkh slot");
                out[slot.chunk_idx] = guesses[idx];
            }
        }
    }
}

/// Check up to [`PREVERIFY_BATCH_CLAIM`] candidates from a single block.
#[allow(clippy::too_many_arguments)]
fn check_candidate_chunk(
    block: &MsgBlock,
    tx_hashes: &BlockTxHashes,
    chunk: &[Candidate],
    script_flags: ScriptFlags,
    sig_cache: &SigCache,
    write_sig_cache: bool,
    out: &mut [Option<Guess>; PREVERIFY_BATCH_CLAIM],
) {
    if chunk.is_empty() {
        return;
    }
    let mut refs = [(block, tx_hashes, chunk[0]); PREVERIFY_BATCH_CLAIM];
    for (i, &cand) in chunk.iter().enumerate().skip(1) {
        refs[i] = (block, tx_hashes, cand);
    }
    check_candidate_refs(
        &refs[..chunk.len()],
        script_flags,
        sig_cache,
        write_sig_cache,
        out,
    );
}

/// What pre-verifying some inputs on the calling thread came to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreverifiedInputs {
    /// The inputs that got a guess and were run.
    pub checked: u64,
    /// Those whose run succeeded.
    pub verified: u64,
}

/// Pre-verify every input of `block` that gets a guess, on the calling
/// thread, as the lane does, `tx_hashes` being the block's.
pub fn preverify_block(
    block: &MsgBlock,
    tx_hashes: &BlockTxHashes,
    sig_cache: &SigCache,
) -> PreverifiedInputs {
    tx_hashes.assert_for(block);
    let mut done = PreverifiedInputs::default();
    let all = candidates(block);
    let mut out = [None; PREVERIFY_BATCH_CLAIM];
    for chunk in all.chunks(PREVERIFY_BATCH_CLAIM) {
        check_candidate_chunk(block, tx_hashes, chunk, FLAGS, sig_cache, true, &mut out);
        done.checked = done.checked.wrapping_add(chunk.len() as u64);
        for slot in &out[..chunk.len()] {
            if slot.is_some() {
                done.verified = done.verified.wrapping_add(1);
            }
        }
    }
    done
}

/// What a `Preverifier` has counted.  Relaxed sums for a person to
/// read.
#[cfg(any(test, feature = "std"))]
#[derive(Default)]
struct Counters {
    blocks: AtomicU64,
    refused: AtomicU64,
    inputs: AtomicU64,
    checked: AtomicU64,
    verified: AtomicU64,
    cut_short: AtomicU64,
}

/// What a `Preverifier` has done.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreverifyCounts {
    /// Blocks queued for pre-verification.
    pub blocks: u64,
    /// Blocks refused because its queue held as many bytes as it may.
    /// Blocks offered after a shutdown are refused too, and not counted.
    pub refused: u64,
    /// The inputs of the queued blocks that got a guess.
    pub inputs: u64,
    /// Those the lane ran.
    pub checked: u64,
    /// Those of the run whose run succeeded: every signature of the
    /// guessed script verified, afresh or from the cache.
    pub verified: u64,
    /// Blocks withdrawn before the lane had run every input that got a
    /// guess: the chain reached them first, or the lane was closed.
    pub cut_short: u64,
}

/// Lock-free verified guess slot for one candidate input.
///
/// Each candidate index is claimed by at most one script-pool helper via
/// `BlockJob::next`.  On a successful full `Engine::execute()` under
/// [`FLAGS`] and script version 0, the helper stores the 20-byte pubkey
/// hash and optional stake opcode tag into `w0`/`w1`/`w2` (relaxed) and
/// then publishes `verified = 1` with `Release` ordering.  The connect
/// thread reads `verified` with `Acquire` ordering before checking `w0`,
/// `w1`, `w2` against the UTXO's actual `pk_script`.
#[cfg(any(test, feature = "std"))]
#[derive(Default)]
struct VerifiedSlot {
    w0: AtomicU64,
    w1: AtomicU64,
    w2: AtomicU64,
    verified: AtomicU8,
}

#[cfg(any(test, feature = "std"))]
impl VerifiedSlot {
    fn store_guess(&self, guess: &Guess) {
        let h = guess.hash_bytes();
        let w0 = u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        let w1 = u64::from_le_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
        let h2 = u64::from(u32::from_le_bytes([h[16], h[17], h[18], h[19]]));
        let kind_bits: u64 = match guess.kind {
            GuessKind::EcdsaP2pkh => 0,
            GuessKind::P2sh => 1,
            GuessKind::SchnorrP2pkh => 2,
        };
        let w2 = h2
            | (u64::from(guess.bytes[0]) << 32)
            | (u64::from(u8::from(guess.tagged)) << 40)
            | (kind_bits << 41);
        self.w0.store(w0, Ordering::Relaxed);
        self.w1.store(w1, Ordering::Relaxed);
        self.w2.store(w2, Ordering::Relaxed);
        self.verified.store(1, Ordering::Release);
    }

    /// Whether this candidate was verified in full against a guessed script
    /// byte-for-byte identical to `pk_script`.
    #[inline]
    fn matches_script(&self, pk_script: &[u8]) -> bool {
        if self.verified.load(Ordering::Acquire) == 0 {
            return false;
        }
        let w2 = self.w2.load(Ordering::Relaxed);
        let tagged = ((w2 >> 40) & 1) != 0;
        let kind_bits = (w2 >> 41) & 3;
        let tag = ((w2 >> 32) & 0xff) as u8;
        let expected_body_len = match kind_bits {
            0 => P2PKH_LEN,
            1 => P2SH_LEN,
            2 => P2PKH_SCHNORR_LEN,
            _ => return false,
        };
        let body = if tagged {
            if pk_script.len() != expected_body_len.wrapping_add(1) || pk_script[0] != tag {
                return false;
            }
            &pk_script[1..]
        } else {
            if pk_script.len() != expected_body_len {
                return false;
            }
            pk_script
        };
        let hash_slice = match kind_bits {
            0 => {
                if body[0] != OP_DUP
                    || body[1] != OP_HASH160
                    || body[2] != OP_DATA_20
                    || body[23] != OP_EQUALVERIFY
                    || body[24] != OP_CHECKSIG
                {
                    return false;
                }
                &body[3..23]
            }
            1 => {
                if body[0] != OP_HASH160 || body[1] != OP_DATA_20 || body[22] != OP_EQUAL {
                    return false;
                }
                &body[2..22]
            }
            2 => {
                if body[0] != OP_DUP
                    || body[1] != OP_HASH160
                    || body[2] != OP_DATA_20
                    || body[23] != OP_EQUALVERIFY
                    || body[24] != OP_2
                    || body[25] != OP_CHECKSIGALT
                {
                    return false;
                }
                &body[3..23]
            }
            _ => return false,
        };
        let w0 = self.w0.load(Ordering::Relaxed);
        let w1 = self.w1.load(Ordering::Relaxed);
        let p0 = u64::from_le_bytes([
            hash_slice[0],
            hash_slice[1],
            hash_slice[2],
            hash_slice[3],
            hash_slice[4],
            hash_slice[5],
            hash_slice[6],
            hash_slice[7],
        ]);
        let p1 = u64::from_le_bytes([
            hash_slice[8],
            hash_slice[9],
            hash_slice[10],
            hash_slice[11],
            hash_slice[12],
            hash_slice[13],
            hash_slice[14],
            hash_slice[15],
        ]);
        let p2 = u32::from_le_bytes([
            hash_slice[16],
            hash_slice[17],
            hash_slice[18],
            hash_slice[19],
        ]);
        p0 == w0 && p1 == w1 && p2 == (w2 as u32)
    }
}

/// Pre-verified script verdicts for one specific `(Arc<MsgBlock>,
/// Arc<BlockTxHashes>)` allocation pair.
///
/// Follows the allocation-identity pairing rule of [`crate::blockhashes`]:
/// holds `Weak` handles so attaching this table to `BlockTxHashes` creates
/// no `Arc` reference cycle, while keeping both control blocks pinned so
/// neither address can be reused while this table exists.  Connect-time
/// script validation only consults this table when both allocation pointers
/// match live handles, `script_flags` equals the table's verified flags,
/// `script_version == 0`, and the spent UTXO's `pk_script` matches the exact
/// guessed script that passed verification.
#[cfg(any(test, feature = "std"))]
pub(crate) struct PreverifiedBlock {
    block: Weak<MsgBlock>,
    tx_hashes: Weak<BlockTxHashes>,
    script_flags: ScriptFlags,
    /// Index in `candidates`/`slots` where regular-tree candidates begin
    /// (`0..stake_split` are stake tree, `stake_split..` are regular tree).
    stake_split: usize,
    candidates: Vec<Candidate>,
    slots: Vec<VerifiedSlot>,
    /// Number of pre-verify workers currently executing batches targeting this
    /// block (including cross-block Schnorr donors).  Connect waits briefly
    /// only when non-zero so in-flight 32-wide/cross-block batches publish
    /// their verified slots before `ScriptPool` runs.
    active_workers: AtomicU32,
    idle_lock: std::sync::Mutex<()>,
    idle_cond: std::sync::Condvar,
}

#[cfg(any(test, feature = "std"))]
impl core::fmt::Debug for PreverifiedBlock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreverifiedBlock")
            .field("script_flags", &self.script_flags)
            .field("candidates", &self.candidates.len())
            .field("stake_split", &self.stake_split)
            .finish()
    }
}

#[cfg(any(test, feature = "std"))]
impl PreverifiedBlock {
    fn new(
        block: &Arc<MsgBlock>,
        tx_hashes: &Arc<BlockTxHashes>,
        script_flags: ScriptFlags,
        candidates: Vec<Candidate>,
    ) -> Self {
        let stake_split = candidates.partition_point(|c| c.stake);
        let slots = (0..candidates.len())
            .map(|_| VerifiedSlot::default())
            .collect();
        Self {
            block: Arc::downgrade(block),
            tx_hashes: Arc::downgrade(tx_hashes),
            script_flags,
            stake_split,
            candidates,
            slots,
            active_workers: AtomicU32::new(0),
            idle_lock: std::sync::Mutex::new(()),
            idle_cond: std::sync::Condvar::new(),
        }
    }

    #[inline]
    fn enter_worker(&self) {
        self.active_workers.fetch_add(1, Ordering::SeqCst);
    }

    #[inline]
    fn leave_worker(&self) {
        if self.active_workers.fetch_sub(1, Ordering::SeqCst) == 1 {
            let _guard = self.idle_lock.lock().expect("preverify idle lock poisoned");
            self.idle_cond.notify_all();
        }
    }

    /// Wait for any in-flight pre-verification workers currently executing a
    /// batch on this block to publish their slots and exit.  Single `SeqCst`
    /// load fast path when idle.
    #[inline]
    pub(crate) fn wait_for_active_workers(&self) {
        if self.active_workers.load(Ordering::SeqCst) == 0 {
            return;
        }
        let mut guard = self.idle_lock.lock().expect("preverify idle lock poisoned");
        while self.active_workers.load(Ordering::SeqCst) != 0 {
            guard = self
                .idle_cond
                .wait(guard)
                .expect("preverify idle lock poisoned");
        }
    }

    /// Whether this verdict table belongs to the exact block and transaction
    /// hash allocations being validated (pointer identity, never hash
    /// equality).
    #[inline]
    pub(crate) fn matches_alloc(&self, block: &MsgBlock, tx_hashes: &BlockTxHashes) -> bool {
        self.block.strong_count() > 0
            && core::ptr::eq(self.block.as_ptr(), block)
            && self.tx_hashes.strong_count() > 0
            && core::ptr::eq(self.tx_hashes.as_ptr(), tx_hashes)
    }

    /// Whether these verdicts were checked under the exact consensus
    /// `script_flags` required when connecting the block.
    #[inline]
    pub(crate) fn matches_flags(&self, flags: ScriptFlags) -> bool {
        self.script_flags == flags
    }

    /// Linear cursor over the candidates of one transaction tree in strictly
    /// ascending `(tx_idx, tx_in_idx)` order.
    #[inline]
    pub(crate) fn cursor(&self, tx_tree_regular: bool) -> PreverifiedCursor<'_> {
        let (candidates, slots) = if tx_tree_regular {
            (
                &self.candidates[self.stake_split..],
                &self.slots[self.stake_split..],
            )
        } else {
            (
                &self.candidates[..self.stake_split],
                &self.slots[..self.stake_split],
            )
        };
        PreverifiedCursor {
            candidates,
            slots,
            pos: 0,
        }
    }
}

/// Monotonic O(1)-amortized lookup cursor over one tree's pre-verified
/// candidates.
#[cfg(any(test, feature = "std"))]
pub(crate) struct PreverifiedCursor<'a> {
    candidates: &'a [Candidate],
    slots: &'a [VerifiedSlot],
    pos: usize,
}

#[cfg(any(test, feature = "std"))]
impl PreverifiedCursor<'_> {
    /// Whether `(tx_idx, tx_in_idx)` was already verified in full under
    /// [`FLAGS`] and script version `0` against `pk_script`.
    ///
    /// Calls must arrive in strictly ascending `(tx_idx, tx_in_idx)` order.
    #[inline]
    pub(crate) fn is_verified(
        &mut self,
        tx_idx: usize,
        tx_in_idx: usize,
        script_version: u16,
        pk_script: &[u8],
    ) -> bool {
        if script_version != 0 || !(P2SH_LEN..=P2PKH_SCHNORR_LEN + 1).contains(&pk_script.len()) {
            return false;
        }
        let (Ok(tx_idx), Ok(tx_in_idx)) = (u32::try_from(tx_idx), u32::try_from(tx_in_idx)) else {
            return false;
        };
        while let Some(cand) = self.candidates.get(self.pos) {
            match (cand.tx_idx, cand.tx_in_idx).cmp(&(tx_idx, tx_in_idx)) {
                core::cmp::Ordering::Less => {
                    self.pos = self.pos.wrapping_add(1);
                }
                core::cmp::Ordering::Equal => {
                    let matched = self.slots[self.pos].matches_script(pk_script);
                    self.pos = self.pos.wrapping_add(1);
                    return matched;
                }
                core::cmp::Ordering::Greater => return false,
            }
        }
        false
    }
}

/// RAII guard balancing [`PreverifiedBlock::enter_worker`] and
/// [`PreverifiedBlock::leave_worker`] even if a batch unwinds.
#[cfg(any(test, feature = "std"))]
struct WorkerGuard {
    results: Arc<PreverifiedBlock>,
}

#[cfg(any(test, feature = "std"))]
impl WorkerGuard {
    #[inline]
    fn enter(results: &Arc<PreverifiedBlock>) -> Self {
        results.enter_worker();
        Self {
            results: Arc::clone(results),
        }
    }
}

#[cfg(any(test, feature = "std"))]
impl Drop for WorkerGuard {
    #[inline]
    fn drop(&mut self) {
        self.results.leave_worker();
    }
}

/// Frontier registry of queued [`BlockJob`]s that contain Schnorr P2PKH tasks,
/// allowing workers to combine 1..=3-item StakeShuffle Schnorr tails across up
/// to [`MAX_CROSS_BLOCKS`] queued blocks into a single multi-scalar batch.
///
/// Lock-ordering invariant: this mutex is NEVER acquired while holding
/// `scriptpool::Pool`'s mutex, and `Pool`'s mutex is NEVER acquired while
/// holding this mutex.
#[cfg(any(test, feature = "std"))]
#[derive(Default)]
struct PreverifyFrontier {
    entries: alloc::collections::VecDeque<(u64, Weak<BlockJob>)>,
}

#[cfg(any(test, feature = "std"))]
impl PreverifyFrontier {
    fn push(&mut self, seq: u64, job: Weak<BlockJob>) {
        self.entries.push_back((seq, job));
    }

    fn withdraw_through(&mut self, seq: u64) {
        while let Some(&(front_seq, _)) = self.entries.front() {
            if front_seq <= seq {
                self.entries.pop_front();
            } else {
                break;
            }
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    /// Opportunistically claim up to `max_more` Schnorr tasks from up to
    /// `MAX_CROSS_BLOCKS - 1` other compatible queued frontier blocks.
    fn gather_schnorr(
        &mut self,
        primary: &BlockJob,
        mut max_more: usize,
    ) -> Vec<(Arc<BlockJob>, WorkerGuard, usize, usize)> {
        let mut donors = Vec::new();
        if max_more == 0 {
            return donors;
        }
        // Lazily prune dead or finished entries from the front.
        while let Some((_, front)) = self.entries.front() {
            let prune = match front.upgrade() {
                None => true,
                Some(job) => {
                    job.withdrawn.load(Ordering::Relaxed)
                        || job.next_schnorr.load(Ordering::Relaxed) >= job.schnorr_end
                }
            };
            if prune {
                self.entries.pop_front();
            } else {
                break;
            }
        }
        for (_, weak) in self.entries.iter().take(MAX_CROSS_FRONTIER_SCAN) {
            if donors.len() >= MAX_CROSS_BLOCKS.wrapping_sub(1) || max_more == 0 {
                break;
            }
            let Some(donor) = weak.upgrade() else {
                continue;
            };
            if core::ptr::eq(Arc::as_ptr(&donor), primary) {
                continue;
            }
            if donor.script_flags != primary.script_flags
                || donor.write_sig_cache != primary.write_sig_cache
                || !Arc::ptr_eq(&donor.sig_cache, &primary.sig_cache)
            {
                continue;
            }
            if donor.withdrawn.load(Ordering::Relaxed)
                || donor.next_schnorr.load(Ordering::Relaxed) >= donor.schnorr_end
            {
                continue;
            }
            let guard = WorkerGuard::enter(&donor.results);
            if donor.withdrawn.load(Ordering::SeqCst) {
                drop(guard);
                continue;
            }
            if let Some((start, end)) = donor.claim_schnorr(max_more) {
                let got = end.wrapping_sub(start);
                max_more = max_more.saturating_sub(got);
                donors.push((donor, guard, start, end));
            }
        }
        donors
    }
}

/// The lane job of one block: its candidates partitioned by kind
/// (`[0..schnorr_end)` Schnorr, `[schnorr_end..ecdsa_end)` ECDSA, trailing
/// P2SH) so ECDSA chunks maximize 32-wide Montgomery inversion and small
/// Schnorr tails can batch across up to 4 queued frontier blocks.
#[cfg(any(test, feature = "std"))]
struct BlockJob {
    block: Arc<MsgBlock>,
    tx_hashes: Arc<BlockTxHashes>,
    results: Arc<PreverifiedBlock>,
    sig_cache: Arc<SigCache>,
    script_flags: ScriptFlags,
    write_sig_cache: bool,
    chunk_size: usize,
    /// Candidate indices into `results.candidates` / `results.slots`,
    /// partitioned `[0..schnorr_end)` Schnorr, `[schnorr_end..)` ECDSA/P2SH.
    task_order: Vec<u32>,
    schnorr_end: usize,
    next_schnorr: AtomicUsize,
    next_other: AtomicUsize,
    withdrawn: AtomicBool,
    frontier: Arc<std::sync::Mutex<PreverifyFrontier>>,
    counters: Arc<Counters>,
}

#[cfg(any(test, feature = "std"))]
impl BlockJob {
    /// Claim up to `max_n` Schnorr task indices from `[0..schnorr_end)`.
    fn claim_schnorr(&self, max_n: usize) -> Option<(usize, usize)> {
        let mut cur = self.next_schnorr.load(Ordering::Relaxed);
        while cur < self.schnorr_end {
            let end = cur.saturating_add(max_n).min(self.schnorr_end);
            match self.next_schnorr.compare_exchange_weak(
                cur,
                end,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some((cur, end)),
                Err(actual) => cur = actual,
            }
        }
        None
    }

    /// Claim up to `max_n` non-Schnorr task indices from `[schnorr_end..total)`.
    fn claim_other(&self, max_n: usize) -> Option<(usize, usize)> {
        let total = self.task_order.len();
        let mut cur = self.next_other.load(Ordering::Relaxed);
        while cur < total {
            let end = cur.saturating_add(max_n).min(total);
            match self.next_other.compare_exchange_weak(
                cur,
                end,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some((cur, end)),
                Err(actual) => cur = actual,
            }
        }
        None
    }

    /// Verify a single-block slice of `task_order[start..end]` and publish
    /// verified guesses into `self.results.slots`.
    fn run_local_slice(&self, start: usize, end: usize) {
        let order_slice = &self.task_order[start..end];
        let mut chunk = [self.results.candidates[0]; PREVERIFY_BATCH_CLAIM];
        for (i, &cand_idx) in order_slice.iter().enumerate() {
            chunk[i] = self.results.candidates[cand_idx as usize];
        }
        let mut out = [None; PREVERIFY_BATCH_CLAIM];
        check_candidate_chunk(
            &self.block,
            &self.tx_hashes,
            &chunk[..order_slice.len()],
            self.script_flags,
            &self.sig_cache,
            self.write_sig_cache,
            &mut out,
        );
        self.counters
            .checked
            .fetch_add(order_slice.len() as u64, Ordering::Relaxed);
        let mut verified = 0u64;
        for (i, slot) in out[..order_slice.len()].iter().enumerate() {
            if let Some(guess) = slot {
                let cand_idx = order_slice[i] as usize;
                self.results.slots[cand_idx].store_guess(guess);
                verified = verified.wrapping_add(1);
            }
        }
        if verified > 0 {
            self.counters
                .verified
                .fetch_add(verified, Ordering::Relaxed);
        }
    }
}

#[cfg(any(test, feature = "std"))]
impl LaneJob for BlockJob {
    fn step(&self) -> bool {
        if self.withdrawn.load(Ordering::SeqCst) {
            return false;
        }
        let _guard = WorkerGuard::enter(&self.results);
        if self.withdrawn.load(Ordering::SeqCst) {
            return false;
        }

        let schnorr_step = self.chunk_size.clamp(1, SCHNORR_BATCH_CLAIM);
        if let Some((s_start, s_end)) = self.claim_schnorr(schnorr_step) {
            let primary_n = s_end.wrapping_sub(s_start);
            if schnorr_step > 1 && primary_n < MIN_CROSS_SCHNORR_TRIGGER {
                let donors = {
                    let mut f = self
                        .frontier
                        .lock()
                        .expect("preverify frontier lock poisoned");
                    f.gather_schnorr(self, SCHNORR_BATCH_CLAIM.saturating_sub(primary_n))
                };
                if !donors.is_empty() {
                    let first_cand = self.results.candidates[self.task_order[s_start] as usize];
                    let mut refs: [(&MsgBlock, &BlockTxHashes, Candidate); PREVERIFY_BATCH_CLAIM] =
                        [(&self.block, &self.tx_hashes, first_cand); PREVERIFY_BATCH_CLAIM];
                    let mut owners: [(
                        usize, /* 0 = self, 1.. = donor+1 */
                        usize, /* cand_idx */
                    ); PREVERIFY_BATCH_CLAIM] = [(0, 0); PREVERIFY_BATCH_CLAIM];
                    let mut total = 0usize;
                    for &cand_idx in &self.task_order[s_start..s_end] {
                        let c = self.results.candidates[cand_idx as usize];
                        refs[total] = (&self.block, &self.tx_hashes, c);
                        owners[total] = (0, cand_idx as usize);
                        total = total.wrapping_add(1);
                    }
                    for (d_idx, (donor, _, d_start, d_end)) in donors.iter().enumerate() {
                        for &cand_idx in &donor.task_order[*d_start..*d_end] {
                            let c = donor.results.candidates[cand_idx as usize];
                            refs[total] = (&donor.block, &donor.tx_hashes, c);
                            owners[total] = (d_idx.wrapping_add(1), cand_idx as usize);
                            total = total.wrapping_add(1);
                        }
                    }
                    let mut out = [None; PREVERIFY_BATCH_CLAIM];
                    check_candidate_refs(
                        &refs[..total],
                        self.script_flags,
                        &self.sig_cache,
                        self.write_sig_cache,
                        &mut out,
                    );
                    self.counters
                        .checked
                        .fetch_add(total as u64, Ordering::Relaxed);
                    let mut verified = 0u64;
                    for (i, slot) in out[..total].iter().enumerate() {
                        if let Some(guess) = slot {
                            let (owner, cand_idx) = owners[i];
                            if owner == 0 {
                                self.results.slots[cand_idx].store_guess(guess);
                            } else {
                                donors[owner.wrapping_sub(1)].0.results.slots[cand_idx]
                                    .store_guess(guess);
                            }
                            verified = verified.wrapping_add(1);
                        }
                    }
                    if verified > 0 {
                        self.counters
                            .verified
                            .fetch_add(verified, Ordering::Relaxed);
                    }
                    // Donor WorkerGuards drop here, notifying any frontier waiters immediately.
                    return true;
                }
            }
            self.run_local_slice(s_start, s_end);
            return true;
        }

        let other_step = self.chunk_size.clamp(1, PREVERIFY_BATCH_CLAIM);
        if let Some((o_start, o_end)) = self.claim_other(other_step) {
            self.run_local_slice(o_start, o_end);
            return true;
        }
        false
    }

    fn exhausted(&self) -> bool {
        self.withdrawn.load(Ordering::Relaxed)
            || (self.next_schnorr.load(Ordering::Relaxed) >= self.schnorr_end
                && self.next_other.load(Ordering::Relaxed) >= self.task_order.len())
    }

    fn withdraw(&self) {
        if !self.withdrawn.swap(true, Ordering::SeqCst)
            && (self.next_schnorr.load(Ordering::Relaxed) < self.schnorr_end
                || self.next_other.load(Ordering::Relaxed) < self.task_order.len())
        {
            self.counters.cut_short.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// A block's number in the pre-verifier it was queued in, for
/// `Preverifier::withdraw_through`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ticket(u64);

/// Signature pre-verification on a lane of the process-wide script
/// pool (see the module documentation).  Dropping it shuts it down.
#[cfg(any(test, feature = "std"))]
pub struct Preverifier {
    lane: LaneHandle,
    sig_cache: Arc<SigCache>,
    /// Blocks at or below this height are not taken.
    floor: AtomicI64,
    /// Network wire magic (`0` means unset -> always use [`FLAGS`]).
    network: AtomicU32,
    /// Whether pre-verified signatures should also be inserted into
    /// `sig_cache` (`false` deep in IBD avoids cache lock contention since
    /// connect skips pre-verified slots directly via `PreverifiedBlock`).
    write_sig_cache: AtomicBool,
    /// Queued frontier blocks containing Schnorr tasks, for cross-block
    /// Schnorr batching across up to [`MAX_CROSS_BLOCKS`] blocks.
    frontier: Arc<std::sync::Mutex<PreverifyFrontier>>,
    counters: Arc<Counters>,
}

#[cfg(any(test, feature = "std"))]
impl Preverifier {
    /// A pre-verifier filling `sig_cache`, on at most `helpers` of the
    /// process-wide script pool's helpers at once, never more than the
    /// pool holds, whose queued blocks hold at most `max_bytes` bytes of
    /// serialized blocks.  `None` when that leaves it no helper: with
    /// `helpers` zero, or a pool of none, as on a machine of one logical
    /// CPU.  Its floor starts at the top: nothing is taken until
    /// `Preverifier::set_floor` lowers it.
    pub fn new(sig_cache: Arc<SigCache>, helpers: usize, max_bytes: usize) -> Option<Preverifier> {
        Preverifier::on_pool(Pool::global(), sig_cache, helpers, max_bytes)
    }

    /// `Preverifier::new` on the given pool.
    pub(crate) fn on_pool(
        pool: &Pool,
        sig_cache: Arc<SigCache>,
        helpers: usize,
        max_bytes: usize,
    ) -> Option<Preverifier> {
        // A lane without a helper is closed again as it is dropped.
        let lane = pool.open_lane(helpers, max_bytes);
        if lane.width() == 0 {
            return None;
        }
        Some(Preverifier {
            lane,
            sig_cache,
            floor: AtomicI64::new(i64::MAX),
            network: AtomicU32::new(0),
            write_sig_cache: AtomicBool::new(true),
            frontier: Arc::new(std::sync::Mutex::new(PreverifyFrontier::default())),
            counters: Arc::default(),
        })
    }

    /// The most helpers that check its blocks at once.
    pub fn helpers(&self) -> usize {
        self.lane.width()
    }

    /// Configure the network so pre-verification selects height-expected
    /// consensus `ScriptFlags` (allowing pre-verified verdicts to be reused
    /// across historical agenda boundaries during `--assumevalid=0` IBD).
    pub fn set_network(&self, net: CurrencyNet) {
        self.network.store(net.0, Ordering::Relaxed);
    }

    /// Control whether pre-verified signatures are also inserted into
    /// `SigCache`.  Disabling writes deep in IBD avoids `SigCache` lock
    /// contention while `PreverifiedBlock` still skips re-verification at
    /// connect time.
    pub fn set_write_sig_cache(&self, write: bool) {
        self.write_sig_cache.store(write, Ordering::Relaxed);
    }

    /// Take only blocks above `height` from now on: the chain checks no
    /// script of a block at or below it.  A wrong floor costs work done
    /// for nothing or not done, never a verdict.
    pub fn set_floor(&self, height: i64) {
        self.floor.store(height, Ordering::Relaxed);
    }

    /// The height at and below which blocks are not taken.
    pub fn floor(&self) -> i64 {
        self.floor.load(Ordering::Relaxed)
    }

    /// Queue the block for pre-verification, unless its header's height
    /// is at or below the floor, none of its inputs gets a guess, the
    /// pre-verifier was shut down or its queue would then hold more than
    /// its bytes.  The ticket to withdraw it with, when it was queued.
    ///
    /// The block and its hashes are held by reference count until the
    /// block is withdrawn; nothing of it is copied.
    pub fn submit(&self, block: &HashedBlock) -> Option<Ticket> {
        let height_u32 = block.block().header.height;
        let height = i64::from(height_u32);
        if height <= self.floor() {
            return None;
        }
        // Skip blocks that already failed context-free data sanity or
        // exceed the block sig-op limit under every agenda state so
        // pre-verification does not spend CPU on doomed blocks.
        if block.data_sanity_failed() || !block.sig_ops_within_limit() {
            return None;
        }
        let net = self.network.load(Ordering::Relaxed);
        let script_flags = if net != 0 {
            expected_script_flags(CurrencyNet(net), height_u32)
        } else {
            FLAGS
        };
        self.submit_hashed_with_flags(
            block.block(),
            block.tx_hashes(),
            script_flags,
            u64::from(height_u32),
        )
    }

    /// `Preverifier::submit` given the block and its hashes, without
    /// the floor.
    #[cfg(test)]
    pub(crate) fn submit_hashed(
        &self,
        block: &Arc<MsgBlock>,
        tx_hashes: &Arc<BlockTxHashes>,
    ) -> Option<Ticket> {
        self.submit_hashed_with_flags(block, tx_hashes, FLAGS, u64::from(block.header.height))
    }

    fn submit_hashed_with_flags(
        &self,
        block: &Arc<MsgBlock>,
        tx_hashes: &Arc<BlockTxHashes>,
        script_flags: ScriptFlags,
        priority: u64,
    ) -> Option<Ticket> {
        tx_hashes.assert_for(block);
        let candidates = candidates(block);
        if candidates.is_empty() {
            return None;
        }
        let inputs = candidates.len();
        let (task_order, schnorr_end) = build_kind_partition(&candidates);
        let results = Arc::new(PreverifiedBlock::new(
            block,
            tx_hashes,
            script_flags,
            candidates,
        ));
        let job = Arc::new(BlockJob {
            block: Arc::clone(block),
            tx_hashes: Arc::clone(tx_hashes),
            results: Arc::clone(&results),
            sig_cache: Arc::clone(&self.sig_cache),
            script_flags,
            write_sig_cache: self.write_sig_cache.load(Ordering::Relaxed),
            chunk_size: PREVERIFY_BATCH_CLAIM,
            task_order,
            schnorr_end,
            next_schnorr: AtomicUsize::new(0),
            next_other: AtomicUsize::new(schnorr_end),
            withdrawn: AtomicBool::new(false),
            frontier: Arc::clone(&self.frontier),
            counters: Arc::clone(&self.counters),
        });
        let weak_job = Arc::downgrade(&job);
        let units = schnorr_end.div_ceil(SCHNORR_BATCH_CLAIM).saturating_add(
            inputs
                .saturating_sub(schnorr_end)
                .div_ceil(PREVERIFY_BATCH_CLAIM),
        );
        match self
            .lane
            .submit_with_priority(block.serialize_size(), units, priority, job)
        {
            Ok(seq) => {
                if schnorr_end > 0 {
                    self.frontier
                        .lock()
                        .expect("preverify frontier lock poisoned")
                        .push(seq, weak_job);
                }
                tx_hashes.set_preverified(results);
                self.counters.blocks.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .inputs
                    .fetch_add(u64::try_from(inputs).unwrap_or(u64::MAX), Ordering::Relaxed);
                Some(Ticket(seq))
            }
            // A block refused for room is counted; one refused because
            // the pre-verifier was shut down is not.
            Err(Refusal::Full) => {
                self.counters.refused.fetch_add(1, Ordering::Relaxed);
                None
            }
            Err(Refusal::Closed) => None,
        }
    }

    /// Withdraw the block of `ticket` and every block queued before it:
    /// no helper starts another input of them, and the pre-verifier
    /// lets go of them.  A helper inside one finishes the input it
    /// holds.
    pub fn withdraw_through(&self, ticket: Ticket) {
        self.lane.withdraw_through(ticket.0);
        self.frontier
            .lock()
            .expect("preverify frontier lock poisoned")
            .withdraw_through(ticket.0);
    }

    /// Refuse every later block, withdraw the queued ones, and return
    /// once no helper is checking one of them.  A helper inside an input
    /// finishes it first.
    pub fn shutdown(&self) {
        self.frontier
            .lock()
            .expect("preverify frontier lock poisoned")
            .clear();
        self.lane.close();
    }

    /// What it has done so far.
    pub fn counts(&self) -> PreverifyCounts {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let counters = &*self.counters;
        PreverifyCounts {
            blocks: load(&counters.blocks),
            refused: load(&counters.refused),
            inputs: load(&counters.inputs),
            checked: load(&counters.checked),
            verified: load(&counters.verified),
            cut_short: load(&counters.cut_short),
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "test arithmetic over small fixed values"
)]
mod tests {
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    use dcroxide_stake::TxType;
    use dcroxide_txscript::sign::{SignatureType, raw_tx_in_signature};
    use dcroxide_txscript::{
        OP_2, OP_3, OP_CHECKMULTISIG, OP_CHECKSIGALT, OP_RETURN, OP_SSTXCHANGE,
        SIG_HASH_ANY_ONE_CAN_PAY, SIG_HASH_NONE, SIG_HASH_SINGLE, ScriptBuilder, SigHashType,
    };
    use dcroxide_wire::{BlockHeader, TxIn, TxOut};

    use super::*;
    use crate::RuleError;
    use crate::UtxoEntry;
    use crate::scriptpool::Batch;
    use crate::utxoview::UtxoView;
    use crate::validate::check_block_scripts;

    /// How long a test waits for something that must happen.
    const WATCHDOG: Duration = Duration::from_secs(60);

    /// Poll until `done` holds, failing the test after the watchdog.
    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let start = std::time::Instant::now();
        while !done() {
            assert!(start.elapsed() < WATCHDOG, "timed out waiting until {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn secp_key(tag: u8) -> ([u8; 32], Vec<u8>) {
        let mut private = [tag; 32];
        private[0] = 0x01;
        let public = dcroxide_dcrec::secp256k1::PrivateKey::from_bytes(&private)
            .expect("valid key")
            .public_key()
            .serialize_compressed()
            .to_vec();
        (private, public)
    }

    fn p2pkh(tag: Option<u8>, public: &[u8]) -> Vec<u8> {
        let builder = match tag {
            Some(tag) => ScriptBuilder::new().add_op(tag),
            None => ScriptBuilder::new(),
        };
        builder
            .add_op(OP_DUP)
            .add_op(OP_HASH160)
            .add_data(&dcroxide_txscript::stdaddr::hash160(public))
            .add_op(OP_EQUALVERIFY)
            .add_op(OP_CHECKSIG)
            .script()
            .expect("builds")
    }

    /// How a spent output is locked.
    #[derive(Clone, Copy)]
    enum Lock {
        /// Pay to the hash of the key's public key, behind the first
        /// stake opcode when one is given; the signature is made over
        /// the script behind the second, which is the same one unless a
        /// test wants it otherwise.
        PubKeyHash(u8, Option<u8>, Option<u8>),
        /// Two of the three keys from this one on: two signature pushes.
        TwoOfThree(u8),
        /// The key's public key under Schnorr: one signature push.
        Schnorr(u8),
    }

    impl Lock {
        fn pkh(key: u8, tag: Option<u8>) -> Lock {
            Lock::PubKeyHash(key, tag, tag)
        }

        fn pk_script(self) -> Vec<u8> {
            match self {
                Lock::PubKeyHash(key, tag, _) => p2pkh(tag, &secp_key(key).1),
                Lock::TwoOfThree(key) => ScriptBuilder::new()
                    .add_op(OP_2)
                    .add_data(&secp_key(key).1)
                    .add_data(&secp_key(key + 1).1)
                    .add_data(&secp_key(key + 2).1)
                    .add_op(OP_3)
                    .add_op(OP_CHECKMULTISIG)
                    .script()
                    .expect("builds"),
                Lock::Schnorr(key) => ScriptBuilder::new()
                    .add_data(&secp_key(key).1)
                    .add_op(OP_2)
                    .add_op(OP_CHECKSIGALT)
                    .script()
                    .expect("builds"),
            }
        }

        fn sig_script(self, tx: &MsgTx, idx: usize) -> Vec<u8> {
            let sign = |script: &[u8], key: u8, sig_type| {
                raw_tx_in_signature(tx, idx, script, SIG_HASH_ALL, &secp_key(key).0, sig_type)
                    .expect("signs")
            };
            let ecdsa = SignatureType::EcdsaSecp256k1;
            match self {
                Lock::PubKeyHash(key, _, signed_tag) => {
                    let signed_over = p2pkh(signed_tag, &secp_key(key).1);
                    ScriptBuilder::new()
                        .add_data(&sign(&signed_over, key, ecdsa))
                        .add_data(&secp_key(key).1)
                        .script()
                        .expect("builds")
                }
                Lock::TwoOfThree(key) => {
                    let script = self.pk_script();
                    ScriptBuilder::new()
                        .add_data(&sign(&script, key, ecdsa))
                        .add_data(&sign(&script, key + 2, ecdsa))
                        .script()
                        .expect("builds")
                }
                Lock::Schnorr(key) => ScriptBuilder::new()
                    .add_data(&sign(
                        &self.pk_script(),
                        key,
                        SignatureType::SchnorrSecp256k1,
                    ))
                    .script()
                    .expect("builds"),
            }
        }
    }

    /// One input of a test transaction: the outpoint's tree and index,
    /// and the lock of the output it spends; `None` for a stakebase.
    type Spend = Option<(i8, u32, Lock)>;

    /// A transaction with the given inputs and outputs, every input
    /// signed, the outputs it spends added to the view.  `fill` makes its
    /// outpoints its own.
    fn signed_tx(fill: u8, spends: &[Spend], outputs: Vec<Vec<u8>>, view: &mut UtxoView) -> MsgTx {
        let mut tx = MsgTx {
            tx_in: spends
                .iter()
                .enumerate()
                .map(|(i, spend)| TxIn {
                    previous_out_point: match spend {
                        Some((tree, index, _)) => OutPoint {
                            hash: Hash([fill.wrapping_add(i as u8); 32]),
                            index: *index,
                            tree: *tree,
                        },
                        None => OutPoint {
                            hash: Hash::ZERO,
                            index: u32::MAX,
                            tree: TX_TREE_REGULAR,
                        },
                    },
                    sequence: u32::MAX,
                    ..TxIn::default()
                })
                .collect(),
            tx_out: outputs
                .into_iter()
                .enumerate()
                .map(|(i, pk_script)| TxOut {
                    value: 1_000 + i as i64,
                    version: 0,
                    pk_script,
                })
                .collect(),
            lock_time: u32::from(fill),
            ..MsgTx::default()
        };
        for (idx, spend) in spends.iter().enumerate() {
            let Some((_, _, lock)) = spend else {
                continue;
            };
            tx.tx_in[idx].signature_script = lock.sig_script(&tx, idx);
            view.insert_entry(
                &tx.tx_in[idx].previous_out_point,
                UtxoEntry::new(
                    100_000_000,
                    lock.pk_script(),
                    100,
                    0,
                    0,
                    false,
                    false,
                    TxType::Regular,
                    None,
                ),
            );
        }
        tx
    }

    fn null_data() -> Vec<u8> {
        vec![OP_RETURN, 0x00]
    }

    /// The inputs of [`signed_block`] that get a guess, and those of
    /// them whose guess is the script they spend.
    const CANDIDATES: u64 = 14;
    const RIGHT_GUESSES: u64 = 14;
    /// The entries the connect checks of [`signed_block`] leave in a
    /// cold cache: one for each of its sixteen inputs.  The two
    /// signatures of the multisignature spend share one signature hash,
    /// which is the cache's key, so the second's entry replaces the
    /// first's.
    const SIGNATURES: usize = 16;

    /// A block whose two trees spend every kind of output the guess
    /// tells apart, with one wrong guess and two inputs that get none,
    /// and the view of what it spends.
    ///
    /// The regular tree: a coinbase-style transaction; one of six plain
    /// pay-to-pubkey-hash spends and three of stake outputs, a vote's
    /// payout, a revocation's and a ticket's change, the last of which
    /// the guess takes for a vote's payout; one of a two-of-three
    /// multisignature spend and a Schnorr spend, which get no guess.
    /// The stake tree: a vote spending its ticket, a revocation spending
    /// its ticket, and a ticket purchase spending a plain output, a
    /// vote's payout and a revocation's.
    fn signed_block() -> (MsgBlock, UtxoView) {
        let mut view = UtxoView::new();
        let pkh = |key: u8| Some((TX_TREE_REGULAR, 0, Lock::pkh(key, None)));
        let staked =
            |index: u32, key: u8, tag: u8| Some((TX_TREE_STAKE, index, Lock::pkh(key, Some(tag))));
        let plain: Vec<Spend> = (0..6u8).map(|i| pkh(0x40 + i)).collect();
        let mut stake_spends = plain;
        stake_spends.extend([
            staked(2, 0x50, OP_SSGEN),
            staked(0, 0x51, OP_SSRTX),
            staked(2, 0x52, OP_SSTXCHANGE),
        ]);
        let transactions = vec![
            signed_tx(0x01, &[None], vec![null_data()], &mut view),
            signed_tx(0x10, &stake_spends, vec![null_data()], &mut view),
            signed_tx(
                0x20,
                &[
                    Some((TX_TREE_REGULAR, 0, Lock::TwoOfThree(0x60))),
                    Some((TX_TREE_REGULAR, 1, Lock::Schnorr(0x64))),
                ],
                vec![null_data()],
                &mut view,
            ),
        ];
        let vote = signed_tx(
            0x30,
            &[None, staked(0, 0x70, OP_SSTX)],
            vec![
                null_data(),
                null_data(),
                p2pkh(Some(OP_SSGEN), &secp_key(0x71).1),
            ],
            &mut view,
        );
        let revocation = signed_tx(
            0x38,
            &[staked(0, 0x72, OP_SSTX)],
            vec![p2pkh(Some(OP_SSRTX), &secp_key(0x73).1)],
            &mut view,
        );
        let ticket = signed_tx(
            0x40,
            &[
                pkh(0x74),
                staked(3, 0x75, OP_SSGEN),
                staked(0, 0x76, OP_SSRTX),
            ],
            vec![
                p2pkh(Some(OP_SSTX), &secp_key(0x77).1),
                null_data(),
                p2pkh(Some(OP_SSTXCHANGE), &secp_key(0x78).1),
            ],
            &mut view,
        );
        let block = MsgBlock {
            header: BlockHeader::from_bytes(&[0u8; 180]).expect("zero header").0,
            transactions,
            stransactions: vec![vote, revocation, ticket],
        };
        (block, view)
    }

    /// The script check of both trees, as the chain runs it after the
    /// assume-valid block, with the given cache.
    fn verdicts(
        block: &MsgBlock,
        view: &UtxoView,
        cache: Option<&SigCache>,
    ) -> [Result<(), RuleError>; 2] {
        [false, true].map(|regular| check_block_scripts(block, view, regular, FLAGS, cache, true))
    }

    /// `entries` where the signature cache keeps entries, and none where
    /// it is the script crate's inert stand-in, as it is in a build
    /// without `std`.
    fn stored(entries: usize) -> usize {
        if cfg!(feature = "std") { entries } else { 0 }
    }

    /// The entries of the caches [`four_ways`] used: the one the
    /// connect checks filled alone, and those `preverify_block` and a
    /// lane filled, before the connect checks ran and after.
    #[derive(Debug, PartialEq, Eq)]
    struct Entries {
        cold: usize,
        preverified: [usize; 2],
        lane: [usize; 2],
    }

    /// The verdicts of both trees without a cache, with a cold one, with
    /// one `preverify_block` filled and with one a lane filled, which
    /// must all be the same; returned with what the two pre-verifications
    /// counted and the entries of the caches.
    fn four_ways(
        block: &MsgBlock,
        view: &UtxoView,
    ) -> (
        [Result<(), RuleError>; 2],
        PreverifiedInputs,
        PreverifyCounts,
        Entries,
    ) {
        let bare = verdicts(block, view, None);
        let cold_cache = SigCache::new(1_000);
        let cold = verdicts(block, view, Some(&cold_cache));
        assert_eq!(cold, bare, "a cold cache");

        let warmed = SigCache::new(1_000);
        let tx_hashes = BlockTxHashes::compute(block);
        let done = preverify_block(block, &tx_hashes, &warmed);
        let preverified = warmed.len();
        assert_eq!(verdicts(block, view, Some(&warmed)), bare, "pre-verified");

        let pool = Pool::for_tests(3);
        let cache = Arc::new(SigCache::new(1_000));
        let preverifier =
            Preverifier::on_pool(&pool, Arc::clone(&cache), 2, usize::MAX).expect("a lane");
        let shared = Arc::new(block.clone());
        let ticket = preverifier.submit_hashed(&shared, &Arc::new(tx_hashes));
        assert_eq!(ticket.is_some(), done.checked > 0);
        // A unit is counted once its run, and what it added, is done.
        wait_until("the lane has run every input", || {
            let counts = preverifier.counts();
            counts.checked == counts.inputs
        });
        let lane = cache.len();
        assert_eq!(
            verdicts(block, view, Some(&cache)),
            bare,
            "pre-verified on a lane"
        );
        preverifier.shutdown();
        assert_eq!(
            Arc::strong_count(&shared),
            1,
            "the lane let go of the block"
        );
        let entries = Entries {
            cold: cold_cache.len(),
            preverified: [preverified, warmed.len()],
            lane: [lane, cache.len()],
        };
        (bare, done, preverifier.counts(), entries)
    }

    /// The template, the stake opcode chosen for each kind of spend, and
    /// the scripts guessed from them.
    #[test]
    fn the_guess_is_made_for_the_one_template() {
        let (_, key) = secp_key(0x11);
        let mut sig = [0x30u8; 72];
        sig[71] = SIG_HASH_ALL.0;
        let script = |pushes: &[&[u8]]| {
            let mut builder = ScriptBuilder::new();
            for push in pushes {
                builder = builder.add_data(push);
            }
            builder.script().expect("builds")
        };
        let both = script(&[&sig, &key]);
        assert_eq!(sig_and_key(&both), Some((&sig[..], &key[..])));
        let uncompressed = [0x04u8; 65];
        assert!(sig_and_key(&script(&[&sig, &uncompressed])).is_some());
        // The shortest a builder pushes with OP_DATA_N: one byte and the
        // hash type (a lone 0x01 is pushed as OP_1).
        assert!(sig_and_key(&script(&[&sig[70..], &key])).is_some());
        assert!(sig_and_key(&[&[0x01, SIG_HASH_ALL.0][..], &script(&[&key])].concat()).is_some());
        for (what, bad) in [
            ("empty", Vec::new()),
            ("one push", script(&[&sig])),
            ("three pushes", script(&[&sig, &key, &key])),
            ("a 32-byte key", script(&[&sig, &key[..32]])),
            ("a 34-byte key", script(&[&sig, &[0x02; 34]])),
            ("a trailing byte", [both.as_slice(), &[0x51]].concat()),
            ("a truncated key", both[..both.len() - 1].to_vec()),
            (
                "an empty signature",
                [&[0x00u8][..], &script(&[&key])].concat(),
            ),
            (
                "a signature behind OP_PUSHDATA1",
                [&[0x4c, 72][..], &sig, &script(&[&key])].concat(),
            ),
            (
                "a signature of 76 bytes",
                script(&[&[&[0x30; 75][..], &[SIG_HASH_ALL.0]].concat(), &key]),
            ),
            ("a signature running off the end", vec![0x48, 0x30]),
        ] {
            assert_eq!(sig_and_key(&bad), None, "{what}");
        }
        // A signature of any other hash type, whose signature hash
        // serializes the whole prefix again.
        for hash_type in [0x00, 0x02, 0x03, 0x41, 0x81, 0x82, 0x83] {
            let mut other = sig;
            other[71] = hash_type;
            assert_eq!(
                sig_and_key(&script(&[&other, &key])),
                None,
                "hash type {hash_type:#x}"
            );
        }

        // A real signature under each hash type: only `SigHashAll` gets
        // a guess, which verifies and is cached.
        let (private, public) = secp_key(0x12);
        let spent = p2pkh(None, &public);
        let any_one_can_pay =
            |hash_type: SigHashType| SigHashType(hash_type.0 | SIG_HASH_ANY_ONE_CAN_PAY.0);
        for (hash_type, want) in [
            (SIG_HASH_ALL, Some(true)),
            (SIG_HASH_NONE, None),
            (SIG_HASH_SINGLE, None),
            (any_one_can_pay(SIG_HASH_ALL), None),
            (any_one_can_pay(SIG_HASH_NONE), None),
        ] {
            let mut tx = MsgTx {
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash([7; 32]),
                        index: 0,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    ..TxIn::default()
                }],
                tx_out: vec![TxOut {
                    value: 1,
                    version: 0,
                    pk_script: null_data(),
                }],
                ..MsgTx::default()
            };
            let signature = raw_tx_in_signature(
                &tx,
                0,
                &spent,
                hash_type,
                &private,
                SignatureType::EcdsaSecp256k1,
            )
            .expect("signs");
            tx.tx_in[0].signature_script = ScriptBuilder::new()
                .add_data(&signature)
                .add_data(&public)
                .script()
                .expect("builds");
            let cache = SigCache::new(10);
            assert_eq!(
                preverify_input(&tx, 0, &tx.tx_hash(), false, &cache),
                want,
                "{hash_type:?}"
            );
            assert_eq!(
                cache.len(),
                stored(usize::from(want.is_some())),
                "{hash_type:?}"
            );
        }

        let out = |tree, index| OutPoint {
            hash: Hash([1; 32]),
            index,
            tree,
        };
        let spender = |first: Vec<u8>| MsgTx {
            tx_out: vec![TxOut {
                value: 0,
                version: 0,
                pk_script: first,
            }],
            ..MsgTx::default()
        };
        let vote = spender(null_data());
        let ticket = spender(p2pkh(Some(OP_SSTX), &key));
        let plain = MsgTx::default();
        for (spender, prev, stake_tree, want) in [
            (&plain, out(TX_TREE_REGULAR, 0), false, Some(None)),
            (&plain, out(TX_TREE_REGULAR, 7), true, Some(None)),
            (&vote, out(TX_TREE_STAKE, 0), true, Some(Some(OP_SSTX))),
            (&plain, out(TX_TREE_STAKE, 0), true, Some(Some(OP_SSTX))),
            (&ticket, out(TX_TREE_STAKE, 0), true, Some(Some(OP_SSRTX))),
            (&vote, out(TX_TREE_STAKE, 0), false, Some(Some(OP_SSRTX))),
            (&plain, out(TX_TREE_STAKE, 1), true, Some(Some(OP_SSRTX))),
            (
                &ticket,
                out(TX_TREE_STAKE, 2),
                true,
                Some(Some(OP_SSTXCHANGE)),
            ),
            (&ticket, out(TX_TREE_STAKE, 3), true, Some(Some(OP_SSGEN))),
            (&plain, out(TX_TREE_STAKE, 2), false, Some(Some(OP_SSGEN))),
            (&plain, out(TX_TREE_STAKE, 9), false, Some(Some(OP_SSGEN))),
            (&plain, out(2, 0), false, None),
            (&plain, out(-1, 0), true, None),
        ] {
            assert_eq!(
                guessed_tag(spender, &prev, stake_tree),
                want,
                "{prev:?} from the stake tree: {stake_tree}"
            );
        }
        assert_eq!(fallback_tag(Some(OP_SSTXCHANGE), 2), Some(OP_SSGEN));
        assert_eq!(fallback_tag(Some(OP_SSGEN), 2), Some(OP_SSTXCHANGE));
        assert_eq!(fallback_tag(Some(OP_SSGEN), 3), None);
        assert_eq!(fallback_tag(Some(OP_SSTX), 0), None);

        // A coinbase-style input gets no guess, whatever its signature
        // script holds: no script of it is ever checked.
        let mut coinbase = MsgTx::default();
        coinbase.tx_in.push(TxIn {
            previous_out_point: OutPoint {
                hash: Hash::ZERO,
                index: u32::MAX,
                tree: TX_TREE_REGULAR,
            },
            signature_script: both.clone(),
            ..TxIn::default()
        });
        let cache = SigCache::new(10);
        assert_eq!(
            preverify_input(&coinbase, 0, &coinbase.tx_hash(), false, &cache),
            None
        );
        let shaped = MsgBlock {
            header: BlockHeader::from_bytes(&[0u8; 180]).expect("zero header").0,
            transactions: vec![coinbase.clone()],
            stransactions: vec![coinbase],
        };
        assert!(candidates(&shaped).is_empty());

        for tag in [None, Some(OP_SSTX), Some(OP_SSGEN), Some(OP_SSRTX)] {
            assert_eq!(Guess::new(tag, &key).script(), p2pkh(tag, &key).as_slice());
        }
        assert_eq!(
            Guess::new(None, &uncompressed).script(),
            p2pkh(None, &uncompressed)
        );
    }

    /// A block's scripts get the same verdict whether its signatures
    /// were pre-verified or not: `Ok`, and for any one bad signature,
    /// in either tree, guessed for or not, the same error naming the
    /// same input.  The guesses are made for the inputs they should be
    /// and verify where they are right, and what they cache is what the
    /// connect checks then find: the checks add only the entries of the
    /// inputs no right guess reached, and end with the entries they
    /// leave in a cold cache, where a guess cached under another hash
    /// would leave more.
    #[test]
    fn pre_verified_blocks_get_the_verdicts_they_get_without() {
        let (block, view) = signed_block();
        let (verdict, done, counts, entries) = four_ways(&block, &view);
        assert_eq!(verdict, [Ok(()), Ok(())]);
        let right = stored(RIGHT_GUESSES as usize);
        let all = stored(SIGNATURES);
        assert_eq!(
            entries,
            Entries {
                cold: all,
                preverified: [right, all],
                lane: [right, all],
            }
        );
        assert_eq!(
            done,
            PreverifiedInputs {
                checked: CANDIDATES,
                verified: RIGHT_GUESSES,
            }
        );
        assert_eq!(
            counts,
            PreverifyCounts {
                blocks: 1,
                refused: 0,
                inputs: CANDIDATES,
                checked: CANDIDATES,
                verified: RIGHT_GUESSES,
                cut_short: 0,
            }
        );
        let found = candidates(&block);
        assert_eq!(found.len() as u64, CANDIDATES);
        // The stake tree's first, then the regular tree's; the vote's
        // stakebase and the inputs without the template are left out.
        assert!(found[..5].iter().all(|c| c.stake));
        assert_eq!(
            found[..2]
                .iter()
                .map(|c| (c.tx_idx, c.tx_in_idx, c.tag))
                .collect::<Vec<_>>(),
            [(0, 1, Some(OP_SSTX)), (1, 0, Some(OP_SSTX))]
        );
        assert!(found[5..].iter().all(|c| !c.stake && c.tx_idx == 1));

        // One bad signature at a time, wherever it is.
        let mut places = Vec::new();
        for (stake, txs) in [(true, &block.stransactions), (false, &block.transactions)] {
            for (tx_idx, tx) in txs.iter().enumerate() {
                for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
                    if tx_in.previous_out_point.index != u32::MAX {
                        places.push((stake, tx_idx, tx_in_idx));
                    }
                }
            }
        }
        assert_eq!(places.len(), 16);
        for (stake, tx_idx, tx_in_idx) in places {
            let mut forged = block.clone();
            {
                let txs = if stake {
                    &mut forged.stransactions
                } else {
                    &mut forged.transactions
                };
                txs[tx_idx].tx_in[tx_in_idx].signature_script[10] ^= 0x01;
            }
            let (verdict, _, _, _) = four_ways(&forged, &view);
            let tree = usize::from(!stake);
            let err = verdict[tree].clone().expect_err("a bad signature");
            let tx = if stake {
                &forged.stransactions[tx_idx]
            } else {
                &forged.transactions[tx_idx]
            };
            assert!(
                err.description.starts_with(&format!(
                    "failed to validate input {}:{tx_in_idx} ",
                    tx.tx_hash()
                )),
                "{}",
                err.description
            );
            assert_eq!(verdict[1 - tree], Ok(()));
        }
    }

    /// Signatures that do not verify for their input are never taken
    /// for ones that do: a forged signature, one made with another key
    /// and one made for another input of the transaction fail their
    /// pre-verification and are rejected at connect as they are
    /// without it.
    #[test]
    fn a_forged_or_mismatched_signature_is_never_cached() {
        let (block, view) = signed_block();
        let regular = 1;
        type Spoil = fn(&mut MsgTx);
        let cases: [(&str, Spoil); 3] = [
            ("forged", |tx| tx.tx_in[0].signature_script[12] ^= 0x80),
            ("another key", |tx| {
                // The signature of input 1, whose key differs, behind
                // input 0's own key.
                let theirs = sig_and_key(&tx.tx_in[1].signature_script)
                    .map(|(sig, _)| sig.to_vec())
                    .expect("template");
                let mine = sig_and_key(&tx.tx_in[0].signature_script)
                    .map(|(_, key)| key.to_vec())
                    .expect("template");
                tx.tx_in[0].signature_script = ScriptBuilder::new()
                    .add_data(&theirs)
                    .add_data(&mine)
                    .script()
                    .expect("builds");
            }),
            ("another input", |tx| {
                // Input 1's whole signature script on input 0.
                tx.tx_in[0].signature_script = tx.tx_in[1].signature_script.clone();
            }),
        ];
        for (what, spoil) in cases {
            let mut bad = block.clone();
            spoil(&mut bad.transactions[regular]);
            let (verdict, done, counts, _) = four_ways(&bad, &view);
            assert_eq!(verdict[0], Ok(()), "{what}: the stake tree");
            let err = verdict[1].clone().expect_err(what);
            assert!(
                err.description.starts_with(&format!(
                    "failed to validate input {}:0 ",
                    bad.transactions[regular].tx_hash()
                )),
                "{what}: {}",
                err.description
            );
            assert_eq!(done.verified, RIGHT_GUESSES - 1, "{what}");
            assert_eq!(counts.verified, RIGHT_GUESSES - 1, "{what}");
        }
    }

    /// A signature made over the script the lane guesses, where the
    /// output spent pays to another, verifies on the lane and is cached
    /// under the guessed script's signature hash, which the connect
    /// check of that input does not compute: the input is rejected as
    /// it is without pre-verification.
    #[test]
    fn a_signature_over_the_guessed_script_does_not_pass_for_the_spent_one() {
        for (prev_tree, index, spent, guessed) in [
            (TX_TREE_STAKE, 2, Some(OP_SSTXCHANGE), Some(OP_SSGEN)),
            (TX_TREE_STAKE, 0, Some(OP_SSGEN), Some(OP_SSRTX)),
            (TX_TREE_REGULAR, 0, Some(OP_SSGEN), None),
        ] {
            let mut view = UtxoView::new();
            let spends = [
                Some((TX_TREE_REGULAR, 0, Lock::pkh(0x21, None))),
                Some((prev_tree, index, Lock::PubKeyHash(0x22, spent, guessed))),
            ];
            let tx = signed_tx(0x50, &spends, vec![null_data()], &mut view);
            let block = MsgBlock {
                header: BlockHeader::from_bytes(&[0u8; 180]).expect("zero header").0,
                transactions: vec![tx],
                stransactions: Vec::new(),
            };
            let (verdict, done, counts, entries) = four_ways(&block, &view);
            let err = verdict[1].clone().expect_err("signed over another script");
            assert!(
                err.description.starts_with(&format!(
                    "failed to validate input {}:1 ",
                    block.transactions[0].tx_hash()
                )),
                "{}",
                err.description
            );
            // Both inputs verified on the lane: the second against the
            // script its signature was made over, under a signature hash
            // its connect check does not compute.  The check finds the
            // first input's entry, not the second's, and adds nothing.
            assert_eq!(done.verified, 2);
            assert_eq!(counts.verified, 2);
            assert_eq!(
                entries,
                Entries {
                    cold: stored(1),
                    preverified: [stored(2); 2],
                    lane: [stored(2); 2],
                }
            );
        }
    }

    /// A withdrawn block hands out no more inputs, and is counted cut
    /// short once, when inputs were left; one whose every input was
    /// handed out is not.
    #[test]
    fn a_withdrawn_block_hands_out_no_more_inputs() {
        let (block, _) = signed_block();
        let block = Arc::new(block);
        let tx_hashes = Arc::new(BlockTxHashes::compute(&block));
        let counters = Arc::new(Counters::default());
        let job = |candidates: Vec<Candidate>| {
            let (task_order, schnorr_end) = build_kind_partition(&candidates);
            BlockJob {
                block: Arc::clone(&block),
                tx_hashes: Arc::clone(&tx_hashes),
                results: Arc::new(PreverifiedBlock::new(&block, &tx_hashes, FLAGS, candidates)),
                sig_cache: Arc::new(SigCache::new(100)),
                script_flags: FLAGS,
                write_sig_cache: true,
                chunk_size: 1,
                task_order,
                schnorr_end,
                next_schnorr: AtomicUsize::new(0),
                next_other: AtomicUsize::new(schnorr_end),
                withdrawn: AtomicBool::new(false),
                frontier: Arc::new(std::sync::Mutex::new(PreverifyFrontier::default())),
                counters: Arc::clone(&counters),
            }
        };
        let all = candidates(&block);

        let cut = job(all.clone());
        assert!(cut.step());
        assert!(!cut.exhausted());
        cut.withdraw();
        cut.withdraw();
        assert!(cut.exhausted());
        assert!(!cut.step());
        assert_eq!(counters.cut_short.load(Ordering::SeqCst), 1);
        assert_eq!(counters.checked.load(Ordering::SeqCst), 1);

        let done = job(all[..2].to_vec());
        assert!(done.step() && done.step());
        assert!(done.exhausted());
        assert!(!done.step());
        done.withdraw();
        assert_eq!(counters.cut_short.load(Ordering::SeqCst), 1);
        assert_eq!(counters.checked.load(Ordering::SeqCst), 3);
        assert_eq!(counters.verified.load(Ordering::SeqCst), 3);
    }

    /// Only blocks above the floor are taken, the floor starting at the
    /// top, and a block with nothing to guess is not queued.
    #[test]
    fn blocks_at_or_below_the_floor_are_not_taken() {
        let (mut block, _) = signed_block();
        block.header.height = 500;
        let hashed = HashedBlock::new(Arc::new(block));
        let pool = Pool::for_tests(2);
        let preverifier = Preverifier::on_pool(&pool, Arc::new(SigCache::new(100)), 1, usize::MAX)
            .expect("a lane");
        assert_eq!(preverifier.floor(), i64::MAX);
        assert_eq!(preverifier.submit(&hashed), None);
        preverifier.set_floor(500);
        assert_eq!(preverifier.submit(&hashed), None);
        preverifier.set_floor(499);
        let ticket = preverifier.submit(&hashed).expect("taken");
        preverifier.set_floor(-1);
        let unsigned = HashedBlock::new(Arc::new(MsgBlock {
            header: hashed.block().header,
            transactions: vec![MsgTx::default()],
            stransactions: Vec::new(),
        }));
        assert_eq!(preverifier.submit(&unsigned), None);
        preverifier.withdraw_through(ticket);
        let counts = preverifier.counts();
        assert_eq!((counts.blocks, counts.refused), (1, 0));
        assert_eq!(counts.inputs, CANDIDATES);
    }

    /// Asked for no helper, or on a pool of none, there is no
    /// pre-verifier: the node then runs as it does without one.
    #[test]
    fn no_helper_means_no_preverifier() {
        let cache = Arc::new(SigCache::new(100));
        let pool = Pool::for_tests(4);
        assert!(Preverifier::on_pool(&pool, Arc::clone(&cache), 0, usize::MAX).is_none());
        let none = Pool::for_tests(0);
        assert!(Preverifier::on_pool(&none, Arc::clone(&cache), 4, usize::MAX).is_none());
        let some = Preverifier::on_pool(&pool, cache, 9, usize::MAX).expect("a lane");
        assert_eq!(some.helpers(), 4);
    }

    /// A batch that holds every helper of its pool until it is let go.
    struct Hold {
        len: usize,
        inside: Arc<(Mutex<(usize, bool)>, Condvar)>,
    }

    impl Batch for Hold {
        fn len(&self) -> usize {
            self.len
        }

        fn check(&self, _index: usize) -> Result<(), RuleError> {
            let (state, changed) = &*self.inside;
            let mut state = state.lock().expect("hold poisoned");
            state.0 += 1;
            changed.notify_all();
            let (_state, timeout) = changed
                .wait_timeout_while(state, WATCHDOG, |state| !state.1)
                .expect("hold poisoned");
            assert!(!timeout.timed_out(), "the hold was let go");
            Ok(())
        }
    }

    /// Shut down with blocks queued and the helpers busy elsewhere: the
    /// blocks are let go unchecked, the shutdown does not wait for the
    /// helpers, later blocks are refused without being counted as
    /// refused for room, and the helpers are free for batches
    /// afterwards.
    #[test]
    fn shutdown_with_blocks_queued_lets_go_of_every_block() {
        let (block, _) = signed_block();
        let pool = Arc::new(Pool::for_tests(1));
        let preverifier = Preverifier::on_pool(&pool, Arc::new(SigCache::new(100)), 1, usize::MAX)
            .expect("a lane");
        let inside = Arc::new((Mutex::new((0usize, false)), Condvar::new()));
        std::thread::scope(|s| {
            // The pool's one helper and the submitter are held inside a
            // batch, so the lane gets no helper.
            let hold = s.spawn({
                let (pool, inside) = (Arc::clone(&pool), Arc::clone(&inside));
                move || pool.run(Hold { len: 2, inside })
            });
            wait_until("both are held", || {
                inside.0.lock().expect("hold poisoned").0 == 2
            });

            let blocks: Vec<Arc<MsgBlock>> = (0..8).map(|_| Arc::new(block.clone())).collect();
            for shared in &blocks {
                let tx_hashes = Arc::new(BlockTxHashes::compute(shared));
                assert!(preverifier.submit_hashed(shared, &tx_hashes).is_some());
            }
            preverifier.shutdown();
            for shared in &blocks {
                assert_eq!(Arc::strong_count(shared), 1, "a queued block was let go");
            }
            let tx_hashes = Arc::new(BlockTxHashes::compute(&blocks[0]));
            assert_eq!(preverifier.submit_hashed(&blocks[0], &tx_hashes), None);
            let counts = preverifier.counts();
            assert_eq!(
                (
                    counts.blocks,
                    counts.refused,
                    counts.checked,
                    counts.cut_short
                ),
                (8, 0, 0, 8)
            );

            inside.0.lock().expect("hold poisoned").1 = true;
            inside.1.notify_all();
            assert_eq!(hold.join().expect("the hold returns"), Ok(()));
        });
        // Shutting down twice is harmless, and so is dropping.
        preverifier.shutdown();
        drop(preverifier);
    }

    /// The connect checks of the chain, on the process-wide pool, give
    /// the verdicts they give alone while a lane of that same pool
    /// pre-verifies the block they check: for the block and for it with
    /// each input's signature spoiled in turn, round after round, each
    /// time with a cache of its own, so that what the checks find there
    /// the lane put there.  In every other round the checks start only
    /// once the lane has cached a signature of the block (has run an
    /// input, where the cache keeps nothing), so that they surely run
    /// beside a lane at work; in the others they may start first.
    /// Whichever ran first, the unspoiled block's cache ends with the
    /// entries the checks alone would have made.
    #[test]
    fn pooled_connect_checks_racing_the_lane_give_the_same_verdicts() {
        use crate::validate::{ScriptRunner, check_block_scripts_with_hashes};

        let pool = Pool::global();
        if pool.width() == 0 {
            return;
        }
        let (block, view) = signed_block();
        let mut variants = vec![block.clone()];
        for (stake, txs) in [(true, &block.stransactions), (false, &block.transactions)] {
            for (tx_idx, tx) in txs.iter().enumerate() {
                for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
                    if tx_in.previous_out_point.index == u32::MAX {
                        continue;
                    }
                    let mut spoiled = block.clone();
                    let txs = if stake {
                        &mut spoiled.stransactions
                    } else {
                        &mut spoiled.transactions
                    };
                    txs[tx_idx].tx_in[tx_in_idx].signature_script[10] ^= 0x01;
                    variants.push(spoiled);
                }
            }
        }
        assert_eq!(variants.len(), 17);
        let alone: Vec<[Result<(), RuleError>; 2]> = variants
            .iter()
            .map(|variant| verdicts(variant, &view, None))
            .collect();

        let (mut blocks, mut checked) = (0, 0);
        for round in 0..10 {
            for (index, (variant, want)) in variants.iter().zip(&alone).enumerate() {
                let cache = Arc::new(SigCache::new(1_000));
                let preverifier =
                    Preverifier::new(Arc::clone(&cache), pool.width(), usize::MAX).expect("a lane");
                preverifier.set_floor(-1);
                let hashed = HashedBlock::new(Arc::new(variant.clone()));
                let ticket = preverifier.submit(&hashed).expect("queued");
                if round % 2 == 1 {
                    wait_until("the lane has cached a signature", || {
                        if cfg!(feature = "std") {
                            !cache.is_empty()
                        } else {
                            preverifier.counts().checked > 0
                        }
                    });
                }
                let got = [false, true].map(|regular| {
                    check_block_scripts_with_hashes(
                        hashed.block(),
                        hashed.tx_hashes(),
                        &view,
                        regular,
                        FLAGS,
                        ScriptRunner::Pooled {
                            block: hashed.block(),
                            tx_hashes: hashed.tx_hashes(),
                            sig_cache: Some(&cache),
                        },
                        true,
                    )
                });
                assert_eq!(&got, want, "round {round}, variant {index}");
                preverifier.withdraw_through(ticket);
                preverifier.shutdown();
                let counts = preverifier.counts();
                assert!(counts.checked <= counts.inputs);
                blocks += counts.blocks;
                checked += counts.checked;
                if index == 0 {
                    assert_eq!(cache.len(), stored(SIGNATURES), "round {round}");
                }
            }
        }
        assert_eq!(blocks, 170);
        assert!(checked > 0, "the lane ran");
    }

    #[test]
    fn verified_slot_matches_exact_guess_bytes_only() {
        let (_, key) = secp_key(0x21);
        for tag in [None, Some(OP_SSTX), Some(OP_SSRTX), Some(OP_SSGEN)] {
            let guess = Guess::new(tag, &key);
            let slot = VerifiedSlot::default();
            assert!(!slot.matches_script(guess.script()));
            slot.store_guess(&guess);
            assert!(slot.matches_script(guess.script()));

            // Flipping any single byte of the script must fail the match.
            for idx in 0..guess.script().len() {
                let mut mutated = guess.script().to_vec();
                mutated[idx] ^= 0x01;
                assert!(
                    !slot.matches_script(&mutated),
                    "tag={tag:?} idx={idx} should not match mutated script"
                );
            }
            // Truncated or extended scripts must not match.
            let mut shorter = guess.script().to_vec();
            shorter.pop();
            assert!(!slot.matches_script(&shorter));
            let mut longer = guess.script().to_vec();
            longer.push(0x00);
            assert!(!slot.matches_script(&longer));
        }

        let redeem = ScriptBuilder::new()
            .add_op(OP_1)
            .add_data(&key)
            .add_data(&secp_key(0x22).1)
            .add_op(OP_2)
            .add_op(OP_CHECKMULTISIG)
            .script()
            .expect("builds");
        for tag in [None, Some(OP_SSTX), Some(OP_SSRTX), Some(OP_SSGEN)] {
            let guess = Guess::new_p2sh(tag, &redeem);
            let slot = VerifiedSlot::default();
            assert!(!slot.matches_script(guess.script()));
            slot.store_guess(&guess);
            assert!(slot.matches_script(guess.script()));
            // Must never match a P2PKH script with the same tag.
            assert!(!slot.matches_script(Guess::new(tag, &key).script()));
            for idx in 0..guess.script().len() {
                let mut mutated = guess.script().to_vec();
                mutated[idx] ^= 0x01;
                assert!(
                    !slot.matches_script(&mutated),
                    "p2sh tag={tag:?} idx={idx} should not match mutated script"
                );
            }
        }
    }

    #[test]
    fn bounded_p2sh_multisig_is_preverified_and_unbounded_or_non_sighashall_is_skipped() {
        use crate::validate::{
            PREVERIFIED_SCRIPTS_SKIPPED, ScriptRunner, check_block_scripts_with_hashes,
        };
        use dcroxide_txscript::OP_4;

        let (_, pk1) = secp_key(0x31);
        let (sk2, pk2) = secp_key(0x32);
        let (sk3, pk3) = secp_key(0x33);
        let (_, pk4) = secp_key(0x34);

        // VSPD-style 1-of-2 P2SH `OP_SSTX` ticket spent by a vote, plus a
        // 2-of-3 regular P2SH multisig output, plus a 1-of-4 P2SH multisig
        // output (which exceeds n <= 3 and must NOT be guessed by the lane).
        let vspd_redeem = ScriptBuilder::new()
            .add_op(OP_1)
            .add_data(&pk1)
            .add_data(&pk2)
            .add_op(OP_2)
            .add_op(OP_CHECKMULTISIG)
            .script()
            .expect("vspd redeem");
        let vspd_pk_script = Guess::new_p2sh(Some(OP_SSTX), &vspd_redeem)
            .script()
            .to_vec();

        let ms23_redeem = ScriptBuilder::new()
            .add_op(OP_2)
            .add_data(&pk1)
            .add_data(&pk2)
            .add_data(&pk3)
            .add_op(OP_3)
            .add_op(OP_CHECKMULTISIG)
            .script()
            .expect("2-of-3 redeem");
        let ms23_pk_script = Guess::new_p2sh(None, &ms23_redeem).script().to_vec();

        let ms14_redeem = ScriptBuilder::new()
            .add_op(OP_1)
            .add_data(&pk1)
            .add_data(&pk2)
            .add_data(&pk3)
            .add_data(&pk4)
            .add_op(OP_4)
            .add_op(OP_CHECKMULTISIG)
            .script()
            .expect("1-of-4 redeem");
        let ms14_pk_script = Guess::new_p2sh(None, &ms14_redeem).script().to_vec();

        let mut view = UtxoView::new();
        let vote_outpoint = OutPoint {
            hash: Hash([0xa1; 32]),
            index: 0,
            tree: TX_TREE_STAKE,
        };
        let reg_outpoint_23 = OutPoint {
            hash: Hash([0xa2; 32]),
            index: 0,
            tree: TX_TREE_REGULAR,
        };
        let reg_outpoint_14 = OutPoint {
            hash: Hash([0xa3; 32]),
            index: 0,
            tree: TX_TREE_REGULAR,
        };
        for (op, script) in [
            (&vote_outpoint, vspd_pk_script),
            (&reg_outpoint_23, ms23_pk_script),
            (&reg_outpoint_14, ms14_pk_script),
        ] {
            view.insert_entry(
                op,
                UtxoEntry::new(
                    100_000_000,
                    script,
                    100,
                    0,
                    0,
                    false,
                    false,
                    TxType::Regular,
                    None,
                ),
            );
        }

        let mut vote = MsgTx {
            tx_in: vec![
                TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    ..TxIn::default()
                },
                TxIn {
                    previous_out_point: vote_outpoint,
                    sequence: u32::MAX,
                    ..TxIn::default()
                },
            ],
            tx_out: vec![TxOut {
                value: 1,
                version: 0,
                pk_script: null_data(),
            }],
            ..MsgTx::default()
        };
        let vote_sig = raw_tx_in_signature(
            &vote,
            1,
            &vspd_redeem,
            SIG_HASH_ALL,
            &sk2,
            SignatureType::EcdsaSecp256k1,
        )
        .expect("sign vote");
        vote.tx_in[1].signature_script = ScriptBuilder::new()
            .add_data(&vote_sig)
            .add_data(&vspd_redeem)
            .script()
            .expect("vote sig_script");

        // Non-SigHashAll on a 1-of-2 P2SH script must be rejected by template.
        let mut non_all = vote_sig.clone();
        *non_all.last_mut().expect("non-empty") = SIG_HASH_NONE.0;
        let non_all_script = ScriptBuilder::new()
            .add_data(&non_all)
            .add_data(&vspd_redeem)
            .script()
            .expect("non-all script");
        assert!(p2sh_multisig_redeem(&non_all_script).is_none());

        let mut reg_tx = MsgTx {
            tx_in: vec![
                TxIn {
                    previous_out_point: reg_outpoint_23,
                    sequence: u32::MAX,
                    ..TxIn::default()
                },
                TxIn {
                    previous_out_point: reg_outpoint_14,
                    sequence: u32::MAX,
                    ..TxIn::default()
                },
            ],
            tx_out: vec![TxOut {
                value: 1,
                version: 0,
                pk_script: null_data(),
            }],
            ..MsgTx::default()
        };
        let sig23_a = raw_tx_in_signature(
            &reg_tx,
            0,
            &ms23_redeem,
            SIG_HASH_ALL,
            &sk2,
            SignatureType::EcdsaSecp256k1,
        )
        .expect("sign 23a");
        let sig23_b = raw_tx_in_signature(
            &reg_tx,
            0,
            &ms23_redeem,
            SIG_HASH_ALL,
            &sk3,
            SignatureType::EcdsaSecp256k1,
        )
        .expect("sign 23b");
        reg_tx.tx_in[0].signature_script = ScriptBuilder::new()
            .add_data(&sig23_a)
            .add_data(&sig23_b)
            .add_data(&ms23_redeem)
            .script()
            .expect("2-of-3 sig_script");

        let sig14 = raw_tx_in_signature(
            &reg_tx,
            1,
            &ms14_redeem,
            SIG_HASH_ALL,
            &sk2,
            SignatureType::EcdsaSecp256k1,
        )
        .expect("sign 14");
        reg_tx.tx_in[1].signature_script = ScriptBuilder::new()
            .add_data(&sig14)
            .add_data(&ms14_redeem)
            .script()
            .expect("1-of-4 sig_script");
        assert!(p2sh_multisig_redeem(&reg_tx.tx_in[1].signature_script).is_none());

        let block = MsgBlock {
            header: BlockHeader::from_bytes(&[0u8; 180]).expect("zero header").0,
            transactions: vec![reg_tx],
            stransactions: vec![vote],
        };
        assert_eq!(candidates(&block).len(), 2);

        let pool = Pool::for_tests(2);
        let cache = Arc::new(SigCache::new(1_000));
        let preverifier =
            Preverifier::on_pool(&pool, Arc::clone(&cache), 2, usize::MAX).expect("lane");
        preverifier.set_floor(-1);
        let hashed = HashedBlock::new(Arc::new(block));
        let ticket = preverifier.submit(&hashed).expect("queued");
        wait_until("p2sh candidates preverified", || {
            let c = preverifier.counts();
            c.checked == 2 && c.verified == 2
        });
        preverifier.withdraw_through(ticket);
        preverifier.shutdown();

        let before = PREVERIFIED_SCRIPTS_SKIPPED.get();
        for regular in [false, true] {
            check_block_scripts_with_hashes(
                hashed.block(),
                hashed.tx_hashes(),
                &view,
                regular,
                FLAGS,
                ScriptRunner::Pooled {
                    block: hashed.block(),
                    tx_hashes: hashed.tx_hashes(),
                    sig_cache: Some(&cache),
                },
                true,
            )
            .expect("p2sh block passes");
        }
        assert_eq!(
            PREVERIFIED_SCRIPTS_SKIPPED.get().wrapping_sub(before),
            2,
            "both bounded P2SH multisig inputs must be skipped at connect"
        );
    }

    #[test]
    fn preverified_verdict_handoff_skips_matching_inputs_and_preserves_rejections() {
        use crate::validate::{
            PREVERIFIED_SCRIPTS_SKIPPED, ScriptRunner, check_block_scripts_with_hashes,
        };

        let pool = Pool::for_tests(2);
        let cache = Arc::new(SigCache::new(1_000));
        let preverifier =
            Preverifier::on_pool(&pool, Arc::clone(&cache), 2, usize::MAX).expect("lane");
        preverifier.set_floor(-1);

        let (block, view) = signed_block();
        let hashed = HashedBlock::new(Arc::new(block.clone()));
        let ticket = preverifier.submit(&hashed).expect("queued");
        wait_until("all candidates preverified", || {
            let c = preverifier.counts();
            c.checked == c.inputs && c.inputs > 0
        });
        preverifier.withdraw_through(ticket);
        preverifier.shutdown();

        // 1. Valid block with matching FLAGS skips verified inputs.
        let before = PREVERIFIED_SCRIPTS_SKIPPED.get();
        for regular in [false, true] {
            check_block_scripts_with_hashes(
                hashed.block(),
                hashed.tx_hashes(),
                &view,
                regular,
                FLAGS,
                ScriptRunner::Pooled {
                    block: hashed.block(),
                    tx_hashes: hashed.tx_hashes(),
                    sig_cache: Some(&cache),
                },
                true,
            )
            .expect("valid block passes");
        }
        let skipped = PREVERIFIED_SCRIPTS_SKIPPED.get().wrapping_sub(before);
        assert!(
            skipped > 0,
            "expected preverified inputs to be skipped, got {skipped}"
        );

        // 2. Different script_flags must NOT skip any input.
        let before = PREVERIFIED_SCRIPTS_SKIPPED.get();
        check_block_scripts_with_hashes(
            hashed.block(),
            hashed.tx_hashes(),
            &view,
            true,
            ScriptFlags(0),
            ScriptRunner::Pooled {
                block: hashed.block(),
                tx_hashes: hashed.tx_hashes(),
                sig_cache: Some(&cache),
            },
            true,
        )
        .expect("passes under empty flags");
        assert_eq!(
            PREVERIFIED_SCRIPTS_SKIPPED.get().wrapping_sub(before),
            0,
            "mismatched script_flags must never reuse preverified verdicts"
        );

        // 3. Different Arc<MsgBlock> allocation sharing the same tx_hashes
        // must NOT reuse verdicts (pointer identity on both block & hashes).
        let cloned_block = Arc::new(block.clone());
        let before = PREVERIFIED_SCRIPTS_SKIPPED.get();
        check_block_scripts_with_hashes(
            &cloned_block,
            hashed.tx_hashes(),
            &view,
            true,
            FLAGS,
            ScriptRunner::Pooled {
                block: &cloned_block,
                tx_hashes: hashed.tx_hashes(),
                sig_cache: Some(&cache),
            },
            true,
        )
        .expect("cloned block passes");
        assert_eq!(
            PREVERIFIED_SCRIPTS_SKIPPED.get().wrapping_sub(before),
            0,
            "different block allocation must never reuse preverified verdicts"
        );

        // 4. Mismatched pk_script in UTXO view must NOT skip and MUST reject.
        let mut wrong_view = view.clone();
        let first_reg_prev = block.transactions[1].tx_in[0].previous_out_point;
        let (_, other_key) = secp_key(0xfe);
        let mut wrong_entry = wrong_view
            .lookup_entry(&first_reg_prev)
            .expect("present")
            .clone();
        wrong_entry = UtxoEntry::new(
            wrong_entry.amount(),
            p2pkh(None, &other_key),
            wrong_entry.block_height() as u32,
            wrong_entry.block_index(),
            0,
            wrong_entry.is_coin_base(),
            wrong_entry.has_expiry(),
            TxType::Regular,
            None,
        );
        wrong_view.insert_entry(&first_reg_prev, wrong_entry);
        let err = check_block_scripts_with_hashes(
            hashed.block(),
            hashed.tx_hashes(),
            &wrong_view,
            true,
            FLAGS,
            ScriptRunner::Pooled {
                block: hashed.block(),
                tx_hashes: hashed.tx_hashes(),
                sig_cache: Some(&cache),
            },
            true,
        )
        .expect_err("mismatched UTXO pk_script must fail");
        let want = check_block_scripts_with_hashes(
            hashed.block(),
            hashed.tx_hashes(),
            &wrong_view,
            true,
            FLAGS,
            ScriptRunner::Scoped(None),
            true,
        )
        .expect_err("mismatched UTXO pk_script fails without preverify");
        assert_eq!(err, want);

        // 5. Non-zero script_version must NOT skip.
        let mut ver_view = view.clone();
        let old = ver_view
            .lookup_entry(&first_reg_prev)
            .expect("present")
            .clone();
        ver_view.insert_entry(
            &first_reg_prev,
            UtxoEntry::new(
                old.amount(),
                old.pk_script().to_vec(),
                old.block_height() as u32,
                old.block_index(),
                1,
                old.is_coin_base(),
                old.has_expiry(),
                TxType::Regular,
                None,
            ),
        );
        let got_ver = check_block_scripts_with_hashes(
            hashed.block(),
            hashed.tx_hashes(),
            &ver_view,
            true,
            FLAGS,
            ScriptRunner::Pooled {
                block: hashed.block(),
                tx_hashes: hashed.tx_hashes(),
                sig_cache: Some(&cache),
            },
            true,
        );
        let want_ver = check_block_scripts_with_hashes(
            hashed.block(),
            hashed.tx_hashes(),
            &ver_view,
            true,
            FLAGS,
            ScriptRunner::Scoped(None),
            true,
        );
        assert_eq!(got_ver, want_ver);
    }

    #[test]
    fn expected_script_flags_and_schnorr_and_ibd_cache_bypass() {
        // 1. Height-expected script flags across historical boundaries.
        let base = ScriptFlags(
            ScriptFlags::VERIFY_CLEAN_STACK.0 | ScriptFlags::VERIFY_CHECK_LOCK_TIME_VERIFY.0,
        );
        let with_ln = ScriptFlags(
            base.0 | ScriptFlags::VERIFY_CHECK_SEQUENCE_VERIFY.0 | ScriptFlags::VERIFY_SHA256.0,
        );
        assert_eq!(expected_script_flags(CurrencyNet::MAIN_NET, 0), base);
        assert_eq!(expected_script_flags(CurrencyNet::MAIN_NET, 189_567), base);
        assert_eq!(
            expected_script_flags(CurrencyNet::MAIN_NET, 189_568),
            with_ln
        );
        assert_eq!(
            expected_script_flags(CurrencyNet::MAIN_NET, 552_447),
            with_ln
        );
        assert_eq!(expected_script_flags(CurrencyNet::MAIN_NET, 552_448), FLAGS);
        assert_eq!(expected_script_flags(CurrencyNet::TEST_NET3, 0), with_ln);
        assert_eq!(
            expected_script_flags(CurrencyNet::TEST_NET3, 560_207),
            with_ln
        );
        assert_eq!(
            expected_script_flags(CurrencyNet::TEST_NET3, 560_208),
            FLAGS
        );
        assert_eq!(expected_script_flags(CurrencyNet::REG_NET, 0), FLAGS);

        // 2. Schnorr P2PKH (untagged + OP_SSTXCHANGE fallback) + IBD SigCache write bypass.
        let (priv1, pub1) = secp_key(0x91);
        let (priv2, pub2) = secp_key(0x92);
        let schnorr_p2pkh = |tag: Option<u8>, pk: &[u8]| {
            let b = match tag {
                Some(t) => ScriptBuilder::new().add_op(t),
                None => ScriptBuilder::new(),
            };
            b.add_op(OP_DUP)
                .add_op(OP_HASH160)
                .add_data(&dcroxide_txscript::stdaddr::hash160(pk))
                .add_op(OP_EQUALVERIFY)
                .add_op(OP_2)
                .add_op(OP_CHECKSIGALT)
                .script()
                .expect("builds")
        };
        let pk1 = schnorr_p2pkh(None, &pub1);
        let pk2 = schnorr_p2pkh(Some(OP_SSTXCHANGE), &pub2);
        let mut tx = MsgTx {
            tx_in: vec![
                TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash([0xa1; 32]),
                        index: 0,
                        tree: TX_TREE_REGULAR,
                    },
                    sequence: u32::MAX,
                    ..TxIn::default()
                },
                TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash([0xa2; 32]),
                        index: 2,
                        tree: TX_TREE_STAKE,
                    },
                    sequence: u32::MAX,
                    ..TxIn::default()
                },
            ],
            tx_out: vec![TxOut {
                value: 1_000,
                version: 0,
                pk_script: null_data(),
            }],
            ..MsgTx::default()
        };
        let sig1 = raw_tx_in_signature(
            &tx,
            0,
            &pk1,
            SIG_HASH_ALL,
            &priv1,
            SignatureType::SchnorrSecp256k1,
        )
        .expect("sign1");
        let sig2 = raw_tx_in_signature(
            &tx,
            1,
            &pk2,
            SIG_HASH_ALL,
            &priv2,
            SignatureType::SchnorrSecp256k1,
        )
        .expect("sign2");
        tx.tx_in[0].signature_script = ScriptBuilder::new()
            .add_data(&sig1)
            .add_data(&pub1)
            .script()
            .expect("sig1");
        tx.tx_in[1].signature_script = ScriptBuilder::new()
            .add_data(&sig2)
            .add_data(&pub2)
            .script()
            .expect("sig2");

        let mut view = UtxoView::new();
        for (i, pk_script) in [(0usize, pk1), (1usize, pk2)] {
            view.insert_entry(
                &tx.tx_in[i].previous_out_point,
                UtxoEntry::new(
                    100_000_000,
                    pk_script,
                    100,
                    0,
                    0,
                    false,
                    false,
                    TxType::Regular,
                    None,
                ),
            );
        }
        let mut header = BlockHeader::from_bytes(&[0u8; 180]).expect("zero header").0;
        header.height = 100;
        let block = MsgBlock {
            header,
            transactions: vec![tx],
            stransactions: Vec::new(),
        };
        let hashed = HashedBlock::new(Arc::new(block));
        let pool = Pool::for_tests(2);
        let cache = Arc::new(SigCache::new(100));
        let preverifier =
            Preverifier::on_pool(&pool, Arc::clone(&cache), 1, usize::MAX).expect("lane");
        preverifier.set_network(CurrencyNet::MAIN_NET);
        preverifier.set_write_sig_cache(false);
        preverifier.set_floor(-1);
        assert!(preverifier.submit(&hashed).is_some());
        wait_until("schnorr p2pkh preverified", || {
            let c = preverifier.counts();
            c.checked == c.inputs
        });
        assert_eq!(preverifier.counts().verified, 2);
        // SigCache write bypass left SigCache empty!
        assert_eq!(cache.len(), 0);

        // Connect-time check at height 100 (MainNet `base` flags) skips BOTH via PreverifiedBlock!
        let before_skipped = crate::validate::PREVERIFIED_SCRIPTS_SKIPPED.get();
        let res = crate::validate::check_block_scripts_with_hashes(
            hashed.block(),
            hashed.tx_hashes(),
            &view,
            true,
            base,
            crate::validate::ScriptRunner::Pooled {
                block: hashed.block(),
                tx_hashes: hashed.tx_hashes(),
                sig_cache: Some(&cache),
            },
            true,
        );
        assert_eq!(res, Ok(()));
        assert_eq!(
            crate::validate::PREVERIFIED_SCRIPTS_SKIPPED
                .get()
                .wrapping_sub(before_skipped),
            2
        );
        preverifier.shutdown();
    }

    #[test]
    fn cross_block_schnorr_batching_verifies_four_frontier_blocks() {
        let schnorr_p2pkh = |tag: Option<u8>, pubkey: &[u8]| -> Vec<u8> {
            let b = match tag {
                Some(t) => ScriptBuilder::new().add_op(t),
                None => ScriptBuilder::new(),
            };
            b.add_op(OP_DUP)
                .add_op(OP_HASH160)
                .add_data(&dcroxide_txscript::stdaddr::hash160(pubkey))
                .add_op(OP_EQUALVERIFY)
                .add_op(OP_2)
                .add_op(OP_CHECKSIGALT)
                .script()
                .expect("schnorr p2pkh")
        };

        let make_mixed_block = |b_id: u8| -> (HashedBlock, UtxoView) {
            let (priv_e1, pub_e1) = secp_key(0x10 + b_id * 4);
            let (priv_s1, pub_s1) = secp_key(0x11 + b_id * 4);
            let (priv_e2, pub_e2) = secp_key(0x12 + b_id * 4);
            let (priv_s2, pub_s2) = secp_key(0x13 + b_id * 4);
            let pk_e1 = p2pkh(None, &pub_e1);
            let pk_s1 = schnorr_p2pkh(None, &pub_s1);
            let pk_e2 = p2pkh(Some(OP_SSGEN), &pub_e2);
            let pk_s2 = schnorr_p2pkh(Some(OP_SSTXCHANGE), &pub_s2);

            let mut tx = MsgTx {
                tx_in: vec![
                    TxIn {
                        previous_out_point: OutPoint {
                            hash: Hash([0xb0 + b_id; 32]),
                            index: 0,
                            tree: TX_TREE_REGULAR,
                        },
                        sequence: u32::MAX,
                        ..TxIn::default()
                    },
                    TxIn {
                        previous_out_point: OutPoint {
                            hash: Hash([0xc0 + b_id; 32]),
                            index: 0,
                            tree: TX_TREE_REGULAR,
                        },
                        sequence: u32::MAX,
                        ..TxIn::default()
                    },
                    TxIn {
                        previous_out_point: OutPoint {
                            hash: Hash([0xd0 + b_id; 32]),
                            index: 3,
                            tree: TX_TREE_STAKE,
                        },
                        sequence: u32::MAX,
                        ..TxIn::default()
                    },
                    TxIn {
                        previous_out_point: OutPoint {
                            hash: Hash([0xe0 + b_id; 32]),
                            index: 2,
                            tree: TX_TREE_STAKE,
                        },
                        sequence: u32::MAX,
                        ..TxIn::default()
                    },
                ],
                tx_out: vec![TxOut {
                    value: 1_000,
                    version: 0,
                    pk_script: null_data(),
                }],
                ..MsgTx::default()
            };
            let sigs = [
                (
                    raw_tx_in_signature(
                        &tx,
                        0,
                        &pk_e1,
                        SIG_HASH_ALL,
                        &priv_e1,
                        SignatureType::EcdsaSecp256k1,
                    )
                    .expect("e1"),
                    &pub_e1,
                ),
                (
                    raw_tx_in_signature(
                        &tx,
                        1,
                        &pk_s1,
                        SIG_HASH_ALL,
                        &priv_s1,
                        SignatureType::SchnorrSecp256k1,
                    )
                    .expect("s1"),
                    &pub_s1,
                ),
                (
                    raw_tx_in_signature(
                        &tx,
                        2,
                        &pk_e2,
                        SIG_HASH_ALL,
                        &priv_e2,
                        SignatureType::EcdsaSecp256k1,
                    )
                    .expect("e2"),
                    &pub_e2,
                ),
                (
                    raw_tx_in_signature(
                        &tx,
                        3,
                        &pk_s2,
                        SIG_HASH_ALL,
                        &priv_s2,
                        SignatureType::SchnorrSecp256k1,
                    )
                    .expect("s2"),
                    &pub_s2,
                ),
            ];
            for (i, (sig, pk)) in sigs.into_iter().enumerate() {
                tx.tx_in[i].signature_script = ScriptBuilder::new()
                    .add_data(&sig)
                    .add_data(pk)
                    .script()
                    .expect("sig script");
            }
            let mut view = UtxoView::new();
            for (i, pk_script) in [pk_e1, pk_s1, pk_e2, pk_s2].into_iter().enumerate() {
                view.insert_entry(
                    &tx.tx_in[i].previous_out_point,
                    UtxoEntry::new(
                        100_000_000,
                        pk_script,
                        100,
                        0,
                        0,
                        false,
                        false,
                        TxType::Regular,
                        None,
                    ),
                );
            }
            let mut header = BlockHeader::from_bytes(&[0u8; 180]).expect("zero header").0;
            header.height = 600_000 + u32::from(b_id);
            let block = MsgBlock {
                header,
                transactions: vec![tx],
                stransactions: Vec::new(),
            };
            (HashedBlock::new(Arc::new(block)), view)
        };

        let blocks: Vec<(HashedBlock, UtxoView)> = (0..4u8).map(make_mixed_block).collect();
        let pool = Pool::for_tests(2);
        let cache = Arc::new(SigCache::new(100));
        let preverifier =
            Preverifier::on_pool(&pool, Arc::clone(&cache), 1, usize::MAX).expect("lane");
        preverifier.set_floor(-1);
        for (hashed, _) in &blocks {
            assert!(preverifier.submit(hashed).is_some());
        }
        wait_until("all 4 mixed frontier blocks preverified", || {
            let c = preverifier.counts();
            c.checked == c.inputs
        });
        assert_eq!(preverifier.counts().inputs, 16);
        assert_eq!(preverifier.counts().verified, 16);

        let before_skipped = crate::validate::PREVERIFIED_SCRIPTS_SKIPPED.get();
        for (hashed, view) in &blocks {
            let res = crate::validate::check_block_scripts_with_hashes(
                hashed.block(),
                hashed.tx_hashes(),
                view,
                true,
                FLAGS,
                crate::validate::ScriptRunner::Pooled {
                    block: hashed.block(),
                    tx_hashes: hashed.tx_hashes(),
                    sig_cache: Some(&cache),
                },
                true,
            );
            assert_eq!(res, Ok(()));
        }
        assert_eq!(
            crate::validate::PREVERIFIED_SCRIPTS_SKIPPED
                .get()
                .wrapping_sub(before_skipped),
            16
        );
        preverifier.shutdown();
    }
}
