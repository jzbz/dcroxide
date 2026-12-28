// SPDX-License-Identifier: ISC
//! Context-free transaction and proof validation (the corresponding
//! portions of dcrd internal/blockchain `validate.go`): agenda flags,
//! the transaction context checks layered over the standalone sanity
//! checks, proof-of-stake commitment checks, and the proof-of-work
//! sanity check spanning both hash versions.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use dcroxide_chaincfg::Params;
use dcroxide_chainhash::Hash;
use dcroxide_standalone::BigInt;
use dcroxide_wire::{MsgBlock, MsgTx, OutPoint, TxIn};

use crate::agendas::FullChainView;
use crate::checkedmath::{AddSigned, AddUnsigned};
use crate::gotime::go_time_utc_string;
use crate::ruleerror::{RuleError, RuleErrorKind, rule_error};

/// The minimum length a coinbase (and stakebase) signature script may
/// be (dcrd `MinCoinbaseScriptLen`).
pub const MIN_COINBASE_SCRIPT_LEN: usize = 2;

/// The maximum length a coinbase (and stakebase) signature script may
/// be (dcrd `MaxCoinbaseScriptLen`).
pub const MAX_COINBASE_SCRIPT_LEN: usize = 100;

/// The treasury spend battery `check_connect_block` runs after
/// connecting the stake tree (dcrd `tspendChecks`).  It is required
/// rather than optional: dcrd always runs its full battery, so a
/// caller that wants less -- a chainless test -- has to pass
/// [`tspend_checks_stateless`] by name, and a production caller cannot
/// fall back to that weaker subset by omission.
pub type FullTspendChecks<'a> = &'a dyn Fn(&MsgBlock) -> Result<(), RuleError>;

/// Flags describing which agendas are treated as active during
/// validation (dcrd `AgendaFlags`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AgendaFlags(pub u32);

impl AgendaFlags {
    /// The treasury agenda is active (dcrd `AFTreasuryEnabled`).
    pub const TREASURY_ENABLED: AgendaFlags = AgendaFlags(1 << 0);
    /// The explicit version upgrades agenda is active (dcrd
    /// `AFExplicitVerUpgrades`).
    pub const EXPLICIT_VER_UPGRADES: AgendaFlags = AgendaFlags(1 << 1);
    /// The automatic ticket revocations agenda is active (dcrd
    /// `AFAutoRevocationsEnabled`).
    pub const AUTO_REVOCATIONS_ENABLED: AgendaFlags = AgendaFlags(1 << 2);
    /// The DCP0010 modified subsidy split agenda is active (dcrd
    /// `AFSubsidySplitEnabled`).
    pub const SUBSIDY_SPLIT_ENABLED: AgendaFlags = AgendaFlags(1 << 3);
    /// The DCP0012 modified subsidy split agenda is active (dcrd
    /// `AFSubsidySplitR2Enabled`).
    pub const SUBSIDY_SPLIT_R2_ENABLED: AgendaFlags = AgendaFlags(1 << 4);

    fn has(self, flag: AgendaFlags) -> bool {
        self.0 & flag.0 != 0
    }

    /// Whether the treasury agenda flag is set (dcrd
    /// `IsTreasuryEnabled`).
    pub fn is_treasury_enabled(self) -> bool {
        self.has(AgendaFlags::TREASURY_ENABLED)
    }

    /// Whether the explicit version upgrades flag is set (dcrd
    /// `IsExplicitVerUpgradesEnabled`).
    pub fn is_explicit_ver_upgrades_enabled(self) -> bool {
        self.has(AgendaFlags::EXPLICIT_VER_UPGRADES)
    }

    /// Whether the automatic revocations flag is set (dcrd
    /// `IsAutoRevocationsEnabled`).
    pub fn is_auto_revocations_enabled(self) -> bool {
        self.has(AgendaFlags::AUTO_REVOCATIONS_ENABLED)
    }

    /// Whether the DCP0010 subsidy split flag is set (dcrd
    /// `IsSubsidySplitEnabled`).
    pub fn is_subsidy_split_enabled(self) -> bool {
        self.has(AgendaFlags::SUBSIDY_SPLIT_ENABLED)
    }

    /// Whether the DCP0012 subsidy split flag is set (dcrd
    /// `IsSubsidySplitR2Enabled`).
    pub fn is_subsidy_split_r2_enabled(self) -> bool {
        self.has(AgendaFlags::SUBSIDY_SPLIT_R2_ENABLED)
    }

    /// Combine flag sets.
    pub fn with(self, other: AgendaFlags) -> AgendaFlags {
        AgendaFlags(self.0 | other.0)
    }
}

/// Whether the outpoint is the null outpoint (dcrd validate.go
/// `isNullOutpoint`: zero hash, max index, regular tree).
pub fn is_null_outpoint(out: &OutPoint) -> bool {
    out.index == u32::MAX && out.hash == Hash::ZERO && out.tree == 0
}

/// Whether the input's fraud proof fields are the null sentinels (dcrd
/// `isNullFraudProof`).
pub fn is_null_fraud_proof(tx_in: &TxIn) -> bool {
    tx_in.block_height == 0 && tx_in.block_index == u32::MAX
}

/// The context-dependent (agenda-driven) transaction checks layered
/// over the standalone sanity checks (dcrd `checkTransactionContext`).
pub fn check_transaction_context(
    tx: &MsgTx,
    params: &Params,
    flags: AgendaFlags,
) -> Result<(), RuleError> {
    check_transaction_context_typed(tx, crate::blockhashes::classify_tx(tx), params, flags)
}

/// [`check_transaction_context`] given the transaction's type, which
/// must be `dcroxide_stake::determine_tx_type` of this very transaction:
/// the contextual block check hands in the type the block's
/// `BlockTxTypes` holds, where dcrd's `checkTransactionContext`
/// classifies the transaction itself.
pub(crate) fn check_transaction_context_typed(
    tx: &MsgTx,
    tx_type: dcroxide_stake::TxType,
    params: &Params,
    flags: AgendaFlags,
) -> Result<(), RuleError> {
    check_transaction_context_typed_inner(tx, tx_type, params, flags, false)
}

fn check_transaction_context_typed_inner(
    tx: &MsgTx,
    tx_type: dcroxide_stake::TxType,
    params: &Params,
    flags: AgendaFlags,
    skip_reg_stake_op_check: bool,
) -> Result<(), RuleError> {
    debug_assert_eq!(
        tx_type,
        dcroxide_stake::determine_tx_type(tx),
        "the type handed in is not the transaction's"
    );
    let is_treasury_enabled = flags.is_treasury_enabled();
    let explicit_upgrades_active = flags.is_explicit_ver_upgrades_enabled();
    let is_auto_revocations_enabled = flags.is_auto_revocations_enabled();

    // Reject transactions with a version beyond the highest currently
    // defined when the explicit version upgrades agenda is active.
    let max_allowed_tx_ver: u16 = if explicit_upgrades_active {
        3
    } else {
        u16::MAX
    };
    if tx.version > max_allowed_tx_ver {
        return Err(rule_error(
            RuleErrorKind::TxVersionTooHigh,
            format!(
                "transaction version {} is greater than the max allowed version {})",
                tx.version, max_allowed_tx_ver
            ),
        ));
    }

    // Determine the type of the transaction.
    let mut is_coin_base = false;
    let mut is_vote = false;
    let mut is_ticket = false;
    let mut is_revocation = false;
    let mut is_treasury_base = false;
    let mut is_treasury_add = false;
    let mut is_treasury_spend = false;
    match tx_type {
        dcroxide_stake::TxType::SSGen => is_vote = true,
        dcroxide_stake::TxType::SStx => is_ticket = true,
        dcroxide_stake::TxType::SSRtx => is_revocation = true,
        dcroxide_stake::TxType::TreasuryBase => is_treasury_base = true,
        dcroxide_stake::TxType::TAdd => is_treasury_add = true,
        dcroxide_stake::TxType::TSpend => is_treasury_spend = true,
        _ => is_coin_base = dcroxide_standalone::is_coin_base_tx(tx, is_treasury_enabled),
    }

    let mut fell_through_to_default = false;
    if is_vote {
        // The ticket reference hash in stakebase transactions must not
        // be null.
        let slen = tx.tx_in[0].signature_script.len();
        if !(MIN_COINBASE_SCRIPT_LEN..=MAX_COINBASE_SCRIPT_LEN).contains(&slen) {
            return Err(rule_error(
                RuleErrorKind::BadStakebaseScriptLen,
                format!(
                    "stakebase transaction script length of {slen} is out of range \
                     (min: {MIN_COINBASE_SCRIPT_LEN}, max: {MAX_COINBASE_SCRIPT_LEN})"
                ),
            ));
        }
        if tx.tx_in[0].signature_script != params.stake_base_sig_script {
            return Err(rule_error(
                RuleErrorKind::BadStakebaseScrVal,
                format!(
                    "stakebase transaction signature script was set to disallowed value \
                     (got {}, want {})",
                    hex_string(&tx.tx_in[0].signature_script),
                    hex_string(&params.stake_base_sig_script)
                ),
            ));
        }
        // The referenced ticket in a vote must not be null.
        if is_null_outpoint(&tx.tx_in[1].previous_out_point) {
            return Err(rule_error(
                RuleErrorKind::BadTxInput,
                "vote ticket input refers to null previous output",
            ));
        }
    } else if is_revocation {
        // Auto revocations require the specific transaction version.
        if is_auto_revocations_enabled && tx.version != dcroxide_stake::TX_VERSION_AUTO_REVOCATIONS
        {
            return Err(rule_error(
                RuleErrorKind::InvalidRevocationTxVersion,
                format!(
                    "revocation transaction version is {} instead of {}",
                    tx.version,
                    dcroxide_stake::TX_VERSION_AUTO_REVOCATIONS
                ),
            ));
        }

        // The referenced ticket in a revocation must not be null (new
        // in dcrd 2.2).
        if is_null_outpoint(&tx.tx_in[0].previous_out_point) {
            return Err(rule_error(
                RuleErrorKind::BadTxInput,
                "revocation ticket input refers to null previous output",
            ));
        }
    } else if is_coin_base {
        let prev_out = &tx.tx_in[0].previous_out_point;
        if !is_null_outpoint(prev_out) {
            return Err(rule_error(
                RuleErrorKind::BadCoinbaseOutpoint,
                "coinbase transaction does not have a null outpoint",
            ));
        }
        if !is_null_fraud_proof(&tx.tx_in[0]) {
            return Err(rule_error(
                RuleErrorKind::BadCoinbaseFraudProof,
                "coinbase transaction fraud proof is non-null",
            ));
        }
        let slen = tx.tx_in[0].signature_script.len();
        if !(MIN_COINBASE_SCRIPT_LEN..=MAX_COINBASE_SCRIPT_LEN).contains(&slen) {
            return Err(rule_error(
                RuleErrorKind::BadCoinbaseScriptLen,
                format!(
                    "coinbase transaction script length of {slen} is out of range \
                     (min: {MIN_COINBASE_SCRIPT_LEN}, max: {MAX_COINBASE_SCRIPT_LEN})"
                ),
            ));
        }
    } else if is_treasury_base {
        if !is_null_outpoint(&tx.tx_in[0].previous_out_point) {
            return Err(rule_error(
                RuleErrorKind::BadTreasurybaseOutpoint,
                "treasurybase transaction does not have a null outpoint",
            ));
        }
        if !is_null_fraud_proof(&tx.tx_in[0]) {
            return Err(rule_error(
                RuleErrorKind::BadTreasurybaseFraudProof,
                "treasurybase transaction fraud proof is non-null",
            ));
        }
        let slen = tx.tx_in[0].signature_script.len();
        if slen != 0 {
            return Err(rule_error(
                RuleErrorKind::BadTreasurybaseScriptLen,
                format!("treasurybase transaction script length is not zero: {slen}"),
            ));
        }
    } else if is_treasury_spend {
        if !is_null_outpoint(&tx.tx_in[0].previous_out_point) {
            return Err(rule_error(
                RuleErrorKind::BadTSpendOutpoint,
                "treasury spend transaction does not have a null outpoint",
            ));
        }
        if !is_null_fraud_proof(&tx.tx_in[0]) {
            return Err(rule_error(
                RuleErrorKind::BadTSpendFraudProof,
                "treasury spend transaction fraud proof is non-null",
            ));
        }
        let slen = tx.tx_in[0].signature_script.len();
        if slen != dcroxide_stake::TSPEND_SCRIPT_LEN {
            return Err(rule_error(
                RuleErrorKind::BadTSpendScriptLen,
                format!(
                    "treasury spend transaction script length of {slen} is invalid \
                     (required: {})",
                    dcroxide_stake::TSPEND_SCRIPT_LEN
                ),
            ));
        }
    } else {
        if is_treasury_add {
            // Verify there is a change output that it is non-zero (a
            // zero-valued change output is disallowed).
            if tx.tx_out.len() == 2 && tx.tx_out[1].value == 0 {
                return Err(rule_error(
                    RuleErrorKind::InvalidTAddChange,
                    "treasury add transaction change cannot be 0",
                ));
            }
            // dcrd falls through to the default arm.
        }
        fell_through_to_default = true;
    }

    if fell_through_to_default {
        // Previous transaction outputs referenced by the inputs to
        // this transaction must not be null.
        for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
            if is_null_outpoint(&tx_in.previous_out_point) {
                return Err(rule_error(
                    RuleErrorKind::BadTxInput,
                    format!(
                        "transaction input {tx_in_idx} refers to previous output that \
                         is null"
                    ),
                ));
            }
        }
    }

    // Perform additional checks on regular transactions.
    let is_stake_tx = is_vote
        || is_ticket
        || is_revocation
        || is_treasury_add
        || is_treasury_spend
        || is_treasury_base;
    if !is_stake_tx {
        // Reject regular transaction output scripts with a version
        // beyond the highest currently defined when the explicit
        // version upgrades agenda is active.
        let max_allowed_script_ver: u16 = if explicit_upgrades_active {
            0
        } else {
            u16::MAX
        };
        for (tx_out_idx, tx_out) in tx.tx_out.iter().enumerate() {
            if tx_out.version > max_allowed_script_ver {
                return Err(rule_error(
                    RuleErrorKind::ScriptVersionTooHigh,
                    format!(
                        "script version {} is greater than the max allowed version {})",
                        tx_out.version, max_allowed_script_ver
                    ),
                ));
            }

            // Check for stake opcodes in regular transaction outputs unless
            // pre-proven clean on a read-ahead worker.
            if skip_reg_stake_op_check {
                debug_assert_eq!(
                    dcroxide_txscript::contains_stake_op_codes(
                        &tx_out.pk_script,
                        is_treasury_enabled
                    ),
                    Ok(false),
                    "pre-verified clean regular output failed contains_stake_op_codes"
                );
            } else {
                match dcroxide_txscript::contains_stake_op_codes(
                    &tx_out.pk_script,
                    is_treasury_enabled,
                ) {
                    Err(e) => {
                        return Err(rule_error(RuleErrorKind::ScriptMalformed, format!("{e}")));
                    }
                    Ok(true) => {
                        return Err(rule_error(
                            RuleErrorKind::RegTxCreateStakeOut,
                            format!(
                                "non-stake transaction output {tx_out_idx} contains stake \
                                 opcode"
                            ),
                        ));
                    }
                    Ok(false) => {}
                }
            }
        }
    }

    Ok(())
}

/// Map a standalone rule error onto the corresponding chain rule error
/// (dcrd `standaloneToChainRuleError`).
fn standalone_to_chain_rule_error(err: dcroxide_standalone::RuleError) -> RuleError {
    use dcroxide_standalone::ErrorKind as SK;
    let kind = match err.kind {
        SK::UnexpectedDifficulty => RuleErrorKind::UnexpectedDifficulty,
        SK::HighHash => RuleErrorKind::HighHash,
        SK::NoTxInputs => RuleErrorKind::NoTxInputs,
        SK::NoTxOutputs => RuleErrorKind::NoTxOutputs,
        SK::TxTooBig => RuleErrorKind::TxTooBig,
        SK::BadTxOutValue => RuleErrorKind::BadTxOutValue,
        // New in dcrd 2.2: the fraud-proof input-value range check.
        SK::FraudAmountIn => RuleErrorKind::FraudAmountIn,
        SK::DuplicateTxInputs => RuleErrorKind::DuplicateTxInputs,
        // New in dcrd 2.2: the treasury spend expiry maps to the
        // chain's dedicated kind.  The remaining tspend expiry paths
        // cannot occur via the sanity checks used here.
        SK::InvalidTSpendExpiry => RuleErrorKind::InvalidTreasurySpendExpiry,
    };
    RuleError {
        kind,
        description: err.description,
    }
}

/// Perform context-free sanity checks plus the agenda-driven context
/// checks on a transaction (dcrd `CheckTransaction`).
pub fn check_transaction(tx: &MsgTx, params: &Params, flags: AgendaFlags) -> Result<(), RuleError> {
    dcroxide_standalone::check_transaction_sanity(tx, params.max_tx_size as u64)
        .map_err(standalone_to_chain_rule_error)?;
    check_transaction_context(tx, params, flags)
}

/// Ensure a single ticket purchase pays at least the stake difficulty
/// committed by the block header and the network minimum (dcrd
/// `checkProofOfStake`, `validate.go:845-872`, since `5fe714b0`).
///
/// The caller must pass a validated ticket purchase (`is_sstx(ticket)`).
fn check_proof_of_stake_tx(
    ticket: &MsgTx,
    ticket_hash: &Hash,
    header: &dcroxide_wire::BlockHeader,
    min_stake_diff: i64,
) -> Result<(), RuleError> {
    // The ticket price must not be below the stake difficulty
    // claimed by the block header.
    let ticket_paid_amt = ticket.tx_out[SUBMISSION_OUTPUT_IDX as usize].value;
    if ticket_paid_amt < header.sbits {
        return Err(rule_error(
            RuleErrorKind::NotEnoughStake,
            format!(
                "ticket {ticket_hash} pays less than the stake difficulty committed to by the \
                 block header ({ticket_paid_amt} < {})",
                header.sbits
            ),
        ));
    }

    // The ticket price must not be below the network minimum.
    if ticket_paid_amt < min_stake_diff {
        return Err(rule_error(
            RuleErrorKind::StakeBelowMinimum,
            format!(
                "ticket {ticket_hash} pays less than the network minimum stake difficulty of \
                 ({ticket_paid_amt} < {min_stake_diff})"
            ),
        ));
    }

    Ok(())
}

/// Ensure ticket purchases in the block commit at least the stake
/// difficulty specified by the header and the network minimum (block-level
/// wrapper over per-ticket `check_proof_of_stake_tx`).
pub fn check_proof_of_stake(block: &MsgBlock, min_stake_diff: i64) -> Result<(), RuleError> {
    let header = &block.header;
    for stx in &block.stransactions {
        if !dcroxide_stake::is_sstx(stx) {
            continue;
        }
        check_proof_of_stake_tx(stx, &stx.tx_hash(), header, min_stake_diff)?;
    }
    Ok(())
}

/// Ensure the header's proof of work is sane: in range, and — unless
/// the skip flag is set — meeting the claimed target under either hash
/// version (dcrd `checkProofOfWorkSanity`).  The BLAKE3 hash is only
/// consulted when the BLAKE-256 hash fails, exactly like dcrd, since
/// the header alone cannot say which agenda applies.
pub fn check_proof_of_work_sanity(
    header: &dcroxide_wire::BlockHeader,
    pow_limit: &BigInt,
    skip_pow_check: bool,
) -> Result<(), RuleError> {
    check_proof_of_work_sanity_hashed(header, None, None, pow_limit, skip_pow_check)
}

/// [`check_proof_of_work_sanity`], taking the header's block hash from
/// a caller that has it.  The version 1 proof of work hash is the block
/// hash (dcrd `PowHashV1`, `wire/blockheader.go:109-111`), which dcrd
/// computes again here (`validate.go:753`); without one it is computed
/// at the same point, after the skip flag is tested.
fn check_proof_of_work_sanity_hashed(
    header: &dcroxide_wire::BlockHeader,
    block_hash: Option<&Hash>,
    pow_hash_v2: Option<&Hash>,
    pow_limit: &BigInt,
    skip_pow_check: bool,
) -> Result<(), RuleError> {
    if skip_pow_check {
        return dcroxide_standalone::check_proof_of_work_range(header.bits, pow_limit)
            .map_err(standalone_to_chain_rule_error);
    }

    let pow_hash_v1 = match block_hash {
        Some(hash) => *hash,
        None => header.pow_hash_v1(),
    };
    let mut result = dcroxide_standalone::check_proof_of_work(&pow_hash_v1, header.bits, pow_limit);
    if result.is_err() {
        let v2 = match pow_hash_v2 {
            Some(hash) => *hash,
            None => header.pow_hash_v2(),
        };
        result = dcroxide_standalone::check_proof_of_work(&v2, header.bits, pow_limit);
    }
    result.map_err(standalone_to_chain_rule_error)
}

/// The maximum number of seconds a block time is allowed to be ahead
/// of the current time (dcrd `MaxTimeOffsetSeconds`).
pub const MAX_TIME_OFFSET_SECONDS: i64 = 2 * 60 * 60;

/// The expected vote bits before stake validation height (dcrd
/// `earlyVoteBitsValue`).
const EARLY_VOTE_BITS_VALUE: u16 = 0x0001;

/// The expected final state before stake validation height (dcrd
/// `earlyFinalState`).
const EARLY_FINAL_STATE: [u8; 6] = [0; 6];

/// Perform context-free sanity checks on a block header (dcrd
/// `checkBlockHeaderSanity`).  The adjusted time replaces dcrd's
/// `MedianTimeSource`; the sub-second timestamp precision check is
/// omitted because the wire timestamp is whole seconds by type.
pub fn check_block_header_sanity(
    header: &dcroxide_wire::BlockHeader,
    adjusted_time_unix: i64,
    skip_pow_check: bool,
    params: &Params,
) -> Result<(), RuleError> {
    let pow_limit = BigInt::from_bytes_be(
        dcroxide_standalone::Sign::Plus,
        &params.pow_limit.to_be_bytes(),
    );
    check_block_header_sanity_hashed(
        header,
        None,
        None,
        &pow_limit,
        adjusted_time_unix,
        skip_pow_check,
        params,
    )
}

/// [`check_block_header_sanity`] for a header whose block hash the
/// caller has already computed: the same checks in the same order with
/// the same results, the proof of work check reading that hash where it
/// otherwise hashes the header.  The hash must be the header's own:
/// under debug assertions the header is hashed again and compared, and
/// a release build takes the hash as it is handed.  The comparison
/// hashes the serialized header directly and not through
/// `BlockHeader::block_hash`, so that it is not among the hashes the
/// tests count: it is not one a caller asked for.
#[cfg(any(test, doc))]
pub(crate) fn check_block_header_sanity_with_hash(
    header: &dcroxide_wire::BlockHeader,
    block_hash: &Hash,
    adjusted_time_unix: i64,
    skip_pow_check: bool,
    params: &Params,
) -> Result<(), RuleError> {
    let pow_limit = BigInt::from_bytes_be(
        dcroxide_standalone::Sign::Plus,
        &params.pow_limit.to_be_bytes(),
    );
    check_block_header_sanity_with_hashes(
        header,
        block_hash,
        None,
        &pow_limit,
        adjusted_time_unix,
        skip_pow_check,
        params,
    )
}

pub(crate) fn check_block_header_sanity_with_hashes(
    header: &dcroxide_wire::BlockHeader,
    block_hash: &Hash,
    pow_hash_v2: Option<&Hash>,
    pow_limit: &BigInt,
    adjusted_time_unix: i64,
    skip_pow_check: bool,
    params: &Params,
) -> Result<(), RuleError> {
    debug_assert_eq!(
        *block_hash,
        dcroxide_chainhash::hash_h(&header.serialize()),
        "the hash handed to the header sanity checks is not the header's"
    );
    if let Some(v2) = pow_hash_v2 {
        debug_assert_eq!(
            *v2,
            header.pow_hash_v2(),
            "the v2 pow hash handed to the header sanity checks is not the header's"
        );
    }
    check_block_header_sanity_hashed(
        header,
        Some(block_hash),
        pow_hash_v2,
        pow_limit,
        adjusted_time_unix,
        skip_pow_check,
        params,
    )
}

/// The body of [`check_block_header_sanity`] and
/// [`check_block_header_sanity_with_hash`].
#[allow(clippy::too_many_arguments)]
fn check_block_header_sanity_hashed(
    header: &dcroxide_wire::BlockHeader,
    block_hash: Option<&Hash>,
    pow_hash_v2: Option<&Hash>,
    pow_limit: &BigInt,
    adjusted_time_unix: i64,
    skip_pow_check: bool,
    params: &Params,
) -> Result<(), RuleError> {
    let stake_validation_height = params.stake_validation_height as u32;
    let stake_enabled_height = params.stake_enabled_height as u32;
    assert!(
        stake_enabled_height <= stake_validation_height,
        "checkBlockHeaderSanity called with stake enabled height after stake \
         validation height"
    );

    // Ensure the proof of work bits in the block header is in min/max
    // range and the block hash is less than the target value described
    // by the bits.
    check_proof_of_work_sanity_hashed(header, block_hash, pow_hash_v2, pow_limit, skip_pow_check)?;

    // Ensure the block time is not too far in the future.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "adjusted_time_unix is the local clock plus a median offset of at most 70 \
                  minutes, far below i64::MAX - 7200"
    )]
    let max_timestamp = adjusted_time_unix + MAX_TIME_OFFSET_SECONDS;
    if i64::from(header.timestamp) > max_timestamp {
        return Err(rule_error(
            RuleErrorKind::TimeTooNew,
            format!(
                "block timestamp of {} is too far in the future",
                go_time_utc_string(i64::from(header.timestamp))
            ),
        ));
    }

    // Check that the node is submitting the expected header commitments
    // for the stake data before stake validation height.
    if header.height < stake_validation_height {
        if header.voters > 0 {
            return Err(rule_error(
                RuleErrorKind::InvalidEarlyStakeTx,
                format!(
                    "block at height {} commits to {} votes before stake validation \
                     height {stake_validation_height}",
                    header.height, header.voters
                ),
            ));
        }
        if header.revocations > 0 {
            return Err(rule_error(
                RuleErrorKind::InvalidEarlyStakeTx,
                format!(
                    "block at height {} commits to {} revocations before stake \
                     validation height {stake_validation_height}",
                    header.height, header.revocations
                ),
            ));
        }
        if header.vote_bits != EARLY_VOTE_BITS_VALUE {
            return Err(rule_error(
                RuleErrorKind::InvalidEarlyVoteBits,
                format!(
                    "block at height {} commits to invalid vote bits before stake \
                     validation height {stake_validation_height} (expected {:x}, got {:x})",
                    header.height, EARLY_VOTE_BITS_VALUE, header.vote_bits
                ),
            ));
        }
        if header.final_state != EARLY_FINAL_STATE {
            return Err(rule_error(
                RuleErrorKind::InvalidEarlyFinalState,
                format!(
                    "block at height {} commits to invalid final state before stake \
                     validation height {stake_validation_height} (expected {}, got {})",
                    header.height,
                    hex_string(&EARLY_FINAL_STATE),
                    hex_string(&header.final_state)
                ),
            ));
        }
    }

    // A block must not contain fewer votes than the minimum required
    // to reach majority once stake validation height has been reached.
    if header.height >= stake_validation_height {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "tickets_per_block / 2 <= 32767, so + 1 fits in u16"
        )]
        let majority = (params.tickets_per_block / 2) + 1;
        if header.voters < majority {
            return Err(rule_error(
                RuleErrorKind::NotEnoughVotes,
                format!(
                    "block does not commit to enough votes (min: {majority}, got {})",
                    header.voters
                ),
            ));
        }
    }

    // The block header must not claim to contain more votes than the
    // maximum allowed.
    if header.voters > params.tickets_per_block {
        return Err(rule_error(
            RuleErrorKind::TooManyVotes,
            format!(
                "block commits to too many votes (max: {}, got {})",
                params.tickets_per_block, header.voters
            ),
        ));
    }

    // A block must not contain more ticket purchases than the maximum
    // allowed.
    if header.fresh_stake > params.max_fresh_stake_per_block {
        return Err(rule_error(
            RuleErrorKind::TooManySStxs,
            format!(
                "block commits to too many ticket purchases (max: {}, got {})",
                params.max_fresh_stake_per_block, header.fresh_stake
            ),
        ));
    }

    Ok(())
}

/// Perform context-free sanity checks on a block's data and all of its
/// transactions (dcrd `checkBlockDataSanity`, `validate.go:878-965`).
/// The header is not checked: block processing accepts it to the
/// block index, sanity checks included, before it looks at the data.
pub fn check_block_data_sanity(block: &MsgBlock, params: &Params) -> Result<(), RuleError> {
    let tx_hashes = crate::blockhashes::BlockTxHashes::compute(block);
    check_block_data_sanity_with_hashes(block, &tx_hashes, params)
}

/// Which network's historical SBSS violation table applies to a block's
/// context-free data sanity checks (`check_block_data_sanity_by`).
/// Mainnet and testnet3 each carry a fixed table; simnet, regnet and
/// other networks carry none.  Keeping this 1-byte tag beside
/// `max_tx_size: u32` keeps [`DataSanityParams`] at 16 bytes and
/// [`crate::blockhashes::DataSanityVerdict`] at 48 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum SbssNet {
    None,
    MainNet,
    TestNet3,
}

impl SbssNet {
    fn of(net: dcroxide_wire::CurrencyNet) -> Self {
        match net {
            dcroxide_wire::CurrencyNet::MAIN_NET => Self::MainNet,
            dcroxide_wire::CurrencyNet::TEST_NET3 => Self::TestNet3,
            _ => Self::None,
        }
    }
}

/// The values of the chain parameters that the context-free checks of a
/// block's data read ([`check_block_data_sanity`]), and nothing else of
/// them: the network's minimum stake difficulty, its largest
/// transaction, and which historical SBSS violation table applies.  The
/// checks read no chain state, no time and no agenda, so their verdict
/// on a block is fixed by the block and these values.
///
/// A [`crate::HashedBlock`] may be checked with these
/// ([`crate::HashedBlock::check_data_sanity`]) before it reaches the
/// chain, on another thread.  The chain uses that verdict only where the
/// values it was reached with are equal to those of the parameters it
/// processes the block with, and checks the block itself otherwise.
///
/// The fields are private and [`DataSanityParams::of`] is the only
/// constructor, so a value is always the tuple some parameters hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataSanityParams {
    /// `Params::minimum_stake_diff`.
    minimum_stake_diff: i64,
    /// `Params::max_tx_size` (capped at `u32::MAX` for compact layout).
    max_tx_size: u32,
    /// Which historical SBSS violation table applies (`Params::net`).
    sbss_net: SbssNet,
}

impl DataSanityParams {
    /// The values `params` holds.
    pub fn of(params: &Params) -> DataSanityParams {
        DataSanityParams {
            minimum_stake_diff: params.minimum_stake_diff,
            max_tx_size: u32::try_from(params.max_tx_size).unwrap_or(u32::MAX),
            sbss_net: SbssNet::of(params.net),
        }
    }
}

/// [`check_block_data_sanity`] given the hashes of the block's
/// transactions: dcrd `checkBlockDataSanity` reading the hashes its
/// `dcrutil.Block` caches for the duplicate check
/// (`validate.go:951-961`).  The hashes must have been computed from
/// this very block.
///
/// The checks themselves are [`check_block_data_sanity_by`], over the
/// values of `params` they read.
pub(crate) fn check_block_data_sanity_with_hashes(
    block: &MsgBlock,
    tx_hashes: &crate::blockhashes::BlockTxHashes,
    params: &Params,
) -> Result<(), RuleError> {
    #[cfg(test)]
    crate::blockhashes::SANITY_CHECKS.set(crate::blockhashes::SANITY_CHECKS.get().wrapping_add(1));
    check_block_data_sanity_by(block, tx_hashes, &DataSanityParams::of(params))
}

/// The data sanity check block processing makes, given the verdict the
/// block arrived with, if it was checked before it reached the chain
/// ([`crate::HashedBlock::check_data_sanity`]): that verdict, where it
/// was reached with the values of `params` the checks read, and
/// otherwise [`check_block_data_sanity_with_hashes`], here and now.
/// Returns the result, and whether the checks were made here.
///
/// Either way the result is the same: the checks are a function of the
/// block, its own transaction hashes and those two values alone.  The
/// caller returns it at the point it has always made the checks, so
/// nothing about their order moves.  Under debug assertions a verdict
/// that is used is compared with the checks made again.
pub(crate) fn check_block_data_sanity_with_verdict(
    block: &MsgBlock,
    tx_hashes: &crate::blockhashes::BlockTxHashes,
    carried: Option<&crate::blockhashes::DataSanityVerdict>,
    params: &Params,
) -> (Result<(), RuleError>, bool) {
    if let Some(carried) = carried
        && let Some(result) = carried.for_params(params)
    {
        carried.assert_for(block, tx_hashes);
        return (result.clone(), false);
    }
    (
        check_block_data_sanity_with_hashes(block, tx_hashes, params),
        true,
    )
}

/// The context-free checks of a block's data and of each of its
/// transactions (dcrd `checkBlockDataSanity`, `validate.go:877-1054`,
/// since `5fe714b0`, `d1527d24`, and `c0320089`), reading of the chain
/// parameters only the values `params` holds: the body of
/// [`check_block_data_sanity_with_hashes`], and of the verdict a
/// [`crate::HashedBlock`] may carry.  The hashes must have been computed
/// from this very block.
pub(crate) fn check_block_data_sanity_by(
    block: &MsgBlock,
    tx_hashes: &crate::blockhashes::BlockTxHashes,
    params: &DataSanityParams,
) -> Result<(), RuleError> {
    tx_hashes.assert_for(block);

    // A block must have at least one regular transaction.
    if block.transactions.is_empty() {
        return Err(rule_error(
            RuleErrorKind::NoTransactions,
            "block does not contain any transactions",
        ));
    }

    // A block must not exceed the maximum allowed block payload when
    // serialized, and the header commitment to its size must match.
    let serialized_size = block.serialize_size();
    check_block_size_sanity(serialized_size as i64)?;
    let header = &block.header;
    check_block_size_commitment(header, serialized_size)?;

    // Track the transaction tree and index within the tree at which
    // each transaction is encountered for duplicate detection and
    // explicit same-block spend ordering checks.
    #[derive(Clone, Copy)]
    struct TxLoc {
        tree: i8,
        index: u32,
    }
    #[cfg(feature = "std")]
    let mut block_txns: std::collections::HashMap<
        [u8; 32],
        TxLoc,
        crate::utxoview::UtxoKeyBuildHasher,
    > = std::collections::HashMap::with_capacity_and_hasher(
        block
            .transactions
            .len()
            .saturating_add(block.stransactions.len()),
        crate::utxoview::UtxoKeyBuildHasher::default(),
    );
    #[cfg(not(feature = "std"))]
    let mut block_txns: alloc::collections::BTreeMap<[u8; 32], TxLoc> =
        alloc::collections::BTreeMap::new();

    // Perform preliminary sanity checks on each regular transaction
    // and ensure there are no duplicate transactions.
    let max_tx_size = u64::from(params.max_tx_size);
    for (tx_idx, (tx, hash)) in block
        .transactions
        .iter()
        .zip(tx_hashes.regular())
        .enumerate()
    {
        dcroxide_standalone::check_transaction_sanity(tx, max_tx_size)
            .map_err(standalone_to_chain_rule_error)?;
        if block_txns.contains_key(&hash.0) {
            return Err(rule_error(
                RuleErrorKind::DuplicateTx,
                format!("regular tree contains duplicate transaction {hash}"),
            ));
        }
        block_txns.insert(
            hash.0,
            TxLoc {
                tree: dcroxide_wire::TX_TREE_REGULAR,
                index: tx_idx as u32,
            },
        );
    }

    // Perform preliminary sanity checks on each stake transaction,
    // verify proof of stake difficulty on ticket purchases while
    // tallying tickets, and ensure there are no duplicate transactions.
    let mut total_tickets: i64 = 0;
    for (tx_idx, (stx, hash)) in block
        .stransactions
        .iter()
        .zip(tx_hashes.stake())
        .enumerate()
    {
        dcroxide_standalone::check_transaction_sanity(stx, max_tx_size)
            .map_err(standalone_to_chain_rule_error)?;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "total_tickets counts at most block.stransactions.len()"
        )]
        if dcroxide_stake::is_sstx(stx) {
            check_proof_of_stake_tx(stx, hash, header, params.minimum_stake_diff)?;
            total_tickets += 1;
        }
        if block_txns.contains_key(&hash.0) {
            return Err(rule_error(
                RuleErrorKind::DuplicateTx,
                format!("stake tree transaction {hash} duplicates a transaction in the block"),
            ));
        }
        block_txns.insert(
            hash.0,
            TxLoc {
                tree: dcroxide_wire::TX_TREE_STAKE,
                index: tx_idx as u32,
            },
        );
    }

    // The number of tickets in the block must match the header
    // commitment.
    if i64::from(header.fresh_stake) != total_tickets {
        return Err(rule_error(
            RuleErrorKind::FreshStakeMismatch,
            format!(
                "block header commitment to {} ticket purchases does not match \
                 {total_tickets} contained in the block",
                header.fresh_stake
            ),
        ));
    }

    // Explicitly enforce allowed same-block spend ordering
    // (dcrd `validate.go:976-1052`, since `c0320089`):
    // - Regular txs must not spend outputs of the same or a later
    //   regular tx, nor outputs of any stake tx in the same block.
    // - Stake txs must not spend outputs of any tx in the same block,
    //   regardless of tree or position, except historical SBSS
    //   violations (`Tree == TxTreeRegular && Index == 0`).
    for (tx_idx, (tx, hash)) in block
        .transactions
        .iter()
        .zip(tx_hashes.regular())
        .enumerate()
    {
        for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
            let prev_out = &tx_in.previous_out_point;
            let Some(loc) = block_txns.get(&prev_out.hash.0) else {
                continue;
            };
            if loc.tree != prev_out.tree {
                continue;
            }
            if loc.tree == dcroxide_wire::TX_TREE_REGULAR && loc.index >= tx_idx as u32 {
                return Err(rule_error(
                    RuleErrorKind::MissingTxOut,
                    format!(
                        "regular transaction input {hash}:{tx_in_idx} spends output {prev_out} \
                         created by the same or a later regular tree transaction"
                    ),
                ));
            }
            if loc.tree == dcroxide_wire::TX_TREE_STAKE {
                return Err(rule_error(
                    RuleErrorKind::MissingTxOut,
                    format!(
                        "regular transaction input {hash}:{tx_in_idx} spends output {prev_out} \
                         created by a stake transaction in the same block"
                    ),
                ));
            }
        }
    }
    let height = i64::from(header.height);
    for (stx, hash) in block.stransactions.iter().zip(tx_hashes.stake()) {
        for (tx_in_idx, tx_in) in stx.tx_in.iter().enumerate() {
            let prev_out = &tx_in.previous_out_point;
            if prev_out.tree == dcroxide_wire::TX_TREE_REGULAR
                && prev_out.index == 0
                && sbss_violation_hash_for_table(params.sbss_net, height)
                    .is_some_and(|h| *h == prev_out.hash)
            {
                continue;
            }
            // Intentionally ignores `prev_out.tree`, matching dcrd:
            // stake transactions must not spend outputs of any
            // transaction in the same block.
            if !block_txns.contains_key(&prev_out.hash.0) {
                continue;
            }
            return Err(rule_error(
                RuleErrorKind::MissingTxOut,
                format!(
                    "stake transaction input {hash}:{tx_in_idx} spends output {prev_out} created \
                     by a transaction in the same block"
                ),
            ));
        }
    }

    Ok(())
}

/// The block header must commit to the size of the serialized block
/// (dcrd `checkBlockDataSanity`, `validate.go:910-914`).  The size has
/// passed [`check_block_size_sanity`], so it fits the header's field.
/// The data sanity checks make this check, as dcrd's do, and so do the
/// data preconditions where the agenda state is decided, before they
/// report the data commitment as proven
/// ([`check_block_data_preconditions`]).
fn check_block_size_commitment(
    header: &dcroxide_wire::BlockHeader,
    serialized_size: usize,
) -> Result<(), RuleError> {
    if header.size != serialized_size as u32 {
        return Err(rule_error(
            RuleErrorKind::WrongBlockSize,
            format!(
                "serialized block is not size indicated in header - got {}, \
                 expected {serialized_size}",
                header.size
            ),
        ));
    }
    Ok(())
}

/// Perform context-free sanity checks on a block, both its header and
/// its data (dcrd `checkBlockSanity`/`CheckBlockSanity`,
/// `validate.go:967-987`): [`check_block_header_sanity`] followed by
/// [`check_block_data_sanity`].
pub fn check_block_sanity(
    block: &MsgBlock,
    adjusted_time_unix: i64,
    skip_pow_check: bool,
    params: &Params,
) -> Result<(), RuleError> {
    check_block_header_sanity(&block.header, adjusted_time_unix, skip_pow_check, params)?;
    check_block_data_sanity(block, params)
}

/// The vote bit indicating the regular transaction tree of the parent
/// block is valid (dcrd `dcrutil.BlockValid`).
const VOTE_BIT_BLOCK_VALID: u16 = 0x0001;

/// Whether the passed vote bits indicate the regular transaction tree
/// of the parent block should be considered valid (dcrd
/// `voteBitsApproveParent`).
pub fn vote_bits_approve_parent(vote_bits: u16) -> bool {
    vote_bits & VOTE_BIT_BLOCK_VALID != 0
}

/// Whether the vote bits in the passed header indicate the regular
/// transaction tree of the parent block should be considered valid
/// (dcrd `headerApprovesParent`).
pub fn header_approves_parent(header: &dcroxide_wire::BlockHeader) -> bool {
    vote_bits_approve_parent(header.vote_bits)
}

/// Whether the passed transaction is expired according to the given
/// block height (dcrd `IsExpiredTx`/`IsExpired`).
pub fn is_expired_tx(tx: &MsgTx, block_height: i64) -> bool {
    let expiry = tx.expiry;
    expiry != dcroxide_wire::NO_EXPIRY_VALUE && block_height >= i64::from(expiry)
}

/// Whether all of the inputs to a transaction have achieved a relative
/// age surpassing the requirements of the passed sequence lock (dcrd
/// `SequenceLockActive`).
pub fn sequence_lock_active(
    lock: &crate::sequencelock::SequenceLock,
    block_height: i64,
    median_time_unix: i64,
) -> bool {
    // The transaction is not yet mature if it has not yet reached the
    // required minimum time and block height according to its
    // sequence locks.
    !(block_height <= lock.min_height || median_time_unix <= lock.min_time)
}

/// Whether a transaction is finalized (dcrd `IsFinalizedTransaction`).
pub fn is_finalized_transaction(tx: &MsgTx, block_height: i64, block_time_unix: i64) -> bool {
    // Lock time of zero means the transaction is finalized.
    let lock_time = tx.lock_time;
    if lock_time == 0 {
        return true;
    }

    // The lock time field of a transaction is either a block height at
    // which the transaction is finalized or a timestamp depending on
    // if the value is before the txscript lock time threshold.  When
    // it is under the threshold it is a block height.
    let block_time_or_height = if i64::from(lock_time) < dcroxide_txscript::LOCK_TIME_THRESHOLD {
        block_height
    } else {
        block_time_unix
    };
    if i64::from(lock_time) < block_time_or_height {
        return true;
    }

    // At this point, the transaction's lock time hasn't occurred yet,
    // but the transaction might still be finalized if the sequence
    // number for all transaction inputs is maxed out.
    tx.tx_in.iter().all(|tx_in| tx_in.sequence == u32::MAX)
}

/// The five mainnet blocks known to violate DCP0005 and the testnet3
/// maximum-difficulty activation checkpoint, in internal byte order
/// (dcrd `block413762Hash` … `block962928Hash`).
const BLOCK_413762_HASH: Hash = Hash([
    0x7b, 0xc4, 0x08, 0x20, 0x98, 0xfa, 0x7e, 0x09, 0x3f, 0x00, 0x7b, 0x56, 0x3e, 0x8f, 0xfa, 0x3b,
    0x6f, 0x54, 0x2a, 0xf6, 0x61, 0xed, 0x86, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);
const BLOCK_414036_HASH: Hash = Hash([
    0x87, 0x23, 0x59, 0xd9, 0x31, 0xaa, 0xb2, 0xf1, 0xe8, 0xd6, 0x16, 0xc7, 0xe0, 0x3d, 0xb2, 0xec,
    0x88, 0xe9, 0xb9, 0x10, 0x93, 0xa5, 0x4f, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);
const BLOCK_424011_HASH: Hash = Hash([
    0x72, 0xd5, 0x02, 0x2b, 0x73, 0xa3, 0x50, 0x00, 0x62, 0x1d, 0xb8, 0x6e, 0xc9, 0xa9, 0xdf, 0xe7,
    0x8b, 0x57, 0xa6, 0xa8, 0xc7, 0xc6, 0x7f, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);
const BLOCK_428809_HASH: Hash = Hash([
    0xaa, 0x4a, 0xe3, 0x1e, 0x87, 0x9a, 0x80, 0x33, 0x4e, 0x8f, 0x4d, 0x93, 0xc7, 0xb1, 0x0f, 0x42,
    0xaa, 0xec, 0xfc, 0xcf, 0x8c, 0x79, 0x47, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);
const BLOCK_430191_HASH: Hash = Hash([
    0x8e, 0xa8, 0x90, 0x06, 0xbb, 0x88, 0x03, 0x65, 0x42, 0x7e, 0x41, 0x9b, 0x58, 0x44, 0x63, 0x6f,
    0xc1, 0x0c, 0xb3, 0x4c, 0x6d, 0xad, 0x27, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);
const BLOCK_962928_HASH: Hash = Hash([
    0x93, 0x3b, 0xe2, 0x02, 0x60, 0xe5, 0x00, 0x86, 0x16, 0x76, 0x67, 0x6f, 0x8e, 0x53, 0x24, 0x78,
    0x13, 0x57, 0xf5, 0x6f, 0x45, 0x1d, 0x11, 0x39, 0xfd, 0x67, 0xb2, 0xd1, 0x4f, 0x00, 0x00, 0x00,
]);

/// Utxos on the main network that were valid under old consensus rules
/// but are no longer valid.  They are part of the historical main chain
/// and so must be allowed, or an initial sync would reject the blocks
/// that contain them (dcrd `sbssViolations`).  Hashes are in internal
/// byte order, as `BLOCK_413762_HASH` and friends above are.
const SBSS_VIOLATIONS: &[(i64, Hash)] = &[
    (
        1106817,
        Hash([
            0x3b, 0x61, 0x39, 0xb9, 0xe3, 0xe5, 0x2d, 0x88, 0x09, 0xdb, 0x3a, 0x2a, 0x88, 0x39,
            0x66, 0x78, 0x5e, 0x5b, 0xfd, 0x31, 0x43, 0xd5, 0xe0, 0x6e, 0xaa, 0xc8, 0x12, 0x5f,
            0xdc, 0xec, 0x75, 0x08,
        ]),
    ),
    (
        1106831,
        Hash([
            0x27, 0xee, 0x80, 0x7c, 0xc3, 0xb0, 0xae, 0xfe, 0xcd, 0xba, 0x38, 0x7b, 0xa6, 0x0c,
            0x44, 0xa3, 0x3e, 0xd4, 0x53, 0x08, 0x90, 0xd2, 0x0f, 0x48, 0x33, 0xcd, 0x37, 0x89,
            0x35, 0x71, 0x4e, 0x71,
        ]),
    ),
    (
        1106837,
        Hash([
            0x18, 0xcd, 0xda, 0x2c, 0x3c, 0xa3, 0x38, 0x9f, 0xd6, 0x88, 0x3f, 0x26, 0x3c, 0x64,
            0xa7, 0xcd, 0x37, 0xbd, 0x40, 0x7f, 0xf2, 0x68, 0x3e, 0xc1, 0xe3, 0x34, 0xa3, 0xef,
            0xa4, 0x09, 0xba, 0xae,
        ]),
    ),
    (
        1106854,
        Hash([
            0x39, 0xa4, 0xc7, 0x70, 0x14, 0x15, 0xc8, 0x28, 0xcf, 0xb3, 0xdb, 0xd2, 0xa9, 0xc2,
            0x55, 0xd7, 0xa6, 0xac, 0x19, 0x93, 0x47, 0x2e, 0xaa, 0x84, 0x70, 0xdd, 0xd6, 0xd9,
            0x66, 0x82, 0x22, 0x17,
        ]),
    ),
    (
        1106860,
        Hash([
            0x6d, 0x4e, 0xfc, 0x70, 0x92, 0x9b, 0x1f, 0x06, 0x58, 0xfd, 0x7d, 0x45, 0x66, 0x57,
            0x03, 0x5e, 0xc2, 0x52, 0xf4, 0xa1, 0xdc, 0x74, 0x94, 0x96, 0x03, 0x9f, 0x60, 0x1b,
            0xed, 0xd3, 0xd6, 0x20,
        ]),
    ),
    (
        1107195,
        Hash([
            0xd3, 0xb2, 0x0a, 0xac, 0x85, 0xab, 0xd3, 0x4d, 0xa6, 0xde, 0xe8, 0x6b, 0x82, 0xf1,
            0x72, 0x97, 0x8d, 0xcf, 0xb3, 0x6f, 0x90, 0xb1, 0x95, 0xb7, 0x1c, 0x63, 0x0c, 0xfe,
            0x98, 0x18, 0x2e, 0x5d,
        ]),
    ),
];

/// The same exception for the version 3 test network (dcrd
/// `sbssViolationsTestnet3`).
const SBSS_VIOLATIONS_TESTNET3: &[(i64, Hash)] = &[(
    1980161,
    Hash([
        0x58, 0xbb, 0xdc, 0xb3, 0x76, 0xa6, 0xb7, 0xc6, 0x5f, 0xb7, 0xad, 0x63, 0xd8, 0xb7, 0xbe,
        0x4c, 0x44, 0x9e, 0x0a, 0xe1, 0xdb, 0xc1, 0xb5, 0xbb, 0xc5, 0x7b, 0x77, 0x1a, 0xed, 0x6e,
        0x1b, 0x45,
    ]),
)];

/// One network's same-block-stake-spend exceptions, as height and the
/// hash of the transaction whose output the stake transaction spends.
pub type SbssExceptions = &'static [(i64, Hash)];

/// The same-block-stake-spend exceptions in dump order, exposed so a test
/// can pin the exact bytes against dcrd's literals the way
/// [`dcp0005_constants`] does for DCP0005.
///
/// These are the one part of the check that no other test can reach.  The
/// rejection arm is pinned by dcrd's own full block battery, but nothing
/// in that battery spends a grandfathered utxo, so a transcription error
/// here — a reversed hash, a mistyped height — would pass every test in
/// the repository and surface only as an initial mainnet sync halting at
/// height 1106817.  Hence pinning the bytes directly.
pub fn sbss_violation_constants() -> (SbssExceptions, SbssExceptions) {
    (SBSS_VIOLATIONS, SBSS_VIOLATIONS_TESTNET3)
}

/// Whether the given network, height and utxo hash name one of the
/// grandfathered same-block stake spends, exposed for the same reason as
/// [`sbss_violation_constants`].
pub fn is_sbss_violation_for(params: &Params, height: i64, utxo_hash: &Hash) -> bool {
    is_sbss_violation(params, height, utxo_hash)
}

/// The hash of the regular transaction at the given height whose output
/// 0 a stake transaction of the same block was allowed to spend under
/// old consensus rules, or `None` when the height has none (dcrd
/// `sbssViolationHash`, `validate.go:3365-3376`).  A lookup by height:
/// a block at any other height costs the callers that run once per
/// block this one lookup and nothing more.
pub(crate) fn sbss_violation_hash(params: &Params, height: i64) -> Option<&'static Hash> {
    sbss_violation_hash_for_table(SbssNet::of(params.net), height)
}

/// [`sbss_violation_hash`] keyed directly on [`SbssNet`] so
/// [`check_block_data_sanity_by`] can run from [`DataSanityParams`].
fn sbss_violation_hash_for_table(sbss_net: SbssNet, height: i64) -> Option<&'static Hash> {
    let table = match sbss_net {
        SbssNet::MainNet => SBSS_VIOLATIONS,
        SbssNet::TestNet3 => SBSS_VIOLATIONS_TESTNET3,
        SbssNet::None => return None,
    };
    table
        .iter()
        .find(|(violation_height, _)| *violation_height == height)
        .map(|(_, hash)| hash)
}

/// Whether the utxo at the given height is one that was valid under old
/// consensus rules but is no longer valid, and so would be incorrectly
/// rejected during an initial sync (dcrd `isSBSSViolation`,
/// `validate.go:3378-3384`).
fn is_sbss_violation(params: &Params, height: i64, utxo_hash: &Hash) -> bool {
    sbss_violation_hash(params, height).is_some_and(|hash| hash == utxo_hash)
}

/// The DCP0005 hash constants in dump order, exposed so the parity
/// vectors can pin the exact bytes against dcrd's literals.
pub fn dcp0005_constants() -> [(&'static str, Hash); 6] {
    [
        ("block413762", BLOCK_413762_HASH),
        ("block414036", BLOCK_414036_HASH),
        ("block424011", BLOCK_424011_HASH),
        ("block428809", BLOCK_428809_HASH),
        ("block430191", BLOCK_430191_HASH),
        ("block962928", BLOCK_962928_HASH),
    ]
}

/// Whether the given block is exempt from the "old block version by
/// majority" rejection due to violating DCP0005 before it activated
/// (dcrd `isDCP0005Violation`).
pub fn is_dcp0005_violation(
    net: dcroxide_wire::CurrencyNet,
    header: &dcroxide_wire::BlockHeader,
    block_hash: &Hash,
) -> bool {
    match net {
        dcroxide_wire::CurrencyNet::MAIN_NET => {
            // All blocks that violated DCP0005 on mainnet are version 6
            // and the height of the last block that violated it is
            // 430191.
            if header.version != 6 || header.height > 430191 {
                return false;
            }

            // Whether the block is any of the five mainnet blocks that
            // are known to violate DCP0005.
            header.height == 413762 && *block_hash == BLOCK_413762_HASH
                || header.height == 414036 && *block_hash == BLOCK_414036_HASH
                || header.height == 424011 && *block_hash == BLOCK_424011_HASH
                || header.height == 428809 && *block_hash == BLOCK_428809_HASH
                || header.height == 430191 && *block_hash == BLOCK_430191_HASH
        }
        dcroxide_wire::CurrencyNet::TEST_NET3 => {
            // All blocks that violated DCP0005 on testnet are version 7
            // and the height of the last block that violated it is
            // 323282; the version check is not enforced until after
            // that point.
            header.version == 7 && header.height <= 323282
        }
        _ => false,
    }
}

/// Whether the block version specified by the provided header should
/// be rejected due to a majority of the network already being upgraded
/// to a newer version (dcrd `isOldBlockVersionByMajority`).
pub fn is_old_block_version_by_majority(
    view: &impl FullChainView,
    header: &dcroxide_wire::BlockHeader,
    block_hash: &Hash,
    prev_height: i64,
    params: &Params,
) -> bool {
    // The latest block version for all networks other than the main
    // network is one higher.
    let mut latest_block_version: i32 = 11;
    #[allow(clippy::arithmetic_side_effects, reason = "11 + 1")]
    if params.net != dcroxide_wire::CurrencyNet::MAIN_NET {
        latest_block_version += 1;
    }

    // Blocks with a version greater than or equal to the latest
    // enforced block version are most certainly not an old version.
    if header.version >= latest_block_version {
        return false;
    }

    // Skip the version check for blocks that are known to violate
    // DCP0005.
    if is_dcp0005_violation(params.net, header, block_hash) {
        return false;
    }

    // The block version is considered old once the majority of the
    // network has upgraded to a more recent version.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "header.version < latest_block_version <= 12 after the early return above"
    )]
    let next_version = header.version + 1;
    crate::stakever::is_majority_version(
        &crate::sequencelock::AsVersionView(view),
        next_version,
        Some(prev_height),
        params.block_reject_num_required,
        params,
    )
}

/// The minimum block version from which the BLAKE3 proof of work
/// agenda (DCP0011) could possibly be active.
fn min_blake3_block_version(params: &Params) -> u32 {
    if params.net == dcroxide_wire::CurrencyNet::MAIN_NET {
        10
    } else {
        11
    }
}

/// Ensure the difficulty specified in the block header matches the
/// calculated difficulty based on the difficulty retarget rules, from
/// the positional point of view (dcrd `checkDifficultyPositional`).
///
/// Whether the BLAKE3 proof of work agenda is active cannot be
/// determined in the general case here, so valid difficulty bits are
/// allowed under both algorithms (rejecting blocks that satisfy
/// neither) and the contextual checks that happen later pin the
/// correct algorithm.  The exception, as in dcrd, is a confirmed
/// anchor the contextual checks have cached (see
/// [`crate::difficulty::ChainView::blake3_anchor_cached`]): once it is
/// an ancestor of the previous node, the header must carry exactly the
/// ASERT difficulty from it.  That makes a synced node stricter than a
/// cold one, so it is a rule and not an optimization.
pub fn check_difficulty_positional(
    view: &impl FullChainView,
    header: &dcroxide_wire::BlockHeader,
    prev_node: &crate::difficulty::DiffNode,
    params: &Params,
) -> Result<(), RuleError> {
    // Ensure the difficulty matches the calculated difficulty using
    // the algorithm defined in DCP0011 when the BLAKE3 proof of work
    // agenda is always active.
    if crate::agendas::is_blake3_pow_agenda_forced_active(params) {
        let blake3_diff = crate::agendas::calc_next_blake3_diff(view, prev_node, params);
        if header.bits != blake3_diff {
            return Err(rule_error(
                RuleErrorKind::UnexpectedDifficulty,
                format!(
                    "block difficulty of {} is not the expected value of {blake3_diff} \
                     (difficulty algorithm: ASERT)",
                    header.bits
                ),
            ));
        }
        return Ok(());
    }

    // A cached anchor point for the difficulty algorithm defined in
    // DCP0011 is set when the contextual checks have determined that
    // the agenda is actually active.  Contextual checks for previous
    // blocks may or may not have been done yet, so it can't be relied
    // on entirely, but once the chain is synced and the agenda is
    // active the anchor is set and the header must match it.
    if let Some(anchor_height) = view.blake3_anchor_cached(prev_node.height) {
        let anchor =
            crate::difficulty::ChainView::node(view, anchor_height).expect("cached anchor node");
        let blake3_diff =
            crate::difficulty::calc_next_blake3_diff_from_anchor(prev_node, &anchor, params);
        if header.bits != blake3_diff {
            return Err(rule_error(
                RuleErrorKind::UnexpectedDifficulty,
                format!(
                    "block difficulty of {} is not the expected value of {blake3_diff} \
                     (difficulty algorithm: ASERT)",
                    header.bits
                ),
            ));
        }
        return Ok(());
    }

    // Only the original difficulty algorithm needs to be checked when
    // it is impossible for the BLAKE3 proof of work agenda to be
    // active or the block is not solved for BLAKE3.  Since the always
    // active case is handled above, the only remaining way for the
    // agenda to be active is a vote, which requires the stake
    // validation height, one interval of voting, and one interval of
    // being locked in.  Like dcrd's closure, the BLAKE3 hash is only
    // computed when the agenda might be active.
    let is_solved_blake3 = || {
        let pow_hash = header.pow_hash_v2();
        dcroxide_standalone::check_proof_of_work_hash(&pow_hash, header.bits).is_ok()
    };
    let rcai = i64::from(params.rule_change_activation_interval);
    let svh = params.stake_validation_height;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "network parameters: rcai <= u32::MAX so rcai * 2 < 2^33, plus a small stake \
                  validation height"
    )]
    let first_possible_activation_height = svh + rcai * 2;
    let min_blake3_version = min_blake3_block_version(params);
    // Note dcrd converts the signed header version, so negative
    // versions wrap to large values here.
    let is_blake3_possibly_active = header.version as u32 >= min_blake3_version
        && i64::from(header.height) >= first_possible_activation_height;
    if !is_blake3_possibly_active || !is_solved_blake3() {
        let blake256_diff = crate::difficulty::calc_next_blake256_diff(
            view,
            prev_node,
            i64::from(header.timestamp),
            params,
        );
        if header.bits != blake256_diff {
            return Err(rule_error(
                RuleErrorKind::UnexpectedDifficulty,
                format!(
                    "block difficulty of {} is not the expected value of {blake256_diff} \
                     (difficulty algorithm: EMA)",
                    header.bits
                ),
            ));
        }
        return Ok(());
    }

    // The agenda might possibly be active and the block is solved with
    // BLAKE3.  A candidate anchor that produced a matching difficulty
    // for an earlier header is cached and tried first, since it is very
    // likely the correct one for descendant headers too.
    if let Some(cached_height) = view.blake3_candidate_anchor_cached(prev_node.height) {
        let cached =
            crate::difficulty::ChainView::node(view, cached_height).expect("cached anchor node");
        let blake3_diff =
            crate::difficulty::calc_next_blake3_diff_from_anchor(prev_node, &cached, params);
        if header.bits == blake3_diff {
            return Ok(());
        }
    }

    // Iterate backwards one rule change activation interval at a time
    // through all possible candidate anchors (the final blocks of
    // previous intervals with a sufficient block version) until one of
    // them results in a matching required difficulty.
    let mut candidate_height =
        crate::stakever::calc_want_height(svh, rcai, i64::from(header.height));
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "candidate_height >= 0 by the loop condition and rcai <= u32::MAX; \
                  first_possible_activation_height is a small sum of network parameters"
    )]
    while candidate_height >= 0 && candidate_height <= prev_node.height {
        let (Some(candidate), Some(candidate_version)) = (
            crate::difficulty::ChainView::node(view, candidate_height),
            crate::stakever::VersionChainView::node(view, candidate_height),
        ) else {
            break;
        };
        if (candidate_version.block_version as u32) < min_blake3_version
            || candidate.height < first_possible_activation_height - 1
        {
            break;
        }
        let blake3_diff =
            crate::difficulty::calc_next_blake3_diff_from_anchor(prev_node, &candidate, params);
        if header.bits == blake3_diff {
            view.cache_blake3_candidate_anchor(candidate.height);
            return Ok(());
        }
        candidate_height -= rcai;
    }

    // None of the possible difficulties for BLAKE3 matched, so the
    // agenda is very likely not actually active and the only remaining
    // valid option is the original difficulty algorithm.
    let blake256_diff = crate::difficulty::calc_next_blake256_diff(
        view,
        prev_node,
        i64::from(header.timestamp),
        params,
    );
    if header.bits != blake256_diff {
        return Err(rule_error(
            RuleErrorKind::UnexpectedDifficulty,
            format!(
                "block difficulty of {} is not the expected value of {blake256_diff} \
                 (difficulty algorithm: EMA)",
                header.bits
            ),
        ));
    }

    Ok(())
}

/// The caller-computed facts needed for the old fork rejection
/// checkpoint check inside the positional header validation: dcrd
/// reads them from its block index, which the chain processing layer
/// supplies here.  `None` mirrors a nil checkpoint (the check is
/// skipped).
pub struct ForkRejection {
    /// The height of the fork rejection checkpoint node.
    pub checkpoint_height: i64,
    /// Whether the previous node is an ancestor of the checkpoint.
    pub prev_is_checkpoint_ancestor: bool,
    /// Whether the header's block hash is already in the block index.
    pub block_in_index: bool,
}

/// Perform the validation checks on the block header which depend on
/// its position within the block chain and having the headers of all
/// ancestors available (dcrd `checkBlockHeaderPositional`).  A `None`
/// previous height means the genesis block, which is valid by
/// definition.  `fast_add` corresponds to dcrd's `BFFastAdd` flag.
pub fn check_block_header_positional(
    view: &impl FullChainView,
    header: &dcroxide_wire::BlockHeader,
    prev_height: Option<i64>,
    fast_add: bool,
    fork_rejection: Option<&ForkRejection>,
    params: &Params,
) -> Result<(), RuleError> {
    check_block_header_positional_hashed(
        view,
        header,
        None,
        prev_height,
        fast_add,
        fork_rejection,
        params,
    )
}

/// [`check_block_header_positional`] for a header whose block hash the
/// caller has already computed: the same checks in the same order with
/// the same results, the checkpoint and old block version checks
/// reading that hash where dcrd hashes the header again
/// (`validate.go:1303`).  The hash must be the header's own: under
/// debug assertions the header is hashed again and compared, as in
/// [`check_block_header_sanity_with_hash`], and a release build takes
/// the hash as it is handed.
pub(crate) fn check_block_header_positional_with_hash(
    view: &impl FullChainView,
    header: &dcroxide_wire::BlockHeader,
    block_hash: &Hash,
    prev_height: Option<i64>,
    fast_add: bool,
    fork_rejection: Option<&ForkRejection>,
    params: &Params,
) -> Result<(), RuleError> {
    debug_assert_eq!(
        *block_hash,
        dcroxide_chainhash::hash_h(&header.serialize()),
        "the hash handed to the positional header checks is not the header's"
    );
    check_block_header_positional_hashed(
        view,
        header,
        Some(block_hash),
        prev_height,
        fast_add,
        fork_rejection,
        params,
    )
}

/// The body of [`check_block_header_positional`] and
/// [`check_block_header_positional_with_hash`].
fn check_block_header_positional_hashed(
    view: &impl FullChainView,
    header: &dcroxide_wire::BlockHeader,
    block_hash: Option<&Hash>,
    prev_height: Option<i64>,
    fast_add: bool,
    fork_rejection: Option<&ForkRejection>,
    params: &Params,
) -> Result<(), RuleError> {
    // The genesis block is valid by definition.
    let Some(prev_height) = prev_height else {
        return Ok(());
    };
    let prev_node = crate::difficulty::ChainView::node(view, prev_height).expect("prev node");

    if !fast_add {
        // Ensure the timestamp for the block header is after the
        // median time of the last several blocks.
        let median_time = crate::stakever::calc_past_median_time(
            &crate::sequencelock::AsVersionView(view),
            prev_height,
        );
        if i64::from(header.timestamp) <= median_time {
            return Err(rule_error(
                RuleErrorKind::TimeTooOld,
                format!(
                    "block timestamp of {} is not after expected {}",
                    go_time_utc_string(i64::from(header.timestamp)),
                    go_time_utc_string(median_time)
                ),
            ));
        }

        // A block on the test network must have a timestamp that is at
        // least one minute after the previous one once the maximum
        // allowed difficulty has been reached.  This rule is only
        // active on the version 3 test network once the max diff
        // activation height has been reached (dcrd only computes the
        // minimum target there as well).
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "prev_node.height is a u32 header height widened to i64, so + 1 fits"
        )]
        let block_height = prev_node.height + 1;
        if crate::difficulty::is_testnet3(params) {
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "a BigInt right shift by the constant 6 cannot overflow"
            )]
            let min_testnet_target = BigInt::from_bytes_be(
                dcroxide_standalone::Sign::Plus,
                &params.pow_limit.to_be_bytes(),
            ) >> 6u32;
            let min_testnet_diff_bits = dcroxide_standalone::big_to_compact(&min_testnet_target);
            if header.bits <= min_testnet_diff_bits
                && block_height >= crate::difficulty::TESTNET3_MAX_DIFF_ACTIVATION_HEIGHT
            {
                #[allow(
                    clippy::arithmetic_side_effects,
                    reason = "prev_node.timestamp is a u32 header timestamp widened to i64"
                )]
                let min_time = prev_node.timestamp + 60;
                if i64::from(header.timestamp) < min_time {
                    return Err(rule_error(
                        RuleErrorKind::TimeTooOld,
                        format!(
                            "testnet block timestamp of {} is before required {}",
                            go_time_utc_string(i64::from(header.timestamp)),
                            go_time_utc_string(min_time)
                        ),
                    ));
                }
            }
        }

        // Ensure the difficulty specified in the block header matches
        // the calculated difficulty based on the retarget rules.
        check_difficulty_positional(view, header, &prev_node, params)?;
    }

    // The height of this block is one more than the referenced
    // previous block, and the header must commit to it.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "prev_node.height is a u32 header height widened to i64, so + 1 cannot overflow"
    )]
    let block_height = prev_node.height + 1;
    if i64::from(header.height) != block_height {
        return Err(rule_error(
            RuleErrorKind::BadBlockHeight,
            format!(
                "block header commitment to height {} does not match chain height \
                 {block_height}",
                header.height
            ),
        ));
    }

    // Prevent blocks that fork the main chain prior to the old fork
    // rejection checkpoint.  dcrd reads the checkpoint node and block
    // index directly; the caller supplies the same facts here.
    if let Some(fr) = fork_rejection
        && block_height < fr.checkpoint_height
        && (!fr.prev_is_checkpoint_ancestor || !fr.block_in_index)
    {
        return Err(rule_error(
            RuleErrorKind::ForkTooOld,
            format!(
                "block at height {block_height} forks the main chain before the \
                     fork rejection checkpoint at height {}",
                fr.checkpoint_height
            ),
        ));
    }

    // Reject version 3 test network chains that are not specifically
    // the chain used to activate maximum difficulty semantics.
    let block_hash = match block_hash {
        Some(hash) => *hash,
        None => header.block_hash(),
    };
    if crate::difficulty::is_testnet3(params)
        && block_height == crate::difficulty::TESTNET3_MAX_DIFF_ACTIVATION_HEIGHT
        && block_hash != BLOCK_962928_HASH
    {
        return Err(rule_error(
            RuleErrorKind::BadMaxDiffCheckpoint,
            format!("block at height {block_height} does not match checkpoint hash"),
        ));
    }

    if !fast_add {
        // Reject old version blocks once a majority of the network has
        // upgraded.
        if is_old_block_version_by_majority(view, header, &block_hash, prev_height, params) {
            return Err(rule_error(
                RuleErrorKind::BlockVersionTooOld,
                format!(
                    "new blocks with version {} are no longer valid",
                    header.version
                ),
            ));
        }
    }

    Ok(())
}

/// Perform the validation checks on the block data (not including the
/// header) which depend on its position within the block chain (dcrd
/// `checkBlockDataPositional`).
pub fn check_block_data_positional(
    block: &MsgBlock,
    prev_height: Option<i64>,
    fast_add: bool,
) -> Result<(), RuleError> {
    // The genesis block is valid by definition.
    let Some(prev_height) = prev_height else {
        return Ok(());
    };

    if !fast_add {
        // Ensure all transactions in the block are not expired.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "prev_height is a u32 header height widened to i64, so + 1 cannot overflow"
        )]
        let block_height = prev_height + 1;
        for tx in &block.transactions {
            if is_expired_tx(tx, block_height) {
                return Err(rule_error(
                    RuleErrorKind::ExpiredTx,
                    format!(
                        "block contains expired regular transaction {} (expiration \
                         height {})",
                        tx.tx_hash(),
                        tx.expiry
                    ),
                ));
            }
        }
        for stx in &block.stransactions {
            if is_expired_tx(stx, block_height) {
                return Err(rule_error(
                    RuleErrorKind::ExpiredTx,
                    format!(
                        "block contains expired stake transaction {} (expiration \
                         height {})",
                        stx.tx_hash(),
                        stx.expiry
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// Perform the validation checks on the block (both its header and
/// data) which depend on its position within the block chain and
/// having the headers of all ancestors available (dcrd
/// `checkBlockPositional`).
pub fn check_block_positional(
    view: &impl FullChainView,
    block: &MsgBlock,
    prev_height: Option<i64>,
    fast_add: bool,
    fork_rejection: Option<&ForkRejection>,
    params: &Params,
) -> Result<(), RuleError> {
    // The genesis block is valid by definition.
    if prev_height.is_none() {
        return Ok(());
    }

    check_block_header_positional(
        view,
        &block.header,
        prev_height,
        fast_add,
        fork_rejection,
        params,
    )?;
    check_block_data_positional(block, prev_height, fast_add)
}

/// The maximum number of bytes allowed in the pushed data output of
/// the coinbase output that is used to ensure the coinbase has a
/// unique hash (dcrd `maxUniqueCoinbaseNullDataSize`).
pub const MAX_UNIQUE_COINBASE_NULL_DATA_SIZE: usize = 256;

/// Ensure the proof of work hash is less than the target difficulty
/// indicated by the header difficulty bits, choosing the hash
/// algorithm by the state of the DCP0011 BLAKE3 agenda (dcrd
/// `checkProofOfWorkContext`).  The target range is already handled by
/// the sanity checks.  `no_pow_check` corresponds to dcrd's
/// `BFNoPoWCheck` flag.
pub fn check_proof_of_work_context(
    view: &impl FullChainView,
    header: &dcroxide_wire::BlockHeader,
    prev_height: i64,
    no_pow_check: bool,
    params: &Params,
) -> Result<(), RuleError> {
    check_proof_of_work_context_with_hash(view, header, None, prev_height, no_pow_check, params)
}

/// Panic, under debug assertions, unless `block_hash` is the hash of the
/// header.  Every check that is handed a header's hash beside the
/// header calls this first.  The comparison hashes the serialized header
/// directly and not through `BlockHeader::block_hash`, so that it is
/// not among the calls the tests count: it is no hash a caller asked
/// for.
#[track_caller]
pub(crate) fn debug_assert_block_hash(header: &dcroxide_wire::BlockHeader, block_hash: &Hash) {
    debug_assert_eq!(
        *block_hash,
        dcroxide_chainhash::hash_h(&header.serialize()),
        "the hash handed in with a block header is not that header's"
    );
}

/// [`check_proof_of_work_context`] given the header's block hash when
/// the caller holds it, which must be the hash of this very header.
/// The version 1 proof of work hash is the block hash
/// (`dcroxide_wire::BlockHeader::pow_hash_v1`; dcrd `PowHashV1`,
/// `wire/blockheader.go:109-111`, returns `BlockHash`), so a hash in
/// hand is compared with the target as it is and the header is not
/// hashed again.  The version 2 hash is another function of the header
/// and is always computed here.
pub(crate) fn check_proof_of_work_context_with_hash(
    view: &impl FullChainView,
    header: &dcroxide_wire::BlockHeader,
    block_hash: Option<&Hash>,
    prev_height: i64,
    no_pow_check: bool,
    params: &Params,
) -> Result<(), RuleError> {
    if let Some(block_hash) = block_hash {
        debug_assert_block_hash(header, block_hash);
    }

    // Nothing to do when the flag to avoid proof of work checks is
    // set.
    if no_pow_check {
        return Ok(());
    }

    // Choose the proof of work mining algorithm based on the result of
    // the vote for the blake3 proof of work agenda.
    let is_blake3_active =
        crate::agendas::is_blake3_pow_agenda_active(view, Some(prev_height), params)?;
    let pow_hash = if is_blake3_active {
        header.pow_hash_v2()
    } else {
        match block_hash {
            Some(block_hash) => *block_hash,
            None => header.pow_hash_v1(),
        }
    };
    dcroxide_standalone::check_proof_of_work_hash(&pow_hash, header.bits)
        .map_err(standalone_to_chain_rule_error)
}

/// Perform the validation checks on the block header which depend on
/// having the full block data for all of its ancestors available,
/// which includes checks that depend on tallying votes (dcrd
/// `checkBlockHeaderContext`).  A `None` previous height means the
/// genesis block, which is valid by definition.
///
/// The header's pool size and ticket lottery final state commitments
/// are checked against the parent's stake node state, which the
/// caller supplies (dcrd fetches it via `fetchStakeNode`).
#[allow(clippy::too_many_arguments)]
pub fn check_block_header_context(
    view: &impl FullChainView,
    header: &dcroxide_wire::BlockHeader,
    prev_height: Option<i64>,
    fast_add: bool,
    no_pow_check: bool,
    parent_pool_size: u32,
    parent_final_state: [u8; 6],
    params: &Params,
) -> Result<(), RuleError> {
    check_block_header_context_with_hash(
        view,
        header,
        None,
        prev_height,
        fast_add,
        no_pow_check,
        parent_pool_size,
        parent_final_state,
        params,
    )
}

/// [`check_block_header_context`] given the header's block hash when
/// the caller holds it, which must be the hash of this very header
/// ([`check_proof_of_work_context_with_hash`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_block_header_context_with_hash(
    view: &impl FullChainView,
    header: &dcroxide_wire::BlockHeader,
    block_hash: Option<&Hash>,
    prev_height: Option<i64>,
    fast_add: bool,
    no_pow_check: bool,
    parent_pool_size: u32,
    parent_final_state: [u8; 6],
    params: &Params,
) -> Result<(), RuleError> {
    // The genesis block is valid by definition.
    let Some(prev_height) = prev_height else {
        return Ok(());
    };

    // Ensure the proof of work hash is less than the target value
    // described by the bits using the correct hash algorithm; the bits
    // have already been validated to be in range by the sanity checks.
    check_proof_of_work_context_with_hash(
        view,
        header,
        block_hash,
        prev_height,
        no_pow_check,
        params,
    )?;

    if !fast_add {
        let prev_node = crate::difficulty::ChainView::node(view, prev_height).expect("prev node");

        // Ensure the difficulty specified in the block header matches
        // the calculated difficulty based on the previous block and
        // difficulty retarget rules.
        let exp_diff = crate::agendas::calc_next_required_difficulty(
            view,
            &prev_node,
            i64::from(header.timestamp),
            params,
        )?;
        if header.bits != exp_diff {
            return Err(rule_error(
                RuleErrorKind::UnexpectedDifficulty,
                format!(
                    "block difficulty of {} is not the expected value of {exp_diff}",
                    header.bits
                ),
            ));
        }

        // Ensure the stake difficulty specified in the block header
        // matches the calculated difficulty based on the previous
        // block and difficulty retarget rules.
        let exp_sdiff =
            crate::agendas::calc_next_required_stake_difficulty(view, Some(&prev_node), params)?;
        if header.sbits != exp_sdiff {
            return Err(rule_error(
                RuleErrorKind::UnexpectedDifficulty,
                format!(
                    "block stake difficulty of {} is not the expected value of {exp_sdiff}",
                    header.sbits
                ),
            ));
        }

        // Enforce the stake version in the header once a majority of
        // the network has upgraded to version 3 blocks.
        if header.version >= 3
            && crate::stakever::is_majority_version(
                view,
                3,
                Some(prev_height),
                params.block_enforce_num_required,
                params,
            )
        {
            // The view is passed directly — not through the adapter —
            // so the stake version caches engage on this per-block
            // path (dcrd's primary calcStakeVersionCache consumer).
            let expected_stake_ver = crate::stakever::calc_stake_version(view, prev_height, params);
            if header.stake_version != expected_stake_ver {
                return Err(rule_error(
                    RuleErrorKind::BadStakeVersion,
                    format!(
                        "block stake version of {} is not the expected version of \
                         {expected_stake_ver}",
                        header.stake_version
                    ),
                ));
            }
        }

        // Ensure the header commits to the correct pool size based on
        // its position within the chain.
        if header.pool_size != parent_pool_size {
            return Err(rule_error(
                RuleErrorKind::PoolSize,
                format!(
                    "block header commitment to pool size {} does not match expected \
                     size {parent_pool_size}",
                    header.pool_size
                ),
            ));
        }

        // Ensure the header commits to the correct final state of the
        // ticket lottery.
        if header.final_state != parent_final_state {
            return Err(rule_error(
                RuleErrorKind::InvalidFinalState,
                format!(
                    "block header commitment to final state of the ticket lottery \
                     {} does not match expected value {}",
                    hex_string(&header.final_state),
                    hex_string(&parent_final_state)
                ),
            ));
        }
    }

    Ok(())
}

/// Perform validation of all votes and revocations in the block
/// against the lottery results (dcrd `checkTicketRedeemers`): votes
/// MUST spend winning tickets, revocations MUST spend missed or
/// expired tickets, and under the automatic revocations agenda every
/// newly missed or expired ticket MUST be revoked in the block.
/// `exists_missed_ticket` stands in for the stake node query.
pub fn check_ticket_redeemers(
    vote_ticket_hashes: &[Hash],
    revocation_ticket_hashes: &[Hash],
    winners: &[Hash],
    expiring_next_block: &[Hash],
    exists_missed_ticket: impl Fn(&Hash) -> bool,
    is_auto_revocations_enabled: bool,
) -> Result<(), RuleError> {
    // Zero-allocation stack fast path covering 100% of mainnet/testnet blocks
    // (winners.len() == 5 <= 16 and expiring_next_block.len() <= 32).
    if winners.len() <= 16 && expiring_next_block.len() <= 32 {
        let mut voted_mask: u16 = 0;
        for vote_ticket_hash in vote_ticket_hashes {
            let mut found = false;
            for (idx, w) in winners.iter().enumerate() {
                if w == vote_ticket_hash {
                    voted_mask |= 1u16 << idx;
                    found = true;
                }
            }
            if !found {
                return Err(rule_error(
                    RuleErrorKind::TicketUnavailable,
                    format!(
                        "block contains vote for ineligible ticket {vote_ticket_hash} \
                         (eligible tickets: {})",
                        go_hash_slice_string(winners)
                    ),
                ));
            }
        }

        let mut revoked_missed_mask: u16 = 0;
        let mut revoked_expiring_mask: u32 = 0;
        for revocation_ticket_hash in revocation_ticket_hashes {
            let mut missed_in_block = false;
            for (idx, w) in winners.iter().enumerate() {
                if (voted_mask & (1u16 << idx)) == 0 && w == revocation_ticket_hash {
                    missed_in_block = true;
                    revoked_missed_mask |= 1u16 << idx;
                }
            }
            let mut expiring_in_block = false;
            for (idx, e) in expiring_next_block.iter().enumerate() {
                if e == revocation_ticket_hash {
                    expiring_in_block = true;
                    revoked_expiring_mask |= 1u32 << idx;
                }
            }
            let eligible = (is_auto_revocations_enabled && (missed_in_block || expiring_in_block))
                || exists_missed_ticket(revocation_ticket_hash);
            if !eligible {
                return Err(rule_error(
                    RuleErrorKind::InvalidSSRtx,
                    format!(
                        "block contains revocation of ineligible ticket \
                         {revocation_ticket_hash}"
                    ),
                ));
            }
        }

        if is_auto_revocations_enabled {
            for (idx, w) in winners.iter().enumerate() {
                if (voted_mask & (1u16 << idx)) == 0 && (revoked_missed_mask & (1u16 << idx)) == 0 {
                    return Err(rule_error(
                        RuleErrorKind::NoMissedTicketRevocation,
                        format!(
                            "block does not contain a revocation for ticket that is \
                             becoming missed as of this block: {w}"
                        ),
                    ));
                }
            }
            for (idx, e) in expiring_next_block.iter().enumerate() {
                if (revoked_expiring_mask & (1u32 << idx)) == 0 {
                    return Err(rule_error(
                        RuleErrorKind::NoExpiredTicketRevocation,
                        format!(
                            "block does not contain a revocation for ticket that is \
                             becoming expired as of this block: {e}"
                        ),
                    ));
                }
            }
        }
        return Ok(());
    }

    // Fallback for synthetic inputs with >16 winners or >32 expiring tickets.
    let mut winning_hashes: alloc::collections::BTreeMap<[u8; 32], bool> =
        alloc::collections::BTreeMap::new();
    for ticket_hash in winners {
        winning_hashes.insert(ticket_hash.0, false);
    }
    for vote_ticket_hash in vote_ticket_hashes {
        match winning_hashes.get_mut(&vote_ticket_hash.0) {
            None => {
                return Err(rule_error(
                    RuleErrorKind::TicketUnavailable,
                    format!(
                        "block contains vote for ineligible ticket {vote_ticket_hash} \
                         (eligible tickets: {})",
                        go_hash_slice_string(winners)
                    ),
                ));
            }
            Some(has_vote) => *has_vote = true,
        }
    }

    // The winning tickets without votes become missed as of this
    // block.
    let missed_ticket_hashes: alloc::collections::BTreeSet<[u8; 32]> = winning_hashes
        .iter()
        .filter(|&(_, &has_vote)| !has_vote)
        .map(|(hash, _)| *hash)
        .collect();
    let expiring_ticket_hashes: alloc::collections::BTreeSet<[u8; 32]> =
        expiring_next_block.iter().map(|h| h.0).collect();

    // Each revocation must spend a ticket that is missed or, under the
    // automatic revocations agenda, becoming missed or expired as of
    // this block.
    let mut revoked_ticket_hashes: alloc::collections::BTreeSet<[u8; 32]> =
        alloc::collections::BTreeSet::new();
    for revocation_ticket_hash in revocation_ticket_hashes {
        let missed_in_block = missed_ticket_hashes.contains(&revocation_ticket_hash.0);
        let expiring_in_block = expiring_ticket_hashes.contains(&revocation_ticket_hash.0);
        let missed_or_expired_in_block = missed_in_block || expiring_in_block;
        let eligible = (is_auto_revocations_enabled && missed_or_expired_in_block)
            || exists_missed_ticket(revocation_ticket_hash);
        if !eligible {
            return Err(rule_error(
                RuleErrorKind::InvalidSSRtx,
                format!(
                    "block contains revocation of ineligible ticket \
                     {revocation_ticket_hash}"
                ),
            ));
        }
        revoked_ticket_hashes.insert(revocation_ticket_hash.0);
    }

    // Under the automatic revocations agenda the block must revoke
    // every ticket becoming missed or expired as of this block.
    if is_auto_revocations_enabled {
        for ticket_hash in &missed_ticket_hashes {
            if !revoked_ticket_hashes.contains(ticket_hash) {
                return Err(rule_error(
                    RuleErrorKind::NoMissedTicketRevocation,
                    format!(
                        "block does not contain a revocation for ticket that is \
                         becoming missed as of this block: {}",
                        Hash(*ticket_hash)
                    ),
                ));
            }
        }
        for ticket_hash in &expiring_ticket_hashes {
            if !revoked_ticket_hashes.contains(ticket_hash) {
                return Err(rule_error(
                    RuleErrorKind::NoExpiredTicketRevocation,
                    format!(
                        "block does not contain a revocation for ticket that is \
                         becoming expired as of this block: {}",
                        Hash(*ticket_hash)
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// Ensure that for all blocks height > 1 the coinbase contains the
/// height encoding to make coinbase hash collisions impossible (dcrd
/// `checkCoinbaseUniqueHeight`).
pub fn check_coinbase_unique_height(
    block_height: i64,
    block: &MsgBlock,
    treasury_enabled: bool,
) -> Result<(), RuleError> {
    // Block 0 and 1 are special and don't need the coinbase height
    // checks.
    if block_height < 2 {
        return Ok(());
    }

    // Prior to activation of the treasury agenda, output 0 is the
    // project subsidy and output 1 encodes the height.  Once the
    // agenda is active, the project subsidy is moved to the
    // treasurybase in the stake tree and thus output 0 then encodes
    // the height.
    let null_data_out_idx = if treasury_enabled { 0 } else { 1 };

    // There must be at least enough outputs to contain the one that
    // encodes the height.
    let coinbase_tx = &block.transactions[0];
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "null_data_out_idx is 0 or 1"
    )]
    if coinbase_tx.tx_out.len() < null_data_out_idx + 1 {
        return Err(rule_error(
            RuleErrorKind::FirstTxNotCoinbase,
            format!(
                "block {} is missing required coinbase outputs (num outputs: {}, min \
                 required: {})",
                block.block_hash(),
                coinbase_tx.tx_out.len(),
                null_data_out_idx + 1
            ),
        ));
    }

    // Only version 0 scripts are currently valid.
    const SCRIPT_VERSION: u16 = 0;
    let null_data_out = &coinbase_tx.tx_out[null_data_out_idx];
    if null_data_out.version != SCRIPT_VERSION {
        return Err(rule_error(
            RuleErrorKind::FirstTxNotCoinbase,
            format!(
                "block {} coinbase output {null_data_out_idx} script version {} is \
                 not the required version {SCRIPT_VERSION}",
                block.block_hash(),
                null_data_out.version
            ),
        ));
    }

    // The nulldata in the coinbase must be a single OP_RETURN followed
    // by a data push up to the maximum unique coinbase null data size,
    // and the first 4 bytes of that data must be the little-endian
    // encoded height of the block.  This intentionally avoids the
    // standardness script type determination functions because this
    // enforces consensus rules.
    let mut null_data: &[u8] = &[];
    let pk_script = &null_data_out.pk_script;
    if pk_script.len() > 1 && pk_script[0] == dcroxide_txscript::OP_RETURN {
        let mut tokenizer =
            dcroxide_txscript::ScriptTokenizer::new(SCRIPT_VERSION, &pk_script[1..]);
        if tokenizer.next()
            && tokenizer.done()
            && tokenizer.opcode() <= dcroxide_txscript::OP_PUSHDATA4
        {
            null_data = tokenizer.data();
        }
    }
    if null_data.len() > MAX_UNIQUE_COINBASE_NULL_DATA_SIZE {
        return Err(rule_error(
            RuleErrorKind::FirstTxNotCoinbase,
            format!(
                "block {} coinbase output {null_data_out_idx} pushes {} bytes which \
                 is more than allowed value of {MAX_UNIQUE_COINBASE_NULL_DATA_SIZE}",
                block.block_hash(),
                null_data.len()
            ),
        ));
    }
    if null_data.len() < 4 {
        return Err(rule_error(
            RuleErrorKind::FirstTxNotCoinbase,
            format!(
                "block {} coinbase output {null_data_out_idx} pushes {} bytes which \
                 is too short to encode height",
                block.block_hash(),
                null_data.len()
            ),
        ));
    }

    // Check the height and ensure it is correct.
    let cb_height = u32::from_le_bytes([null_data[0], null_data[1], null_data[2], null_data[3]]);
    if cb_height != block_height as u32 {
        return Err(rule_error(
            RuleErrorKind::CoinbaseHeight,
            format!(
                "block {} coinbase output {null_data_out_idx} encodes height \
                 {cb_height} instead of expected height {} (prev block: {}, header \
                 height {})",
                block.block_hash(),
                block_height as u32,
                block.header.prev_block,
                block.header.height
            ),
        ));
    }

    Ok(())
}

/// Ensure that for all blocks height > 1 the treasurybase contains the
/// height encoding to make treasurybase hash collisions impossible
/// (dcrd `checkTreasurybaseUniqueHeight`).  The caller must have
/// already verified the block has at least one stake transaction, as
/// in dcrd.
pub fn check_treasurybase_unique_height(
    block_height: i64,
    block: &MsgBlock,
) -> Result<(), RuleError> {
    // Block 0 and 1 are special and don't need the treasurybase height
    // checks.
    if block_height < 2 {
        return Ok(());
    }

    // dcrd returns an `AssertError` here rather than panicking, and the
    // block is peer input, so a caller that skipped the guard must get
    // an error back, not a process abort under `panic = "abort"`.  The
    // port has no separate assertion type: it carries
    // `ErrUtxoBackendCorruption`, which `is_rule_violation` keeps out of
    // the peer-blaming branch, with `AssertError`'s `assertion failed: `
    // text (error.go:17-25).
    if block.stransactions.is_empty() {
        return Err(rule_error(
            RuleErrorKind::UtxoBackendCorruption,
            format!(
                "assertion failed: checkTreasurybaseUniqueHeight must be called with a \
                 block that has already been verified to have at least one stake \
                 transaction (block {})",
                block.block_hash()
            ),
        ));
    }

    // Treasurybase output 0 is the subsidy and output 1 encodes the
    // height.
    const NULL_DATA_OUT_IDX: usize = 1;
    let trsybase_tx = &block.stransactions[0];
    if trsybase_tx.tx_out.len() < NULL_DATA_OUT_IDX + 1 {
        return Err(rule_error(
            RuleErrorKind::FirstTxNotTreasurybase,
            format!(
                "block {} is missing required OP_RETURN output (num outputs: {}, min \
                 required: {}) ",
                block.block_hash(),
                trsybase_tx.tx_out.len(),
                NULL_DATA_OUT_IDX + 1
            ),
        ));
    }

    // Only version 0 scripts are currently valid.
    const SCRIPT_VERSION: u16 = 0;
    let null_data_out = &trsybase_tx.tx_out[NULL_DATA_OUT_IDX];
    if null_data_out.version != SCRIPT_VERSION {
        return Err(rule_error(
            RuleErrorKind::FirstTxNotTreasurybase,
            format!(
                "block {} treasurybase output {NULL_DATA_OUT_IDX} script version {} \
                 is not the required version {SCRIPT_VERSION}",
                block.block_hash(),
                null_data_out.version
            ),
        ));
    }

    // The nulldata in the treasurybase must be a single OP_RETURN
    // followed by a data push of 12 bytes which encodes the height of
    // the block followed by random data.
    let mut null_data: &[u8] = &[];
    let pk_script = &null_data_out.pk_script;
    if pk_script.len() == 14
        && pk_script[0] == dcroxide_txscript::OP_RETURN
        && pk_script[1] == dcroxide_txscript::OP_DATA_12
    {
        // The encoded height.
        null_data = &pk_script[2..6];
    }
    if null_data.len() != 4 {
        return Err(rule_error(
            RuleErrorKind::TreasurybaseTxNotOpReturn,
            format!(
                "block {} treasurybase output {NULL_DATA_OUT_IDX} is invalid",
                block.block_hash()
            ),
        ));
    }

    // Check the height and ensure it is correct.
    let encoded_height =
        u32::from_le_bytes([null_data[0], null_data[1], null_data[2], null_data[3]]);
    if encoded_height != block_height as u32 {
        return Err(rule_error(
            RuleErrorKind::TreasurybaseHeight,
            format!(
                "block {} treasurybase output {NULL_DATA_OUT_IDX} encodes height \
                 {encoded_height} instead of expected height {} (prev block: {}, \
                 header height {})",
                block.block_hash(),
                block_height as u32,
                block.header.prev_block,
                block.header.height
            ),
        ));
    }

    Ok(())
}

/// Validate the serialized size of a block against the maximum block
/// size of the wire protocol (dcrd `checkBlockSizeSanity`,
/// `validate.go:1852-1877`).  Even though the wire protocol already
/// prevents blocks bigger than this limit, there are other ways of
/// receiving a block that might not have been checked already.
///
/// This is not the consensus block size limit, which is enforced
/// separately by [`check_block_context`] and takes the network's block
/// size and the results of block size votes into account.  This limit
/// guards against denial of service before the context needed to
/// determine that one is available.  The check is context free.
pub fn check_block_size_sanity(serialized_size: i64) -> Result<(), RuleError> {
    if serialized_size > i64::from(dcroxide_wire::MAX_BLOCK_PAYLOAD) {
        return Err(rule_error(
            RuleErrorKind::BlockTooBig,
            format!(
                "serialized block is too big - got {serialized_size}, max {}",
                dcroxide_wire::MAX_BLOCK_PAYLOAD
            ),
        ));
    }
    Ok(())
}

/// The variants of the merkle root calculation a block header can
/// commit to (dcrd `merkleRootVariant`, `validate.go:1879-1895`).
///
/// dcrd's `checkMerkleRoots` panics on a value outside its two
/// constants; the enum makes that arm unrepresentable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MerkleRootVariant {
    /// The original semantics in effect at launch: the header's merkle
    /// root field commits to the regular transaction tree and its stake
    /// root (also called the commitment root) to the stake transaction
    /// tree (dcrd `mrvOriginal`).
    Original,
    /// The semantics DCP0005 specifies: the header's merkle root field
    /// commits to both transaction trees (dcrd `mrvDCP0005`).
    Dcp0005,
}

/// Validate the merkle root commitments in the block header against
/// the values calculated with the given variant (dcrd
/// `checkMerkleRoots`, `validate.go:1897-1952`).
///
/// For [`MerkleRootVariant::Original`] the regular transaction tree
/// must match the merkle root field and the stake transaction tree the
/// stake root field.  For [`MerkleRootVariant::Dcp0005`] the merkle
/// root field must be the root of a merkle tree whose two leaves are
/// the merkle roots of the two transaction trees.
pub fn check_merkle_roots(block: &MsgBlock, variant: MerkleRootVariant) -> Result<(), RuleError> {
    let leaves = crate::blockhashes::BlockMerkleLeaves::compute(block);
    check_merkle_roots_with_leaves(block, &leaves, None, variant)
}

/// [`check_merkle_roots`] given the full hash of each of the block's
/// transactions, the leaves of its two transaction merkle trees (dcrd
/// `checkMerkleRoots`, `validate.go:1897-1952`, which has
/// `CalcTxTreeMerkleRoot` and `CalcCombinedTxTreeMerkleRoot` hash the
/// transactions).  The leaves must have been computed from this very
/// block.
///
/// `roots` are the roots of the two trees over those leaves, when the
/// block arrived with them (`crate::blockhashes::HashedBlock`): each is
/// then read where it would otherwise be built here, and nothing else
/// differs.  Without them a tree is built at the point dcrd builds it,
/// so the stake tree of a block whose regular root fails the original
/// variant is never built.  The comparisons with the header, their
/// order, the combination under DCP0005 and every text are the same
/// either way.
pub(crate) fn check_merkle_roots_with_leaves(
    block: &MsgBlock,
    leaves: &crate::blockhashes::BlockMerkleLeaves,
    roots: Option<&crate::blockhashes::BlockMerkleRoots>,
    variant: MerkleRootVariant,
) -> Result<(), RuleError> {
    check_merkle_roots_with_leaves_and_combined(block, leaves, roots, None, variant)
}

pub(crate) fn check_merkle_roots_with_leaves_and_combined(
    block: &MsgBlock,
    leaves: &crate::blockhashes::BlockMerkleLeaves,
    roots: Option<&crate::blockhashes::BlockMerkleRoots>,
    combined_root: Option<Hash>,
    variant: MerkleRootVariant,
) -> Result<(), RuleError> {
    leaves.assert_for(block);
    if let Some(roots) = roots {
        roots.assert_for(leaves);
    }
    let regular_tree_root = || match roots {
        Some(roots) => roots.regular(),
        None => leaves.regular_root(),
    };
    let stake_tree_root = || match roots {
        Some(roots) => roots.stake(),
        None => leaves.stake_root(),
    };
    let header = &block.header;

    match variant {
        MerkleRootVariant::Original => {
            // Build the merkle tree and ensure the calculated merkle
            // root matches the entry in the block header.
            let want_merkle_root = regular_tree_root();
            if header.merkle_root != want_merkle_root {
                return Err(rule_error(
                    RuleErrorKind::BadMerkleRoot,
                    format!(
                        "block merkle root is invalid - block header indicates {}, but \
                         calculated value is {want_merkle_root}",
                        header.merkle_root
                    ),
                ));
            }

            // Build the stake tx tree merkle root too and check it.
            let want_stake_root = stake_tree_root();
            if header.stake_root != want_stake_root {
                return Err(rule_error(
                    RuleErrorKind::BadMerkleRoot,
                    format!(
                        "block stake merkle root is invalid - block header indicates {}, but \
                         calculated value is {want_stake_root}",
                        header.stake_root
                    ),
                ));
            }

            Ok(())
        }
        MerkleRootVariant::Dcp0005 => {
            // Build the two merkle trees and use their calculated merkle
            // roots as leaves to another merkle tree and ensure the final
            // calculated merkle root matches the entry in the block
            // header.  dcrd `CalcCombinedTxTreeMerkleRoot` hashes the
            // concatenation of the two roots, which is the root of a
            // tree of those two leaves.
            let want_merkle_root = match combined_root {
                Some(combined) => {
                    debug_assert_eq!(
                        combined,
                        dcroxide_standalone::combine_merkle_roots(
                            regular_tree_root(),
                            stake_tree_root()
                        ),
                        "precomputed combined merkle root disagreed with tree roots"
                    );
                    combined
                }
                None => dcroxide_standalone::combine_merkle_roots(
                    regular_tree_root(),
                    stake_tree_root(),
                ),
            };
            if header.merkle_root != want_merkle_root {
                return Err(rule_error(
                    RuleErrorKind::BadMerkleRoot,
                    format!(
                        "block merkle root is invalid - block header indicates {}, but \
                         calculated value is {want_merkle_root}",
                        header.merkle_root
                    ),
                ));
            }

            Ok(())
        }
    }
}

/// Perform the checks that must pass before any further validation of
/// the block data: the serialized block is within the wire protocol's
/// size limit, and its header commits to its transactions (dcrd
/// `checkBlockDataPreconditions`, `validate.go:1954-2049`) and, where
/// that commitment is proven, to its size.  The returned flag is
/// whether the data commitment is definitively known to be valid.
///
/// `hdr_cmts_positional` is dcrd's `isAgendaActivePositionalByID`
/// query for the header commitments agenda from the block's parent
/// (see [`crate::process::Chain::is_agenda_active_positional_by_id`]).
/// It runs after the size check, where dcrd makes it, and its error is
/// returned as is.
///
/// Where the agenda state is decided, the header must also commit to
/// the size of the serialized block before the data commitment is
/// reported as proven, a check dcrd makes only in the data sanity
/// checks that follow (`validate.go:910-914`).  A tree level with an
/// odd number of nodes pairs its last node with itself
/// (`standalone/merkle.go:56-60`), so repeating the last nodes of such
/// a level keeps the tree's root, the shape of CVE-2012-2459.  A copy
/// of a valid block with such a repeat, under the block's own header,
/// passes dcrd's merkle check, which proves the commitment, and then
/// fails the sanity checks for its size, which marks the header as
/// having failed validation (`process.go:496-513`), so that the valid
/// block is refused as known to be invalid when it arrives; that is
/// read from dcrd's code, and no such copy has been sent to dcrd.  Here
/// the copy is refused with the error the sanity checks would give it,
/// before anything is proven or recorded, and nothing is marked.  dcrd
/// refuses every block whose header names another size, so this
/// refuses no block dcrd accepts; a valid block passes it, and short of
/// breaking the hash every other set of trees with its roots is larger.
/// What changes is where a block whose header names another size is
/// refused, here rather than in the sanity checks, and that it no
/// longer marks its header.  The error is the one the sanity checks
/// give such a block, but for a block that also fails a check they
/// make before the size, the proof of stake or the presence of a
/// regular transaction (`validate.go:884-895`), or for a template the
/// header's sanity checks (`:4679`, `:973-979`): that block is now
/// refused for its size instead.  With the agenda undecided nothing is
/// proven, and the order is dcrd's (PARITY.md, *The header's size and a
/// proven data commitment*).
///
/// As dcrd explains, these checks present a circular dependency.  They
/// must come before further validation of the block data, because
/// failures in uncommitted data cannot safely be attributed to the
/// block header.  But until the chain can validate the block, the
/// agendas needed to apply them cannot necessarily be determined,
/// because they depend on votes in the block data of ancestors.  Since
/// the activations of every agenda currently involved are fixed
/// historical facts, the dependency is resolved with the well-known
/// activation blocks of each network.  Any future consensus change
/// affecting these checks needs great care: when a check depends on an
/// agenda whose state cannot be determined yet, this early path must
/// conservatively account for every rule that could apply.
///
/// [`crate::process::Chain::check_block_data_preconditions`] runs this
/// for the chain and records a definitive success in its merkle check
/// cache.
pub fn check_block_data_preconditions(
    block: &MsgBlock,
    hdr_cmts_positional: impl FnOnce() -> Result<crate::agendas::AgendaActiveInfo, RuleError>,
) -> Result<bool, RuleError> {
    let leaves = crate::blockhashes::BlockMerkleLeaves::compute(block);
    check_block_data_preconditions_with_leaves(block, &leaves, None, hdr_cmts_positional)
}

/// [`check_block_data_preconditions`] given the block's merkle leaves
/// (dcrd `checkBlockDataPreconditions`, `validate.go:1954-2049`, whose
/// `checkMerkleRoots` calls hash the transactions).  The leaves must
/// have been computed from this very block, and `roots`, when the block
/// arrived with them, from those leaves
/// ([`check_merkle_roots_with_leaves`]).
pub(crate) fn check_block_data_preconditions_with_leaves(
    block: &MsgBlock,
    leaves: &crate::blockhashes::BlockMerkleLeaves,
    roots: Option<&crate::blockhashes::BlockMerkleRoots>,
    hdr_cmts_positional: impl FnOnce() -> Result<crate::agendas::AgendaActiveInfo, RuleError>,
) -> Result<bool, RuleError> {
    check_block_data_preconditions_with_roots(block, leaves, roots, None, hdr_cmts_positional)
}

pub(crate) fn check_block_data_preconditions_with_roots(
    block: &MsgBlock,
    leaves: &crate::blockhashes::BlockMerkleLeaves,
    roots: Option<&crate::blockhashes::BlockMerkleRoots>,
    combined_root: Option<Hash>,
    hdr_cmts_positional: impl FnOnce() -> Result<crate::agendas::AgendaActiveInfo, RuleError>,
) -> Result<bool, RuleError> {
    // A block must not exceed the maximum allowed block payload when
    // serialized.  This is the quick, context-free check against the
    // wire protocol's limit; the consensus block size, which depends on
    // the network and on block size votes, is enforced later.  The size
    // is that of the block itself, whichever way it arrived.
    let serialized_size = block.serialize_size();
    check_block_size_sanity(serialized_size as i64)?;

    // Whether the header commitments agenda is active cannot
    // necessarily be determined here, so the state is determined from
    // positional data.  The positional determination makes use of fixed
    // historical facts, so it always resolves to a known state for the
    // main and test networks; other networks may or may not resolve,
    // which is handled below.
    //
    // When the state is definitively determined, validate the header's
    // commitment to the transaction trees with the variant that state
    // implies, and report the data as definitively known to be valid.
    let agenda_info = hdr_cmts_positional()?;
    if agenda_info.is_valid {
        let variant = if agenda_info.is_active {
            MerkleRootVariant::Dcp0005
        } else {
            MerkleRootVariant::Original
        };
        check_merkle_roots_with_leaves_and_combined(block, leaves, roots, combined_root, variant)?;

        // The trees alone do not prove the data is the header's: a tree
        // with the last nodes of an odd level repeated has the same
        // root.  The header also commits to the block's size, which no
        // such copy of a block has, so the commitment is proven only
        // once that matches too.  dcrd does not check it here (see the
        // function documentation).
        check_block_size_commitment(&block.header, serialized_size)?;
        return Ok(true);
    }

    // The agenda status could not be definitively determined, so permit
    // both possibilities and allow the contextual checks that happen
    // later to ensure validity for the correct variant as determined by
    // the agenda state (see [`check_merkle_roots_context`]).  The false
    // return reports the data commitment as not definitively known to
    // be valid: it is only provisionally valid.  When both variants
    // fail, the error is the DCP0005 variant's, as dcrd returns it.
    if check_merkle_roots_with_leaves_and_combined(
        block,
        leaves,
        roots,
        combined_root,
        MerkleRootVariant::Original,
    )
    .is_err()
    {
        check_merkle_roots_with_leaves_and_combined(
            block,
            leaves,
            roots,
            combined_root,
            MerkleRootVariant::Dcp0005,
        )?;
    }
    Ok(false)
}

/// Validate the merkle root commitments in the block header against
/// the calculated values with the variant the header commitments agenda
/// selects for the block AFTER the given node: the DCP0005 variant when
/// it is active, and the original one before (dcrd
/// `checkMerkleRootsContext`, `validate.go:2051-2078`).
///
/// An earlier positional check ensures the commitments match at least
/// one of the possible variants; this ensures they match the correct
/// one, now that the full context is available to determine the agenda
/// status.
pub fn check_merkle_roots_context(
    view: &impl FullChainView,
    block: &MsgBlock,
    prev_height: i64,
    params: &Params,
) -> Result<(), RuleError> {
    let hdr_cmts_active =
        crate::agendas::is_header_commitments_agenda_active(view, Some(prev_height), params)?;
    let variant = if hdr_cmts_active {
        MerkleRootVariant::Dcp0005
    } else {
        MerkleRootVariant::Original
    };
    check_merkle_roots(block, variant)
}

/// The blocks whose header has definitively been proven to commit to
/// their data, which [`check_block_context`] consults before it checks
/// the merkle roots and records once they pass (dcrd's
/// `recentMerkleChecks`, an `lru.Set` of block hashes, `chain.go:205-209`).
pub trait MerkleCheckCache {
    /// Whether the block hash is present, refreshing its recency when
    /// it is (lru `Set.Contains`).
    fn contains(&mut self, hash: &Hash) -> bool;

    /// Record the block hash as the most recently used (lru `Set.Put`).
    fn put(&mut self, hash: Hash);
}

/// A [`MerkleCheckCache`] that holds nothing, for callers without a
/// chain, such as the vector replays: every check runs, exactly as it
/// does in dcrd after an eviction.
#[derive(Copy, Clone, Debug, Default)]
pub struct NoMerkleCheckCache;

impl MerkleCheckCache for NoMerkleCheckCache {
    fn contains(&mut self, _hash: &Hash) -> bool {
        false
    }

    fn put(&mut self, _hash: Hash) {}
}

/// The offsets of the commitment hash, amount, and fee limits inside a
/// ticket commitment output script (dcrd `commitHashStartIdx` ...).
const COMMIT_HASH_START_IDX: usize = 2;
const COMMIT_HASH_END_IDX: usize = COMMIT_HASH_START_IDX + 20;
const COMMIT_AMOUNT_START_IDX: usize = COMMIT_HASH_END_IDX;
const COMMIT_AMOUNT_END_IDX: usize = COMMIT_AMOUNT_START_IDX + 8;
const COMMIT_FEE_LIMIT_START_IDX: usize = COMMIT_AMOUNT_END_IDX;
const COMMIT_FEE_LIMIT_END_IDX: usize = COMMIT_FEE_LIMIT_START_IDX + 2;

/// The bit in the encoded commitment amount that specifies a P2SH
/// commitment (dcrd `commitP2SHFlag`).
const COMMIT_P2SH_FLAG: u64 = 1 << 63;

/// The output index of a ticket's stake submission (dcrd
/// `submissionOutputIdx`).
const SUBMISSION_OUTPUT_IDX: u32 = 0;

/// Extract a pubkey hash from the passed public key script if it is a
/// standard pay-to-pubkey-hash script tagged with the provided stake
/// opcode (dcrd `extractStakePubKeyHash`).
pub fn extract_stake_pub_key_hash(script: &[u8], stake_opcode: u8) -> Option<&[u8]> {
    if script.len() == 26
        && script[0] == stake_opcode
        && script[1] == dcroxide_txscript::OP_DUP
        && script[2] == dcroxide_txscript::OP_HASH160
        && script[3] == dcroxide_txscript::OP_DATA_20
        && script[24] == dcroxide_txscript::OP_EQUALVERIFY
        && script[25] == dcroxide_txscript::OP_CHECKSIG
    {
        return Some(&script[4..24]);
    }
    None
}

/// Whether the script is a standard pay-to-pubkey-hash script tagged
/// with the provided stake opcode (dcrd `isStakePubKeyHash`).
pub fn is_stake_pub_key_hash(script: &[u8], stake_opcode: u8) -> bool {
    extract_stake_pub_key_hash(script, stake_opcode).is_some()
}

/// Extract a script hash from the passed public key script if it is a
/// standard pay-to-script-hash script tagged with the provided stake
/// opcode (dcrd `extractStakeScriptHash`).
pub fn extract_stake_script_hash(script: &[u8], stake_opcode: u8) -> Option<&[u8]> {
    if script.len() == 24
        && script[0] == stake_opcode
        && script[1] == dcroxide_txscript::OP_HASH160
        && script[2] == dcroxide_txscript::OP_DATA_20
        && script[23] == dcroxide_txscript::OP_EQUAL
    {
        return Some(&script[3..23]);
    }
    None
}

/// Whether the script is a standard pay-to-script-hash script tagged
/// with the provided stake opcode (dcrd `isStakeScriptHash`).
pub fn is_stake_script_hash(script: &[u8], stake_opcode: u8) -> bool {
    extract_stake_script_hash(script, stake_opcode).is_some()
}

/// Whether the script is one of the allowed forms for a ticket input
/// (dcrd `isAllowedTicketInputScriptForm`).
pub fn is_allowed_ticket_input_script_form(script: &[u8]) -> bool {
    crate::compress::extract_pub_key_hash(script).is_some()
        || crate::compress::extract_script_hash(script).is_some()
        || is_stake_pub_key_hash(script, dcroxide_txscript::OP_SSGEN)
        || is_stake_script_hash(script, dcroxide_txscript::OP_SSGEN)
        || is_stake_pub_key_hash(script, dcroxide_txscript::OP_SSRTX)
        || is_stake_script_hash(script, dcroxide_txscript::OP_SSRTX)
        || is_stake_pub_key_hash(script, dcroxide_txscript::OP_SSTXCHANGE)
        || is_stake_script_hash(script, dcroxide_txscript::OP_SSTXCHANGE)
}

/// Extract and decode the amount from a ticket output commitment
/// script (dcrd `extractTicketCommitAmount`).  The caller MUST have
/// already determined the script is a commitment output script.
pub fn extract_ticket_commit_amount(script: &[u8]) -> i64 {
    // The MSB of the encoded amount specifies if the output is P2SH,
    // so it must be cleared to get the decoded amount.
    let mut amt_bytes = [0u8; 8];
    amt_bytes.copy_from_slice(&script[COMMIT_AMOUNT_START_IDX..COMMIT_AMOUNT_END_IDX]);
    let amt_encoded = u64::from_le_bytes(amt_bytes);
    (amt_encoded & !COMMIT_P2SH_FLAG) as i64
}

/// Perform a series of checks on the inputs to a ticket purchase
/// transaction (dcrd `checkTicketPurchaseInputs`).  The caller MUST
/// have already determined the transaction is a ticket purchase.
/// `lookup_entry` stands in for dcrd's `UtxoViewpoint.LookupEntry`.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "indexes derive from tx_in_idx < tx.tx_in.len(), a Vec length below \
              isize::MAX / size_of::<TxIn>(), so len * 2 + 2 fits in usize"
)]
pub fn check_ticket_purchase_inputs<'a>(
    tx: &MsgTx,
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
) -> Result<(), RuleError> {
    // Assert there are two outputs for each input to the ticket as
    // well as the additional voting rights output.
    assert!(
        tx.tx_in.len() * 2 + 1 == tx.tx_out.len(),
        "attempt to check ticket purchase inputs on tx {} which does not appear to \
         be a ticket purchase ({} inputs, {} outputs)",
        tx.tx_hash(),
        tx.tx_in.len(),
        tx.tx_out.len()
    );

    for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
        let entry = lookup_entry(&tx_in.previous_out_point);
        let entry = match entry {
            Some(e) if !e.is_spent() => e,
            _ => {
                return Err(rule_error(
                    RuleErrorKind::MissingTxOut,
                    format!(
                        "output {} referenced from transaction {}:{tx_in_idx} either \
                         does not exist or has already been spent",
                        tx_in.previous_out_point,
                        tx.tx_hash()
                    ),
                ));
            }
        };

        // Ensure the output being spent is one of the allowed script
        // forms: pay-to-pubkey-hash and pay-to-script-hash either in
        // the standard form or their stake-tagged variant.
        let pk_script_ver = entry.script_version();
        if pk_script_ver != 0 {
            return Err(rule_error(
                RuleErrorKind::TicketInputScript,
                format!(
                    "output {} script version {pk_script_ver} referenced by ticket \
                     {}:{tx_in_idx} is not supported",
                    tx_in.previous_out_point,
                    tx.tx_hash()
                ),
            ));
        }
        let pk_script = entry.pk_script();
        if !is_allowed_ticket_input_script_form(pk_script) {
            return Err(rule_error(
                RuleErrorKind::TicketInputScript,
                format!(
                    "output {} referenced from ticket {}:{tx_in_idx} is not \
                     pay-to-pubkey-hash or pay-to-script-hash (script: {})",
                    tx_in.previous_out_point,
                    tx.tx_hash(),
                    hex_string(pk_script)
                ),
            ));
        }

        // Extract the amount from the commitment output associated
        // with the input and ensure it matches the expected amount
        // calculated from the actual input amount and change.
        let commitment_out_idx = tx_in_idx * 2 + 1;
        let commitment_script = &tx.tx_out[commitment_out_idx].pk_script;
        let commitment_amount = extract_ticket_commit_amount(commitment_script);
        let input_amount = entry.amount();
        let change = tx.tx_out[commitment_out_idx + 1].value;
        let adjusted_amount = commitment_amount.wrapping_add(change);
        if adjusted_amount != input_amount {
            return Err(rule_error(
                RuleErrorKind::TicketCommitment,
                format!(
                    "ticket output {commitment_out_idx} pays a different amount than \
                     the associated input {tx_in_idx} (input: {input_amount}, \
                     commitment: {commitment_amount}, change: {change})"
                ),
            ));
        }
    }

    Ok(())
}

/// Whether the script is a stake submission (an `OP_SSTX`-tagged
/// pay-to-pubkey-hash or pay-to-script-hash script; dcrd
/// `isStakeSubmission`).
pub fn is_stake_submission(script: &[u8]) -> bool {
    is_stake_pub_key_hash(script, dcroxide_txscript::OP_SSTX)
        || is_stake_script_hash(script, dcroxide_txscript::OP_SSTX)
}

/// Extract the commitment hash from a ticket output commitment script
/// (dcrd `extractTicketCommitHash`).  The caller MUST have already
/// determined the script is a commitment output script.
pub fn extract_ticket_commit_hash(script: &[u8]) -> &[u8] {
    &script[COMMIT_HASH_START_IDX..COMMIT_HASH_END_IDX]
}

/// Whether the ticket output commitment script commits to a
/// pay-to-script-hash output (dcrd `isTicketCommitP2SH`).  The caller
/// MUST have already determined the script is a commitment output
/// script.
pub fn is_ticket_commit_p2sh(script: &[u8]) -> bool {
    // The MSB of the little-endian encoded amount is in its final
    // byte.
    script[COMMIT_AMOUNT_END_IDX - 1] & 0x80 != 0
}

/// Calculate the required amounts to return from a ticket for the
/// given original contribution amounts, the ticket purchase price, and
/// the vote subsidy, distributing any revocation remainder via the
/// Hash256PRNG when the automatic revocations agenda is active (dcrd
/// `calcTicketReturnAmounts`).  The vote subsidy must be 0 for
/// revocations.
pub fn calc_ticket_return_amounts(
    ticket_outs: &[dcroxide_stake::MinimalOutput],
    ticket_purchase_amount: i64,
    vote_subsidy: i64,
    prev_header_bytes: &[u8],
    is_vote: bool,
    is_auto_revocations_enabled: bool,
) -> Vec<i64> {
    // Calculate the overall contribution sum, needed to scale the
    // output amounts to the same proportions as the original
    // contributions.  The calculations require more than 64 bits, so
    // arbitrary-precision integers mirror dcrd's use of big.Int.
    let mut contribution_sum: i64 = 0;
    let mut i = 1;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "i < ticket_outs.len() <= isize::MAX, so i + 2 fits in usize"
    )]
    while i < ticket_outs.len() {
        contribution_sum =
            contribution_sum.wrapping_add(extract_ticket_commit_amount(&ticket_outs[i].pk_script));
        i += 2;
    }
    // Go's `(len(ticketOuts) - 1) / 2` truncates -1 / 2 to 0 for no
    // outputs rather than wrapping to a huge allocation.
    let num_return_amounts = ticket_outs.len().saturating_sub(1) / 2;
    let mut return_amounts = vec![0i64; num_return_amounts];

    // 64.32 fixed point:
    // return = (total output amount * contribution << 32) / total
    // contributions >> 32.
    //
    // For non-negative `commit_amt` and `total_output_amt` and positive
    // `contribution_sum` (all chain-valid tickets), `floor(floor((c * T * 2^32) / S) / 2^32)`
    // equals `floor((c * T) / S)`, and `c * T <= (2^63 - 1)^2 < 2^126 < u128::MAX`,
    // so `u128` computes the exact result with zero heap allocations.
    // Any signed or non-positive operand falls back lazily to `BigInt`
    // to preserve dcrd's Euclidean division semantics for public callers.
    let total_output_amt = ticket_purchase_amount.wrapping_add(vote_subsidy);
    let mut big_operands: Option<(BigInt, BigInt)> = None;
    let mut total_return_amount: i64 = 0;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "in the u128 fast path commit_amt and total_output_amt are in 0..=i64::MAX so \
                  their product is < 2^126 < u128::MAX and contribution_sum > 0; in the fallback \
                  BigInt arithmetic cannot overflow; i < num_return_amounts = (len - 1) / 2 keeps \
                  i * 2 + 1 < ticket_outs.len()"
    )]
    for (i, amount) in return_amounts.iter_mut().enumerate() {
        let ticket_out = &ticket_outs[i * 2 + 1];
        let commit_amt = extract_ticket_commit_amount(&ticket_out.pk_script);
        if contribution_sum > 0 && total_output_amt >= 0 && commit_amt >= 0 {
            let q = (u128::from(commit_amt as u64) * u128::from(total_output_amt as u64))
                / u128::from(contribution_sum as u64);
            *amount = (q as u64) as i64;
        } else {
            let (contribution_sum_big, total_output_amt_big) =
                big_operands.get_or_insert_with(|| {
                    (
                        BigInt::from(contribution_sum),
                        BigInt::from(total_output_amt),
                    )
                });
            let mut return_amt_big = BigInt::from(commit_amt);
            return_amt_big *= &*total_output_amt_big;
            return_amt_big <<= 32u32;
            // Go's `Div` is Euclidean, not num-bigint's truncating `/`, and
            // `>>` floors like Go's `Rsh`.  Chain-valid tickets keep both
            // operands non-negative, where the two division rules agree,
            // but the function is public, so signed operands follow dcrd
            // too, as the stake crate's copy of this formula does.
            return_amt_big = crate::difficulty::go_big_div(&return_amt_big, contribution_sum_big);
            return_amt_big >>= 32u32;
            *amount = crate::difficulty::lossy_i64(&return_amt_big);
        }
        total_return_amount = total_return_amount.wrapping_add(*amount);
    }

    // For votes, any remainder left over becomes part of the
    // transaction fee.
    if is_vote {
        return return_amounts;
    }

    // For revocations under the automatic ticket revocations agenda,
    // select a uniformly pseudorandom output index to receive each
    // remaining atom.
    if is_auto_revocations_enabled && total_return_amount < total_output_amt {
        // Go's int64 arithmetic wraps; a wrapped (negative) remainder
        // distributes nothing, as dcrd's loop does.
        let remainder = total_output_amt.wrapping_sub(total_return_amount);
        let mut prng = dcroxide_stake::Hash256Prng::new(prev_header_bytes);
        for _ in 0..remainder {
            let return_index = prng.uniform_random(num_return_amounts as u32) as usize;
            return_amounts[return_index] = return_amounts[return_index].wrapping_add(1);
        }
    }

    return_amounts
}

/// Extract the encoded fee limits from a ticket output commitment
/// script (dcrd `extractTicketCommitFeeLimits`).  The caller MUST have
/// already determined the script is a commitment output script.
pub fn extract_ticket_commit_fee_limits(script: &[u8]) -> u16 {
    let mut bytes = [0u8; 2];
    bytes.copy_from_slice(&script[COMMIT_FEE_LIMIT_START_IDX..COMMIT_FEE_LIMIT_END_IDX]);
    u16::from_le_bytes(bytes)
}

/// Ensure the provided unspent transaction output is a supported
/// ticket submission output (dcrd `checkTicketSubmissionInput`).  The
/// returned error is not a rule error; the caller converts it.
pub fn check_ticket_submission_input(ticket_utxo: &crate::UtxoEntry) -> Result<(), String> {
    let submission_script_ver = ticket_utxo.script_version();
    if submission_script_ver != 0 {
        return Err(format!(
            "script version {submission_script_ver} is not supported"
        ));
    }
    let submission_script = ticket_utxo.pk_script();
    if !is_stake_submission(submission_script) {
        return Err(format!(
            "not a supported stake submission script (script: {})",
            hex_string(submission_script)
        ));
    }

    // Ensure the referenced output is from a ticket, which also proves
    // the form of the transaction and its outputs are as expected.
    if ticket_utxo.transaction_type() != dcroxide_stake::TxType::SStx as u8 {
        return Err("not a submission script".into());
    }

    Ok(())
}

/// Zero-allocation helper computing ticket return amounts into `out` from
/// borrowed commitment scripts, with `len == 1`, `c == 0`, `c == S`, and
/// `u64`/`u128` fast paths and lazy `prev_header` serialization (only needed
/// on post-DCP0009 multi-output revocations with non-zero remainder).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "u64/u128 fast paths guard non-negative operands and product < u64::MAX / u128::MAX; \
              out.len() == (ticket_outs.len() - 1) / 2"
)]
fn calc_ticket_return_amounts_refs_into(
    ticket_outs: &[crate::chainio::MinimalOutputRef<'_>],
    ticket_purchase_amount: i64,
    vote_subsidy: i64,
    prev_header: &dcroxide_wire::BlockHeader,
    is_vote: bool,
    is_auto_revocations_enabled: bool,
    out: &mut [i64],
) {
    let num_return_amounts = out.len();
    let total_output_amt = ticket_purchase_amount.wrapping_add(vote_subsidy);

    // Single-commitment fast path (~98% of solo/VSP tickets): when the sole
    // commitment is positive and total_output_amt >= 0, floor(c * T / c) == T.
    if num_return_amounts == 1 {
        let c = extract_ticket_commit_amount(ticket_outs[1].pk_script);
        if c > 0 && total_output_amt >= 0 {
            out[0] = total_output_amt;
            return;
        }
    }

    let mut contribution_sum: i64 = 0;
    let mut i = 1;
    while i < ticket_outs.len() {
        contribution_sum =
            contribution_sum.wrapping_add(extract_ticket_commit_amount(ticket_outs[i].pk_script));
        i += 2;
    }

    let mut big_operands: Option<(BigInt, BigInt)> = None;
    let mut total_return_amount: i64 = 0;
    for (idx, amount) in out.iter_mut().enumerate() {
        let commit_amt = extract_ticket_commit_amount(ticket_outs[idx * 2 + 1].pk_script);
        if contribution_sum > 0 && total_output_amt >= 0 && commit_amt >= 0 {
            let c = commit_amt as u64;
            let t = total_output_amt as u64;
            let s = contribution_sum as u64;
            let q = if c == 0 {
                0u64
            } else if c == s {
                t
            } else if let Some(prod) = c.checked_mul(t) {
                prod / s
            } else {
                ((u128::from(c) * u128::from(t)) / u128::from(s)) as u64
            };
            *amount = q as i64;
        } else {
            let (contribution_sum_big, total_output_amt_big) =
                big_operands.get_or_insert_with(|| {
                    (
                        BigInt::from(contribution_sum),
                        BigInt::from(total_output_amt),
                    )
                });
            let mut return_amt_big = BigInt::from(commit_amt);
            return_amt_big *= &*total_output_amt_big;
            return_amt_big <<= 32u32;
            return_amt_big = crate::difficulty::go_big_div(&return_amt_big, contribution_sum_big);
            return_amt_big >>= 32u32;
            *amount = crate::difficulty::lossy_i64(&return_amt_big);
        }
        total_return_amount = total_return_amount.wrapping_add(*amount);
    }

    if is_vote {
        return;
    }

    if is_auto_revocations_enabled && total_return_amount < total_output_amt {
        let remainder = total_output_amt.wrapping_sub(total_return_amount);
        if remainder > 0 && num_return_amounts > 0 {
            if num_return_amounts == 1 {
                out[0] = out[0].wrapping_add(remainder);
            } else {
                let prev_header_bytes = prev_header.serialize();
                let iv = dcroxide_stake::calc_hash256_prng_iv_180(&prev_header_bytes);
                let mut prng = dcroxide_stake::Hash256Prng::from_iv(iv);
                let upper = num_return_amounts as u32;
                let min_bound = dcroxide_stake::calc_uniform_min(upper);
                for _ in 0..remainder {
                    let return_index = prng.uniform_random_with_min(upper, min_bound) as usize;
                    out[return_index] = out[return_index].wrapping_add(1);
                }
            }
        }
    }
}

/// Zero-copy core of [`check_ticket_redeemer_commitments`] operating on
/// borrowed [`crate::chainio::MinimalOutputRef`] slices.
#[allow(clippy::too_many_arguments)]
fn check_ticket_redeemer_commitments_refs(
    ticket_hash: &Hash,
    ticket_outs: &[crate::chainio::MinimalOutputRef<'_>],
    tx: &MsgTx,
    is_vote: bool,
    vote_subsidy: i64,
    prev_header: &dcroxide_wire::BlockHeader,
    is_treasury_enabled: bool,
    is_auto_revocations_enabled: bool,
) -> Result<(), RuleError> {
    let (start_idx, req_stake_opcode, has_fee_limit_flag, fee_limit_mask, fee_limit_shift) =
        if is_vote {
            (
                2usize,
                dcroxide_txscript::OP_SSGEN,
                dcroxide_stake::SSTX_VOTE_FRACTION_FLAG,
                dcroxide_stake::SSTX_VOTE_RETURN_FRACTION_MASK,
                0u16,
            )
        } else {
            (
                0usize,
                dcroxide_txscript::OP_SSRTX,
                dcroxide_stake::SSTX_REV_FRACTION_FLAG,
                dcroxide_stake::SSTX_REV_RETURN_FRACTION_MASK,
                dcroxide_stake::SSTX_REV_RETURN_FRACTION_SHIFT,
            )
        };
    let ticket_paid_amt = ticket_outs[SUBMISSION_OUTPUT_IDX as usize].value;
    let num_return_amounts = ticket_outs.len().saturating_sub(1) / 2;

    let mut stack_amts = [0i64; 16];
    let mut heap_amts: Vec<i64> = Vec::new();
    let expected_out_amts: &[i64] = if num_return_amounts <= stack_amts.len() {
        calc_ticket_return_amounts_refs_into(
            ticket_outs,
            ticket_paid_amt,
            vote_subsidy,
            prev_header,
            is_vote,
            is_auto_revocations_enabled,
            &mut stack_amts[..num_return_amounts],
        );
        &stack_amts[..num_return_amounts]
    } else {
        heap_amts.resize(num_return_amounts, 0);
        calc_ticket_return_amounts_refs_into(
            ticket_outs,
            ticket_paid_amt,
            vote_subsidy,
            prev_header,
            is_vote,
            is_auto_revocations_enabled,
            &mut heap_amts,
        );
        &heap_amts
    };

    let mut extra = 0usize;
    if is_treasury_enabled {
        let has_tv = dcroxide_stake::check_ssgen_votes(tx)
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        if has_tv {
            extra = 1;
        }
    }

    #[allow(
        clippy::arithmetic_side_effects,
        reason = "extra is 1 only once check_ssgen_votes accepted two or more outputs; \
                  tx_out_idx >= start_idx by the range and is below a Vec length, so \
                  (tx_out_idx - start_idx) * 2 + 1 fits; 0 < fee_limit < expected_out_amt"
    )]
    for tx_out_idx in start_idx..tx.tx_out.len() - extra {
        let tx_out = &tx.tx_out[tx_out_idx];
        if tx_out.version != 0 {
            return Err(rule_error(
                RuleErrorKind::BadPayeeScriptVersion,
                format!(
                    "output {}:{tx_out_idx} script version {} is not supported",
                    tx.tx_hash(),
                    tx_out.version
                ),
            ));
        }

        let commitment_out_idx = (tx_out_idx - start_idx) * 2 + 1;
        let commitment_script = ticket_outs[commitment_out_idx].pk_script;
        let payment_hash = if is_ticket_commit_p2sh(commitment_script) {
            extract_stake_script_hash(&tx_out.pk_script, req_stake_opcode).ok_or_else(|| {
                rule_error(
                    RuleErrorKind::BadPayeeScriptType,
                    format!(
                        "output {}:{tx_out_idx} payment script type is not \
                         pay-to-script-hash as required by ticket output commitment \
                         {ticket_hash}:{commitment_out_idx}",
                        tx.tx_hash()
                    ),
                )
            })?
        } else {
            extract_stake_pub_key_hash(&tx_out.pk_script, req_stake_opcode).ok_or_else(|| {
                rule_error(
                    RuleErrorKind::BadPayeeScriptType,
                    format!(
                        "output {}:{tx_out_idx} payment script type is not \
                         pay-to-pubkey-hash as required by ticket output commitment \
                         {ticket_hash}:{commitment_out_idx}",
                        tx.tx_hash()
                    ),
                )
            })?
        };
        let commitment_hash = extract_ticket_commit_hash(commitment_script);
        if payment_hash != commitment_hash {
            return Err(rule_error(
                RuleErrorKind::MismatchedPayeeHash,
                format!(
                    "output {}:{tx_out_idx} does not pay to the hash specified by \
                     ticket output commitment {ticket_hash}:{commitment_out_idx} \
                     (ticket commits to {}, output pays {})",
                    tx.tx_hash(),
                    hex_string(commitment_hash),
                    hex_string(payment_hash)
                ),
            ));
        }

        let mut fee_limits_encoded: u16 = 0;
        let mut has_fee_limit = false;
        if is_vote
            || !is_auto_revocations_enabled
            || tx.version < dcroxide_stake::TX_VERSION_AUTO_REVOCATIONS
        {
            fee_limits_encoded = extract_ticket_commit_fee_limits(commitment_script);
            has_fee_limit = fee_limits_encoded & has_fee_limit_flag != 0;
        }

        let expected_out_amt = expected_out_amts[tx_out_idx - start_idx];
        if !has_fee_limit {
            if tx_out.value != expected_out_amt {
                return Err(rule_error(
                    RuleErrorKind::BadPayeeValue,
                    format!(
                        "output {}:{tx_out_idx} does not pay the expected amount per \
                         ticket output commitment {ticket_hash}:{commitment_out_idx} \
                         (expected {expected_out_amt}, output pays {})",
                        tx.tx_hash(),
                        tx_out.value
                    ),
                ));
            }
        } else {
            let mut amt_limit_low: i64 = 0;
            let fee_limit_log2 = (fee_limits_encoded & fee_limit_mask) >> fee_limit_shift;
            if fee_limit_log2 < 63 {
                let fee_limit = 1i64 << u64::from(fee_limit_log2);
                if fee_limit < expected_out_amt {
                    amt_limit_low = expected_out_amt - fee_limit;
                }
            }

            if tx_out.value < amt_limit_low {
                return Err(rule_error(
                    RuleErrorKind::BadPayeeValue,
                    format!(
                        "output {}:{tx_out_idx} pays less than the expected expected \
                         amount per ticket output commitment \
                         {ticket_hash}:{commitment_out_idx} (lowest allowed \
                         {amt_limit_low}, output pays {})",
                        tx.tx_hash(),
                        tx_out.value
                    ),
                ));
            }

            if tx_out.value > expected_out_amt {
                return Err(rule_error(
                    RuleErrorKind::BadPayeeValue,
                    format!(
                        "output {}:{tx_out_idx} pays more than the expected amount per \
                         ticket output commitment {ticket_hash}:{commitment_out_idx} \
                         (expected {expected_out_amt}, output pays {})",
                        tx.tx_hash(),
                        tx_out.value
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// Ensure the outputs of the provided vote or revocation adhere to the
/// commitments in the provided ticket outputs (dcrd
/// `checkTicketRedeemerCommitments`).  The vote subsidy MUST be zero
/// for revocations.
#[allow(clippy::too_many_arguments)]
pub fn check_ticket_redeemer_commitments(
    ticket_hash: &Hash,
    ticket_outs: &[dcroxide_stake::MinimalOutput],
    tx: &MsgTx,
    is_vote: bool,
    vote_subsidy: i64,
    prev_header: &dcroxide_wire::BlockHeader,
    is_treasury_enabled: bool,
    is_auto_revocations_enabled: bool,
) -> Result<(), RuleError> {
    let mut inline = [crate::chainio::MinimalOutputRef {
        value: 0,
        pk_script: &[],
    }; 32];
    let mut overflow = Vec::new();
    let refs: &[crate::chainio::MinimalOutputRef<'_>] = if ticket_outs.len() <= inline.len() {
        for (dst, src) in inline.iter_mut().zip(ticket_outs.iter()) {
            *dst = crate::chainio::MinimalOutputRef {
                value: src.value,
                pk_script: &src.pk_script,
            };
        }
        &inline[..ticket_outs.len()]
    } else {
        overflow.extend(
            ticket_outs
                .iter()
                .map(|src| crate::chainio::MinimalOutputRef {
                    value: src.value,
                    pk_script: &src.pk_script,
                }),
        );
        &overflow
    };
    check_ticket_redeemer_commitments_refs(
        ticket_hash,
        refs,
        tx,
        is_vote,
        vote_subsidy,
        prev_header,
        is_treasury_enabled,
        is_auto_revocations_enabled,
    )
}

/// Perform a series of checks on the inputs to a vote transaction
/// (dcrd `checkVoteInputs`).  The caller MUST have already determined
/// the transaction is a vote.
#[allow(clippy::too_many_arguments)]
pub fn check_vote_inputs<'a, SP: dcroxide_standalone::SubsidyParams>(
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    tx: &MsgTx,
    tx_height: i64,
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    params: &Params,
    prev_header: &dcroxide_wire::BlockHeader,
    is_treasury_enabled: bool,
    is_auto_revocations_enabled: bool,
    subsidy_split_variant: dcroxide_standalone::SubsidySplitVariant,
) -> Result<(), RuleError> {
    let ticket_maturity = i64::from(params.ticket_maturity);

    // Calculate the theoretical stake vote subsidy by extracting the
    // vote height.  dcrd notes this really should use the height of
    // the block containing the vote, but it is now consensus.
    let (_, height_voting_on) = dcroxide_stake::ssgen_block_voted_on(tx);
    let vote_subsidy = subsidy_cache
        .calc_stake_vote_subsidy_v3(i64::from(height_voting_on), subsidy_split_variant);

    // The input amount specified by the stakebase must commit to the
    // subsidy generated by the vote.
    let stakebase = &tx.tx_in[0];
    if stakebase.value_in != vote_subsidy {
        return Err(rule_error(
            RuleErrorKind::BadStakebaseAmountIn,
            format!(
                "vote subsidy input value of {} is not {vote_subsidy}",
                stakebase.value_in
            ),
        ));
    }

    // The second input to a vote must be the first output of the
    // ticket the vote is associated with.
    const TICKET_IN_IDX: usize = 1;
    let ticket_in = &tx.tx_in[TICKET_IN_IDX];
    if ticket_in.previous_out_point.index != SUBMISSION_OUTPUT_IDX {
        let vote_hash = tx.tx_hash();
        return Err(rule_error(
            RuleErrorKind::InvalidVoteInput,
            format!(
                "vote {vote_hash}:{TICKET_IN_IDX} references output {} instead of the \
                 first output",
                ticket_in.previous_out_point.index
            ),
        ));
    }

    // Ensure the referenced ticket is available.
    let ticket_utxo = match lookup_entry(&ticket_in.previous_out_point) {
        Some(e) if !e.is_spent() => e,
        _ => {
            let vote_hash = tx.tx_hash();
            return Err(rule_error(
                RuleErrorKind::MissingTxOut,
                format!(
                    "ticket output {} referenced by vote {vote_hash}:{TICKET_IN_IDX} \
                     either does not exist or has already been spent",
                    ticket_in.previous_out_point
                ),
            ));
        }
    };

    // Ensure the referenced output is a supported ticket submission
    // output, which also proves the form of the housing transaction.
    if let Err(e) = check_ticket_submission_input(ticket_utxo) {
        let vote_hash = tx.tx_hash();
        return Err(rule_error(
            RuleErrorKind::InvalidVoteInput,
            format!(
                "output {} referenced by vote {vote_hash}:{TICKET_IN_IDX} consensus \
                 violation: {e}",
                ticket_in.previous_out_point
            ),
        ));
    }

    // A ticket stake submission can only be spent in the block AFTER
    // the entire ticket maturity has passed, hence the +1.
    let origin_height = ticket_utxo.block_height();
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "tx_height is a chain height and origin_height a u32 entry height, so the \
                  difference cannot overflow i64"
    )]
    let blocks_since_prev = tx_height - origin_height;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "ticket_maturity is a u16 network parameter"
    )]
    if blocks_since_prev < ticket_maturity + 1 {
        return Err(rule_error(
            RuleErrorKind::ImmatureTicketSpend,
            format!(
                "tried to spend ticket output from transaction {} from height \
                 {origin_height} at height {tx_height} before required ticket \
                 maturity of {ticket_maturity}+1 blocks",
                ticket_in.previous_out_point.hash
            ),
        ));
    }

    // dcrd panics when the decoded minimal outputs are empty, which
    // covers both a missing blob and one decoding to no outputs.
    let ticket_hash = &ticket_in.previous_out_point.hash;
    let raw_min_outs = ticket_utxo
        .ticket_minimal_outputs_data()
        .unwrap_or_else(|| {
            panic!(
                "missing extra stake data for ticket {ticket_hash} -- probable \
             database corruption"
            )
        });
    let mut inline_outs = [crate::chainio::MinimalOutputRef {
        value: 0,
        pk_script: &[],
    }; 32];
    let mut overflow_outs = Vec::new();
    let count = crate::chainio::deserialize_to_minimal_outputs_refs_into(
        raw_min_outs,
        &mut inline_outs,
        &mut overflow_outs,
    );
    if count == 0 {
        panic!(
            "missing extra stake data for ticket {ticket_hash} -- probable \
             database corruption"
        );
    }
    let ticket_outs: &[crate::chainio::MinimalOutputRef<'_>] = if count <= inline_outs.len() {
        &inline_outs[..count]
    } else {
        &overflow_outs
    };

    // Ensure the number of payment outputs matches the number of
    // commitments made by the associated ticket: the vote outputs are
    // an OP_RETURN block reference, an OP_RETURN with the vote bits,
    // and one output per ticket commitment (plus an optional treasury
    // vote output).
    let mut extra = 0i64;
    if is_treasury_enabled {
        let has_tv = dcroxide_stake::check_ssgen_votes(tx)
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        if has_tv {
            extra = 1;
        }
    }
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "a Vec length as i64 is >= 0, so subtracting at most 3 cannot overflow"
    )]
    let num_vote_payments = tx.tx_out.len() as i64 - 2 - extra;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "a Vec length as i64 is >= 0, so - 1 cannot overflow"
    )]
    let num_commitments = ticket_outs.len() as i64 - 1;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "num_vote_payments < tx.tx_out.len(), a Vec length far below 2^62, so doubling \
                  fits in i64"
    )]
    if num_vote_payments * 2 != num_commitments {
        let vote_hash = tx.tx_hash();
        return Err(rule_error(
            RuleErrorKind::BadNumPayees,
            format!(
                "vote {vote_hash} makes {num_vote_payments} payments when input \
                 ticket {ticket_hash} has {num_commitments} commitments"
            ),
        ));
    }

    // Ensure the outputs adhere to the ticket commitments.
    check_ticket_redeemer_commitments_refs(
        ticket_hash,
        ticket_outs,
        tx,
        true,
        vote_subsidy,
        prev_header,
        is_treasury_enabled,
        is_auto_revocations_enabled,
    )
}

/// Perform a series of checks on the inputs to a revocation
/// transaction (dcrd `checkRevocationInputs`).  The caller MUST have
/// already determined the transaction is a revocation.
pub fn check_revocation_inputs<'a>(
    tx: &MsgTx,
    tx_height: i64,
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    params: &Params,
    prev_header: &dcroxide_wire::BlockHeader,
    is_treasury_enabled: bool,
    is_auto_revocations_enabled: bool,
) -> Result<(), RuleError> {
    let ticket_maturity = i64::from(params.ticket_maturity);

    // The first input to a revocation must be the first output of the
    // ticket the revocation is associated with.
    const TICKET_IN_IDX: usize = 0;
    let ticket_in = &tx.tx_in[TICKET_IN_IDX];
    if ticket_in.previous_out_point.index != SUBMISSION_OUTPUT_IDX {
        let revoke_hash = tx.tx_hash();
        return Err(rule_error(
            RuleErrorKind::InvalidRevokeInput,
            format!(
                "revocation {revoke_hash}:{TICKET_IN_IDX} references output {} instead \
                 of the first output",
                ticket_in.previous_out_point.index
            ),
        ));
    }

    // Ensure the referenced ticket is available.
    let ticket_utxo = match lookup_entry(&ticket_in.previous_out_point) {
        Some(e) if !e.is_spent() => e,
        _ => {
            let revoke_hash = tx.tx_hash();
            return Err(rule_error(
                RuleErrorKind::MissingTxOut,
                format!(
                    "ticket output {} referenced from revocation \
                     {revoke_hash}:{TICKET_IN_IDX} either does not exist or has \
                     already been spent",
                    ticket_in.previous_out_point
                ),
            ));
        }
    };

    // Ensure the referenced output is a supported ticket submission
    // output, which also proves the form of the housing transaction.
    if let Err(e) = check_ticket_submission_input(ticket_utxo) {
        let revoke_hash = tx.tx_hash();
        return Err(rule_error(
            RuleErrorKind::InvalidRevokeInput,
            format!(
                "output {} referenced by revocation {revoke_hash}:{TICKET_IN_IDX} \
                 consensus violation: {e}",
                ticket_in.previous_out_point
            ),
        ));
    }

    // A ticket can only be revoked a block after it could have voted
    // (+2), or in the same block it is missed or expired under the
    // automatic ticket revocations agenda (+1).
    let origin_height = ticket_utxo.block_height();
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "tx_height is a chain height and origin_height a u32 entry height, so the \
                  difference cannot overflow i64"
    )]
    let blocks_since_prev = tx_height - origin_height;
    let revocation_additional_maturity: i64 = if is_auto_revocations_enabled { 1 } else { 2 };
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "a u16 network parameter plus at most 2"
    )]
    if blocks_since_prev < ticket_maturity + revocation_additional_maturity {
        return Err(rule_error(
            RuleErrorKind::ImmatureTicketSpend,
            format!(
                "tried to spend ticket output from transaction {} from height \
                 {origin_height} at height {tx_height} before required ticket \
                 maturity of {ticket_maturity}+{revocation_additional_maturity} blocks",
                ticket_in.previous_out_point.hash
            ),
        ));
    }

    // dcrd panics when the decoded minimal outputs are empty, which
    // covers both a missing blob and one decoding to no outputs.
    let ticket_hash = &ticket_in.previous_out_point.hash;
    let raw_min_outs = ticket_utxo
        .ticket_minimal_outputs_data()
        .unwrap_or_else(|| {
            panic!(
                "missing extra stake data for ticket {ticket_hash} -- probable \
             database corruption"
            )
        });
    let mut inline_outs = [crate::chainio::MinimalOutputRef {
        value: 0,
        pk_script: &[],
    }; 32];
    let mut overflow_outs = Vec::new();
    let count = crate::chainio::deserialize_to_minimal_outputs_refs_into(
        raw_min_outs,
        &mut inline_outs,
        &mut overflow_outs,
    );
    if count == 0 {
        panic!(
            "missing extra stake data for ticket {ticket_hash} -- probable \
             database corruption"
        );
    }
    let ticket_outs: &[crate::chainio::MinimalOutputRef<'_>] = if count <= inline_outs.len() {
        &inline_outs[..count]
    } else {
        &overflow_outs
    };

    // The revocation outputs must consist of one output per ticket
    // commitment.
    let num_revocation_payments = tx.tx_out.len();
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "ticket_outs is non-empty after the check above, and a Vec length below \
                  isize::MAX doubles within usize"
    )]
    if num_revocation_payments * 2 != ticket_outs.len() - 1 {
        let revoke_hash = tx.tx_hash();
        return Err(rule_error(
            RuleErrorKind::BadNumPayees,
            format!(
                "revocation {revoke_hash} makes {num_revocation_payments} payments \
                 when input ticket {ticket_hash} has {} commitments",
                ticket_outs.len() - 1
            ),
        ));
    }

    // Zero vote subsidy since revocations do not produce any subsidy.
    check_ticket_redeemer_commitments_refs(
        ticket_hash,
        ticket_outs,
        tx,
        false,
        0,
        prev_header,
        is_treasury_enabled,
        is_auto_revocations_enabled,
    )
}

/// Verify that the provided schnorr signature and public key were the
/// ones that signed the provided treasury spend transaction (dcrd
/// `verifyTSpendSignature`).  The returned error is not a rule error;
/// the caller converts it.
pub fn verify_tspend_signature(tx: &MsgTx, signature: &[u8], pub_key: &[u8]) -> Result<(), String> {
    // Calculate the signature hash exactly as dcrd does: an empty
    // script, SigHashAll, and input zero.
    let sig_hash =
        dcroxide_txscript::calc_signature_hash_checked(&[], dcroxide_txscript::SIG_HASH_ALL, tx, 0)
            .map_err(|e| format!("CalcSignatureHash: {e}"))?;

    // Lift the signature and public PI key from bytes.  Every caller
    // checks the key against the sanctioned pi keys first and those all
    // parse, so the ParsePubKey text is unreachable.
    let sig = dcroxide_dcrec::secp256k1::schnorr::parse_signature(signature).map_err(|e| {
        format!(
            "ParseSignature: {}",
            schnorr_parse_signature_text(e, signature.len())
        )
    })?;
    let pk = dcroxide_dcrec::secp256k1::schnorr::parse_pub_key(pub_key)
        .map_err(|e| format!("ParsePubKey: {e}"))?;

    // Verify the transaction was properly signed.
    if !sig.verify(&sig_hash, &pk) {
        return Err("Verify failed".into());
    }

    Ok(())
}

/// The description dcrd's `schnorr.ParseSignature` gives its error
/// (dcrec/secp256k1/schnorr/signature.go), which `verifyTSpendSignature`
/// wraps with `%w`.  A dcrd `schnorr.Error` prints that description, where
/// this port's `schnorr::Error` displays the kind name its differential
/// tests compare.
fn schnorr_parse_signature_text(
    err: dcroxide_dcrec::secp256k1::schnorr::Error,
    sig_len: usize,
) -> String {
    use dcroxide_dcrec::secp256k1::schnorr::{Error, SIGNATURE_SIZE};
    match err {
        Error::SigTooShort => {
            format!("malformed signature: too short: {sig_len} < {SIGNATURE_SIZE}")
        }
        Error::SigTooLong => format!("malformed signature: too long: {sig_len} > {SIGNATURE_SIZE}"),
        Error::SigRTooBig => "invalid signature: r >= field prime".into(),
        Error::SigSTooBig => "invalid signature: s >= group order".into(),
        // parse_signature returns no other kind.
        other => format!("{other}"),
    }
}

/// The amount committed by a treasury spend's first output OP_RETURN
/// script (dcrd `extractTreasurySpendCommitAmount`).  The caller MUST
/// have already determined the script is a well-formed treasury spend
/// commitment or this may panic.
fn extract_treasury_spend_commit_amount(script: &[u8]) -> i64 {
    // A treasury spend commitment output is an OP_RETURN script with a
    // 32-byte data push consisting of an 8-byte little-endian amount
    // and a 24-byte random value, so the encoded amount is at offset
    // 2 (1 byte OP_RETURN + 1 byte data push length).
    const START_IDX: usize = 2;
    const END_IDX: usize = START_IDX + 8;
    let mut le = [0u8; 8];
    le.copy_from_slice(&script[START_IDX..END_IDX]);
    i64::from_le_bytes(le)
}

/// A series of checks on the inputs to a treasury spend: the input
/// values are sane and the spend amount commitment in the first
/// output matches the input amount (dcrd `checkTreasurySpendInputs`,
/// new in dcrd 2.2).  The caller MUST have already determined the
/// transaction is a treasury spend or this may panic.
pub fn check_treasury_spend_inputs(msg_tx: &MsgTx) -> Result<(), RuleError> {
    // Assert there is at least one input and one output.
    assert!(
        !msg_tx.tx_in.is_empty() && !msg_tx.tx_out.is_empty(),
        "attempt to check treasury spend inputs on tx {} which does not appear to be a \
         treasury spend ({} inputs, {} outputs)",
        msg_tx.tx_hash(),
        msg_tx.tx_in.len(),
        msg_tx.tx_out.len()
    );

    // Ensure all input amounts are sane.  This is only a fast check
    // for obviously invalid values; the expenditure policy is enforced
    // separately.
    for tx_in in &msg_tx.tx_in {
        let value_in = tx_in.value_in;
        if value_in < 0 {
            return Err(rule_error(
                RuleErrorKind::BadTxInput,
                format!("treasury spend has negative value of {value_in}"),
            ));
        }
        if value_in > dcroxide_stake::MAX_AMOUNT {
            return Err(rule_error(
                RuleErrorKind::BadTxInput,
                format!(
                    "treasury spend value of {value_in} is higher than max allowed value \
                     of {}",
                    dcroxide_stake::MAX_AMOUNT_TEXT
                ),
            ));
        }
    }

    // A valid treasury spend must specify the entire amount the
    // treasury is spending in the first input and commit to that
    // amount in the script of the first output.
    let value_in = msg_tx.tx_in[0].value_in;
    let commitment_amt = extract_treasury_spend_commit_amount(&msg_tx.tx_out[0].pk_script);
    if value_in != commitment_amt {
        return Err(rule_error(
            RuleErrorKind::InvalidTSpendValueIn,
            format!(
                "treasury spend input value {value_in} does not match spend amount \
                 commitment {commitment_amt}"
            ),
        ));
    }

    Ok(())
}

/// Render bytes as the concatenated lowercase hex of Go's `%x` verb.
pub(crate) fn hex_string(bytes: &[u8]) -> String {
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "a byte slice is at most isize::MAX long, so doubling fits in usize"
    )]
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Render hashes the way Go's `%s` prints a `[]chainhash.Hash`:
/// space-separated inside brackets.
fn go_hash_slice_string(hashes: &[Hash]) -> String {
    let mut out = String::from("[");
    for (i, hash) in hashes.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{hash}"));
    }
    out.push(']');
    out
}

/// Perform a series of checks on the inputs to a transaction to ensure
/// they are valid, returning the transaction fee (dcrd
/// `CheckTransactionInputs`).  The transaction MUST have already been
/// sanity checked.  `lookup_entry` stands in for dcrd's
/// `UtxoViewpoint.LookupEntry`.
#[allow(clippy::too_many_arguments)]
pub fn check_transaction_inputs<'a, SP: dcroxide_standalone::SubsidyParams>(
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    tx: &MsgTx,
    tx_height: i64,
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    check_fraud_proof: bool,
    params: &Params,
    prev_header: &dcroxide_wire::BlockHeader,
    is_treasury_enabled: bool,
    is_auto_revocations_enabled: bool,
    subsidy_split_variant: dcroxide_standalone::SubsidySplitVariant,
) -> Result<i64, RuleError> {
    check_transaction_inputs_inner(
        subsidy_cache,
        tx,
        None,
        tx_height,
        lookup_entry,
        None,
        check_fraud_proof,
        params,
        prev_header,
        is_treasury_enabled,
        is_auto_revocations_enabled,
        subsidy_split_variant,
    )
}

/// Inner implementation of [`check_transaction_inputs`] accepting an optional
/// pre-classified `tx_type` and optional pre-resolved per-input UTXO slice so
/// block connection avoids re-classifying every transaction and probing
/// `UtxoView` twice per input.
#[allow(clippy::too_many_arguments)]
fn check_transaction_inputs_inner<'a, SP: dcroxide_standalone::SubsidyParams>(
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    tx: &MsgTx,
    pre_tx_type: Option<dcroxide_stake::TxType>,
    tx_height: i64,
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    resolved_inputs: Option<&[Option<&'a crate::UtxoEntry>]>,
    check_fraud_proof: bool,
    params: &Params,
    prev_header: &dcroxide_wire::BlockHeader,
    is_treasury_enabled: bool,
    is_auto_revocations_enabled: bool,
    subsidy_split_variant: dcroxide_standalone::SubsidySplitVariant,
) -> Result<i64, RuleError> {
    // Fast-path classification from `pre_tx_type` when supplied by block connect.
    let (is_treasury_base, is_treasury_add, is_ticket, is_vote, is_revocation, may_be_tspend) =
        match pre_tx_type {
            Some(tt) => {
                use dcroxide_stake::TxType;
                let has_null_in0 = tx
                    .tx_in
                    .first()
                    .is_some_and(|i| i.previous_out_point.index == u32::MAX);
                let tb = is_treasury_enabled
                    && (tt == TxType::TreasuryBase
                        || (has_null_in0 && dcroxide_standalone::is_treasury_base(tx)));
                (
                    tb,
                    tt == TxType::TAdd,
                    tt == TxType::SStx,
                    tt == TxType::SSGen,
                    tt == TxType::SSRtx,
                    is_treasury_enabled && tt == TxType::TSpend,
                )
            }
            None => (
                is_treasury_enabled && dcroxide_standalone::is_treasury_base(tx),
                dcroxide_stake::is_tadd(tx),
                dcroxide_stake::is_sstx(tx),
                dcroxide_stake::is_ssgen(tx),
                dcroxide_stake::is_ssrtx(tx),
                is_treasury_enabled,
            ),
        };

    // Coinbase transactions have no inputs.
    if !is_treasury_base
        && tx
            .tx_in
            .first()
            .is_some_and(|i| i.previous_out_point.index == u32::MAX)
        && dcroxide_standalone::is_coin_base_tx(tx, is_treasury_enabled)
    {
        return Ok(0);
    }

    if is_ticket {
        check_ticket_purchase_inputs(tx, &lookup_entry)?;
    }
    if is_vote {
        check_vote_inputs(
            subsidy_cache,
            tx,
            tx_height,
            &lookup_entry,
            params,
            prev_header,
            is_treasury_enabled,
            is_auto_revocations_enabled,
            subsidy_split_variant,
        )?;
    }
    if is_revocation {
        check_revocation_inputs(
            tx,
            tx_height,
            &lookup_entry,
            params,
            prev_header,
            is_treasury_enabled,
            is_auto_revocations_enabled,
        )?;
    }

    let req_stake_out_maturity = if is_treasury_enabled {
        i64::from(params.coinbase_maturity)
    } else {
        i64::from(params.sstx_change_maturity)
    };

    let mut is_treasury_spend = false;
    if may_be_tspend
        && let Some((signature, pub_key)) = dcroxide_stake::tspend_signature_and_pub_key(tx)
    {
        is_treasury_spend = true;

        if !params.pi_key_exists(&pub_key) {
            return Err(rule_error(
                RuleErrorKind::UnknownPiKey,
                format!("unknown treasury spend pi key: {}", hex_string(&pub_key)),
            ));
        }

        if let Err(e) = verify_tspend_signature(tx, &signature, &pub_key) {
            return Err(rule_error(
                RuleErrorKind::InvalidPiSignature,
                format!("failed to verify treasury spend signature: {e}"),
            ));
        }
    }

    if is_treasury_spend {
        check_treasury_spend_inputs(tx)?;
    }

    let is_stake_tx = is_ticket
        || is_vote
        || is_revocation
        || is_treasury_add
        || is_treasury_spend
        || is_treasury_base;

    let coinbase_maturity = i64::from(params.coinbase_maturity);
    let mut total_atom_in: i64 = 0;
    let sum_total_atom_in = |total: &mut i64, amount: i64| -> Result<(), RuleError> {
        let (sum, ok) = total.add_signed(amount);
        *total = sum;
        if !ok {
            return Err(rule_error(
                RuleErrorKind::BadTxOutValue,
                "total value of all transaction inputs overflows accumulator",
            ));
        }
        if *total > dcroxide_stake::MAX_AMOUNT {
            return Err(rule_error(
                RuleErrorKind::BadTxOutValue,
                format!(
                    "total value of all transaction inputs is {total} which is higher \
                     than max allowed value of {}",
                    dcroxide_stake::MAX_AMOUNT_TEXT
                ),
            ));
        }
        Ok(())
    };
    for (idx, tx_in) in tx.tx_in.iter().enumerate() {
        if idx == 0 && (is_vote || is_treasury_base || is_treasury_spend) {
            sum_total_atom_in(&mut total_atom_in, tx_in.value_in)?;
            continue;
        }

        let tx_in_outpoint = &tx_in.previous_out_point;
        let tx_in_hash = &tx_in_outpoint.hash;
        let looked_up = match resolved_inputs {
            Some(slice) => slice[idx],
            None => lookup_entry(tx_in_outpoint),
        };
        let utxo_entry = match looked_up {
            Some(e) if !e.is_spent() => e,
            _ => {
                let tx_hash = tx.tx_hash();
                return Err(rule_error(
                    RuleErrorKind::MissingTxOut,
                    format!(
                        "output {tx_in_outpoint} referenced from transaction \
                         {tx_hash}:{idx} either does not exist or has already been spent"
                    ),
                ));
            }
        };

        // Stake transactions are never allowed to spend transactions
        // from the regular or stake tree of the same block.
        if is_stake_tx
            && utxo_entry.block_height() == tx_height
            && !is_sbss_violation(params, tx_height, tx_in_hash)
        {
            let tx_hash = tx.tx_hash();
            return Err(rule_error(
                RuleErrorKind::MissingTxOut,
                format!(
                    "stake transaction input {tx_hash}:{idx} tried to spend output \
                     {tx_in_outpoint} at same height {tx_height}"
                ),
            ));
        }

        // Using zero value outputs as inputs is banned.
        if utxo_entry.amount() == 0 {
            return Err(rule_error(
                RuleErrorKind::ZeroValueOutputSpend,
                format!("tried to spend zero value output from input {tx_in_outpoint}"),
            ));
        }

        // Check fraud proof witness data.
        if check_fraud_proof {
            if tx_in.value_in != utxo_entry.amount() {
                return Err(rule_error(
                    RuleErrorKind::FraudAmountIn,
                    format!(
                        "bad fraud check value in (expected {}, given {}) for txIn {idx}",
                        utxo_entry.amount(),
                        tx_in.value_in
                    ),
                ));
            }
            if i64::from(tx_in.block_height) != utxo_entry.block_height() {
                return Err(rule_error(
                    RuleErrorKind::FraudBlockHeight,
                    format!(
                        "bad fraud check block height (expected {}, given {}) for txIn \
                         {idx}",
                        utxo_entry.block_height(),
                        tx_in.block_height
                    ),
                ));
            }
            if tx_in.block_index != utxo_entry.block_index() {
                return Err(rule_error(
                    RuleErrorKind::FraudBlockIndex,
                    format!(
                        "bad fraud check block index (expected {}, given {}) for txIn \
                         {idx}",
                        utxo_entry.block_index(),
                        tx_in.block_index
                    ),
                ));
            }
        }

        // Ensure the transaction is not spending coins which have not
        // yet reached the required coinbase maturity.
        if utxo_entry.is_coin_base() {
            let origin_height = utxo_entry.block_height();
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "tx_height is a chain height and origin_height a u32 entry height, so \
                          the difference cannot overflow i64"
            )]
            let blocks_since_prev = tx_height - origin_height;
            if blocks_since_prev < coinbase_maturity {
                return Err(rule_error(
                    RuleErrorKind::ImmatureSpend,
                    format!(
                        "tried to spend coinbase transaction {tx_in_hash} from height \
                         {origin_height} at height {tx_height} before required maturity \
                         of {coinbase_maturity} blocks"
                    ),
                ));
            }
        }

        // Transactions that included an expiry may likewise only be
        // spent after coinbase maturity many blocks.
        if utxo_entry.has_expiry() {
            let origin_height = utxo_entry.block_height();
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "tx_height is a chain height and origin_height a u32 entry height, so \
                          the difference cannot overflow i64"
            )]
            let blocks_since_prev = tx_height - origin_height;
            if blocks_since_prev < coinbase_maturity {
                return Err(rule_error(
                    RuleErrorKind::ExpiryTxSpentEarly,
                    format!(
                        "tried to spend transaction {tx_in_hash} including an expiry \
                         from height {origin_height} at height {tx_height} before \
                         required maturity of {coinbase_maturity} blocks"
                    ),
                ));
            }
        }

        // OP_TGEN tagged outputs can only be spent after coinbase
        // maturity many blocks.
        let script_ver = utxo_entry.script_version();
        let pk_script = utxo_entry.pk_script();
        if is_treasury_enabled && dcroxide_stake::is_treasury_gen_script(script_ver, pk_script) {
            let origin_height = utxo_entry.block_height();
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "tx_height is a chain height and origin_height a u32 entry height, so \
                          the difference cannot overflow i64"
            )]
            let blocks_since_prev = tx_height - origin_height;
            if blocks_since_prev < coinbase_maturity {
                return Err(rule_error(
                    RuleErrorKind::ImmatureSpend,
                    format!(
                        "tried to spend OP_TGEN output from tx {tx_in_hash} from height \
                         {origin_height} at height {tx_height} before required maturity \
                         of {coinbase_maturity} blocks"
                    ),
                ));
            }
        }

        // Only votes and revocations may spend OP_SSTX tagged outputs.
        if !(is_vote || is_revocation)
            && dcroxide_stake::is_ticket_purchase_script(script_ver, pk_script)
        {
            return Err(rule_error(
                RuleErrorKind::TxSStxOutSpend,
                format!(
                    "tried to spend OP_SSTX output {tx_in_outpoint} from a transaction \
                     that is not a vote or revocation"
                ),
            ));
        }

        // Treasury adds are never spendable.
        if is_treasury_enabled
            && script_ver == 0
            && pk_script.len() == 1
            && pk_script[0] == dcroxide_txscript::OP_TADD
        {
            return Err(rule_error(
                RuleErrorKind::BadTxInput,
                format!("tried to spend treasury add output {tx_in_outpoint}"),
            ));
        }

        // OP_SSGEN and OP_SSRTX tagged outputs can only be spent after
        // the required stake output maturity.
        if dcroxide_stake::is_revocation_script(script_ver, pk_script)
            || dcroxide_stake::is_vote_script(script_ver, pk_script)
        {
            let origin_height = utxo_entry.block_height();
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "tx_height is a chain height and origin_height a u32 entry height, so \
                          the difference cannot overflow i64"
            )]
            let blocks_since_prev = tx_height - origin_height;
            if blocks_since_prev < req_stake_out_maturity {
                return Err(rule_error(
                    RuleErrorKind::ImmatureSpend,
                    format!(
                        "tried to spend OP_SSGEN or OP_SSRTX output {tx_in_outpoint} \
                         from height {origin_height} at height {tx_height} before \
                         required maturity of {coinbase_maturity} blocks"
                    ),
                ));
            }
        }

        // Ticket change outputs may only be spent after ticket change
        // maturity many blocks.
        if dcroxide_stake::is_stake_change_script(script_ver, pk_script) {
            let origin_height = utxo_entry.block_height();
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "tx_height is a chain height and origin_height a u32 entry height, so \
                          the difference cannot overflow i64"
            )]
            let blocks_since_prev = tx_height - origin_height;
            if blocks_since_prev < i64::from(params.sstx_change_maturity) {
                return Err(rule_error(
                    RuleErrorKind::ImmatureSpend,
                    format!(
                        "tried to spend ticket change output {tx_in_outpoint} from \
                         height {origin_height} at height {tx_height} before required \
                         maturity of {} blocks",
                        params.sstx_change_maturity
                    ),
                ));
            }
        }

        // Ensure the transaction amounts are in range: not negative
        // and no more than the max allowed per transaction, both for
        // each input and for the running total (with overflow checks).
        let origin_tx_atom = utxo_entry.amount();
        if origin_tx_atom < 0 {
            return Err(rule_error(
                RuleErrorKind::BadTxOutValue,
                format!("transaction output has negative value of {origin_tx_atom}"),
            ));
        }
        if origin_tx_atom > dcroxide_stake::MAX_AMOUNT {
            return Err(rule_error(
                RuleErrorKind::BadTxOutValue,
                format!(
                    "transaction output value of {origin_tx_atom} is higher than max \
                     allowed value of {}",
                    dcroxide_stake::MAX_AMOUNT_TEXT
                ),
            ));
        }
        sum_total_atom_in(&mut total_atom_in, origin_tx_atom)?;
    }

    // Calculate the total output amount; overflow and range problems
    // would already have been caught by the sanity checks.
    let mut total_atom_out: i64 = 0;
    for tx_out in &tx.tx_out {
        total_atom_out = total_atom_out.wrapping_add(tx_out.value);
    }

    // Ensure the transaction does not spend more than its inputs.
    if total_atom_in < total_atom_out {
        let tx_hash = tx.tx_hash();
        return Err(rule_error(
            RuleErrorKind::SpendTooHigh,
            format!(
                "total value of all transaction inputs for transaction {tx_hash} is \
                 {total_atom_in} which is less than the amount spent of {total_atom_out}"
            ),
        ));
    }

    Ok(total_atom_in.wrapping_sub(total_atom_out))
}

/// The maximum number of signature operations per block (dcrd
/// `MaxSigOpsPerBlock`).
pub const MAX_SIG_OPS_PER_BLOCK: i64 = 1_000_000 / 200;

/// The number of signature operations for all input and output scripts
/// in the provided transaction, using the quicker but imprecise
/// counting mechanism from the script engine (dcrd `countSigOps` at
/// the 2.2 parity target; the accumulator is a fallible `u32`).
pub fn count_sig_ops(
    tx: &MsgTx,
    is_coin_base: bool,
    is_vote: bool,
    is_treasury_enabled: bool,
) -> Result<u32, RuleError> {
    // Treasurybases do not have any signature operations.
    if is_treasury_enabled && dcroxide_stake::is_treasury_base(tx) {
        return Ok(0);
    }

    // Determine which transaction inputs to consider.  Coinbase
    // transactions and the first input (aka stakebase) of a vote do
    // not have normal input scripts to consider.
    let (tx_in_start_idx, tx_ins): (usize, &[_]) = if is_coin_base {
        (0, &[])
    } else if is_vote && !tx.tx_in.is_empty() {
        (1, &tx.tx_in[1..])
    } else {
        (0, &tx.tx_in[..])
    };

    // Accumulate the signature operations in all relevant inputs.
    let mut total_sig_ops: u32 = 0;
    for (tx_in_idx, tx_in) in tx_ins.iter().enumerate() {
        let num_sig_ops =
            dcroxide_txscript::get_sig_op_count(&tx_in.signature_script, is_treasury_enabled)
                as u32;
        let ok;
        (total_sig_ops, ok) = total_sig_ops.add_unsigned(num_sig_ops);
        if !ok {
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "tx_ins is tx.tx_in minus at most its first element, so index + \
                          tx_in_start_idx < tx.tx_in.len()"
            )]
            return Err(rule_error(
                RuleErrorKind::TooManySigOps,
                format!(
                    "input {}:{} signature script causes signature operation count to \
                     overflow",
                    tx.tx_hash(),
                    tx_in_idx + tx_in_start_idx
                ),
            ));
        }
    }

    // Accumulate the signature operations in all outputs.
    for (tx_out_idx, tx_out) in tx.tx_out.iter().enumerate() {
        let num_sig_ops =
            dcroxide_txscript::get_sig_op_count(&tx_out.pk_script, is_treasury_enabled) as u32;
        let ok;
        (total_sig_ops, ok) = total_sig_ops.add_unsigned(num_sig_ops);
        if !ok {
            return Err(rule_error(
                RuleErrorKind::TooManySigOps,
                format!(
                    "output {}:{tx_out_idx} public key script causes signature operation \
                     count to overflow",
                    tx.tx_hash()
                ),
            ));
        }
    }

    Ok(total_sig_ops)
}

/// The number of signature operations in the block as the contextual
/// block check accumulates them ([`check_block_sig_ops`], dcrd
/// `checkBlockContext`, `validate.go:2378-2408`): [`count_sig_ops`] of
/// each regular and then each stake transaction, with the coinbase and
/// vote flags that check gives it, summed in a `u32`.  No limit is
/// applied.  `None` where an accumulator overflows, the transaction's
/// own inside [`count_sig_ops`] or the block's, as that check's does.
///
/// Neither can overflow for a block within the wire protocol's size
/// limit, which the chain checks before the contextual check: a script
/// byte adds at most `MAX_PUB_KEYS_PER_MULTI_SIG`, 20, so such a block
/// has fewer than 27 million.
///
/// This is the count a block that was hashed before it reached the
/// chain carries ([`crate::blockhashes::HashedBlock`]), made on the
/// thread that hashed it, for each answer the treasury agenda query can
/// give.
pub(crate) fn count_block_sig_ops_by_tree(
    block: &MsgBlock,
    tx_types: Option<&crate::blockhashes::BlockTxTypes>,
    is_treasury_enabled: bool,
) -> (Option<u32>, Option<u32>) {
    let reg = sum_sig_op_counts(block.transactions.iter().enumerate().map(|(i, tx)| {
        let is_coin_base = dcroxide_standalone::is_coin_base_tx(tx, is_treasury_enabled);
        let is_ssgen = match tx_types {
            Some(tt) => tt.regular()[i] == dcroxide_stake::TxType::SSGen,
            None => dcroxide_stake::is_ssgen(tx),
        };
        count_sig_ops(tx, is_coin_base, is_ssgen, is_treasury_enabled).ok()
    }));
    let stake = sum_sig_op_counts(block.stransactions.iter().enumerate().map(|(i, tx)| {
        let is_coin_base = dcroxide_standalone::is_coin_base_tx(tx, is_treasury_enabled);
        let is_ssgen = match tx_types {
            Some(tt) => tt.stake()[i] == dcroxide_stake::TxType::SSGen,
            None => dcroxide_stake::is_ssgen(tx),
        };
        count_sig_ops(tx, is_coin_base, is_ssgen, is_treasury_enabled).ok()
    }));
    (reg, stake)
}

#[cfg(test)]
pub(crate) fn count_block_sig_ops(block: &MsgBlock, is_treasury_enabled: bool) -> Option<u32> {
    let (reg, stake) = count_block_sig_ops_by_tree(block, None, is_treasury_enabled);
    reg?.checked_add(stake?)
}

/// The sum of the counts of a block's transactions in a `u32`, `None`
/// when a count is `None` or the sum overflows.
pub(crate) fn sum_sig_op_counts(counts: impl IntoIterator<Item = Option<u32>>) -> Option<u32> {
    counts
        .into_iter()
        .try_fold(0u32, |total, count| total.checked_add(count?))
}

/// The limit on a block's signature operations, as the contextual block
/// check applies it (dcrd `checkBlockContext`, `validate.go:2378-2408`).
///
/// `counted` are the block's counts when it arrived with them
/// ([`crate::blockhashes::HashedBlock`]), which must be this very
/// block's.  When the count for the agenda answer `is_treasury_enabled`
/// is within the limit, the check's own count would pass and is not
/// made: its running sum never exceeds the sum it ends on, which is
/// that count, and no accumulator overflows on the way, or the count
/// would be `None`.  In every other case, and for every block that
/// arrived without counts, the check counts the block itself
/// ([`check_block_sig_ops`]), so a block over the limit, or whose count
/// overflows, fails at the same transaction with the same error and
/// text whether or not it arrived counted.
pub(crate) fn check_block_sig_op_limit(
    block: &MsgBlock,
    counted: Option<&crate::blockhashes::BlockSigOps>,
    is_treasury_enabled: bool,
) -> Result<(), RuleError> {
    if let Some(counted) = counted {
        counted.assert_for(block);
        if sig_op_count_is_within_limit(counted.get(is_treasury_enabled)) {
            return Ok(());
        }
    }
    check_block_sig_ops(block, is_treasury_enabled).map(drop)
}

/// Whether a block's carried count says that the contextual check's own
/// count of it would pass: a count, and one no greater than
/// [`MAX_SIG_OPS_PER_BLOCK`].  A count that overflowed is none, and is
/// not.
pub(crate) fn sig_op_count_is_within_limit(count: Option<u32>) -> bool {
    count.is_some_and(|total| i64::from(total) <= MAX_SIG_OPS_PER_BLOCK)
}

/// The contextual block check's count of the block's signature
/// operations, which fails the block on the first transaction that
/// overflows an accumulator or takes the sum over the limit (dcrd
/// `checkBlockContext`, `validate.go:2378-2408`), and otherwise returns
/// the sum.
pub(crate) fn check_block_sig_ops(
    block: &MsgBlock,
    is_treasury_enabled: bool,
) -> Result<u32, RuleError> {
    #[cfg(test)]
    crate::blockhashes::SIG_OP_LOOPS.set(crate::blockhashes::SIG_OP_LOOPS.get().wrapping_add(1));
    let mut total_sig_ops: u32 = 0;
    for tx in block.transactions.iter().chain(&block.stransactions) {
        let is_coin_base = dcroxide_standalone::is_coin_base_tx(tx, is_treasury_enabled);
        let is_ssgen = dcroxide_stake::is_ssgen(tx);
        let num_sig_ops = count_sig_ops(tx, is_coin_base, is_ssgen, is_treasury_enabled)?;
        let ok;
        (total_sig_ops, ok) = total_sig_ops.add_unsigned(num_sig_ops);
        if !ok {
            return Err(rule_error(
                RuleErrorKind::TooManySigOps,
                format!(
                    "tx {} causes block signature operation count to overflow",
                    tx.tx_hash()
                ),
            ));
        }
        if i64::from(total_sig_ops) > MAX_SIG_OPS_PER_BLOCK {
            return Err(rule_error(
                RuleErrorKind::TooManySigOps,
                format!(
                    "block contains too many signature operations - got \
                     {total_sig_ops}, max {MAX_SIG_OPS_PER_BLOCK}"
                ),
            ));
        }
    }
    Ok(total_sig_ops)
}

/// The number of signature operations for all input transactions of
/// the pay-to-script-hash type, using the precise counting mechanism
/// from the script engine (dcrd `countP2SHSigOps` at 2.2).
pub fn count_p2sh_sig_ops<'a>(
    tx: &MsgTx,
    is_coin_base: bool,
    is_vote: bool,
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    is_treasury_enabled: bool,
) -> Result<u32, RuleError> {
    count_p2sh_sig_ops_inner(
        tx,
        is_coin_base,
        is_vote,
        None,
        lookup_entry,
        None,
        is_treasury_enabled,
    )
}

fn count_p2sh_sig_ops_inner<'a>(
    tx: &MsgTx,
    is_coin_base: bool,
    is_vote: bool,
    pre_tx_type: Option<dcroxide_stake::TxType>,
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    resolved_inputs: Option<&[Option<&'a crate::UtxoEntry>]>,
    is_treasury_enabled: bool,
) -> Result<u32, RuleError> {
    // Coinbase transactions have no interesting inputs.
    if is_coin_base {
        return Ok(0);
    }
    // Treasury spends and treasurybases likewise have no P2SH inputs
    // once recognized under the active treasury agenda.
    let skip_treasury = if is_treasury_enabled {
        match pre_tx_type {
            Some(tt) => matches!(
                tt,
                dcroxide_stake::TxType::TSpend | dcroxide_stake::TxType::TreasuryBase
            ),
            None => dcroxide_stake::is_tspend(tx) || dcroxide_stake::is_treasury_base(tx),
        }
    } else {
        false
    };
    if skip_treasury {
        return Ok(0);
    }

    // The first input (aka stakebase) of votes has no P2SH inputs.
    let (tx_in_start_idx, tx_ins): (usize, &[_]) = if is_vote && !tx.tx_in.is_empty() {
        (1, &tx.tx_in[1..])
    } else {
        (0, &tx.tx_in[..])
    };

    // Accumulate the signature operations from all pay-to-script-hash
    // inputs.
    let mut total_sig_ops: u32 = 0;
    for (tx_in_index, tx_in) in tx_ins.iter().enumerate() {
        // Ensure the referenced input transaction is available.
        let tx_in_outpoint = &tx_in.previous_out_point;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "tx_ins is tx.tx_in minus at most its first element, so tx_in_index + tx_in_start_idx < tx.tx_in.len()"
        )]
        let orig_idx = tx_in_index + tx_in_start_idx;
        let looked_up = match resolved_inputs {
            Some(slice) => slice[orig_idx],
            None => lookup_entry(tx_in_outpoint),
        };
        let utxo_entry = match looked_up {
            Some(e) if !e.is_spent() => e,
            _ => {
                return Err(rule_error(
                    RuleErrorKind::MissingTxOut,
                    format!(
                        "output {tx_in_outpoint} referenced from transaction {}:{} \
                         either does not exist or has already been spent",
                        tx.tx_hash(),
                        orig_idx
                    ),
                ));
            }
        };

        // Skip inputs that aren't pay-to-script-hash.
        let pk_script = utxo_entry.pk_script();
        if !dcroxide_txscript::is_pay_to_script_hash(pk_script) {
            continue;
        }

        // Count the precise number of signature operations in the
        // referenced public key script.
        let num_sig_ops = dcroxide_txscript::get_precise_sig_op_count(
            &tx_in.signature_script,
            pk_script,
            is_treasury_enabled,
        ) as u32;
        let ok;
        (total_sig_ops, ok) = total_sig_ops.add_unsigned(num_sig_ops);
        if !ok {
            return Err(rule_error(
                RuleErrorKind::TooManySigOps,
                format!(
                    "output {tx_in_outpoint} public key script causes signature \
                     operations count to overflow"
                ),
            ));
        }
    }

    Ok(total_sig_ops)
}

/// The total number of signature operations for the transaction —
/// input and output scripts plus any redeemed pay-to-script-hash
/// inputs (dcrd `CountTotalSigOps`, new in dcrd 2.2).
pub fn count_total_sig_ops<'a>(
    tx: &MsgTx,
    is_coin_base: bool,
    is_vote: bool,
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    is_treasury_enabled: bool,
) -> Result<u32, RuleError> {
    // Count the number of regular signature operations.
    let num_sig_ops = count_sig_ops(tx, is_coin_base, is_vote, is_treasury_enabled)?;

    // Count the number of precise pay-to-script-hash signature
    // operations.
    let num_p2sh_sig_ops =
        count_p2sh_sig_ops(tx, is_coin_base, is_vote, lookup_entry, is_treasury_enabled)?;

    // Ensure the combined total does not overflow.
    let (total_sig_ops, ok) = num_sig_ops.add_unsigned(num_p2sh_sig_ops);
    if !ok {
        return Err(rule_error(
            RuleErrorKind::TooManySigOps,
            format!("tx {} total signature operations overflow", tx.tx_hash()),
        ));
    }

    Ok(total_sig_ops)
}

/// Ensure no vote in the given transactions spends more subsidy than
/// allowed for the height being voted on (dcrd
/// `checkStakeBaseAmounts`).
pub fn check_stake_base_amounts<'a, SP: dcroxide_standalone::SubsidyParams>(
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    height: i64,
    txs: &[MsgTx],
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    subsidy_split_variant: dcroxide_standalone::SubsidySplitVariant,
) -> Result<(), RuleError> {
    check_and_sum_stake_base_amounts(
        subsidy_cache,
        height,
        txs,
        lookup_entry,
        subsidy_split_variant,
    )
    .map(|_| ())
}

/// Combined single-pass equivalent of [`check_stake_base_amounts`] and
/// [`get_stake_base_amounts`]: verifies every vote's individual subsidy
/// limit while accumulating the block's total stakebase subsidy, looking
/// up each vote's ticket UTXO and computing the per-vote subsidy once.
pub(crate) fn check_and_sum_stake_base_amounts<'a, SP: dcroxide_standalone::SubsidyParams>(
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    height: i64,
    txs: &[MsgTx],
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    subsidy_split_variant: dcroxide_standalone::SubsidySplitVariant,
) -> Result<i64, RuleError> {
    let mut cached_subsidy: Option<i64> = None;
    let mut total_inputs: i64 = 0;
    let mut total_outputs: i64 = 0;
    for tx in txs {
        if !dcroxide_stake::is_ssgen(tx) {
            continue;
        }

        // Ensure the ticket input is available.
        let tx_in_outpoint = &tx.tx_in[1].previous_out_point;
        let Some(utxo_entry) = lookup_entry(tx_in_outpoint) else {
            return Err(rule_error(
                RuleErrorKind::TicketUnavailable,
                format!(
                    "couldn't find input tx {} for stakebase amounts check",
                    tx_in_outpoint.hash
                ),
            ));
        };
        let origin_tx_atom = utxo_entry.amount();

        // Sum up the outputs.
        let mut tx_outputs: i64 = 0;
        for out in &tx.tx_out {
            tx_outputs = tx_outputs.wrapping_add(out.value);
        }
        let difference = tx_outputs.wrapping_sub(origin_tx_atom);

        // Subsidy aligns with the height being voted on, not with the
        // height of the current block.
        let calc_subsidy = *cached_subsidy.get_or_insert_with(|| {
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "height is a u32 header height widened to i64, so - 1 cannot overflow"
            )]
            subsidy_cache.calc_stake_vote_subsidy_v3(height - 1, subsidy_split_variant)
        });
        if difference > calc_subsidy {
            return Err(rule_error(
                RuleErrorKind::SSGenSubsidy,
                format!(
                    "ssgen tx {} spent more than allowed (spent {difference}, allowed \
                     {calc_subsidy})",
                    tx.tx_hash()
                ),
            ));
        }

        total_inputs = total_inputs.wrapping_add(origin_tx_atom);
        total_outputs = total_outputs.wrapping_add(tx_outputs);
    }

    Ok(total_outputs.wrapping_sub(total_inputs))
}

/// The total amount given as subsidy from the collective stakebase
/// transactions (votes) within a block (dcrd `getStakeBaseAmounts`).
pub fn get_stake_base_amounts<'a>(
    txs: &[MsgTx],
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
) -> Result<i64, RuleError> {
    let mut total_inputs: i64 = 0;
    let mut total_outputs: i64 = 0;
    for tx in txs {
        if !dcroxide_stake::is_ssgen(tx) {
            continue;
        }

        // Ensure the ticket input is available.
        let tx_in_outpoint = &tx.tx_in[1].previous_out_point;
        let Some(utxo_entry) = lookup_entry(tx_in_outpoint) else {
            return Err(rule_error(
                RuleErrorKind::TicketUnavailable,
                format!(
                    "couldn't find input tx {} for stakebase amounts get",
                    tx_in_outpoint.hash
                ),
            ));
        };
        total_inputs = total_inputs.wrapping_add(utxo_entry.amount());
        for out in &tx.tx_out {
            total_outputs = total_outputs.wrapping_add(out.value);
        }
    }

    Ok(total_outputs.wrapping_sub(total_inputs))
}

/// Whether duplicate transaction hash checking is performed; disabled
/// in dcrd since the unique coinbase heights already prevent
/// collisions in practice (dcrd `checkForDuplicateHashes`).
const CHECK_FOR_DUPLICATE_HASHES: bool = false;

/// Prevent duplicate transaction hashes from overwriting unspent
/// outputs (dcrd `checkDupTxs`); a no-op at this dcrd version per
/// `CHECK_FOR_DUPLICATE_HASHES`.
pub fn check_dup_txs<'a>(
    txs: &[MsgTx],
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    tree: i8,
) -> Result<(), RuleError> {
    if !CHECK_FOR_DUPLICATE_HASHES {
        return Ok(());
    }

    // Duplicate transaction outputs are only allowed if the previous
    // transaction output is spent.
    for tx in txs {
        let mut outpoint = OutPoint {
            hash: tx.tx_hash(),
            index: 0,
            tree,
        };
        for tx_out_idx in 0..tx.tx_out.len() {
            outpoint.index = tx_out_idx as u32;
            if let Some(entry) = lookup_entry(&outpoint)
                && !entry.is_spent()
            {
                return Err(rule_error(
                    RuleErrorKind::OverwriteTx,
                    format!(
                        "tried to overwrite transaction output {outpoint} at block \
                             height {} that is not spent",
                        entry.block_height()
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// The maximum number of revocations per block (dcrd
/// `maxRevocationsPerBlock`).
const MAX_REVOCATIONS_PER_BLOCK: i64 = 255;

/// The maximum number of treasury add transactions per block (dcrd
/// `MaxTAddsPerBlock`).
pub const MAX_TADDS_PER_BLOCK: i64 = 20;

/// Determine the agenda flags to use when checking transactions for
/// the block AFTER the given node (dcrd `determineCheckTxFlags`).
pub fn determine_check_tx_flags(
    view: &impl FullChainView,
    prev_height: Option<i64>,
    params: &Params,
) -> Result<AgendaFlags, RuleError> {
    let treasury = crate::agendas::is_treasury_agenda_active(view, prev_height, params)?;
    let explicit =
        crate::agendas::is_explicit_ver_upgrades_agenda_active(view, prev_height, params)?;
    let auto_rev = crate::agendas::is_auto_revocations_agenda_active(view, prev_height, params)?;
    let split = crate::agendas::is_subsidy_split_agenda_active(view, prev_height, params)?;
    let split_r2 = crate::agendas::is_subsidy_split_r2_agenda_active(view, prev_height, params)?;

    let mut flags = AgendaFlags::default();
    if treasury {
        flags = flags.with(AgendaFlags::TREASURY_ENABLED);
    }
    if explicit {
        flags = flags.with(AgendaFlags::EXPLICIT_VER_UPGRADES);
    }
    if auto_rev {
        flags = flags.with(AgendaFlags::AUTO_REVOCATIONS_ENABLED);
    }
    if split {
        flags = flags.with(AgendaFlags::SUBSIDY_SPLIT_ENABLED);
    }
    if split_r2 {
        flags = flags.with(AgendaFlags::SUBSIDY_SPLIT_R2_ENABLED);
    }
    Ok(flags)
}

/// Perform the validation checks on the block which depend on having
/// the full block data for all of its ancestors available (dcrd
/// `checkBlockContext`, `validate.go:2080-2534`).  The parent stake node
/// is required once the stake validation height is reached unless
/// `fast_add` is set.  dcrd's recent-context-checks short circuit lives
/// with its callers in `process.rs` (`Chain::recent_context_checks`);
/// its recent merkle checks are `merkle_checks`, which the vector
/// replays pass as a [`NoMerkleCheckCache`].
#[allow(clippy::too_many_arguments)]
pub fn check_block_context(
    view: &impl FullChainView,
    block: &MsgBlock,
    prev_height: Option<i64>,
    fast_add: bool,
    no_pow_check: bool,
    parent_pool_size: u32,
    parent_final_state: [u8; 6],
    parent_stake_node: Option<&dcroxide_stake::ticketnode::Node>,
    merkle_checks: &mut impl MerkleCheckCache,
    params: &Params,
) -> Result<(), RuleError> {
    check_block_context_with_hash(
        view,
        block,
        None,
        None,
        None,
        None,
        prev_height,
        fast_add,
        no_pow_check,
        parent_pool_size,
        parent_final_state,
        parent_stake_node,
        merkle_checks,
        params,
    )
}

/// [`check_block_context`] given the block's hash when the caller holds
/// it, which must be the hash of this very block's header (dcrd
/// `checkBlockContext` reads `block.Hash()`, `validate.go:2111`, the
/// hash its `dcrutil.Block` computed as the block was wrapped).  The
/// hash in hand is the key of the recent merkle checks and, where the
/// version 1 proof of work applies, the hash compared with the target;
/// without one the header is hashed for each.
///
/// `sig_ops` are the block's counts of signature operations when it
/// arrived with them (`crate::blockhashes::HashedBlock`), which must be
/// this very block's.  They are read at the point where the check
/// counts, and nowhere else ([`check_block_sig_op_limit`]).
///
/// `tx_types` is the classification of the block's transactions when
/// the caller holds it (`crate::blockhashes::BlockTxTypes`), which must
/// be this very block's; without it the block is classified here, once,
/// where dcrd classifies each transaction in `checkTransactionContext`
/// and again in this check's own loops.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_block_context_with_hash(
    view: &impl FullChainView,
    block: &MsgBlock,
    block_hash: Option<&Hash>,
    sig_ops: Option<&crate::blockhashes::BlockSigOps>,
    tx_types: Option<&crate::blockhashes::BlockTxTypes>,
    reg_outputs_stake_op_clean: Option<(bool, bool)>,
    prev_height: Option<i64>,
    fast_add: bool,
    no_pow_check: bool,
    parent_pool_size: u32,
    parent_final_state: [u8; 6],
    parent_stake_node: Option<&dcroxide_stake::ticketnode::Node>,
    merkle_checks: &mut impl MerkleCheckCache,
    params: &Params,
) -> Result<(), RuleError> {
    // The genesis block is valid by definition.
    let Some(prev_height) = prev_height else {
        return Ok(());
    };

    let header = &block.header;
    if let Some(block_hash) = block_hash {
        debug_assert_block_hash(header, block_hash);
    }

    // Perform all block header related validation checks that depend
    // on having the full block data for all of its ancestors.
    check_block_header_context_with_hash(
        view,
        header,
        block_hash,
        Some(prev_height),
        fast_add,
        no_pow_check,
        parent_pool_size,
        parent_final_state,
        params,
    )?;

    // The calculated merkle root(s) of the transaction trees must match
    // the associated entries in the header.  This must come before any
    // further check of the block data, to ensure the data being
    // validated is actually the data for the claimed header.  There is
    // no need to check them again once they have been proven valid; a
    // pass is recorded even if a later check fails, as in dcrd
    // (`validate.go:2125-2143`).
    let block_hash = match block_hash {
        Some(block_hash) => *block_hash,
        None => header.block_hash(),
    };
    if !merkle_checks.contains(&block_hash) {
        check_merkle_roots_context(view, block, prev_height, params)?;
        merkle_checks.put(block_hash);
    }

    let check_tx_flags = determine_check_tx_flags(view, Some(prev_height), params)?;
    let is_treasury_enabled = check_tx_flags.is_treasury_enabled();
    let is_auto_revocations_enabled = check_tx_flags.is_auto_revocations_enabled();

    // The first transaction in a block must be a coinbase.
    if !dcroxide_standalone::is_coin_base_tx(&block.transactions[0], is_treasury_enabled) {
        return Err(rule_error(
            RuleErrorKind::FirstTxNotCoinbase,
            "first transaction in block is not a coinbase",
        ));
    }

    // The coinbase (and the treasurybase under the treasury agenda)
    // must commit to the block height.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "prev_height is a u32 header height widened to i64, so + 1 cannot overflow"
    )]
    let block_height = prev_height + 1;
    check_coinbase_unique_height(block_height, block, is_treasury_enabled)?;
    if is_treasury_enabled {
        if block.stransactions.is_empty()
            || !dcroxide_standalone::is_treasury_base(&block.stransactions[0])
        {
            return Err(rule_error(
                RuleErrorKind::FirstTxNotTreasurybase,
                "first transaction in stake tree is not a treasurybase",
            ));
        }
        check_treasurybase_unique_height(block_height, block)?;
    }

    // Each transaction's type, read by the checks of both trees below:
    // the caller's, or classified here once.
    let classified;
    let tx_types = match tx_types {
        Some(tx_types) => {
            tx_types.assert_for(block);
            tx_types
        }
        None => {
            classified = crate::blockhashes::BlockTxTypes::compute(block);
            &classified
        }
    };

    // Contextual per-transaction checks over the regular tree, plus
    // the second-coinbase and misplaced-stake-transaction rules.
    let skip_reg_stake_op_check = reg_outputs_stake_op_clean.is_some_and(|(inactive, active)| {
        if is_treasury_enabled {
            active
        } else {
            inactive
        }
    });
    for (tx_idx, (tx, &tx_type)) in block
        .transactions
        .iter()
        .zip(tx_types.regular())
        .enumerate()
    {
        check_transaction_context_typed_inner(
            tx,
            tx_type,
            params,
            check_tx_flags,
            skip_reg_stake_op_check,
        )?;
        if tx_idx > 0 && dcroxide_standalone::is_coin_base_tx(tx, is_treasury_enabled) {
            return Err(rule_error(
                RuleErrorKind::MultipleCoinbases,
                format!("block contains second coinbase at index {tx_idx}"),
            ));
        }
        if tx_type != dcroxide_stake::TxType::Regular {
            return Err(rule_error(
                RuleErrorKind::StakeTxInRegularTree,
                format!(
                    "block contains a stake transaction in the regular transaction \
                     tree at index {tx_idx}"
                ),
            ));
        }
    }

    // Contextual per-transaction checks over the stake tree plus the
    // second-treasurybase rule.
    for (tx_idx, (stx, &tx_type)) in block.stransactions.iter().zip(tx_types.stake()).enumerate() {
        check_transaction_context_typed(stx, tx_type, params, check_tx_flags)?;
        if tx_idx > 0 && is_treasury_enabled && dcroxide_standalone::is_treasury_base(stx) {
            return Err(rule_error(
                RuleErrorKind::MultipleTreasurybases,
                format!("block contains second treasurybase at index {tx_idx}"),
            ));
        }
    }

    // Tally the stake transactions by type, enforcing the vote target
    // block and collecting yes votes and treasury spends.
    let stake_validation_height = params.stake_validation_height as u32;
    let mut total_tickets: i64 = 0;
    let mut total_votes: i64 = 0;
    let mut total_revocations: i64 = 0;
    let mut total_treasury_add: i64 = 0;
    let mut total_treasury_spend: i64 = 0;
    let mut total_treasurybase: i64 = 0;
    let mut total_yes_votes: i64 = 0;
    let mut treasury_spend_txns: Vec<&MsgTx> = Vec::new();
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "each tally counts at most one per stake transaction, so at most \
                  block.stransactions.len()"
    )]
    for (tx_idx, (stx, &tx_type)) in block.stransactions.iter().zip(tx_types.stake()).enumerate() {
        if tx_type == dcroxide_stake::TxType::Regular {
            return Err(rule_error(
                RuleErrorKind::RegTxInStakeTree,
                format!(
                    "block contains regular transaction in stake transaction tree at \
                     index {tx_idx}"
                ),
            ));
        }
        match tx_type {
            dcroxide_stake::TxType::SStx => total_tickets += 1,
            dcroxide_stake::TxType::SSGen => {
                total_votes += 1;
                if header.height >= stake_validation_height {
                    let (voted_hash, voted_height) = dcroxide_stake::ssgen_block_voted_on(stx);
                    if voted_hash != header.prev_block
                        || voted_height != header.height.wrapping_sub(1)
                    {
                        return Err(rule_error(
                            RuleErrorKind::VotesOnWrongBlock,
                            format!(
                                "vote {} at index {tx_idx} is for parent block \
                                 {voted_hash} (height {voted_height}) versus expected \
                                 parent block {} (height {})",
                                stx.tx_hash(),
                                header.prev_block,
                                header.height.wrapping_sub(1)
                            ),
                        ));
                    }
                    if vote_bits_approve_parent(dcroxide_stake::ssgen_vote_bits(stx)) {
                        total_yes_votes += 1;
                    }
                }
            }
            dcroxide_stake::TxType::SSRtx => total_revocations += 1,
            _ => {}
        }
        if is_treasury_enabled {
            match tx_type {
                dcroxide_stake::TxType::TAdd => total_treasury_add += 1,
                dcroxide_stake::TxType::TSpend => {
                    total_treasury_spend += 1;
                    treasury_spend_txns.push(stx);
                }
                dcroxide_stake::TxType::TreasuryBase => total_treasurybase += 1,
                _ => {}
            }
        }
    }

    // The number of treasury adds is bounded.
    if total_treasury_add > MAX_TADDS_PER_BLOCK {
        return Err(rule_error(
            RuleErrorKind::TooManyTAdds,
            format!(
                "block contains {total_treasury_add} treasury adds which exceeds the \
                 maximum allowed amount of {MAX_TADDS_PER_BLOCK}"
            ),
        ));
    }

    // Every stake transaction must be accounted for by the tallies.
    let num_stake_tx = block.stransactions.len() as i64;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "the six tallies together count at most block.stransactions.len()"
    )]
    let expected_num_stake_tx = total_tickets
        + total_votes
        + total_revocations
        + total_treasury_add
        + total_treasury_spend
        + total_treasurybase;
    if num_stake_tx != expected_num_stake_tx {
        return Err(rule_error(
            RuleErrorKind::NonstandardStakeTx,
            format!(
                "block contains an unexpected number of stake transactions (contains \
                 {num_stake_tx}, expected {expected_num_stake_tx})"
            ),
        ));
    }

    // The header vote commitment must match, and once stake validation
    // begins the header approval bit must agree with the vote tally.
    if i64::from(header.voters) != total_votes {
        return Err(rule_error(
            RuleErrorKind::VotesMismatch,
            format!(
                "block header commitment to {} votes does not match {total_votes} \
                 contained in the block",
                header.voters
            ),
        ));
    }
    if header.height >= stake_validation_height {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "0 <= total_yes_votes <= total_votes"
        )]
        let total_no_votes = total_votes - total_yes_votes;
        let header_approves = header_approves_parent(header);
        let votes_approve = total_yes_votes > total_no_votes;
        if header_approves != votes_approve {
            return Err(rule_error(
                RuleErrorKind::IncongruentVotebit,
                format!(
                    "block header commitment to previous block approval does not match \
                     votes (header claims: {header_approves}, votes: {votes_approve})"
                ),
            ));
        }
    }

    // Only tickets, treasury adds, and treasurybases are allowed
    // before stake validation begins.
    if header.height < stake_validation_height {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "the tallies together count at most block.stransactions.len()"
        )]
        let num_expected = total_tickets + total_treasury_add + total_treasurybase;
        if num_stake_tx != num_expected {
            return Err(rule_error(
                RuleErrorKind::InvalidEarlyStakeTx,
                format!(
                    "block contains disallowed stake transactions before stake \
                     validation height {stake_validation_height} (total: \
                     {num_stake_tx}, expected {num_expected})"
                ),
            ));
        }
    }

    // The number of revocations is bounded and must match the header
    // commitment.
    if total_revocations > MAX_REVOCATIONS_PER_BLOCK {
        return Err(rule_error(
            RuleErrorKind::TooManyRevocations,
            format!(
                "block contains {total_revocations} revocations which exceeds the \
                 maximum allowed amount of {MAX_REVOCATIONS_PER_BLOCK}"
            ),
        ));
    }
    if i64::from(header.revocations) != total_revocations {
        return Err(rule_error(
            RuleErrorKind::RevocationsMismatch,
            format!(
                "block header commitment to {} revocations does not match \
                 {total_revocations} contained in the block",
                header.revocations
            ),
        ));
    }

    // The number of signature operations must not overflow the
    // accumulator and be less than the maximum allowed per block.  A
    // block handed in with its counts is counted here only when the
    // count its treasury agenda answer selects is over the limit.
    check_block_sig_op_limit(block, sig_ops, is_treasury_enabled)?;

    // The header's claimed size must not exceed the agenda-driven
    // maximum block size.  Checked even on the fast-add path: dcrd
    // exempted it until `ead8ba7a`, which moved this and the merkle
    // roots above the `BFFastAdd` gate because the hashing is now cheap
    // enough that keeping them costs little and dropping them invites
    // harassment during initial sync.  (The merkle roots have since
    // moved up again, to right after the header checks above.)
    let max_block_size = crate::agendas::max_block_size(view, Some(prev_height), params)?;
    let serialized_size = i64::from(header.size);
    if serialized_size > max_block_size {
        return Err(rule_error(
            RuleErrorKind::BlockTooBig,
            format!(
                "serialized block is too big - got {serialized_size}, max \
                 {max_block_size}"
            ),
        ));
    }

    if !fast_add {
        // All transactions must be finalized, relative to the past
        // median time once the LN features agenda is active.
        let mut block_time = i64::from(header.timestamp);
        let ln_features_active =
            crate::agendas::is_ln_features_agenda_active(view, Some(prev_height), params)?;
        if ln_features_active {
            block_time = crate::stakever::calc_past_median_time(
                &crate::sequencelock::AsVersionView(view),
                prev_height,
            );
        }
        for tx in &block.transactions {
            if !is_finalized_transaction(tx, block_height, block_time) {
                return Err(rule_error(
                    RuleErrorKind::UnfinalizedTx,
                    format!(
                        "block contains unfinalized regular transaction {}",
                        tx.tx_hash()
                    ),
                ));
            }
        }
        for stx in &block.stransactions {
            if !is_finalized_transaction(stx, block_height, block_time) {
                return Err(rule_error(
                    RuleErrorKind::UnfinalizedTx,
                    format!(
                        "block contains unfinalized stake transaction {}",
                        stx.tx_hash()
                    ),
                ));
            }
        }

        // Once stake validation begins, votes and revocations must
        // redeem tickets per the parent's lottery.
        if header.height >= stake_validation_height {
            let parent_stake_node = parent_stake_node
                .expect("parent stake node required at or above stake validation height");
            let mut vote_stack = [Hash::ZERO; 16];
            let mut vote_len = 0usize;
            let mut vote_overflow: Vec<Hash> = Vec::new();
            let mut rev_stack = [Hash::ZERO; 16];
            let mut rev_len = 0usize;
            let mut rev_overflow: Vec<Hash> = Vec::new();
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "len increments are guarded by len < 16"
            )]
            for (stx, &tx_type) in block.stransactions.iter().zip(tx_types.stake()) {
                match tx_type {
                    dcroxide_stake::TxType::SSGen => {
                        let h = stx.tx_in[1].previous_out_point.hash;
                        if vote_overflow.is_empty() && vote_len < vote_stack.len() {
                            vote_stack[vote_len] = h;
                            vote_len += 1;
                        } else {
                            if vote_overflow.is_empty() {
                                vote_overflow.extend_from_slice(&vote_stack[..vote_len]);
                            }
                            vote_overflow.push(h);
                        }
                    }
                    dcroxide_stake::TxType::SSRtx => {
                        let h = stx.tx_in[0].previous_out_point.hash;
                        if rev_overflow.is_empty() && rev_len < rev_stack.len() {
                            rev_stack[rev_len] = h;
                            rev_len += 1;
                        } else {
                            if rev_overflow.is_empty() {
                                rev_overflow.extend_from_slice(&rev_stack[..rev_len]);
                            }
                            rev_overflow.push(h);
                        }
                    }
                    _ => {}
                }
            }
            let vote_hashes: &[Hash] = if vote_overflow.is_empty() {
                &vote_stack[..vote_len]
            } else {
                &vote_overflow
            };
            let rev_hashes: &[Hash] = if rev_overflow.is_empty() {
                &rev_stack[..rev_len]
            } else {
                &rev_overflow
            };
            // Pre-DCP0009 `check_ticket_redeemers` never consults
            // `expiring_next_block`, so skip walking the live treap altogether
            // on the first ~653k mainnet blocks.
            let expiring = if is_auto_revocations_enabled {
                parent_stake_node.expiring_next_block()
            } else {
                Vec::new()
            };
            check_ticket_redeemers(
                vote_hashes,
                rev_hashes,
                parent_stake_node.winners(),
                &expiring,
                |h| parent_stake_node.exists_missed_ticket(h),
                is_auto_revocations_enabled,
            )?;
        }

        // Treasury spends may only appear on treasury vote intervals
        // and must allow a full voting window.
        if is_treasury_enabled && block_height > 1 {
            let tvi = params.treasury_vote_interval;
            let is_tvi = dcroxide_standalone::is_treasury_vote_interval(block_height as u64, tvi);
            if !is_tvi && !treasury_spend_txns.is_empty() {
                let tx = treasury_spend_txns[0];
                let cur_height = block_height as u64;
                #[allow(
                    clippy::arithmetic_side_effects,
                    reason = "tvi is a nonzero network parameter, cur_height % tvi < tvi, and a \
                              u32 block height plus tvi fits in u64"
                )]
                let next_tvi = cur_height + (tvi - (cur_height % tvi));
                return Err(rule_error(
                    RuleErrorKind::NotTVI,
                    format!(
                        "block contains treasury spend {} while not on a treasury vote \
                         interval (block height: {block_height}, next TVI: {next_tvi})",
                        tx.tx_hash()
                    ),
                ));
            }
            if is_tvi {
                #[allow(
                    clippy::arithmetic_side_effects,
                    reason = "2 plus fixed network parameters (4096 + 288 * 12 on mainnet)"
                )]
                let min_required_expiry = 2
                    + u64::from(stake_validation_height)
                    + tvi * params.treasury_vote_interval_multiplier;
                for tx in &treasury_spend_txns {
                    if u64::from(tx.expiry) < min_required_expiry {
                        return Err(rule_error(
                            RuleErrorKind::InvalidTVoteWindow,
                            format!(
                                "block contains treasury spend transaction {} before a \
                                 full voting window is possible (height: \
                                 {block_height}, expiry: {}, min required expiry: \
                                 {min_required_expiry})",
                                tx.tx_hash(),
                                tx.expiry
                            ),
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

/// The script flags to use when executing transaction scripts to
/// enforce consensus rules for the block AFTER the given node (dcrd
/// `consensusScriptVerifyFlags`).
pub fn consensus_script_verify_flags(
    view: &impl FullChainView,
    prev_height: Option<i64>,
    params: &Params,
) -> Result<dcroxide_txscript::ScriptFlags, RuleError> {
    let mut script_flags = dcroxide_txscript::ScriptFlags(
        dcroxide_txscript::ScriptFlags::VERIFY_CLEAN_STACK.0
            | dcroxide_txscript::ScriptFlags::VERIFY_CHECK_LOCK_TIME_VERIFY.0,
    );

    // Enable enforcement of OP_CSV and OP_SHA256 when the LN features
    // agenda is active.
    if crate::agendas::is_ln_features_agenda_active(view, prev_height, params)? {
        script_flags.0 |= dcroxide_txscript::ScriptFlags::VERIFY_CHECK_SEQUENCE_VERIFY.0;
        script_flags.0 |= dcroxide_txscript::ScriptFlags::VERIFY_SHA256.0;
    }

    // Enable the treasury opcodes when the treasury agenda is active.
    if crate::agendas::is_treasury_agenda_active(view, prev_height, params)? {
        script_flags.0 |= dcroxide_txscript::ScriptFlags::VERIFY_TREASURY.0;
    }
    Ok(script_flags)
}

/// Check the transaction inputs for a transaction list against a
/// predetermined utxo view and connect each one to the view,
/// accumulating and validating the fees and subsidies (dcrd
/// `checkTransactionsAndConnect`).  The treasury and automatic
/// revocation agenda states are supplied by the caller, which dcrd
/// derives from the parent node.  `tx_hashes` carries the hash of
/// each transaction in `txs`, computed once per block by the caller
/// (dcrd's `dcrutil.Tx` wrapper memoizes the hashes instead).
#[allow(clippy::too_many_arguments)]
pub fn check_transactions_and_connect<SP: dcroxide_standalone::SubsidyParams>(
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    input_fees: i64,
    node_height: i64,
    node_hash: Hash,
    node_voters: u16,
    prev_header: &dcroxide_wire::BlockHeader,
    txs: &[MsgTx],
    tx_hashes: &[Hash],
    view: &mut crate::utxoview::UtxoView,
    stxos: Option<&mut Vec<crate::chainio::SpentTxOut>>,
    stake_tree: bool,
    is_treasury_enabled: bool,
    is_auto_revocations_enabled: bool,
    subsidy_split_variant: dcroxide_standalone::SubsidySplitVariant,
    params: &Params,
) -> Result<i64, RuleError> {
    let tx_types: Vec<dcroxide_stake::TxType> =
        txs.iter().map(crate::blockhashes::classify_tx).collect();
    check_transactions_and_connect_typed(
        subsidy_cache,
        input_fees,
        node_height,
        node_hash,
        node_voters,
        prev_header,
        txs,
        tx_hashes,
        &tx_types,
        None,
        view,
        stxos,
        None,
        None,
        stake_tree,
        is_treasury_enabled,
        is_auto_revocations_enabled,
        subsidy_split_variant,
        params,
    )
}

/// [`check_transactions_and_connect`] given the type of each
/// transaction in `txs` (`dcroxide_stake::determine_tx_type`), which the
/// connect of each transaction reads for the outputs it adds: the
/// connect checks hand in the types their block's `BlockTxTypes` holds,
/// where dcrd's `AddTxOuts` classifies each transaction itself.
///
/// With `journal_starts`, the spend journal's length is recorded before
/// each transaction is connected and once after the last, so that the
/// filter the connect checks build can read each input's previous script
/// from the journal (`crate::journalscripts`).  Nothing is recorded
/// without `stxos`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_transactions_and_connect_typed<SP: dcroxide_standalone::SubsidyParams>(
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    input_fees: i64,
    node_height: i64,
    node_hash: Hash,
    node_voters: u16,
    prev_header: &dcroxide_wire::BlockHeader,
    txs: &[MsgTx],
    tx_hashes: &[Hash],
    tx_types: &[dcroxide_stake::TxType],
    pre_non_p2sh_sig_ops: Option<u32>,
    view: &mut crate::utxoview::UtxoView,
    mut stxos: Option<&mut Vec<crate::chainio::SpentTxOut>>,
    mut journal_starts: Option<&mut crate::journalscripts::JournalStarts>,
    mut inline_filter: Option<&mut crate::blockhashes::InlineFilterVerifier<'_>>,
    stake_tree: bool,
    is_treasury_enabled: bool,
    is_auto_revocations_enabled: bool,
    subsidy_split_variant: dcroxide_standalone::SubsidySplitVariant,
    params: &Params,
) -> Result<i64, RuleError> {
    // Perform several checks on the inputs for each transaction,
    // accumulating the total fees, and connect each transaction to
    // the view as it validates.  The total fees are returned so the
    // caller can carry the stake tree fees into the regular tree
    // (dcrd 2.2 folded getStakeTreeFees into this return).
    debug_assert_eq!(txs.len(), tx_hashes.len(), "one hash per transaction");
    assert_eq!(txs.len(), tx_types.len(), "one type per transaction");
    let mut use_pre_sig_ops =
        pre_non_p2sh_sig_ops.filter(|&pre| i64::from(pre) <= MAX_SIG_OPS_PER_BLOCK);
    #[cfg(debug_assertions)]
    if let Some(pre) = use_pre_sig_ops {
        let mut ref_sum: u32 = 0;
        for (i, (tx, &tt)) in txs.iter().zip(tx_types).enumerate() {
            let is_cb = i == 0 && !stake_tree;
            let is_v = stake_tree && tt == dcroxide_stake::TxType::SSGen;
            let n = count_sig_ops(tx, is_cb, is_v, is_treasury_enabled)
                .expect("pre_non_p2sh_sig_ops must match valid count_sig_ops");
            ref_sum = ref_sum.checked_add(n).expect("no overflow");
        }
        debug_assert_eq!(
            pre, ref_sum,
            "precomputed per-tree non-P2SH sigop sum disagreed with fresh count_sig_ops"
        );
    }

    let mut total_fees: i64 = input_fees; // Stake tx tree carry forward
    let mut cumulative_sig_ops: u32 = use_pre_sig_ops.unwrap_or(0);
    let mut p2sh_seen: Vec<(usize, u32)> = Vec::new();
    for (idx, ((tx, tx_hash), &tx_type)) in txs.iter().zip(tx_hashes).zip(tx_types).enumerate() {
        // Since the first (and only the first) transaction has already
        // been verified to be a coinbase transaction, use (idx == 0)
        // && !stake_tree as an optimization rather than a full
        // coinbase check again.
        let is_coin_base = idx == 0 && !stake_tree;
        let is_vote = stake_tree && tx_type == dcroxide_stake::TxType::SSGen;

        // Resolve tx inputs from `UtxoView` ONCE per transaction when `tx.tx_in.len() <= 64`,
        // sharing the resolved `&UtxoEntry` references between `count_p2sh_sig_ops` and
        // `check_transaction_inputs_inner`.
        const RESOLVE_CAP: usize = 64;
        let mut resolved_buf: [Option<&crate::UtxoEntry>; RESOLVE_CAP] = [None; RESOLVE_CAP];
        let resolved_slice: Option<&[Option<&crate::UtxoEntry>]> =
            if !is_coin_base && tx.tx_in.len() <= RESOLVE_CAP {
                for (i, tx_in) in tx.tx_in.iter().enumerate() {
                    if i == 0 && tx_in.previous_out_point.index == u32::MAX {
                        continue;
                    }
                    resolved_buf[i] = view.lookup_entry(&tx_in.previous_out_point);
                }
                Some(&resolved_buf[..tx.tx_in.len()])
            } else {
                None
            };

        // The number of signature operations must not overflow the
        // accumulator and be less than the maximum allowed per block.
        if use_pre_sig_ops.is_some() {
            let p2sh_ops = count_p2sh_sig_ops_inner(
                tx,
                is_coin_base,
                is_vote,
                Some(tx_type),
                |op| view.lookup_entry(op),
                resolved_slice,
                is_treasury_enabled,
            )?;
            if p2sh_ops > 0 {
                p2sh_seen.push((idx, p2sh_ops));
            }
            let (next_total, ok) = cumulative_sig_ops.add_unsigned(p2sh_ops);
            if !ok || i64::from(next_total) > MAX_SIG_OPS_PER_BLOCK {
                // Rare over-limit block: replay exact per-tx totals up to `idx`
                // using the pre-connect P2SH counts we already recorded (never
                // re-querying `view` for already-connected transactions), then
                // disable the precomputed shortcut for any remaining txs.
                let mut exact: u32 = 0;
                let mut p2sh_cursor = 0usize;
                for (j, (ptx, &ptt)) in txs[..=idx].iter().zip(&tx_types[..=idx]).enumerate() {
                    let j_cb = j == 0 && !stake_tree;
                    let j_vote = stake_tree && ptt == dcroxide_stake::TxType::SSGen;
                    let num_non_p2sh = count_sig_ops(ptx, j_cb, j_vote, is_treasury_enabled)?;
                    let num_p2sh = if p2sh_seen.get(p2sh_cursor).is_some_and(|&(k, _)| k == j) {
                        let c = p2sh_seen[p2sh_cursor].1;
                        p2sh_cursor = p2sh_cursor.wrapping_add(1);
                        c
                    } else {
                        0
                    };
                    let (num_sig_ops, tx_ok) = num_non_p2sh.add_unsigned(num_p2sh);
                    if !tx_ok {
                        return Err(rule_error(
                            RuleErrorKind::TooManySigOps,
                            format!("tx {} total signature operations overflow", ptx.tx_hash()),
                        ));
                    }
                    let (sum, sum_ok) = exact.add_unsigned(num_sig_ops);
                    if !sum_ok {
                        return Err(rule_error(
                            RuleErrorKind::TooManySigOps,
                            format!(
                                "tx {} causes block signature operation count to overflow",
                                ptx.tx_hash()
                            ),
                        ));
                    }
                    exact = sum;
                    if i64::from(exact) > MAX_SIG_OPS_PER_BLOCK {
                        return Err(rule_error(
                            RuleErrorKind::TooManySigOps,
                            format!(
                                "block contains too many signature operations - got \
                                 {exact}, max {MAX_SIG_OPS_PER_BLOCK}"
                            ),
                        ));
                    }
                }
                cumulative_sig_ops = exact;
                use_pre_sig_ops = None;
            } else {
                cumulative_sig_ops = next_total;
            }
        } else {
            let num_non_p2sh = count_sig_ops(tx, is_coin_base, is_vote, is_treasury_enabled)?;
            let num_p2sh = count_p2sh_sig_ops_inner(
                tx,
                is_coin_base,
                is_vote,
                Some(tx_type),
                |op| view.lookup_entry(op),
                resolved_slice,
                is_treasury_enabled,
            )?;
            let (num_sig_ops, tx_ok) = num_non_p2sh.add_unsigned(num_p2sh);
            if !tx_ok {
                return Err(rule_error(
                    RuleErrorKind::TooManySigOps,
                    format!("tx {} total signature operations overflow", tx.tx_hash()),
                ));
            }
            let ok;
            (cumulative_sig_ops, ok) = cumulative_sig_ops.add_unsigned(num_sig_ops);
            if !ok {
                return Err(rule_error(
                    RuleErrorKind::TooManySigOps,
                    format!(
                        "tx {} causes block signature operation count to overflow",
                        tx.tx_hash()
                    ),
                ));
            }
            if i64::from(cumulative_sig_ops) > MAX_SIG_OPS_PER_BLOCK {
                return Err(rule_error(
                    RuleErrorKind::TooManySigOps,
                    format!(
                        "block contains too many signature operations - got \
                         {cumulative_sig_ops}, max {MAX_SIG_OPS_PER_BLOCK}"
                    ),
                ));
            }
        }

        const CHECK_FRAUD_PROOF: bool = true;
        let tx_fee = check_transaction_inputs_inner(
            subsidy_cache,
            tx,
            Some(tx_type),
            node_height,
            |op| view.lookup_entry(op),
            resolved_slice,
            CHECK_FRAUD_PROOF,
            params,
            prev_header,
            is_treasury_enabled,
            is_auto_revocations_enabled,
            subsidy_split_variant,
        )?;

        // Sum the total fees and ensure they do not overflow the
        // accumulator.
        let ok;
        (total_fees, ok) = total_fees.add_signed(tx_fee);
        if !ok {
            return Err(rule_error(
                RuleErrorKind::BadFees,
                "total fees for block overflows accumulator",
            ));
        }

        // Verify speculatively predicted filter inputs inline while the
        // resolved UTXO entries are already hot in registers/L1.
        if let Some(verifier) = inline_filter.as_deref_mut() {
            let committed_tx = if stake_tree {
                matches!(
                    tx_type,
                    dcroxide_stake::TxType::SStx | dcroxide_stake::TxType::TAdd
                )
            } else {
                !is_coin_base
            };
            if committed_tx {
                let tree = if stake_tree {
                    dcroxide_wire::TX_TREE_STAKE
                } else {
                    dcroxide_wire::TX_TREE_REGULAR
                };
                for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
                    let entry = match resolved_slice {
                        Some(slice) => slice[tx_in_idx],
                        None => view.lookup_entry(&tx_in.previous_out_point),
                    };
                    match entry {
                        Some(e) => verifier.check_input(
                            tree,
                            idx,
                            tx_in_idx,
                            tx_in.previous_out_point.tree,
                            e.script_version(),
                            e.pk_script(),
                        ),
                        None => verifier.fail(),
                    }
                }
            }
        }

        // Where the transaction's entries will begin in the spend
        // journal.
        if let (Some(starts), Some(stxos)) = (journal_starts.as_deref_mut(), stxos.as_deref()) {
            starts.push(stxos.len());
        }

        // Connect the transaction to the view so the remaining
        // transactions can spend its outputs.  A regular transaction
        // marks its spends of the outputs in the view's
        // zero-confirmation set, which the caller's fetch of the
        // block's inputs filled.
        if !stake_tree {
            view.connect_regular_transaction_typed(
                tx,
                tx_type,
                tx_hash,
                node_height,
                idx as u32,
                stxos.as_deref_mut(),
                is_treasury_enabled,
            );
        } else {
            view.connect_stake_transaction_typed(
                tx,
                tx_type,
                tx_hash,
                node_height,
                idx as u32,
                stxos.as_deref_mut(),
                is_treasury_enabled,
            );
        }
    }

    // And where the tree's entries end.
    if let (Some(starts), Some(stxos)) = (journal_starts, stxos.as_deref()) {
        starts.push(stxos.len());
    }

    if !stake_tree {
        // The regular tree has consumed the view's zero-confirmation
        // set (`validate.go:4092-4094`).
        view.clear_zero_conf_outs();

        // Apply the penalty for the regular tree fees based on the
        // number of votes once stake validation begins.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "the divisor is tickets_per_block, a nonzero u16 network parameter, so \
                      never 0 or -1"
        )]
        if node_height >= params.stake_validation_height {
            total_fees = total_fees.wrapping_mul(i64::from(node_voters));
            total_fees /= i64::from(params.tickets_per_block);
        }

        // The coinbase must not pay more than the expected subsidy
        // plus the fees, and its input must commit to the subsidy.
        let mut total_atom_out_regular: i64 = 0;
        for tx_out in &txs[0].tx_out {
            total_atom_out_regular = total_atom_out_regular.wrapping_add(tx_out.value);
        }
        let exp_atom_out = if node_height == 1 {
            subsidy_cache.calc_block_subsidy(node_height)
        } else {
            let subsidy_work =
                subsidy_cache.calc_work_subsidy_v3(node_height, node_voters, subsidy_split_variant);
            let subsidy_treasury =
                subsidy_cache.calc_treasury_subsidy(node_height, node_voters, is_treasury_enabled);
            if is_treasury_enabled {
                subsidy_work.wrapping_add(total_fees)
            } else {
                subsidy_work
                    .wrapping_add(subsidy_treasury)
                    .wrapping_add(total_fees)
            }
        };
        let coinbase_in = &txs[0].tx_in[0];
        let subsidy_without_fees = exp_atom_out.wrapping_sub(total_fees);
        if coinbase_in.value_in != subsidy_without_fees && node_height > 0 {
            return Err(rule_error(
                RuleErrorKind::BadCoinbaseAmountIn,
                format!(
                    "bad coinbase subsidy in input; got {}, expected \
                     {subsidy_without_fees}",
                    coinbase_in.value_in
                ),
            ));
        }
        if total_atom_out_regular > exp_atom_out {
            return Err(rule_error(
                RuleErrorKind::BadCoinbaseValue,
                format!(
                    "coinbase transaction for block {node_hash} pays \
                     {total_atom_out_regular} which is more than expected value of \
                     {exp_atom_out}"
                ),
            ));
        }
    } else {
        // The treasurybase input must commit to the treasury subsidy.
        if node_height > 1 && is_treasury_enabled {
            if txs.is_empty() {
                return Err(rule_error(
                    RuleErrorKind::NoStakeTx,
                    format!("empty tx tree stake, expected treasurybase at height {node_height}"),
                ));
            }
            let subsidy_tax =
                subsidy_cache.calc_treasury_subsidy(node_height, node_voters, is_treasury_enabled);
            let treasurybase_in = &txs[0].tx_in[0];
            if treasurybase_in.value_in != subsidy_tax {
                return Err(rule_error(
                    RuleErrorKind::BadTreasurybaseAmountIn,
                    format!(
                        "bad treasurybase subsidy in input; got {}, expected {subsidy_tax}",
                        treasurybase_in.value_in
                    ),
                ));
            }
        }

        // An empty stake tree is only allowed before stake validation
        // begins.
        if txs.is_empty() && node_height < params.stake_validation_height {
            return Ok(total_fees);
        }
        if txs.is_empty() && node_height >= params.stake_validation_height {
            return Err(rule_error(
                RuleErrorKind::NoStakeTx,
                "empty tx tree stake in block after stake validation height",
            ));
        }

        // The votes must not pay out more than the vote subsidies
        // allow.
        let total_atom_out_stake = check_and_sum_stake_base_amounts(
            subsidy_cache,
            node_height,
            txs,
            |op| view.lookup_entry(op),
            subsidy_split_variant,
        )?;
        // dcrd 2.2 dropped the pre-stake-validation-height else arm
        // that set the expected stakebase output to the accumulated
        // fees; before that height the expected output is simply zero.
        let mut exp_atom_out: i64 = 0;
        if node_height >= params.stake_validation_height {
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "node_height is a u32 header height widened to i64, so - 1 cannot \
                          overflow"
            )]
            let vote_subsidy =
                subsidy_cache.calc_stake_vote_subsidy_v3(node_height - 1, subsidy_split_variant);
            exp_atom_out = vote_subsidy.wrapping_mul(i64::from(node_voters));
        }
        if total_atom_out_stake > exp_atom_out {
            return Err(rule_error(
                RuleErrorKind::BadStakebaseValue,
                format!(
                    "stakebase transactions for block pays {total_atom_out_stake} which \
                     is more than expected value of {exp_atom_out}"
                ),
            ));
        }
    }

    Ok(total_fees)
}

/// Whether `coins` lies exactly halfway between the decimal value
/// rendered by `digits` (which carries `frac_len` fractional digits)
/// and the adjacent same-length decimal one final-digit step toward
/// zero (`Some(true)`) or away from zero (`Some(false)`), decided
/// with exact integer arithmetic.  `None` when the value is not
/// exactly halfway; any overflow implies inequality and also yields
/// `None`.
fn halfway_tie(coins: f64, digits: &[u8], frac_len: usize) -> Option<bool> {
    // Decompose |coins| = mant * 2^exp exactly.
    let bits = coins.abs().to_bits();
    let biased = (bits >> 52) as i64;
    let mask52 = (1u64 << 52) - 1;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "biased is the 11-bit exponent field of a sign-cleared f64, at most 2047"
    )]
    let (mant, exp) = if biased == 0 {
        (bits & mask52, -1074i64)
    } else {
        ((bits & mask52) | (1u64 << 52), biased - 1075)
    };
    if mant == 0 {
        return None;
    }

    // The printed digits as an integer n, so |value| = n * 10^-frac_len.
    let mut n: u128 = 0;
    for &b in digits {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "b is an ASCII digit, so b - b'0' <= 9"
        )]
        if b.is_ascii_digit() {
            n = n.checked_mul(10)?.checked_add(u128::from(b - b'0'))?;
        }
    }

    // Halfway iff mant * 2^exp * 10^(frac_len+1) == 10*n -+ 5.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "frac_len is below a String length, itself at most isize::MAX"
    )]
    let scale = frac_len as i64 + 1;
    let mut lhs = u128::from(mant).checked_mul(5u128.checked_pow(u32::try_from(scale).ok()?)?)?;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "exp is in [-1074, 972] and scale <= 55 once 5^scale fit in u128 above"
    )]
    let shift = exp + scale;
    if shift >= 0 {
        lhs = lhs.checked_mul(1u128.checked_shl(u32::try_from(shift).ok()?)?)?;
    } else {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "shift < 0 and >= -1074 here, so negating it cannot overflow"
        )]
        let down = u32::try_from(-shift).ok()?;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "down < 128 by the first operand, so 1u128 << down >= 1"
        )]
        if down >= 128 || lhs & ((1u128 << down) - 1) != 0 {
            return None;
        }
        lhs >>= down;
    }
    let ten_n = n.checked_mul(10)?;
    if Some(lhs) == ten_n.checked_sub(5) {
        return Some(true); // the printed digits round the tie away from zero
    }
    if Some(lhs) == ten_n.checked_add(5) {
        return Some(false); // the printed digits round the tie toward zero
    }
    None
}

/// Format an atoms amount the way dcrd's `dcrutil.Amount` `String`
/// method renders it: the float64 quotient atoms/1e8 printed with the
/// fewest digits that parse back to the same float64 and the " DCR"
/// units label appended.  Rust's float `Display` follows the same
/// shortest-round-trip rule but resolves an exactly-halfway final
/// digit away from zero where Go's strconv keeps the even candidate
/// (reachable only beyond consensus-valid amounts), so that case is
/// detected exactly and nudged to the even digit.
fn amount_string(atoms: i64) -> String {
    let coins = atoms as f64 / 1e8;
    let mut digits = format!("{coins}").into_bytes();
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "dot < digits.len(), and a float's Display ends in an ASCII digit after a '.', \
                  so the digit arithmetic stays within '0'..=':'"
    )]
    if let Some(dot) = digits.iter().position(|&b| b == b'.') {
        let frac_len = digits.len() - dot - 1;
        let last_idx = digits.len() - 1;
        // Both tie orientations print an odd final digit whenever the
        // choice differs from Go's, so an even one needs no check.
        if (digits[last_idx] - b'0') % 2 == 1 {
            match halfway_tie(coins, &digits, frac_len) {
                Some(true) => digits[last_idx] -= 1,
                Some(false) => digits[last_idx] += 1,
                None => {}
            }
        }
    }
    let mut s = String::from_utf8(digits).expect("ascii decimal digits");
    s.push_str(" DCR");
    s
}

/// Ensure the coinbase pays the pre-treasury-agenda organization
/// address the correct tax (dcrd `coinbasePaysTreasuryAddress`).
pub fn coinbase_pays_treasury_address<SP: dcroxide_standalone::SubsidyParams>(
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    tx: &MsgTx,
    height: i64,
    voters: u16,
    params: &Params,
) -> Result<(), RuleError> {
    // Treasury subsidies only apply from block 2 onwards.
    if height <= 1 {
        return Ok(());
    }
    if tx.tx_out.is_empty() {
        return Err(rule_error(
            RuleErrorKind::NoTxOutputs,
            "invalid coinbase (no outputs)",
        ));
    }
    let treasury_output = &tx.tx_out[0];
    if treasury_output.version != params.organization_pk_script_version {
        return Err(rule_error(
            RuleErrorKind::NoTreasury,
            format!(
                "treasury output version {} is instead of {}",
                treasury_output.version, params.organization_pk_script_version
            ),
        ));
    }
    if treasury_output.pk_script != params.organization_pk_script {
        return Err(rule_error(
            RuleErrorKind::NoTreasury,
            format!(
                "treasury output script is {} instead of {}",
                hex_string(&treasury_output.pk_script),
                hex_string(&params.organization_pk_script)
            ),
        ));
    }
    let org_subsidy = subsidy_cache.calc_treasury_subsidy(height, voters, false);
    if org_subsidy != treasury_output.value {
        return Err(rule_error(
            RuleErrorKind::NoTreasury,
            format!(
                "treasury output amount is {} instead of {}",
                amount_string(treasury_output.value),
                amount_string(org_subsidy)
            ),
        ));
    }
    Ok(())
}

/// Ensure the treasurybase pays the correct subsidy into the treasury
/// account (dcrd `checkTreasuryBase`).
pub fn check_treasury_base<SP: dcroxide_standalone::SubsidyParams>(
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    tx: &MsgTx,
    height: i64,
    voters: u16,
) -> Result<(), RuleError> {
    if height <= 1 {
        return Ok(());
    }
    const REQUIRED_OUTPUTS: usize = 2;
    if tx.tx_out.len() != REQUIRED_OUTPUTS {
        return Err(rule_error(
            RuleErrorKind::InvalidTreasurybaseTxOutputs,
            format!(
                "treasurybase has {} outputs instead of {REQUIRED_OUTPUTS}",
                tx.tx_out.len()
            ),
        ));
    }
    let treasury_output = &tx.tx_out[0];
    if treasury_output.version != 0 {
        return Err(rule_error(
            RuleErrorKind::InvalidTreasurybaseVersion,
            format!(
                "treasury output script version is {} instead of 0",
                treasury_output.version
            ),
        ));
    }
    if treasury_output.pk_script.len() != 1
        || treasury_output.pk_script[0] != dcroxide_txscript::OP_TADD
    {
        let script_hex: String = treasury_output
            .pk_script
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        return Err(rule_error(
            RuleErrorKind::InvalidTreasurybaseScript,
            format!(
                "treasury output script is {script_hex} instead of {:x}",
                dcroxide_txscript::OP_TADD
            ),
        ));
    }
    let org_subsidy = subsidy_cache.calc_treasury_subsidy(height, voters, true);
    if org_subsidy != treasury_output.value {
        return Err(rule_error(
            RuleErrorKind::TreasurybaseOutValue,
            format!(
                "treasury output amount is {} instead of {}",
                amount_string(treasury_output.value),
                amount_string(org_subsidy)
            ),
        ));
    }
    Ok(())
}

/// Ensure the block 1 coinbase pays the initial token distribution
/// per the block one ledger (dcrd `blockOneCoinbasePaysTokens`).
pub fn block_one_coinbase_pays_tokens(tx: &MsgTx, params: &Params) -> Result<(), RuleError> {
    if params.block_one_ledger.is_empty() {
        return Ok(());
    }
    if tx.lock_time != 0 {
        return Err(rule_error(
            RuleErrorKind::BlockOneTx,
            "block 1 coinbase has invalid locktime",
        ));
    }
    if tx.expiry != dcroxide_wire::NO_EXPIRY_VALUE {
        return Err(rule_error(
            RuleErrorKind::BlockOneTx,
            "block 1 coinbase has invalid expiry",
        ));
    }
    if tx.tx_in[0].sequence != u32::MAX {
        return Err(rule_error(
            RuleErrorKind::BlockOneInputs,
            "block 1 coinbase not finalized",
        ));
    }
    if tx.tx_out.is_empty() {
        return Err(rule_error(
            RuleErrorKind::BlockOneOutputs,
            "coinbase outputs empty in block 1",
        ));
    }
    let ledger = &params.block_one_ledger;
    if ledger.len() != tx.tx_out.len() {
        return Err(rule_error(
            RuleErrorKind::BlockOneOutputs,
            format!(
                "wrong number of outputs in block 1 coinbase; got {}, expected {}",
                tx.tx_out.len(),
                ledger.len()
            ),
        ));
    }
    // dcrd prints its consensus script version (0) as the expected
    // version rather than the ledger entry's.
    const CONSENSUS_SCRIPT_VERSION: u16 = 0;
    for (i, tx_out) in tx.tx_out.iter().enumerate() {
        let ledger_entry = &ledger[i];
        if tx_out.version != ledger_entry.script_version {
            return Err(rule_error(
                RuleErrorKind::BlockOneOutputs,
                format!(
                    "block one output {i} script version {} is not \
                     {CONSENSUS_SCRIPT_VERSION}",
                    tx_out.version
                ),
            ));
        }
        if tx_out.pk_script != ledger_entry.script {
            return Err(rule_error(
                RuleErrorKind::BlockOneOutputs,
                format!(
                    "block one output {i} script {} is not {}",
                    hex_string(&tx_out.pk_script),
                    hex_string(&ledger_entry.script)
                ),
            ));
        }
        if tx_out.value != ledger_entry.amount {
            return Err(rule_error(
                RuleErrorKind::BlockOneOutputs,
                format!(
                    "block one output {i} generates {} instead of required {}",
                    amount_string(tx_out.value),
                    amount_string(ledger_entry.amount)
                ),
            ));
        }
    }
    Ok(())
}

/// The total subsidy added by the block: the parent's coinbase input
/// when approved, plus the treasurybase and stakebase inputs (dcrd
/// `calculateAddedSubsidy`).  The treasurybase is recognised with the
/// full structural check (`stake.IsTreasuryBase`), as dcrd does here,
/// not the lighter `standalone.IsTreasuryBase`, which accepts outputs
/// with a non-zero script version.
pub fn calculate_added_subsidy(block: &MsgBlock, parent: &MsgBlock) -> i64 {
    let mut subsidy: i64 = 0;
    if header_approves_parent(&block.header) {
        subsidy = subsidy.wrapping_add(parent.transactions[0].tx_in[0].value_in);
    }
    for (tx_idx, stx) in block.stransactions.iter().enumerate() {
        if (tx_idx == 0 && dcroxide_stake::is_treasury_base(stx)) || dcroxide_stake::is_ssgen(stx) {
            subsidy = subsidy.wrapping_add(stx.tx_in[0].value_in);
        }
    }
    subsidy
}

/// The version 1 block commitment root: the hash of the sole filter
/// commitment (dcrd `CalcCommitmentRootV1`).
pub fn calc_commitment_root_v1(filter_hash: Hash) -> Hash {
    filter_hash
}

/// The stateless treasury spend expiry-window check for blocks on a
/// treasury vote interval — the subset of dcrd's `tspendChecks` that
/// chainless tests hand [`check_connect_block`] in place of the
/// engine battery (the duplicate-spend lookup, vote tallies, and
/// expenditure bound require prior block data; dcrd 2.2 moved the
/// value-in commitment check into `checkTreasurySpendInputs`).  It is
/// not a consensus-complete substitute for `tspendChecks`.
pub fn tspend_checks_stateless(
    prev_height: i64,
    block: &MsgBlock,
    params: &Params,
) -> Result<(), RuleError> {
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "prev_height is a u32 header height widened to i64, so + 1 cannot overflow"
    )]
    let block_height = prev_height + 1;
    let tvi = params.treasury_vote_interval;
    if !dcroxide_standalone::is_treasury_vote_interval(block_height as u64, tvi) {
        return Ok(());
    }
    for stx in &block.stransactions {
        if !dcroxide_stake::is_tspend(stx) {
            continue;
        }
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
    }
    Ok(())
}

/// One script to validate: an input of a transaction against the
/// referenced output's script (dcrd `txValidateItem`).
struct ValidateItem<'a> {
    tx: &'a dcroxide_wire::MsgTx,
    /// The hash of `tx`, on the block path that has it from the block's
    /// [`BlockTxHashes`](crate::blockhashes::BlockTxHashes); the engine
    /// then takes the prefix hash of a `SigHashAll` signature hash from
    /// it.  `None` has the engine hash the prefix for every signature.
    tx_hash: Option<&'a Hash>,
    /// The position of `tx` in its tree of the block: where a batch
    /// handed to the script pool finds the transaction and its hash
    /// again.  Zero, and never read, for a transaction that is not
    /// checked as part of a block.
    #[cfg_attr(
        not(any(test, feature = "std")),
        expect(
            dead_code,
            reason = "read only by the script pool's batch, which needs threads"
        )
    )]
    tx_idx: usize,
    tx_in_idx: usize,
    pk_script: &'a [u8],
    script_version: u16,
}

/// The description of a script that failed to parse or execute, in
/// the layout of dcrd's shared `validateHandler` (scriptval.go:84-98):
/// the input, the output it references, the script error's text, and
/// both scripts in hex.
fn script_failure_description(
    verb: &str,
    tx: &MsgTx,
    tx_in_idx: usize,
    pk_script: &[u8],
    err: &dcroxide_txscript::ScriptError,
) -> String {
    let tx_in = &tx.tx_in[tx_in_idx];
    format!(
        "failed to {verb} input {}:{tx_in_idx} which references output {} - {err} \
         (input script bytes {}, prev output script bytes {})",
        tx.tx_hash(),
        tx_in.previous_out_point,
        hex_string(&tx_in.signature_script),
        hex_string(pk_script)
    )
}

/// Validate one item (the body of dcrd's `validateHandler` loop).
fn validate_item(
    item: &ValidateItem<'_>,
    script_flags: dcroxide_txscript::ScriptFlags,
    sig_cache: Option<&dcroxide_txscript::SigCache>,
) -> Result<(), RuleError> {
    let tx_in_idx = item.tx_in_idx;
    let mut engine = dcroxide_txscript::Engine::new(
        item.pk_script,
        item.tx,
        tx_in_idx,
        script_flags,
        item.script_version,
    )
    .map_err(|e| {
        // Engine construction failing is a malformed script, not a
        // failed validation: dcrd's shared handler gives
        // `ErrScriptMalformed` here and keeps `ErrScriptValidation` for
        // execution (`scriptval.go:80-101`).  The port's own
        // single-transaction path already made that distinction, so the
        // two entry points disagreed with each other -- and this one is
        // the block path, reachable on peer input via a non-push-only
        // P2SH signature script.
        rule_error(
            RuleErrorKind::ScriptMalformed,
            script_failure_description("parse", item.tx, tx_in_idx, item.pk_script, &e),
        )
    })?;
    if let Some(sig_cache) = sig_cache {
        engine.set_sig_cache(sig_cache);
    }
    if let Some(tx_hash) = item.tx_hash {
        engine.set_tx_hash(tx_hash);
    }
    engine.execute().map_err(|e| {
        rule_error(
            RuleErrorKind::ScriptValidation,
            script_failure_description("validate", item.tx, tx_in_idx, item.pk_script, &e),
        )
    })
}

/// Validate the items across a worker pool, cancelling the remaining
/// work on the first failure.
///
/// **One worker per core, not dcrd's `runtime.NumCPU()*3`.** dcrd spawns
/// three goroutines per core; this port spawned that many OS threads,
/// capped at the item count, and a goroutine costs a couple of
/// microseconds where an OS thread costs tens. Copying the count without
/// the cost model made spawning compete with the work it was handing off:
/// a full-chain replay created 27,000-31,000 threads every ten seconds.
///
/// Measured on the 250k corpus, arms alternated, two repetitions each
/// (2026-08-14, m1):
///
/// | workers | wall | threads/10 s |
/// |---|---|---|
/// | `cores * 3` (96) | 458.5-460.2 s | 27,706-28,974 |
/// | `cores` (32) | **431.1-431.5 s** | 17,396-18,637 |
///
/// 6.1% faster on disjoint ranges, so the spawns were real cost rather
/// than noise.
///
/// A first attempt sized workers by the batch instead — one worker per 32
/// items — and was **6.5% slower** on disjoint ranges, because a 100-item
/// batch then ran on three threads while 29 cores idled. That is the trap
/// here: the fan-out must stay proportional to the *machine*, not to the
/// batch. The work-stealing loop below is what makes one worker per core
/// sufficient — workers pull from a shared index rather than owning a
/// fixed slice, so an uneven batch still balances without oversubscribing.
///
/// **Block connects have a persistent pool.** Every call here at or
/// above the parallel threshold creates and joins its workers through
/// `std::thread::scope`, and all three arms measured above were scope
/// threads.  The trees of the blocks the chain connects no longer come
/// here once they hold `MIN_POOLED_ITEMS` items: they run on the
/// long-lived helpers of the crate's script pool (what ADR-0005
/// proposed), which keep the full width without the per-call spawns
/// (see [`ScriptRunner`]).  This function still creates its workers per
/// call, for the relay and template paths, the public block checks and
/// the trees the pool does not take.  On the relay path the spawns land
/// through [`validate_transaction_scripts`], which checks a
/// transaction's first input inline before calling here, so a garbage
/// first signature is rejected without them; a transaction whose first
/// input is valid still pays them.
///
/// Small batches still run inline. Which failure surfaces when several
/// items are invalid remains scheduling-dependent, exactly like dcrd's
/// first-off-the-channel error. Threads need the standard library:
/// without the `std` feature this crate is `no_std` and the serial
/// fallback below runs instead.
#[cfg(any(test, feature = "std"))]
fn validate_items(
    items: &[ValidateItem<'_>],
    script_flags: dcroxide_txscript::ScriptFlags,
    sig_cache: Option<&dcroxide_txscript::SigCache>,
) -> Result<(), RuleError> {
    const MIN_PARALLEL_ITEMS: usize = 16;
    if items.len() < MIN_PARALLEL_ITEMS {
        for item in items {
            validate_item(item, script_flags, sig_cache)?;
        }
        return Ok(());
    }

    // The core count is probed once per process: on Linux
    // `available_parallelism` re-reads the cgroup quota files on every
    // call, and the machine does not change between blocks.
    static CORES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let cores = *CORES.get_or_init(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    });
    let workers = cores.min(items.len());
    if workers <= 1 {
        for item in items {
            validate_item(item, script_flags, sig_cache)?;
        }
        return Ok(());
    }

    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let failure: std::sync::Mutex<Option<RuleError>> = std::sync::Mutex::new(None);
    let work = || {
        loop {
            if failed.load(Ordering::Relaxed) {
                return;
            }
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(i) else {
                return;
            };
            if let Err(e) = validate_item(item, script_flags, sig_cache) {
                failed.store(true, Ordering::Relaxed);
                let mut slot = failure.lock().expect("failure slot poisoned");
                if slot.is_none() {
                    *slot = Some(e);
                }
                return;
            }
        }
    };
    std::thread::scope(|s| {
        // The OS can refuse a thread (a process or cgroup task limit),
        // which a goroutine in dcrd cannot.  Stop spawning then and
        // have the calling thread drain the shared index itself: the
        // work-stealing loop makes any number of workers, including
        // none, cover every item.
        let mut spawn_failed = false;
        for _ in 0..workers {
            if !spawn_validate_worker(s, work) {
                spawn_failed = true;
                break;
            }
        }
        if spawn_failed {
            work();
        }
    });
    match failure.into_inner().expect("failure slot poisoned") {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Spawn one scoped script validation worker, reporting whether the
/// OS created its thread; `Scope::spawn` would panic instead.
#[cfg(any(test, feature = "std"))]
fn spawn_validate_worker<'scope>(
    s: &'scope std::thread::Scope<'scope, '_>,
    work: impl FnOnce() + Send + 'scope,
) -> bool {
    // Tests stand in for an exhausted task limit with a per-thread
    // budget of spawns the "OS" still grants.
    #[cfg(test)]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "budget > 0 after the zero check"
    )]
    if let Some(budget) = tests::WORKER_SPAWN_BUDGET.get() {
        if budget == 0 {
            return false;
        }
        tests::WORKER_SPAWN_BUDGET.set(Some(budget - 1));
    }
    std::thread::Builder::new().spawn_scoped(s, work).is_ok()
}

/// The `no_std` fallback: every item validates inline on the calling
/// thread (the behavior before the worker pool, byte-identical
/// results).
#[cfg(not(any(test, feature = "std")))]
fn validate_items(
    items: &[ValidateItem<'_>],
    script_flags: dcroxide_txscript::ScriptFlags,
    sig_cache: Option<&dcroxide_txscript::SigCache>,
) -> Result<(), RuleError> {
    for item in items {
        validate_item(item, script_flags, sig_cache)?;
    }
    Ok(())
}

/// Where the script checks of a block being connected run.
///
/// dcrd has one `txValidator` for every caller, and it starts its
/// goroutines anew for each batch (scriptval.go:120-132).  The scoped
/// workers of [`validate_items`] do the same with OS threads.  The
/// chain, which connects block after block, lends its batches the
/// long-lived helpers of the crate's script pool instead.  The verdict
/// and the error for a failing input are the same either way: both run
/// [`validate_item`] on the same transaction, input, previous script
/// bytes and transaction hash.
///
/// The two differ in which input they name when several fail.  The
/// pool always names the one of lowest index.  The scoped workers do so
/// for a tree they check on the calling thread, and for a tree they fan
/// out name whichever failure is recorded first, as dcrd does for every
/// batch (scriptval.go:141-163).
#[derive(Clone, Copy)]
pub(crate) enum ScriptRunner<'a> {
    /// On the calling thread and the scoped workers of
    /// [`validate_items`], with the optional signature cache.
    Scoped(Option<&'a dcroxide_txscript::SigCache>),
    /// On the script pool, for a tree of at least `MIN_POOLED_ITEMS`
    /// items whose previous scripts are small enough to copy; on the
    /// scoped workers for every other tree, and for all of them where
    /// the crate is built without threads.
    ///
    /// A helper of the pool outlives the call, so it cannot be lent
    /// what the caller borrows.  The block, its transaction hashes and
    /// the signature cache are handed over by reference count, and
    /// `block` and `tx_hashes` must be the very allocations of the
    /// block and the hashes being checked:
    /// [`ScriptRunner::assert_for`] and every item of a pooled batch
    /// compare them by address.
    Pooled {
        /// The block being connected.
        block: &'a Arc<MsgBlock>,
        /// The hashes of its transactions.
        tx_hashes: &'a Arc<crate::blockhashes::BlockTxHashes>,
        /// The optional signature cache.
        sig_cache: Option<&'a Arc<dcroxide_txscript::SigCache>>,
    },
}

impl<'a> ScriptRunner<'a> {
    /// The signature cache the engines share, wherever they run.
    fn sig_cache(self) -> Option<&'a dcroxide_txscript::SigCache> {
        match self {
            ScriptRunner::Scoped(sig_cache) => sig_cache,
            ScriptRunner::Pooled { sig_cache, .. } => sig_cache.map(|cache| &**cache),
        }
    }

    /// A pooled runner must hold the block and the hashes being
    /// checked themselves, not equal copies: the pool's helpers read
    /// the transactions and the hashes through the runner's references
    /// while the items were collected from `block` and `tx_hashes`.
    /// Checked in every build.
    fn assert_for(self, block: &MsgBlock, tx_hashes: &crate::blockhashes::BlockTxHashes) {
        if let ScriptRunner::Pooled {
            block: shared_block,
            tx_hashes: shared_hashes,
            ..
        } = self
        {
            assert!(
                core::ptr::eq(Arc::as_ptr(shared_block), block)
                    && core::ptr::eq(Arc::as_ptr(shared_hashes), tx_hashes),
                "the script pool was handed another block or other hashes than the ones \
                 being checked"
            );
        }
    }
}

/// The transactions of one tree of a block, and the hashes of that same
/// tree when the block's transaction hashes are given.
///
/// This is the one place a tree is chosen.  The collection of a tree's
/// script items and the batch the script pool is handed both read the
/// transactions and the hashes through it, so neither can pair a
/// transaction with a hash of the other tree.
fn block_tree<'a>(
    block: &'a MsgBlock,
    tx_hashes: Option<&'a crate::blockhashes::BlockTxHashes>,
    tx_tree_regular: bool,
) -> (&'a [MsgTx], Option<&'a [Hash]>) {
    if tx_tree_regular {
        (
            &block.transactions,
            tx_hashes.map(crate::blockhashes::BlockTxHashes::regular),
        )
    } else {
        (
            &block.stransactions,
            tx_hashes.map(crate::blockhashes::BlockTxHashes::stake),
        )
    }
}

/// [`block_tree`] with the hashes in hand.
#[cfg(any(test, feature = "std"))]
fn tree<'a>(
    block: &'a MsgBlock,
    tx_hashes: &'a crate::blockhashes::BlockTxHashes,
    tx_tree_regular: bool,
) -> (&'a [MsgTx], &'a [Hash]) {
    let (txs, hashes) = block_tree(block, Some(tx_hashes), tx_tree_regular);
    (txs, hashes.expect("hashes given are hashes returned"))
}

/// The most bytes of previous scripts a batch copies for the script
/// pool.  The pool's helpers cannot borrow the view, so a pooled batch
/// copies the scripts its items spend into one buffer.  A tree that
/// spends more than this keeps them where the view has them and runs on
/// the scoped workers, which borrow.  The scripts a block spends are far
/// smaller as a rule; the bound is for the block that spends many large
/// stored scripts, which would otherwise be held twice.
#[cfg(any(test, feature = "std"))]
const MAX_POOLED_SCRIPT_BYTES: usize = 1 << 20;

/// One item of an [`OwnedBatch`]: the positions that find its
/// transaction, its hash and its input in the block again, and where
/// its previous script lies in the batch's buffer.
#[cfg(any(test, feature = "std"))]
struct OwnedItem {
    tx_idx: u32,
    tx_in_idx: u32,
    script_start: u32,
    script_len: u32,
    script_version: u16,
}

/// The script items of one tree of a block in the form the script pool
/// runs: the batch owns everything its checks read.  The block, its
/// transaction hashes and the signature cache are held by reference
/// count, and the previous scripts are copied once into one buffer.
#[cfg(any(test, feature = "std"))]
struct OwnedBatch {
    block: Arc<MsgBlock>,
    tx_hashes: Arc<crate::blockhashes::BlockTxHashes>,
    tx_tree_regular: bool,
    items: Vec<OwnedItem>,
    /// The items' previous scripts, end to end.
    scripts: Vec<u8>,
    script_flags: dcroxide_txscript::ScriptFlags,
    sig_cache: Option<Arc<dcroxide_txscript::SigCache>>,
}

#[cfg(any(test, feature = "std"))]
impl OwnedBatch {
    /// Copy the collected items of one tree of `shared_block`.  `None`
    /// when their previous scripts come to more than
    /// [`MAX_POOLED_SCRIPT_BYTES`].
    ///
    /// Each item's transaction and hash are compared by address with
    /// the ones the tree holds at the item's `tx_idx`, in every build.
    /// A helper rebuilds the item from that index alone, and
    /// `dcroxide_txscript::Engine::set_tx_hash` compares the hash with
    /// its transaction only under debug assertions: without this check
    /// an index or a tree that went wrong on the way here would have a
    /// release build verify signatures against another transaction's
    /// hash, which can reject a valid block and can also accept a
    /// signature made for that other transaction.
    fn new(
        shared_block: &Arc<MsgBlock>,
        shared_hashes: &Arc<crate::blockhashes::BlockTxHashes>,
        tx_tree_regular: bool,
        items: &[ValidateItem<'_>],
        script_flags: dcroxide_txscript::ScriptFlags,
        sig_cache: Option<&Arc<dcroxide_txscript::SigCache>>,
    ) -> Option<OwnedBatch> {
        let total = items.iter().fold(0usize, |total, item| {
            total.saturating_add(item.pk_script.len())
        });
        if total > MAX_POOLED_SCRIPT_BYTES {
            return None;
        }
        let (txs, hashes) = tree(shared_block, shared_hashes, tx_tree_regular);
        let mut scripts = Vec::with_capacity(total);
        let mut owned = Vec::with_capacity(items.len());
        for item in items {
            assert!(
                txs.get(item.tx_idx)
                    .is_some_and(|tx| core::ptr::eq(tx, item.tx)),
                "a script item's transaction is not the block's at its position"
            );
            assert!(
                matches!(
                    (item.tx_hash, hashes.get(item.tx_idx)),
                    (Some(given), Some(held)) if core::ptr::eq(given, held)
                ),
                "a script item's hash is not the block's for its transaction"
            );
            assert!(
                item.tx_in_idx < item.tx.tx_in.len(),
                "a script item's input is not one of its transaction's"
            );
            let script_start = u32::try_from(scripts.len()).expect("at most the cap");
            scripts.extend_from_slice(item.pk_script);
            owned.push(OwnedItem {
                tx_idx: u32::try_from(item.tx_idx).expect("a position in a block's tree"),
                tx_in_idx: u32::try_from(item.tx_in_idx).expect("a position in a transaction"),
                script_start,
                script_len: u32::try_from(item.pk_script.len()).expect("at most the cap"),
                script_version: item.script_version,
            });
        }
        Some(OwnedBatch {
            block: Arc::clone(shared_block),
            tx_hashes: Arc::clone(shared_hashes),
            tx_tree_regular,
            items: owned,
            scripts,
            script_flags,
            sig_cache: sig_cache.cloned(),
        })
    }

    /// The item at `index` as the scoped path would hold it: the same
    /// transaction object and hash, found through [`tree`] as they were
    /// when the item was collected, and the copy of its previous script.
    fn item(&self, index: usize) -> ValidateItem<'_> {
        let item = &self.items[index];
        let (txs, hashes) = tree(&self.block, &self.tx_hashes, self.tx_tree_regular);
        let tx_idx = item.tx_idx as usize;
        let script_start = item.script_start as usize;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "the end of a script copied into the buffer, at most the buffer's length"
        )]
        let script_end = script_start + item.script_len as usize;
        ValidateItem {
            tx: &txs[tx_idx],
            tx_hash: Some(&hashes[tx_idx]),
            tx_idx,
            tx_in_idx: item.tx_in_idx as usize,
            pk_script: &self.scripts[script_start..script_end],
            script_version: item.script_version,
        }
    }
}

#[cfg(any(test, feature = "std"))]
impl crate::scriptpool::Batch for OwnedBatch {
    fn len(&self) -> usize {
        self.items.len()
    }

    fn check(&self, index: usize) -> Result<(), RuleError> {
        validate_item(
            &self.item(index),
            self.script_flags,
            self.sig_cache.as_deref(),
        )
    }

    fn chunk_size(&self) -> usize {
        let n = self.items.len();
        if n < 16 {
            1
        } else if n < 64 {
            4
        } else if n < 256 {
            16
        } else {
            32
        }
    }

    #[allow(
        clippy::arithmetic_side_effects,
        reason = "chunk size <= MAX_CHUNK = 32 and indices are bounded by start..end <= self.items.len()"
    )]
    fn check_range(&self, start: usize, end: usize) -> Result<(), (usize, RuleError)> {
        const MAX_CHUNK: usize = 32;
        let len = end.saturating_sub(start);
        if len <= 1 {
            return self.check(start).map_err(|e| (start, e));
        }
        debug_assert!(len <= MAX_CHUNK);

        let mut passed = [false; MAX_CHUNK];
        let mut cand_pos = [0usize; MAX_CHUNK];
        let mut cand_views: [Option<dcroxide_txscript::CanonicalP2pkhView<'_>>; MAX_CHUNK] =
            [None; MAX_CHUNK];
        let mut cand_len = 0usize;

        let mut pk33_bufs = [[0u8; 33]; MAX_CHUNK];
        let mut pk33_cand_idx = [0usize; MAX_CHUNK];
        let mut pk33_len = 0usize;
        let mut hashes20 = [[0u8; 20]; MAX_CHUNK];

        for offset in 0..len {
            let idx = start + offset;
            let it = self.item(idx);
            if it.script_version != 0 {
                continue;
            }
            let Some(tx_in) = it.tx.tx_in.get(it.tx_in_idx) else {
                continue;
            };
            let Some(view) = dcroxide_txscript::match_canonical_p2pkh(
                &tx_in.signature_script,
                it.pk_script,
                self.script_flags,
            ) else {
                continue;
            };
            let slot = cand_len;
            cand_len += 1;
            cand_pos[slot] = offset;
            cand_views[slot] = Some(view);
            if view.pk_bytes.len() == 33 {
                pk33_bufs[pk33_len].copy_from_slice(view.pk_bytes);
                pk33_cand_idx[pk33_len] = slot;
                pk33_len += 1;
            } else {
                hashes20[slot] = dcroxide_txscript::stdaddr::hash160(view.pk_bytes);
            }
        }

        if cand_len > 0 {
            let mut off = 0usize;
            while pk33_len - off >= 8 {
                let pks: [[u8; 33]; 8] = core::array::from_fn(|j| pk33_bufs[off + j]);
                let h8 = dcroxide_txscript::stdaddr::hash160_33_x8(&pks);
                for (j, h) in h8.into_iter().enumerate() {
                    hashes20[pk33_cand_idx[off + j]] = h;
                }
                off += 8;
            }
            while pk33_len - off >= 4 {
                let pks: [[u8; 33]; 4] = core::array::from_fn(|j| pk33_bufs[off + j]);
                let h4 = dcroxide_txscript::stdaddr::hash160_33_x4(&pks);
                for (j, h) in h4.into_iter().enumerate() {
                    hashes20[pk33_cand_idx[off + j]] = h;
                }
                off += 4;
            }
            while off < pk33_len {
                hashes20[pk33_cand_idx[off]] = dcroxide_txscript::stdaddr::hash160(&pk33_bufs[off]);
                off += 1;
            }

            let (txs, hashes) = tree(&self.block, &self.tx_hashes, self.tx_tree_regular);
            let mut batch_offsets = [0usize; MAX_CHUNK];
            let mut batch_items: [Option<dcroxide_txscript::CanonicalP2pkhItem<'_>>; MAX_CHUNK] =
                [None; MAX_CHUNK];
            let mut b_len = 0usize;
            for slot in 0..cand_len {
                let view = cand_views[slot].expect("populated view");
                if hashes20[slot] != view.pubkey_hash20 {
                    continue;
                }
                let offset = cand_pos[slot];
                let idx = start + offset;
                let owned = &self.items[idx];
                let tx_idx = owned.tx_idx as usize;
                let s_start = owned.script_start as usize;
                let s_end = s_start + owned.script_len as usize;
                batch_offsets[b_len] = offset;
                batch_items[b_len] = Some(dcroxide_txscript::CanonicalP2pkhItem {
                    kind: view.kind,
                    pk_script: &self.scripts[s_start..s_end],
                    tx: &txs[tx_idx],
                    tx_idx: owned.tx_in_idx as usize,
                    tx_hash: &hashes[tx_idx],
                    sig_bytes: view.sig_bytes,
                    pk_bytes: view.pk_bytes,
                });
                b_len += 1;
            }
            if b_len > 0 {
                let first = batch_items[0].expect("populated first batch item");
                let mut dense = [first; MAX_CHUNK];
                for i in 1..b_len {
                    dense[i] = batch_items[i].expect("populated batch item");
                }
                let mut valid = [false; MAX_CHUNK];
                dcroxide_txscript::verify_canonical_p2pkh_batch(
                    &dense[..b_len],
                    self.sig_cache.as_deref(),
                    true,
                    &mut valid[..b_len],
                );
                for i in 0..b_len {
                    if valid[i] {
                        passed[batch_offsets[i]] = true;
                    }
                }
            }
        }

        // Walk in strictly ascending index order so any failure returned is
        // guaranteed to be the lowest failing index in `start..end`.
        for (offset, &was_passed) in passed.iter().enumerate().take(len) {
            let idx = start + offset;
            if was_passed {
                debug_assert!(
                    validate_item(&self.item(idx), self.script_flags, None).is_ok(),
                    "batched OwnedBatch verdict disagreed with full Engine execution"
                );
                continue;
            }
            if let Err(err) = self.check(idx) {
                return Err((idx, err));
            }
        }
        Ok(())
    }
}

/// Validate every script in one of the block's transaction trees
/// against the utxo view (dcrd `checkBlockScripts`: the items collect
/// up front and validate across the worker pool, each engine sharing
/// the optional signature verification cache exactly as dcrd threads
/// its `sigCache` into `NewEngine`).
///
/// Every signature hash serializes and hashes its transaction's prefix,
/// as dcrd's does.  The connect checks call the crate's own form, which
/// is given the hashes of the block's transactions.
pub fn check_block_scripts(
    block: &MsgBlock,
    view: &crate::utxoview::UtxoView,
    tx_tree_regular: bool,
    script_flags: dcroxide_txscript::ScriptFlags,
    sig_cache: Option<&dcroxide_txscript::SigCache>,
    is_auto_revocations_enabled: bool,
) -> Result<(), RuleError> {
    check_block_scripts_inner(
        block,
        None,
        view,
        None,
        tx_tree_regular,
        script_flags,
        ScriptRunner::Scoped(sig_cache),
        is_auto_revocations_enabled,
    )
}

/// [`check_block_scripts`] given the hashes of the block's transactions,
/// which must have been computed from this very block: each engine is
/// handed the hash of the transaction it executes, so a `SigHashAll`
/// signature hash takes its prefix hash from it rather than hashing
/// the transaction's prefix once per signature
/// (`dcroxide_txscript::Engine::set_tx_hash`; dcrd has this switched
/// off, `txscript/opcode.go:27-32`).  The verdict and the error are
/// those of [`check_block_scripts`].
///
/// Under debug assertions the hashes are checked against the block
/// here and each one against its transaction where it enters the
/// engine.  A release build checks only that there is one hash per
/// transaction, so the signature hashes rest on the pairing rule of
/// [`crate::blockhashes`], as the keys of the block's new outputs do.
///
/// `runner` says where the checks run.  A pooled one must hold this
/// very block and these very hashes; a tree that goes to the script pool
/// has each of its items checked against them by address, in every
/// build.
#[cfg(test)]
pub(crate) fn check_block_scripts_with_hashes(
    block: &MsgBlock,
    tx_hashes: &crate::blockhashes::BlockTxHashes,
    view: &crate::utxoview::UtxoView,
    tx_tree_regular: bool,
    script_flags: dcroxide_txscript::ScriptFlags,
    runner: ScriptRunner<'_>,
    is_auto_revocations_enabled: bool,
) -> Result<(), RuleError> {
    tx_hashes.assert_for(block);
    check_block_scripts_inner(
        block,
        Some(tx_hashes),
        view,
        None,
        tx_tree_regular,
        script_flags,
        runner,
        is_auto_revocations_enabled,
    )
}

#[allow(clippy::too_many_arguments)]
fn check_block_scripts_with_journal(
    block: &MsgBlock,
    tx_hashes: &crate::blockhashes::BlockTxHashes,
    view: &crate::utxoview::UtxoView,
    journal: Option<(
        &[crate::chainio::SpentTxOut],
        &crate::journalscripts::JournalStarts,
    )>,
    tx_tree_regular: bool,
    script_flags: dcroxide_txscript::ScriptFlags,
    runner: ScriptRunner<'_>,
    is_auto_revocations_enabled: bool,
) -> Result<(), RuleError> {
    tx_hashes.assert_for(block);
    check_block_scripts_inner(
        block,
        Some(tx_hashes),
        view,
        journal,
        tx_tree_regular,
        script_flags,
        runner,
        is_auto_revocations_enabled,
    )
}

#[cfg(test)]
std::thread_local! {
    /// The script items this thread has collected from block trees: first
    /// those that carried their transaction's hash, then those that did
    /// not.  It exists in this crate's unit-test builds only, where the
    /// tests read it to tell which form of the block script check a
    /// processing call ran.
    pub(crate) static BLOCK_SCRIPT_ITEMS: core::cell::Cell<(u64, u64)> =
        const { core::cell::Cell::new((0, 0)) };

    /// The block script checks this thread ran with a pooled runner,
    /// and how many of them handed their batch to the script pool.  Like
    /// [`BLOCK_SCRIPT_ITEMS`] it exists in this crate's unit-test builds
    /// only, where the tests read it to tell which way a tree went.
    pub(crate) static BLOCK_SCRIPT_ROUTES: core::cell::Cell<(u64, u64)> =
        const { core::cell::Cell::new((0, 0)) };

    /// The block, the transaction hashes and the signature cache that
    /// the last batch this thread handed to the script pool held, by
    /// address; the cache's is null for a batch without one.  Like
    /// [`BLOCK_SCRIPT_ITEMS`] it exists in this crate's unit-test builds
    /// only.  The tests compare the addresses with those of allocations
    /// they keep alive across the check, to tell whose allocations a
    /// pooled batch held; nothing is ever read through them.
    pub(crate) static POOLED_BATCH_OWNERS: core::cell::Cell<PooledBatchOwners> = const {
        core::cell::Cell::new((core::ptr::null(), core::ptr::null(), core::ptr::null()))
    };

    /// How many block script items this thread skipped because their
    /// exact `(block, tx_hashes, tree, tx_idx, tx_in_idx, pk_script)`
    /// verdict was already established by [`crate::preverify::Preverifier`].
    pub(crate) static PREVERIFIED_SCRIPTS_SKIPPED: core::cell::Cell<u64> =
        const { core::cell::Cell::new(0) };
}

/// What [`POOLED_BATCH_OWNERS`] holds.
#[cfg(test)]
pub(crate) type PooledBatchOwners = (
    *const MsgBlock,
    *const crate::blockhashes::BlockTxHashes,
    *const dcroxide_txscript::SigCache,
);

/// The script items of one tree of a block, in block order: one for
/// every input that is not coinbase-style, of every transaction but the
/// revocations the automatic revocations agenda exempts.  Given the
/// block's transaction hashes, each item carries its transaction's.
#[cfg(test)]
fn block_script_items<'a>(
    block: &'a MsgBlock,
    tx_hashes: Option<&'a crate::blockhashes::BlockTxHashes>,
    view: &'a crate::utxoview::UtxoView,
    tx_tree_regular: bool,
    is_auto_revocations_enabled: bool,
) -> Result<Vec<ValidateItem<'a>>, RuleError> {
    block_script_items_with_preverified(
        block,
        tx_hashes,
        view,
        None,
        tx_tree_regular,
        is_auto_revocations_enabled,
        #[cfg(any(test, feature = "std"))]
        dcroxide_txscript::ScriptFlags(0),
        #[cfg(any(test, feature = "std"))]
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn block_script_items_with_preverified<'a>(
    block: &'a MsgBlock,
    tx_hashes: Option<&'a crate::blockhashes::BlockTxHashes>,
    view: &'a crate::utxoview::UtxoView,
    journal: Option<(
        &'a [crate::chainio::SpentTxOut],
        &crate::journalscripts::JournalStarts,
    )>,
    tx_tree_regular: bool,
    is_auto_revocations_enabled: bool,
    #[cfg(any(test, feature = "std"))] script_flags: dcroxide_txscript::ScriptFlags,
    #[cfg(any(test, feature = "std"))] mut preverified: Option<
        crate::preverify::PreverifiedCursor<'_>,
    >,
) -> Result<Vec<ValidateItem<'a>>, RuleError> {
    // The tree's transactions and their hashes are chosen together, and
    // a hash is read by its transaction's own position in the tree
    // (never by walking the two lists side by side, which would stop at
    // the shorter one and leave transactions unchecked).
    let (txs, hashes) = block_tree(block, tx_hashes, tx_tree_regular);
    // When pre-verified verdicts are attached, almost all P2PKH inputs
    // are skipped without entering `items`, so avoid allocating a full
    // buffer up front when none may be needed.
    #[cfg(any(test, feature = "std"))]
    let mut items = if preverified.is_some() {
        Vec::new()
    } else {
        let room = txs
            .iter()
            .flat_map(|tx| &tx.tx_in)
            .filter(|tx_in| tx_in.previous_out_point.index != u32::MAX)
            .count();
        Vec::with_capacity(room)
    };
    #[cfg(not(any(test, feature = "std")))]
    let mut items = {
        let room = txs
            .iter()
            .flat_map(|tx| &tx.tx_in)
            .filter(|tx_in| tx_in.previous_out_point.index != u32::MAX)
            .count();
        Vec::with_capacity(room)
    };
    for (tx_idx, tx) in txs.iter().enumerate() {
        let tx_hash = hashes.map(|hashes| &hashes[tx_idx]);
        // Skip version 2+ revocations under the automatic revocations
        // agenda since consensus already enforces their outputs.
        if is_auto_revocations_enabled
            && !tx_tree_regular
            && tx.version >= dcroxide_stake::TX_VERSION_AUTO_REVOCATIONS
            && dcroxide_stake::is_ssrtx(tx)
        {
            continue;
        }
        for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
            // Skip coinbase-style inputs.
            if tx_in.previous_out_point.index == u32::MAX {
                continue;
            }
            let (pk_script, script_version): (&'a [u8], u16) = if let Some((stxos, starts)) =
                journal
                && let Some(stxo) = starts.stxo_for_input(stxos, tx, tx_idx, tx_in_idx)
            {
                debug_assert_eq!(
                    view.lookup_entry(&tx_in.previous_out_point)
                        .map(|e| (e.pk_script(), e.script_version())),
                    Some((stxo.pk_script.as_slice(), stxo.script_version)),
                    "spend journal script disagreed with UtxoView during script collection"
                );
                (stxo.pk_script.as_slice(), stxo.script_version)
            } else {
                let Some(entry) = view.lookup_entry(&tx_in.previous_out_point) else {
                    return Err(rule_error(
                        RuleErrorKind::MissingTxOut,
                        format!(
                            "unable to find unspent output {} referenced from transaction \
                             {}:{tx_in_idx}",
                            tx_in.previous_out_point,
                            tx.tx_hash()
                        ),
                    ));
                };
                (entry.pk_script(), entry.script_version())
            };
            let item = ValidateItem {
                tx,
                tx_hash,
                tx_idx,
                tx_in_idx,
                pk_script,
                script_version,
            };
            #[cfg(any(test, feature = "std"))]
            if let Some(cursor) = preverified.as_mut()
                && cursor.is_verified(tx_idx, tx_in_idx, item.script_version, item.pk_script)
            {
                // Under debug assertions, re-verify from scratch (without
                // the sig cache) to confirm full agreement with Engine.
                debug_assert!(
                    validate_item(&item, script_flags, None).is_ok(),
                    "pre-verified script verdict disagreed with full Engine execution"
                );
                #[cfg(test)]
                PREVERIFIED_SCRIPTS_SKIPPED.set(PREVERIFIED_SCRIPTS_SKIPPED.get().wrapping_add(1));
                continue;
            }
            items.push(item);
        }
    }
    Ok(items)
}

/// The body of [`check_block_scripts`] and
/// [`check_block_scripts_with_hashes`]: collect the tree's items and
/// run them where `runner` says.
#[allow(clippy::too_many_arguments)]
fn check_block_scripts_inner(
    block: &MsgBlock,
    tx_hashes: Option<&crate::blockhashes::BlockTxHashes>,
    view: &crate::utxoview::UtxoView,
    journal: Option<(
        &[crate::chainio::SpentTxOut],
        &crate::journalscripts::JournalStarts,
    )>,
    tx_tree_regular: bool,
    script_flags: dcroxide_txscript::ScriptFlags,
    runner: ScriptRunner<'_>,
    is_auto_revocations_enabled: bool,
) -> Result<(), RuleError> {
    #[cfg(any(test, feature = "std"))]
    let preverified_cursor = match runner {
        ScriptRunner::Pooled {
            block: shared_block,
            tx_hashes: shared_hashes,
            ..
        } if core::ptr::eq(Arc::as_ptr(shared_block), block)
            && tx_hashes.is_some_and(|h| core::ptr::eq(Arc::as_ptr(shared_hashes), h)) =>
        {
            shared_hashes
                .preverified()
                .filter(|pv| {
                    pv.matches_alloc(shared_block, shared_hashes) && pv.matches_flags(script_flags)
                })
                .map(|pv| {
                    pv.wait_for_active_workers();
                    pv.cursor(tx_tree_regular)
                })
        }
        _ => None,
    };
    let items = block_script_items_with_preverified(
        block,
        tx_hashes,
        view,
        journal,
        tx_tree_regular,
        is_auto_revocations_enabled,
        #[cfg(any(test, feature = "std"))]
        script_flags,
        #[cfg(any(test, feature = "std"))]
        preverified_cursor,
    )?;
    #[cfg(test)]
    {
        // Counted from what each item holds, not from whether hashes
        // were handed in, so that an item left without its hash shows.
        let (with_hash, without) = BLOCK_SCRIPT_ITEMS.get();
        let carrying = items.iter().filter(|item| item.tx_hash.is_some()).count() as u64;
        let collected = items.len() as u64;
        BLOCK_SCRIPT_ITEMS.set((
            with_hash.wrapping_add(carrying),
            without.wrapping_add(collected.wrapping_sub(carrying)),
        ));
        if let ScriptRunner::Pooled { .. } = runner {
            let (pooled_runner, to_pool) = BLOCK_SCRIPT_ROUTES.get();
            BLOCK_SCRIPT_ROUTES.set((pooled_runner.wrapping_add(1), to_pool));
        }
    }
    if items.is_empty() {
        return Ok(());
    }

    // The script pool takes the tree when the runner offers it, the
    // tree has enough items for helpers to pay, the machine has more
    // than one CPU, and the previous scripts are small enough to copy.
    // Every other tree, and every tree of a build without threads, goes
    // to `validate_items`, with the same verdict and the same error for
    // a failing input.  With more than one failing input a tree the
    // pool runs names the one of lowest index, on every run.  So does
    // `validate_items` for a tree below its own parallel threshold; for
    // a larger one it names whichever failure is recorded first, as
    // dcrd's validator does for every batch (scriptval.go:141-163).
    #[cfg(any(test, feature = "std"))]
    if let ScriptRunner::Pooled {
        block: shared_block,
        tx_hashes: shared_hashes,
        sig_cache,
        ..
    } = runner
        && items.len() >= crate::scriptpool::MIN_POOLED_ITEMS
    {
        let pool = crate::scriptpool::Pool::global();
        if pool.width() > 0
            && let Some(batch) = OwnedBatch::new(
                shared_block,
                shared_hashes,
                tx_tree_regular,
                &items,
                script_flags,
                sig_cache,
            )
        {
            #[cfg(test)]
            {
                let (pooled_runner, to_pool) = BLOCK_SCRIPT_ROUTES.get();
                BLOCK_SCRIPT_ROUTES.set((pooled_runner, to_pool.wrapping_add(1)));
                POOLED_BATCH_OWNERS.set((
                    Arc::as_ptr(&batch.block),
                    Arc::as_ptr(&batch.tx_hashes),
                    batch
                        .sig_cache
                        .as_ref()
                        .map_or(core::ptr::null(), Arc::as_ptr),
                ));
            }
            return pool.run(batch);
        }
    }
    validate_items(&items, script_flags, runner.sig_cache())
}

/// A UTXO view as the previous-script source a version 2 filter build
/// reads (dcrd hands its `UtxoViewpoint` to `blockcf2.Regular`, which
/// looks each script up with `LookupEntry`), for `check_connect_block`
/// and the chain's `load_or_create_filter`.
pub(crate) struct ViewScripts<'a>(pub(crate) &'a crate::utxoview::UtxoView);

impl dcroxide_gcs::blockcf2::PrevScripter for ViewScripts<'_> {
    fn prev_script(&self, out: &OutPoint) -> Option<(u16, &[u8])> {
        let entry = self.0.lookup_entry(out)?;
        Some((entry.script_version(), entry.pk_script()))
    }
}

/// The version 2 filter of a block the view has just been connected to
/// (dcrd `blockcf2.Regular` over that view), handed the type of each
/// stake transaction, for the connect checks and for the chain's attach
/// of a block added without full validation.
///
/// dcrd looks each previous script up in the view.  Every one of those
/// outputs was spent by the connect, which appended each, script and all,
/// to the spend journal as it spent it, so with the journal and where
/// each transaction's entries begin in it the scripts are read from it by
/// the input's place, and from the view only for an input it cannot place
/// (`crate::journalscripts`).  Under debug assertions the filter is built
/// from the view again and compared.  Without a journal it is built from
/// the view.
pub(crate) fn connected_block_filter_with_speculative(
    block: &MsgBlock,
    stake_types: &[dcroxide_stake::TxType],
    view: &crate::utxoview::UtxoView,
    journal: Option<(
        &[crate::chainio::SpentTxOut],
        &crate::journalscripts::BlockJournalStarts,
    )>,
    speculative: Option<&crate::blockhashes::SpeculativeFilter>,
) -> Result<(alloc::sync::Arc<dcroxide_gcs::FilterV2>, Hash), dcroxide_gcs::blockcf2::RegularError>
{
    if let Some(spec) = speculative {
        let view_scripts = ViewScripts(view);
        let matched = match journal {
            Some((journal, starts)) => {
                let scripts = crate::journalscripts::JournalScripts::new(
                    block,
                    journal,
                    &starts.stake,
                    &starts.regular,
                    &view_scripts,
                );
                spec.verify(block, &scripts)
            }
            None => {
                struct ViewInputScripts<'a>(&'a crate::utxoview::UtxoView);
                impl dcroxide_gcs::blockcf2::InputScripts for ViewInputScripts<'_> {
                    fn input_script(
                        &self,
                        _: i8,
                        _: usize,
                        _: usize,
                        prev_out: &OutPoint,
                    ) -> Option<(u16, &[u8])> {
                        let e = self.0.lookup_entry(prev_out)?;
                        Some((e.script_version(), e.pk_script()))
                    }
                }
                spec.verify(block, &ViewInputScripts(view))
            }
        };
        if matched {
            let filter = spec.filter_arc();
            let filter_hash = spec.filter_hash();
            #[cfg(debug_assertions)]
            {
                let ref_filter = connected_block_filter(block, stake_types, view, journal)
                    .expect("verified speculative filter must match connected_block_filter");
                debug_assert_eq!(
                    *filter, ref_filter,
                    "speculative filter disagreed with fresh build"
                );
                debug_assert_eq!(
                    filter_hash,
                    ref_filter.hash(),
                    "speculative filter hash disagreed with fresh build"
                );
            }
            return Ok((filter, filter_hash));
        }
    }
    let filter = connected_block_filter(block, stake_types, view, journal)?;
    let filter_hash = filter.hash();
    Ok((alloc::sync::Arc::new(filter), filter_hash))
}

pub(crate) fn connected_block_filter(
    block: &MsgBlock,
    stake_types: &[dcroxide_stake::TxType],
    view: &crate::utxoview::UtxoView,
    journal: Option<(
        &[crate::chainio::SpentTxOut],
        &crate::journalscripts::BlockJournalStarts,
    )>,
) -> Result<dcroxide_gcs::FilterV2, dcroxide_gcs::blockcf2::RegularError> {
    let view_scripts = ViewScripts(view);
    let by_view = || dcroxide_gcs::blockcf2::regular_with_types(block, stake_types, &view_scripts);
    match journal {
        Some((journal, starts)) => {
            let scripts = crate::journalscripts::JournalScripts::new(
                block,
                journal,
                &starts.stake,
                &starts.regular,
                &view_scripts,
            );
            let built = dcroxide_gcs::blockcf2::regular_by_input(block, stake_types, &scripts);
            debug_assert_eq!(
                built,
                by_view(),
                "the filter built from the spend journal is not the one the view gives"
            );
            built
        }
        None => by_view(),
    }
}

/// Perform the final battery of checks needed to connect the block to
/// the main chain, connecting the view and producing the spend
/// journal and header commitment filter (dcrd `checkConnectBlock`).
///
/// The caller supplies the disapproved-parent spend journal lazily
/// (dcrd fetches it from the database only when it disapproves its
/// parent), whether scripts should run (dcrd derives this from bulk
/// import mode and the assumed-valid ancestor), and the optional
/// shared signature verification cache for the script checks (dcrd's
/// `b.sigCache`).  The parent's past median time the LN features
/// sequence locks need is computed here from `view_chain` at the
/// parent, as dcrd does with `node.parent.CalcPastMedianTime()`.  The
/// treasury spend checks from dcrd's `tspendChecks` require prior
/// block data, so the caller supplies them through
/// `full_tspend_checks`: the chain engine passes its full battery, and
/// chainless callers must name the stateless window subset
/// ([`tspend_checks_stateless`]) explicitly.
///
/// On success the version 2 committed filter built for the header
/// commitment check is returned, so the caller can store it without
/// building it a second time (dcrd hands it back through the
/// `hdrCommitments` out-param for the same reason).
///
/// `parent_stxos` is only invoked when the block disapproves its
/// parent, so callers must not pay to decode it on the approve path.
/// It is handed the parent's own treasury flag, computed here from the
/// parent's parent as dcrd computes it (`validate.go:4416-4428`), which
/// differs from the block's own at the treasury agenda activation
/// boundary; the parent is undone with the same flag.
#[allow(clippy::too_many_arguments)]
pub fn check_connect_block<SP: dcroxide_standalone::SubsidyParams>(
    view_chain: &impl FullChainView,
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    node_height: i64,
    node_hash: Hash,
    node_voters: u16,
    node_vote_bits: u16,
    block: &MsgBlock,
    parent: &MsgBlock,
    parent_stxos: impl FnOnce(bool) -> Result<Vec<crate::chainio::SpentTxOut>, RuleError>,
    view: &mut crate::utxoview::UtxoView,
    resolver: &impl crate::utxoview::UtxoResolver,
    stxos: Option<&mut Vec<crate::chainio::SpentTxOut>>,
    run_scripts: bool,
    sig_cache: Option<&dcroxide_txscript::SigCache>,
    full_tspend_checks: FullTspendChecks<'_>,
    params: &Params,
) -> Result<dcroxide_gcs::FilterV2, RuleError> {
    let tx_hashes = crate::blockhashes::BlockTxHashes::compute(block);
    let tx_types = crate::blockhashes::BlockTxTypes::compute(block);
    check_connect_block_with_hashes(
        view_chain,
        subsidy_cache,
        node_height,
        node_hash,
        node_voters,
        node_vote_bits,
        block,
        &tx_hashes,
        &tx_types,
        None,
        None,
        parent,
        parent_stxos,
        view,
        resolver,
        stxos,
        run_scripts,
        ScriptRunner::Scoped(sig_cache),
        full_tspend_checks,
        params,
    )
    .map(|(filter, _)| alloc::sync::Arc::unwrap_or_clone(filter))
}

/// [`check_connect_block`] given the hashes of the block's transactions
/// (dcrd `checkConnectBlock` reading them from its `dcrutil.Block`),
/// which must have been computed from this very block, and told through
/// `script_runner` where the script checks run.  A pooled runner must
/// hold this very block and these very hashes.
///
/// `tx_types` is the classification of the block's transactions, which
/// must be this very block's: the connect of each transaction and the
/// filter read the types from it, where dcrd's `AddTxOuts` and
/// `blockcf2.Regular` classify each transaction themselves.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_connect_block_with_hashes<SP: dcroxide_standalone::SubsidyParams>(
    view_chain: &impl FullChainView,
    subsidy_cache: &mut dcroxide_standalone::SubsidyCache<SP>,
    node_height: i64,
    node_hash: Hash,
    node_voters: u16,
    node_vote_bits: u16,
    block: &MsgBlock,
    tx_hashes: &crate::blockhashes::BlockTxHashes,
    tx_types: &crate::blockhashes::BlockTxTypes,
    sig_ops: Option<&crate::blockhashes::BlockSigOps>,
    speculative_filter: Option<&crate::blockhashes::SpeculativeFilter>,
    parent: &MsgBlock,
    parent_stxos: impl FnOnce(bool) -> Result<Vec<crate::chainio::SpentTxOut>, RuleError>,
    view: &mut crate::utxoview::UtxoView,
    resolver: &impl crate::utxoview::UtxoResolver,
    mut stxos: Option<&mut Vec<crate::chainio::SpentTxOut>>,
    run_scripts: bool,
    script_runner: ScriptRunner<'_>,
    full_tspend_checks: FullTspendChecks<'_>,
    params: &Params,
) -> Result<(alloc::sync::Arc<dcroxide_gcs::FilterV2>, Hash), RuleError> {
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "node_height is a u32 header height widened to i64, so - 1 cannot overflow"
    )]
    let prev_height = node_height - 1;
    // The view must be from the point of view of the parent.
    assert_eq!(
        view.best_hash(),
        block.header.prev_block,
        "inconsistent view when checking block connection"
    );

    // Each tree's transaction hashes come from the caller, computed
    // once for the block, and are threaded through the connect helpers
    // below (dcrd's `dcrutil.Tx` wrapper memoizes the hash;
    // `MsgTx::tx_hash` re-serializes per call).
    tx_hashes.assert_for(block);
    script_runner.assert_for(block, tx_hashes);
    tx_types.assert_for(block);
    let regular_tx_hashes: &[Hash] = tx_hashes.regular();
    let stake_tx_hashes: &[Hash] = tx_hashes.stake();

    let is_treasury_enabled =
        crate::agendas::is_treasury_agenda_active(view_chain, Some(prev_height), params)?;

    // The treasury subsidy goes to the treasurybase under the agenda
    // and to the organization address before it.  dcrd 2.2 moved the
    // treasury spend checks to after the stake tree is connected (so
    // the input checks in checkTreasurySpendInputs have already run),
    // so only the treasurybase is verified here.
    if is_treasury_enabled {
        check_treasury_base(
            subsidy_cache,
            &block.stransactions[0],
            node_height,
            node_voters,
        )?;
    } else {
        coinbase_pays_treasury_address(
            subsidy_cache,
            &block.transactions[0],
            node_height,
            node_voters,
            params,
        )?;
    }

    let script_flags = if run_scripts {
        consensus_script_verify_flags(view_chain, Some(prev_height), params)?
    } else {
        dcroxide_txscript::ScriptFlags(0)
    };

    let is_auto_revocations_enabled =
        crate::agendas::is_auto_revocations_agenda_active(view_chain, Some(prev_height), params)?;

    // Undo the parent's regular transactions when this block
    // disapproves them, with the parent's own treasury flag.  The parent
    // spend journal is only decoded here, on the disapprove path,
    // exactly like dcrd.
    if node_height > 1 && !vote_bits_approve_parent(node_vote_bits) {
        let is_parent_treasury_enabled = crate::agendas::is_parent_treasury_agenda_active(
            view_chain,
            Some(prev_height),
            params,
        )?;
        let parent_stxos = parent_stxos(is_parent_treasury_enabled)?;
        view.disconnect_disapproved_block(
            parent,
            &parent_stxos,
            resolver,
            is_parent_treasury_enabled,
        )?;
    }

    // Duplicate transaction checking is a no-op at this version.
    check_dup_txs(&block.stransactions, |op| view.lookup_entry(op), 1)?;

    // Add utxo entries that were valid under old consensus rules but
    // are no longer valid and would therefore cause the block to be
    // incorrectly rejected, ahead of the fetch as dcrd does since
    // `96a55a74` (`validate.go:4438-4441`).
    view.add_sbss_violations(params, block, regular_tx_hashes, is_treasury_enabled);

    // Load all of the utxos referenced by the block that are not
    // already in the view.
    view.fetch_input_utxos(block, regular_tx_hashes, resolver, is_treasury_enabled);

    // Determine the subsidy split.
    let split =
        crate::agendas::is_subsidy_split_agenda_active(view_chain, Some(prev_height), params)?;
    let split_r2 =
        crate::agendas::is_subsidy_split_r2_agenda_active(view_chain, Some(prev_height), params)?;
    let subsidy_split_variant = if split_r2 {
        dcroxide_standalone::SubsidySplitVariant::Dcp0012
    } else if split {
        dcroxide_standalone::SubsidySplitVariant::Dcp0010
    } else {
        dcroxide_standalone::SubsidySplitVariant::Original
    };

    // Where each transaction's entries begin in the spend journal, kept
    // as the trees connect when there is a journal, for the filter below.
    let mut journal_starts = if stxos.is_some() {
        crate::journalscripts::BlockJournalStarts::for_block(block)
    } else {
        crate::journalscripts::BlockJournalStarts::default()
    };

    // Connect the stake tree with full checks; the returned fees are
    // carried forward into the regular tree (dcrd 2.2 folded
    // getStakeTreeFees into this return).
    let prev_header = &parent.header;
    let stake_pre_sig_ops = sig_ops.and_then(|s| s.for_tree(true, is_treasury_enabled));
    let reg_pre_sig_ops = sig_ops.and_then(|s| s.for_tree(false, is_treasury_enabled));
    let mut stake_filter_check = speculative_filter.map(|s| s.stake_inline_verifier());
    let stake_tree_fees = check_transactions_and_connect_typed(
        subsidy_cache,
        0,
        node_height,
        node_hash,
        node_voters,
        prev_header,
        &block.stransactions,
        stake_tx_hashes,
        tx_types.stake(),
        stake_pre_sig_ops,
        view,
        stxos.as_deref_mut(),
        Some(&mut journal_starts.stake),
        stake_filter_check.as_mut(),
        true,
        is_treasury_enabled,
        is_auto_revocations_enabled,
        subsidy_split_variant,
        params,
    )?;

    // Verify treasury spends now that the stake tree — and thus the
    // treasury spend input checks in checkTreasurySpendInputs — has
    // been validated and the view is coherent (dcrd 2.2 moved this
    // after the stake tree connect).
    if is_treasury_enabled {
        full_tspend_checks(block)?;
    }

    // Enforce sequence locks once the LN features agenda is active.
    let ln_features_active =
        crate::agendas::is_ln_features_agenda_active(view_chain, Some(prev_height), params)?;
    let mut prev_median_time = 0i64;
    if ln_features_active {
        prev_median_time = crate::stakever::calc_past_median_time(
            &crate::sequencelock::AsVersionView(view_chain),
            prev_height,
        );
        let stake_journal = stxos.as_deref().map(Vec::as_slice);
        for (tx_idx, stx) in block.stransactions.iter().enumerate() {
            let lock = crate::sequencelock::calc_sequence_lock_indexed(
                view_chain,
                node_height,
                stx,
                Some(tx_types.stake()[tx_idx]),
                is_treasury_enabled,
                |tx_in_idx, op| {
                    if let Some(j) = stake_journal
                        && let Some(stxo) = journal_starts
                            .stake
                            .stxo_for_input(j, stx, tx_idx, tx_in_idx)
                    {
                        debug_assert_eq!(
                            view.lookup_entry(op).map(|e| e.block_height()),
                            Some(i64::from(stxo.block_height))
                        );
                        return Some(i64::from(stxo.block_height));
                    }
                    Some(view.lookup_entry(op)?.block_height())
                },
                true,
                params,
            )?;
            if !sequence_lock_active(&lock, node_height, prev_median_time) {
                return Err(rule_error(
                    RuleErrorKind::UnfinalizedTx,
                    "block contains stake transaction whose input sequence locks are \
                     not met",
                ));
            }
        }
    }

    if run_scripts {
        check_block_scripts_with_journal(
            block,
            tx_hashes,
            view,
            stxos
                .as_deref()
                .map(|j| (j.as_slice(), &journal_starts.stake)),
            false,
            script_flags,
            script_runner,
            is_auto_revocations_enabled,
        )?;
    }

    check_dup_txs(&block.transactions, |op| view.lookup_entry(op), 0)?;

    // Connect the regular tree with full checks, carrying the stake
    // tree fees forward.
    let mut reg_filter_check = speculative_filter
        .filter(|_| stake_filter_check.as_ref().is_some_and(|v| v.is_complete()))
        .map(|s| s.regular_inline_verifier());
    let _ = check_transactions_and_connect_typed(
        subsidy_cache,
        stake_tree_fees,
        node_height,
        node_hash,
        node_voters,
        prev_header,
        &block.transactions,
        regular_tx_hashes,
        tx_types.regular(),
        reg_pre_sig_ops,
        view,
        stxos.as_deref_mut(),
        Some(&mut journal_starts.regular),
        reg_filter_check.as_mut(),
        false,
        is_treasury_enabled,
        is_auto_revocations_enabled,
        subsidy_split_variant,
        params,
    )?;

    if ln_features_active {
        let reg_journal = stxos.as_deref().map(Vec::as_slice);
        for (tx_idx, tx) in block.transactions.iter().enumerate().skip(1) {
            let lock = crate::sequencelock::calc_sequence_lock_indexed(
                view_chain,
                node_height,
                tx,
                Some(tx_types.regular()[tx_idx]),
                is_treasury_enabled,
                |tx_in_idx, op| {
                    if let Some(j) = reg_journal
                        && let Some(stxo) = journal_starts
                            .regular
                            .stxo_for_input(j, tx, tx_idx, tx_in_idx)
                    {
                        debug_assert_eq!(
                            view.lookup_entry(op).map(|e| e.block_height()),
                            Some(i64::from(stxo.block_height))
                        );
                        return Some(i64::from(stxo.block_height));
                    }
                    Some(view.lookup_entry(op)?.block_height())
                },
                true,
                params,
            )?;
            if !sequence_lock_active(&lock, node_height, prev_median_time) {
                return Err(rule_error(
                    RuleErrorKind::UnfinalizedTx,
                    "block contains transaction whose input sequence locks are not met",
                ));
            }
        }
    }

    let (filter, filter_hash) = if let Some(spec) = speculative_filter
        && stake_filter_check.as_ref().is_some_and(|v| v.is_complete())
        && reg_filter_check.as_ref().is_some_and(|v| v.is_complete())
    {
        let filter = spec.filter_arc();
        let filter_hash = spec.filter_hash();
        #[cfg(debug_assertions)]
        {
            let ref_filter = connected_block_filter(
                block,
                tx_types.stake(),
                view,
                stxos
                    .as_deref()
                    .map(|journal| (journal.as_slice(), &journal_starts)),
            )
            .expect("inline-verified speculative filter must match connected_block_filter");
            debug_assert_eq!(
                *filter, ref_filter,
                "inline-verified speculative filter disagreed with fresh build"
            );
            debug_assert_eq!(
                filter_hash,
                ref_filter.hash(),
                "inline-verified speculative filter hash disagreed with fresh build"
            );
        }
        (filter, filter_hash)
    } else {
        connected_block_filter_with_speculative(
            block,
            tx_types.stake(),
            view,
            stxos
                .as_deref()
                .map(|journal| (journal.as_slice(), &journal_starts)),
            None,
        )
        .map_err(|e| rule_error(RuleErrorKind::MissingTxOut, format!("{e}")))?
    };

    let hdr_commitments_active =
        crate::agendas::is_header_commitments_agenda_active(view_chain, Some(prev_height), params)?;
    if hdr_commitments_active {
        let want_commitment_root = calc_commitment_root_v1(filter_hash);
        if block.header.stake_root != want_commitment_root {
            return Err(rule_error(
                RuleErrorKind::BadCommitmentRoot,
                format!(
                    "block commitment root is invalid - block header indicates {}, but \
                     calculated value is {want_commitment_root}",
                    block.header.stake_root
                ),
            ));
        }
    }

    if run_scripts {
        check_block_scripts_with_journal(
            block,
            tx_hashes,
            view,
            stxos
                .as_deref()
                .map(|j| (j.as_slice(), &journal_starts.regular)),
            true,
            script_flags,
            script_runner,
            is_auto_revocations_enabled,
        )?;
    }

    // The block one coinbase pays the initial token distribution.
    if node_height == 1 {
        block_one_coinbase_pays_tokens(&block.transactions[0], params)?;
    }

    view.set_best_hash(node_hash);
    Ok((filter, filter_hash))
}

/// Validate the scripts for all of a transaction's inputs against the
/// referenced output scripts (dcrd `ValidateTransactionScripts`).
///
/// The inputs collect into the same items the block path builds and
/// run through the same engine setup, on the scoped workers of
/// `validate_items`, with the signature cache threaded through
/// `sig_cache` exactly as dcrd wires its `sigCache` -- dcrd hands both
/// entry points one `txValidator`, and the port shares those workers
/// with the public block checks ([`check_block_scripts`] and
/// [`check_connect_block`]).  The blocks the chain connects are the
/// exception: a tree of theirs with `MIN_POOLED_ITEMS` items or more
/// runs on the crate's script pool (`ScriptRunner`), through the same
/// per-item check.
///
/// An entry is missing only when the lookup returns none: dcrd's
/// `UtxoViewpoint.PrevScript` checks `entry == nil` and nothing else
/// (utxoviewpoint.go:196-205), so a spent entry still supplies its
/// script, as it does in [`check_block_scripts`].
pub fn validate_transaction_scripts<'a>(
    tx: &MsgTx,
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    script_flags: dcroxide_txscript::ScriptFlags,
    sig_cache: Option<&dcroxide_txscript::SigCache>,
    is_auto_revocations_enabled: bool,
) -> Result<(), RuleError> {
    validate_transaction_scripts_with_hash(
        tx,
        None,
        lookup_entry,
        script_flags,
        sig_cache,
        is_auto_revocations_enabled,
    )
}

/// [`validate_transaction_scripts`] with an optional precomputed
/// transaction hash so signature-hash prefix hashing does not re-hash
/// `tx` for every input on the mempool and mining-template paths.
pub fn validate_transaction_scripts_with_hash<'a>(
    tx: &MsgTx,
    tx_hash: Option<&Hash>,
    lookup_entry: impl Fn(&OutPoint) -> Option<&'a crate::UtxoEntry>,
    script_flags: dcroxide_txscript::ScriptFlags,
    sig_cache: Option<&dcroxide_txscript::SigCache>,
    is_auto_revocations_enabled: bool,
) -> Result<(), RuleError> {
    // Skip revocations if the automatic ticket revocations agenda is
    // active and the transaction version is greater than or equal to
    // 2.  This is allowed since consensus rules enforce that
    // revocations MUST pay to the addresses specified by the original
    // commitments in the ticket.
    if is_auto_revocations_enabled
        && tx.version >= dcroxide_stake::TX_VERSION_AUTO_REVOCATIONS
        && dcroxide_stake::is_ssrtx(tx)
    {
        return Ok(());
    }

    // Collect all of the transaction inputs and required information
    // for validation.  The referenced output script is borrowed
    // straight from the looked-up entry -- no copy (dcrd hands the
    // engine the view entry's script slice).
    let mut items = Vec::with_capacity(tx.tx_in.len());
    for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
        // Skip coinbases.
        if tx_in.previous_out_point.index == u32::MAX {
            continue;
        }

        // Ensure the referenced input utxo is available.
        let prev_out = &tx_in.previous_out_point;
        let Some(entry) = lookup_entry(prev_out) else {
            let hash = tx_hash.copied().unwrap_or_else(|| tx.tx_hash());
            return Err(rule_error(
                RuleErrorKind::MissingTxOut,
                format!(
                    "unable to find unspent output {prev_out} referenced from \
                     transaction {hash}:{tx_in_idx}"
                ),
            ));
        };
        items.push(ValidateItem {
            tx,
            tx_hash,
            tx_idx: 0,
            tx_in_idx,
            pk_script: entry.pk_script(),
            script_version: entry.script_version(),
        });
    }

    // Validate all of the inputs.  The first runs on the calling thread
    // before any worker is spawned: `validate_items` creates its
    // workers per call (the persistent pool serves block connects
    // only), and on the relay path that would let a transaction whose
    // first signature is garbage buy up to one thread per core before
    // it is rejected.  The verdict is unchanged: dcrd's `txValidator`
    // returns whichever failing input comes off its result channel
    // first (scriptval.go:141-163), so a failing first input is an
    // answer dcrd can give, and every input is still verified exactly
    // once.  The block path keeps its measured fan-out.
    let Some((first, rest)) = items.split_first() else {
        return Ok(());
    };
    validate_item(first, script_flags, sig_cache)?;
    validate_items(rest, script_flags, sig_cache)
}

#[cfg(test)]
mod tests {
    use super::*;

    use dcroxide_chaincfg::mainnet_params;
    use dcroxide_stake::TxType;
    use dcroxide_wire::{BlockHeader, TxOut};

    std::thread_local! {
        /// How many more script validation workers the calling thread
        /// may spawn before spawning "fails"; `None` leaves spawning
        /// to the OS.
        pub(super) static WORKER_SPAWN_BUDGET: core::cell::Cell<Option<usize>> =
            const { core::cell::Cell::new(None) };
    }

    fn zero_header() -> BlockHeader {
        BlockHeader::from_bytes(&[0u8; 180]).expect("zero header").0
    }

    fn outpoint(fill: u8, index: u32) -> OutPoint {
        OutPoint {
            hash: Hash([fill; 32]),
            index,
            tree: 0,
        }
    }

    /// A transaction spending `n` distinct outputs with empty signature
    /// scripts.
    fn spender(n: usize) -> MsgTx {
        MsgTx {
            tx_in: (0..n)
                .map(|i| TxIn {
                    previous_out_point: outpoint(0x11, i as u32),
                    sequence: u32::MAX,
                    ..TxIn::default()
                })
                .collect(),
            tx_out: vec![TxOut {
                value: 1,
                version: 0,
                pk_script: vec![dcroxide_txscript::OP_TRUE],
            }],
            ..MsgTx::default()
        }
    }

    fn entry(pk_script: Vec<u8>, tx_type: TxType, ticket_min_outs: Option<Vec<u8>>) -> UtxoEntry {
        UtxoEntry::new(
            100_000_000,
            pk_script,
            100,
            0,
            0,
            false,
            false,
            tx_type,
            ticket_min_outs,
        )
    }

    use crate::UtxoEntry;

    #[test]
    fn go_hash_slice_string_matches_go_slice_format() {
        assert_eq!(go_hash_slice_string(&[]), "[]");
        let a = Hash([1; 32]);
        let b = Hash([2; 32]);
        assert_eq!(go_hash_slice_string(&[a, b]), format!("[{a} {b}]"));
    }

    /// dcrd's shared `validateHandler` text (scriptval.go:84-98) on
    /// both the mempool and the block paths: the error's own text, the
    /// referenced output, and both scripts in hex.
    #[test]
    fn script_failure_text_matches_dcrd() {
        let tx = spender(1);
        let prev_out = tx.tx_in[0].previous_out_point;
        let run = |pk_script: Vec<u8>| {
            let entry = entry(pk_script, TxType::Regular, None);
            let mempool = validate_transaction_scripts(
                &tx,
                |_| Some(&entry),
                dcroxide_txscript::ScriptFlags(0),
                None,
                false,
            )
            .expect_err("script fails");
            let items = [ValidateItem {
                tx: &tx,
                tx_hash: None,
                tx_idx: 0,
                tx_in_idx: 0,
                pk_script: entry.pk_script(),
                script_version: 0,
            }];
            let block = validate_items(&items, dcroxide_txscript::ScriptFlags(0), None)
                .expect_err("script fails");
            assert_eq!(mempool.kind, block.kind);
            assert_eq!(mempool.description, block.description);
            mempool
        };

        // OP_0 leaves a false stack entry.
        let err = run(vec![dcroxide_txscript::OP_0]);
        assert_eq!(err.kind, RuleErrorKind::ScriptValidation);
        assert_eq!(
            err.description,
            format!(
                "failed to validate input {}:0 which references output {prev_out} - false \
                 stack entry at end of script execution (input script bytes , prev output \
                 script bytes 00)",
                tx.tx_hash()
            )
        );

        // NewEngine refuses two empty scripts outright.
        let err = run(Vec::new());
        assert_eq!(err.kind, RuleErrorKind::ScriptMalformed);
        assert_eq!(
            err.description,
            format!(
                "failed to parse input {}:0 which references output {prev_out} - false \
                 stack entry at end of script execution (input script bytes , prev output \
                 script bytes )",
                tx.tx_hash()
            )
        );
    }

    /// dcrd `verifyTSpendSignature` wraps the `schnorr.ParseSignature`
    /// error with `%w`, which prints the error's description rather than
    /// its kind (schnorr/signature.go `ParseSignature`).
    #[test]
    fn tspend_parse_signature_text_matches_dcrd() {
        let tx = spender(1);
        let sig = |r: u8, s: u8, len: usize| -> Vec<u8> {
            let mut sig = vec![r; 32];
            sig.extend(core::iter::repeat_n(s, 32));
            sig.resize(len, 0);
            sig
        };
        let text = |signature: &[u8]| {
            verify_tspend_signature(&tx, signature, &[]).expect_err("parse fails")
        };

        assert_eq!(
            text(&sig(0xff, 0, 64)),
            "ParseSignature: invalid signature: r >= field prime"
        );
        assert_eq!(
            text(&sig(0, 0xff, 64)),
            "ParseSignature: invalid signature: s >= group order"
        );
        assert_eq!(
            text(&sig(0, 0, 63)),
            "ParseSignature: malformed signature: too short: 63 < 64"
        );
        assert_eq!(
            text(&sig(0, 0, 65)),
            "ParseSignature: malformed signature: too long: 65 > 64"
        );
    }

    /// A refused thread no longer aborts the node: the calling thread
    /// drains whatever the workers that did start leave behind.
    #[test]
    fn validate_items_survives_refused_worker_threads() {
        let tx = spender(40);
        let good = entry(vec![dcroxide_txscript::OP_TRUE], TxType::Regular, None);
        let bad = entry(vec![dcroxide_txscript::OP_0], TxType::Regular, None);
        let items_with = |bad_idx: Option<usize>| -> Vec<ValidateItem<'_>> {
            (0..tx.tx_in.len())
                .map(|i| ValidateItem {
                    tx: &tx,
                    tx_hash: None,
                    tx_idx: 0,
                    tx_in_idx: i,
                    pk_script: if Some(i) == bad_idx {
                        bad.pk_script()
                    } else {
                        good.pk_script()
                    },
                    script_version: 0,
                })
                .collect()
        };
        for budget in [0usize, 1, 3] {
            WORKER_SPAWN_BUDGET.set(Some(budget));
            let ok = validate_items(&items_with(None), dcroxide_txscript::ScriptFlags(0), None);
            WORKER_SPAWN_BUDGET.set(Some(budget));
            let err = validate_items(
                &items_with(Some(39)),
                dcroxide_txscript::ScriptFlags(0),
                None,
            );
            WORKER_SPAWN_BUDGET.set(None);
            assert_eq!(ok, Ok(()), "budget {budget}");
            let err = err.expect_err("the last item fails");
            assert_eq!(err.kind, RuleErrorKind::ScriptValidation, "budget {budget}");
            assert!(
                err.description
                    .starts_with(&format!("failed to validate input {}:39 ", tx.tx_hash())),
                "budget {budget}: {}",
                err.description
            );
        }
    }

    /// A revocation of a ticket whose stored minimal outputs decode to
    /// nothing: dcrd panics (validate.go:3273-3277) where the port used
    /// to underflow `len() - 1` into a rule error in release builds.
    #[test]
    #[should_panic(expected = "missing extra stake data for ticket")]
    fn revocation_of_ticket_without_minimal_outputs_panics_like_dcrd() {
        let params = mainnet_params();
        let mut submission = vec![dcroxide_txscript::OP_SSTX, 0x76, 0xa9, 0x14];
        submission.extend_from_slice(&[0x22; 20]);
        submission.extend_from_slice(&[0x88, 0xac]);
        let ticket = entry(submission, TxType::SStx, Some(vec![0x00]));
        let mut revocation = spender(1);
        revocation.tx_in[0].previous_out_point = outpoint(0x33, 0);
        let tx_height = 100 + i64::from(params.ticket_maturity) + 2;
        let _ = check_revocation_inputs(
            &revocation,
            tx_height,
            |_| Some(&ticket),
            &params,
            &zero_header(),
            false,
            false,
        );
    }

    /// The same for a vote, where the port's signed arithmetic used to
    /// turn the empty outputs into a BadNumPayees rule error.
    #[test]
    #[should_panic(expected = "missing extra stake data for ticket")]
    fn vote_on_ticket_without_minimal_outputs_panics_like_dcrd() {
        let params = mainnet_params();
        let mut submission = vec![dcroxide_txscript::OP_SSTX, 0x76, 0xa9, 0x14];
        submission.extend_from_slice(&[0x22; 20]);
        submission.extend_from_slice(&[0x88, 0xac]);
        let ticket = entry(submission, TxType::SStx, Some(vec![0x00]));
        let mut subsidy_cache = dcroxide_standalone::SubsidyCache::new(&params);
        let variant = dcroxide_standalone::SubsidySplitVariant::Dcp0012;
        let voted_height: u32 = 5000;
        let mut vote = spender(2);
        vote.tx_in[0].value_in =
            subsidy_cache.calc_stake_vote_subsidy_v3(i64::from(voted_height), variant);
        vote.tx_in[1].previous_out_point = outpoint(0x33, 0);
        let mut block_ref = vec![dcroxide_txscript::OP_RETURN, 36];
        block_ref.extend_from_slice(&[0x44; 32]);
        block_ref.extend_from_slice(&voted_height.to_le_bytes());
        vote.tx_out = vec![
            TxOut {
                value: 0,
                version: 0,
                pk_script: block_ref,
            },
            TxOut {
                value: 0,
                version: 0,
                pk_script: vec![dcroxide_txscript::OP_RETURN, 2, 1, 0],
            },
        ];
        let tx_height = 100 + i64::from(params.ticket_maturity) + 1;
        let _ = check_vote_inputs(
            &mut subsidy_cache,
            &vote,
            tx_height,
            |_| Some(&ticket),
            &params,
            &zero_header(),
            false,
            false,
            variant,
        );
    }

    #[test]
    fn header_sanity_texts_match_dcrd() {
        let params = mainnet_params();
        let mut header = zero_header();
        header.bits = params.pow_limit_bits;
        header.vote_bits = EARLY_VOTE_BITS_VALUE;
        header.height = 1;

        // dcrd prints the header time with %v.
        header.timestamp = 1790172001;
        let err = check_block_header_sanity(&header, 0, true, &params).expect_err("too new");
        assert_eq!(err.kind, RuleErrorKind::TimeTooNew);
        assert_eq!(
            err.description,
            "block timestamp of 2026-09-23 14:00:01 +0000 UTC is too far in the future"
        );

        // dcrd names both final states.
        header.final_state = [1, 2, 3, 4, 5, 6];
        let err = check_block_header_sanity(&header, 1790172001, true, &params)
            .expect_err("early final state");
        assert_eq!(err.kind, RuleErrorKind::InvalidEarlyFinalState);
        assert_eq!(
            err.description,
            "block at height 1 commits to invalid final state before stake validation \
             height 4096 (expected 000000000000, got 010203040506)"
        );
    }

    #[test]
    fn ticket_unavailable_text_lists_eligible_tickets() {
        let vote = Hash([9; 32]);
        let winners = [Hash([1; 32]), Hash([2; 32])];
        let err = check_ticket_redeemers(&[vote], &[], &winners, &[], |_| false, false)
            .expect_err("ineligible");
        assert_eq!(err.kind, RuleErrorKind::TicketUnavailable);
        assert_eq!(
            err.description,
            format!(
                "block contains vote for ineligible ticket {vote} (eligible tickets: [{} {}])",
                winners[0], winners[1]
            )
        );
    }

    #[test]
    fn coinbase_height_text_names_block_and_parent() {
        let mut block = MsgBlock {
            header: zero_header(),
            transactions: vec![spender(1)],
            stransactions: Vec::new(),
        };
        block.header.height = 5;
        block.header.prev_block = Hash([7; 32]);
        block.transactions[0].tx_out = vec![
            TxOut::default(),
            TxOut {
                value: 0,
                version: 0,
                pk_script: vec![dcroxide_txscript::OP_RETURN, 4, 6, 0, 0, 0],
            },
        ];
        let err = check_coinbase_unique_height(5, &block, false).expect_err("wrong height");
        assert_eq!(err.kind, RuleErrorKind::CoinbaseHeight);
        assert_eq!(
            err.description,
            format!(
                "block {} coinbase output 1 encodes height 6 instead of expected height 5 \
                 (prev block: {}, header height 5)",
                block.block_hash(),
                Hash([7; 32])
            )
        );
    }

    #[test]
    fn subsidy_output_texts_match_dcrd() {
        let params = mainnet_params();

        // coinbasePaysTreasuryAddress prints both scripts.
        let mut subsidy_cache = dcroxide_standalone::SubsidyCache::new(&params);
        let mut coinbase = spender(1);
        coinbase.tx_out[0].version = params.organization_pk_script_version;
        coinbase.tx_out[0].pk_script = vec![dcroxide_txscript::OP_TRUE];
        let err = coinbase_pays_treasury_address(&mut subsidy_cache, &coinbase, 2, 5, &params)
            .expect_err("wrong script");
        assert_eq!(err.kind, RuleErrorKind::NoTreasury);
        assert_eq!(
            err.description,
            format!(
                "treasury output script is 51 instead of {}",
                hex_string(&params.organization_pk_script)
            )
        );

        // blockOneCoinbasePaysTokens prints consensusScriptVersion as the
        // expected version, both scripts, and dcrutil.Amount values.
        let ledger = &params.block_one_ledger;
        let mut block_one = spender(1);
        block_one.tx_out = ledger
            .iter()
            .map(|p| TxOut {
                value: p.amount,
                version: p.script_version,
                pk_script: p.script.clone(),
            })
            .collect();
        assert_eq!(block_one_coinbase_pays_tokens(&block_one, &params), Ok(()));

        let mut bad = block_one.clone();
        bad.tx_out[0].version = 1;
        let err = block_one_coinbase_pays_tokens(&bad, &params).expect_err("version");
        assert_eq!(
            err.description,
            "block one output 0 script version 1 is not 0"
        );

        let mut bad = block_one.clone();
        bad.tx_out[0].pk_script = vec![dcroxide_txscript::OP_TRUE];
        let err = block_one_coinbase_pays_tokens(&bad, &params).expect_err("script");
        assert_eq!(
            err.description,
            format!(
                "block one output 0 script 51 is not {}",
                hex_string(&ledger[0].script)
            )
        );

        let mut bad = block_one;
        bad.tx_out[0].value = 150_000_000;
        let err = block_one_coinbase_pays_tokens(&bad, &params).expect_err("amount");
        assert_eq!(
            err.description,
            format!(
                "block one output 0 generates 1.5 DCR instead of required {}",
                amount_string(ledger[0].amount)
            )
        );
    }

    #[test]
    fn submission_input_text_includes_script() {
        let not_submission = entry(vec![dcroxide_txscript::OP_TRUE], TxType::SStx, None);
        assert_eq!(
            check_ticket_submission_input(&not_submission),
            Err("not a supported stake submission script (script: 51)".into())
        );
    }

    /// dcrd returns `AssertError` when the treasurybase height check
    /// is handed a block with no stake transactions
    /// (validate.go:1668-1672); the port used to `assert!`, which kills
    /// the node under `panic = "abort"` for a peer-supplied block.
    #[test]
    fn treasurybase_height_check_without_stake_txs_is_an_assert_error() {
        let block = MsgBlock {
            header: zero_header(),
            transactions: vec![spender(1)],
            stransactions: Vec::new(),
        };
        let err = check_treasurybase_unique_height(2, &block).expect_err("no stake txs");
        assert_eq!(err.kind, RuleErrorKind::UtxoBackendCorruption);
        assert!(
            !err.kind.is_rule_violation(),
            "an assertion is not the peer's fault"
        );
        assert_eq!(
            err.description,
            format!(
                "assertion failed: checkTreasurybaseUniqueHeight must be called with a block \
                 that has already been verified to have at least one stake transaction \
                 (block {})",
                block.block_hash()
            )
        );

        // Blocks 0 and 1 skip the check before the assertion, as in dcrd.
        assert_eq!(check_treasurybase_unique_height(1, &block), Ok(()));
    }

    /// dcrd's `calculateAddedSubsidy` recognises the treasurybase with
    /// `stake.IsTreasuryBase` (subsidy.go:179), which also requires
    /// version 0 output scripts; `standalone.IsTreasuryBase` does not.
    #[test]
    fn added_subsidy_recognises_the_treasurybase_like_stake_is_treasury_base() {
        let treasurybase = |out0_version: u16| {
            let mut null_data = vec![dcroxide_txscript::OP_RETURN, dcroxide_txscript::OP_DATA_12];
            null_data.extend_from_slice(&[0u8; 12]);
            MsgTx {
                version: dcroxide_stake::TX_VERSION_TREASURY,
                tx_in: vec![TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash::ZERO,
                        index: u32::MAX,
                        tree: 0,
                    },
                    value_in: 700,
                    sequence: u32::MAX,
                    ..TxIn::default()
                }],
                tx_out: vec![
                    TxOut {
                        value: 700,
                        version: out0_version,
                        pk_script: vec![dcroxide_txscript::OP_TADD],
                    },
                    TxOut {
                        value: 0,
                        version: 0,
                        pk_script: null_data,
                    },
                ],
                ..MsgTx::default()
            }
        };
        // The zero header disapproves its parent, so only the stake
        // tree contributes.
        let parent = MsgBlock {
            header: zero_header(),
            transactions: vec![spender(1)],
            stransactions: Vec::new(),
        };
        let block_with = |tb: MsgTx| MsgBlock {
            header: zero_header(),
            transactions: vec![spender(1)],
            stransactions: vec![tb],
        };

        assert_eq!(
            calculate_added_subsidy(&block_with(treasurybase(0)), &parent),
            700
        );

        // Output 0 at script version 1 passes the standalone predicate
        // but not the stake one dcrd uses here.
        let odd = treasurybase(1);
        assert!(dcroxide_standalone::is_treasury_base(&odd));
        assert!(!dcroxide_stake::is_treasury_base(&odd));
        assert_eq!(calculate_added_subsidy(&block_with(odd), &parent), 0);
    }

    /// dcrd's `UtxoViewpoint.PrevScript` reports a script as found for
    /// any entry the view holds, spent or not (utxoviewpoint.go:196-205),
    /// so `ValidateTransactionScripts` runs the script of a spent entry
    /// rather than failing with `ErrMissingTxOut`.  Only a missing entry
    /// is missing.
    #[test]
    fn transaction_scripts_run_spent_entries_like_prev_script() {
        let tx = spender(1);
        let mut spent = entry(vec![dcroxide_txscript::OP_TRUE], TxType::Regular, None);
        spent.spend();
        assert!(spent.is_spent());
        assert_eq!(
            validate_transaction_scripts(
                &tx,
                |_| Some(&spent),
                dcroxide_txscript::ScriptFlags(0),
                None,
                false,
            ),
            Ok(())
        );

        let err = validate_transaction_scripts(
            &tx,
            |_| None,
            dcroxide_txscript::ScriptFlags(0),
            None,
            false,
        )
        .expect_err("missing entry");
        assert_eq!(err.kind, RuleErrorKind::MissingTxOut);
        assert_eq!(
            err.description,
            format!(
                "unable to find unspent output {} referenced from transaction {}:0",
                tx.tx_in[0].previous_out_point,
                tx.tx_hash()
            )
        );
    }

    /// dcrd validates a transaction's inputs with the same parallel
    /// `txValidator` as a block's (scriptval.go:216-221); the port's
    /// single-transaction path used to run every input serially on the
    /// calling thread instead of through `validate_items`.  The workers
    /// are that function's scoped ones: the persistent script pool
    /// serves block connects only.
    #[test]
    fn transaction_scripts_fan_out_across_the_block_worker_pool() {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let tx = spender(40);
        let good = entry(vec![dcroxide_txscript::OP_TRUE], TxType::Regular, None);
        let bad = entry(vec![dcroxide_txscript::OP_0], TxType::Regular, None);
        let bad_op = tx.tx_in[39].previous_out_point;
        let lookup = |op: &OutPoint| Some(if *op == bad_op { &bad } else { &good });

        // Spawned workers draw on the test budget; an inline run leaves
        // it untouched.
        const BUDGET: usize = 3;
        WORKER_SPAWN_BUDGET.set(Some(BUDGET));
        let ok = validate_transaction_scripts(
            &tx,
            |_| Some(&good),
            dcroxide_txscript::ScriptFlags(0),
            None,
            false,
        );
        let left = WORKER_SPAWN_BUDGET.get();
        WORKER_SPAWN_BUDGET.set(Some(0));
        let err = validate_transaction_scripts(
            &tx,
            lookup,
            dcroxide_txscript::ScriptFlags(0),
            None,
            false,
        );
        WORKER_SPAWN_BUDGET.set(None);

        assert_eq!(ok, Ok(()));
        if cores > 1 {
            assert_eq!(
                left,
                Some(BUDGET - BUDGET.min(cores)),
                "workers were spawned"
            );
        }
        let err = err.expect_err("the last input fails");
        assert_eq!(err.kind, RuleErrorKind::ScriptValidation);
        assert!(
            err.description
                .starts_with(&format!("failed to validate input {}:39 ", tx.tx_hash())),
            "{}",
            err.description
        );
    }

    /// A relayed transaction whose first input fails is rejected on the
    /// calling thread, before `validate_items` spawns a worker per core
    /// for the rest (review finding RG02#2); the error is the first
    /// input's, one dcrd's `txValidator` can return too.
    #[test]
    fn a_failing_first_input_is_rejected_before_any_worker_spawns() {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let tx = spender(40);
        let good = entry(vec![dcroxide_txscript::OP_TRUE], TxType::Regular, None);
        let bad = entry(vec![dcroxide_txscript::OP_0], TxType::Regular, None);
        let bad_op = tx.tx_in[0].previous_out_point;
        let lookup = |op: &OutPoint| Some(if *op == bad_op { &bad } else { &good });

        const BUDGET: usize = 3;
        WORKER_SPAWN_BUDGET.set(Some(BUDGET));
        let err = validate_transaction_scripts(
            &tx,
            lookup,
            dcroxide_txscript::ScriptFlags(0),
            None,
            false,
        );
        let left = WORKER_SPAWN_BUDGET.get();
        WORKER_SPAWN_BUDGET.set(None);

        let err = err.expect_err("the first input fails");
        assert_eq!(err.kind, RuleErrorKind::ScriptValidation);
        assert!(
            err.description
                .starts_with(&format!("failed to validate input {}:0 ", tx.tx_hash())),
            "{}",
            err.description
        );
        if cores > 1 {
            assert_eq!(left, Some(BUDGET), "no worker was spawned");
        }
    }

    /// Ticket outputs for `calc_ticket_return_amounts`: a submission
    /// placeholder, then a commitment (with a change placeholder after
    /// it) per contribution.
    fn ticket_outs(contribs: &[u64]) -> Vec<dcroxide_stake::MinimalOutput> {
        let out = |pk_script| dcroxide_stake::MinimalOutput {
            pk_script,
            value: 0,
            version: 0,
        };
        let mut outs = vec![out(Vec::new())];
        for &amount in contribs {
            let mut commit = vec![dcroxide_txscript::OP_RETURN, 0x1e];
            commit.extend_from_slice(&[0u8; 20]);
            commit.extend_from_slice(&amount.to_le_bytes());
            commit.extend_from_slice(&[0u8; 2]);
            outs.push(out(commit));
            outs.push(out(Vec::new()));
        }
        outs
    }

    /// dcrd's `calcTicketReturnAmounts` divides with Go's Euclidean
    /// `big.Int.Div` and wraps its int64 remainder (review finding
    /// RG03#3).  The expected amounts are what Go's `math/big` computes
    /// for the same operands; they match the stake crate's copy.
    #[test]
    fn ticket_return_amounts_follow_go_signed_arithmetic() {
        // A negative total whose first quotient truncates to exactly
        // -2^32: Euclidean division steps it to -2^32 - 1, which the
        // flooring shift turns into -2 where truncation gives -1.
        let price = -((1i64 << 32) + 2);
        let outs = ticket_outs(&[1, 1 << 32]);
        let want = [-2, -4_294_967_297];
        assert_eq!(
            calc_ticket_return_amounts(&outs, price, 0, &[], true, false),
            want
        );
        assert_eq!(
            dcroxide_stake::calculate_rewards(&[1, 1 << 32], price, 0),
            want
        );

        // The contribution sum wraps to i64::MIN and so does the
        // returns' total; dcrd's remainder `MaxInt64 - MinInt64` wraps to
        // -1, so its loop hands out nothing (the port's plain
        // subtraction overflowed).
        let outs = ticket_outs(&[1 << 62, 1 << 62]);
        assert_eq!(
            calc_ticket_return_amounts(&outs, i64::MAX, 0, &[0u8; 180], false, true),
            [-(1i64 << 62), -(1i64 << 62)]
        );
    }

    /// dcrd's `(len(ticketOuts) - 1) / 2` is Go int arithmetic, so no
    /// ticket outputs truncate -1 / 2 to zero return amounts.  The
    /// port's usize subtraction wrapped to a `usize::MAX / 2` element
    /// allocation instead: a capacity overflow abort in release and an
    /// overflow panic in overflow-checked builds.
    #[test]
    fn ticket_return_amounts_of_no_outputs_are_empty() {
        assert!(calc_ticket_return_amounts(&[], 0, 0, &[], true, false).is_empty());
        assert!(calc_ticket_return_amounts(&[], 0, 0, &[0u8; 180], false, true).is_empty());
    }

    /// A block of two regular and one stake transaction whose header
    /// commits to the transaction trees with the given variant, and to
    /// the block's size.
    fn merkle_test_block(variant: MerkleRootVariant) -> MsgBlock {
        let mut block = MsgBlock {
            header: zero_header(),
            transactions: vec![spender(1), spender(2)],
            stransactions: vec![spender(3)],
        };
        match variant {
            MerkleRootVariant::Original => {
                block.header.merkle_root =
                    dcroxide_standalone::calc_tx_tree_merkle_root(&block.transactions);
                block.header.stake_root =
                    dcroxide_standalone::calc_tx_tree_merkle_root(&block.stransactions);
            }
            MerkleRootVariant::Dcp0005 => {
                block.header.merkle_root = dcroxide_standalone::calc_combined_tx_tree_merkle_root(
                    &block.transactions,
                    &block.stransactions,
                );
            }
        }
        block.header.size = block.serialize_size() as u32;
        block
    }

    fn merkle_root_text(header_root: Hash, want: Hash) -> String {
        format!(
            "block merkle root is invalid - block header indicates {header_root}, but calculated \
             value is {want}"
        )
    }

    /// dcrd `checkMerkleRoots` (`validate.go:1897-1952`): each variant
    /// checks only its own commitments, and only the original one reads
    /// the stake root, with its own text.
    #[test]
    fn merkle_root_variants_check_their_own_commitments() {
        let original = merkle_test_block(MerkleRootVariant::Original);
        let dcp0005 = merkle_test_block(MerkleRootVariant::Dcp0005);
        let regular_root = dcroxide_standalone::calc_tx_tree_merkle_root(&original.transactions);
        let combined_root = dcroxide_standalone::calc_combined_tx_tree_merkle_root(
            &original.transactions,
            &original.stransactions,
        );
        assert_ne!(regular_root, combined_root);

        assert_eq!(
            check_merkle_roots(&original, MerkleRootVariant::Original),
            Ok(())
        );
        assert_eq!(
            check_merkle_roots(&dcp0005, MerkleRootVariant::Dcp0005),
            Ok(())
        );

        let err = check_merkle_roots(&original, MerkleRootVariant::Dcp0005).expect_err("dcp0005");
        assert_eq!(err.kind, RuleErrorKind::BadMerkleRoot);
        assert_eq!(
            err.description,
            merkle_root_text(regular_root, combined_root)
        );
        let err = check_merkle_roots(&dcp0005, MerkleRootVariant::Original).expect_err("original");
        assert_eq!(err.kind, RuleErrorKind::BadMerkleRoot);
        assert_eq!(
            err.description,
            merkle_root_text(combined_root, regular_root)
        );

        // A wrong stake root fails only the original variant.
        let want_stake_root = original.header.stake_root;
        let mut bad_stake = original.clone();
        bad_stake.header.stake_root = Hash([0x42; 32]);
        let err = check_merkle_roots(&bad_stake, MerkleRootVariant::Original).expect_err("stake");
        assert_eq!(err.kind, RuleErrorKind::BadMerkleRoot);
        assert_eq!(
            err.description,
            format!(
                "block stake merkle root is invalid - block header indicates {}, but calculated \
                 value is {want_stake_root}",
                Hash([0x42; 32])
            )
        );
        let mut dcp0005_bad_stake = dcp0005.clone();
        dcp0005_bad_stake.header.stake_root = Hash([0x42; 32]);
        assert_eq!(
            check_merkle_roots(&dcp0005_bad_stake, MerkleRootVariant::Dcp0005),
            Ok(())
        );
    }

    /// dcrd `checkBlockSizeSanity` (`validate.go:1852-1877`) allows
    /// exactly the wire protocol's maximum block payload.
    #[test]
    fn block_size_sanity_allows_the_wire_maximum() {
        assert_eq!(dcroxide_wire::MAX_BLOCK_PAYLOAD, 1_310_720);
        assert_eq!(check_block_size_sanity(1_310_720), Ok(()));
        let err = check_block_size_sanity(1_310_721).expect_err("one over");
        assert_eq!(err.kind, RuleErrorKind::BlockTooBig);
        assert_eq!(
            err.description,
            "serialized block is too big - got 1310721, max 1310720"
        );
    }

    /// The block sanity checks are the header's followed by the data's
    /// (dcrd `checkBlockSanity`, `validate.go:967-980`), and the data
    /// checks alone ignore the header (`checkBlockDataSanity`).
    #[test]
    fn block_sanity_is_header_then_data_sanity() {
        let params = mainnet_params();
        let block = MsgBlock {
            header: zero_header(),
            transactions: Vec::new(),
            stransactions: Vec::new(),
        };
        let header_err = check_block_header_sanity(&block.header, 0, false, &params)
            .expect_err("a zero header is not sane");
        assert_eq!(
            check_block_sanity(&block, 0, false, &params).expect_err("sanity"),
            header_err
        );
        assert_eq!(
            check_block_data_sanity(&block, &params)
                .expect_err("data sanity")
                .kind,
            RuleErrorKind::NoTransactions
        );
    }

    /// dcrd `checkBlockDataPreconditions` (`validate.go:1954-2049`): the
    /// size check comes before the agenda query, a definitive agenda
    /// state checks its own variant and proves the commitment, here only
    /// once the header also names the block's size, and an undetermined
    /// one accepts either variant without proving it, returning the
    /// DCP0005 variant's error when neither matches.
    #[test]
    fn data_preconditions_follow_the_positional_agenda_state() {
        use crate::agendas::AgendaActiveInfo;
        let active = AgendaActiveInfo {
            is_valid: true,
            is_active: true,
        };
        let inactive = AgendaActiveInfo {
            is_valid: true,
            is_active: false,
        };
        let unknown = AgendaActiveInfo::default();
        let original = merkle_test_block(MerkleRootVariant::Original);
        let dcp0005 = merkle_test_block(MerkleRootVariant::Dcp0005);
        let regular_root = dcroxide_standalone::calc_tx_tree_merkle_root(&original.transactions);
        let combined_root = dcroxide_standalone::calc_combined_tx_tree_merkle_root(
            &original.transactions,
            &original.stransactions,
        );
        let run = |block: &MsgBlock, info: AgendaActiveInfo| {
            check_block_data_preconditions(block, || Ok(info))
        };

        assert_eq!(run(&dcp0005, active), Ok(true));
        assert_eq!(
            run(&original, active).expect_err("active wants dcp0005"),
            rule_error(
                RuleErrorKind::BadMerkleRoot,
                merkle_root_text(regular_root, combined_root)
            )
        );
        assert_eq!(run(&original, inactive), Ok(true));
        assert_eq!(
            run(&dcp0005, inactive).expect_err("inactive wants the original"),
            rule_error(
                RuleErrorKind::BadMerkleRoot,
                merkle_root_text(combined_root, regular_root)
            )
        );
        assert_eq!(run(&original, unknown), Ok(false));
        assert_eq!(run(&dcp0005, unknown), Ok(false));
        let mut neither = original.clone();
        neither.header.merkle_root = Hash([0x42; 32]);
        assert_eq!(
            run(&neither, unknown).expect_err("neither variant"),
            rule_error(
                RuleErrorKind::BadMerkleRoot,
                merkle_root_text(Hash([0x42; 32]), combined_root)
            )
        );

        // The agenda query's error is returned as is.
        let unknown_agenda = crate::agendas::unknown_agenda_error("headercommitments");
        assert_eq!(
            check_block_data_preconditions(&original, || Err(unknown_agenda.clone())),
            Err(unknown_agenda)
        );

        // Where the state is decided, a header that names another size
        // than the block's is refused for it once the trees match, with
        // the error the data sanity checks give it, and the commitment is
        // not proven; dcrd proves it here and leaves the size to those
        // checks (PARITY.md, *The header's size and a proven data
        // commitment*).  The trees are still checked first, and with the
        // state undecided nothing is proven and the size is still left
        // to the sanity checks.
        for (block, info) in [(&original, inactive), (&dcp0005, active)] {
            let mut resized = block.clone();
            resized.header.size -= 1;
            let err = run(&resized, info).expect_err("another size");
            assert_eq!(
                err,
                rule_error(
                    RuleErrorKind::WrongBlockSize,
                    format!(
                        "serialized block is not size indicated in header - got {}, expected {}",
                        resized.header.size,
                        resized.serialize_size()
                    )
                ),
                "{info:?}"
            );
            assert_eq!(
                check_block_data_sanity(&resized, &mainnet_params()),
                Err(err),
                "{info:?}"
            );
            assert_eq!(run(&resized, unknown), Ok(false), "{info:?}");
        }
        let mut stale = original.clone();
        stale.header.size -= 1;
        stale.header.merkle_root = Hash([0x42; 32]);
        assert_eq!(
            run(&stale, inactive).expect_err("stale").kind,
            RuleErrorKind::BadMerkleRoot
        );

        // An oversized block fails before the agenda is even queried.
        let mut oversized = dcp0005.clone();
        oversized.transactions[1].tx_out[0].pk_script =
            vec![0u8; dcroxide_wire::MAX_BLOCK_PAYLOAD as usize];
        let size = oversized.serialize_size();
        let queried = core::cell::Cell::new(false);
        let err = check_block_data_preconditions(&oversized, || {
            queried.set(true);
            Ok(active)
        })
        .expect_err("oversized");
        assert_eq!(err.kind, RuleErrorKind::BlockTooBig);
        assert_eq!(
            err.description,
            format!("serialized block is too big - got {size}, max 1310720")
        );
        assert!(!queried.get(), "the size check runs first");
    }

    // The block script check with the block's transaction hashes, on
    // blocks whose inputs carry real signatures.

    use crate::blockhashes::BlockTxHashes;
    use crate::utxoview::UtxoView;
    use dcroxide_txscript::sign::{SignatureType, raw_tx_in_signature};
    use dcroxide_txscript::{
        OP_1, OP_2, OP_3, OP_CHECKMULTISIG, OP_CHECKSIG, OP_CHECKSIGALT, OP_DUP, OP_EQUALVERIFY,
        OP_HASH160, OP_SSGEN, OP_SSRTX, OP_SSTX, ScriptBuilder, ScriptFlags, SigHashType,
    };

    /// The secp256k1 private key of a tag and its compressed public key.
    fn secp_key(tag: u8) -> ([u8; 32], Vec<u8>) {
        let mut priv_key = [tag; 32];
        priv_key[0] = 0x01;
        let pub_key = dcroxide_dcrec::secp256k1::PrivateKey::from_bytes(&priv_key)
            .expect("valid key")
            .public_key()
            .serialize_compressed()
            .to_vec();
        (priv_key, pub_key)
    }

    /// How a spent output is locked.  Each lock signs through a
    /// different signature opcode or suite.
    #[derive(Clone, Copy)]
    enum Lock {
        /// Pay to the hash of the key's public key, behind a stake
        /// opcode when one is given: OP_CHECKSIG.
        PubKeyHash(u8, Option<u8>),
        /// Two of the three keys from this tag on, signed by the first
        /// and the third: OP_CHECKMULTISIG.
        TwoOfThree(u8),
        /// An Ed25519 key of this seed: OP_CHECKSIGALT.
        Ed25519(u8),
        /// The key's public key under Schnorr: OP_CHECKSIGALT.
        Schnorr(u8),
    }

    impl Lock {
        /// The Ed25519 public key of the seed and the `seed || pubkey`
        /// form the signer takes.
        fn ed25519_key(seed: u8) -> ([u8; 32], Vec<u8>) {
            let seed = [seed; 32];
            let pub_key = dcroxide_dcrec::edwards::SecretKey::from_seed(seed)
                .public_key()
                .serialize();
            (pub_key, [seed.as_slice(), pub_key.as_slice()].concat())
        }

        #[allow(
            clippy::arithmetic_side_effects,
            reason = "key tags are small fixed test values"
        )]
        fn pk_script(self) -> Vec<u8> {
            let builder = match self {
                Lock::PubKeyHash(key, stake_tag) => {
                    let hash = dcroxide_txscript::stdaddr::hash160(&secp_key(key).1);
                    let builder = match stake_tag {
                        Some(tag) => ScriptBuilder::new().add_op(tag),
                        None => ScriptBuilder::new(),
                    };
                    builder
                        .add_op(OP_DUP)
                        .add_op(OP_HASH160)
                        .add_data(&hash)
                        .add_op(OP_EQUALVERIFY)
                        .add_op(OP_CHECKSIG)
                }
                Lock::TwoOfThree(key) => ScriptBuilder::new()
                    .add_op(OP_2)
                    .add_data(&secp_key(key).1)
                    .add_data(&secp_key(key + 1).1)
                    .add_data(&secp_key(key + 2).1)
                    .add_op(OP_3)
                    .add_op(OP_CHECKMULTISIG),
                Lock::Ed25519(seed) => ScriptBuilder::new()
                    .add_data(&Self::ed25519_key(seed).0)
                    .add_op(OP_1)
                    .add_op(OP_CHECKSIGALT),
                Lock::Schnorr(key) => ScriptBuilder::new()
                    .add_data(&secp_key(key).1)
                    .add_op(OP_2)
                    .add_op(OP_CHECKSIGALT),
            };
            builder.script().expect("builds")
        }

        /// The signature script that spends the lock from input `idx`
        /// of `tx`, signed over the signature hash the signer computes
        /// in full.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "key tags are small fixed test values"
        )]
        fn sig_script(self, tx: &MsgTx, idx: usize, hash_type: SigHashType) -> Vec<u8> {
            let pk_script = self.pk_script();
            let sign = |key: &[u8], sig_type| {
                raw_tx_in_signature(tx, idx, &pk_script, hash_type, key, sig_type).expect("signs")
            };
            let ecdsa = |key: u8| sign(&secp_key(key).0, SignatureType::EcdsaSecp256k1);
            let builder = match self {
                Lock::PubKeyHash(key, _) => ScriptBuilder::new()
                    .add_data(&ecdsa(key))
                    .add_data(&secp_key(key).1),
                Lock::TwoOfThree(key) => ScriptBuilder::new()
                    .add_data(&ecdsa(key))
                    .add_data(&ecdsa(key + 2)),
                Lock::Ed25519(seed) => ScriptBuilder::new()
                    .add_data(&sign(&Self::ed25519_key(seed).1, SignatureType::Ed25519)),
                Lock::Schnorr(key) => ScriptBuilder::new()
                    .add_data(&sign(&secp_key(key).0, SignatureType::SchnorrSecp256k1)),
            };
            builder.script().expect("builds")
        }
    }

    /// A transaction that spends one fresh output per lock from the
    /// given tree, each input signed with the hash type beside its
    /// lock, with as many outputs as inputs.  The spent outputs are
    /// added to the view.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "test arithmetic over small fixed values"
    )]
    fn signed_tx(fill: u8, tree: i8, spends: &[(Lock, u8)], view: &mut UtxoView) -> MsgTx {
        let mut tx = MsgTx {
            tx_in: (0..spends.len())
                .map(|i| TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash([fill; 32]),
                        index: i as u32,
                        tree,
                    },
                    sequence: u32::MAX - i as u32,
                    ..TxIn::default()
                })
                .collect(),
            tx_out: (0..spends.len())
                .map(|i| TxOut {
                    value: 1_000 + i as i64,
                    version: 0,
                    pk_script: vec![dcroxide_txscript::OP_TRUE, fill],
                })
                .collect(),
            lock_time: u32::from(fill),
            ..MsgTx::default()
        };
        for (idx, (lock, hash_type)) in spends.iter().enumerate() {
            tx.tx_in[idx].signature_script = lock.sig_script(&tx, idx, SigHashType(*hash_type));
            view.insert_entry(
                &tx.tx_in[idx].previous_out_point,
                entry(lock.pk_script(), TxType::Regular, None),
            );
        }
        tx
    }

    /// A transaction whose only input is coinbase-style, so the script
    /// check collects nothing from it.
    fn unchecked_tx(fill: u8) -> MsgTx {
        let mut tx = spender(1);
        tx.tx_in[0].previous_out_point = OutPoint {
            hash: Hash::ZERO,
            index: u32::MAX,
            tree: 0,
        };
        tx.lock_time = u32::from(fill);
        tx
    }

    /// A version 2 revocation, which the script check skips under the
    /// automatic revocations agenda: its input is unsigned, and the
    /// view holds nothing for it.
    fn auto_revocation() -> MsgTx {
        let mut tx = spender(1);
        tx.version = dcroxide_stake::TX_VERSION_AUTO_REVOCATIONS;
        tx.tx_in[0].previous_out_point = OutPoint {
            hash: Hash([0x3f; 32]),
            index: 0,
            tree: dcroxide_wire::TX_TREE_STAKE,
        };
        tx.tx_out[0].pk_script = Lock::PubKeyHash(0x7f, Some(OP_SSRTX)).pk_script();
        assert!(dcroxide_stake::is_ssrtx(&tx));
        tx
    }

    /// The index of the 20-input transaction in the regular tree of
    /// [`signed_block`], of the one that signs through every opcode and
    /// suite, and of the two signed transactions of the stake tree.
    const MANY_INPUTS: usize = 1;
    const EVERY_OPCODE: usize = 2;
    const STAKE_FIRST: usize = 1;
    const STAKE_LAST: usize = 3;

    /// A block whose two trees each hold several transactions with
    /// several signed inputs, and the view of the outputs they spend.
    ///
    /// The regular tree: a coinbase; a transaction of 20 pay-to-pubkey-
    /// hash inputs, enough for the script check to fan out; one that
    /// signs through every signature opcode and suite, and with hash
    /// types other than `SigHashAll`; one more of two inputs.  The stake
    /// tree: a stakebase; a transaction of three inputs; a version 2
    /// revocation, which is skipped; a transaction spending stake-tagged
    /// outputs.  Each transaction is preceded by ones the check collects
    /// nothing from or by ones with other hashes, so an engine handed
    /// the hash of a neighbor or of the other tree's transaction at its
    /// position does not verify.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "key tags are small fixed test values"
    )]
    fn signed_block() -> (MsgBlock, UtxoView) {
        let mut view = UtxoView::new();
        let pkh = |key: u8| Lock::PubKeyHash(key, None);
        let many: Vec<(Lock, u8)> = (0..20u8).map(|i| (pkh(0x40 + i), 0x01)).collect();
        let transactions = vec![
            unchecked_tx(1),
            signed_tx(0x21, 0, &many, &mut view),
            signed_tx(
                0x22,
                0,
                &[
                    (pkh(0x60), 0x01),
                    (Lock::TwoOfThree(0x61), 0x01),
                    (pkh(0x64), 0x02),
                    (pkh(0x65), 0x83),
                    (Lock::Ed25519(0x66), 0x01),
                    (Lock::Schnorr(0x67), 0x01),
                    (pkh(0x68), 0x81),
                    (Lock::TwoOfThree(0x69), 0x03),
                ],
                &mut view,
            ),
            signed_tx(0x23, 0, &[(pkh(0x6c), 0x01), (pkh(0x6d), 0x01)], &mut view),
        ];
        let stransactions = vec![
            unchecked_tx(2),
            signed_tx(
                0x31,
                0,
                &[(pkh(0x70), 0x01), (pkh(0x71), 0x01), (pkh(0x72), 0x01)],
                &mut view,
            ),
            auto_revocation(),
            signed_tx(
                0x32,
                dcroxide_wire::TX_TREE_STAKE,
                &[
                    (Lock::PubKeyHash(0x73, Some(OP_SSGEN)), 0x01),
                    (Lock::PubKeyHash(0x74, Some(OP_SSTX)), 0x01),
                    (Lock::Schnorr(0x75), 0x01),
                ],
                &mut view,
            ),
        ];
        let block = MsgBlock {
            header: zero_header(),
            transactions,
            stransactions,
        };
        (block, view)
    }

    /// Both forms of the block script check on one tree: dcrd's, which
    /// hashes each transaction's prefix for every signature, and the one
    /// given the block's transaction hashes.  They must agree, down to
    /// the error text; the shared verdict is returned.
    fn check_both_ways(block: &MsgBlock, view: &UtxoView, regular: bool) -> Result<(), RuleError> {
        let flags = ScriptFlags(0);
        let plain = check_block_scripts(block, view, regular, flags, None, true);
        let tx_hashes = BlockTxHashes::compute(block);
        let with_hashes = check_block_scripts_with_hashes(
            block,
            &tx_hashes,
            view,
            regular,
            flags,
            ScriptRunner::Scoped(None),
            true,
        );
        assert_eq!(with_hashes, plain, "regular tree: {regular}");
        plain
    }

    /// A block with several signatures per transaction in both trees
    /// passes the script check given its transaction hashes exactly as
    /// it does without them, and every item of the check given them
    /// carries one.
    #[test]
    fn a_signed_block_passes_the_script_check_with_and_without_its_hashes() {
        let (block, view) = signed_block();
        // 20, 8 and 2 inputs in the regular tree; 3 and 3 in the stake
        // tree, the revocation's skipped.
        for (regular, items) in [(true, 30), (false, 6)] {
            let before = BLOCK_SCRIPT_ITEMS.get();
            assert_eq!(check_both_ways(&block, &view, regular), Ok(()));
            let after = BLOCK_SCRIPT_ITEMS.get();
            assert_eq!(
                (
                    after.0.wrapping_sub(before.0),
                    after.1.wrapping_sub(before.1)
                ),
                (items, items),
                "regular tree: {regular}"
            );
        }

        // The signature cache answers either form from the other's
        // entries.
        let cache = dcroxide_txscript::SigCache::new(100);
        let tx_hashes = BlockTxHashes::compute(&block);
        for regular in [true, false] {
            let flags = ScriptFlags(0);
            assert_eq!(
                check_block_scripts(&block, &view, regular, flags, Some(&cache), true),
                Ok(())
            );
            assert_eq!(
                check_block_scripts_with_hashes(
                    &block,
                    &tx_hashes,
                    &view,
                    regular,
                    flags,
                    ScriptRunner::Scoped(Some(&cache)),
                    true
                ),
                Ok(())
            );
        }
    }

    /// The script items of a tree are collected into room counted
    /// before the first item is: room for one item for every input of
    /// the tree that is not coinbase-style, which is every item
    /// collected and, under the automatic revocations agenda, the
    /// skipped revocation's input besides.  The list holds every item,
    /// has room for that count, and has less room than the same items
    /// pushed onto an empty list are left with, so it was not moved as
    /// it grew.  Both trees, with the agenda and without it.
    #[test]
    fn the_script_items_of_a_tree_are_collected_into_room_counted_beforehand() {
        let (block, mut view) = signed_block();
        // Without the agenda the revocation's input is looked up like
        // any other.
        let revocation = &block.stransactions[STAKE_LAST - 1];
        view.insert_entry(
            &revocation.tx_in[0].previous_out_point,
            entry(vec![dcroxide_txscript::OP_TRUE], TxType::Regular, None),
        );

        for (regular, agenda, count) in [
            (true, true, 30),
            (true, false, 30),
            (false, true, 6),
            (false, false, 7),
        ] {
            let place = format!("regular tree: {regular}, agenda: {agenda}");
            let txs = if regular {
                &block.transactions
            } else {
                &block.stransactions
            };
            let inputs: usize = txs.iter().map(|tx| tx.tx_in.len()).sum();
            let checked = txs
                .iter()
                .flat_map(|tx| &tx.tx_in)
                .filter(|tx_in| tx_in.previous_out_point.index != u32::MAX)
                .count();
            // The tree has a coinbase-style input, which is not counted.
            assert!(checked < inputs, "{place}");

            let items = block_script_items(&block, None, &view, regular, agenda).expect("items");
            assert_eq!(items.len(), count, "{place}");
            assert_eq!(checked, if regular { 30 } else { 7 }, "{place}");
            assert!(
                items.capacity() >= checked,
                "{place}: room for {}",
                items.capacity()
            );

            let mut pushed = Vec::new();
            for item in block_script_items(&block, None, &view, regular, agenda).expect("items") {
                pushed.push(item);
            }
            assert!(
                items.capacity() < pushed.capacity(),
                "{place}: room for {}, {} when pushed",
                items.capacity(),
                pushed.capacity()
            );
            // Room for every input of the stake tree would be the room
            // pushing leaves.
            assert!(regular || inputs >= pushed.capacity(), "{place}");
        }
    }

    /// A signature that does not verify is rejected with the same error
    /// by both forms, whichever tree, transaction and input it sits in
    /// and whatever its hash type: one tampered in place, and one that
    /// is a good signature of another transaction.
    #[test]
    fn a_bad_signature_is_rejected_alike_with_and_without_the_block_hashes() {
        let (block, view) = signed_block();
        // (regular tree, transaction, input)
        let places = [
            (true, MANY_INPUTS, 0),
            (true, MANY_INPUTS, 19),
            (true, EVERY_OPCODE, 0),
            (true, EVERY_OPCODE, 1),
            (true, EVERY_OPCODE, 2),
            (true, EVERY_OPCODE, 3),
            (true, EVERY_OPCODE, 4),
            (true, EVERY_OPCODE, 5),
            (true, EVERY_OPCODE, 6),
            (true, EVERY_OPCODE, 7),
            (true, 3, 1),
            (false, STAKE_FIRST, 0),
            (false, STAKE_FIRST, 2),
            (false, STAKE_LAST, 0),
            (false, STAKE_LAST, 1),
            (false, STAKE_LAST, 2),
        ];
        fn txs_mut(block: &mut MsgBlock, regular: bool) -> &mut Vec<MsgTx> {
            if regular {
                &mut block.transactions
            } else {
                &mut block.stransactions
            }
        }
        for (regular, tx_idx, tx_in_idx) in places {
            // A bit of the first signature's body flipped: the encoding
            // stays strict and the signature no longer verifies.
            let mut tampered = block.clone();
            let tx = &mut txs_mut(&mut tampered, regular)[tx_idx];
            tx.tx_in[tx_in_idx].signature_script[10] ^= 0x01;
            let tx_hash = tx.tx_hash();
            let err = check_both_ways(&tampered, &view, regular).expect_err("tampered signature");
            assert_eq!(err.kind, RuleErrorKind::ScriptValidation);
            assert!(
                err.description
                    .starts_with(&format!("failed to validate input {tx_hash}:{tx_in_idx} ")),
                "{}",
                err.description
            );

            // The transaction changed after it was signed: every
            // signature in it is a good signature of the transaction it
            // was, and none of this one, whatever its hash type.  Which
            // failing input is reported depends on the workers, so only
            // the transaction is compared.
            let mut resigned = block.clone();
            let tx = &mut txs_mut(&mut resigned, regular)[tx_idx];
            tx.lock_time ^= 0x0100;
            let tx_hash = tx.tx_hash();
            let flags = ScriptFlags(0);
            let plain = check_block_scripts(&resigned, &view, regular, flags, None, true)
                .expect_err("signed for another lock time");
            let with_hashes = check_block_scripts_with_hashes(
                &resigned,
                &BlockTxHashes::compute(&resigned),
                &view,
                regular,
                flags,
                ScriptRunner::Scoped(None),
                true,
            )
            .expect_err("signed for another lock time");
            for err in [plain, with_hashes] {
                assert_eq!(err.kind, RuleErrorKind::ScriptValidation);
                assert!(
                    err.description
                        .starts_with(&format!("failed to validate input {tx_hash}:")),
                    "{}",
                    err.description
                );
            }
        }
    }

    /// The outcome of a call that panics under debug assertions and
    /// returns in a release build: the panic's message, or the value.
    fn outcome_or_panic_message<T>(call: impl FnOnce() -> T) -> Result<T, String> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).map_err(|panic| {
            panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default()
        })
    }

    /// The hashes of another block of the same shape do not pass this
    /// block through the script check.  Under debug assertions the check
    /// refuses them before it reads one.  A release build checks only
    /// their number, and then each engine verifies its `SigHashAll`
    /// signatures against a signature hash built on a hash that is not
    /// its transaction's, which this block's signatures were not made
    /// for, so the block is rejected.
    #[test]
    fn another_blocks_hashes_do_not_pass_the_script_check() {
        let (block, view) = signed_block();
        let mut other = block.clone();
        other.transactions[MANY_INPUTS].expiry ^= 1;
        other.stransactions[STAKE_FIRST].expiry ^= 1;
        let wrong = BlockTxHashes::compute(&other);
        assert!(wrong.fits(&block) && !wrong.is_for(&block));

        for regular in [true, false] {
            let outcome = outcome_or_panic_message(|| {
                check_block_scripts_with_hashes(
                    &block,
                    &wrong,
                    &view,
                    regular,
                    ScriptFlags(0),
                    ScriptRunner::Scoped(None),
                    true,
                )
            });
            if cfg!(debug_assertions) {
                assert_eq!(
                    outcome.expect_err("refused under debug assertions"),
                    "transaction hashes do not match the block's transactions"
                );
            } else {
                let err = outcome
                    .expect("no check to panic")
                    .expect_err("the signatures do not verify");
                assert_eq!(err.kind, RuleErrorKind::ScriptValidation);
            }
        }
    }

    /// An item's hash reaches its engine.  With the hash of another
    /// transaction the engine refuses it under debug assertions, and in
    /// a release build the item's `SigHashAll` signature fails; an item
    /// signed with another hash type passes in a release build, since
    /// its engine never reads the hash.
    #[test]
    fn a_script_item_hands_its_transaction_hash_to_the_engine() {
        let (block, view) = signed_block();
        let tx = &block.transactions[EVERY_OPCODE];
        let item = |tx_in_idx: usize, tx_hash: Option<&'static Hash>| {
            let entry = view
                .lookup_entry(&tx.tx_in[tx_in_idx].previous_out_point)
                .expect("entry");
            ValidateItem {
                tx,
                tx_hash,
                tx_idx: 0,
                tx_in_idx,
                pk_script: entry.pk_script(),
                script_version: entry.script_version(),
            }
        };
        static WRONG: Hash = Hash([0x5a; 32]);
        // Inputs 0 and 1 sign with SigHashAll (OP_CHECKSIG and
        // OP_CHECKMULTISIG), input 2 with SigHashNone.
        for (tx_in_idx, reads_hash) in [(0, true), (1, true), (2, false)] {
            assert_eq!(
                validate_item(&item(tx_in_idx, None), ScriptFlags(0), None),
                Ok(())
            );
            let outcome = outcome_or_panic_message(|| {
                validate_item(&item(tx_in_idx, Some(&WRONG)), ScriptFlags(0), None)
            });
            if cfg!(debug_assertions) {
                let message = outcome.expect_err("refused under debug assertions");
                assert!(
                    message.contains(
                        "the transaction hash handed to the script engine is not its \
                         transaction's"
                    ),
                    "{message}"
                );
            } else if reads_hash {
                let err = outcome
                    .expect("no check to panic")
                    .expect_err("the signature does not verify");
                assert_eq!(err.kind, RuleErrorKind::ScriptValidation);
            } else {
                assert_eq!(outcome.expect("no check to panic"), Ok(()));
            }
        }
    }

    // Header acceptance hands the header's hash to the context-free
    // header checks, the positional header checks and the new block
    // index node.  Under debug assertions each hashes the header again
    // and refuses a hash that is not the header's, with its own message.
    // A release build has no such check and reads the hash it is handed:
    // the arms below that run only without debug assertions hand each a
    // hash chosen to change what it does.

    /// The proof of work check compares the hash it is handed with the
    /// target.  The zero hash meets every target and is not this
    /// header's, whose own hashes miss the main network's easiest one.
    #[test]
    fn the_header_sanity_checks_hold_a_handed_hash_to_its_header() {
        let params = mainnet_params();
        let mut header = zero_header();
        header.bits = params.pow_limit_bits;
        header.vote_bits = EARLY_VOTE_BITS_VALUE;
        header.height = 1;

        // Handed the header's own hash, the checks say what they say
        // without one, with the proof of work looked at and without.
        let own = header.block_hash();
        let err = check_block_header_sanity(&header, 0, false, &params).expect_err("high hash");
        assert_eq!(err.kind, RuleErrorKind::HighHash);
        assert_eq!(
            check_block_header_sanity_with_hash(&header, &own, 0, false, &params),
            Err(err)
        );
        assert_eq!(check_block_header_sanity(&header, 0, true, &params), Ok(()));
        assert_eq!(
            check_block_header_sanity_with_hash(&header, &own, 0, true, &params),
            Ok(())
        );

        let outcome = outcome_or_panic_message(|| {
            check_block_header_sanity_with_hash(&header, &Hash::ZERO, 0, false, &params)
        });
        if cfg!(debug_assertions) {
            let message = outcome.expect_err("refused under debug assertions");
            assert!(
                message.contains("the hash handed to the header sanity checks is not the header's"),
                "{message}"
            );
        } else {
            assert_eq!(outcome.expect("no check to panic"), Ok(()));
        }
    }

    /// The positional checks compare the hash they are handed with the
    /// version 3 test network's checkpoint at the height where its
    /// maximum difficulty rules begin.  This header is at that height
    /// and is not that block, and the checkpoint's hash is not its own.
    #[test]
    fn the_positional_header_checks_hold_a_handed_hash_to_its_header() {
        let params = dcroxide_chaincfg::testnet3_params();
        let height = u32::try_from(crate::difficulty::TESTNET3_MAX_DIFF_ACTIVATION_HEIGHT)
            .expect("a block height");
        let mut parent = zero_header();
        parent.height = height.wrapping_sub(1);
        let mut store = crate::blockindex::NodeStore::new();
        let tip = store.new_node(&parent, None);
        let view = crate::chainview_nodes::NodeBranchView { store: &store, tip };
        let prev_height = Some(store.node(tip).height);
        let mut header = zero_header();
        header.prev_block = parent.block_hash();
        header.height = height;

        // Handed the header's own hash, the checks say what they say
        // without one.
        let own = header.block_hash();
        let err = check_block_header_positional(&view, &header, prev_height, true, None, &params)
            .expect_err("not the checkpoint block");
        assert_eq!(err.kind, RuleErrorKind::BadMaxDiffCheckpoint);
        assert_eq!(
            check_block_header_positional_with_hash(
                &view,
                &header,
                &own,
                prev_height,
                true,
                None,
                &params
            ),
            Err(err)
        );

        let outcome = outcome_or_panic_message(|| {
            check_block_header_positional_with_hash(
                &view,
                &header,
                &BLOCK_962928_HASH,
                prev_height,
                true,
                None,
                &params,
            )
        });
        if cfg!(debug_assertions) {
            let message = outcome.expect_err("refused under debug assertions");
            assert!(
                message.contains(
                    "the hash handed to the positional header checks is not the header's"
                ),
                "{message}"
            );
        } else {
            assert_eq!(outcome.expect("no check to panic"), Ok(()));
        }
    }

    /// A new block index node carries the hash it is handed, which is
    /// the key the index finds it by.
    #[test]
    fn a_new_block_node_holds_a_handed_hash_to_its_header() {
        let header = zero_header();
        let own = header.block_hash();
        let mut store = crate::blockindex::NodeStore::new();
        let plain = store.new_node(&header, None);
        let handed = store.new_node_with_hash(&header, own, None);
        assert_eq!(store.node(plain).hash, own);
        assert_eq!(store.node(handed).hash, own);
        assert_eq!(store.header(handed), store.header(plain));

        static WRONG: Hash = Hash([0x5a; 32]);
        let outcome = outcome_or_panic_message(|| {
            let mut store = crate::blockindex::NodeStore::new();
            let node = store.new_node_with_hash(&header, WRONG, None);
            store.node(node).hash
        });
        if cfg!(debug_assertions) {
            let message = outcome.expect_err("refused under debug assertions");
            assert!(
                message.contains("the hash handed to a new block node is not its header's"),
                "{message}"
            );
        } else {
            assert_eq!(outcome.expect("no check to panic"), WRONG);
        }
    }

    // The block script check on the persistent script pool, held
    // against the scoped workers on the same blocks.

    use crate::scriptpool::{BATCHES_RUN, Batch, Pool};
    use dcroxide_txscript::SigCache;

    /// Whether a tree of this many script items goes to the script pool
    /// when the runner offers it.  The threshold is written out here:
    /// these tests are what pins `MIN_POOLED_ITEMS`.
    fn goes_to_pool(items: usize) -> bool {
        items >= 4 && Pool::global().width() > 0
    }

    /// No script flag: what the checks below run under unless a test is
    /// about the flags.
    const NO_FLAGS: ScriptFlags = ScriptFlags(0);

    fn tree_mut(block: &mut MsgBlock, regular: bool) -> &mut Vec<MsgTx> {
        if regular {
            &mut block.transactions
        } else {
            &mut block.stransactions
        }
    }

    /// The block script check of one tree three ways: dcrd's form, the
    /// form given the block's hashes on the scoped workers, and that
    /// form with a pooled runner.  The three must agree, down to the
    /// error text.  Returns the shared verdict and whether the pooled
    /// run handed its batch to the script pool, which must then have
    /// run it: [`BATCHES_RUN`] is counted inside the pool, where
    /// [`BLOCK_SCRIPT_ROUTES`] is counted on the way to it.
    fn check_three_ways(
        block: &Arc<MsgBlock>,
        view: &UtxoView,
        regular: bool,
        cache: Option<&Arc<SigCache>>,
        flags: ScriptFlags,
    ) -> (Result<(), RuleError>, bool) {
        let borrowed = cache.map(|cache| &**cache);
        let start = BLOCK_SCRIPT_ROUTES.get();
        let runs_at_start = BATCHES_RUN.get();
        let plain = check_block_scripts(block, view, regular, flags, borrowed, true);
        let tx_hashes = Arc::new(BlockTxHashes::compute(block));
        let scoped = check_block_scripts_with_hashes(
            block,
            &tx_hashes,
            view,
            regular,
            flags,
            ScriptRunner::Scoped(borrowed),
            true,
        );
        let before = BLOCK_SCRIPT_ROUTES.get();
        assert_eq!(before, start, "a scoped runner offers the pool nothing");
        assert_eq!(
            BATCHES_RUN.get(),
            runs_at_start,
            "a scoped runner runs nothing on the pool"
        );
        let pooled = check_block_scripts_with_hashes(
            block,
            &tx_hashes,
            view,
            regular,
            flags,
            ScriptRunner::Pooled {
                block,
                tx_hashes: &tx_hashes,
                sig_cache: cache,
            },
            true,
        );
        let after = BLOCK_SCRIPT_ROUTES.get();
        assert_eq!(scoped, plain, "scoped, regular tree: {regular}");
        assert_eq!(pooled, plain, "pooled, regular tree: {regular}");
        assert_eq!(after.0.wrapping_sub(before.0), 1, "one pooled runner");
        let to_pool = after.1.wrapping_sub(before.1);
        assert!(to_pool <= 1, "one tree, at most one batch");
        assert_eq!(
            BATCHES_RUN.get().wrapping_sub(runs_at_start),
            to_pool,
            "a tree counted for the pool is run by the pool, and no other is"
        );
        // Nothing of a pooled batch outlives the call.
        assert_eq!(Arc::strong_count(block), 1);
        assert_eq!(Arc::strong_count(&tx_hashes), 1);
        (plain, to_pool == 1)
    }

    /// The verdict of [`check_three_ways`] on a block with one bad
    /// input must be that input's failure, of the given kind.
    fn assert_names(
        verdict: Result<(), RuleError>,
        kind: RuleErrorKind,
        verb: &str,
        tx: &MsgTx,
        tx_in_idx: usize,
    ) {
        let err = verdict.expect_err("one input is bad");
        assert_eq!(err.kind, kind, "{}", err.description);
        let start = format!("failed to {verb} input {}:{tx_in_idx} ", tx.tx_hash());
        assert!(err.description.starts_with(&start), "{}", err.description);
    }

    /// I1.  A tree checked through a pooled runner gets the verdict of
    /// the scoped workers and of dcrd's form: the same `Ok`, and for
    /// exactly one bad input the same kind and the identical
    /// description, wherever the input sits, in both trees and for
    /// trees on both sides of the pool's threshold and of the scoped
    /// workers' own.  The tree goes to the pool exactly when it has four
    /// items or more.
    #[test]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "test arithmetic over small fixed values"
    )]
    fn pooled_and_scoped_block_scripts_agree() {
        // 30 items in the regular tree and 6 in the stake tree, whose
        // second signed transaction follows the skipped revocation.
        // The places are the first, a middle and the last item.
        let (block, view) = signed_block();
        let trees = [
            (true, 30, [(MANY_INPUTS, 0), (EVERY_OPCODE, 3), (3, 1)]),
            (
                false,
                6,
                [(STAKE_FIRST, 0), (STAKE_LAST, 0), (STAKE_LAST, 2)],
            ),
        ];
        for (regular, items, places) in trees {
            let (verdict, pooled) =
                check_three_ways(&Arc::new(block.clone()), &view, regular, None, NO_FLAGS);
            assert_eq!(verdict, Ok(()), "regular tree: {regular}");
            assert_eq!(pooled, goes_to_pool(items), "regular tree: {regular}");

            for (tx_idx, tx_in_idx) in places {
                // A signature that does not verify.
                let mut tampered = block.clone();
                tree_mut(&mut tampered, regular)[tx_idx].tx_in[tx_in_idx].signature_script[10] ^=
                    0x01;
                let tampered = Arc::new(tampered);
                let (verdict, pooled) = check_three_ways(&tampered, &view, regular, None, NO_FLAGS);
                let tx = &block_tree(&tampered, None, regular).0[tx_idx];
                assert_names(
                    verdict,
                    RuleErrorKind::ScriptValidation,
                    "validate",
                    tx,
                    tx_in_idx,
                );
                assert_eq!(pooled, goes_to_pool(items));

                // Scripts the engine refuses to run at all: both empty.
                let mut unparsed = block.clone();
                let tx_in = &mut tree_mut(&mut unparsed, regular)[tx_idx].tx_in[tx_in_idx];
                tx_in.signature_script.clear();
                let mut emptied = view.clone();
                emptied.insert_entry(
                    &tx_in.previous_out_point,
                    entry(Vec::new(), TxType::Regular, None),
                );
                let unparsed = Arc::new(unparsed);
                let (verdict, _) = check_three_ways(&unparsed, &emptied, regular, None, NO_FLAGS);
                let tx = &block_tree(&unparsed, None, regular).0[tx_idx];
                assert_names(
                    verdict,
                    RuleErrorKind::ScriptMalformed,
                    "parse",
                    tx,
                    tx_in_idx,
                );
            }

            // With a signature cache, filled by the pool's helpers and
            // read by the scoped workers and back.
            let cache = Arc::new(SigCache::new(100));
            let shared = Arc::new(block.clone());
            for _ in 0..2 {
                let (verdict, pooled) =
                    check_three_ways(&shared, &view, regular, Some(&cache), NO_FLAGS);
                assert_eq!(verdict, Ok(()));
                assert_eq!(pooled, goes_to_pool(items));
            }
            assert_eq!(Arc::strong_count(&cache), 1);
        }

        // One transaction of `n` signed inputs in each tree.
        for n in [3usize, 4, 7, 8, 9, 15, 16, 17] {
            let mut view = UtxoView::new();
            let locks: Vec<(Lock, u8)> = (0..n as u8)
                .map(|i| (Lock::PubKeyHash(0x40 + i, None), 0x01))
                .collect();
            let block = MsgBlock {
                header: zero_header(),
                transactions: vec![unchecked_tx(1), signed_tx(0x51, 0, &locks, &mut view)],
                stransactions: vec![unchecked_tx(2), signed_tx(0x52, 0, &locks, &mut view)],
            };
            for regular in [true, false] {
                let (verdict, pooled) =
                    check_three_ways(&Arc::new(block.clone()), &view, regular, None, NO_FLAGS);
                assert_eq!(verdict, Ok(()), "{n} items, regular tree: {regular}");
                assert_eq!(pooled, goes_to_pool(n), "{n} items");
                for bad in [0, n / 2, n - 1] {
                    let mut tampered = block.clone();
                    tree_mut(&mut tampered, regular)[1].tx_in[bad].signature_script[10] ^= 0x01;
                    let tampered = Arc::new(tampered);
                    let (verdict, pooled) =
                        check_three_ways(&tampered, &view, regular, None, NO_FLAGS);
                    let tx = &block_tree(&tampered, None, regular).0[1];
                    assert_names(
                        verdict,
                        RuleErrorKind::ScriptValidation,
                        "validate",
                        tx,
                        bad,
                    );
                    assert_eq!(pooled, goes_to_pool(n), "{n} items, input {bad} bad");
                }
            }
        }
    }

    /// I2.  The items a pooled batch hands its checks are the collected
    /// items again, field by field: the same transaction object and the
    /// same hash by address, the same indices, equal script bytes and
    /// the same script version.  Both trees, the stake tree's with a
    /// skipped revocation ahead of a checked transaction.
    #[test]
    fn owned_items_reproduce_the_collected_items() {
        let (block, mut view) = signed_block();
        // A script version other than zero on one entry of each tree.
        for tx_in in [
            &block.transactions[EVERY_OPCODE].tx_in[5],
            &block.stransactions[STAKE_LAST].tx_in[1],
        ] {
            let pk_script = view
                .lookup_entry(&tx_in.previous_out_point)
                .expect("entry")
                .pk_script()
                .to_vec();
            let versioned =
                UtxoEntry::new(1, pk_script, 100, 0, 7, false, false, TxType::Regular, None);
            view.insert_entry(&tx_in.previous_out_point, versioned);
        }
        let block = Arc::new(block);
        let tx_hashes = Arc::new(BlockTxHashes::compute(&block));
        let cache = Arc::new(SigCache::new(10));

        for (regular, count) in [(true, 30), (false, 6)] {
            let items =
                block_script_items(&block, Some(&tx_hashes), &view, regular, true).expect("items");
            let flags = ScriptFlags(ScriptFlags::VERIFY_SHA256.0);
            let batch = OwnedBatch::new(&block, &tx_hashes, regular, &items, flags, Some(&cache))
                .expect("small scripts");
            assert_eq!(items.len(), count);
            assert_eq!(Batch::len(&batch), count);
            // The batch holds the block, the hashes and the cache it was
            // given, and the flags.
            assert!(Arc::ptr_eq(&batch.block, &block));
            assert!(Arc::ptr_eq(&batch.tx_hashes, &tx_hashes));
            assert!(
                batch
                    .sig_cache
                    .as_ref()
                    .is_some_and(|held| Arc::ptr_eq(held, &cache))
            );
            assert_eq!(batch.script_flags.0, flags.0);
            assert_eq!(batch.tx_tree_regular, regular);

            // What the tree holds, walked here without the collection.
            let (txs, hashes) = if regular {
                (&block.transactions, tx_hashes.regular())
            } else {
                (&block.stransactions, tx_hashes.stake())
            };
            let mut expected = Vec::new();
            for (tx_idx, tx) in txs.iter().enumerate() {
                if dcroxide_stake::is_ssrtx(tx) {
                    continue;
                }
                for (tx_in_idx, tx_in) in tx.tx_in.iter().enumerate() {
                    if tx_in.previous_out_point.index != u32::MAX {
                        expected.push((tx_idx, tx_in_idx));
                    }
                }
            }
            assert_eq!(expected.len(), count);
            if !regular {
                // The checked transaction after the skipped revocation.
                assert!(dcroxide_stake::is_ssrtx(&txs[STAKE_LAST - 1]));
                assert!(expected.contains(&(STAKE_LAST, 0)));
            }

            let mut versions = Vec::new();
            for (index, (tx_idx, tx_in_idx)) in expected.into_iter().enumerate() {
                let entry = view
                    .lookup_entry(&txs[tx_idx].tx_in[tx_in_idx].previous_out_point)
                    .expect("entry");
                for (which, item) in [("collected", &items[index]), ("owned", &batch.item(index))] {
                    let place = format!("{which} item {index}, regular tree: {regular}");
                    assert!(core::ptr::eq(item.tx, &txs[tx_idx]), "{place}");
                    assert!(
                        item.tx_hash
                            .is_some_and(|hash| core::ptr::eq(hash, &hashes[tx_idx])),
                        "{place}"
                    );
                    assert_eq!(item.tx_idx, tx_idx, "{place}");
                    assert_eq!(item.tx_in_idx, tx_in_idx, "{place}");
                    assert_eq!(item.pk_script, entry.pk_script(), "{place}");
                    assert_eq!(item.script_version, entry.script_version(), "{place}");
                }
                versions.push(batch.item(index).script_version);
            }
            assert!(versions.contains(&7) && versions.contains(&0));
        }
        // The batches are gone, and what they held with them.
        assert_eq!(Arc::strong_count(&block), 1);
        assert_eq!(Arc::strong_count(&tx_hashes), 1);
        assert_eq!(Arc::strong_count(&cache), 1);
    }

    /// A script of the given data pushes, each dropped again, and then
    /// `last_op`: with `OP_TRUE` it passes, and its length is the pushed
    /// bytes plus four for each push and one.
    fn pushes_then(pushes: &[usize], last_op: u8) -> Vec<u8> {
        let mut script = Vec::new();
        for &len in pushes {
            script.push(dcroxide_txscript::OP_PUSHDATA2);
            script.extend_from_slice(&(len as u16).to_le_bytes());
            script.extend(core::iter::repeat_n(0x5a, len));
            script.push(dcroxide_txscript::OP_DROP);
        }
        script.push(last_op);
        script
    }

    /// I3.  A tree whose previous scripts come to more than 1 MiB is not
    /// copied for the pool: it runs on the scoped workers, with the
    /// verdict and the error it would have had.  One byte less and it is
    /// pooled.
    #[test]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "test arithmetic over small fixed values"
    )]
    fn oversized_previous_scripts_use_the_scoped_workers() {
        const INPUTS: usize = 128;
        let block = Arc::new(MsgBlock {
            header: zero_header(),
            transactions: vec![unchecked_tx(1), spender(INPUTS)],
            stransactions: Vec::new(),
        });
        let tx = &block.transactions[1];
        // 127 scripts of 8,209 bytes and one that brings the total to
        // exactly 1 MiB, or to one byte more.
        for (last_push, over) in [(1924usize, false), (1925, true)] {
            for last_op in [dcroxide_txscript::OP_TRUE, dcroxide_txscript::OP_0] {
                let mut view = UtxoView::new();
                let mut total = 0;
                for (i, tx_in) in tx.tx_in.iter().enumerate() {
                    let script = if i == INPUTS - 1 {
                        pushes_then(&[2048, 2048, last_push], last_op)
                    } else {
                        pushes_then(&[2048; 4], dcroxide_txscript::OP_TRUE)
                    };
                    total += script.len();
                    view.insert_entry(
                        &tx_in.previous_out_point,
                        entry(script, TxType::Regular, None),
                    );
                }
                assert_eq!(total, (1 << 20) + usize::from(over));

                let (verdict, pooled) = check_three_ways(&block, &view, true, None, NO_FLAGS);
                if last_op == dcroxide_txscript::OP_TRUE {
                    assert_eq!(verdict, Ok(()), "over: {over}");
                } else {
                    assert_names(
                        verdict,
                        RuleErrorKind::ScriptValidation,
                        "validate",
                        tx,
                        INPUTS - 1,
                    );
                }
                assert_eq!(
                    pooled,
                    !over && Pool::global().width() > 0,
                    "{total} bytes of previous scripts"
                );
            }
        }
    }

    /// A tree is checked under the script flags it was given, on the
    /// script pool as on the scoped workers.  One previous script of
    /// the tree leaves two items on the stack, which only the clean
    /// stack flag refuses: without the flag every way of checking
    /// passes the tree, with it every way names that input.  A tree
    /// below the scoped workers' own threshold, which they check on the
    /// calling thread, and one above it.
    #[test]
    fn a_tree_is_checked_under_its_script_flags() {
        const UNCLEAN: usize = 5;
        for inputs in [8usize, 20] {
            let block = Arc::new(MsgBlock {
                header: zero_header(),
                transactions: vec![unchecked_tx(1), spender(inputs)],
                stransactions: Vec::new(),
            });
            let tx = &block.transactions[1];
            let mut view = UtxoView::new();
            for (i, tx_in) in tx.tx_in.iter().enumerate() {
                let script = if i == UNCLEAN {
                    vec![dcroxide_txscript::OP_TRUE, dcroxide_txscript::OP_TRUE]
                } else {
                    vec![dcroxide_txscript::OP_TRUE]
                };
                view.insert_entry(
                    &tx_in.previous_out_point,
                    entry(script, TxType::Regular, None),
                );
            }

            let (verdict, pooled) = check_three_ways(&block, &view, true, None, NO_FLAGS);
            assert_eq!(verdict, Ok(()), "{inputs} inputs");
            assert_eq!(pooled, goes_to_pool(inputs), "{inputs} inputs");

            let clean_stack = ScriptFlags::VERIFY_CLEAN_STACK;
            let (verdict, pooled) = check_three_ways(&block, &view, true, None, clean_stack);
            assert_names(
                verdict,
                RuleErrorKind::ScriptValidation,
                "validate",
                tx,
                UNCLEAN,
            );
            assert_eq!(pooled, goes_to_pool(inputs), "{inputs} inputs");
        }
    }

    /// A previous script that works for a while and then fails: one
    /// pushed element of the largest size hashed over and over, each
    /// hash dropped, and a false value left on the stack.
    fn slow_failure() -> Vec<u8> {
        let mut script = vec![dcroxide_txscript::OP_PUSHDATA2];
        script.extend_from_slice(&2048u16.to_le_bytes());
        script.extend(core::iter::repeat_n(0x5a, 2048));
        for _ in 0..80 {
            script.extend_from_slice(&[
                dcroxide_txscript::OP_DUP,
                dcroxide_txscript::OP_HASH256,
                dcroxide_txscript::OP_DROP,
            ]);
        }
        script.extend_from_slice(&[dcroxide_txscript::OP_DROP, dcroxide_txscript::OP_0]);
        script
    }

    /// A tree the script pool runs names its failing input of lowest
    /// index when two inputs fail, on every run and whichever of them
    /// fails first: the lower one fails at the end of a long script and
    /// the higher one at once, and then the other way round.  The two
    /// fail for different reasons, so the kind of the error is settled
    /// with the input.  Trees on both sides of the scoped workers' own
    /// threshold: below it their verdict, reached in index order on the
    /// calling thread, is the same; above it theirs is whichever
    /// failure they record first, and only the pool's is held to the
    /// rule.
    #[test]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "test arithmetic over small fixed values"
    )]
    fn a_pooled_tree_names_its_lowest_failing_input() {
        for inputs in [4usize, 9, 16, 40] {
            let block = Arc::new(MsgBlock {
                header: zero_header(),
                transactions: vec![unchecked_tx(1), spender(inputs)],
                stransactions: Vec::new(),
            });
            let tx_hashes = Arc::new(BlockTxHashes::compute(&block));
            let tx = &block.transactions[1];
            for (lower, higher) in [(0, inputs - 1), (1, 2), (inputs / 2, inputs - 1)] {
                for lower_is_slow in [true, false] {
                    // The slow script fails validation; an empty previous
                    // script under an empty signature script is refused
                    // before anything runs.
                    let slow = (slow_failure(), RuleErrorKind::ScriptValidation, "validate");
                    let fast = (Vec::new(), RuleErrorKind::ScriptMalformed, "parse");
                    let ((lower_script, kind, verb), (higher_script, ..)) = if lower_is_slow {
                        (slow, fast)
                    } else {
                        (fast, slow)
                    };
                    let mut view = UtxoView::new();
                    for (i, tx_in) in tx.tx_in.iter().enumerate() {
                        let script = if i == lower {
                            lower_script.clone()
                        } else if i == higher {
                            higher_script.clone()
                        } else {
                            vec![dcroxide_txscript::OP_TRUE]
                        };
                        view.insert_entry(
                            &tx_in.previous_out_point,
                            entry(script, TxType::Regular, None),
                        );
                    }

                    for _ in 0..3 {
                        let before = BLOCK_SCRIPT_ROUTES.get();
                        let pooled = check_block_scripts_with_hashes(
                            &block,
                            &tx_hashes,
                            &view,
                            true,
                            NO_FLAGS,
                            ScriptRunner::Pooled {
                                block: &block,
                                tx_hashes: &tx_hashes,
                                sig_cache: None,
                            },
                            true,
                        );
                        let after = BLOCK_SCRIPT_ROUTES.get();
                        assert_eq!(
                            after.1.wrapping_sub(before.1),
                            u64::from(goes_to_pool(inputs)),
                            "{inputs} inputs"
                        );
                        assert_names(pooled, kind, verb, tx, lower);
                    }
                    if inputs < 16 {
                        let scoped = check_block_scripts(&block, &view, true, NO_FLAGS, None, true);
                        assert_names(scoped, kind, verb, tx, lower);
                    }
                }
            }
        }
    }

    /// I4b.  An item whose index is not its transaction's position in
    /// the tree is refused before any helper could pair the transaction
    /// at that position with it: here the position the transaction after
    /// the skipped revocation would have were only checked transactions
    /// counted.
    #[test]
    #[should_panic(expected = "a script item's transaction is not the block's at its position")]
    fn a_wrong_transaction_index_is_refused() {
        let (block, view) = signed_block();
        let block = Arc::new(block);
        let tx_hashes = Arc::new(BlockTxHashes::compute(&block));
        let mut items =
            block_script_items(&block, Some(&tx_hashes), &view, false, true).expect("items");
        let item = items.last_mut().expect("items");
        assert_eq!(item.tx_idx, STAKE_LAST);
        item.tx_idx = STAKE_LAST.wrapping_sub(1);
        let _ = OwnedBatch::new(&block, &tx_hashes, false, &items, ScriptFlags(0), None);
    }

    /// I4c.  An item that carries the hash the other tree holds at its
    /// transaction's position is refused.
    #[test]
    #[should_panic(expected = "a script item's hash is not the block's for its transaction")]
    fn a_hash_from_the_other_tree_is_refused() {
        let (block, view) = signed_block();
        let block = Arc::new(block);
        let tx_hashes = Arc::new(BlockTxHashes::compute(&block));
        let mut items =
            block_script_items(&block, Some(&tx_hashes), &view, true, true).expect("items");
        let item = items.first_mut().expect("items");
        item.tx_hash = Some(&tx_hashes.stake()[item.tx_idx]);
        let _ = OwnedBatch::new(&block, &tx_hashes, true, &items, ScriptFlags(0), None);
    }

    /// An item without its transaction's hash is refused like one with
    /// another hash: a pooled batch always hands its engines one.
    #[test]
    #[should_panic(expected = "a script item's hash is not the block's for its transaction")]
    fn an_item_without_its_hash_is_refused() {
        let (block, view) = signed_block();
        let block = Arc::new(block);
        let tx_hashes = Arc::new(BlockTxHashes::compute(&block));
        let items = block_script_items(&block, None, &view, true, true).expect("items");
        let _ = OwnedBatch::new(&block, &tx_hashes, true, &items, ScriptFlags(0), None);
    }

    /// So is one whose hash has the right value but is not the shared
    /// hashes' own: the check is of identity, as for the transaction.
    #[test]
    #[should_panic(expected = "a script item's hash is not the block's for its transaction")]
    fn a_hash_from_a_copy_of_the_hashes_is_refused() {
        let (block, view) = signed_block();
        let block = Arc::new(block);
        let tx_hashes = Arc::new(BlockTxHashes::compute(&block));
        let copy = BlockTxHashes::clone(&tx_hashes);
        let items = block_script_items(&block, Some(&copy), &view, true, true).expect("items");
        let _ = OwnedBatch::new(&block, &tx_hashes, true, &items, ScriptFlags(0), None);
    }

    /// An item of an equal copy of the block is refused: the batch
    /// reads the transactions of the block it holds, so the items must
    /// be that block's by address.
    #[test]
    #[should_panic(expected = "a script item's transaction is not the block's at its position")]
    fn an_item_of_a_copy_of_the_block_is_refused() {
        let (block, view) = signed_block();
        let copy = Arc::new(block.clone());
        let tx_hashes = Arc::new(BlockTxHashes::compute(&block));
        let items = block_script_items(&block, Some(&tx_hashes), &view, true, true).expect("items");
        let _ = OwnedBatch::new(&copy, &tx_hashes, true, &items, ScriptFlags(0), None);
    }

    /// An item whose input index is past its transaction's inputs is
    /// refused.
    #[test]
    #[should_panic(expected = "a script item's input is not one of its transaction's")]
    fn an_input_index_out_of_range_is_refused() {
        let (block, view) = signed_block();
        let block = Arc::new(block);
        let tx_hashes = Arc::new(BlockTxHashes::compute(&block));
        let mut items =
            block_script_items(&block, Some(&tx_hashes), &view, true, true).expect("items");
        let item = items.last_mut().expect("items");
        item.tx_in_idx = item.tx.tx_in.len();
        let _ = OwnedBatch::new(&block, &tx_hashes, true, &items, ScriptFlags(0), None);
    }
}
