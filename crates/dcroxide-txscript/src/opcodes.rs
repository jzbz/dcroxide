// SPDX-License-Identifier: ISC
//! Opcode metadata and execution handlers (dcrd `opcode.go`).
//!
//! The 256-entry dispatch table itself is generated in `opcode_table.rs`;
//! every handler here is a line-by-line port of the corresponding dcrd
//! `opcode*` function, preserving evaluation order, error kinds, and the
//! consensus-frozen quirks called out in dcrd's comments (e.g. the
//! pre-bounds-check empty-string returns in OP_SUBSTR/LEFT/RIGHT and the
//! 4-byte ScriptNum limits on rotation/shift counts).

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use sha1::Digest as _;

use crate::consensus::{
    LOCK_TIME_THRESHOLD, check_hash_type_encoding, check_pub_key_encoding, check_signature_encoding,
};
use crate::engine::{Engine, NO_COND_DISABLE_DEPTH, ScriptFlags};
use crate::error::{ErrorKind, ScriptError, script_error};
use crate::opcode_table::*;
use crate::script::remove_opcode_by_data;
use crate::scriptnum::{
    ALT_SIG_SUITES_MAX_SCRIPT_NUM_LEN, CLTV_MAX_SCRIPT_NUM_LEN, CSV_MAX_SCRIPT_NUM_LEN,
    MATH_OP_CODE_MAX_SCRIPT_NUM_LEN, ScriptNum,
};
use crate::sighash::{SigHashType, calc_signature_hash_with_prefix};
use crate::{MAX_OPS_PER_SCRIPT, MAX_PUB_KEYS_PER_MULTI_SIG, MAX_SCRIPT_ELEMENT_SIZE};

/// The signature type identifiers redeemable by OP_CHECKSIGALT (dcrd
/// `dcrec.SignatureType` values).
const ST_ED25519: i64 = 1;
const ST_SCHNORR_SECP256K1: i64 = 2;

/// The handler signature for opcode execution (dcrd `opcode.opfunc`).
pub(crate) type OpcodeFn = fn(&OpcodeInfo, &[u8], &mut Engine) -> Result<(), ScriptError>;

/// Information about a txscript opcode (dcrd `opcode`): its value, name,
/// length semantics (positive: opcode plus that many total bytes; negative:
/// push with -length length-prefix bytes), and execution handler.
pub(crate) struct OpcodeInfo {
    pub value: u8,
    pub name: &'static str,
    pub length: i32,
    pub func: OpcodeFn,
}

/// The length semantics for an opcode from the dispatch table.
pub(crate) fn opcode_length(op: u8) -> i32 {
    OPCODE_ARRAY[op as usize].length
}

/// The human-readable name for an opcode (dcrd `opcodeArray[op].name`,
/// the same names `OpcodeByName` inverts).
pub fn opcode_name(op: u8) -> &'static str {
    OPCODE_ARRAY[op as usize].name
}

/// The compact-disassembly replacement names (dcrd `opcodeOnelineRepls`).
fn oneline_repl(name: &str) -> Option<&'static str> {
    Some(match name {
        "OP_1NEGATE" => "-1",
        "OP_0" => "0",
        "OP_1" => "1",
        "OP_2" => "2",
        "OP_3" => "3",
        "OP_4" => "4",
        "OP_5" => "5",
        "OP_6" => "6",
        "OP_7" => "7",
        "OP_8" => "8",
        "OP_9" => "9",
        "OP_10" => "10",
        "OP_11" => "11",
        "OP_12" => "12",
        "OP_13" => "13",
        "OP_14" => "14",
        "OP_15" => "15",
        "OP_16" => "16",
        _ => return None,
    })
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        use core::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// Write a human-readable disassembly of the opcode and data (dcrd
/// `disasmOpcode`); `compact` produces the reference one-line form.
pub(crate) fn disasm_opcode(buf: &mut String, op: u8, data: &[u8], compact: bool) {
    let info = &OPCODE_ARRAY[op as usize];
    let mut opcode_name = info.name;
    if compact {
        if let Some(repl) = oneline_repl(opcode_name) {
            opcode_name = repl;
        }

        // Either write the human-readable opcode or the parsed data in hex
        // for data-carrying opcodes.
        if info.length == 1 {
            buf.push_str(opcode_name);
        } else {
            buf.push_str(&hex(data));
        }
        return;
    }

    buf.push_str(opcode_name);

    match info.length {
        // Only write the opcode name for non-data push opcodes.
        1 => return,
        // Add length for the OP_PUSHDATA# opcodes.
        -1 => buf.push_str(&format!(" 0x{:02x}", data.len())),
        -2 => buf.push_str(&format!(" 0x{:04x}", data.len())),
        -4 => buf.push_str(&format!(" 0x{:08x}", data.len())),
        _ => {}
    }

    // Go's `%02x` pads a byte slice to a width of two, which shows only
    // for an empty one: a zero-length OP_PUSHDATA# prints ` 0x00`.
    if data.is_empty() {
        buf.push_str(" 0x00");
    } else {
        buf.push_str(&format!(" 0x{}", hex(data)));
    }
}

// *******************************************
// Opcode implementation functions start here.
// *******************************************

/// Common handler for disabled opcodes (dcrd `opcodeDisabled`); per
/// consensus the failure occurs when the program counter passes over one,
/// even in a non-executed branch.
pub(crate) fn opcode_disabled(
    op: &OpcodeInfo,
    _data: &[u8],
    _vm: &mut Engine,
) -> Result<(), ScriptError> {
    Err(script_error(
        ErrorKind::DisabledOpcode,
        format!("attempt to execute disabled opcode {}", op.name),
    ))
}

/// Common handler for reserved opcodes (dcrd `opcodeReserved`).
pub(crate) fn opcode_reserved(
    op: &OpcodeInfo,
    _data: &[u8],
    _vm: &mut Engine,
) -> Result<(), ScriptError> {
    Err(script_error(
        ErrorKind::ReservedOpcode,
        format!("attempt to execute reserved opcode {}", op.name),
    ))
}

/// Common handler for invalid opcodes (dcrd `opcodeInvalid`; note it uses
/// the reserved-opcode error kind, matching dcrd).
pub(crate) fn opcode_invalid(
    op: &OpcodeInfo,
    _data: &[u8],
    _vm: &mut Engine,
) -> Result<(), ScriptError> {
    Err(script_error(
        ErrorKind::ReservedOpcode,
        format!("attempt to execute invalid opcode {}", op.name),
    ))
}

/// Push an empty array to the data stack (dcrd `opcodeFalse`).
pub(crate) fn opcode_false(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.push_byte_array(Vec::new());
    Ok(())
}

/// Push raw data to the data stack (dcrd `opcodePushData`).
pub(crate) fn opcode_push_data(
    _op: &OpcodeInfo,
    data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.push_byte_array(data.to_vec());
    Ok(())
}

/// Push -1 encoded as a number (dcrd `opcode1Negate`).
pub(crate) fn opcode_1negate(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.push_int(ScriptNum(-1));
    Ok(())
}

/// Push the small integer 1-16 the opcode represents (dcrd `opcodeN`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "opcode_n is dispatched only for OP_1..=OP_16 (opcode table), so \
              op.value - (OP_1 - 1) is 1..=16"
)]
pub(crate) fn opcode_n(op: &OpcodeInfo, _data: &[u8], vm: &mut Engine) -> Result<(), ScriptError> {
    // The opcodes are all defined consecutively, so the numeric value is
    // the difference.
    vm.dstack
        .push_int(ScriptNum(i64::from(op.value - (OP_1 - 1))));
    Ok(())
}

/// The NOP family (dcrd `opcodeNop`); select opcodes error when the flag to
/// discourage upgradable NOPs is set.
///
/// OP_2MUL and OP_2DIV are treated as NOPs, but are intentionally left out
/// of the discouraged opcodes below to preserve the existing version 0
/// consensus rules.  Discouraging them would reject scripts that are
/// currently valid when `DISCOURAGE_UPGRADABLE_NOPS` is set, so implementing
/// or discouraging them belongs to a future script version, through a
/// consensus vote (dcrd `b02ffa7b`, `txscript/opcode.go:740-744`).
pub(crate) fn opcode_nop(
    op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    if matches!(
        op.value,
        OP_NOP1 | OP_NOP4..=OP_NOP10 | OP_UNKNOWN196..=OP_UNKNOWN248
    ) && vm.has_flag(ScriptFlags::DISCOURAGE_UPGRADABLE_NOPS)
    {
        return Err(script_error(
            ErrorKind::DiscourageUpgradableNOPs,
            format!("{} reserved for upgrades", op.name),
        ));
    }
    Ok(())
}

/// OP_IF (dcrd `opcodeIf`); executed even on non-executing branches so
/// nesting is maintained.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "each OP_IF/OP_NOTIF counts toward MAX_OPS_PER_SCRIPT = 255 before it runs and a \
              script must end with no open conditional, so cond_nest_depth + 1 <= 255"
)]
pub(crate) fn opcode_if(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    if vm.is_branch_executing() {
        let ok = vm.dstack.pop_bool()?;
        if !ok {
            // Branch execution is being disabled when it was not
            // previously, so mark the current conditional nesting depth as
            // the depth at which it was disabled.
            vm.cond_disable_depth = vm.cond_nest_depth;
        }
    }
    vm.cond_nest_depth += 1;
    Ok(())
}

/// OP_NOTIF (dcrd `opcodeNotIf`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "each OP_IF/OP_NOTIF counts toward MAX_OPS_PER_SCRIPT = 255 before it runs and a \
              script must end with no open conditional, so cond_nest_depth + 1 <= 255"
)]
pub(crate) fn opcode_notif(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    if vm.is_branch_executing() {
        let ok = vm.dstack.pop_bool()?;
        if ok {
            vm.cond_disable_depth = vm.cond_nest_depth;
        }
    }
    vm.cond_nest_depth += 1;
    Ok(())
}

/// OP_ELSE (dcrd `opcodeElse`).
pub(crate) fn opcode_else(
    op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    if vm.cond_nest_depth == 0 {
        return Err(script_error(
            ErrorKind::UnbalancedConditional,
            format!(
                "encountered opcode {} with no matching opcode to begin conditional execution",
                op.name
            ),
        ));
    }

    #[allow(
        clippy::arithmetic_side_effects,
        reason = "cond_nest_depth starts at 0 and only OP_ENDIF lowers it, when nonzero, so \
                  it is >= 1 past the check above"
    )]
    let conditional_depth = vm.cond_nest_depth - 1;
    if vm.is_branch_executing() {
        // Branch execution is being disabled when it was not previously,
        // so mark the most recent conditional nesting depth as the depth
        // at which it was disabled.
        vm.cond_disable_depth = conditional_depth;
    } else if vm.cond_disable_depth == conditional_depth {
        // Enable branch execution when it was previously disabled as a
        // result of the opcode at the depth that is being toggled.
        vm.cond_disable_depth = NO_COND_DISABLE_DEPTH;
    }
    Ok(())
}

/// OP_ENDIF (dcrd `opcodeEndif`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "cond_nest_depth starts at 0 and is lowered only here, when nonzero, so it is \
              >= 1 past the check below"
)]
pub(crate) fn opcode_endif(
    op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    if vm.cond_nest_depth == 0 {
        return Err(script_error(
            ErrorKind::UnbalancedConditional,
            format!(
                "encountered opcode {} with no matching opcode to begin conditional execution",
                op.name
            ),
        ));
    }

    vm.cond_nest_depth -= 1;
    if vm.cond_disable_depth == vm.cond_nest_depth {
        vm.cond_disable_depth = NO_COND_DISABLE_DEPTH;
    }
    Ok(())
}

/// Pop the top stack item as a bool and require it to be true, failing with
/// the given kind otherwise (dcrd `abstractVerify`).
fn abstract_verify(op: &OpcodeInfo, vm: &mut Engine, kind: ErrorKind) -> Result<(), ScriptError> {
    let verified = vm.dstack.pop_bool()?;
    if !verified {
        return Err(script_error(kind, format!("{} failed", op.name)));
    }
    Ok(())
}

/// OP_VERIFY (dcrd `opcodeVerify`).
pub(crate) fn opcode_verify(
    op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    abstract_verify(op, vm, ErrorKind::Verify)
}

/// OP_RETURN (dcrd `opcodeReturn`).
pub(crate) fn opcode_return(
    _op: &OpcodeInfo,
    _data: &[u8],
    _vm: &mut Engine,
) -> Result<(), ScriptError> {
    Err(script_error(
        ErrorKind::EarlyReturn,
        "script returned early",
    ))
}

/// Validate locktimes (dcrd `verifyLockTime`).
#[allow(clippy::nonminimal_bool)] // Keep dcrd's exact boolean structure.
fn verify_lock_time(tx_lock_time: i64, threshold: i64, lock_time: i64) -> Result<(), ScriptError> {
    // The lockTimes in both the script and transaction must be of the same
    // type.
    if !((tx_lock_time < threshold && lock_time < threshold)
        || (tx_lock_time >= threshold && lock_time >= threshold))
    {
        return Err(script_error(
            ErrorKind::UnsatisfiedLockTime,
            format!(
                "mismatched locktime types -- tx locktime {tx_lock_time}, stack locktime {lock_time}"
            ),
        ));
    }

    if lock_time > tx_lock_time {
        return Err(script_error(
            ErrorKind::UnsatisfiedLockTime,
            format!(
                "locktime requirement not satisfied -- locktime is greater than the \
                 transaction locktime: {lock_time} > {tx_lock_time}"
            ),
        ));
    }

    Ok(())
}

/// OP_CHECKLOCKTIMEVERIFY (dcrd `opcodeCheckLockTimeVerify`).
pub(crate) fn opcode_check_lock_time_verify(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    // Treat as OP_NOP2 when the flag is not set.
    if !vm.has_flag(ScriptFlags::VERIFY_CHECK_LOCK_TIME_VERIFY) {
        if vm.has_flag(ScriptFlags::DISCOURAGE_UPGRADABLE_NOPS) {
            return Err(script_error(
                ErrorKind::DiscourageUpgradableNOPs,
                "OP_NOP2 reserved for soft-fork upgrades",
            ));
        }
        return Ok(());
    }

    // A 5-byte ScriptNum is used since the locktime field is a u32.
    let lock_time = vm.dstack.peek_int(0, CLTV_MAX_SCRIPT_NUM_LEN)?;

    // In the rare event that the argument needs to be < 0 due to some
    // arithmetic being done first, you can always use
    // 0 OP_MAX OP_CHECKLOCKTIMEVERIFY.
    if lock_time.0 < 0 {
        return Err(script_error(
            ErrorKind::NegativeLockTime,
            format!("negative lock time: {}", lock_time.0),
        ));
    }

    verify_lock_time(i64::from(vm.tx.lock_time), LOCK_TIME_THRESHOLD, lock_time.0)?;

    // The opcode is also ineffective (and thus must fail) when the input
    // being used by it is finalized (max sequence).
    if vm.tx.tx_in[vm.tx_idx].sequence == dcroxide_wire::MAX_TX_IN_SEQUENCE_NUM {
        return Err(script_error(
            ErrorKind::UnsatisfiedLockTime,
            "transaction input is finalized",
        ));
    }

    Ok(())
}

/// OP_CHECKSEQUENCEVERIFY (dcrd `opcodeCheckSequenceVerify`).
pub(crate) fn opcode_check_sequence_verify(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    // Treat as OP_NOP3 when the flag is not set.
    if !vm.has_flag(ScriptFlags::VERIFY_CHECK_SEQUENCE_VERIFY) {
        if vm.has_flag(ScriptFlags::DISCOURAGE_UPGRADABLE_NOPS) {
            return Err(script_error(
                ErrorKind::DiscourageUpgradableNOPs,
                "OP_NOP3 reserved for soft-fork upgrades",
            ));
        }
        return Ok(());
    }

    // A 5-byte ScriptNum is used since the sequence field is a u32.
    let stack_sequence = vm.dstack.peek_int(0, CSV_MAX_SCRIPT_NUM_LEN)?;

    // In the rare event that the argument needs to be < 0 due to some
    // arithmetic being done first, you can always use
    // 0 OP_MAX OP_CHECKSEQUENCEVERIFY.
    if stack_sequence.0 < 0 {
        return Err(script_error(
            ErrorKind::NegativeLockTime,
            format!("negative sequence: {}", stack_sequence.0),
        ));
    }

    let sequence = stack_sequence.0;

    // To provide for future soft-fork extensibility, if the operand has the
    // disabled lock-time flag set, CHECKSEQUENCEVERIFY behaves as a NOP.
    if sequence & i64::from(dcroxide_wire::SEQUENCE_LOCK_TIME_DISABLED) != 0 {
        return Ok(());
    }

    // Transaction version numbers not high enough to trigger CSV rules must
    // fail.
    if vm.tx.version < 2 {
        return Err(script_error(
            ErrorKind::UnsatisfiedLockTime,
            format!("invalid transaction version: {}", vm.tx.version),
        ));
    }

    // Sequence numbers with their most significant bit set are not
    // consensus constrained.
    let tx_sequence = i64::from(vm.tx.tx_in[vm.tx_idx].sequence);
    if tx_sequence & i64::from(dcroxide_wire::SEQUENCE_LOCK_TIME_DISABLED) != 0 {
        return Err(script_error(
            ErrorKind::UnsatisfiedLockTime,
            format!(
                "transaction sequence has sequence locktime disabled bit set: 0x{tx_sequence:x}"
            ),
        ));
    }

    // Mask off non-consensus bits before doing comparisons.
    let lock_time_mask = i64::from(
        dcroxide_wire::SEQUENCE_LOCK_TIME_IS_SECONDS | dcroxide_wire::SEQUENCE_LOCK_TIME_MASK,
    );
    verify_lock_time(
        tx_sequence & lock_time_mask,
        i64::from(dcroxide_wire::SEQUENCE_LOCK_TIME_IS_SECONDS),
        sequence & lock_time_mask,
    )
}

/// OP_TOALTSTACK (dcrd `opcodeToAltStack`).
pub(crate) fn opcode_to_alt_stack(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let so = vm.dstack.pop_byte_array()?;
    vm.astack.push_byte_array(so);
    Ok(())
}

/// OP_FROMALTSTACK (dcrd `opcodeFromAltStack`).
pub(crate) fn opcode_from_alt_stack(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let so = vm.astack.pop_byte_array()?;
    vm.dstack.push_byte_array(so);
    Ok(())
}

/// OP_2DROP (dcrd `opcode2Drop`).
pub(crate) fn opcode_2drop(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.drop_n(2)
}

/// OP_2DUP (dcrd `opcode2Dup`).
pub(crate) fn opcode_2dup(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.dup_n(2)
}

/// OP_3DUP (dcrd `opcode3Dup`).
pub(crate) fn opcode_3dup(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.dup_n(3)
}

/// OP_2OVER (dcrd `opcode2Over`).
pub(crate) fn opcode_2over(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.over_n(2)
}

/// OP_2ROT (dcrd `opcode2Rot`).
pub(crate) fn opcode_2rot(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.rot_n(2)
}

/// OP_2SWAP (dcrd `opcode2Swap`).
pub(crate) fn opcode_2swap(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.swap_n(2)
}

/// OP_IFDUP (dcrd `opcodeIfDup`).
pub(crate) fn opcode_if_dup(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let so = vm.dstack.peek_byte_array(0)?.to_vec();

    // Push copy of data iff it isn't zero.
    if crate::stack::as_bool(&so) {
        vm.dstack.push_byte_array(so);
    }
    Ok(())
}

/// OP_DEPTH (dcrd `opcodeDepth`).
pub(crate) fn opcode_depth(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let depth = vm.dstack.depth();
    vm.dstack.push_int(ScriptNum(i64::from(depth)));
    Ok(())
}

/// OP_DROP (dcrd `opcodeDrop`).
pub(crate) fn opcode_drop(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.drop_n(1)
}

/// OP_DUP (dcrd `opcodeDup`).
pub(crate) fn opcode_dup(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.dup_n(1)
}

/// OP_NIP (dcrd `opcodeNip`).
pub(crate) fn opcode_nip(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.nip_n(1)
}

/// OP_OVER (dcrd `opcodeOver`).
pub(crate) fn opcode_over(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.over_n(1)
}

/// OP_PICK (dcrd `opcodePick`).
pub(crate) fn opcode_pick(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let val = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.pick_n(val.int32())
}

/// OP_ROLL (dcrd `opcodeRoll`).
pub(crate) fn opcode_roll(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let val = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.roll_n(val.int32())
}

/// OP_ROT (dcrd `opcodeRot`).
pub(crate) fn opcode_rot(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.rot_n(1)
}

/// OP_SWAP (dcrd `opcodeSwap`).
pub(crate) fn opcode_swap(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.swap_n(1)
}

/// OP_TUCK (dcrd `opcodeTuck`).
pub(crate) fn opcode_tuck(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    vm.dstack.tuck()
}

/// OP_CAT (dcrd `opcodeCat`).
pub(crate) fn opcode_cat(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let a = vm.dstack.pop_byte_array()?; // x2
    let b = vm.dstack.pop_byte_array()?; // x1

    // Handle zero length byte slice cases exactly like dcrd.
    match (a.is_empty(), b.is_empty()) {
        (true, false) => {
            vm.dstack.push_byte_array(b);
            return Ok(());
        }
        (false, true) => {
            vm.dstack.push_byte_array(a);
            return Ok(());
        }
        (true, true) => {
            vm.dstack.push_byte_array(Vec::new());
            return Ok(());
        }
        (false, false) => {}
    }

    // Ensure the result does not overflow the maximum stack item size.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "each length is at most isize::MAX (a Vec's limit), so the sum fits in usize"
    )]
    let combined_len = a.len() + b.len();
    if combined_len > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(script_error(
            ErrorKind::ElementTooBig,
            format!(
                "element size {combined_len} exceeds max allowed size {MAX_SCRIPT_ELEMENT_SIZE}"
            ),
        ));
    }

    let mut c = Vec::with_capacity(combined_len);
    c.extend_from_slice(&b);
    c.extend_from_slice(&a);
    vm.dstack.push_byte_array(c);
    Ok(())
}

/// OP_SUBSTR (dcrd `opcodeSubstr`), including the consensus-frozen quirk of
/// returning an empty push for an empty string before bounds checking.
pub(crate) fn opcode_substr(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x3
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x2
    let a = vm.dstack.pop_byte_array()?; // x1

    let a_len = a.len() as i32;
    let start_idx = v0.int32();
    let end_idx = v1.int32();

    // WARNING (from dcrd): this check really should be after the bounds
    // checking, but it is now part of consensus.
    if a_len == 0 {
        vm.dstack.push_byte_array(Vec::new());
        return Ok(());
    }

    if start_idx < 0 {
        return Err(script_error(
            ErrorKind::NegativeSubstrIdx,
            format!("start index {start_idx} is negative"),
        ));
    }
    if end_idx < 0 {
        return Err(script_error(
            ErrorKind::NegativeSubstrIdx,
            format!("end index {end_idx} is negative"),
        ));
    }
    if start_idx > a_len {
        return Err(script_error(
            ErrorKind::OverflowSubstrIdx,
            format!("start index {start_idx} exceeds length {a_len}"),
        ));
    }
    if end_idx > a_len {
        return Err(script_error(
            ErrorKind::OverflowSubstrIdx,
            format!("end index {end_idx} exceeds length {a_len}"),
        ));
    }
    if start_idx > end_idx {
        return Err(script_error(
            ErrorKind::OverflowSubstrIdx,
            format!("start index {start_idx} is after end index {end_idx}"),
        ));
    }

    // Identical start and end indices produce an empty byte push.
    vm.dstack
        .push_byte_array(a[start_idx as usize..end_idx as usize].to_vec());
    Ok(())
}

/// OP_LEFT (dcrd `opcodeLeft`).
pub(crate) fn opcode_left(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x2
    let a = vm.dstack.pop_byte_array()?; // x1

    let a_len = a.len() as i32;
    let end_idx = v0.int32();

    // Consensus-frozen early empty return; see dcrd's WARNING comment.
    if a_len == 0 {
        vm.dstack.push_byte_array(Vec::new());
        return Ok(());
    }

    if end_idx < 0 {
        return Err(script_error(
            ErrorKind::NegativeSubstrIdx,
            format!("index {end_idx} is negative"),
        ));
    }
    if end_idx > a_len {
        return Err(script_error(
            ErrorKind::OverflowSubstrIdx,
            format!("index {end_idx} exceeds length {a_len}"),
        ));
    }

    vm.dstack.push_byte_array(a[..end_idx as usize].to_vec());
    Ok(())
}

/// OP_RIGHT (dcrd `opcodeRight`).
pub(crate) fn opcode_right(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x2
    let a = vm.dstack.pop_byte_array()?; // x1

    let a_len = a.len() as i32;
    let start_idx = v0.int32();

    // Consensus-frozen early empty return; see dcrd's WARNING comment.
    if a_len == 0 {
        vm.dstack.push_byte_array(Vec::new());
        return Ok(());
    }

    if start_idx < 0 {
        return Err(script_error(
            ErrorKind::NegativeSubstrIdx,
            format!("index {start_idx} is negative"),
        ));
    }
    if start_idx > a_len {
        return Err(script_error(
            ErrorKind::OverflowSubstrIdx,
            format!("index {start_idx} exceeds length {a_len}"),
        ));
    }

    vm.dstack.push_byte_array(a[start_idx as usize..].to_vec());
    Ok(())
}

/// OP_SIZE (dcrd `opcodeSize`).
pub(crate) fn opcode_size(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let len = vm.dstack.peek_byte_array(0)?.len();
    vm.dstack.push_int(ScriptNum(len as i64));
    Ok(())
}

/// OP_INVERT (dcrd `opcodeInvert`).
pub(crate) fn opcode_invert(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(ScriptNum(i64::from(!v0.int32())));
    Ok(())
}

/// OP_AND (dcrd `opcodeAnd`).
pub(crate) fn opcode_and(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(i64::from(v0.int32() & v1.int32())));
    Ok(())
}

/// OP_OR (dcrd `opcodeOr`).
pub(crate) fn opcode_or(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(i64::from(v0.int32() | v1.int32())));
    Ok(())
}

/// OP_XOR (dcrd `opcodeXor`).
pub(crate) fn opcode_xor(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(i64::from(v0.int32() ^ v1.int32())));
    Ok(())
}

/// OP_EQUAL (dcrd `opcodeEqual`).
pub(crate) fn opcode_equal(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let a = vm.dstack.pop_byte_array()?;
    let b = vm.dstack.pop_byte_array()?;
    vm.dstack.push_bool(a == b);
    Ok(())
}

/// OP_EQUALVERIFY (dcrd `opcodeEqualVerify`).
pub(crate) fn opcode_equal_verify(
    op: &OpcodeInfo,
    data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    opcode_equal(op, data, vm)?;
    abstract_verify(op, vm, ErrorKind::EqualVerify)
}

/// OP_ROTR (dcrd `opcodeRotr`), including the consensus-frozen 4-byte
/// ScriptNum limitation dcrd's WARNING comment describes.
pub(crate) fn opcode_rotr(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x2
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x1

    let count = v0.int32();
    let value = v1.int32();

    if count < 0 {
        return Err(script_error(
            ErrorKind::NegativeRotation,
            format!("rotation count {count} is negative"),
        ));
    }
    if count > 31 {
        return Err(script_error(
            ErrorKind::OverflowRotation,
            format!("rotation count {count} > 31"),
        ));
    }

    let rotated = (value as u32).rotate_right(count as u32) as i32;
    vm.dstack.push_int(ScriptNum(i64::from(rotated)));
    Ok(())
}

/// OP_ROTL (dcrd `opcodeRotl`).
pub(crate) fn opcode_rotl(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x2
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x1

    let count = v0.int32();
    let value = v1.int32();

    if count < 0 {
        return Err(script_error(
            ErrorKind::NegativeRotation,
            format!("rotation count {count} is negative"),
        ));
    }
    if count > 31 {
        return Err(script_error(
            ErrorKind::OverflowRotation,
            format!("rotation count {count} > 31"),
        ));
    }

    let rotated = (value as u32).rotate_left(count as u32) as i32;
    vm.dstack.push_int(ScriptNum(i64::from(rotated)));
    Ok(())
}

/// OP_1ADD (dcrd `opcode1Add`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "pop_int with MATH_OP_CODE_MAX_SCRIPT_NUM_LEN = 4 bounds each operand to \
              |v| <= 2^31 - 1, so the i64 result is within 2^32 of zero"
)]
pub(crate) fn opcode_1add(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let m = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(ScriptNum(m.0 + 1));
    Ok(())
}

/// OP_1SUB (dcrd `opcode1Sub`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "pop_int with MATH_OP_CODE_MAX_SCRIPT_NUM_LEN = 4 bounds each operand to \
              |v| <= 2^31 - 1, so the i64 result is within 2^32 of zero"
)]
pub(crate) fn opcode_1sub(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let m = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(ScriptNum(m.0 - 1));
    Ok(())
}

/// OP_NEGATE (dcrd `opcodeNegate`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "pop_int with MATH_OP_CODE_MAX_SCRIPT_NUM_LEN = 4 bounds each operand to \
              |v| <= 2^31 - 1, so the i64 result is within 2^32 of zero"
)]
pub(crate) fn opcode_negate(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let m = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(ScriptNum(-m.0));
    Ok(())
}

/// OP_ABS (dcrd `opcodeAbs`).
pub(crate) fn opcode_abs(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let m = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(ScriptNum(m.0.abs()));
    Ok(())
}

/// OP_NOT (dcrd `opcodeNot`); the item is interpreted as an integer per
/// consensus, not as a boolean.
pub(crate) fn opcode_not(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let m = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(ScriptNum(if m.0 == 0 { 1 } else { 0 }));
    Ok(())
}

/// OP_0NOTEQUAL (dcrd `opcode0NotEqual`).
pub(crate) fn opcode_0notequal(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let m = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(ScriptNum(if m.0 != 0 { 1 } else { 0 }));
    Ok(())
}

/// OP_ADD (dcrd `opcodeAdd`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "pop_int with MATH_OP_CODE_MAX_SCRIPT_NUM_LEN = 4 bounds each operand to \
              |v| <= 2^31 - 1, so the i64 result is within 2^32 of zero"
)]
pub(crate) fn opcode_add(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(ScriptNum(v0.0 + v1.0));
    Ok(())
}

/// OP_SUB (dcrd `opcodeSub`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "pop_int with MATH_OP_CODE_MAX_SCRIPT_NUM_LEN = 4 bounds each operand to \
              |v| <= 2^31 - 1, so the i64 result is within 2^32 of zero"
)]
pub(crate) fn opcode_sub(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(ScriptNum(v1.0 - v0.0));
    Ok(())
}

/// OP_MUL (dcrd `opcodeMul`); the multiplication is over wrapping 32-bit
/// integers per consensus.
pub(crate) fn opcode_mul(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v2 = v0.int32().wrapping_mul(v1.int32());
    vm.dstack.push_int(ScriptNum(i64::from(v2)));
    Ok(())
}

/// OP_DIV (dcrd `opcodeDiv`); Go's i32::MIN / -1 == i32::MIN wrap-around is
/// preserved via wrapping division.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "divisor != 0 is checked before the division, and wrapping_div yields Go's \
              i32::MIN for i32::MIN / -1"
)]
pub(crate) fn opcode_div(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;

    let divisor = v0.int32();
    let dividend = v1.int32();

    if divisor == 0 {
        return Err(script_error(ErrorKind::DivideByZero, "division by zero"));
    }

    vm.dstack
        .push_int(ScriptNum(i64::from(dividend.wrapping_div(divisor))));
    Ok(())
}

/// OP_MOD (dcrd `opcodeMod`); truncated division semantics.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "divisor != 0 is checked before the division, and wrapping_rem yields Go's 0 \
              for i32::MIN % -1"
)]
pub(crate) fn opcode_mod(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;

    let divisor = v0.int32();
    let dividend = v1.int32();

    if divisor == 0 {
        return Err(script_error(ErrorKind::DivideByZero, "division by zero"));
    }

    vm.dstack
        .push_int(ScriptNum(i64::from(dividend.wrapping_rem(divisor))));
    Ok(())
}

/// OP_LSHIFT (dcrd `opcodeLShift`); a count of exactly 32 is allowed and
/// produces 0, matching Go's shift semantics.
pub(crate) fn opcode_lshift(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x2
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x1

    let count = v0.int32();
    let value = v1.int32();

    if count < 0 {
        return Err(script_error(
            ErrorKind::NegativeShift,
            format!("shift count {count} is negative"),
        ));
    }
    if count > 32 {
        return Err(script_error(
            ErrorKind::OverflowShift,
            format!("shift count {count} > 32"),
        ));
    }

    // Go defines shifts by >= the width as 0 for left shifts; shifts below
    // the width discard high bits (wrap).
    let shifted = if count >= 32 {
        0
    } else {
        value.wrapping_shl(count as u32)
    };
    vm.dstack.push_int(ScriptNum(i64::from(shifted)));
    Ok(())
}

/// OP_RSHIFT (dcrd `opcodeRShift`); arithmetic (sign-extending) shift, with
/// a count of exactly 32 yielding all sign bits, matching Go.
pub(crate) fn opcode_rshift(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x2
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?; // x1

    let count = v0.int32();
    let value = v1.int32();

    if count < 0 {
        return Err(script_error(
            ErrorKind::NegativeShift,
            format!("shift count {count} is negative"),
        ));
    }
    if count > 32 {
        return Err(script_error(
            ErrorKind::OverflowShift,
            format!("shift count {count} > 32"),
        ));
    }

    let shifted = if count >= 32 {
        value >> 31
    } else {
        value >> count
    };
    vm.dstack.push_int(ScriptNum(i64::from(shifted)));
    Ok(())
}

/// OP_BOOLAND (dcrd `opcodeBoolAnd`).
pub(crate) fn opcode_bool_and(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(if v0.0 != 0 && v1.0 != 0 { 1 } else { 0 }));
    Ok(())
}

/// OP_BOOLOR (dcrd `opcodeBoolOr`).
pub(crate) fn opcode_bool_or(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(if v0.0 != 0 || v1.0 != 0 { 1 } else { 0 }));
    Ok(())
}

/// OP_NUMEQUAL (dcrd `opcodeNumEqual`).
pub(crate) fn opcode_num_equal(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(if v0.0 == v1.0 { 1 } else { 0 }));
    Ok(())
}

/// OP_NUMEQUALVERIFY (dcrd `opcodeNumEqualVerify`).
pub(crate) fn opcode_num_equal_verify(
    op: &OpcodeInfo,
    data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    opcode_num_equal(op, data, vm)?;
    abstract_verify(op, vm, ErrorKind::NumEqualVerify)
}

/// OP_NUMNOTEQUAL (dcrd `opcodeNumNotEqual`).
pub(crate) fn opcode_num_not_equal(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(if v0.0 != v1.0 { 1 } else { 0 }));
    Ok(())
}

/// OP_LESSTHAN (dcrd `opcodeLessThan`).
pub(crate) fn opcode_less_than(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(if v1.0 < v0.0 { 1 } else { 0 }));
    Ok(())
}

/// OP_GREATERTHAN (dcrd `opcodeGreaterThan`).
pub(crate) fn opcode_greater_than(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(if v1.0 > v0.0 { 1 } else { 0 }));
    Ok(())
}

/// OP_LESSTHANOREQUAL (dcrd `opcodeLessThanOrEqual`).
pub(crate) fn opcode_less_than_or_equal(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(if v1.0 <= v0.0 { 1 } else { 0 }));
    Ok(())
}

/// OP_GREATERTHANOREQUAL (dcrd `opcodeGreaterThanOrEqual`).
pub(crate) fn opcode_greater_than_or_equal(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(if v1.0 >= v0.0 { 1 } else { 0 }));
    Ok(())
}

/// OP_MIN (dcrd `opcodeMin`).
pub(crate) fn opcode_min(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(if v1.0 < v0.0 { v1 } else { v0 });
    Ok(())
}

/// OP_MAX (dcrd `opcodeMax`).
pub(crate) fn opcode_max(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let v0 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let v1 = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack.push_int(if v1.0 > v0.0 { v1 } else { v0 });
    Ok(())
}

/// OP_WITHIN (dcrd `opcodeWithin`).
pub(crate) fn opcode_within(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let max_val = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let min_val = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let x = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    vm.dstack
        .push_int(ScriptNum(if x.0 >= min_val.0 && x.0 < max_val.0 {
            1
        } else {
            0
        }));
    Ok(())
}

/// OP_RIPEMD160 (dcrd `opcodeRipemd160`).
pub(crate) fn opcode_ripemd160(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let buf = vm.dstack.pop_byte_array()?;
    vm.dstack
        .push_byte_array(dcroxide_crypto::ripemd160::sum160(&buf).to_vec());
    Ok(())
}

/// OP_SHA1 (dcrd `opcodeSha1`).
pub(crate) fn opcode_sha1(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let buf = vm.dstack.pop_byte_array()?;
    let hash = sha1::Sha1::digest(&buf);
    vm.dstack.push_byte_array(hash.to_vec());
    Ok(())
}

/// OP_SHA256 (dcrd `opcodeSha256`); treated as OP_UNKNOWN192 without the
/// ScriptVerifySHA256 flag.
pub(crate) fn opcode_sha256(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    if !vm.has_flag(ScriptFlags::VERIFY_SHA256) {
        if vm.has_flag(ScriptFlags::DISCOURAGE_UPGRADABLE_NOPS) {
            return Err(script_error(
                ErrorKind::DiscourageUpgradableNOPs,
                "OP_UNKNOWN192 reserved for upgrades",
            ));
        }
        return Ok(());
    }

    let buf = vm.dstack.pop_byte_array()?;
    let hash = sha2::Sha256::digest(&buf);
    vm.dstack.push_byte_array(hash.to_vec());
    Ok(())
}

/// OP_BLAKE256 (dcrd `opcodeBlake256`).
pub(crate) fn opcode_blake256(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let buf = vm.dstack.pop_byte_array()?;
    vm.dstack
        .push_byte_array(dcroxide_crypto::blake256::sum256(&buf).to_vec());
    Ok(())
}

/// OP_HASH160 (dcrd `opcodeHash160`): ripemd160(blake256(data)).
pub(crate) fn opcode_hash160(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let buf = vm.dstack.pop_byte_array()?;
    let hash = dcroxide_crypto::blake256::sum256(&buf);
    vm.dstack
        .push_byte_array(dcroxide_crypto::ripemd160::sum160(&hash).to_vec());
    Ok(())
}

/// OP_HASH256 (dcrd `opcodeHash256`): blake256(blake256(data)).
pub(crate) fn opcode_hash256(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let buf = vm.dstack.pop_byte_array()?;
    vm.dstack
        .push_byte_array(dcroxide_crypto::blake256::sum256d(&buf).to_vec());
    Ok(())
}

/// OP_CHECKSIG (dcrd `opcodeCheckSig`).
pub(crate) fn opcode_check_sig(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let pk_bytes = vm.dstack.pop_byte_array()?;
    let full_sig_bytes = vm.dstack.pop_byte_array()?;

    // The signature actually needs to be longer than this, but at least 1
    // byte is needed for the hash type below.
    if full_sig_bytes.is_empty() {
        vm.dstack.push_bool(false);
        return Ok(());
    }

    // Trim off hashtype from the signature string and check that the
    // signature and pubkey conform to the strict encoding requirements.
    //
    // NOTE: The strict encoding requirements cause any errors in the
    // signature or public encoding to result in an immediate script error
    // (no result bool is pushed to the data stack), unlike the parse
    // failures below which push false.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "full_sig_bytes is non-empty (checked above), so len() - 1 >= 0"
    )]
    let hash_type = SigHashType(full_sig_bytes[full_sig_bytes.len() - 1]);
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "full_sig_bytes is non-empty (checked above), so len() - 1 >= 0"
    )]
    let sig_bytes = &full_sig_bytes[..full_sig_bytes.len() - 1];
    check_hash_type_encoding(hash_type)?;
    check_signature_encoding(sig_bytes)?;
    check_pub_key_encoding(&pk_bytes)?;

    // Get script starting from the most recent OP_CODESEPARATOR and
    // remove the signature since there is no way for a signature to sign
    // itself.
    let sub_script = remove_opcode_by_data(vm.sub_script(), &full_sig_bytes);

    // Generate the signature hash based on the signature hash type, its
    // prefix hash from the transaction hash when the engine was given
    // one (dcrd `opcode.go:2484-2489`).
    let hash = match calc_signature_hash_with_prefix(
        &sub_script,
        hash_type,
        vm.tx,
        vm.tx_idx,
        vm.tx_hash.as_ref(),
    ) {
        Ok(hash) => hash,
        Err(_) => {
            vm.dstack.push_bool(false);
            return Ok(());
        }
    };

    // Parse the key and signature only on a signature cache miss.  dcrd
    // parses first because its cache compares parsed values; the port's
    // compares the raw bytes, and holds an entry only for bytes that
    // parsed and verified before (`SigCache::add` is crate-private, and
    // `verify_sig_with_cache` is its one caller), so a hit implies both
    // parses succeed.  A parse failure pushes false either way.
    let valid = vm.verify_sig_with_cache(
        crate::SigCacheSuite::EcdsaSecp256k1,
        &hash,
        sig_bytes,
        &pk_bytes,
        || {
            let Ok(pub_key) = dcroxide_dcrec::secp256k1::PublicKey::parse(&pk_bytes) else {
                return false;
            };
            let Ok(signature) = dcroxide_dcrec::secp256k1::ecdsa::parse_der_signature(sig_bytes)
            else {
                return false;
            };
            signature.verify(&hash, &pub_key)
        },
    );
    vm.dstack.push_bool(valid);
    Ok(())
}

/// OP_CHECKSIGVERIFY (dcrd `opcodeCheckSigVerify`).
pub(crate) fn opcode_check_sig_verify(
    op: &OpcodeInfo,
    data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    opcode_check_sig(op, data, vm)?;
    abstract_verify(op, vm, ErrorKind::CheckSigVerify)
}

/// A raw signature along with its parsed form (dcrd `parsedSigInfo`).
struct ParsedSigInfo {
    signature: Vec<u8>,
    parsed_signature: Option<dcroxide_dcrec::secp256k1::ecdsa::Signature>,
    encoding_checked: bool,
    parsed: bool,
}

/// OP_CHECKMULTISIG (dcrd `opcodeCheckMultiSig`).
pub(crate) fn opcode_check_multi_sig(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let num_keys = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let num_pub_keys_signed = num_keys.int32();
    if num_pub_keys_signed < 0 {
        return Err(script_error(
            ErrorKind::InvalidPubKeyCount,
            format!("number of pubkeys {num_pub_keys_signed} is negative"),
        ));
    }
    let mut num_pub_keys = num_pub_keys_signed as usize;
    if num_pub_keys > MAX_PUB_KEYS_PER_MULTI_SIG {
        return Err(script_error(
            ErrorKind::InvalidPubKeyCount,
            format!("too many pubkeys: {num_pub_keys} > {MAX_PUB_KEYS_PER_MULTI_SIG}"),
        ));
    }
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "num_pub_keys <= MAX_PUB_KEYS_PER_MULTI_SIG = 20 (checked above) and num_ops \
                  <= MAX_OPS_PER_SCRIPT = 255 after this opcode's own count, so at most 275"
    )]
    {
        vm.num_ops += num_pub_keys as i32;
    }
    if vm.num_ops > MAX_OPS_PER_SCRIPT {
        return Err(script_error(
            ErrorKind::TooManyOperations,
            format!("exceeded max operation limit of {MAX_OPS_PER_SCRIPT}"),
        ));
    }

    let mut pub_keys: Vec<Vec<u8>> = Vec::with_capacity(num_pub_keys);
    for _ in 0..num_pub_keys {
        pub_keys.push(vm.dstack.pop_byte_array()?);
    }

    let num_sigs = vm.dstack.pop_int(MATH_OP_CODE_MAX_SCRIPT_NUM_LEN)?;
    let num_signatures_signed = num_sigs.int32();
    if num_signatures_signed < 0 {
        return Err(script_error(
            ErrorKind::InvalidSignatureCount,
            format!("number of signatures {num_signatures_signed} is negative"),
        ));
    }
    let mut num_signatures = num_signatures_signed as usize;
    if num_signatures > num_pub_keys {
        return Err(script_error(
            ErrorKind::InvalidSignatureCount,
            format!("more signatures than pubkeys: {num_signatures} > {num_pub_keys}"),
        ));
    }

    let mut signatures: Vec<ParsedSigInfo> = Vec::with_capacity(num_signatures);
    for _ in 0..num_signatures {
        let signature = vm.dstack.pop_byte_array()?;
        signatures.push(ParsedSigInfo {
            signature,
            parsed_signature: None,
            encoding_checked: false,
            parsed: false,
        });
    }

    // Get script starting from the most recent OP_CODESEPARATOR and remove
    // any of the signatures since there is no way for a signature to sign
    // itself.
    let mut script = Cow::Borrowed(vm.sub_script());
    for sig_info in &signatures {
        if let Cow::Owned(stripped) = remove_opcode_by_data(&script, &sig_info.signature) {
            script = Cow::Owned(stripped);
        }
    }

    // Cache signature hashes by hash-type byte across `(sig, pubkey)` pairs:
    // `script`, `vm.tx`, `vm.tx_idx`, and `vm.tx_hash` are invariant for the
    // duration of this opcode, and at most 6 distinct valid hash types exist.
    let mut cached_hashes: [(u8, [u8; 32]); 6] = [(0, [0u8; 32]); 6];
    let mut cached_hash_len: usize = 0;
    let mut calc_or_cached_hash =
        |hash_type: SigHashType, vm: &Engine| -> Result<[u8; 32], ScriptError> {
            for &(ht, h) in &cached_hashes[..cached_hash_len] {
                if ht == hash_type.0 {
                    return Ok(h);
                }
            }
            let h = calc_signature_hash_with_prefix(
                &script,
                hash_type,
                vm.tx,
                vm.tx_idx,
                vm.tx_hash.as_ref(),
            )?;
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "guarded by cached_hash_len < cached_hashes.len() = 6"
            )]
            if cached_hash_len < cached_hashes.len() {
                cached_hashes[cached_hash_len] = (hash_type.0, h);
                cached_hash_len += 1;
            }
            Ok(h)
        };

    let mut success = true;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "num_pub_keys <= MAX_PUB_KEYS_PER_MULTI_SIG = 20 (checked above)"
    )]
    {
        num_pub_keys += 1;
    }
    let mut pub_key_idx: isize = -1;
    let mut signature_idx = 0usize;
    while num_signatures > 0 {
        // When there are more signatures than public keys remaining, there
        // is no way to succeed since too many signatures are invalid, so
        // exit early.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "the loop runs while num_signatures >= 1 and the check below left \
                      num_signatures <= num_pub_keys (initially num_pub_keys was raised to one \
                      more than the key count), so num_pub_keys >= 1 here, and pub_key_idx, \
                      one step per pass, stays below the key count"
        )]
        {
            pub_key_idx += 1;
            num_pub_keys -= 1;
        }
        if num_signatures > num_pub_keys {
            success = false;
            break;
        }

        let pub_key = &pub_keys[pub_key_idx as usize];

        // The order of the signature and public key evaluation is important
        // here since it can be distinguished by an OP_CHECKMULTISIG NOT.
        let sig_info = &mut signatures[signature_idx];
        let raw_sig = &sig_info.signature;
        if raw_sig.is_empty() {
            // Skip to the next pubkey if signature is empty.
            continue;
        }

        // Split the signature into hash type and signature components.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "raw_sig is non-empty (checked above), so len() - 1 >= 0"
        )]
        let hash_type = SigHashType(raw_sig[raw_sig.len() - 1]);
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "raw_sig is non-empty (checked above), so len() - 1 >= 0"
        )]
        let signature = &raw_sig[..raw_sig.len() - 1];

        // Only check the signature encoding once per signature.
        if !sig_info.encoding_checked {
            check_hash_type_encoding(hash_type)?;
            check_signature_encoding(signature)?;
            sig_info.encoding_checked = true;
        }
        if sig_info.parsed && sig_info.parsed_signature.is_none() {
            // Skip to the next pubkey if the signature already failed to parse.
            continue;
        }

        // Fast path on signature cache hit: SigCache::add is crate-private
        // and only called after both `signature` and `pub_key` parsed and
        // verified, so a cache hit guarantees both parses would succeed.
        // Still run `check_pub_key_encoding` to preserve exact error behavior.
        let mut computed_hash: Option<[u8; 32]> = None;
        if let Some(sig_cache) = vm.sig_cache
            && let Ok(hash) = calc_or_cached_hash(hash_type, vm)
        {
            computed_hash = Some(hash);
            if sig_cache.exists(
                &hash,
                crate::SigCacheSuite::EcdsaSecp256k1,
                signature,
                pub_key,
            ) {
                check_pub_key_encoding(pub_key)?;
                #[allow(
                    clippy::arithmetic_side_effects,
                    reason = "num_signatures >= 1 inside the loop, and signature_idx + \
                              num_signatures stays equal to the signature count, so \
                              signature_idx + 1 <= it"
                )]
                {
                    signature_idx += 1;
                    num_signatures -= 1;
                }
                continue;
            }
        }

        // Only parse the signature once.
        let parsed_sig = if !sig_info.parsed {
            let parse_result = dcroxide_dcrec::secp256k1::ecdsa::parse_der_signature(signature);
            sig_info.parsed = true;
            match parse_result {
                Ok(sig) => {
                    sig_info.parsed_signature = Some(sig);
                    sig
                }
                Err(_) => continue,
            }
        } else {
            match sig_info.parsed_signature {
                Some(sig) => sig,
                None => continue,
            }
        };

        check_pub_key_encoding(pub_key)?;

        // Generate (or reuse cached) signature hash based on the signature
        // hash type, its prefix hash from the transaction hash when the
        // engine was given one (dcrd `opcode.go:2717-2722`).
        let hash = match computed_hash {
            Some(hash) => hash,
            None => calc_or_cached_hash(hash_type, vm)?,
        };

        let parsed_pub_key = match dcroxide_dcrec::secp256k1::PublicKey::parse(pub_key) {
            Ok(key) => key,
            Err(_) => continue,
        };
        let valid = parsed_sig.verify(&hash, &parsed_pub_key);
        if valid
            && vm.write_sig_cache
            && let Some(sig_cache) = vm.sig_cache
        {
            sig_cache.add(
                &hash,
                crate::SigCacheSuite::EcdsaSecp256k1,
                signature,
                pub_key,
            );
        }
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "num_signatures >= 1 inside the loop, and signature_idx + num_signatures \
                      stays equal to the signature count, so signature_idx + 1 <= it"
        )]
        if valid {
            // PubKey verified, move on to the next signature.
            signature_idx += 1;
            num_signatures -= 1;
        }
    }

    vm.dstack.push_bool(success);
    Ok(())
}

/// OP_CHECKMULTISIGVERIFY (dcrd `opcodeCheckMultiSigVerify`).
pub(crate) fn opcode_check_multi_sig_verify(
    op: &OpcodeInfo,
    data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    opcode_check_multi_sig(op, data, vm)?;
    abstract_verify(op, vm, ErrorKind::CheckMultiSigVerify)
}

/// OP_CHECKSIGALT (dcrd `opcodeCheckSigAlt`): signature-type-dispatched
/// verification for Ed25519 and EC-Schnorr-DCRv0; unknown non-zero types
/// push true for soft-fork extensibility, type 0 pushes false.
pub(crate) fn opcode_check_sig_alt(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    let sig_type = vm.dstack.pop_int(ALT_SIG_SUITES_MAX_SCRIPT_NUM_LEN)?;

    match sig_type.0 {
        0 => {
            // Zero case; pre-softfork clients will return 0 in this case
            // as well.
            vm.dstack.push_bool(false);
            return Ok(());
        }
        ST_ED25519 | ST_SCHNORR_SECP256K1 => {}
        _ => {
            // Caveat: All unknown signature types return true, allowing for
            // future softforks with other new signature types.
            vm.dstack.push_bool(true);
            return Ok(());
        }
    }

    let pk_bytes = vm.dstack.pop_byte_array()?;

    // Check the public key lengths: 32 bytes for Ed25519, 33-byte
    // compressed keys for secp256k1 Schnorr.
    match sig_type.0 {
        ST_ED25519 => {
            if pk_bytes.len() != 32 {
                vm.dstack.push_bool(false);
                return Ok(());
            }
        }
        ST_SCHNORR_SECP256K1 => {
            if pk_bytes.len() != 33 {
                vm.dstack.push_bool(false);
                return Ok(());
            }
        }
        _ => unreachable!("sig type restricted above"),
    }

    let full_sig_bytes = vm.dstack.pop_byte_array()?;

    // Signatures are 65 bytes in length (64 bytes for [r,s] plus 1 byte
    // appended for the hash type).
    if full_sig_bytes.len() != 65 {
        vm.dstack.push_bool(false);
        return Ok(());
    }

    // Trim off hashtype from the signature string; the hash type check
    // results in an immediate script error, unlike the parse failures
    // below which push false.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "full_sig_bytes.len() == 65 (checked above), so len() - 1 = 64"
    )]
    let hash_type = SigHashType(full_sig_bytes[full_sig_bytes.len() - 1]);
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "full_sig_bytes.len() == 65 (checked above), so len() - 1 = 64"
    )]
    let sig_bytes = &full_sig_bytes[..full_sig_bytes.len() - 1];
    check_hash_type_encoding(hash_type)?;

    // Get the subscript and remove the signature since there is no way for
    // a signature to sign itself.
    let sub_script = remove_opcode_by_data(vm.sub_script(), &full_sig_bytes);

    // Generate the signature hash based on the signature hash type, its
    // prefix hash from the transaction hash when the engine was given
    // one (dcrd `opcode.go:2865-2873`).
    let hash = match calc_signature_hash_with_prefix(
        &sub_script,
        hash_type,
        vm.tx,
        vm.tx_idx,
        vm.tx_hash.as_ref(),
    ) {
        Ok(hash) => hash,
        Err(_) => {
            vm.dstack.push_bool(false);
            return Ok(());
        }
    };

    // As in OP_CHECKSIG, the key and signature are parsed only on a
    // signature cache miss: a hit implies both parses succeed, and a parse
    // failure pushes false either way.
    match sig_type.0 {
        ST_ED25519 => {
            let ok = vm.verify_sig_with_cache(
                crate::SigCacheSuite::Ed25519,
                &hash,
                sig_bytes,
                &pk_bytes,
                || {
                    let Ok(pub_key) = dcroxide_dcrec::edwards::parse_pub_key(&pk_bytes) else {
                        return false;
                    };
                    let Ok(sig) = dcroxide_dcrec::edwards::parse_signature(sig_bytes) else {
                        return false;
                    };
                    sig.verify(&hash, &pub_key)
                },
            );
            vm.dstack.push_bool(ok);
            Ok(())
        }
        ST_SCHNORR_SECP256K1 => {
            let ok = vm.verify_sig_with_cache(
                crate::SigCacheSuite::SchnorrSecp256k1,
                &hash,
                sig_bytes,
                &pk_bytes,
                || {
                    let Ok(pub_key) = dcroxide_dcrec::secp256k1::schnorr::parse_pub_key(&pk_bytes)
                    else {
                        return false;
                    };
                    let Ok(sig) = dcroxide_dcrec::secp256k1::schnorr::parse_signature(sig_bytes)
                    else {
                        return false;
                    };
                    sig.verify(&hash, &pub_key)
                },
            );
            vm.dstack.push_bool(ok);
            Ok(())
        }
        _ => unreachable!("sig type restricted above"),
    }
}

/// OP_CHECKSIGALTVERIFY (dcrd `opcodeCheckSigAltVerify`).
pub(crate) fn opcode_check_sig_alt_verify(
    op: &OpcodeInfo,
    data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    opcode_check_sig_alt(op, data, vm)?;
    abstract_verify(op, vm, ErrorKind::CheckSigAltVerify)
}

/// OP_TADD (dcrd `opcodeTAdd`): a treasury tag opcode; OP_UNKNOWN193
/// without the treasury flag.
pub(crate) fn opcode_tadd(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    if !vm.has_flag(ScriptFlags::VERIFY_TREASURY)
        && vm.has_flag(ScriptFlags::DISCOURAGE_UPGRADABLE_NOPS)
    {
        return Err(script_error(
            ErrorKind::DiscourageUpgradableNOPs,
            "OP_UNKNOWN193 reserved for upgrades",
        ));
    }
    Ok(())
}

/// OP_TSPEND (dcrd `opcodeTSpend`): OP_UNKNOWN194 without the treasury
/// flag.
pub(crate) fn opcode_tspend(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    if !vm.has_flag(ScriptFlags::VERIFY_TREASURY)
        && vm.has_flag(ScriptFlags::DISCOURAGE_UPGRADABLE_NOPS)
    {
        return Err(script_error(
            ErrorKind::DiscourageUpgradableNOPs,
            "OP_UNKNOWN194 reserved for upgrades",
        ));
    }
    Ok(())
}

/// OP_TGEN (dcrd `opcodeTGen`): OP_UNKNOWN195 without the treasury flag.
pub(crate) fn opcode_tgen(
    _op: &OpcodeInfo,
    _data: &[u8],
    vm: &mut Engine,
) -> Result<(), ScriptError> {
    if !vm.has_flag(ScriptFlags::VERIFY_TREASURY)
        && vm.has_flag(ScriptFlags::DISCOURAGE_UPGRADABLE_NOPS)
    {
        return Err(script_error(
            ErrorKind::DiscourageUpgradableNOPs,
            "OP_UNKNOWN195 reserved for upgrades",
        ));
    }
    Ok(())
}

/// Look up an opcode value by its human-readable name (dcrd
/// `OpcodeByName`), including the `OP_FALSE`/`OP_TRUE`/`OP_NOP2`/`OP_NOP3`
/// aliases.
pub fn opcode_by_name(name: &str) -> Option<u8> {
    match name {
        "OP_FALSE" => return Some(OP_FALSE),
        "OP_TRUE" => return Some(OP_TRUE),
        "OP_NOP2" => return Some(OP_NOP2),
        "OP_NOP3" => return Some(OP_NOP3),
        _ => {}
    }
    OPCODE_ARRAY
        .iter()
        .find(|info| info.name == name)
        .map(|info| info.value)
}

#[cfg(test)]
mod tests {
    use sha1::Digest as _;

    use crate::engine::{Engine, ScriptFlags};
    use crate::error::ErrorKind;
    use crate::opcode_table::{OP_1, OP_2, OP_3, OP_CHECKMULTISIG, OP_CHECKSIG, OP_CHECKSIGALT};
    use crate::sighash::{SigHashType, calc_signature_hash};
    use crate::sign::{SignatureType, raw_tx_in_signature};
    use crate::{ScriptBuilder, SigCache, SigCacheSuite};
    use dcroxide_chainhash::Hash;
    use dcroxide_wire::{MsgTx, OutPoint, TxIn, TxOut, TxSerializeType};

    /// A secp256k1 x coordinate with no point on the curve.
    const OFF_CURVE_X: [u8; 32] = [
        0xce, 0x0b, 0x14, 0xfb, 0x84, 0x2b, 0x1b, 0xa5, 0x49, 0xfd, 0xd6, 0x75, 0xc9, 0x80, 0x75,
        0xf1, 0x2e, 0x9c, 0x51, 0x0f, 0x8e, 0xf5, 0x2b, 0xd0, 0x21, 0xa9, 0xa1, 0xf4, 0x80, 0x9d,
        0x3b, 0x4c,
    ];

    fn spend(sig_script: Vec<u8>) -> MsgTx {
        MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: vec![TxIn {
                previous_out_point: OutPoint {
                    hash: dcroxide_chainhash::Hash([7u8; 32]),
                    index: 0,
                    tree: 0,
                },
                sequence: !0u32,
                value_in: 0,
                block_height: 0,
                block_index: !0u32,
                signature_script: sig_script,
            }],
            tx_out: vec![TxOut {
                value: 0,
                version: 0,
                pk_script: Vec::new(),
            }],
            lock_time: 0,
            expiry: 0,
        }
    }

    fn run(pk_script: &[u8], tx: &MsgTx, cache: Option<&SigCache>) -> Result<(), ErrorKind> {
        let mut vm =
            Engine::new(pk_script, tx, 0, ScriptFlags::default(), 0).map_err(|e| e.kind)?;
        if let Some(cache) = cache {
            vm.set_sig_cache(cache);
        }
        vm.execute().map_err(|e| e.kind)
    }

    /// OP_CHECKSIG and OP_CHECKSIGALT consult the signature cache before
    /// parsing the key and signature, so a hit skips the parse (the point
    /// decompression) entirely.  An entry only ever exists for bytes that
    /// parsed and verified, so the verdict is unchanged; seeding one for a
    /// key that cannot parse is the only way to observe the order, and
    /// without the entry the same spend fails because the parse pushes
    /// false.
    #[test]
    fn signature_checks_consult_the_cache_before_parsing() {
        // A strictly encoded compressed key whose x is off the curve.
        let mut secp_key = vec![0x02];
        secp_key.extend_from_slice(&OFF_CURVE_X);
        assert!(dcroxide_dcrec::secp256k1::PublicKey::parse(&secp_key).is_err());
        // An Ed25519 key that does not decompress.
        let ed_key = (0u8..=255)
            .map(|b| [b; 32])
            .find(|k| dcroxide_dcrec::edwards::parse_pub_key(k).is_err())
            .expect("some y is off the curve")
            .to_vec();

        // A strictly encoded DER signature, and a 64-byte one for the alt
        // suites, each with SigHashAll appended.
        let mut der_sig = vec![0x30, 0x44, 0x02, 0x20];
        der_sig.extend_from_slice(&[0x01; 32]);
        der_sig.extend_from_slice(&[0x02, 0x20]);
        der_sig.extend_from_slice(&[0x01; 32]);
        let alt_sig = vec![0x01; 64];

        let cases = [
            (
                SigCacheSuite::EcdsaSecp256k1,
                &secp_key,
                &der_sig,
                ScriptBuilder::new().add_data(&secp_key).add_op(OP_CHECKSIG),
            ),
            (
                SigCacheSuite::Ed25519,
                &ed_key,
                &alt_sig,
                ScriptBuilder::new()
                    .add_data(&ed_key)
                    .add_op(OP_1)
                    .add_op(OP_CHECKSIGALT),
            ),
            (
                SigCacheSuite::SchnorrSecp256k1,
                &secp_key,
                &alt_sig,
                ScriptBuilder::new()
                    .add_data(&secp_key)
                    .add_op(OP_2)
                    .add_op(OP_CHECKSIGALT),
            ),
        ];
        for (suite, key, sig, builder) in cases {
            let pk_script = builder.script().expect("builds");
            let mut full_sig = sig.clone();
            full_sig.push(0x01);
            let sig_script = ScriptBuilder::new()
                .add_data(&full_sig)
                .script()
                .expect("builds");
            let tx = spend(sig_script);

            let cache = SigCache::new(10);
            assert_eq!(
                run(&pk_script, &tx, Some(&cache)),
                Err(ErrorKind::EvalFalse),
                "{suite:?}: an unparseable key fails cold"
            );
            assert_eq!(
                run(&pk_script, &tx, None),
                Err(ErrorKind::EvalFalse),
                "{suite:?}"
            );

            let hash = calc_signature_hash(&pk_script, SigHashType(0x01), &tx, 0).expect("hash");
            cache.add(&hash, suite, sig, key);
            assert_eq!(
                run(&pk_script, &tx, Some(&cache)),
                Ok(()),
                "{suite:?}: a cache hit answers before the parse"
            );
        }
    }

    /// A transaction with three inputs and three outputs, so that every
    /// hash type commits to something different at input 1, with empty
    /// signature scripts.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "test arithmetic over small fixed values"
    )]
    fn three_in_three_out() -> MsgTx {
        MsgTx {
            ser_type: TxSerializeType::Full,
            version: 1,
            tx_in: (0u8..3)
                .map(|i| TxIn {
                    previous_out_point: OutPoint {
                        hash: Hash([0x30 + i; 32]),
                        index: u32::from(i),
                        tree: (i % 2) as i8,
                    },
                    sequence: 0xffff_fff0 + u32::from(i),
                    value_in: 0,
                    block_height: 0,
                    block_index: !0u32,
                    signature_script: Vec::new(),
                })
                .collect(),
            tx_out: (0u8..3)
                .map(|i| TxOut {
                    value: 1000 + i64::from(i),
                    version: 0,
                    pk_script: vec![OP_1, i],
                })
                .collect(),
            lock_time: 7,
            expiry: 9,
        }
    }

    /// A secp256k1 private key and its compressed public key.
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

    /// How a run of input 1 learns the transaction's hash.
    enum TxHash {
        /// It does not: every signature hash computes its prefix hash.
        NotGiven,
        /// Through [`Engine::set_tx_hash`].
        Given(Hash),
        /// Written to the engine's field, past the setter's debug
        /// assertion: only a test in this crate can hand the engine a
        /// hash that is not its transaction's in a debug build.
        Planted(Hash),
    }

    fn run_input_1(pk_script: &[u8], tx: &MsgTx, tx_hash: TxHash) -> Result<(), ErrorKind> {
        let mut vm =
            Engine::new(pk_script, tx, 1, ScriptFlags::default(), 0).map_err(|e| e.kind)?;
        match tx_hash {
            TxHash::NotGiven => {}
            TxHash::Given(hash) => {
                vm.set_tx_hash(&hash);
                assert_eq!(
                    vm.tx_hash,
                    Some(hash),
                    "the engine keeps the hash it is given"
                );
            }
            TxHash::Planted(hash) => vm.tx_hash = Some(hash),
        }
        vm.execute().map_err(|e| e.kind)
    }

    /// Each of the three signature opcodes hands the engine's
    /// transaction hash to the signature hash (dcrd `opcode.go:2484-2489`,
    /// `2717-2722` and `2865-2873`), across the three signature suites.
    /// A spend signed over the signature hash computed without it
    /// verifies with the transaction's hash given.  With another hash
    /// planted in the engine a `SigHashAll` signature no longer
    /// verifies, which is what shows the opcode read it, and a
    /// signature of any other hash type still does, because those never
    /// read it.
    #[test]
    fn each_signature_opcode_takes_the_prefix_hash_from_the_engine() {
        let keys = [secp_key(0x41), secp_key(0x42), secp_key(0x43)];
        let ed_seed = [0x09u8; 32];
        let ed_pub = dcroxide_dcrec::edwards::SecretKey::from_seed(ed_seed)
            .public_key()
            .serialize();
        let ed_key = [ed_seed.as_slice(), ed_pub.as_slice()].concat();

        let script = |builder: ScriptBuilder| builder.script().expect("builds");
        // The key and the suite of one pushed signature.
        type Signer<'a> = (&'a [u8], SignatureType);
        // The opcode, the public key script, and the signers in order.
        let cases: [(&str, Vec<u8>, Vec<Signer<'_>>); 4] = [
            (
                "OP_CHECKSIG",
                script(
                    ScriptBuilder::new()
                        .add_data(&keys[0].1)
                        .add_op(OP_CHECKSIG),
                ),
                vec![(&keys[0].0, SignatureType::EcdsaSecp256k1)],
            ),
            (
                "OP_CHECKMULTISIG",
                script(
                    ScriptBuilder::new()
                        .add_op(OP_2)
                        .add_data(&keys[0].1)
                        .add_data(&keys[1].1)
                        .add_data(&keys[2].1)
                        .add_op(OP_3)
                        .add_op(OP_CHECKMULTISIG),
                ),
                vec![
                    (&keys[0].0, SignatureType::EcdsaSecp256k1),
                    (&keys[2].0, SignatureType::EcdsaSecp256k1),
                ],
            ),
            (
                "OP_CHECKSIGALT (Ed25519)",
                script(
                    ScriptBuilder::new()
                        .add_data(&ed_pub)
                        .add_op(OP_1)
                        .add_op(OP_CHECKSIGALT),
                ),
                vec![(&ed_key, SignatureType::Ed25519)],
            ),
            (
                "OP_CHECKSIGALT (Schnorr)",
                script(
                    ScriptBuilder::new()
                        .add_data(&keys[1].1)
                        .add_op(OP_2)
                        .add_op(OP_CHECKSIGALT),
                ),
                vec![(&keys[1].0, SignatureType::SchnorrSecp256k1)],
            ),
        ];

        let wrong = Hash([0x5a; 32]);
        for (name, pk_script, signers) in &cases {
            for hash_type in [0x01u8, 0x02, 0x03, 0x81, 0x82, 0x83] {
                let mut tx = three_in_three_out();
                let mut sig_script = ScriptBuilder::new();
                for (key, sig_type) in signers {
                    let sig = raw_tx_in_signature(
                        &tx,
                        1,
                        pk_script,
                        SigHashType(hash_type),
                        key,
                        *sig_type,
                    )
                    .expect("signs");
                    sig_script = sig_script.add_data(&sig);
                }
                tx.tx_in[1].signature_script = script(sig_script);
                let tx_hash = tx.tx_hash();
                assert_ne!(tx_hash, wrong);

                let at = format!("{name}, hash type {hash_type:#04x}");
                assert_eq!(
                    run_input_1(pk_script, &tx, TxHash::NotGiven),
                    Ok(()),
                    "{at}"
                );
                assert_eq!(
                    run_input_1(pk_script, &tx, TxHash::Given(tx_hash)),
                    Ok(()),
                    "{at}: with the transaction hash"
                );
                let planted = run_input_1(pk_script, &tx, TxHash::Planted(wrong));
                if hash_type == 0x01 {
                    assert_eq!(planted, Err(ErrorKind::EvalFalse), "{at}: another hash");
                } else {
                    assert_eq!(planted, Ok(()), "{at}: another hash is never read");
                }
            }
        }
    }

    /// What the hash's pairing with its transaction protects.  An engine
    /// that holds another transaction's hash checks a `SigHashAll`
    /// signature as though its own transaction had that prefix, so a
    /// signature made for the other transaction, at the same input index
    /// and script and with as many inputs, verifies.  Without the hash,
    /// or with its own, the engine rejects it.  Only a test in this
    /// crate can plant such a hash in a debug build; a release build
    /// keeps whatever [`Engine::set_tx_hash`] is given.
    #[test]
    fn a_planted_hash_of_another_transaction_accepts_its_signature() {
        let (priv_key, pub_key) = secp_key(0x45);
        let pk_script = ScriptBuilder::new()
            .add_data(&pub_key)
            .add_op(OP_CHECKSIG)
            .script()
            .expect("builds");
        let mut signed = three_in_three_out();
        let sig = raw_tx_in_signature(
            &signed,
            1,
            &pk_script,
            SigHashType(0x01),
            &priv_key,
            SignatureType::EcdsaSecp256k1,
        )
        .expect("signs");
        signed.tx_in[1].signature_script = ScriptBuilder::new()
            .add_data(&sig)
            .script()
            .expect("builds");

        // The same inputs and the same signature, paying something else.
        let mut other = signed.clone();
        other.tx_out[0].value = 1;
        assert_ne!(other.tx_hash(), signed.tx_hash());

        assert_eq!(
            run_input_1(&pk_script, &other, TxHash::NotGiven),
            Err(ErrorKind::EvalFalse)
        );
        assert_eq!(
            run_input_1(&pk_script, &other, TxHash::Given(other.tx_hash())),
            Err(ErrorKind::EvalFalse)
        );
        assert_eq!(
            run_input_1(&pk_script, &other, TxHash::Planted(signed.tx_hash())),
            Ok(())
        );
    }

    /// The engine refuses a hash that is not its transaction's where
    /// debug assertions are on, before it executes anything.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "handed to the script engine is not its transaction's")]
    fn set_tx_hash_refuses_another_hash_under_debug_assertions() {
        let tx = three_in_three_out();
        let mut vm = Engine::new(&[OP_1], &tx, 1, ScriptFlags::default(), 0).expect("engine");
        vm.set_tx_hash(&Hash([0x5a; 32]));
    }

    /// A signature cached by a run without the transaction hash answers
    /// a run with it, and the reverse: both runs look the cache up under
    /// one signature hash.
    #[test]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "the signature ends with its hash type byte, so len() - 1 >= 0"
    )]
    fn runs_with_and_without_the_transaction_hash_share_cache_entries() {
        let (priv_key, pub_key) = secp_key(0x44);
        let pk_script = ScriptBuilder::new()
            .add_data(&pub_key)
            .add_op(OP_CHECKSIG)
            .script()
            .expect("builds");
        let mut tx = three_in_three_out();
        let sig = raw_tx_in_signature(
            &tx,
            1,
            &pk_script,
            SigHashType(0x01),
            &priv_key,
            SignatureType::EcdsaSecp256k1,
        )
        .expect("signs");
        tx.tx_in[1].signature_script = ScriptBuilder::new()
            .add_data(&sig)
            .script()
            .expect("builds");
        let tx_hash = tx.tx_hash();
        let sig_hash = calc_signature_hash(&pk_script, SigHashType(0x01), &tx, 1).expect("hash");
        let body = &sig[..sig.len() - 1];

        for given_first in [false, true] {
            let cache = SigCache::new(10);
            for given in [given_first, !given_first] {
                let mut vm =
                    Engine::new(&pk_script, &tx, 1, ScriptFlags::default(), 0).expect("engine");
                vm.set_sig_cache(&cache);
                if given {
                    vm.set_tx_hash(&tx_hash);
                }
                assert_eq!(vm.execute(), Ok(()));
                assert!(cache.exists(&sig_hash, SigCacheSuite::EcdsaSecp256k1, body, &pub_key));
            }
        }
    }

    /// OP_SHA1 and OP_SHA256 hash through `sha1` and `sha2`, and from 0.11
    /// both pick a hardware backend at runtime on aarch64 as well as x86
    /// (`sha1-0.11.0/src/compress.rs`, `sha2-0.11.1/src/sha256.rs`), where
    /// 0.10 ran portable code on aarch64. A backend that disagreed with FIPS
    /// 180 would split consensus on the machines that select it and nowhere
    /// else, and script vectors hash inputs of a block or two. These are FIPS
    /// 180's own examples -- one block, two blocks, and a million bytes --
    /// on whichever backend the test host selects.
    #[test]
    fn sha1_and_sha256_still_answer_the_known_vectors() {
        let million = vec![b'a'; 1_000_000];
        let cases: [(&[u8], &str, &str); 3] = [
            (
                b"abc",
                "a9993e364706816aba3e25717850c26c9cd0d89d",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                &million,
                "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ];
        for (input, sha1_want, sha256_want) in cases {
            assert_eq!(
                dcroxide_testutil::hex(&sha1::Sha1::digest(input)),
                sha1_want,
                "SHA-1 of a {}-byte input",
                input.len()
            );
            assert_eq!(
                dcroxide_testutil::hex(&sha2::Sha256::digest(input)),
                sha256_want,
                "SHA-256 of a {}-byte input",
                input.len()
            );
        }
    }
}
