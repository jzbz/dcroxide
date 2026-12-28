// SPDX-License-Identifier: ISC
//! The script engine (dcrd `engine.go`): execution flags, per-step
//! semantics including P2SH handling, conditional-execution tracking, and
//! dcrd's exact validation order and error identities.
//!
//! dcrd's optional `SigCache` is ported (see `sigcache`); an engine
//! given one records and consults verified signature results rather
//! than re-verifying.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use dcroxide_chainhash::Hash;
use dcroxide_wire::MsgTx;

use crate::consensus::{check_pub_key_encoding, check_signature_encoding};
use crate::error::{ErrorKind, ScriptError, script_error};
use crate::opcode_table::*;
use crate::opcodes::{OpcodeInfo, disasm_opcode};
use crate::script::{
    check_script_parses, contains_stake_op_codes, is_any_kind_of_script_hash,
    is_script_hash_script, is_stake_opcode, is_standard_p2pkh_v0, is_standard_schnorr_p2pkh_v0,
    is_standard_stake_tagged_v0,
};
use crate::sighash::{
    SIG_HASH_ALL, calc_signature_hash_all_with_prefix, calc_signature_hash_with_prefix,
};
use crate::stack::Stack;
use crate::tokenizer::{ScriptTokenizer, parse_opcode};
use crate::{MAX_OPS_PER_SCRIPT, MAX_SCRIPT_ELEMENT_SIZE, MAX_SCRIPT_SIZE, MAX_STACK_SIZE};

/// A bitmask defining additional operations or tests done when executing a
/// script pair (dcrd `ScriptFlags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScriptFlags(pub u32);

impl ScriptFlags {
    /// Verify that currently unused opcodes in the NOP and UNKNOWN families
    /// are reserved for future upgrades; standardness only, never
    /// consensus (dcrd `ScriptDiscourageUpgradableNops`).
    pub const DISCOURAGE_UPGRADABLE_NOPS: ScriptFlags = ScriptFlags(1 << 0);
    /// Verify spendability based on the locktime, BIP0065 (dcrd
    /// `ScriptVerifyCheckLockTimeVerify`).
    pub const VERIFY_CHECK_LOCK_TIME_VERIFY: ScriptFlags = ScriptFlags(1 << 1);
    /// Allow execution pathways to be restricted based on output age,
    /// BIP0112 (dcrd `ScriptVerifyCheckSequenceVerify`).
    pub const VERIFY_CHECK_SEQUENCE_VERIFY: ScriptFlags = ScriptFlags(1 << 2);
    /// Require exactly one true stack element after evaluation, rule 6 of
    /// BIP0062 (dcrd `ScriptVerifyCleanStack`).
    pub const VERIFY_CLEAN_STACK: ScriptFlags = ScriptFlags(1 << 3);
    /// Require signature scripts to contain only pushed data, rule 2 of
    /// BIP0062 (dcrd `ScriptVerifySigPushOnly`).
    pub const VERIFY_SIG_PUSH_ONLY: ScriptFlags = ScriptFlags(1 << 4);
    /// Treat opcode 192 as OP_SHA256 (dcrd `ScriptVerifySHA256`).
    pub const VERIFY_SHA256: ScriptFlags = ScriptFlags(1 << 5);
    /// Treat opcodes 193-195 as OP_TADD/OP_TSPEND/OP_TGEN (dcrd
    /// `ScriptVerifyTreasury`).
    pub const VERIFY_TREASURY: ScriptFlags = ScriptFlags(1 << 6);

    /// The union of two flag sets.
    pub const fn union(self, other: ScriptFlags) -> ScriptFlags {
        ScriptFlags(self.0 | other.0)
    }
}

impl core::ops::BitOr for ScriptFlags {
    type Output = ScriptFlags;
    fn bitor(self, rhs: ScriptFlags) -> ScriptFlags {
        self.union(rhs)
    }
}

/// The nesting depth indicating no conditional opcode has disabled the
/// current execution state (dcrd `noCondDisableDepth`).
pub(crate) const NO_COND_DISABLE_DEPTH: i32 = -1;

/// One of the scripts an engine executes.  dcrd's engine holds Go slices
/// that alias the caller's signature and public key scripts; the port
/// borrows them for the engine's lifetime the same way rather than
/// copying both for every input.  Only the P2SH redeem script, popped off
/// the saved first stack, is owned, and it sits behind an `Arc` so `step`
/// can hold the executing script while an opcode borrows the engine
/// mutably.
#[derive(Clone)]
pub(crate) enum ExecScript<'a> {
    /// The signature or public key script, borrowed from the caller.
    Borrowed(&'a [u8]),
    /// The P2SH redeem script.
    Redeem(Arc<[u8]>),
}

impl core::ops::Deref for ExecScript<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            ExecScript::Borrowed(script) => script,
            ExecScript::Redeem(script) => script,
        }
    }
}

/// The virtual machine that executes scripts (dcrd `Engine`).
pub struct Engine<'a> {
    // Set at creation and unchanged afterwards.
    pub(crate) flags: ScriptFlags,
    /// The transaction under validation, borrowed for the engine's
    /// lifetime (dcrd copies the Go struct, whose slices share their
    /// backing arrays; an owned clone here deep-copied every script
    /// of the transaction once per input).
    pub(crate) tx: &'a MsgTx,
    pub(crate) tx_idx: usize,
    pub(crate) version: u16,
    pub(crate) is_p2sh: bool,
    /// The shared signature verification cache, when the caller
    /// attached one (dcrd `Engine.sigCache`); `None` verifies every
    /// signature directly, byte-identical to the pre-cache engine.
    pub(crate) sig_cache: Option<&'a crate::SigCache>,
    /// Whether fresh successful verifications are inserted into `sig_cache`
    /// (defaults to `true`; can be cleared deep in IBD when verified signatures
    /// will not be re-checked).
    pub(crate) write_sig_cache: bool,
    /// The hash of `tx`, when the caller supplied it
    /// ([`Engine::set_tx_hash`]); `None` has every signature hash
    /// serialize and hash the transaction's prefix itself.
    pub(crate) tx_hash: Option<Hash>,

    // Current execution state.
    pub(crate) scripts: [ExecScript<'a>; 3],
    pub(crate) num_scripts: usize,
    pub(crate) script_idx: usize,
    pub(crate) opcode_idx: usize,
    pub(crate) last_code_sep: usize,
    pub(crate) tokenizer_offset: usize,
    pub(crate) saved_first_stack: Vec<Vec<u8>>,
    pub(crate) dstack: Stack,
    pub(crate) astack: Stack,
    pub(crate) num_ops: i32,

    // Conditional execution state: the current nesting depth and the depth
    // at which branch execution was disabled (or NO_COND_DISABLE_DEPTH).
    pub(crate) cond_nest_depth: i32,
    pub(crate) cond_disable_depth: i32,
}

impl<'a> Engine<'a> {
    /// Whether the engine has the passed flag set (dcrd `hasFlag`).
    pub(crate) fn has_flag(&self, flag: ScriptFlags) -> bool {
        self.flags.0 & flag.0 == flag.0
    }

    /// Whether the current conditional branch is actively executing (dcrd
    /// `isBranchExecuting`).
    pub(crate) fn is_branch_executing(&self) -> bool {
        self.cond_disable_depth == NO_COND_DISABLE_DEPTH
    }

    /// The script since the last OP_CODESEPARATOR (dcrd `subScript`).
    /// OP_CODESEPARATOR is disabled in Decred, so this is always the whole
    /// current script, but the field is kept for structural fidelity.
    pub(crate) fn sub_script(&self) -> &[u8] {
        &self.scripts[self.script_idx][self.last_code_sep..]
    }

    /// Attach a shared signature verification cache consulted before —
    /// and populated after — successful signature verifications (the
    /// `sigCache` parameter of dcrd's `NewEngine`).  Cache hits and
    /// fresh verifications are indistinguishable in every observable
    /// result.
    pub fn set_sig_cache(&mut self, sig_cache: &'a crate::SigCache) {
        self.sig_cache = Some(sig_cache);
    }

    /// Control whether fresh successful signature verifications are written
    /// back into the attached [`crate::SigCache`].  Reads from the cache remain
    /// enabled; disabling writes avoids cache lock contention and eviction
    /// churn during deep IBD when historical signatures are verified once.
    pub fn set_write_sig_cache(&mut self, write: bool) {
        self.write_sig_cache = write;
    }

    /// Give the engine the hash of the transaction it executes
    /// ([`MsgTx::tx_hash`]), which the caller has already computed.  A
    /// signature of hash type `SigHashAll` without `SigHashAnyOneCanPay`
    /// then takes the prefix hash of its signature hash from it, rather
    /// than serializing and hashing the whole prefix once more for every
    /// signature (dcrd reads `vm.tx.CachedTxHash()` at the same three
    /// opcodes behind `optimizeSigVerification`, `opcode.go:2484-2487`,
    /// `2717-2720` and `2865-2871`, a constant it ships as `false`).
    /// Every result is the one the engine gives without it.
    ///
    /// The hash must be that of the transaction the engine was created
    /// with: given another, the engine checks signatures against a
    /// digest that is not the transaction's signature hash.  Debug
    /// builds check the hash here; release builds trust the caller.
    pub fn set_tx_hash(&mut self, tx_hash: &Hash) {
        debug_assert_eq!(
            *tx_hash,
            self.tx.tx_hash(),
            "the transaction hash handed to the script engine is not its transaction's"
        );
        self.tx_hash = Some(*tx_hash);
    }

    /// Verify a signature through the optional signature cache,
    /// mirroring the cache consultation in dcrd's `opcodeCheckSig`
    /// and `opcodeCheckMultiSig`: a cached successful verification of
    /// the same (hash, signature, key) triple short-circuits the
    /// curve math, a fresh successful verification is added to the
    /// cache, and failures are never cached.  Without a cache the
    /// verification closure runs directly.
    pub(crate) fn verify_sig_with_cache(
        &self,
        suite: crate::SigCacheSuite,
        sig_hash: &[u8; 32],
        sig_bytes: &[u8],
        pk_bytes: &[u8],
        verify: impl FnOnce() -> bool,
    ) -> bool {
        let Some(sig_cache) = self.sig_cache else {
            return verify();
        };
        if sig_cache.exists(sig_hash, suite, sig_bytes, pk_bytes) {
            return true;
        }
        let valid = verify();
        if valid && self.write_sig_cache {
            sig_cache.add(sig_hash, suite, sig_bytes, pk_bytes);
        }
        valid
    }

    /// Execute an opcode taking into account disabled/illegal opcodes,
    /// operation and element limits, conditionals, and minimal data pushes
    /// (dcrd `executeOpcode`).
    fn execute_opcode(&mut self, op: &OpcodeInfo, data: &[u8]) -> Result<(), ScriptError> {
        // Disabled opcodes are fail on program counter.
        if is_opcode_disabled(op.value) {
            return Err(script_error(
                ErrorKind::DisabledOpcode,
                format!("attempt to execute disabled opcode {}", op.name),
            ));
        }

        // Always-illegal opcodes are fail on program counter.
        if is_opcode_always_illegal(op.value) {
            return Err(script_error(
                ErrorKind::ReservedOpcode,
                format!("attempt to execute reserved opcode {}", op.name),
            ));
        }

        // Note that this includes OP_RESERVED which counts as a push
        // operation.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "num_ops counts the non-push opcodes of the current script, is reset when \
                      each script ends, and the first one past MAX_OPS_PER_SCRIPT = 255 fails \
                      execution, so it stays far below i32::MAX"
        )]
        if op.value > OP_16 {
            self.num_ops += 1;
            if self.num_ops > MAX_OPS_PER_SCRIPT {
                return Err(script_error(
                    ErrorKind::TooManyOperations,
                    format!("exceeded max operation limit of {MAX_OPS_PER_SCRIPT}"),
                ));
            }
        } else if data.len() > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(script_error(
                ErrorKind::ElementTooBig,
                format!(
                    "element size {} exceeds max allowed size {MAX_SCRIPT_ELEMENT_SIZE}",
                    data.len()
                ),
            ));
        }

        // Nothing left to do when this is not a conditional opcode and it
        // is not in an executing branch.
        if !self.is_branch_executing() && !is_opcode_conditional(op.value) {
            return Ok(());
        }

        // Ensure all executed data push opcodes use the minimal encoding.
        if self.is_branch_executing() && op.value <= OP_PUSHDATA4 {
            check_minimal_data_push(op, data)?;
        }

        (op.func)(op, data, self)
    }

    /// Returns an error if the current script position is not valid for
    /// execution (dcrd `checkValidPC`).
    fn check_valid_pc(&self) -> Result<(), ScriptError> {
        if self.script_idx >= self.num_scripts {
            return Err(script_error(
                ErrorKind::InvalidProgramCounter,
                format!(
                    "program counter beyond input scripts (script idx {}, total scripts {})",
                    self.script_idx, self.num_scripts
                ),
            ));
        }
        Ok(())
    }

    /// The disassembly of the opcode that will execute next (dcrd
    /// `DisasmPC`).
    pub fn disasm_pc(&self) -> Result<String, ScriptError> {
        self.check_valid_pc()?;

        // dcrd peeks with a copy of the engine's tokenizer, which carries
        // the unsupported-version error of a non-zero script version (see
        // `step`).
        if self.version != 0 {
            return Err(script_error(
                ErrorKind::UnsupportedScriptVersion,
                format!("script version {} is not supported", self.version),
            ));
        }

        let script = &self.scripts[self.script_idx];
        match parse_opcode(script, self.tokenizer_offset) {
            Ok(Some(parsed)) => {
                let mut buf = String::new();
                disasm_opcode(&mut buf, parsed.op, &script[parsed.data.clone()], false);
                Ok(format!(
                    "{:02x}:{:04x}: {}",
                    self.script_idx, self.opcode_idx, buf
                ))
            }
            Ok(None) => Err(script_error(
                ErrorKind::InvalidProgramCounter,
                format!(
                    "program counter beyond script index {} (bytes {})",
                    self.script_idx,
                    hex(script)
                ),
            )),
            Err(err) => Err(err),
        }
    }

    /// The disassembly for the script at the requested offset index: 0 is
    /// the signature script, 1 the public key script, and 2 the redeem
    /// script once P2SH execution has reached it (dcrd `DisasmScript`).
    pub fn disasm_script(&self, idx: usize) -> Result<String, ScriptError> {
        if idx >= self.num_scripts {
            return Err(script_error(
                ErrorKind::InvalidIndex,
                format!("script index {} >= total scripts {}", idx, self.num_scripts),
            ));
        }

        let mut disbuf = String::new();
        let script = &self.scripts[idx];
        let mut tokenizer = crate::tokenizer::ScriptTokenizer::new(self.version, script);
        let mut opcode_idx = 0;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "one increment per opcode parsed, so opcode_idx <= script.len(), and the \
                      engine's scripts are at most MAX_SCRIPT_SIZE = 16384 bytes (checked in \
                      new) or a redeem script pushed as one stack element"
        )]
        while tokenizer.next() {
            disbuf.push_str(&format!("{idx:02x}:{opcode_idx:04x}: "));
            disasm_opcode(&mut disbuf, tokenizer.opcode(), tokenizer.data(), false);
            disbuf.push('\n');
            opcode_idx += 1;
        }
        match tokenizer.into_err() {
            Some(err) => Err(err),
            None => Ok(disbuf),
        }
    }

    /// Returns Ok if the running script has ended and was successful (dcrd
    /// `CheckErrorCondition`).
    pub fn check_error_condition(&mut self, final_script: bool) -> Result<(), ScriptError> {
        // Check execution is actually done.
        if self.script_idx < self.num_scripts {
            return Err(script_error(
                ErrorKind::ScriptUnfinished,
                "error check when script unfinished",
            ));
        }

        // The final script must end with exactly one data stack item when
        // the clean stack flag is set; otherwise at least one item is
        // needed to interpret as a boolean.
        if final_script
            && self.has_flag(ScriptFlags::VERIFY_CLEAN_STACK)
            && self.dstack.depth() != 1
        {
            return Err(script_error(
                ErrorKind::CleanStack,
                format!(
                    "stack must contain exactly one item (contains {})",
                    self.dstack.depth()
                ),
            ));
        } else if self.dstack.depth() < 1 {
            return Err(script_error(
                ErrorKind::EmptyStack,
                "stack empty at end of script execution",
            ));
        }

        let v = self.dstack.pop_bool()?;
        if !v {
            return Err(script_error(
                ErrorKind::EvalFalse,
                "false stack entry at end of script execution",
            ));
        }
        Ok(())
    }

    /// Execute the next instruction and move the program counter (dcrd
    /// `Step`); returns true when the last opcode was executed.
    pub fn step(&mut self) -> Result<bool, ScriptError> {
        // Verify the engine is pointing to a valid program counter.
        self.check_valid_pc()?;

        // dcrd's tokenizer is created with the script version and carries
        // an unsupported-version error that surfaces on the first Next
        // call; reproduce that for direct Step use (Execute never gets
        // here for non-zero versions).
        if self.version != 0 {
            return Err(script_error(
                ErrorKind::UnsupportedScriptVersion,
                format!("script version {} is not supported", self.version),
            ));
        }

        // Attempt to parse the next opcode from the current script.  The
        // handle is cheap to clone (a borrowed slice, or an `Arc` for the
        // redeem script), and the opcode's data borrows from the clone, as
        // dcrd's is a subslice of the script, instead of being copied out
        // to free the borrow on `self`.
        let script = self.scripts[self.script_idx].clone();
        let (op_value, data, next_offset) = match parse_opcode(&script, self.tokenizer_offset) {
            Ok(Some(parsed)) => (parsed.op, &script[parsed.data.clone()], parsed.next_offset),
            Ok(None) => {
                return Err(script_error(
                    ErrorKind::InvalidProgramCounter,
                    format!(
                        "attempt to step beyond script index {} (bytes {})",
                        self.script_idx,
                        hex(&script)
                    ),
                ));
            }
            Err(err) => {
                // All scripts are checked for parse failures before
                // execution, so this should be unreachable, but mirror
                // dcrd's defensive handling.
                return Err(err);
            }
        };
        self.tokenizer_offset = next_offset;

        // Execute the opcode.
        let op = &OPCODE_ARRAY[op_value as usize];
        self.execute_opcode(op, data)?;

        // The combined data and alt stacks must not exceed the maximum.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "execution fails once the combined depth passes MAX_STACK_SIZE = 1024, and \
                      one opcode pushes at most 3 items, so each depth is far below i32::MAX / 2"
        )]
        let combined_stack_size = self.dstack.depth() + self.astack.depth();
        if combined_stack_size > MAX_STACK_SIZE {
            return Err(script_error(
                ErrorKind::StackOverflow,
                format!("combined stack size {combined_stack_size} > max allowed {MAX_STACK_SIZE}"),
            ));
        }

        // Prepare for next instruction.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "opcode_idx counts the opcodes parsed from the current script and is reset \
                      when it ends, so it is at most the script's length"
        )]
        {
            self.opcode_idx += 1;
        }
        if self.tokenizer_offset >= self.scripts[self.script_idx].len() {
            // Illegal to have a conditional that straddles two scripts.
            if self.cond_nest_depth != 0 {
                return Err(script_error(
                    ErrorKind::UnbalancedConditional,
                    "end of script reached in conditional execution",
                ));
            }

            // Alt stack doesn't persist between scripts.
            let astack_depth = self.astack.depth();
            let _ = self.astack.drop_n(astack_depth);

            // The number of operations is per script.
            self.num_ops = 0;

            // Reset the opcode index for the next script.
            self.opcode_idx = 0;

            // Advance to the next script as needed.
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "check_valid_pc above holds script_idx < scripts.len() <= 3, so \
                          script_idx + 1 <= 3"
            )]
            if self.script_idx == 0 && self.is_p2sh {
                self.script_idx += 1;
                self.saved_first_stack = self.get_stack();
            } else if self.script_idx == 1 && self.is_p2sh {
                // Put us past the end for check_error_condition().
                self.script_idx += 1;

                // Check script ran successfully.
                self.check_error_condition(false)?;

                // Obtain the redeem script from the first stack and ensure
                // it parses.  Nothing reads the saved stack after this, so
                // it is taken apart rather than copied, as dcrd reslices
                // it: the top is the redeem script and the rest becomes
                // the stack.  It is never empty here -- the public key
                // script hashes a pushed item -- and dcrd would index out
                // of range if it were.
                let mut saved_first_stack = core::mem::take(&mut self.saved_first_stack);
                let redeem_script = saved_first_stack
                    .pop()
                    .expect("the P2SH saved stack holds the redeem script");
                check_script_parses(self.version, &redeem_script)?;
                debug_assert_eq!(self.num_scripts, 2);
                self.scripts[2] = ExecScript::Redeem(Arc::from(redeem_script));
                self.num_scripts = 3;

                // Set the stack to the first script's stack minus the
                // redeem script itself.
                self.set_stack(saved_first_stack);
            } else {
                self.script_idx += 1;
            }

            // Skip empty scripts.
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "script_idx < num_scripts <= 3 is checked here, so script_idx + 1 <= 3"
            )]
            if self.script_idx < self.num_scripts && self.scripts[self.script_idx].is_empty() {
                self.script_idx += 1;
            }

            self.last_code_sep = 0;
            if self.script_idx >= self.num_scripts {
                return Ok(true);
            }

            // Restart parsing at the beginning of the new script.
            self.tokenizer_offset = 0;
        }

        Ok(false)
    }

    /// Try zero-VM execution of a canonical `SigHashAll` P2PKH (ECDSA or
    /// secp256k1 Schnorr, untagged or stake-tagged) or P2SH 1..=3-of-3 ECDSA
    /// multisig spend.  Returns `true` ONLY when full VM execution is
    /// guaranteed to succeed cleanly with empty final stacks; returns `false`
    /// without mutating `self` on any non-canonical shape, hash mismatch, or
    /// verification failure so the full VM reproduces the exact `ScriptError`.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "all indices and counts are bounded by fixed small script lengths (<= 384) and \
                  multisig counts (1..=3)"
    )]
    fn try_fast_execute(&mut self) -> bool {
        if self.script_idx != 0
            || self.opcode_idx != 0
            || self.tokenizer_offset != 0
            || self.dstack.depth() != 0
            || self.astack.depth() != 0
            || self.num_ops != 0
            || self.cond_nest_depth != 0
            || self.cond_disable_depth != NO_COND_DISABLE_DEPTH
            || self.num_scripts != 2
        {
            return false;
        }
        let ExecScript::Borrowed(script_sig) = self.scripts[0] else {
            return false;
        };
        let ExecScript::Borrowed(script_pub_key) = self.scripts[1] else {
            return false;
        };

        if !self.is_p2sh {
            let Some(view) = match_canonical_p2pkh(script_sig, script_pub_key, self.flags) else {
                return false;
            };
            if dcroxide_crypto::ripemd160::hash160(view.pk_bytes) != view.pubkey_hash20 {
                return false;
            }

            let sig_hash = match self.tx_hash.as_ref() {
                Some(tx_hash) => calc_signature_hash_all_with_prefix(
                    script_pub_key,
                    self.tx,
                    self.tx_idx,
                    tx_hash,
                ),
                None => match calc_signature_hash_with_prefix(
                    script_pub_key,
                    SIG_HASH_ALL,
                    self.tx,
                    self.tx_idx,
                    None,
                ) {
                    Ok(h) => h,
                    Err(_) => return false,
                },
            };

            let valid = match view.kind {
                CanonicalP2pkhKind::Schnorr => self.verify_sig_with_cache(
                    crate::SigCacheSuite::SchnorrSecp256k1,
                    &sig_hash,
                    view.sig_bytes,
                    view.pk_bytes,
                    || {
                        let Ok(sig) =
                            dcroxide_dcrec::secp256k1::schnorr::parse_signature(view.sig_bytes)
                        else {
                            return false;
                        };
                        verify_schnorr_with_pk_bytes(&sig, &sig_hash, view.pk_bytes)
                    },
                ),
                CanonicalP2pkhKind::Ecdsa => self.verify_sig_with_cache(
                    crate::SigCacheSuite::EcdsaSecp256k1,
                    &sig_hash,
                    view.sig_bytes,
                    view.pk_bytes,
                    || {
                        let Ok(sig) =
                            dcroxide_dcrec::secp256k1::ecdsa::parse_der_signature(view.sig_bytes)
                        else {
                            return false;
                        };
                        verify_ecdsa_with_pk_bytes(&sig, &sig_hash, view.pk_bytes)
                    },
                ),
            };

            if valid {
                self.script_idx = self.num_scripts;
                self.last_code_sep = 0;
                return true;
            }
            return false;
        }

        let tag_ok = |tag: u8| -> bool { canonical_tag_allowed(tag, self.flags) };

        // Canonical P2SH 1..=3-of-3 ECDSA SigHashAll multisig.
        let h20: &[u8] = match script_pub_key.len() {
            23 if is_script_hash_script(script_pub_key) => &script_pub_key[2..22],
            24 if tag_ok(script_pub_key[0]) && is_script_hash_script(&script_pub_key[1..]) => {
                &script_pub_key[3..23]
            }
            _ => return false,
        };
        if script_sig.len() < 40
            || script_sig.len() > 384
            || script_sig[script_sig.len() - 1] != OP_CHECKMULTISIG
        {
            return false;
        }

        // Parse m leading canonical SigHashAll signature pushes (1 <= m <= 3).
        let mut sigs: [&[u8]; 3] = [&[]; 3];
        let mut sig_count = 0usize;
        let mut rest = script_sig;
        while let Some((&op, after_op)) = rest.split_first() {
            if (OP_DATA_1..=OP_DATA_75).contains(&op) && after_op.len() > usize::from(op) {
                if sig_count >= 3 {
                    return false;
                }
                let Some((full_sig, rem)) = after_op.split_at_checked(usize::from(op)) else {
                    return false;
                };
                if full_sig.len() < 2 || full_sig[full_sig.len() - 1] != SIG_HASH_ALL.0 {
                    return false;
                }
                sigs[sig_count] = &full_sig[..full_sig.len() - 1];
                sig_count += 1;
                rest = rem;
            } else {
                break;
            }
        }
        if sig_count == 0 {
            return false;
        }

        // Parse the final canonical redeem-script push.
        let Some((&push_op, after_push)) = rest.split_first() else {
            return false;
        };
        let redeem: &'a [u8] = if (OP_DATA_1..=OP_DATA_75).contains(&push_op) {
            if after_push.len() != usize::from(push_op) || after_push.len() < 2 {
                return false;
            }
            after_push
        } else if push_op == OP_PUSHDATA1 {
            let Some((&len_b, data)) = after_push.split_first() else {
                return false;
            };
            let len = usize::from(len_b);
            if len < usize::from(OP_PUSHDATA1) || data.len() != len {
                return false;
            }
            data
        } else {
            return false;
        };

        // Parse `OP_m <pk_1> .. <pk_n> OP_n OP_CHECKMULTISIG` with m == sig_count <= n <= 3.
        let Some((&m_op, mut r)) = redeem.split_first() else {
            return false;
        };
        if !(OP_1..=OP_3).contains(&m_op) {
            return false;
        }
        let m = usize::from(m_op - OP_1 + 1);
        if m != sig_count {
            return false;
        }
        let mut pks: [&[u8]; 3] = [&[]; 3];
        let mut n = 0usize;
        let mut max_pk_len = 0usize;
        while let Some((&pk_op, after_pk)) = r.split_first() {
            if pk_op == OP_DATA_33 || pk_op == OP_DATA_65 {
                if n >= 3 {
                    return false;
                }
                let Some((pk, rem)) = after_pk.split_at_checked(usize::from(pk_op)) else {
                    return false;
                };
                if check_pub_key_encoding(pk).is_err() {
                    return false;
                }
                pks[n] = pk;
                if pk.len() > max_pk_len {
                    max_pk_len = pk.len();
                }
                n += 1;
                r = rem;
            } else {
                break;
            }
        }
        if n < m || r.len() != 2 || r[0] != OP_1 + (n as u8 - 1) || r[1] != OP_CHECKMULTISIG {
            return false;
        }

        // Strict DER check on signatures and ensure no full signature can be a
        // substring of any pubkey push in `redeem` (so `remove_opcode_by_data`
        // is guaranteed to be a no-op).
        for sig in &sigs[..m] {
            if sig.len() < max_pk_len || check_signature_encoding(sig).is_err() {
                return false;
            }
        }

        if dcroxide_crypto::ripemd160::hash160(redeem) != h20 {
            return false;
        }

        let sig_hash = match self.tx_hash.as_ref() {
            Some(tx_hash) => {
                calc_signature_hash_all_with_prefix(redeem, self.tx, self.tx_idx, tx_hash)
            }
            None => match calc_signature_hash_with_prefix(
                redeem,
                SIG_HASH_ALL,
                self.tx,
                self.tx_idx,
                None,
            ) {
                Ok(h) => h,
                Err(_) => return false,
            },
        };

        // Match `opcode_check_multi_sig` order: top of stack is `sigs[m-1]` vs
        // `pks[n-1]`, working downward.
        let mut parsed_sigs: [Option<dcroxide_dcrec::secp256k1::ecdsa::Signature>; 3] =
            [None, None, None];
        let mut sig_rem = m;
        let mut pk_rem = n;
        while sig_rem > 0 {
            if sig_rem > pk_rem {
                return false;
            }
            let s_idx = sig_rem - 1;
            let p_idx = pk_rem - 1;
            pk_rem -= 1;

            let sig_bytes = sigs[s_idx];
            let pk_bytes = pks[p_idx];

            let matched = if let Some(sig_cache) = self.sig_cache
                && sig_cache.exists(
                    &sig_hash,
                    crate::SigCacheSuite::EcdsaSecp256k1,
                    sig_bytes,
                    pk_bytes,
                ) {
                true
            } else {
                let parsed_sig = match parsed_sigs[s_idx] {
                    Some(s) => s,
                    None => {
                        let Ok(s) =
                            dcroxide_dcrec::secp256k1::ecdsa::parse_der_signature(sig_bytes)
                        else {
                            return false;
                        };
                        parsed_sigs[s_idx] = Some(s);
                        s
                    }
                };
                let ok = verify_ecdsa_with_pk_bytes(&parsed_sig, &sig_hash, pk_bytes);
                if ok
                    && self.write_sig_cache
                    && let Some(sig_cache) = self.sig_cache
                {
                    sig_cache.add(
                        &sig_hash,
                        crate::SigCacheSuite::EcdsaSecp256k1,
                        sig_bytes,
                        pk_bytes,
                    );
                }
                ok
            };

            if matched {
                sig_rem -= 1;
            }
        }

        self.scripts[2] = ExecScript::Borrowed(redeem);
        self.num_scripts = 3;
        self.script_idx = 3;
        self.last_code_sep = 0;
        true
    }

    /// Execute all scripts in the engine (dcrd `Execute`), returning Ok for
    /// successful validation.
    pub fn execute(&mut self) -> Result<(), ScriptError> {
        // All script versions other than 0 currently execute without
        // issue, making all outputs to them anyone can pay. In the future
        // this will allow for the addition of new scripting languages.
        if self.version != 0 {
            return Ok(());
        }

        if self.try_fast_execute() {
            return Ok(());
        }

        let mut done = false;
        while !done {
            done = self.step()?;
        }

        self.check_error_condition(true)
    }

    /// The contents of the primary stack, bottom-up (dcrd `GetStack`).
    pub fn get_stack(&self) -> Vec<Vec<u8>> {
        get_stack(&self.dstack)
    }

    /// Set the contents of the primary stack (dcrd `SetStack`); the last
    /// item in the array is the top of the stack.
    pub fn set_stack(&mut self, data: Vec<Vec<u8>>) {
        set_stack(&mut self.dstack, data);
    }

    /// The contents of the alternate stack, bottom-up (dcrd
    /// `GetAltStack`).
    pub fn get_alt_stack(&self) -> Vec<Vec<u8>> {
        get_stack(&self.astack)
    }

    /// Set the contents of the alternate stack (dcrd `SetAltStack`).
    pub fn set_alt_stack(&mut self, data: Vec<Vec<u8>>) {
        set_stack(&mut self.astack, data);
    }

    /// A new script engine for the provided public key script, transaction,
    /// and input index (dcrd `NewEngine`), reproducing its exact validation
    /// order: input index, empty-scripts short-circuit, push-only checks,
    /// P2SH detection, stake-opcode redeem script checks, script size, and
    /// version-0 parse checks.
    pub fn new(
        script_pub_key: &'a [u8],
        tx: &'a MsgTx,
        tx_idx: usize,
        flags: ScriptFlags,
        script_version: u16,
    ) -> Result<Engine<'a>, ScriptError> {
        // The provided transaction input index must refer to a valid input.
        if tx_idx >= tx.tx_in.len() {
            return Err(script_error(
                ErrorKind::InvalidIndex,
                format!(
                    "transaction input index {} is negative or >= {}",
                    tx_idx,
                    tx.tx_in.len()
                ),
            ));
        }
        let script_sig: &'a [u8] = &tx.tx_in[tx_idx].signature_script;

        // When both the signature script and public key script are empty
        // the result is necessarily an error since the stack would end up
        // being empty, which is equivalent to a false top element.
        if script_sig.is_empty() && script_pub_key.is_empty() {
            return Err(script_error(
                ErrorKind::EvalFalse,
                "false stack entry at end of script execution",
            ));
        }

        let mut vm = Engine {
            flags,
            tx,
            tx_idx,
            version: script_version,
            is_p2sh: false,
            sig_cache: None,
            write_sig_cache: true,
            tx_hash: None,
            scripts: [
                ExecScript::Borrowed(script_sig),
                ExecScript::Borrowed(script_pub_key),
                ExecScript::Borrowed(&[]),
            ],
            num_scripts: 2,
            script_idx: 0,
            opcode_idx: 0,
            last_code_sep: 0,
            tokenizer_offset: 0,
            saved_first_stack: Vec::new(),
            dstack: Stack::default(),
            astack: Stack::default(),
            num_ops: 0,
            cond_nest_depth: 0,
            cond_disable_depth: NO_COND_DISABLE_DEPTH,
        };

        let treasury = vm.has_flag(ScriptFlags::VERIFY_TREASURY);
        let is_p2sh = is_any_kind_of_script_hash(script_pub_key, treasury);
        let require_push_only = vm.has_flag(ScriptFlags::VERIFY_SIG_PUSH_ONLY);

        // Single-pass fused scan of `script_sig` when push-only or P2SH applies:
        // checks push-only, extracts the final opcode's data for P2SH stake-opcode
        // screening, and establishes that `script_sig` parses cleanly under v0.
        let mut sig_parsed = false;
        if require_push_only || is_p2sh {
            let Some(final_data) = scan_push_only_v0(script_sig) else {
                let msg = if require_push_only {
                    "signature script is not push only"
                } else {
                    "pay to script hash is not push only"
                };
                return Err(script_error(ErrorKind::NotPushOnly, msg));
            };
            sig_parsed = true;

            if is_p2sh {
                vm.is_p2sh = true;
                if script_version == 0 {
                    let redeem_script = match final_data {
                        Some(data) if !data.is_empty() => data,
                        _ => {
                            return Err(script_error(
                                ErrorKind::NotPushOnly,
                                "p2sh signature script has no pushed data",
                            ));
                        }
                    };
                    if contains_stake_op_codes(redeem_script, treasury)? {
                        return Err(script_error(
                            ErrorKind::P2SHStakeOpCodes,
                            "stake opcodes were found in a p2sh script",
                        ));
                    }
                }
            }
        }

        // Check script size limits and consensus v0 parseability in exact order
        // (signature script first, then public key script).
        const CONSENSUS_VERSION: u16 = 0;
        if script_sig.len() > MAX_SCRIPT_SIZE {
            return Err(script_error(
                ErrorKind::ScriptTooBig,
                format!(
                    "script size {} is larger than max allowed size {MAX_SCRIPT_SIZE}",
                    script_sig.len()
                ),
            ));
        }
        if !sig_parsed {
            check_script_parses(CONSENSUS_VERSION, script_sig)?;
        }

        if script_pub_key.len() > MAX_SCRIPT_SIZE {
            return Err(script_error(
                ErrorKind::ScriptTooBig,
                format!(
                    "script size {} is larger than max allowed size {MAX_SCRIPT_SIZE}",
                    script_pub_key.len()
                ),
            ));
        }
        if !is_p2sh && !is_known_valid_v0_pk_script(script_pub_key) {
            check_script_parses(CONSENSUS_VERSION, script_pub_key)?;
        }

        // Advance the program counter to the public key script when the
        // signature script is empty.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "script_idx is 0 in the engine just built, so it becomes 1"
        )]
        if script_sig.is_empty() {
            vm.script_idx += 1;
        }

        Ok(vm)
    }
}

/// Single-pass version-0 push-only check that also extracts the final opcode's
/// pushed data slice (mirroring `is_push_only_script` + `final_opcode_data` +
/// `check_script_parses(0, _)` in one pass).
///
/// Returns `None` if `script` contains a non-push opcode (`op > OP_16`) or
/// fails to parse; `Some(None)` if `script` is empty; `Some(Some(data))`
/// otherwise.
fn scan_push_only_v0(script: &[u8]) -> Option<Option<&[u8]>> {
    if script.is_empty() {
        return Some(None);
    }
    // O(1) fast path for standard 2-push signature scripts (e.g., P2PKH):
    // `<OP_DATA_1..=75> <bytes> <OP_DATA_1..=75> <bytes>`.
    let op1 = script[0];
    if (OP_DATA_1..=OP_DATA_75).contains(&op1)
        && let Some((_, rest)) = script[1..].split_at_checked(usize::from(op1))
        && let Some((&op2, data2)) = rest.split_first()
        && (OP_DATA_1..=OP_DATA_75).contains(&op2)
        && data2.len() == usize::from(op2)
    {
        return Some(Some(data2));
    }

    let mut tokenizer = ScriptTokenizer::new(0, script);
    let mut last_data: &[u8] = &[];
    while tokenizer.next() {
        if tokenizer.opcode() > OP_16 {
            return None;
        }
        last_data = tokenizer.data();
    }
    if tokenizer.err().is_some() {
        return None;
    }
    Some(Some(last_data))
}

/// O(1) check for standard version-0 public key scripts that are guaranteed
/// to parse cleanly under v0 semantics.
#[inline]
fn is_known_valid_v0_pk_script(script: &[u8]) -> bool {
    is_standard_p2pkh_v0(script)
        || is_standard_schnorr_p2pkh_v0(script)
        || is_script_hash_script(script)
        || is_standard_stake_tagged_v0(script, true)
}

/// Whether a leading stake/treasury tag opcode is accepted on a canonical
/// version-0 output script under `flags`.
#[inline]
fn canonical_tag_allowed(tag: u8, flags: ScriptFlags) -> bool {
    (OP_SSTX..=OP_SSTXCHANGE).contains(&tag)
        || ((OP_TADD..=OP_TGEN).contains(&tag)
            && ((flags.0 & ScriptFlags::VERIFY_TREASURY.0) != 0
                || (flags.0 & ScriptFlags::DISCOURAGE_UPGRADABLE_NOPS.0) == 0))
}

/// Signature algorithm for a canonical `SigHashAll` P2PKH verification item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalP2pkhKind {
    /// Standard secp256k1 ECDSA (`OP_CHECKSIG`).
    Ecdsa,
    /// Standard secp256k1 Schnorr (`OP_2 OP_CHECKSIGALT`).
    Schnorr,
}

/// Parsed components of a canonical `SigHashAll` version-0 P2PKH spend
/// (ECDSA 25/26B or Schnorr 26/27B, untagged or stake-tagged).
#[derive(Debug, Clone, Copy)]
pub struct CanonicalP2pkhView<'a> {
    /// Signature algorithm (`Ecdsa` or `Schnorr`).
    pub kind: CanonicalP2pkhKind,
    /// 20-byte pubkey hash slice inside `script_pub_key`.
    pub pubkey_hash20: &'a [u8],
    /// Raw signature bytes WITHOUT the trailing `SIG_HASH_ALL` byte.
    pub sig_bytes: &'a [u8],
    /// Raw public key bytes (33B or 65B for ECDSA; 33B for Schnorr).
    pub pk_bytes: &'a [u8],
}

/// Match a version-0 `(script_sig, script_pub_key)` pair against canonical
/// `SigHashAll` P2PKH (ECDSA or Schnorr, untagged or stake-tagged under
/// `flags`) and check strict signature and public-key encoding rules.
///
/// Does not verify `hash160(pk_bytes) == pubkey_hash20` or the cryptographic
/// signature so batch callers can run SIMD `hash160` and batched verification.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "full_sig.len() >= script_pub_key.len() >= 25 guarantees len - 1 cannot underflow"
)]
pub fn match_canonical_p2pkh<'a>(
    script_sig: &'a [u8],
    script_pub_key: &'a [u8],
    flags: ScriptFlags,
) -> Option<CanonicalP2pkhView<'a>> {
    let (kind, pubkey_hash20): (CanonicalP2pkhKind, &[u8]) = match script_pub_key.len() {
        25 if is_standard_p2pkh_v0(script_pub_key) => {
            (CanonicalP2pkhKind::Ecdsa, &script_pub_key[3..23])
        }
        26 if is_standard_schnorr_p2pkh_v0(script_pub_key) => {
            (CanonicalP2pkhKind::Schnorr, &script_pub_key[3..23])
        }
        26 if canonical_tag_allowed(script_pub_key[0], flags)
            && is_standard_p2pkh_v0(&script_pub_key[1..]) =>
        {
            (CanonicalP2pkhKind::Ecdsa, &script_pub_key[4..24])
        }
        27 if canonical_tag_allowed(script_pub_key[0], flags)
            && is_standard_schnorr_p2pkh_v0(&script_pub_key[1..]) =>
        {
            (CanonicalP2pkhKind::Schnorr, &script_pub_key[4..24])
        }
        _ => return None,
    };

    let (&sig_op, rest) = script_sig.split_first()?;
    if !(OP_DATA_1..=OP_DATA_75).contains(&sig_op) {
        return None;
    }
    let (full_sig, rest) = rest.split_at_checked(usize::from(sig_op))?;
    // Guarantee minimal push (len >= 2) and that `remove_opcode_by_data` on
    // the 25..=27-byte `script_pub_key` cannot match `<pubkey_hash20>`.
    if full_sig.len() < script_pub_key.len() || full_sig[full_sig.len() - 1] != SIG_HASH_ALL.0 {
        return None;
    }
    let sig_bytes = &full_sig[..full_sig.len() - 1];

    let (&pk_op, pk_bytes) = rest.split_first()?;
    let is_schnorr = kind == CanonicalP2pkhKind::Schnorr;
    if (pk_op != OP_DATA_33 && (is_schnorr || pk_op != OP_DATA_65))
        || pk_bytes.len() != usize::from(pk_op)
    {
        return None;
    }

    if is_schnorr {
        if full_sig.len() != 65 {
            return None;
        }
    } else if check_signature_encoding(sig_bytes).is_err()
        || check_pub_key_encoding(pk_bytes).is_err()
    {
        return None;
    }

    Some(CanonicalP2pkhView {
        kind,
        pubkey_hash20,
        sig_bytes,
        pk_bytes,
    })
}

/// Lock-free 128-slot direct-mapped per-thread cache of prepared secp256k1
/// 33-byte compressed public keys (~140 KiB, L2-resident, lazily allocated on
/// first verification per thread).  Invalid public keys are never cached.
#[cfg(any(test, feature = "std"))]
const PREP_PK_CACHE_SLOTS: usize = 128;

#[cfg(any(test, feature = "std"))]
struct PrepPkCacheEntry {
    key: [u8; 33],
    prepared: Option<dcroxide_dcrec::secp256k1::PreparedPublicKey>,
}

#[cfg(any(test, feature = "std"))]
std::thread_local! {
    static PREPARED_PK_CACHE: core::cell::RefCell<
        Option<alloc::boxed::Box<[PrepPkCacheEntry; PREP_PK_CACHE_SLOTS]>>,
    > = const { core::cell::RefCell::new(None) };
}

/// Borrow a cached [`PreparedPublicKey`] for a 33-byte compressed key on the
/// current thread, parsing and preparing on a miss.  Returns `None` if `pk33`
/// is not a valid compressed secp256k1 public key (never cached).
#[cfg(any(test, feature = "std"))]
#[inline]
fn with_prepared_pk33<R>(
    pk33: &[u8; 33],
    f: impl FnOnce(&dcroxide_dcrec::secp256k1::PreparedPublicKey) -> R,
) -> Option<R> {
    PREPARED_PK_CACHE.with(|cell| {
        let mut opt = cell.borrow_mut();
        let entries = opt.get_or_insert_with(|| {
            let v: Vec<PrepPkCacheEntry> = (0..PREP_PK_CACHE_SLOTS)
                .map(|_| PrepPkCacheEntry {
                    key: [0u8; 33],
                    prepared: None,
                })
                .collect();
            v.into_boxed_slice()
                .try_into()
                .ok()
                .expect("exact prepared pubkey cache slot count")
        });
        let idx = usize::from(pk33[1] ^ pk33[17] ^ pk33[32] ^ pk33[0].wrapping_shl(5))
            & (PREP_PK_CACHE_SLOTS - 1);
        let entry = &mut entries[idx];
        if let Some(prep) = entry.prepared.as_ref()
            && entry.key == *pk33
        {
            return Some(f(prep));
        }
        let pk = dcroxide_dcrec::secp256k1::PublicKey::parse(pk33).ok()?;
        let prep = pk.prepare();
        entry.key = *pk33;
        entry.prepared = Some(prep);
        Some(f(entry.prepared.as_ref().expect("just inserted")))
    })
}

#[inline]
fn verify_ecdsa_with_pk_bytes(
    sig: &dcroxide_dcrec::secp256k1::ecdsa::Signature,
    hash: &[u8; 32],
    pk_bytes: &[u8],
) -> bool {
    #[cfg(any(test, feature = "std"))]
    if let Ok(pk33) = <&[u8; 33]>::try_from(pk_bytes) {
        return with_prepared_pk33(pk33, |prep| sig.verify_prepared(hash, prep)).unwrap_or(false);
    }
    let Ok(pk) = dcroxide_dcrec::secp256k1::PublicKey::parse(pk_bytes) else {
        return false;
    };
    sig.verify(hash, &pk)
}

#[inline]
fn verify_schnorr_with_pk_bytes(
    sig: &dcroxide_dcrec::secp256k1::schnorr::Signature,
    hash: &[u8; 32],
    pk_bytes: &[u8],
) -> bool {
    #[cfg(any(test, feature = "std"))]
    if let Ok(pk33) = <&[u8; 33]>::try_from(pk_bytes) {
        return with_prepared_pk33(pk33, |prep| sig.verify_prepared(hash, prep)).unwrap_or(false);
    }
    let Ok(pk) = dcroxide_dcrec::secp256k1::schnorr::parse_pub_key(pk_bytes) else {
        return false;
    };
    sig.verify(hash, &pk)
}

#[inline]
fn parse_schnorr_pk_cached(pk_bytes: &[u8]) -> Option<dcroxide_dcrec::secp256k1::PublicKey> {
    #[cfg(any(test, feature = "std"))]
    if let Ok(pk33) = <&[u8; 33]>::try_from(pk_bytes) {
        return with_prepared_pk33(pk33, |prep| *prep.as_key());
    }
    dcroxide_dcrec::secp256k1::schnorr::parse_pub_key(pk_bytes).ok()
}

/// One canonical `SigHashAll` P2PKH verification item for
/// [`verify_canonical_p2pkh_batch`].
///
/// The caller must have already verified that `pk_script` is the matching
/// standard 25/26-byte ECDSA or 26/27-byte Schnorr P2PKH script whose 20-byte
/// pubkey hash equals `hash160(pk_bytes)` and that `tx_hash` equals
/// `tx.tx_hash()`.
#[derive(Clone, Copy)]
pub struct CanonicalP2pkhItem<'a> {
    /// Signature suite (`Ecdsa` or `Schnorr`).
    pub kind: CanonicalP2pkhKind,
    /// Full public key script (25/26B ECDSA or 26/27B Schnorr).
    pub pk_script: &'a [u8],
    /// Transaction being spent.
    pub tx: &'a MsgTx,
    /// Input index within `tx`.
    pub tx_idx: usize,
    /// Precomputed `tx.tx_hash()`.
    pub tx_hash: &'a Hash,
    /// Raw signature bytes WITHOUT the trailing `SIG_HASH_ALL` byte.
    pub sig_bytes: &'a [u8],
    /// Raw public key bytes (33B or 65B for ECDSA; 33B for Schnorr).
    pub pk_bytes: &'a [u8],
}

/// Batch-verify canonical `SigHashAll` P2PKH items using `SigCache` lookup
/// before parsing, 32-wide batched ECDSA (`Scalar::batch_inv_var` + per-thread
/// 128-slot prepared pubkey cache), and 16-wide batched Schnorr
/// (`ecmult_batch_var` for `n >= 4`, prepared single verify for `1..=3`), with
/// zero heap allocations.
///
/// `out_valid` must have the same length as `items`; every entry is set to
/// `true` only when the item passed all strict encoding checks and verified
/// cryptographically (or hit `sig_cache`).  When `write_sig_cache` is `true`,
/// newly verified signatures are inserted into `sig_cache` while keeping
/// `SigCache::add` crate-private.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "batch counts are bounded by ECDSA_BATCH_CAP = 32 / SCHNORR_BATCH_CAP = 16 and \
              slice lengths are checked up front"
)]
pub fn verify_canonical_p2pkh_batch(
    items: &[CanonicalP2pkhItem<'_>],
    sig_cache: Option<&crate::SigCache>,
    write_sig_cache: bool,
    out_valid: &mut [bool],
) {
    assert_eq!(items.len(), out_valid.len());
    out_valid.fill(false);

    const ECDSA_BATCH_CAP: usize = 32;
    const SCHNORR_BATCH_CAP: usize = 16;
    const MIN_SCHNORR_BATCH: usize = 4;

    let mut ecdsa_idx = [0usize; ECDSA_BATCH_CAP];
    let mut ecdsa_hashes = [[0u8; 32]; ECDSA_BATCH_CAP];
    let mut ecdsa_sigs: [Option<dcroxide_dcrec::secp256k1::ecdsa::Signature>; ECDSA_BATCH_CAP] =
        [None; ECDSA_BATCH_CAP];
    let mut ecdsa_len = 0usize;

    let mut schnorr_idx = [0usize; SCHNORR_BATCH_CAP];
    let mut schnorr_hashes = [[0u8; 32]; SCHNORR_BATCH_CAP];
    let mut schnorr_parsed: [Option<(
        dcroxide_dcrec::secp256k1::schnorr::Signature,
        dcroxide_dcrec::secp256k1::PublicKey,
    )>; SCHNORR_BATCH_CAP] = [None; SCHNORR_BATCH_CAP];
    let mut schnorr_len = 0usize;

    let flush_ecdsa = |len: &mut usize,
                       idxs: &[usize; ECDSA_BATCH_CAP],
                       hashes: &[[u8; 32]; ECDSA_BATCH_CAP],
                       sigs: &mut [Option<dcroxide_dcrec::secp256k1::ecdsa::Signature>;
                                ECDSA_BATCH_CAP],
                       items: &[CanonicalP2pkhItem<'_>],
                       out_valid: &mut [bool]| {
        let n = *len;
        if n == 0 {
            return;
        }
        let mut results = [false; ECDSA_BATCH_CAP];
        if n == 1 {
            let sig = sigs[0].as_ref().expect("populated slot");
            results[0] = verify_ecdsa_with_pk_bytes(sig, &hashes[0], items[idxs[0]].pk_bytes);
        } else {
            let s0 = sigs[0].as_ref().expect("populated slot");
            let mut batch: [(&dcroxide_dcrec::secp256k1::ecdsa::Signature, &[u8; 32]);
                ECDSA_BATCH_CAP] = [(s0, &hashes[0]); ECDSA_BATCH_CAP];
            for i in 1..n {
                batch[i] = (sigs[i].as_ref().expect("populated slot"), &hashes[i]);
            }
            dcroxide_dcrec::secp256k1::ecdsa::Signature::verify_batch_each(
                &batch[..n],
                &mut results[..n],
                |i, check| {
                    let pk_bytes = items[idxs[i]].pk_bytes;
                    #[cfg(any(test, feature = "std"))]
                    if let Ok(pk33) = <&[u8; 33]>::try_from(pk_bytes) {
                        return with_prepared_pk33(pk33, |prep| check.verify_prepared(prep))
                            .unwrap_or(false);
                    }
                    let Ok(pk) = dcroxide_dcrec::secp256k1::PublicKey::parse(pk_bytes) else {
                        return false;
                    };
                    check.verify(&pk)
                },
            );
        }
        for i in 0..n {
            sigs[i] = None;
            if results[i] {
                let orig = idxs[i];
                out_valid[orig] = true;
                if write_sig_cache && let Some(cache) = sig_cache {
                    cache.add(
                        &hashes[i],
                        crate::SigCacheSuite::EcdsaSecp256k1,
                        items[orig].sig_bytes,
                        items[orig].pk_bytes,
                    );
                }
            }
        }
        *len = 0;
    };

    let flush_schnorr = |len: &mut usize,
                         idxs: &[usize; SCHNORR_BATCH_CAP],
                         hashes: &[[u8; 32]; SCHNORR_BATCH_CAP],
                         parsed: &mut [Option<(
        dcroxide_dcrec::secp256k1::schnorr::Signature,
        dcroxide_dcrec::secp256k1::PublicKey,
    )>; SCHNORR_BATCH_CAP],
                         items: &[CanonicalP2pkhItem<'_>],
                         out_valid: &mut [bool]| {
        let n = *len;
        if n == 0 {
            return;
        }
        let mut results = [false; SCHNORR_BATCH_CAP];
        if n < MIN_SCHNORR_BATCH {
            for i in 0..n {
                let (sig, _) = parsed[i].as_ref().expect("populated slot");
                results[i] = verify_schnorr_with_pk_bytes(sig, &hashes[i], items[idxs[i]].pk_bytes);
            }
        } else {
            let (s0, p0) = parsed[0].as_ref().expect("populated slot");
            let mut batch: [(
                &dcroxide_dcrec::secp256k1::schnorr::Signature,
                &[u8; 32],
                &dcroxide_dcrec::secp256k1::PublicKey,
            ); SCHNORR_BATCH_CAP] = [(s0, &hashes[0], p0); SCHNORR_BATCH_CAP];
            for i in 1..n {
                let (sig, pk) = parsed[i].as_ref().expect("populated slot");
                batch[i] = (sig, &hashes[i], pk);
            }
            if dcroxide_dcrec::secp256k1::schnorr::verify_batch(&batch[..n]) {
                results[..n].fill(true);
            } else {
                for i in 0..n {
                    let (sig, _) = parsed[i].as_ref().expect("populated slot");
                    results[i] =
                        verify_schnorr_with_pk_bytes(sig, &hashes[i], items[idxs[i]].pk_bytes);
                }
            }
        }
        for i in 0..n {
            parsed[i] = None;
            if results[i] {
                let orig = idxs[i];
                out_valid[orig] = true;
                if write_sig_cache && let Some(cache) = sig_cache {
                    cache.add(
                        &hashes[i],
                        crate::SigCacheSuite::SchnorrSecp256k1,
                        items[orig].sig_bytes,
                        items[orig].pk_bytes,
                    );
                }
            }
        }
        *len = 0;
    };

    for (i, item) in items.iter().enumerate() {
        if item.tx_idx >= item.tx.tx_in.len() {
            continue;
        }
        // Validate canonical script shape and guarantee `remove_opcode_by_data` is a no-op.
        let expected_h20: &[u8] = match item.kind {
            CanonicalP2pkhKind::Ecdsa => match item.pk_script.len() {
                25 if is_standard_p2pkh_v0(item.pk_script) => &item.pk_script[3..23],
                26 if is_stake_opcode(item.pk_script[0], true)
                    && is_standard_p2pkh_v0(&item.pk_script[1..]) =>
                {
                    &item.pk_script[4..24]
                }
                _ => continue,
            },
            CanonicalP2pkhKind::Schnorr => match item.pk_script.len() {
                26 if is_standard_schnorr_p2pkh_v0(item.pk_script) => &item.pk_script[3..23],
                27 if is_stake_opcode(item.pk_script[0], true)
                    && is_standard_schnorr_p2pkh_v0(&item.pk_script[1..]) =>
                {
                    &item.pk_script[4..24]
                }
                _ => continue,
            },
        };
        if item.sig_bytes.len() + 1 < item.pk_script.len() {
            continue;
        }
        debug_assert_eq!(
            dcroxide_crypto::ripemd160::hash160(item.pk_bytes),
            expected_h20,
            "CanonicalP2pkhItem pubkey hash must match pk_script"
        );
        debug_assert_eq!(
            *item.tx_hash,
            item.tx.tx_hash(),
            "CanonicalP2pkhItem tx_hash must match tx"
        );

        let suite = match item.kind {
            CanonicalP2pkhKind::Ecdsa => {
                if check_signature_encoding(item.sig_bytes).is_err()
                    || check_pub_key_encoding(item.pk_bytes).is_err()
                {
                    continue;
                }
                crate::SigCacheSuite::EcdsaSecp256k1
            }
            CanonicalP2pkhKind::Schnorr => {
                if item.sig_bytes.len() != 64 || item.pk_bytes.len() != 33 {
                    continue;
                }
                crate::SigCacheSuite::SchnorrSecp256k1
            }
        };

        let sig_hash =
            calc_signature_hash_all_with_prefix(item.pk_script, item.tx, item.tx_idx, item.tx_hash);

        if let Some(cache) = sig_cache
            && cache.exists(&sig_hash, suite, item.sig_bytes, item.pk_bytes)
        {
            out_valid[i] = true;
            continue;
        }

        match item.kind {
            CanonicalP2pkhKind::Ecdsa => {
                let Ok(sig) = dcroxide_dcrec::secp256k1::ecdsa::parse_der_signature(item.sig_bytes)
                else {
                    continue;
                };
                ecdsa_idx[ecdsa_len] = i;
                ecdsa_hashes[ecdsa_len] = sig_hash;
                ecdsa_sigs[ecdsa_len] = Some(sig);
                ecdsa_len += 1;
                if ecdsa_len == ECDSA_BATCH_CAP {
                    flush_ecdsa(
                        &mut ecdsa_len,
                        &ecdsa_idx,
                        &ecdsa_hashes,
                        &mut ecdsa_sigs,
                        items,
                        out_valid,
                    );
                }
            }
            CanonicalP2pkhKind::Schnorr => {
                let Some(pk) = parse_schnorr_pk_cached(item.pk_bytes) else {
                    continue;
                };
                let Ok(sig) = dcroxide_dcrec::secp256k1::schnorr::parse_signature(item.sig_bytes)
                else {
                    continue;
                };
                schnorr_idx[schnorr_len] = i;
                schnorr_hashes[schnorr_len] = sig_hash;
                schnorr_parsed[schnorr_len] = Some((sig, pk));
                schnorr_len += 1;
                if schnorr_len == SCHNORR_BATCH_CAP {
                    flush_schnorr(
                        &mut schnorr_len,
                        &schnorr_idx,
                        &schnorr_hashes,
                        &mut schnorr_parsed,
                        items,
                        out_valid,
                    );
                }
            }
        }
    }

    flush_ecdsa(
        &mut ecdsa_len,
        &ecdsa_idx,
        &ecdsa_hashes,
        &mut ecdsa_sigs,
        items,
        out_valid,
    );
    flush_schnorr(
        &mut schnorr_len,
        &schnorr_idx,
        &schnorr_hashes,
        &mut schnorr_parsed,
        items,
        out_valid,
    );
}

/// Whether the opcode is disabled: fail on program counter even in a
/// non-executed branch (dcrd `isOpcodeDisabled`).
fn is_opcode_disabled(opcode: u8) -> bool {
    opcode == OP_CODESEPARATOR
}

/// Whether the opcode is always illegal when passed over by the program
/// counter, even in a non-executed branch (dcrd `isOpcodeAlwaysIllegal`).
fn is_opcode_always_illegal(opcode: u8) -> bool {
    opcode == OP_VERIF || opcode == OP_VERNOTIF
}

/// Whether the opcode is a conditional (dcrd `isOpcodeConditional`).
fn is_opcode_conditional(opcode: u8) -> bool {
    matches!(opcode, OP_IF | OP_NOTIF | OP_ELSE | OP_ENDIF)
}

/// Whether the provided opcode is the smallest possible way to represent
/// the given data (dcrd `checkMinimalDataPush`).
fn check_minimal_data_push(op: &OpcodeInfo, data: &[u8]) -> Result<(), ScriptError> {
    let opcode = op.value;
    let data_len = data.len();

    if data_len == 0 && opcode != OP_0 {
        return Err(script_error(
            ErrorKind::MinimalData,
            format!(
                "zero length data push is encoded with opcode {} instead of OP_0",
                op.name
            ),
        ));
    } else if data_len == 1 && data[0] >= 1 && data[0] <= 16 {
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "data[0] is 1..=16 (checked above), so OP_1 + data[0] - 1 is at most OP_16"
        )]
        if opcode != OP_1 + data[0] - 1 {
            // Should have used OP_1 .. OP_16.
            return Err(script_error(
                ErrorKind::MinimalData,
                format!(
                    "data push of the value {} encoded with opcode {} instead of OP_{}",
                    data[0], op.name, data[0]
                ),
            ));
        }
    } else if data_len == 1 && data[0] == 0x81 {
        if opcode != OP_1NEGATE {
            return Err(script_error(
                ErrorKind::MinimalData,
                format!(
                    "data push of the value -1 encoded with opcode {} instead of OP_1NEGATE",
                    op.name
                ),
            ));
        }
    } else if data_len <= 75 {
        if usize::from(opcode) != data_len {
            // Should have used a direct push.
            return Err(script_error(
                ErrorKind::MinimalData,
                format!(
                    "data push of {data_len} bytes encoded with opcode {} instead of OP_DATA_{data_len}",
                    op.name
                ),
            ));
        }
    } else if data_len <= 255 {
        if opcode != OP_PUSHDATA1 {
            return Err(script_error(
                ErrorKind::MinimalData,
                format!(
                    "data push of {data_len} bytes encoded with opcode {} instead of OP_PUSHDATA1",
                    op.name
                ),
            ));
        }
    } else if data_len <= 65535 && opcode != OP_PUSHDATA2 {
        return Err(script_error(
            ErrorKind::MinimalData,
            format!(
                "data push of {data_len} bytes encoded with opcode {} instead of OP_PUSHDATA2",
                op.name
            ),
        ));
    }
    Ok(())
}

/// The contents of a stack as an array, bottom-up (dcrd `getStack`).
fn get_stack(stack: &Stack) -> Vec<Vec<u8>> {
    let mut array = Vec::with_capacity(stack.stk.len());
    array.extend(stack.stk.iter().cloned());
    array
}

/// Set the stack to the contents of the array where the last item is the
/// top of the stack (dcrd `setStack`).
fn set_stack(stack: &mut Stack, data: Vec<Vec<u8>>) {
    stack.stk = data;
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        use core::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
        s
    })
}
