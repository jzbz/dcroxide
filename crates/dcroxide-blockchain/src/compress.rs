// SPDX-License-Identifier: ISC
//! Domain-specific compression for stored scripts and amounts (dcrd
//! internal/blockchain `compress.go`).
//!
//! The variable-length quantity (VLQ) is an MSB base-128 encoding with
//! an offset subtracted per 7-bit group so every integer has exactly
//! one representation.  Script compression recognizes the standard
//! pay-to-pubkey-hash, pay-to-script-hash, and pay-to-pubkey forms and
//! stores them in 21 or 33 bytes; everything else is stored raw behind
//! a VLQ of `length + 64`.  Amounts use a base-10 exponent scheme
//! lifted from Bitcoin Core.

use alloc::vec::Vec;

use dcroxide_dcrec::secp256k1::PublicKey;
use dcroxide_stake::TxType;

use crate::error::{Error, deserialize_error};
use crate::pkscript::PkScript;

/// The current UTXO compression version (dcrd
/// `currentCompressionVersion`).
pub const CURRENT_COMPRESSION_VERSION: u32 = 1;

// -----------------------------------------------------------------------
// Variable length quantities.
// -----------------------------------------------------------------------

/// The number of bytes serializing `n` as a VLQ takes (dcrd
/// `serializeSizeVLQ`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "the loop runs only while n > 0x7f, so (n >> 7) - 1 cannot underflow; a u64 takes at most 10 VLQ bytes, so size <= 10"
)]
pub fn serialize_size_vlq(mut n: u64) -> usize {
    let mut size = 1;
    while n > 0x7f {
        size += 1;
        n = (n >> 7) - 1;
    }
    size
}

/// Serialize `n` as a VLQ into the target, which must be large enough
/// per [`serialize_size_vlq`]; returns the bytes written (dcrd
/// `putVLQ`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "the loop continues only while n > 0x7f, so (n >> 7) - 1 cannot underflow; a u64 takes at most 10 VLQ bytes, so offset + 1 <= 10"
)]
pub fn put_vlq(target: &mut [u8], mut n: u64) -> usize {
    let mut offset = 0;
    loop {
        // The high bit is set when another byte follows.
        let high_bit_mask: u8 = if offset == 0 { 0x00 } else { 0x80 };
        target[offset] = (n & 0x7f) as u8 | high_bit_mask;
        if n <= 0x7f {
            break;
        }
        n = (n >> 7) - 1;
        offset += 1;
    }

    // Reverse the bytes so it is MSB-encoded.
    target[..=offset].reverse();
    offset + 1
}

/// Deserialize a VLQ, returning the value and the number of bytes read
/// (zero when the input is empty) (dcrd `deserializeVLQ`).  An overlong
/// VLQ wraps like Go's uint64 arithmetic.
pub fn deserialize_vlq(serialized: &[u8]) -> (u64, usize) {
    let mut n: u64 = 0;
    let mut size = 0;
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "size counts the bytes of serialized, so size <= serialized.len()"
    )]
    for &val in serialized {
        size += 1;
        n = (n << 7) | u64::from(val & 0x7f);
        if val & 0x80 != 0x80 {
            break;
        }
        n = n.wrapping_add(1);
    }
    (n, size)
}

// -----------------------------------------------------------------------
// Script compression.
// -----------------------------------------------------------------------

/// Compressed script type: pay-to-pubkey-hash (dcrd
/// `cstPayToPubKeyHash`).
const CST_PAY_TO_PUB_KEY_HASH: u64 = 0;
/// Compressed script type: pay-to-script-hash.
const CST_PAY_TO_SCRIPT_HASH: u64 = 1;
/// Compressed script type: pay-to-pubkey, compressed key, even y.
const CST_PAY_TO_PUB_KEY_COMP_EVEN: u64 = 2;
/// Compressed script type: pay-to-pubkey, compressed key, odd y.
const CST_PAY_TO_PUB_KEY_COMP_ODD: u64 = 3;
/// Compressed script type: pay-to-pubkey, uncompressed key, even y.
const CST_PAY_TO_PUB_KEY_UNCOMP_EVEN: u64 = 4;
/// Compressed script type: pay-to-pubkey, uncompressed key, odd y.
const CST_PAY_TO_PUB_KEY_UNCOMP_ODD: u64 = 5;
/// The number of special script types reserved by the encoding (dcrd
/// `numSpecialScripts`).
const NUM_SPECIAL_SCRIPTS: u64 = 64;

// Opcode values used by the raw byte-pattern matching below; defined
// here like dcrd does (via txscript there) to keep the matching
// byte-exact and independent of higher-level script analysis.
const OP_DUP: u8 = 0x76;
const OP_HASH160: u8 = 0xa9;
const OP_DATA_20: u8 = 0x14;
const OP_DATA_33: u8 = 0x21;
const OP_DATA_65: u8 = 0x41;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_CHECKSIG: u8 = 0xac;

/// The pubkey hash when the script is a standard P2PKH (dcrd
/// `extractPubKeyHash`).
pub(crate) fn extract_pub_key_hash(script: &[u8]) -> Option<&[u8]> {
    if script.len() == 25
        && script[0] == OP_DUP
        && script[1] == OP_HASH160
        && script[2] == OP_DATA_20
        && script[23] == OP_EQUALVERIFY
        && script[24] == OP_CHECKSIG
    {
        return Some(&script[3..23]);
    }
    None
}

/// The script hash when the script is a standard P2SH (dcrd
/// `extractScriptHash`).
pub(crate) fn extract_script_hash(script: &[u8]) -> Option<&[u8]> {
    if script.len() == 23
        && script[0] == OP_HASH160
        && script[1] == OP_DATA_20
        && script[22] == OP_EQUAL
    {
        return Some(&script[2..22]);
    }
    None
}

/// Fast check whether a 33-byte compressed key is a valid secp256k1 point,
/// cached in a 256-entry direct-mapped thread-local table under `std` to
/// eliminate repeated Jacobi symbols on reused miner/pool P2PK keys.
#[inline]
fn is_valid_compressed_pubkey_cached(serialized: &[u8]) -> bool {
    #[cfg(feature = "std")]
    {
        use core::cell::RefCell;

        struct P2pkValidCache {
            entries: [([u8; 33], bool); 256],
            occupied: [bool; 256],
        }

        std::thread_local! {
            static CACHE: RefCell<P2pkValidCache> = const {
                RefCell::new(P2pkValidCache {
                    entries: [([0u8; 33], false); 256],
                    occupied: [false; 256],
                })
            };
        }

        if let Ok(arr) = <&[u8; 33]>::try_from(serialized) {
            // Mix low/mid/high bytes of the x-coordinate for direct-mapped slot.
            let slot = (arr[1] ^ arr[17] ^ arr[32]) as usize;
            return CACHE.with(|cell| {
                let mut cache = cell.borrow_mut();
                if cache.occupied[slot] && cache.entries[slot].0 == *arr {
                    return cache.entries[slot].1;
                }
                let valid = PublicKey::is_valid_compressed(arr);
                cache.entries[slot] = (*arr, valid);
                cache.occupied[slot] = true;
                valid
            });
        }
    }
    PublicKey::is_valid_compressed(serialized)
}

/// The serialized pubkey when the script is a standard P2PK paying to a
/// valid secp256k1 key (dcrd `isPubKey`).
fn is_pub_key(script: &[u8]) -> Option<&[u8]> {
    // Pay-to-compressed-pubkey.
    if script.len() == 35
        && script[0] == OP_DATA_33
        && script[34] == OP_CHECKSIG
        && (script[1] == 0x02 || script[1] == 0x03)
    {
        let serialized = &script[1..34];
        if is_valid_compressed_pubkey_cached(serialized) {
            return Some(serialized);
        }
    }

    // Pay-to-uncompressed-pubkey.
    if script.len() == 67
        && script[0] == OP_DATA_65
        && script[66] == OP_CHECKSIG
        && script[1] == 0x04
    {
        let serialized = &script[1..66];
        if PublicKey::parse(serialized).is_ok() {
            return Some(serialized);
        }
    }

    None
}

/// The number of bytes the script would take when compressed (dcrd
/// `compressedScriptSize`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "pk_script.len() <= isize::MAX, so adding NUM_SPECIAL_SCRIPTS (64) or a VLQ size of at most 10 cannot overflow u64 or usize"
)]
pub fn compressed_script_size(_script_version: u16, pk_script: &[u8]) -> usize {
    if extract_pub_key_hash(pk_script).is_some() || extract_script_hash(pk_script).is_some() {
        return 21;
    }
    if is_pub_key(pk_script).is_some() {
        return 33;
    }

    // When none of the special cases apply, encode the script as-is
    // preceded by its size shifted past the special encodings.
    serialize_size_vlq(pk_script.len() as u64 + NUM_SPECIAL_SCRIPTS) + pk_script.len()
}

/// The number of bytes the compressed script starting at the front of
/// the serialized data occupies (dcrd `decodeCompressedScriptSize`).
///
/// Returns an `i64` mirroring dcrd's `int`: a corrupt size discriminant
/// below `NUM_SPECIAL_SCRIPTS` wraps around to a negative size exactly
/// like Go's unsigned subtraction followed by the `int` conversion, and
/// the decode caller rejects it with dcrd's "negative script size"
/// error.
pub fn decode_compressed_script_size(serialized: &[u8]) -> i64 {
    let (script_size, bytes_read) = deserialize_vlq(serialized);
    if bytes_read == 0 {
        return 0;
    }

    match script_size {
        CST_PAY_TO_PUB_KEY_HASH | CST_PAY_TO_SCRIPT_HASH => 21,
        CST_PAY_TO_PUB_KEY_COMP_EVEN
        | CST_PAY_TO_PUB_KEY_COMP_ODD
        | CST_PAY_TO_PUB_KEY_UNCOMP_EVEN
        | CST_PAY_TO_PUB_KEY_UNCOMP_ODD => 33,
        _ => script_size
            .wrapping_sub(NUM_SPECIAL_SCRIPTS)
            .wrapping_add(bytes_read as u64) as i64,
    }
}

/// Compress the script into the target, which must be large enough per
/// [`compressed_script_size`]; returns the bytes written (dcrd
/// `putCompressedScript`).
///
/// Note: dcrd's implementation begins with a dead `len(target) == 0`
/// branch that would panic if it were ever reached (it indexes the
/// empty slice); callers always size the target from
/// `compressedScriptSize`, which is at least one byte, so the branch is
/// unreachable and deliberately not reproduced.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "pk_script.len() <= isize::MAX, so adding NUM_SPECIAL_SCRIPTS (64) or a VLQ length of at most 10 cannot overflow u64 or usize"
)]
pub fn put_compressed_script(target: &mut [u8], _script_version: u16, pk_script: &[u8]) -> usize {
    // Pay-to-pubkey-hash script.
    if let Some(hash) = extract_pub_key_hash(pk_script) {
        target[0] = CST_PAY_TO_PUB_KEY_HASH as u8;
        target[1..21].copy_from_slice(hash);
        return 21;
    }

    // Pay-to-script-hash script.
    if let Some(hash) = extract_script_hash(pk_script) {
        target[0] = CST_PAY_TO_SCRIPT_HASH as u8;
        target[1..21].copy_from_slice(hash);
        return 21;
    }

    // Pay-to-pubkey (compressed or uncompressed) script.
    if let Some(serialized_pub_key) = is_pub_key(pk_script) {
        match serialized_pub_key[0] {
            0x02 | 0x03 => {
                target[0] = if serialized_pub_key[0] == 0x02 {
                    CST_PAY_TO_PUB_KEY_COMP_EVEN as u8
                } else {
                    CST_PAY_TO_PUB_KEY_COMP_ODD as u8
                };
                target[1..33].copy_from_slice(&serialized_pub_key[1..33]);
                return 33;
            }
            0x04 => {
                target[0] = if serialized_pub_key[64] & 0x01 == 0x01 {
                    CST_PAY_TO_PUB_KEY_UNCOMP_ODD as u8
                } else {
                    CST_PAY_TO_PUB_KEY_UNCOMP_EVEN as u8
                };
                target[1..33].copy_from_slice(&serialized_pub_key[1..33]);
                return 33;
            }
            _ => {}
        }
    }

    // When none of the special cases apply, encode the unmodified
    // script preceded by its size shifted past the special encodings.
    let encoded_size = pk_script.len() as u64 + NUM_SPECIAL_SCRIPTS;
    let vlq_size_len = put_vlq(target, encoded_size);
    target[vlq_size_len..vlq_size_len + pk_script.len()].copy_from_slice(pk_script);
    vlq_size_len + pk_script.len()
}

/// Decompress the passed compressed script back into its original form
/// (dcrd `decompressScript`); an empty input or an uncompressed-pubkey
/// form whose key fails to parse yields an empty script (dcrd returns
/// nil for both).
///
/// An encoding whose payload runs past the end of the input also yields
/// an empty script.  Only corrupt data can do that (an overlong size
/// VLQ that wraps to a special discriminant, or to a general size
/// shorter than the VLQ itself); dcrd slices there up to the backing
/// array's capacity, so it either reads bytes beyond the script or
/// panics.  [`decode_compressed_tx_out`] reports it as a deserialize
/// error instead.
pub fn decompress_script(compressed_pk_script: &[u8]) -> Vec<u8> {
    try_decompress_script(compressed_pk_script)
        .map(PkScript::into_vec)
        .unwrap_or_default()
}

/// [`decompress_script`] into the form UTXO entries and spent outputs
/// hold a script in, which keeps a standard script off the heap,
/// returning `None` when the encoding reads past the end of the input.
fn try_decompress_script(compressed_pk_script: &[u8]) -> Option<PkScript> {
    // Empty scripts, specified by 0x00, are considered nil.
    if compressed_pk_script.is_empty() {
        return Some(PkScript::new());
    }

    let (encoded_script_size, bytes_read) = deserialize_vlq(compressed_pk_script);
    match encoded_script_size {
        // Pay-to-pubkey-hash script.
        CST_PAY_TO_PUB_KEY_HASH => {
            let mut script = PkScript::zeroed(25);
            let pk_script = script.as_mut_slice();
            pk_script[0] = OP_DUP;
            pk_script[1] = OP_HASH160;
            pk_script[2] = OP_DATA_20;
            pk_script[3..23].copy_from_slice(payload(compressed_pk_script, bytes_read, 20)?);
            pk_script[23] = OP_EQUALVERIFY;
            pk_script[24] = OP_CHECKSIG;
            Some(script)
        }

        // Pay-to-script-hash script.
        CST_PAY_TO_SCRIPT_HASH => {
            let mut script = PkScript::zeroed(23);
            let pk_script = script.as_mut_slice();
            pk_script[0] = OP_HASH160;
            pk_script[1] = OP_DATA_20;
            pk_script[2..22].copy_from_slice(payload(compressed_pk_script, bytes_read, 20)?);
            pk_script[22] = OP_EQUAL;
            Some(script)
        }

        // Pay-to-compressed-pubkey script.
        CST_PAY_TO_PUB_KEY_COMP_EVEN | CST_PAY_TO_PUB_KEY_COMP_ODD => {
            let mut script = PkScript::zeroed(35);
            let pk_script = script.as_mut_slice();
            pk_script[0] = OP_DATA_33;
            pk_script[1] = if encoded_script_size == CST_PAY_TO_PUB_KEY_COMP_ODD {
                0x03
            } else {
                0x02
            };
            pk_script[2..34].copy_from_slice(payload(compressed_pk_script, bytes_read, 32)?);
            pk_script[34] = OP_CHECKSIG;
            Some(script)
        }

        // Pay-to-uncompressed-pubkey script.
        CST_PAY_TO_PUB_KEY_UNCOMP_EVEN | CST_PAY_TO_PUB_KEY_UNCOMP_ODD => {
            // Change the leading byte to the appropriate compressed
            // pubkey identifier so it can be decoded as a compressed
            // pubkey, then decompress the point to recover the full
            // uncompressed form.
            let mut compressed_key = [0u8; 33];
            compressed_key[0] = if encoded_script_size == CST_PAY_TO_PUB_KEY_UNCOMP_ODD {
                0x03
            } else {
                0x02
            };
            // dcrd copies whatever follows the first byte, up to the
            // key's 32 bytes (Go `copy` semantics), whatever the size
            // VLQ's length.
            let tail = &compressed_pk_script[1..];
            let n = tail.len().min(32);
            #[allow(clippy::arithmetic_side_effects, reason = "n <= 32")]
            compressed_key[1..1 + n].copy_from_slice(&tail[..n]);
            let Ok(key) = PublicKey::parse(&compressed_key) else {
                return Some(PkScript::new());
            };

            let mut script = PkScript::zeroed(67);
            let pk_script = script.as_mut_slice();
            pk_script[0] = OP_DATA_65;
            pk_script[1..66].copy_from_slice(&key.serialize_uncompressed());
            pk_script[66] = OP_CHECKSIG;
            Some(script)
        }

        // When none of the special cases apply, the script was encoded
        // using the general format: return the unmodified script.
        _ => {
            // Go's unsigned subtraction: a corrupt discriminant below
            // `NUM_SPECIAL_SCRIPTS` wraps to a size no input can hold.
            let script_size =
                usize::try_from(encoded_script_size.wrapping_sub(NUM_SPECIAL_SCRIPTS)).ok()?;
            Some(PkScript::from(payload(
                compressed_pk_script,
                bytes_read,
                script_size,
            )?))
        }
    }
}

/// The `len` payload bytes at `start` of a compressed script, or `None`
/// when they run past its end.
fn payload(compressed_pk_script: &[u8], start: usize, len: usize) -> Option<&[u8]> {
    compressed_pk_script.get(start..start.checked_add(len)?)
}

// -----------------------------------------------------------------------
// Amount compression.
// -----------------------------------------------------------------------

/// Compress a transaction output amount (dcrd `compressTxOutAmount`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "exponent < 9 before each increment, and the exponent-9 branch has 1 <= amount <= u64::MAX / 10^9, so 10 + 10 * (amount - 1) cannot overflow"
)]
pub fn compress_tx_out_amount(mut amount: u64) -> u64 {
    // No need to do any work if it's zero.
    if amount == 0 {
        return 0;
    }

    // Find the largest power of 10 (max of 9) that evenly divides the
    // value.
    let mut exponent: u64 = 0;
    while amount.is_multiple_of(10) && exponent < 9 {
        amount /= 10;
        exponent += 1;
    }

    // The compressed result for exponents less than 9 is:
    // 1 + 10*(9*n + d-1) + e
    if exponent < 9 {
        let last_digit = amount % 10;
        amount /= 10;
        return 1u64
            .wrapping_add(
                10u64.wrapping_mul(
                    9u64.wrapping_mul(amount)
                        .wrapping_add(last_digit)
                        .wrapping_sub(1),
                ),
            )
            .wrapping_add(exponent);
    }

    // The compressed result for an exponent of 9 is: 10 + 10*(n-1)
    10 + 10 * (amount - 1)
}

/// Decompress a compressed transaction output amount (dcrd
/// `decompressTxOutAmount`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "amount >= 1 before the decrement; after the division by 10 it is at most u64::MAX / 10, so amount + 1 fits, and after the division by 9 at most u64::MAX / 90, so amount * 10 + last_digit (last_digit <= 9) fits"
)]
pub fn decompress_tx_out_amount(mut amount: u64) -> u64 {
    // No need to do any work if it's zero.
    if amount == 0 {
        return 0;
    }

    // The decompressed amount is either of the following two equations:
    // x = 1 + 10*(9*n + d - 1) + e
    // x = 1 + 10*(n - 1)       + 9
    amount -= 1;

    // The decompressed amount is now one of the following two equations:
    // x = 10*(9*n + d - 1) + e
    // x = 10*(n - 1)       + 9
    let exponent = amount % 10;
    amount /= 10;

    let mut n: u64;
    if exponent < 9 {
        let last_digit = amount % 9 + 1;
        amount /= 9;
        n = amount * 10 + last_digit;
    } else {
        n = amount + 1;
    }

    // Apply the exponent (wrapping like Go's uint64 multiply, which
    // only a corrupt compressed amount reaches).
    for _ in 0..exponent {
        n = n.wrapping_mul(10);
    }

    n
}

// -----------------------------------------------------------------------
// Compressed transaction outputs.
// -----------------------------------------------------------------------

/// Append a VLQ-encoded `u64` directly to `out` (zero two-pass size scan).
#[inline]
pub(crate) fn append_vlq(out: &mut Vec<u8>, n: u64) {
    let mut buf = [0u8; 10];
    let len = put_vlq(&mut buf, n);
    out.extend_from_slice(&buf[..len]);
}

/// Append a compressed script directly to `out` in a single pass, checking
/// `is_pub_key` at most once (instead of once for size and once for write).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "pk_script.len() <= isize::MAX, so adding NUM_SPECIAL_SCRIPTS (64) cannot overflow u64"
)]
pub(crate) fn append_compressed_script(out: &mut Vec<u8>, pk_script: &[u8]) {
    if let Some(hash) = extract_pub_key_hash(pk_script) {
        out.push(CST_PAY_TO_PUB_KEY_HASH as u8);
        out.extend_from_slice(hash);
        return;
    }
    if let Some(hash) = extract_script_hash(pk_script) {
        out.push(CST_PAY_TO_SCRIPT_HASH as u8);
        out.extend_from_slice(hash);
        return;
    }
    if let Some(serialized_pub_key) = is_pub_key(pk_script) {
        match serialized_pub_key[0] {
            0x02 | 0x03 => {
                out.push(if serialized_pub_key[0] == 0x02 {
                    CST_PAY_TO_PUB_KEY_COMP_EVEN as u8
                } else {
                    CST_PAY_TO_PUB_KEY_COMP_ODD as u8
                });
                out.extend_from_slice(&serialized_pub_key[1..33]);
                return;
            }
            0x04 => {
                out.push(if serialized_pub_key[64] & 0x01 == 0x01 {
                    CST_PAY_TO_PUB_KEY_UNCOMP_ODD as u8
                } else {
                    CST_PAY_TO_PUB_KEY_UNCOMP_EVEN as u8
                });
                out.extend_from_slice(&serialized_pub_key[1..33]);
                return;
            }
            _ => {}
        }
    }
    append_vlq(out, pk_script.len() as u64 + NUM_SPECIAL_SCRIPTS);
    out.extend_from_slice(pk_script);
}

/// Append a compressed transaction output directly to `out` in a single pass.
pub(crate) fn append_compressed_tx_out(
    out: &mut Vec<u8>,
    amount: u64,
    script_version: u16,
    pk_script: &[u8],
    has_amount: bool,
) {
    if has_amount {
        append_vlq(out, compress_tx_out_amount(amount));
    }
    append_vlq(out, u64::from(script_version));
    append_compressed_script(out, pk_script);
}

/// Validate a compressed transaction output and extract only its decompressed
/// `amount` and bytes consumed, skipping `PkScript` allocation/decompression
/// (including uncompressed-pubkey curve decompression) while enforcing the
/// exact same corruption checks as [`decode_compressed_tx_out_script`].
#[allow(
    clippy::arithmetic_side_effects,
    reason = "offset counts bytes read from serialized, so offset <= serialized.len(), and offset + script_size <= serialized.len() by the length check"
)]
pub(crate) fn decode_compressed_tx_out_amount_only(
    serialized: &[u8],
) -> Result<(i64, usize), Error> {
    let (compressed_amount, bytes_read) = deserialize_vlq(serialized);
    if bytes_read == 0 {
        return Err(deserialize_error(
            "unexpected end of data during decoding (compressed amount)",
        ));
    }
    let amount = decompress_tx_out_amount(compressed_amount) as i64;
    let mut offset = bytes_read;

    let (_script_version, bytes_read) = deserialize_vlq(&serialized[offset..]);
    if bytes_read == 0 {
        return Err(deserialize_error(
            "unexpected end of data during decoding (script version)",
        ));
    }
    offset += bytes_read;

    let script_size = decode_compressed_script_size(&serialized[offset..]);
    if script_size < 0 {
        return Err(deserialize_error("negative script size"));
    }
    let script_size = script_size as usize;
    if serialized[offset..].len() < script_size {
        return Err(deserialize_error(alloc::format!(
            "unexpected end of data after script size (got {}, need {})",
            serialized[offset..].len(),
            script_size,
        )));
    }

    // Mirror `try_decompress_script`'s bounds checks without constructing PkScript.
    let compressed_pk = &serialized[offset..offset + script_size];
    if !compressed_pk.is_empty() {
        let (encoded_script_size, vlq_bytes) = deserialize_vlq(compressed_pk);
        let ok = match encoded_script_size {
            CST_PAY_TO_PUB_KEY_HASH | CST_PAY_TO_SCRIPT_HASH => {
                payload(compressed_pk, vlq_bytes, 20).is_some()
            }
            CST_PAY_TO_PUB_KEY_COMP_EVEN | CST_PAY_TO_PUB_KEY_COMP_ODD => {
                payload(compressed_pk, vlq_bytes, 32).is_some()
            }
            CST_PAY_TO_PUB_KEY_UNCOMP_EVEN | CST_PAY_TO_PUB_KEY_UNCOMP_ODD => true,
            _ => usize::try_from(encoded_script_size.wrapping_sub(NUM_SPECIAL_SCRIPTS))
                .ok()
                .and_then(|sz| payload(compressed_pk, vlq_bytes, sz))
                .is_some(),
        };
        if !ok {
            return Err(deserialize_error(
                "unexpected end of data during decoding (compressed script)",
            ));
        }
    }

    Ok((amount, offset + script_size))
}

/// The number of bytes the passed transaction output fields would take
/// when compressed (dcrd `compressedTxOutSize`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "each VLQ size is at most 10 and compressed_script_size is at most isize::MAX + 10, so the sum fits usize"
)]
pub fn compressed_tx_out_size(
    amount: u64,
    script_version: u16,
    pk_script: &[u8],
    has_amount: bool,
) -> usize {
    let script_version_size = serialize_size_vlq(u64::from(script_version));
    if !has_amount {
        return script_version_size + compressed_script_size(script_version, pk_script);
    }

    script_version_size
        + serialize_size_vlq(compress_tx_out_amount(amount))
        + compressed_script_size(script_version, pk_script)
}

/// Compress the transaction output fields into the target, which must
/// be large enough per [`compressed_tx_out_size`]; returns the bytes
/// written (dcrd `putCompressedTxOut`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "offset counts bytes written into target, so offset <= target.len()"
)]
pub fn put_compressed_tx_out(
    target: &mut [u8],
    amount: u64,
    script_version: u16,
    pk_script: &[u8],
    has_amount: bool,
) -> usize {
    if !has_amount {
        let mut offset = put_vlq(target, u64::from(script_version));
        offset += put_compressed_script(&mut target[offset..], script_version, pk_script);
        return offset;
    }

    let mut offset = put_vlq(target, compress_tx_out_amount(amount));
    offset += put_vlq(&mut target[offset..], u64::from(script_version));
    offset += put_compressed_script(&mut target[offset..], script_version, pk_script);
    offset
}

/// Decode a compressed transaction output from the front of the
/// serialized bytes, returning the amount, script version, script, and
/// the number of bytes consumed (dcrd `decodeCompressedTxOut`).
pub fn decode_compressed_tx_out(
    serialized: &[u8],
    has_amount: bool,
) -> Result<(i64, u16, Vec<u8>, usize), Error> {
    decode_compressed_tx_out_script(serialized, has_amount).map(
        |(amount, script_version, script, read)| (amount, script_version, script.into_vec(), read),
    )
}

/// [`decode_compressed_tx_out`] with the script in the form UTXO
/// entries and spent outputs hold it in, which keeps a standard script
/// off the heap.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "offset counts bytes read from serialized, so offset <= serialized.len(), and offset + script_size <= serialized.len() by the length check"
)]
pub(crate) fn decode_compressed_tx_out_script(
    serialized: &[u8],
    has_amount: bool,
) -> Result<(i64, u16, PkScript, usize), Error> {
    let mut amount: i64 = 0;
    let mut offset = 0;

    // Deserialize the compressed amount when expected and decompress
    // it.
    if has_amount {
        let (compressed_amount, bytes_read) = deserialize_vlq(serialized);
        if bytes_read == 0 {
            return Err(deserialize_error(
                "unexpected end of data during decoding (compressed amount)",
            ));
        }
        amount = decompress_tx_out_amount(compressed_amount) as i64;
        offset += bytes_read;
    }

    // Deserialize the script version.
    let (script_version, bytes_read) = deserialize_vlq(&serialized[offset..]);
    if bytes_read == 0 {
        return Err(deserialize_error(
            "unexpected end of data during decoding (script version)",
        ));
    }
    offset += bytes_read;

    // Decode the compressed script size and ensure there are enough
    // bytes left in the slice for it.
    let script_size = decode_compressed_script_size(&serialized[offset..]);
    // Note: script_size == 0 is OK (an empty compressed script is valid)
    if script_size < 0 {
        return Err(deserialize_error("negative script size"));
    }
    let script_size = script_size as usize;
    if serialized[offset..].len() < script_size {
        return Err(deserialize_error(alloc::format!(
            "unexpected end of data after script size (got {}, need {})",
            serialized[offset..].len(),
            script_size,
        )));
    }

    // Decompress the script.  An overlong size VLQ can wrap to a size
    // whose payload does not fit the bytes the size claims; dcrd reads
    // past them or panics, while this reports the corrupt row.
    let Some(script) = try_decompress_script(&serialized[offset..offset + script_size]) else {
        return Err(deserialize_error(
            "unexpected end of data during decoding (compressed script)",
        ));
    };
    Ok((amount, script_version as u16, script, offset + script_size))
}

// -----------------------------------------------------------------------
// Transaction output flags.
// -----------------------------------------------------------------------

/// Bit 0 of the serialized txout flags: output is from a coinbase (dcrd
/// `txOutFlagCoinBase`).
const TX_OUT_FLAG_COIN_BASE: u8 = 1 << 0;
/// Bit 1: the containing transaction has an expiry.
const TX_OUT_FLAG_HAS_EXPIRY: u8 = 1 << 1;
/// Bits 2-5: the stake transaction type of the containing transaction.
const TX_OUT_FLAG_TX_TYPE_BITMASK: u8 = 0x3c;
const TX_OUT_FLAG_TX_TYPE_SHIFT: u8 = 2;

/// Encode the serialized txout flags byte (dcrd `encodeFlags`).
pub fn encode_flags(is_coin_base: bool, has_expiry: bool, tx_type: TxType) -> u8 {
    let mut b = (tx_type as u8) << TX_OUT_FLAG_TX_TYPE_SHIFT;
    if is_coin_base {
        b |= TX_OUT_FLAG_COIN_BASE;
    }
    if has_expiry {
        b |= TX_OUT_FLAG_HAS_EXPIRY;
    }
    b
}

/// Decode the serialized txout flags byte into (is coinbase, has
/// expiry, raw stake transaction type value) (dcrd `decodeFlags`).
/// The type is returned as a raw value because, like dcrd's
/// `stake.TxType` cast, values beyond the defined ones survive the
/// round trip.
pub fn decode_flags(flags: u8) -> (bool, bool, u8) {
    let is_coin_base = flags & TX_OUT_FLAG_COIN_BASE == TX_OUT_FLAG_COIN_BASE;
    let has_expiry = flags & TX_OUT_FLAG_HAS_EXPIRY == TX_OUT_FLAG_HAS_EXPIRY;
    let tx_type = (flags & TX_OUT_FLAG_TX_TYPE_BITMASK) >> TX_OUT_FLAG_TX_TYPE_SHIFT;
    (is_coin_base, has_expiry, tx_type)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// A row whose script size VLQ is overlong: `80 fe .. ff 00` wraps to
    /// the pay-to-pubkey-hash discriminant after ten bytes, so the size
    /// check passes with 21 bytes while the hash would be read from bytes
    /// 10 through 29.
    #[test]
    fn overlong_special_script_vlq_is_a_decode_error() {
        let vlq = [0x80, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xff, 0x00];
        assert_eq!(deserialize_vlq(&vlq), (0, 10));
        let mut row = vec![0x00, 0x00];
        row.extend_from_slice(&vlq);
        row.extend_from_slice(&[0x11; 11]);
        assert_eq!(decode_compressed_script_size(&row[2..]), 21);
        assert!(decode_compressed_tx_out(&row, true).is_err());
        assert!(decompress_script(&row[2..23]).is_empty());
    }

    /// A general-format size shorter than the VLQ that encodes it: the
    /// ten-byte VLQ decodes to 55, so the claimed script size is
    /// 55 - 64 + 10 = 1 byte, which then re-reads as a
    /// pay-to-script-hash discriminant with no hash after it.  A general
    /// discriminant below 64 also no longer underflows the size.
    #[test]
    fn short_general_script_size_is_a_decode_error() {
        let vlq = [0x80, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xff, 0x37];
        assert_eq!(deserialize_vlq(&vlq), (55, 10));
        let mut row = vec![0x00];
        row.extend_from_slice(&vlq);
        assert_eq!(decode_compressed_script_size(&row[1..]), 1);
        assert!(decode_compressed_tx_out(&row, false).is_err());

        let vlq = [0x80, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xfe, 0xff, 0x3c];
        assert_eq!(deserialize_vlq(&vlq), (60, 10));
        assert!(decompress_script(&vlq).is_empty());
    }

    /// No byte string panics the compressed txout decoder or the script
    /// decompressor; corrupt rows surface as errors.
    #[test]
    fn corrupt_compressed_txouts_never_panic() {
        const ALPHABET: [u8; 8] = [0x00, 0x01, 0x05, 0x06, 0x7f, 0x80, 0xfe, 0xff];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200_000 {
            let len = (next() % 48) as usize;
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    let r = next();
                    if r & 1 == 0 {
                        ALPHABET[((r >> 1) % 8) as usize]
                    } else {
                        (r >> 8) as u8
                    }
                })
                .collect();
            let _ = decode_compressed_tx_out(&data, true);
            let _ = decode_compressed_tx_out(&data, false);
            let _ = decompress_script(&data);
        }
    }

    /// The decompressor's two empty results, for which dcrd's
    /// `decompressScript` returns nil: an empty compressed script (a
    /// row that ends after its script version), and an uncompressed
    /// public key whose x coordinate is no point of the curve.
    #[test]
    fn empty_and_unparsable_scripts_decompress_empty() {
        assert_eq!(
            decode_compressed_tx_out(&[0x00], false),
            Ok((0, 0, Vec::new(), 1))
        );
        assert!(decompress_script(&[]).is_empty());

        let mut row = vec![0x00, CST_PAY_TO_PUB_KEY_UNCOMP_EVEN as u8];
        row.extend_from_slice(&[0xff; 32]);
        assert_eq!(
            decode_compressed_tx_out(&row, false),
            Ok((0, 0, Vec::new(), 34))
        );
        assert!(decompress_script(&row[1..]).is_empty());
    }

    /// Pay-to-uncompressed-pubkey scripts whose keys sit at the edges of
    /// the public key's curve check, each accepted by dcrd (dcrec's
    /// `tests/vartime_pubkey_branches.rs` checks these classes against
    /// it): y = P - 1 (even) and y = 1 (odd) at one x, x = P - 3, the
    /// largest x with a point, and x = N, the bottom of the x values at or
    /// above the group order.  Each compresses to the 33-byte special form
    /// of its y's parity and decompresses to the same script byte for
    /// byte.  With y's lowest bit flipped the key is no key (off the
    /// curve, or y = P for the first), so the script is stored in the
    /// general form and comes back unchanged, as dcrd's `isPubKey` is
    /// false for it.
    #[test]
    fn uncompressed_p2pk_round_trips_at_key_edges() {
        const KEYS: [(&str, &str); 4] = [
            (
                "1fe1e5ef3fceb5c135ab7741333ce5a6e80d68167653f6b2b24bcbcfaaaff507",
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e",
            ),
            (
                "1fe1e5ef3fceb5c135ab7741333ce5a6e80d68167653f6b2b24bcbcfaaaff507",
                "0000000000000000000000000000000000000000000000000000000000000001",
            ),
            (
                "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2c",
                "f166b4eb158d073c146a38e1096da8a188afa7ccd281ad2f66a307fb778e45b2",
            ),
            (
                "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
                "670999be34f51e8894b9c14211c28801d9a70fde24b71d3753854b35d07c9a11",
            ),
        ];
        let script_of = |key: &[u8]| {
            let mut script = vec![OP_DATA_65];
            script.extend_from_slice(key);
            script.push(OP_CHECKSIG);
            script
        };
        let mut parities = [0u32; 2];
        for (x, y) in KEYS {
            let key = dcroxide_testutil::unhex(&alloc::format!("04{x}{y}"));
            let script = script_of(&key);
            assert_eq!(compressed_script_size(0, &script), 33, "{x} {y}");
            let mut out = vec![0u8; 33];
            assert_eq!(put_compressed_script(&mut out, 0, &script), 33);
            let odd = key[64] & 1 == 1;
            let want = if odd {
                CST_PAY_TO_PUB_KEY_UNCOMP_ODD
            } else {
                CST_PAY_TO_PUB_KEY_UNCOMP_EVEN
            };
            assert_eq!(u64::from(out[0]), want, "{x} {y}");
            assert_eq!(out[1..], key[1..33]);
            assert_eq!(decompress_script(&out), script, "{x} {y}");
            parities[usize::from(odd)] += 1;

            let mut off = key.clone();
            off[64] ^= 1;
            assert!(PublicKey::parse(&off).is_err(), "{x} {y}");
            let script = script_of(&off);
            let size = compressed_script_size(0, &script);
            assert_eq!(size, 2 + 67);
            let mut out = vec![0u8; size];
            assert_eq!(put_compressed_script(&mut out, 0, &script), size);
            assert_eq!(decompress_script(&out), script, "{x} {y}");
        }
        assert_eq!(parities, [2, 2]);
    }
}
