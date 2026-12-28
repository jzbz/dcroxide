// SPDX-License-Identifier: ISC
//! UTXO set serialization: outpoint keys, entry bytes, and the set
//! state (dcrd internal/blockchain `utxoio.go`, plus
//! `readDeserializeSizeOfMinimalOutputs` from `chainio.go`).
//!
//! The serialized entry format is:
//!
//! ```text
//! <block height><block index><flags><compressed txout>[<ticket min outs>]
//! ```
//!
//! where the height, index, and flags are VLQs and the ticket minimal
//! outputs tail is present exactly when the entry is the submission
//! output of a ticket purchase.

use alloc::vec::Vec;

use dcroxide_chainhash::{HASH_SIZE, Hash};
use dcroxide_wire::OutPoint;

use crate::compress::{
    append_compressed_tx_out, append_vlq, decode_compressed_tx_out_amount_only,
    decode_compressed_tx_out_script, deserialize_vlq, put_vlq, serialize_size_vlq,
};
use crate::error::{Error, deserialize_error};
use crate::utxoentry::{UtxoEntry, is_ticket_submission_output};

/// The key prefix for the UTXO set key space: key set ID 3, version 3
/// (dcrd `utxoPrefixUtxoSet`).
pub const UTXO_PREFIX_UTXO_SET: [u8; 2] = [3, 3];

/// The key prefix for the UTXO state key space: key set ID 2, version 1
/// (dcrd `utxoPrefixUtxoState`).
pub const UTXO_PREFIX_UTXO_STATE: [u8; 2] = [2, 1];

/// The key prefix for the database info key space: key set ID 1,
/// unversioned (dcrd `utxoPrefixDbInfo`).
pub const UTXO_PREFIX_DB_INFO: [u8; 2] = [1, 0];

/// Stack buffer size guaranteed to hold any serialized outpoint key
/// (2-byte prefix + 32-byte hash + up to 10-byte tree VLQ + up to
/// 5-byte u32 index VLQ = 49 bytes max).
pub(crate) const MAX_OUTPOINT_KEY_LEN: usize = 64;

/// Serialize an outpoint key into a caller-supplied stack buffer and
/// return the populated slice, avoiding per-key heap allocations in
/// batched UTXO database reads and flushes.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "2 + 32 + at most 10 + at most 5 = 49 <= MAX_OUTPOINT_KEY_LEN"
)]
pub(crate) fn outpoint_key_into<'a>(
    outpoint: &OutPoint,
    buf: &'a mut [u8; MAX_OUTPOINT_KEY_LEN],
) -> &'a [u8] {
    let tree = outpoint.tree as u64;
    let idx = u64::from(outpoint.index);
    buf[..2].copy_from_slice(&UTXO_PREFIX_UTXO_SET);
    let mut offset = UTXO_PREFIX_UTXO_SET.len();
    buf[offset..offset + HASH_SIZE].copy_from_slice(&outpoint.hash.0);
    offset += HASH_SIZE;
    offset += put_vlq(&mut buf[offset..], tree);
    offset += put_vlq(&mut buf[offset..], idx);
    &buf[..offset]
}

/// The key for an outpoint in the UTXO set (dcrd `outpointKey`):
/// prefix || hash || VLQ(tree) || VLQ(index).
pub fn outpoint_key(outpoint: &OutPoint) -> Vec<u8> {
    let mut buf = [0u8; MAX_OUTPOINT_KEY_LEN];
    outpoint_key_into(outpoint, &mut buf).to_vec()
}

/// Decode an outpoint key back into an outpoint (dcrd
/// `decodeOutpointKey`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "offset is the 2-byte prefix and 32-byte hash, checked against serialized.len() above, plus bytes read from serialized, so offset <= serialized.len()"
)]
pub fn decode_outpoint_key(serialized: &[u8]) -> Result<OutPoint, Error> {
    if UTXO_PREFIX_UTXO_SET.len() + HASH_SIZE >= serialized.len() {
        return Err(deserialize_error(
            "unexpected length for serialized outpoint key",
        ));
    }

    // Deserialize the hash.
    let mut offset = UTXO_PREFIX_UTXO_SET.len();
    let mut hash = [0u8; HASH_SIZE];
    hash.copy_from_slice(&serialized[offset..offset + HASH_SIZE]);
    offset += HASH_SIZE;

    // Deserialize the tree.
    let (tree, bytes_read) = deserialize_vlq(&serialized[offset..]);
    offset += bytes_read;
    if offset >= serialized.len() {
        return Err(deserialize_error("unexpected end of data after tree"));
    }

    // Deserialize the index.
    let (idx, _) = deserialize_vlq(&serialized[offset..]);

    Ok(OutPoint {
        hash: Hash(hash),
        index: idx as u32,
        tree: tree as i8,
    })
}

/// Append a serialized UTXO entry onto `out` without clearing existing bytes;
/// returns `false` (leaving `out` unchanged) when the entry is spent.
pub fn append_serialized_utxo_entry(entry: &UtxoEntry, out: &mut Vec<u8>) -> bool {
    if entry.is_spent() {
        return false;
    }

    const HAS_AMOUNT: bool = true;
    let mut flags = entry.transaction_type() << 2;
    if entry.is_coin_base() {
        flags |= 1 << 0;
    }
    if entry.has_expiry() {
        flags |= 1 << 1;
    }

    append_vlq(out, u64::from(entry.block_height));
    append_vlq(out, u64::from(entry.block_index));
    append_vlq(out, u64::from(flags));
    append_compressed_tx_out(
        out,
        entry.amount as u64,
        entry.script_version,
        &entry.pk_script,
        HAS_AMOUNT,
    );
    if let Some(min_outs) = entry.ticket_minimal_outputs_data() {
        out.extend_from_slice(min_outs);
    }
    true
}

/// Serialize a UTXO entry into a caller-supplied reusable byte buffer,
/// clearing any previous contents; returns `false` (leaving `out` empty)
/// when the entry is spent.
pub fn serialize_utxo_entry_into(entry: &UtxoEntry, out: &mut Vec<u8>) -> bool {
    out.clear();
    append_serialized_utxo_entry(entry, out)
}

/// Serialize a UTXO entry for storage; a spent entry serializes to
/// `None` (dcrd `serializeUtxoEntry`, which returns nil).
pub fn serialize_utxo_entry(entry: &UtxoEntry) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    serialize_utxo_entry_into(entry, &mut out).then_some(out)
}

/// The number of bytes the serialized minimal outputs at the front of
/// the data occupy (dcrd chainio.go
/// `readDeserializeSizeOfMinimalOutputs`).
pub fn read_deserialize_size_of_minimal_outputs(serialized: &[u8]) -> Result<usize, Error> {
    let (num_outputs, mut offset) = deserialize_vlq(serialized);
    if offset == 0 {
        return Err(deserialize_error(
            "unexpected end of data during decoding (num outputs)",
        ));
    }

    #[allow(
        clippy::arithmetic_side_effects,
        reason = "offset <= serialized.len(): each step adds bytes read from serialized[offset..] or a script size checked against its length"
    )]
    for _ in 0..num_outputs as i64 {
        // Amount.
        let (_, bytes_read) = deserialize_vlq(&serialized[offset..]);
        if bytes_read == 0 {
            return Err(deserialize_error(
                "unexpected end of data during decoding (output amount)",
            ));
        }
        offset += bytes_read;

        // Script version.
        let (_, bytes_read) = deserialize_vlq(&serialized[offset..]);
        if bytes_read == 0 {
            return Err(deserialize_error(
                "unexpected end of data during decoding (output script version)",
            ));
        }
        offset += bytes_read;

        // Script size and script.
        let (script_size, bytes_read) = deserialize_vlq(&serialized[offset..]);
        if bytes_read == 0 {
            return Err(deserialize_error(
                "unexpected end of data during decoding (output script size)",
            ));
        }
        offset += bytes_read;
        if (serialized[offset..].len() as u64) < script_size {
            return Err(deserialize_error(
                "unexpected end of data during decoding (output script)",
            ));
        }
        offset += script_size as usize;
    }

    Ok(offset)
}

/// Decode a UTXO entry from its serialized form; the output index of
/// the outpoint the entry belongs to determines whether a ticket
/// minimal outputs tail is expected (dcrd `deserializeUtxoEntry`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "offset counts bytes read from serialized, so offset <= serialized.len(), and sz is at most serialized[offset..].len()"
)]
pub fn deserialize_utxo_entry(serialized: &[u8], tx_out_index: u32) -> Result<UtxoEntry, Error> {
    // Deserialize the block height.
    let (block_height, bytes_read) = deserialize_vlq(serialized);
    let mut offset = bytes_read;
    if offset >= serialized.len() {
        return Err(deserialize_error("unexpected end of data after height"));
    }

    // Deserialize the block index.
    let (block_index, bytes_read) = deserialize_vlq(&serialized[offset..]);
    offset += bytes_read;
    if offset >= serialized.len() {
        return Err(deserialize_error("unexpected end of data after index"));
    }

    // Deserialize the flags.
    let (flags, bytes_read) = deserialize_vlq(&serialized[offset..]);
    offset += bytes_read;
    if offset >= serialized.len() {
        return Err(deserialize_error("unexpected end of data after flags"));
    }
    let (is_coin_base, has_expiry, tx_type_bits) = crate::compress::decode_flags(flags as u8);

    // Decode the compressed unspent transaction output.
    let (amount, script_version, script, bytes_read) =
        decode_compressed_tx_out_script(&serialized[offset..], true)
            .map_err(|e| deserialize_error(alloc::format!("unable to decode utxo: {e}")))?;
    offset += bytes_read;

    let mut entry = UtxoEntry {
        amount,
        pk_script: script,
        ticket_min_outs: None,
        block_height: block_height as u32,
        block_index: block_index as u32,
        script_version,
        state: 0,
        packed_flags: {
            // Same layout as the serialized flags; re-encode via the
            // entry flag encoder to mirror dcrd.
            let mut b = tx_type_bits << 2;
            if is_coin_base {
                b |= 1 << 0;
            }
            if has_expiry {
                b |= 1 << 1;
            }
            b
        },
    };

    // Copy the minimal outputs tail when this is a ticket submission
    // output.
    if is_ticket_submission_output(tx_type_bits, tx_out_index) {
        let sz = read_deserialize_size_of_minimal_outputs(&serialized[offset..]).map_err(|e| {
            deserialize_error(alloc::format!("unable to decode ticket outputs: {e}"))
        })?;
        entry.ticket_min_outs = Some(alloc::sync::Arc::new(
            serialized[offset..offset + sz].into(),
        ));
    }

    Ok(entry)
}

/// Validate a serialized UTXO entry and return only its output amount,
/// avoiding `PkScript` and ticket-minimal-outputs heap allocations during
/// full-set walks (`gettxoutsetinfo`).  Every corruption check matches
/// [`deserialize_utxo_entry`] identically.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "offset counts bytes read from serialized, so offset <= serialized.len()"
)]
pub(crate) fn deserialize_utxo_entry_amount_only(
    serialized: &[u8],
    tx_out_index: u32,
) -> Result<i64, Error> {
    let (_block_height, bytes_read) = deserialize_vlq(serialized);
    let mut offset = bytes_read;
    if offset >= serialized.len() {
        return Err(deserialize_error("unexpected end of data after height"));
    }

    let (_block_index, bytes_read) = deserialize_vlq(&serialized[offset..]);
    offset += bytes_read;
    if offset >= serialized.len() {
        return Err(deserialize_error("unexpected end of data after index"));
    }

    let (flags, bytes_read) = deserialize_vlq(&serialized[offset..]);
    offset += bytes_read;
    if offset >= serialized.len() {
        return Err(deserialize_error("unexpected end of data after flags"));
    }
    let (_, _, tx_type_bits) = crate::compress::decode_flags(flags as u8);

    let (amount, bytes_read) = decode_compressed_tx_out_amount_only(&serialized[offset..])
        .map_err(|e| deserialize_error(alloc::format!("unable to decode utxo: {e}")))?;
    offset += bytes_read;

    if is_ticket_submission_output(tx_type_bits, tx_out_index) {
        let _sz = read_deserialize_size_of_minimal_outputs(&serialized[offset..]).map_err(|e| {
            deserialize_error(alloc::format!("unable to decode ticket outputs: {e}"))
        })?;
    }

    Ok(amount)
}

/// The UTXO set state: the block through which the set has been fully
/// flushed (dcrd `UtxoSetState`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoSetState {
    /// The height of the last fully-flushed block.
    pub last_flush_height: u32,
    /// The hash of the last fully-flushed block.
    pub last_flush_hash: Hash,
}

/// Append the serialized UTXO set state onto `out` (dcrd
/// `serializeUtxoSetState`): VLQ(height) || hash.
pub fn serialize_utxo_set_state_into(state: &UtxoSetState, out: &mut Vec<u8>) {
    append_vlq(out, u64::from(state.last_flush_height));
    out.extend_from_slice(&state.last_flush_hash.0);
}

/// Serialize the UTXO set state (dcrd `serializeUtxoSetState`):
/// VLQ(height) || hash.
pub fn serialize_utxo_set_state(state: &UtxoSetState) -> Vec<u8> {
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "a u32 VLQ is at most 5 bytes, plus the 32-byte hash"
    )]
    let size = serialize_size_vlq(u64::from(state.last_flush_height)) + HASH_SIZE;
    let mut serialized = Vec::with_capacity(size);
    serialize_utxo_set_state_into(state, &mut serialized);
    serialized
}

/// Deserialize the UTXO set state (dcrd `deserializeUtxoSetState`).
pub fn deserialize_utxo_set_state(serialized: &[u8]) -> Result<UtxoSetState, Error> {
    // Deserialize the block height.
    let (block_height, bytes_read) = deserialize_vlq(serialized);
    let offset = bytes_read;
    if offset >= serialized.len() {
        return Err(deserialize_error("unexpected end of data after height"));
    }

    // Deserialize the hash.
    if serialized[offset..].len() != HASH_SIZE {
        return Err(deserialize_error("unexpected length for serialized hash"));
    }
    let mut hash = [0u8; HASH_SIZE];
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "serialized[offset..].len() == HASH_SIZE was checked above, so offset + HASH_SIZE == serialized.len()"
    )]
    hash.copy_from_slice(&serialized[offset..offset + HASH_SIZE]);

    Ok(UtxoSetState {
        last_flush_height: block_height as u32,
        last_flush_hash: Hash(hash),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// dcrd loops `i < int(numOutputs)`, so a stored output count of 2^63
    /// or more converts to a negative `int` and no outputs are read: the
    /// size is just the count's VLQ, and the entry keeps that tail.
    #[test]
    fn minimal_outputs_count_above_i64_max_reads_no_outputs() {
        for count in [1u64 << 63, u64::MAX] {
            let mut tail = vec![0u8; serialize_size_vlq(count)];
            let n = put_vlq(&mut tail, count);
            assert_eq!(read_deserialize_size_of_minimal_outputs(&tail), Ok(n));

            // Height 0, index 0, ticket purchase flags, a zero amount,
            // script version 0 and an empty general-format script.
            let mut row = vec![0x00, 0x00, 0x04, 0x00, 0x00, 0x40];
            row.extend_from_slice(&tail);
            let entry = deserialize_utxo_entry(&row, 0).expect("decodes like dcrd");
            assert_eq!(entry.ticket_minimal_outputs_data(), Some(tail.as_slice()));
        }

        // A count below 2^63 still reads its outputs.
        assert!(read_deserialize_size_of_minimal_outputs(&[0x01]).is_err());
    }
}
