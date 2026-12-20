// SPDX-License-Identifier: ISC
//! Property tests for the codec laws (project brief §7 layer 2):
//! `encode(decode(bytes)) == consumed prefix` and decode-never-panics for
//! arbitrary input, plus varint round-trips, and the law of
//! `MsgTx::pk_script_locs`: each output's script is the bytes at its
//! offset. These run without the oracle, so they hold on machines without
//! a Go toolchain too.

// Test-harness arithmetic over offsets within in-memory serializations.
#![allow(clippy::arithmetic_side_effects)]

use proptest::prelude::*;

use dcroxide_wire::{
    BlockHeader, Cursor, MsgTx, OutPoint, TxIn, TxOut, TxSerializeType, read_var_int,
    var_int_serialize_size, write_var_int,
};

/// An input with every field drawn.
fn arb_tx_in() -> impl Strategy<Value = TxIn> {
    (
        any::<[u8; 32]>(),
        any::<u32>(),
        0i8..=i8::MAX,
        any::<u32>(),
        any::<i64>(),
        any::<u32>(),
        any::<u32>(),
        proptest::collection::vec(any::<u8>(), 0..40),
    )
        .prop_map(
            |(hash, index, tree, sequence, value_in, block_height, block_index, sig)| TxIn {
                previous_out_point: OutPoint {
                    hash: dcroxide_chainhash::Hash(hash),
                    index,
                    tree,
                },
                sequence,
                value_in,
                block_height,
                block_index,
                signature_script: sig,
            },
        )
}

/// An output whose script is short, or as long as a one-byte script
/// length allows and just past it.
fn arb_tx_out() -> impl Strategy<Value = TxOut> {
    let len = prop_oneof![4 => 0usize..40, 1 => 0xfa_usize..0x102];
    (
        any::<i64>(),
        any::<u16>(),
        len.prop_flat_map(|n| proptest::collection::vec(any::<u8>(), n)),
    )
        .prop_map(|(value, version, pk_script)| TxOut {
            value,
            version,
            pk_script,
        })
}

/// A transaction of any serialization type whose input and output counts
/// are small or straddle the one-byte varint's last value.
fn arb_tx() -> impl Strategy<Value = MsgTx> {
    let count = || prop_oneof![8 => 0usize..6, 1 => 0xfb_usize..0xff];
    (
        0u16..3,
        any::<u16>(),
        count().prop_flat_map(|n| proptest::collection::vec(arb_tx_in(), n)),
        count().prop_flat_map(|n| proptest::collection::vec(arb_tx_out(), n)),
        any::<u32>(),
        any::<u32>(),
    )
        .prop_map(|(ser, version, tx_in, tx_out, lock_time, expiry)| MsgTx {
            ser_type: TxSerializeType::from_u16(ser).expect("0, 1 or 2"),
            version,
            tx_in,
            tx_out,
            lock_time,
            expiry,
        })
}

proptest! {
    // A case can serialize 254 inputs and 254 outputs of up to 257 bytes
    // several times; fewer cases than the default 256 keep the debug build
    // quick.
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// In both serializations that carry outputs, each output's script is
    /// the bytes at its offset, the offsets rise by at least an output's
    /// smallest encoding, and the last script ends where the lock time
    /// begins; the offsets do not depend on the serialization type, and
    /// the iterator yields the list.
    #[test]
    fn pk_script_locs_locate_each_script(tx in arb_tx()) {
        let locs = tx.pk_script_locs();
        prop_assert_eq!(locs.len(), tx.tx_out.len());
        prop_assert_eq!(tx.pk_script_locs_iter().collect::<Vec<_>>(), locs.clone());
        let mut typed = tx.clone();
        for ser_type in [TxSerializeType::Full, TxSerializeType::NoWitness] {
            typed.ser_type = ser_type;
            prop_assert_eq!(typed.pk_script_locs(), locs.clone());
            let bytes = typed.serialize();
            for (&loc, out) in locs.iter().zip(&tx.tx_out) {
                let end = loc + out.pk_script.len();
                prop_assert_eq!(&bytes[loc..end], out.pk_script.as_slice());
            }
            for (pair, out) in locs.windows(2).zip(&tx.tx_out) {
                prop_assert!(pair[0] + out.pk_script.len() + 11 <= pair[1]);
            }
        }
        // `typed` is now the prefix serialization.
        if let (Some(&loc), Some(out)) = (locs.last(), tx.tx_out.last()) {
            prop_assert_eq!(loc + out.pk_script.len(), typed.serialize_size() - 8);
        }
    }

    /// A decoded transaction finds its scripts at its offsets in the very
    /// bytes it was decoded from, trailing bytes after it included; a
    /// witness-only decode has no outputs and no offsets.
    #[test]
    fn pk_script_locs_index_the_decoded_bytes(
        tx in arb_tx(),
        trailing in proptest::collection::vec(any::<u8>(), 0..8),
    ) {
        let mut bytes = tx.serialize();
        bytes.extend_from_slice(&trailing);
        let (decoded, consumed) = MsgTx::from_bytes(&bytes).expect("decodes");
        prop_assert_eq!(consumed, bytes.len() - trailing.len());
        let locs = decoded.pk_script_locs();
        if tx.ser_type == TxSerializeType::OnlyWitness {
            prop_assert!(locs.is_empty());
        }
        prop_assert_eq!(locs.len(), decoded.tx_out.len());
        for (&loc, out) in locs.iter().zip(&decoded.tx_out) {
            prop_assert_eq!(&bytes[loc..loc + out.pk_script.len()], out.pk_script.as_slice());
        }
    }
}

proptest! {
    #[test]
    fn varint_round_trip(val in any::<u64>()) {
        let mut buf = Vec::new();
        write_var_int(&mut buf, val);
        prop_assert_eq!(buf.len(), var_int_serialize_size(val));
        let mut r = Cursor::new(&buf);
        prop_assert_eq!(read_var_int(&mut r), Ok(val));
        prop_assert_eq!(r.position(), buf.len());
    }

    #[test]
    fn varint_decode_encode_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..10)) {
        let mut r = Cursor::new(&bytes);
        if let Ok(val) = read_var_int(&mut r) {
            let mut buf = Vec::new();
            write_var_int(&mut buf, val);
            // Canonical enforcement means the consumed bytes are exactly the
            // canonical encoding.
            prop_assert_eq!(buf.as_slice(), &bytes[..r.position()]);
        }
    }

    #[test]
    fn msgtx_decode_reencode_is_identity(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok((tx, consumed)) = MsgTx::from_bytes(&bytes) {
            let reencoded = tx.serialize();
            prop_assert_eq!(reencoded.as_slice(), &bytes[..consumed]);
            prop_assert_eq!(tx.serialize_size(), consumed);
            // Hash computation must not panic on any decodable transaction.
            let _ = tx.tx_hash_full();
        }
    }

    #[test]
    fn blockheader_decode_reencode_is_identity(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        if let Ok((header, consumed)) = BlockHeader::from_bytes(&bytes) {
            prop_assert_eq!(consumed, 180);
            let reencoded = header.serialize();
            prop_assert_eq!(&reencoded[..], &bytes[..consumed]);
            let _ = header.block_hash();
        }
    }
}

/// Upstream `047522e2` (retiring QK-0010): a `mixdcnet` frame declaring
/// zero mix vectors is rejected on both decode and encode with
/// `ErrInvalidMsg` (`too few mixed messages [0]`).
#[test]
fn empty_mixdcnet_is_rejected_on_decode_and_encode() {
    use dcroxide_wire::{CurrencyNet, Message, MsgMixDCNet, PROTOCOL_VERSION, write_message};

    // signature(64) + identity(33) + session id(32) + run(4), then a
    // single-byte varint 0 for the mix-vector count, then a varint 0 for
    // the seen-slot-reserve count.
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0u8; 64]);
    payload.extend_from_slice(&[0u8; 33]);
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.push(0); // mix vector count
    payload.push(0); // seen slot reserves count

    let net = CurrencyNet::MAIN_NET;
    let checksum = dcroxide_chainhash::hash_b(&payload);
    let mut frame = Vec::new();
    frame.extend_from_slice(&net.0.to_le_bytes());
    let mut command = [0u8; 12];
    command[.."mixdcnet".len()].copy_from_slice(b"mixdcnet");
    frame.extend_from_slice(&command);
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&checksum[..4]);
    frame.extend_from_slice(&payload);

    let err = dcroxide_wire::read_message(&frame, PROTOCOL_VERSION, net)
        .expect_err("dcrd 047522e2 rejects a zero outer dimension on decode");
    assert!(
        matches!(err, dcroxide_wire::WireError::InvalidMsg(_)),
        "expected dcrd's ErrInvalidMsg identity, got {err:?}"
    );
    assert_eq!(
        err.to_string(),
        "MsgMixDCNet.BtcDecode: too few mixed messages [0]"
    );

    let msg = Message::MixDCNet(MsgMixDCNet {
        signature: [0u8; 64],
        identity: [0u8; 33],
        session_id: [0u8; 32],
        run: 0,
        dc_net: Vec::new(),
        seen_slot_reserves: Vec::new(),
    });
    let err = write_message(&msg, PROTOCOL_VERSION, net)
        .expect_err("dcrd's writeMessageNoSignature rejects mcount == 0");
    assert!(
        matches!(err, dcroxide_wire::WireError::InvalidMsg(_)),
        "expected dcrd's ErrInvalidMsg identity, got {err:?}"
    );
    assert_eq!(
        err.to_string(),
        "MsgMixDCNet.BtcEncode: too few mixed messages [0]"
    );
}

/// An in-memory empty `mixdcnet` still hashes, because dcrd's hasher
/// path skips the checks the wire path enforces (RVW-002).
///
/// `writeMessageNoSignature` gates its structural checks on the
/// destination not being a `hash.Hash` (`msgmixdcnet.go:130-145`), and
/// `WriteHash` discards the error it could not produce anyway
/// (`:113-117`).
#[test]
fn an_empty_mixdcnet_hashes_even_though_it_cannot_be_re_encoded() {
    use dcroxide_wire::{CurrencyNet, Message, MsgMixDCNet, PROTOCOL_VERSION, write_message};

    let mut payload = Vec::new();
    payload.extend_from_slice(&[0u8; 64]);
    payload.extend_from_slice(&[0u8; 33]);
    payload.extend_from_slice(&[0u8; 32]);
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.push(0); // mix vector count
    payload.push(0); // seen slot reserves count

    let net = CurrencyNet::MAIN_NET;
    let dcnet = MsgMixDCNet {
        signature: [0u8; 64],
        identity: [0u8; 33],
        session_id: [0u8; 32],
        run: 0,
        dc_net: Vec::new(),
        seen_slot_reserves: Vec::new(),
    };
    let msg = Message::MixDCNet(dcnet.clone());

    // dcrd hashes exactly the bytes it would have written.
    let hash = dcnet
        .mix_hash()
        .expect("the hasher path has no checks to fail");
    assert_eq!(
        hash.0,
        dcroxide_crypto::blake256::sum256(&payload),
        "the identity hash must be taken over the message's own bytes",
    );

    // And the signed-data preimage, which shares the same mode.
    let signed = dcnet
        .signed_data()
        .expect("the signed-data path has no checks to fail either");
    assert!(
        signed.ends_with(&payload[64..]),
        "the preimage must carry the message bytes after the signature",
    );

    // The wire path still refuses it.
    assert!(
        write_message(&msg, PROTOCOL_VERSION, net).is_err(),
        "relaying it would send a message dcrd drops",
    );
}
