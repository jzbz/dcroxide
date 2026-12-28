// SPDX-License-Identifier: ISC
//! Decred P2P wire protocol types and codecs, mirroring dcrd's `wire`
//! package at master `fb1f4b70` (the parity pin; wire protocol 12).
//! Its code changes since the earlier `452c1a6c` target are
//! `SerializeSize` on every message, ported as
//! [`Message::serialize_size`], the refusal of a negative outpoint
//! tree (`3dde63a8`, `ErrNegativeTxTree`), ported as [`read_out_point`]
//! and [`write_out_point`], and the refusal of an empty `mixdcnet`
//! message at decode (`047522e2`, `ErrInvalidMsg`) on [`MsgMixDCNet`].
//!
//! Implemented: variable-length integers, transactions ([`MsgTx`])
//! with all three serialization types, their BLAKE-256 hashes and the
//! offsets of their output scripts ([`MsgTx::pk_script_locs`]), the
//! 180-byte [`BlockHeader`], and all 41 protocol-12 message types
//! behind the [`Message`] enum, with the framing that carries them.
//!
//! # Decoding model
//!
//! dcrd decodes from `io.Reader`s; this crate decodes from byte slices via
//! [`Cursor`], which is equivalent for length-prefixed P2P messages and for
//! stored data. Like dcrd's `Deserialize`/`FromBytes`, decoding does **not**
//! reject trailing bytes; `from_bytes` constructors return the number of
//! bytes consumed so callers can enforce their own framing.
//!
//! The serialized types re-encode canonically: varints, [`MsgTx`] and
//! [`BlockHeader`] reproduce exactly the bytes they consumed (dcrd rejects
//! non-canonical varints), pinned by the proptests in
//! `tests/codec_properties.rs`, the `MsgTx` arm of
//! `tests/oracle_differential.rs`, and the `wire_msgtx_decode` /
//! `wire_blockheader_decode` fuzz targets.
//!
//! Whole P2P frames do **not** obey that law, here or in dcrd.
//! [`MsgVersion`] stops decoding when the payload runs out but always
//! encodes every field, so a short but valid `version` frame re-encodes
//! longer than it arrived, and its relay flag accepts any non-zero byte
//! and re-encodes as `0x01`.  The frame-level fuzz targets
//! therefore assert canonical-form stability instead: whatever the
//! encoder produces decodes back to an equal message, consuming exactly
//! what was written.

#![cfg_attr(not(test), no_std)]
// This crate holds no hashed containers: every map and set in it is
// ordered.  That is a property worth keeping rather than rediscovering
// -- iteration order over a consensus structure must not depend on a
// per-process hash seed.  Denied here rather than workspace-wide
// because the P2P, RPC and mixing crates legitimately hash (see
// ADR-0008); note the lint fires only on `for` loops.
#![deny(clippy::iter_over_hash_type)]

extern crate alloc;
// The counter of hashed headers is a thread-local.
#[cfg(feature = "count-header-hashes")]
extern crate std;

mod blockheader;
mod cursor;
mod error;
mod invvect;
mod message;
mod msg_cf;
mod msg_control;
mod msg_data;
mod msg_mix;
mod msgtx;
mod netaddress;
mod protocol;
mod varint;

#[cfg(any(test, feature = "count-header-hashes"))]
pub use blockheader::header_hashes_on_this_thread;
pub use blockheader::{BlockHeader, MAX_BLOCK_HEADER_PAYLOAD};
pub use cursor::Cursor;
pub use error::{MessageText, WireError};
pub use invvect::{InvType, InvVect, MAX_INV_PER_MSG};
pub use message::{
    COMMAND_SIZE, MESSAGE_HEADER_SIZE, Message, MessageHeader, ParsedHeader,
    decode_message_payload, decode_message_payload_prefix, read_message, read_message_header,
    read_message_header_parsed, read_message_payload, write_message,
};
pub use msg_cf::{
    FilterType, MAX_CFHEADERS_PER_MSG, MAX_CFILTER_DATA_SIZE, MAX_CFILTERS_V2_PER_BATCH,
    MAX_FILTER_TYPES_PER_MSG, MAX_HEADER_PROOF_HASHES, MsgCFHeaders, MsgCFTypes, MsgCFilter,
    MsgCFilterV2, MsgCFiltersV2, MsgGetCFHeaders, MsgGetCFilter, MsgGetCFilterV2, MsgGetCFsV2,
};
pub use msg_control::{
    MAX_ADDR_PER_MSG, MAX_ADDR_PER_V2_MSG, MAX_USER_AGENT_LEN, MsgAddr, MsgAddrV2, MsgFeeFilter,
    MsgPing, MsgPong, MsgReject, MsgVersion, RejectCode,
};
pub use msg_data::{
    BlockLocator, INIT_STATE_HEAD_BLOCK_VOTES, INIT_STATE_HEAD_BLOCKS, INIT_STATE_TSPENDS,
    MAX_BLOCK_HEADERS_PER_MSG, MAX_BLOCK_LOCATORS_PER_MSG, MAX_BLOCK_PAYLOAD, MAX_BLOCK_PAYLOAD_V3,
    MAX_INIT_STATE_TYPE_LEN, MAX_INIT_STATE_TYPES, MAX_IS_BLOCKS_AT_HEAD_PER_MSG,
    MAX_IS_TSPENDS_AT_HEAD_PER_MSG, MAX_IS_VOTES_AT_HEAD_PER_MSG, MAX_MS_BLOCKS_AT_HEAD_PER_MSG,
    MAX_MS_VOTES_AT_HEAD_PER_MSG, MsgBlock, MsgGetBlocks, MsgGetData, MsgGetHeaders,
    MsgGetInitState, MsgHeaders, MsgInitState, MsgInv, MsgMiningState, MsgNotFound,
    max_tx_per_tx_tree,
};
pub use msg_mix::{
    MAX_MIX_FIELD_VAL_LEN, MAX_MIX_MCOUNT, MAX_MIX_PAIR_REQ_SCRIPT_CLASS_LEN,
    MAX_MIX_PAIR_REQ_UTXO_PUB_KEY_LEN, MAX_MIX_PAIR_REQ_UTXO_SCRIPT_LEN,
    MAX_MIX_PAIR_REQ_UTXO_SIGNATURE_LEN, MAX_MIX_PAIR_REQ_UTXOS, MAX_MIX_PEERS, MIX_MSG_SIZE,
    MixPairReqUTXO, MixVect, MsgMixCiphertexts, MsgMixConfirm, MsgMixDCNet, MsgMixFactoredPoly,
    MsgMixKeyExchange, MsgMixPairReq, MsgMixSecrets, MsgMixSlotReserve,
};
pub use msgtx::{
    DEFAULT_PK_SCRIPT_VERSION, MAX_PREV_OUT_INDEX, MAX_TX_IN_PER_MESSAGE, MAX_TX_IN_SEQUENCE_NUM,
    MAX_TX_OUT_PER_MESSAGE, MsgTx, NO_EXPIRY_VALUE, NULL_BLOCK_HEIGHT, NULL_BLOCK_INDEX,
    NULL_VALUE_IN, OutPoint, PkScriptLocs, SEQUENCE_LOCK_TIME_DISABLED,
    SEQUENCE_LOCK_TIME_GRANULARITY, SEQUENCE_LOCK_TIME_IS_SECONDS, SEQUENCE_LOCK_TIME_MASK,
    TX_TREE_REGULAR, TX_TREE_STAKE, TX_TREE_UNKNOWN, TX_VERSION, TxIn, TxOut, TxSerializeType,
    read_out_point, write_out_point,
};
pub use netaddress::{
    MAX_NET_ADDRESS_PAYLOAD, MAX_NET_ADDRESS_PAYLOAD_V2, NetAddress, NetAddressType, NetAddressV2,
};
pub use protocol::{
    ADDR_V2_VERSION, BATCHED_CFILTERS_V2_VERSION, CFILTER_V2_VERSION, CurrencyNet,
    FEE_FILTER_VERSION, INIT_STATE_VERSION, INITIAL_PROTOCOL_VERSION, MAX_BLOCK_SIZE_VERSION,
    MIX_VERSION, NODE_BLOOM_VERSION, NODE_CF_VERSION, PROTOCOL_VERSION, REMOVE_REJECT_VERSION,
    SEND_HEADERS_VERSION, ServiceFlag,
};
pub use varint::{read_var_int, var_int_serialize_size, write_var_int};

/// The maximum bytes a message can be regardless of other individual limits
/// imposed by messages themselves (32 MiB), matching dcrd
/// `wire.MaxMessagePayload`.
pub const MAX_MESSAGE_PAYLOAD: u64 = 1024 * 1024 * 32;
