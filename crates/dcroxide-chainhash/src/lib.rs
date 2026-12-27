// SPDX-License-Identifier: ISC
//! The Decred chain hash type, mirroring dcrd's `chaincfg/chainhash` package
//! (module version v1.0.5).
//!
//! A [`Hash`](struct@Hash) is 32 bytes stored in "natural" (internal) byte order and
//! displayed/parsed as the hexadecimal string of the *byte-reversed* value,
//! exactly like dcrd (and Bitcoin) block/transaction hashes.
//!
//! Parsing reproduces dcrd's `NewHashFromStr` behavior bug-for-bug, including
//! its quirk: strings shorter than 64 characters are accepted, and the
//! missing characters are treated as leading zeros of the displayed form
//! (which become trailing zero bytes of the stored hash).

#![cfg_attr(not(test), no_std)]
// This crate holds no hashed containers: every map and set in it is
// ordered.  That is a property worth keeping rather than rediscovering
// -- iteration order over a consensus structure must not depend on a
// per-process hash seed.  Denied here rather than workspace-wide
// because the P2P, RPC and mixing crates legitimately hash (see
// ADR-0008); note the lint fires only on `for` loops.
#![deny(clippy::iter_over_hash_type)]

use core::fmt;
use core::str::FromStr;

/// The size of a [`Hash`](struct@Hash) in bytes.
pub const HASH_SIZE: usize = 32;

/// The maximum length of a hash string (`HASH_SIZE * 2`).
pub const MAX_HASH_STRING_SIZE: usize = HASH_SIZE * 2;

/// The block size in bytes of the hash algorithm (BLAKE-256).
pub const HASH_BLOCK_SIZE: usize = 64;

/// Error returned when parsing a hash string fails.
///
/// Mirrors the two failure modes of dcrd's `chainhash.Decode`:
/// `ErrHashStrSize` and Go's `hex.InvalidByteError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashError {
    /// The string exceeds [`MAX_HASH_STRING_SIZE`] characters.
    StrSize,
    /// The string contains a byte that is not a hexadecimal digit.
    /// Carries the first offending byte, like Go's `hex.InvalidByteError`.
    InvalidHexByte(u8),
}

impl fmt::Display for HashError {
    /// dcrd's texts: `ErrHashStrSize`, and Go's `hex.InvalidByteError`
    /// (`encoding/hex: invalid byte: %#U`), which `chainhash.Decode`
    /// returns unwrapped.  The `%#U` verb writes `U+%04X` and then the
    /// character between single quotes, raw and unescaped, only when
    /// `strconv.IsPrint` accepts it; over the Latin-1 range a byte
    /// covers, that is space through `~` and U+00A1 through U+00FF
    /// except the soft hyphen U+00AD.  Rust's char `Debug` is no
    /// stand-in: it escapes `'` and `\` and quotes the control
    /// characters Go leaves bare.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashError::StrSize => {
                write!(f, "max hash string length is {MAX_HASH_STRING_SIZE} bytes")
            }
            HashError::InvalidHexByte(b) => {
                write!(f, "encoding/hex: invalid byte: U+{b:04X}")?;
                if (0x20..=0x7e).contains(b) || (*b >= 0xa1 && *b != 0xad) {
                    write!(f, " '{}'", char::from(*b))?;
                }
                Ok(())
            }
        }
    }
}

impl core::error::Error for HashError {}

/// A 32-byte hash in natural byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
pub struct Hash(pub [u8; HASH_SIZE]);

impl Hash {
    /// The all-zero hash.
    pub const ZERO: Hash = Hash([0u8; HASH_SIZE]);

    /// Construct from a byte slice; errors unless it is exactly 32 bytes
    /// (dcrd `NewHash`/`SetBytes` semantics, minus the pointer plumbing).
    pub fn new(bytes: &[u8]) -> Result<Hash, InvalidHashLen> {
        if bytes.len() != HASH_SIZE {
            return Err(InvalidHashLen(bytes.len()));
        }
        let mut h = [0u8; HASH_SIZE];
        h.copy_from_slice(bytes);
        Ok(Hash(h))
    }

    /// The bytes in natural order.
    pub fn as_bytes(&self) -> &[u8; HASH_SIZE] {
        &self.0
    }
}

/// Error for byte-slice constructors of the wrong length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidHashLen(pub usize);

impl fmt::Display for InvalidHashLen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid hash length of {}, want {}", self.0, HASH_SIZE)
    }
}

impl core::error::Error for InvalidHashLen {}

impl From<[u8; HASH_SIZE]> for Hash {
    fn from(b: [u8; HASH_SIZE]) -> Hash {
        Hash(b)
    }
}

impl AsRef<[u8]> for Hash {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Hash {
    /// The hexadecimal string of the byte-reversed hash, like dcrd's
    /// `Hash.String`.
    ///
    /// The digits are encoded from a table into one stack buffer and
    /// written once, rather than formatting 32 bytes through `write!`
    /// one at a time: RPC and websocket replies render every hash they
    /// list through here.  The buffer goes out through `pad`, so width
    /// and precision apply to the whole string the way Go's `%s` and
    /// `%v` apply them to a `Stringer`'s result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0u8; MAX_HASH_STRING_SIZE];
        let (pairs, _) = buf.as_chunks_mut::<2>();
        for (out, b) in pairs.iter_mut().zip(self.0.iter().rev()) {
            *out = [
                HEX_DIGITS[usize::from(b >> 4)],
                HEX_DIGITS[usize::from(b & 0x0f)],
            ];
        }
        f.pad(core::str::from_utf8(&buf).expect("hex digits are ASCII"))
    }
}

/// Value of a hex digit, or an error carrying the offending byte.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "each arm's range pattern puts b at or above the value subtracted, so b - b'0' \
              <= 9 and b - b'a' + 10, b - b'A' + 10 <= 15"
)]
fn hex_digit(b: u8) -> Result<u8, HashError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(HashError::InvalidHexByte(b)),
    }
}

impl FromStr for Hash {
    type Err = HashError;

    /// Parse the hexadecimal string of a byte-reversed hash, reproducing
    /// dcrd's `chainhash.Decode` exactly:
    ///
    /// - more than 64 characters is an error;
    /// - an odd-length string is treated as having a leading `'0'`;
    /// - shorter strings decode as if left-padded with zeros (so the missing
    ///   bytes become trailing zeros of the stored hash);
    /// - the first non-hex byte (scanning left to right through the padded
    ///   string) is reported, matching Go's `hex.InvalidByteError`.
    fn from_str(s: &str) -> Result<Hash, HashError> {
        if s.len() > MAX_HASH_STRING_SIZE {
            return Err(HashError::StrSize);
        }

        // Decode into the tail of a zeroed buffer holding the displayed
        // (reversed) byte order, implicitly left-padding short strings.
        let src = s.as_bytes();
        let mut reversed = [0u8; HASH_SIZE];
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "src.len() <= MAX_HASH_STRING_SIZE = 64 is checked above, so the sum is <= 64"
        )]
        let padded_len = src.len() + (src.len() % 2);
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "padded_len <= 64 (even, and src.len() <= 64), so padded_len / 2 <= HASH_SIZE"
        )]
        let mut out = HASH_SIZE - padded_len / 2;

        let mut iter = src.iter().copied();
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "the store to reversed[out] is bounds-checked, so out < HASH_SIZE"
        )]
        if !src.len().is_multiple_of(2) {
            // Odd length: dcrd prepends '0', so the first digit is a full
            // byte's low nibble. Go's hex.Decode checks the high nibble ('0',
            // always valid) before the low one, so error order is preserved.
            let lo = hex_digit(iter.next().expect("non-empty odd-length string"))?;
            reversed[out] = lo;
            out += 1;
        }
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "the store to reversed[out] is bounds-checked, so out < HASH_SIZE"
        )]
        while let Some(hi) = iter.next() {
            let hi = hex_digit(hi)?;
            let lo = hex_digit(iter.next().expect("even remainder"))?;
            reversed[out] = (hi << 4) | lo;
            out += 1;
        }

        // Reverse into natural byte order.
        let mut hash = [0u8; HASH_SIZE];
        for (i, b) in reversed.iter().rev().enumerate() {
            hash[i] = *b;
        }
        Ok(Hash(hash))
    }
}

/// BLAKE-256 of `b` as a byte array (dcrd `chainhash.HashB`/`HashFunc`).
pub fn hash_b(b: &[u8]) -> [u8; HASH_SIZE] {
    dcroxide_crypto::blake256::sum256(b)
}

/// BLAKE-256 of `b` as a [`Hash`](struct@Hash) (dcrd `chainhash.HashH`).
pub fn hash_h(b: &[u8]) -> Hash {
    Hash(dcroxide_crypto::blake256::sum256(b))
}

/// BLAKE-256 of a fixed 36-byte input as a [`Hash`](struct@Hash).
#[inline]
pub fn hash_36(b: &[u8; 36]) -> Hash {
    Hash(dcroxide_crypto::blake256::sum256_36(b))
}

/// BLAKE-256 of a fixed 64-byte input (merkle pair / `tx_hash_full`) as a [`Hash`](struct@Hash).
#[inline]
pub fn hash_64(b: &[u8; 64]) -> Hash {
    Hash(dcroxide_crypto::blake256::sum256_64(b))
}

/// BLAKE-256 of a fixed 68-byte input (`SigHash` preimage) as raw bytes.
#[inline]
pub fn hash_b_68(b: &[u8; 68]) -> [u8; HASH_SIZE] {
    dcroxide_crypto::blake256::sum256_68(b)
}

/// BLAKE-256 of a fixed 188-byte input (`Hash256PRNG` IV) as a [`Hash`](struct@Hash).
#[inline]
pub fn hash_188(b: &[u8; 188]) -> Hash {
    Hash(dcroxide_crypto::blake256::sum256_188(b))
}

/// Number of 64-byte BLAKE-256 compression blocks required for an input of `len` bytes.
#[inline]
pub fn compression_blocks(len: usize) -> usize {
    dcroxide_crypto::blake256::compression_blocks(len)
}

/// BLAKE-256 of eight fixed-size byte arrays simultaneously, returning eight [`struct@Hash`]es.
pub fn hash_array_x8<const N: usize>(inputs: &[[u8; N]; 8]) -> [Hash; 8] {
    dcroxide_crypto::blake256::sum256_array_x8(inputs).map(Hash)
}

/// BLAKE-256 of four fixed-size byte arrays simultaneously, returning four [`struct@Hash`]es.
pub fn hash_array_x4<const N: usize>(inputs: &[[u8; N]; 4]) -> [Hash; 4] {
    dcroxide_crypto::blake256::sum256_array_x4(inputs).map(Hash)
}

/// BLAKE-256 of eight 64-byte pairs simultaneously without staging buffers.
pub fn hash_pairs64_x8(inputs: &[[u8; 64]; 8]) -> [Hash; 8] {
    dcroxide_crypto::blake256::sum256_pairs64_x8(inputs).map(Hash)
}

/// BLAKE-256 of four 64-byte pairs simultaneously without staging buffers.
pub fn hash_pairs64_x4(inputs: &[[u8; 64]; 4]) -> [Hash; 4] {
    dcroxide_crypto::blake256::sum256_pairs64_x4(inputs).map(Hash)
}

/// BLAKE-256 of eight slices that all require `num_blocks` compression blocks.
pub fn hash_equal_blocks_x8(inputs: [&[u8]; 8], num_blocks: usize) -> [Hash; 8] {
    dcroxide_crypto::blake256::sum256_equal_blocks_x8(inputs, num_blocks).map(Hash)
}

/// BLAKE-256 of four slices that all require `num_blocks` compression blocks.
pub fn hash_equal_blocks_x4(inputs: [&[u8]; 4], num_blocks: usize) -> [Hash; 4] {
    dcroxide_crypto::blake256::sum256_equal_blocks_x4(inputs, num_blocks).map(Hash)
}

/// BLAKE-256 of eight arbitrary-length byte slices simultaneously, returning eight [`struct@Hash`]es.
pub fn hash_slices_x8(inputs: [&[u8]; 8]) -> [Hash; 8] {
    dcroxide_crypto::blake256::sum256_slices_x8(inputs).map(Hash)
}

/// BLAKE-256 of four arbitrary-length byte slices simultaneously, returning four [`struct@Hash`]es.
pub fn hash_slices_x4(inputs: [&[u8]; 4]) -> [Hash; 4] {
    dcroxide_crypto::blake256::sum256_slices_x4(inputs).map(Hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test data ported from dcrd chaincfg/chainhash hash_test.go (which, per
    // its own note, intentionally uses Bitcoin-chain values shared with btcd).

    /// Bitcoin mainnet genesis hash (natural byte order).
    const MAINNET_GENESIS: Hash = Hash([
        0x6f, 0xe2, 0x8c, 0x0a, 0xb6, 0xf1, 0xb3, 0x72, 0xc1, 0xa6, 0xa2, 0x46, 0xae, 0x63, 0xf7,
        0x4f, 0x93, 0x1e, 0x83, 0x65, 0xe1, 0x5a, 0x08, 0x9c, 0x68, 0xd6, 0x19, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]);

    #[test]
    fn hash_api() {
        // Hash of block 234439 (string form, short — exercises the quirk).
        let block_hash: Hash = "14a0810ac680a3eb3f82edc878cea25ec41d6b790744e5daeef"
            .parse()
            .expect("parse short hash");

        // Hash of block 234440 as bytes.
        let buf = [
            0x79u8, 0xa6, 0x1a, 0xdb, 0xc6, 0xe5, 0xa2, 0xe1, 0x39, 0xd2, 0x71, 0x3a, 0x54, 0x6e,
            0xc7, 0xc8, 0x75, 0x63, 0x2e, 0x75, 0xf1, 0xdf, 0x9c, 0x3f, 0xa6, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        let hash = Hash::new(&buf).expect("32 bytes");
        assert_eq!(hash.as_bytes(), &buf);
        assert_ne!(hash, block_hash);

        // Wrong-size constructors error.
        assert_eq!(Hash::new(&[0u8; 1]), Err(InvalidHashLen(1)));
        assert_eq!(Hash::new(&[0u8; 33]), Err(InvalidHashLen(33)));
    }

    #[test]
    fn hash_string() {
        // Block 100000 hash.
        let want = "000000000003ba27aa200b1cecaad478d2b00432346c3f1f3986da1afd33e506";
        let hash = Hash([
            0x06, 0xe5, 0x33, 0xfd, 0x1a, 0xda, 0x86, 0x39, 0x1f, 0x3f, 0x6c, 0x34, 0x32, 0x04,
            0xb0, 0xd2, 0x78, 0xd4, 0xaa, 0xec, 0x1c, 0x0b, 0x20, 0xaa, 0x27, 0xba, 0x03, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ]);
        assert_eq!(hash.to_string(), want);
    }

    #[test]
    fn new_hash_from_str() {
        // (input, expected) pairs from dcrd's TestNewHashFromStr.
        let cases: &[(&str, Result<Hash, HashError>)] = &[
            // Genesis hash.
            (
                "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
                Ok(MAINNET_GENESIS),
            ),
            // Genesis hash with stripped leading zeros.
            (
                "19d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
                Ok(MAINNET_GENESIS),
            ),
            // Empty string.
            ("", Ok(Hash::ZERO)),
            // Single digit hash.
            ("1", {
                let mut h = [0u8; HASH_SIZE];
                h[0] = 0x01;
                Ok(Hash(h))
            }),
            // Block 203707 with stripped leading zeros.
            (
                "3264bc2ac36a60840790ba1d475d01367e7c723da941069e9dc",
                Ok(Hash([
                    0xdc, 0xe9, 0x69, 0x10, 0x94, 0xda, 0x23, 0xc7, 0xe7, 0x67, 0x13, 0xd0, 0x75,
                    0xd4, 0xa1, 0x0b, 0x79, 0x40, 0x08, 0xa6, 0x36, 0xac, 0xc2, 0x4b, 0x26, 0x03,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                ])),
            ),
            // Hash string that is too long.
            (
                "01234567890123456789012345678901234567890123456789012345678912345",
                Err(HashError::StrSize),
            ),
            // Hash strings with non-hex chars; the first invalid byte in
            // left-to-right scan order is reported, matching Go hex.Decode.
            ("abcdefg", Err(HashError::InvalidHexByte(b'g'))),
            ("banana", Err(HashError::InvalidHexByte(b'n'))),
        ];

        for (i, (input, want)) in cases.iter().enumerate() {
            assert_eq!(&input.parse::<Hash>(), want, "case {i}: {input:?}");
        }
    }

    /// The error texts are dcrd's (review finding C2-p#2): the
    /// `--assumevalid` startup error prints them as they are.  The
    /// expected strings are Go's `hex.InvalidByteError(b).Error()`.
    #[test]
    fn hash_error_text_is_gos() {
        assert_eq!(
            HashError::StrSize.to_string(),
            "max hash string length is 64 bytes"
        );
        for (b, want) in [
            (b'x', "encoding/hex: invalid byte: U+0078 'x'"),
            (b' ', "encoding/hex: invalid byte: U+0020 ' '"),
            (b'\'', "encoding/hex: invalid byte: U+0027 '''"),
            (b'\\', "encoding/hex: invalid byte: U+005C '\\'"),
            (b'~', "encoding/hex: invalid byte: U+007E '~'"),
            (0x00, "encoding/hex: invalid byte: U+0000"),
            (0x1f, "encoding/hex: invalid byte: U+001F"),
            (0x7f, "encoding/hex: invalid byte: U+007F"),
            (0x80, "encoding/hex: invalid byte: U+0080"),
            (0xa0, "encoding/hex: invalid byte: U+00A0"),
            (0xa1, "encoding/hex: invalid byte: U+00A1 '\u{a1}'"),
            (0xad, "encoding/hex: invalid byte: U+00AD"),
            (0xc3, "encoding/hex: invalid byte: U+00C3 '\u{c3}'"),
            (0xff, "encoding/hex: invalid byte: U+00FF '\u{ff}'"),
        ] {
            assert_eq!(HashError::InvalidHexByte(b).to_string(), want, "{b:#04x}");
        }
        assert_eq!(
            "xyz".parse::<Hash>().unwrap_err().to_string(),
            "encoding/hex: invalid byte: U+0078 'x'"
        );
    }

    /// The table encoder renders exactly what formatting each byte with
    /// `{:02x}` in reverse order renders, over hashes that cover every
    /// byte value in both nibble positions.
    #[test]
    fn display_matches_per_byte_hex() {
        let mut hashes = vec![Hash::ZERO, Hash([0xff; HASH_SIZE])];
        for seed in 0u8..=7 {
            let mut h = [0u8; HASH_SIZE];
            for (i, b) in h.iter_mut().enumerate() {
                *b = seed.wrapping_mul(32).wrapping_add(i as u8);
            }
            hashes.push(Hash(h));
        }
        hashes.push(hash_h(b"display"));
        for h in hashes {
            let want: String = h.0.iter().rev().map(|b| format!("{b:02x}")).collect();
            assert_eq!(h.to_string(), want);
        }
    }

    /// Width and precision apply to the rendered string, as Go's `%s`
    /// and `%v` apply them to `Hash.String`; the per-byte `write!` loop
    /// ignored both.
    #[test]
    fn display_honors_width_and_precision() {
        let h = hash_h(b"padding");
        let hex = h.to_string();
        assert_eq!(format!("{h:>70}"), format!("      {hex}"));
        assert_eq!(format!("{h:<66}|"), format!("{hex}  |"));
        assert_eq!(format!("{h:.8}"), hex[..8]);
        assert_eq!(format!("{h:10}"), hex);
    }

    #[test]
    fn display_parse_round_trip() {
        let h = hash_h(b"round trip");
        let parsed: Hash = h.to_string().parse().expect("parse own display");
        assert_eq!(parsed, h);
    }

    #[test]
    fn hash_funcs_are_blake256() {
        // Canonical BLAKE-256 empty-string digest, natural byte order.
        let want = "716f6e863f744b9ac22c97ec7b76ea5f5908bc5b2f67c61510bfc4751384ea7a";
        let got = hash_b(b"");
        let got_hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got_hex, want);
        assert_eq!(hash_h(b"").0, got);
    }
}
