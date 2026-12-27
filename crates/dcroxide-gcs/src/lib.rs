// SPDX-License-Identifier: ISC
//! Golomb-coded set (GCS) filters, ported from dcrd's `gcs/v4` at the
//! parity pin, master `fb1f4b70` (the package is unchanged since the
//! port's original target, `452c1a6c`): the version 1 and version 2
//! filter formats, matching, serialization, and the DCP0005 version 2
//! block committed filters in [`blockcf2`].
//!
//! SipHash-2-4 comes from the `siphasher` crate, matching the
//! dchest/siphash implementation dcrd links.
//!
//! [`blockcf2`] classifies stake outputs through `dcroxide-stake`, which
//! this crate takes without its `storage` feature, so it reaches neither
//! `dcroxide-database` nor redb: a wallet that links it for filter
//! matching links no part of the node's store. dcrd's package reaches its
//! `database` through `blockchain/stake`; see PARITY.md, the `gcs` row,
//! and ADR-0004's second addendum of 2026-11-19.
//!
//! The crate's one feature, `precomputed-tables`, on by default, turns
//! on the feature of that name of `dcroxide-txscript` and of
//! `dcroxide-stake`, both taken without their defaults: k256's basepoint
//! table for secret generator multiplication, which takes std with it.
//! Nothing here signs, so the feature changes no result; it only passes
//! the choice through. Without it the build needs no std, and CI's
//! no_std job checks the crate that way on `x86_64-unknown-none`
//! (ADR-0004's addendum of 2026-11-20).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
// This crate holds no hashed containers: every map and set in it is
// ordered.  That is a property worth keeping rather than rediscovering
// -- iteration order over a consensus structure must not depend on a
// per-process hash seed.  Denied here rather than workspace-wide
// because the P2P, RPC and mixing crates legitimately hash (see
// ADR-0008); note the lint fires only on `for` loops.
#![deny(clippy::iter_over_hash_type)]

extern crate alloc;

mod bits;
pub mod blockcf2;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::hash::Hasher;

use dcroxide_chainhash::{HASH_SIZE, Hash, hash_h};
use dcroxide_wire::{Cursor, read_var_int, var_int_serialize_size, write_var_int};
use siphasher::sip::SipHasher24;

use bits::{BitReader, BitWriter};

/// The size of the byte array required for key material for the
/// SipHash keyed hash function (dcrd `KeySize`).
pub const KEY_SIZE: usize = 16;

/// The kind of a gcs error; names match dcrd's `ErrorKind` strings.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// The provided number of filter entries exceeds the maximum.
    NTooBig,
    /// The provided fp rate P exceeds the maximum (version 1).
    PTooBig,
    /// The provided Golomb coding bin size B exceeds the maximum.
    BTooBig,
    /// A serialized filter is misserialized.
    Misserialized,
}

impl ErrorKind {
    /// dcrd's name for this error kind.
    pub fn kind_name(self) -> &'static str {
        match self {
            ErrorKind::NTooBig => "ErrNTooBig",
            ErrorKind::PTooBig => "ErrPTooBig",
            ErrorKind::BTooBig => "ErrBTooBig",
            ErrorKind::Misserialized => "ErrMisserialized",
        }
    }
}

/// A gcs error (dcrd `Error`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// The kind of error.
    pub kind: ErrorKind,
    /// The human-readable description.
    pub description: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.description)
    }
}

fn gcs_error(kind: ErrorKind, description: impl Into<String>) -> Error {
    Error {
        kind,
        description: description.into(),
    }
}

/// SipHash-2-4 of the data under the split 128-bit key, matching
/// dchest/siphash `Hash`.
fn siphash(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut hasher = SipHasher24::new_with_keys(k0, k1);
    hasher.write(data);
    hasher.finish()
}

/// Read the final partial SipHash-2-4 block (tail bytes + `(len & 0xff) << 56`).
#[inline(always)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "rem = data.len() & 7 is in 0..=7, so tail indexing is in bounds"
)]
fn siphash_tail_word(data: &[u8]) -> u64 {
    let len = data.len();
    let full = len & !7;
    let rem = len & 7;
    let tail = &data[full..];
    let mut b = ((len as u64) & 0xff) << 56;
    if rem >= 4 {
        b |= u64::from(u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]));
        if rem >= 6 {
            b |= u64::from(u16::from_le_bytes([tail[4], tail[5]])) << 32;
            if rem == 7 {
                b |= u64::from(tail[6]) << 48;
            }
        } else if rem == 5 {
            b |= u64::from(tail[4]) << 32;
        }
    } else {
        if rem >= 2 {
            b |= u64::from(u16::from_le_bytes([tail[0], tail[1]]));
            if rem == 3 {
                b |= u64::from(tail[2]) << 16;
            }
        } else if rem == 1 {
            b |= u64::from(tail[0]);
        }
    }
    b
}

#[inline(always)]
fn add4_u64(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    [
        a[0].wrapping_add(b[0]),
        a[1].wrapping_add(b[1]),
        a[2].wrapping_add(b[2]),
        a[3].wrapping_add(b[3]),
    ]
}

#[inline(always)]
fn xor4_u64(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}

#[inline(always)]
fn rotl4_u64<const N: u32>(a: [u64; 4]) -> [u64; 4] {
    [
        a[0].rotate_left(N),
        a[1].rotate_left(N),
        a[2].rotate_left(N),
        a[3].rotate_left(N),
    ]
}

macro_rules! sipround4 {
    ($v0:ident, $v1:ident, $v2:ident, $v3:ident) => {
        $v0 = add4_u64($v0, $v1);
        $v1 = rotl4_u64::<13>($v1);
        $v1 = xor4_u64($v1, $v0);
        $v0 = rotl4_u64::<32>($v0);
        $v2 = add4_u64($v2, $v3);
        $v3 = rotl4_u64::<16>($v3);
        $v3 = xor4_u64($v3, $v2);
        $v0 = add4_u64($v0, $v3);
        $v3 = rotl4_u64::<21>($v3);
        $v3 = xor4_u64($v3, $v0);
        $v2 = add4_u64($v2, $v1);
        $v1 = rotl4_u64::<17>($v1);
        $v1 = xor4_u64($v1, $v2);
        $v2 = rotl4_u64::<32>($v2);
    };
}

/// 4-lane safe-Rust auto-vectorized SipHash-2-4 over four slices sharing the
/// same 128-bit key (`k0`, `k1`). Uses an unmasked equal-word fast path when
/// all four slices have the same 8-byte word count (the common case for 25-byte
/// P2PKH and 23-byte P2SH scripts).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "word indices are bounded by len / 8 < data.len() / 8"
)]
pub(crate) fn siphash_x4(k0: u64, k1: u64, inputs: [&[u8]; 4]) -> [u64; 4] {
    let mut v0 = [k0 ^ 0x736f_6d65_7073_6575; 4];
    let mut v1 = [k1 ^ 0x646f_7261_6e64_6f6d; 4];
    let mut v2 = [k0 ^ 0x6c79_6765_6e65_7261; 4];
    let mut v3 = [k1 ^ 0x7465_6462_7974_6573; 4];

    let w0 = inputs[0].len() >> 3;
    let w1 = inputs[1].len() >> 3;
    let w2 = inputs[2].len() >> 3;
    let w3 = inputs[3].len() >> 3;

    if w0 == w1 && w0 == w2 && w0 == w3 {
        for w in 0..w0 {
            let off = w * 8;
            let m = [
                u64::from_le_bytes(inputs[0][off..off + 8].try_into().expect("8 bytes")),
                u64::from_le_bytes(inputs[1][off..off + 8].try_into().expect("8 bytes")),
                u64::from_le_bytes(inputs[2][off..off + 8].try_into().expect("8 bytes")),
                u64::from_le_bytes(inputs[3][off..off + 8].try_into().expect("8 bytes")),
            ];
            v3 = xor4_u64(v3, m);
            sipround4!(v0, v1, v2, v3);
            sipround4!(v0, v1, v2, v3);
            v0 = xor4_u64(v0, m);
        }
        let b = [
            siphash_tail_word(inputs[0]),
            siphash_tail_word(inputs[1]),
            siphash_tail_word(inputs[2]),
            siphash_tail_word(inputs[3]),
        ];
        v3 = xor4_u64(v3, b);
        sipround4!(v0, v1, v2, v3);
        sipround4!(v0, v1, v2, v3);
        v0 = xor4_u64(v0, b);
    } else {
        let words = [w0, w1, w2, w3];
        let max_w = w0.max(w1).max(w2).max(w3);
        let tails = [
            siphash_tail_word(inputs[0]),
            siphash_tail_word(inputs[1]),
            siphash_tail_word(inputs[2]),
            siphash_tail_word(inputs[3]),
        ];
        let total_steps = max_w + 1;
        for step in 0..total_steps {
            let mut m = [0u64; 4];
            let mut active = [0u64; 4];
            for lane in 0..4 {
                let lw = words[lane];
                if step < lw {
                    let off = step * 8;
                    m[lane] =
                        u64::from_le_bytes(inputs[lane][off..off + 8].try_into().expect("8 bytes"));
                    active[lane] = u64::MAX;
                } else if step == lw {
                    m[lane] = tails[lane];
                    active[lane] = u64::MAX;
                }
            }
            let (s0, s1, s2, s3) = (v0, v1, v2, v3);
            v3 = xor4_u64(v3, m);
            sipround4!(v0, v1, v2, v3);
            sipround4!(v0, v1, v2, v3);
            v0 = xor4_u64(v0, m);
            for lane in 0..4 {
                let mask = active[lane];
                v0[lane] = (v0[lane] & mask) | (s0[lane] & !mask);
                v1[lane] = (v1[lane] & mask) | (s1[lane] & !mask);
                v2[lane] = (v2[lane] & mask) | (s2[lane] & !mask);
                v3[lane] = (v3[lane] & mask) | (s3[lane] & !mask);
            }
        }
    }

    v2 = xor4_u64(v2, [0xff; 4]);
    sipround4!(v0, v1, v2, v3);
    sipround4!(v0, v1, v2, v3);
    sipround4!(v0, v1, v2, v3);
    sipround4!(v0, v1, v2, v3);
    xor4_u64(xor4_u64(v0, v1), xor4_u64(v2, v3))
}

/// Hybrid 8-bit MSD radix sort for uniformly distributed `u64` SipHash-2-4
/// values: splits into 256 buckets on the top byte (`>> 56`), then finishes
/// each small bucket with `sort_unstable`.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "bucket counts sum to values.len() <= isize::MAX, and byte indices are in 0..256"
)]
fn sort_u64_hashes(values: &mut [u64]) {
    let n = values.len();
    if n < 128 {
        values.sort_unstable();
        return;
    }

    let mut counts = [0usize; 256];
    for &v in values.iter() {
        counts[(v >> 56) as usize] += 1;
    }
    let mut offsets = [0usize; 256];
    let mut sum = 0usize;
    for b in 0..256 {
        offsets[b] = sum;
        sum += counts[b];
    }

    let mut write_pos = offsets;
    if n <= 2048 {
        let mut scratch = [0u64; 2048];
        for &v in values.iter() {
            let b = (v >> 56) as usize;
            let dst = write_pos[b];
            scratch[dst] = v;
            write_pos[b] = dst + 1;
        }
        values.copy_from_slice(&scratch[..n]);
    } else {
        let mut scratch = alloc::vec![0u64; n];
        for &v in values.iter() {
            let b = (v >> 56) as usize;
            let dst = write_pos[b];
            scratch[dst] = v;
            write_pos[b] = dst + 1;
        }
        values.copy_from_slice(&scratch);
    }

    for b in 0..256 {
        let c = counts[b];
        if c > 1 {
            let start = offsets[b];
            values[start..start + c].sort_unstable();
        }
    }
}

/// The version 1 reduction: plain modulo (dcrd `modReduceV1`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "unsigned, so never MIN % -1; n is N*M, nonzero for every built filter with entries (N <= i32::MAX, M = 2^P <= 2^32), and zero only for a deserialized v1 filter claiming 0 entries over data, where dcrd's x % N panics the same way"
)]
fn mod_reduce_v1(x: u64, n: u64) -> u64 {
    x % n
}

/// The version 2 reduction: multiply-shift (dcrd `fastReduce`).
#[allow(
    clippy::arithmetic_side_effects,
    reason = "the product of two u64 values fits in u128: (2^64 - 1)^2 < 2^128"
)]
fn fast_reduce(x: u64, n: u64) -> u64 {
    ((u128::from(x) * u128::from(n)) >> 64) as u64
}

fn reduce(version: u16, x: u64, n: u64) -> u64 {
    if version == 1 {
        mod_reduce_v1(x, n)
    } else {
        fast_reduce(x, n)
    }
}

/// The filter's hashed entries reduced to `[0, N*M)` and sorted, with
/// the modulus `N*M` they were reduced over (the value pipeline of dcrd
/// `newFilter`).  Version 2 skips empty entries and removes duplicate
/// hashes, so `N` counts the distinct hashes.
///
/// dcrd deduplicates through a map, reduces, then sorts.  Version 2
/// here sorts the raw hashes, drops adjacent duplicates and reduces in
/// place instead: `fast_reduce` is monotone non-decreasing in its
/// input, so the reduced values come out already sorted and equal to
/// dcrd's, with no set and no second sort on the per-block filter
/// build.  Version 1 keeps every entry and its modulo reduction is not
/// monotone, so it reduces and then sorts as dcrd does.
/// Hash and deduplicate non-empty version 2 entries into sorted raw
/// SipHash-2-4 digests (ready for fused `fast_reduce` + Golomb-Rice coding).
fn sorted_v2_raw_hashes(k0: u64, k1: u64, data: &[&[u8]]) -> Vec<u64> {
    let mut values: Vec<u64> = Vec::with_capacity(data.len());
    let mut batch: [&[u8]; 4] = [&[]; 4];
    let mut b_len = 0usize;
    for &d in data {
        if d.is_empty() {
            continue;
        }
        batch[b_len] = d;
        #[allow(clippy::arithmetic_side_effects, reason = "b_len < 4")]
        {
            b_len += 1;
        }
        if b_len == 4 {
            values.extend_from_slice(&siphash_x4(k0, k1, batch));
            b_len = 0;
        }
    }
    for &d in &batch[..b_len] {
        values.push(siphash(k0, k1, d));
    }
    sort_u64_hashes(&mut values);
    values.dedup();
    values
}

fn sorted_values(version: u16, m: u64, k0: u64, k1: u64, data: &[&[u8]]) -> (u64, Vec<u64>) {
    let mut values: Vec<u64> = if version == 1 {
        let mut v = Vec::with_capacity(data.len());
        let (chunks, rem) = data.as_chunks::<4>();
        for chunk in chunks {
            v.extend_from_slice(&siphash_x4(k0, k1, *chunk));
        }
        for d in rem {
            v.push(siphash(k0, k1, d));
        }
        v
    } else {
        sorted_v2_raw_hashes(k0, k1, data)
    };

    // The modulus wraps on overflow exactly like Go's uint64 multiply.
    let modulus_nm = (values.len() as u64).wrapping_mul(m);
    for v in values.iter_mut() {
        *v = reduce(version, *v, modulus_nm);
    }
    if version == 1 {
        sort_u64_hashes(&mut values);
    }
    (modulus_nm, values)
}

/// The shared filter core (dcrd's unexported `filter`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Filter {
    version: u16,
    n: u32,
    b: u8,
    modulus_nm: u64,
    /// The full serialization: entry count followed by the bitstream.
    filter_n_data: Vec<u8>,
    /// Offset of the raw filter bitstream within `filter_n_data`.
    data_offset: usize,
}

impl Filter {
    /// Build a filter from the entries (dcrd `newFilter`).  Version 2
    /// skips empty entries and deduplicates hashed values.
    fn new(
        version: u16,
        b: u8,
        m: u64,
        key: [u8; KEY_SIZE],
        data: &[&[u8]],
    ) -> Result<Filter, Error> {
        assert!(b <= 32, "B value of {b} is greater than max allowed 32");
        assert!(
            version == 1 || version == 2,
            "version {version} filters are not supported"
        );

        let num_entries = data.len() as u64;
        if num_entries > i32::MAX as u64 {
            return Err(gcs_error(
                ErrorKind::NTooBig,
                alloc::format!(
                    "unable to create filter with {} entries greater than max allowed {}",
                    data.len(),
                    i32::MAX
                ),
            ));
        }

        let k0 = u64::from_le_bytes(key[0..8].try_into().expect("8 bytes"));
        let k1 = u64::from_le_bytes(key[8..16].try_into().expect("8 bytes"));

        if version == 2 {
            let raw = sorted_v2_raw_hashes(k0, k1, data);
            let modulus_nm = (raw.len() as u64).wrapping_mul(m);
            Ok(Filter::from_sorted_v2_raw_hashes(b, modulus_nm, &raw))
        } else {
            let (modulus_nm, values) = sorted_values(version, m, k0, k1, data);
            Ok(Filter::from_sorted_values(version, b, modulus_nm, &values))
        }
    }

    /// Encode already-sorted, deduplicated raw SipHash-2-4 values for a
    /// version 2 filter, fusing monotonic `fast_reduce` into the single
    /// Golomb-Rice encoding pass.
    fn from_sorted_v2_raw_hashes(b: u8, modulus_nm: u64, raw_hashes: &[u64]) -> Filter {
        let num_entries = raw_hashes.len() as u64;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "b <= 32 is asserted by every caller, so 1 << b >= 1"
        )]
        let mod_b_mask = (1u64 << b) - 1;
        let mut f = Filter {
            version: 2,
            n: num_entries as u32,
            b,
            modulus_nm,
            filter_n_data: Vec::new(),
            data_offset: 0,
        };
        if raw_hashes.is_empty() {
            return f;
        }
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "num_entries <= i32::MAX (checked by every caller) and b <= 32, so the sum is below 2^37"
        )]
        let size_hint = (num_entries * u64::from(b) + num_entries + ((3 * num_entries) >> 1)) >> 3;
        let n_size = var_int_serialize_size(u64::from(f.n));
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "n_size <= 9 and size_hint < 2^34, a capacity hint"
        )]
        let mut ndata = Vec::with_capacity(n_size + size_hint as usize);
        write_var_int(&mut ndata, u64::from(f.n));

        let mut w = BitWriter::after(ndata);
        let mut prev: u64 = 0;
        let b_u32 = u32::from(f.b);
        for &raw in raw_hashes {
            let v = fast_reduce(raw, modulus_nm);
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "raw_hashes is sorted ascending and fast_reduce is monotone non-decreasing, so v >= prev"
            )]
            let delta = v - prev;
            prev = v;
            let remainder = delta & mod_b_mask;
            let quotient = delta >> f.b;
            w.write_golomb_rice(quotient, remainder, b_u32);
        }

        f.filter_n_data = w.finish();
        f.data_offset = n_size;
        f
    }

    /// Encode already-sorted, reduced filter values into a serialized
    /// [`Filter`].
    fn from_sorted_values(version: u16, b: u8, modulus_nm: u64, values: &[u64]) -> Filter {
        let num_entries = values.len() as u64;
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "b <= 32 is asserted by every caller, so 1 << b >= 1"
        )]
        let mod_b_mask = (1u64 << b) - 1;
        let mut f = Filter {
            version,
            n: num_entries as u32,
            b,
            modulus_nm,
            filter_n_data: Vec::new(),
            data_offset: 0,
        };
        if values.is_empty() {
            return f;
        }

        // The entry count goes ahead of the bitstream: big-endian uint32
        // for version 1, varint for version 2.  dcrd codes the deltas
        // into a buffer sized by its hint and then copies them behind
        // the count; the port writes the count first and codes straight
        // after it, into one buffer with room for both.  dcrd's hint:
        // every entry takes B remainder bits and a unary quotient that
        // is 1 on average (2 bits) and 2 (3 bits) next most often, so
        // (NB + 2N/2 + 3N/2) / 8 bytes, with Go's `3*numEntries>>1`
        // parsing as `(3*numEntries)>>1`.
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "num_entries <= i32::MAX (checked by every caller) and b <= 32, so the sum is below 2^37"
        )]
        let size_hint = (num_entries * u64::from(b) + num_entries + ((3 * num_entries) >> 1)) >> 3;
        let n_size = match version {
            1 => 4,
            _ => var_int_serialize_size(u64::from(f.n)),
        };
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "n_size <= 9 and size_hint < 2^34, a capacity hint"
        )]
        let mut ndata = Vec::with_capacity(n_size + size_hint as usize);
        match version {
            1 => ndata.extend_from_slice(&f.n.to_be_bytes()),
            _ => write_var_int(&mut ndata, u64::from(f.n)),
        }

        // Golomb/Rice-code the sorted deltas: the quotient in unary
        // (dcrd writes its one bits and the zero after them a bit at a
        // time), then the B remainder bits.
        let mut w = BitWriter::after(ndata);
        let mut prev: u64 = 0;
        let b_u32 = u32::from(f.b);
        for &v in values {
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "values is sorted ascending, so v >= prev"
            )]
            let delta = v - prev;
            prev = v;
            let remainder = delta & mod_b_mask;
            let quotient = delta >> f.b;
            w.write_golomb_rice(quotient, remainder, b_u32);
        }

        f.filter_n_data = w.finish();
        f.data_offset = n_size;
        f
    }

    fn filter_data(&self) -> &[u8] {
        &self.filter_n_data[self.data_offset..]
    }

    /// Read a full delta value: unary quotient then B remainder bits
    /// (dcrd `readFullUint64`).
    fn read_full_u64(&self, r: &mut BitReader<'_>) -> Result<u64, ()> {
        let v = r.read_unary()?;
        let rem = r.read_n_bits(u32::from(self.b))?;
        Ok(v << self.b | rem)
    }

    /// Whether the data matches the filter with the (rare) chance of a
    /// false positive (dcrd `Match`).
    fn matches(&self, key: [u8; KEY_SIZE], data: &[u8]) -> bool {
        if self.filter_data().is_empty() || data.is_empty() {
            return false;
        }

        // Hash and reduce the search term.
        let k0 = u64::from_le_bytes(key[0..8].try_into().expect("8 bytes"));
        let k1 = u64::from_le_bytes(key[8..16].try_into().expect("8 bytes"));
        let term = reduce(self.version, siphash(k0, k1, data), self.modulus_nm);

        // Walk the sorted deltas until the term is met or passed.
        let mut r = BitReader::new(self.filter_data());
        let mut last_value: u64 = 0;
        while last_value <= term {
            let Ok(value) = self.read_full_u64(&mut r) else {
                return false;
            };
            let value = value.wrapping_add(last_value);
            if value == term {
                return true;
            }
            last_value = value;
        }
        false
    }

    /// Whether any of the data entries match the filter (dcrd
    /// `MatchAny`).
    ///
    /// Quirk parity: like dcrd, the zip search bounds the search index
    /// by the length of the *input* slice rather than the deduplicated
    /// hashed values, so inputs containing empty entries can index past
    /// the values and panic in dcrd; this port saturates instead of
    /// panicking (the outcome for every non-panicking input is
    /// identical, and the panic is unreachable through the block filter
    /// construction paths).
    fn matches_any(&self, key: [u8; KEY_SIZE], data: &[&[u8]]) -> bool {
        if self.filter_data().is_empty() || data.is_empty() {
            return false;
        }

        // Hash and reduce the search terms, skipping empty entries.
        let k0 = u64::from_le_bytes(key[0..8].try_into().expect("8 bytes"));
        let k1 = u64::from_le_bytes(key[8..16].try_into().expect("8 bytes"));
        let mut values: Vec<u64> = Vec::with_capacity(data.len());
        let mut batch: [&[u8]; 4] = [&[]; 4];
        let mut b_len = 0usize;
        for &d in data {
            if d.is_empty() {
                continue;
            }
            batch[b_len] = d;
            #[allow(clippy::arithmetic_side_effects, reason = "b_len < 4")]
            {
                b_len += 1;
            }
            if b_len == 4 {
                let hashes = siphash_x4(k0, k1, batch);
                for h in hashes {
                    values.push(reduce(self.version, h, self.modulus_nm));
                }
                b_len = 0;
            }
        }
        for &d in &batch[..b_len] {
            values.push(reduce(self.version, siphash(k0, k1, d), self.modulus_nm));
        }
        if values.is_empty() {
            return false;
        }
        sort_u64_hashes(&mut values);

        // Zip down the filter values and the sorted search values.
        let mut r = BitReader::new(self.filter_data());
        let mut search_idx = 0usize;
        let mut filter_val: u64 = 0;
        'next_filter_val: for _ in 0..self.n {
            let Ok(delta) = self.read_full_u64(&mut r) else {
                return false;
            };
            filter_val = filter_val.wrapping_add(delta);
            #[allow(
                clippy::arithmetic_side_effects,
                reason = "search_idx < values.len() by the loop condition"
            )]
            while search_idx < values.len() {
                let search_val = values[search_idx];
                if search_val == filter_val {
                    return true;
                }
                if search_val > filter_val {
                    continue 'next_filter_val;
                }
                search_idx += 1;
            }
            break;
        }
        false
    }

    /// The BLAKE-256 hash of the serialized filter; the zero hash for
    /// an empty filter (dcrd `Hash`).
    fn hash(&self) -> Hash {
        if self.filter_n_data.is_empty() {
            return Hash::ZERO;
        }
        hash_h(&self.filter_n_data)
    }
}

/// A version 1 Golomb-coded set filter (dcrd `FilterV1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterV1 {
    filter: Filter,
}

impl FilterV1 {
    /// Build a version 1 filter with false positive rate 2^-P (dcrd
    /// `NewFilterV1`).
    pub fn new(p: u8, key: [u8; KEY_SIZE], data: &[&[u8]]) -> Result<FilterV1, Error> {
        if p > 32 {
            return Err(gcs_error(
                ErrorKind::PTooBig,
                alloc::format!("P value of {p} is greater than max allowed 32"),
            ));
        }
        Ok(FilterV1 {
            filter: Filter::new(1, p, 1 << p, key, data)?,
        })
    }

    /// Deserialize a version 1 filter (dcrd `FromBytesV1`).
    pub fn from_bytes(p: u8, d: &[u8]) -> Result<FilterV1, Error> {
        if p > 32 {
            return Err(gcs_error(
                ErrorKind::PTooBig,
                alloc::format!("P value of {p} is greater than max allowed 32"),
            ));
        }
        let mut n: u32 = 0;
        let mut data_offset = 0usize;
        if d.len() >= 4 {
            n = u32::from_be_bytes(d[0..4].try_into().expect("4 bytes"));
            data_offset = 4;
        } else if !d.is_empty() {
            return Err(gcs_error(
                ErrorKind::Misserialized,
                "number of items serialization missing",
            ));
        }
        Ok(FilterV1 {
            filter: Filter {
                version: 1,
                n,
                b: p,
                #[allow(
                    clippy::arithmetic_side_effects,
                    reason = "n <= u32::MAX and 1 << p <= 2^32 (p <= 32 checked above), so the product is below 2^64"
                )]
                modulus_nm: u64::from(n) * (1u64 << p),
                filter_n_data: d.to_vec(),
                data_offset,
            },
        })
    }

    /// The false positive rate parameter (dcrd `P`).
    pub fn p(&self) -> u8 {
        self.filter.b
    }

    /// The serialized filter, entry count included (dcrd `Bytes`).
    pub fn bytes(&self) -> &[u8] {
        &self.filter.filter_n_data
    }

    /// The number of filter entries (dcrd `N`).
    pub fn n(&self) -> u32 {
        self.filter.n
    }

    /// Whether the data matches the filter (dcrd `Match`).
    pub fn matches(&self, key: [u8; KEY_SIZE], data: &[u8]) -> bool {
        self.filter.matches(key, data)
    }

    /// Whether any of the data entries match (dcrd `MatchAny`).
    pub fn matches_any(&self, key: [u8; KEY_SIZE], data: &[&[u8]]) -> bool {
        self.filter.matches_any(key, data)
    }

    /// The BLAKE-256 hash of the serialized filter (dcrd `Hash`).
    pub fn hash(&self) -> Hash {
        self.filter.hash()
    }
}

/// A version 2 Golomb-coded set filter (dcrd `FilterV2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterV2 {
    filter: Filter,
}

impl FilterV2 {
    /// Build a version 2 filter with Golomb bin size 2^-B and false
    /// positive rate 1/M (dcrd `NewFilterV2`).
    pub fn new(b: u8, m: u64, key: [u8; KEY_SIZE], data: &[&[u8]]) -> Result<FilterV2, Error> {
        if b > 32 {
            return Err(gcs_error(
                ErrorKind::BTooBig,
                alloc::format!("B value of {b} is greater than max allowed 32"),
            ));
        }
        Ok(FilterV2 {
            filter: Filter::new(2, b, m, key, data)?,
        })
    }

    /// Build a version 2 filter directly from pre-computed SipHash-2-4
    /// digests of non-empty entries, avoiding intermediate slice and
    /// converted-script buffers on the per-block build path.
    pub(crate) fn from_v2_hashes(
        b: u8,
        m: u64,
        mut raw_hashes: Vec<u64>,
    ) -> Result<FilterV2, Error> {
        if b > 32 {
            return Err(gcs_error(
                ErrorKind::BTooBig,
                alloc::format!("B value of {b} is greater than max allowed 32"),
            ));
        }
        if (raw_hashes.len() as u64) > i32::MAX as u64 {
            return Err(gcs_error(
                ErrorKind::NTooBig,
                alloc::format!(
                    "unable to create filter with {} entries greater than max allowed {}",
                    raw_hashes.len(),
                    i32::MAX
                ),
            ));
        }
        sort_u64_hashes(&mut raw_hashes);
        raw_hashes.dedup();
        let modulus_nm = (raw_hashes.len() as u64).wrapping_mul(m);
        Ok(FilterV2 {
            filter: Filter::from_sorted_v2_raw_hashes(b, modulus_nm, &raw_hashes),
        })
    }

    /// Deserialize a version 2 filter (dcrd `FromBytesV2`).
    pub fn from_bytes(b: u8, m: u64, d: &[u8]) -> Result<FilterV2, Error> {
        if b > 32 {
            return Err(gcs_error(
                ErrorKind::BTooBig,
                alloc::format!("B value of {b} is greater than max allowed 32"),
            ));
        }
        let mut n: u64 = 0;
        let mut data_offset = 0usize;
        if !d.is_empty() {
            let mut r = Cursor::new(d);
            n = read_var_int(&mut r).map_err(|e| {
                gcs_error(
                    ErrorKind::Misserialized,
                    alloc::format!("failed to read number of filter items: {e}"),
                )
            })?;
            data_offset = var_int_serialize_size(n);
        }
        Ok(FilterV2 {
            filter: Filter {
                version: 2,
                n: n as u32,
                b,
                // A hostile serialized entry count can overflow the
                // modulus; it wraps exactly like Go's uint64 multiply.
                modulus_nm: n.wrapping_mul(m),
                filter_n_data: d.to_vec(),
                data_offset,
            },
        })
    }

    /// The Golomb bin size parameter (dcrd `B`).
    pub fn b(&self) -> u8 {
        self.filter.b
    }

    /// The serialized filter, entry count included (dcrd `Bytes`).
    pub fn bytes(&self) -> &[u8] {
        &self.filter.filter_n_data
    }

    /// The number of filter entries (dcrd `N`).
    pub fn n(&self) -> u32 {
        self.filter.n
    }

    /// Whether the data matches the filter (dcrd `Match`).
    pub fn matches(&self, key: [u8; KEY_SIZE], data: &[u8]) -> bool {
        self.filter.matches(key, data)
    }

    /// Whether any of the data entries match (dcrd `MatchAny`).
    pub fn matches_any(&self, key: [u8; KEY_SIZE], data: &[&[u8]]) -> bool {
        self.filter.matches_any(key, data)
    }

    /// The BLAKE-256 hash of the serialized filter (dcrd `Hash`).
    pub fn hash(&self) -> Hash {
        self.filter.hash()
    }
}

/// The filter header for a version 1 filter: BLAKE-256 over the filter
/// hash concatenated with the previous filter header (dcrd
/// `MakeHeaderForFilter`).
pub fn make_header_for_filter(filter: &FilterV1, prev_header: &Hash) -> Hash {
    let mut filter_tip = [0u8; 2 * HASH_SIZE];
    filter_tip[..HASH_SIZE].copy_from_slice(&filter.hash().0);
    filter_tip[HASH_SIZE..].copy_from_slice(&prev_header.0);
    hash_h(&filter_tip)
}

/// The maximum serialized size of a version 2 filter with the given
/// parameters and entry count (dcrd `MaxFilterV2Size`).
///
/// The arithmetic reproduces Go's uint64 semantics exactly: with no
/// entries the largest difference wraps around to `u64::MAX`, a shift
/// count of 64 or more yields zero, and the final byte rounding wraps
/// rather than saturating.
#[allow(
    clippy::arithmetic_side_effects,
    reason = "only the final sum: the quotient is at most u64::MAX / 8 and n_ser_size <= 9"
)]
pub fn max_filter_v2_size(b: u8, m: u64, n: u32) -> u64 {
    let n = u64::from(n);
    let b = u32::from(b);
    let largest_diff = n.wrapping_mul(m).wrapping_sub(1);
    let max_quo_bits = largest_diff.checked_shr(b).unwrap_or(0);
    let n_ser_size = var_int_serialize_size(n) as u64;
    let max_bits = n
        .wrapping_add(n.wrapping_mul(u64::from(b)))
        .wrapping_add(max_quo_bits);
    max_bits.wrapping_add(7) / 8 + n_ser_size
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcroxide_testutil::SplitMix64;

    /// dcrd `newFilter`'s value pipeline as written there: dedupe the
    /// hashes through a set (version 2), reduce every value, then sort.
    fn dcrd_values(version: u16, m: u64, k0: u64, k1: u64, data: &[&[u8]]) -> (u64, Vec<u64>) {
        let mut values = Vec::new();
        let mut seen = alloc::collections::BTreeSet::new();
        for d in data {
            if version == 2 && d.is_empty() {
                continue;
            }
            let v = siphash(k0, k1, d);
            if version == 1 || seen.insert(v) {
                values.push(v);
            }
        }
        let modulus_nm = (values.len() as u64).wrapping_mul(m);
        for v in values.iter_mut() {
            *v = reduce(version, *v, modulus_nm);
        }
        values.sort_unstable();
        (modulus_nm, values)
    }

    /// Sorting and deduplicating the raw version 2 hashes before the
    /// monotone reduction yields exactly dcrd's reduce-then-sort values,
    /// including when distinct hashes reduce to the same value (a tiny
    /// `M`) and when the modulus wraps (a huge `M`).
    #[test]
    fn sorted_values_match_dcrds_pipeline() {
        let mut rng = SplitMix64::from_entropy("gcs-sorted-values");
        for round in 0..2000 {
            let version = 1 + (round % 2) as u16;
            let m = match rng.below(4) {
                0 => 1,
                1 => rng.below(8) + 1,
                2 => blockcf2::M,
                _ => u64::MAX - rng.below(1 << 20),
            };
            let (k0, k1) = (rng.next_u64(), rng.next_u64());
            let n = rng.below(64) as usize;
            let mut entries: Vec<Vec<u8>> = Vec::with_capacity(n);
            for _ in 0..n {
                match rng.below(6) {
                    0 => entries.push(Vec::new()),
                    1 if !entries.is_empty() => {
                        let i = rng.below(entries.len() as u64) as usize;
                        entries.push(entries[i].clone());
                    }
                    _ => {
                        let len = rng.below(8) as usize + 1;
                        entries.push(rng.bytes(len));
                    }
                }
            }
            let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
            assert_eq!(
                sorted_values(version, m, k0, k1, &refs),
                dcrd_values(version, m, k0, k1, &refs),
                "round {round}: version {version}, m {m}"
            );
        }
    }

    /// The serialized filter as the port built it before the word at a
    /// time writer: the same values and entry count, coded by dcrd's
    /// `bitWriter` as the port had it, each quotient a bit at a time.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "the values are sorted, so v >= prev; b <= 32, so 1 << b >= 1; and the remainder is the low bits of the delta"
    )]
    fn bit_at_a_time_filter(
        version: u16,
        b: u8,
        m: u64,
        key: [u8; KEY_SIZE],
        data: &[&[u8]],
    ) -> Vec<u8> {
        let k0 = u64::from_le_bytes(key[0..8].try_into().expect("8 bytes"));
        let k1 = u64::from_le_bytes(key[8..16].try_into().expect("8 bytes"));
        let (_, values) = sorted_values(version, m, k0, k1, data);
        if values.is_empty() {
            return Vec::new();
        }
        let mut ndata = Vec::new();
        match version {
            1 => ndata.extend_from_slice(&(values.len() as u32).to_be_bytes()),
            _ => write_var_int(&mut ndata, values.len() as u64),
        }
        let mut w = bits::tests::SingleBitWriter::after(ndata);
        let mut prev = 0;
        for &v in &values {
            let delta = v - prev;
            prev = v;
            let remainder = delta & ((1u64 << b) - 1);
            w.write_unary((delta - remainder) >> b);
            w.write_n_bits(remainder, u32::from(b));
        }
        w.bytes
    }

    /// The filter build makes the bytes the bit at a time writer made,
    /// for both versions, with the block filters' B and M, the other
    /// parameters dcrd's own gcs tests use, version 1's M = 2^P, and
    /// random B up to 32 with M near 2^B, over empty to block-sized
    /// entry sets with duplicates and empty entries.
    #[test]
    fn filter_bytes_match_the_bit_at_a_time_build() {
        let mut rng = SplitMix64::from_entropy("gcs-filter-coding");
        for round in 0..800 {
            let version = 1 + (round % 2) as u16;
            let (b, m) = match rng.below(6) {
                0 | 1 => (blockcf2::B, blockcf2::M),
                2 => (20, 1_569_862),
                3 => (10, 1534),
                4 => {
                    let b = rng.below(33) as u8;
                    (b, 1u64 << b)
                }
                _ => {
                    // M within a few doublings of 2^B keeps the unary
                    // quotients short (see the oracle differential).
                    let b = rng.below(33) as u8;
                    (b, rng.below(1u64 << (u32::from(b) + 6)) + 1)
                }
            };
            let mut key = [0u8; KEY_SIZE];
            rng.fill(&mut key);
            let n = match rng.below(4) {
                0 => rng.below(4),
                1 => rng.below(64),
                2 => rng.below(1000),
                _ => rng.below(6000),
            } as usize;
            let mut entries: Vec<Vec<u8>> = Vec::with_capacity(n);
            for _ in 0..n {
                match rng.below(16) {
                    0 => entries.push(Vec::new()),
                    1 if !entries.is_empty() => {
                        let i = rng.below(entries.len() as u64) as usize;
                        entries.push(entries[i].clone());
                    }
                    _ => {
                        let len = rng.below(40) as usize + 1;
                        let mut e = vec![0u8; len];
                        rng.fill(&mut e);
                        entries.push(e);
                    }
                }
            }
            let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
            let built = Filter::new(version, b, m, key, &refs).expect("n is small");
            assert_eq!(
                built.filter_n_data,
                bit_at_a_time_filter(version, b, m, key, &refs),
                "round {round}: version {version}, B {b}, M {m}, {n} entries"
            );
        }
    }

    #[test]
    fn siphash_x4_and_radix_sort_match_reference() {
        let k0 = 0x0706_0504_0302_0100u64;
        let k1 = 0x0f0e_0d0c_0b0a_0908u64;
        let bufs: Vec<Vec<u8>> = (0usize..=80)
            .map(|len| {
                (0usize..len)
                    .map(|i| (i.wrapping_mul(13).wrapping_add(len * 7)) as u8)
                    .collect()
            })
            .collect();
        // Equal-length fast path
        for (len, buf) in bufs.iter().enumerate() {
            let s = buf.as_slice();
            let got = siphash_x4(k0, k1, [s, s, s, s]);
            let want = siphash(k0, k1, s);
            assert_eq!(got, [want; 4], "equal len {len}");
        }
        // Mixed-length path across all mod-8 residues
        for base in 0..77 {
            let inputs = [
                bufs[base].as_slice(),
                bufs[base + 1].as_slice(),
                bufs[(base * 3) % 81].as_slice(),
                bufs[(base * 7 + 5) % 81].as_slice(),
            ];
            let got = siphash_x4(k0, k1, inputs);
            for i in 0..4 {
                assert_eq!(
                    got[i],
                    siphash(k0, k1, inputs[i]),
                    "mixed base={base} lane={i}"
                );
            }
        }
        // Hybrid radix sort across small, stack-scratch, and heap-scratch sizes
        let mut rng = SplitMix64::from_entropy("gcs_radix_sort");
        for n in [0usize, 1, 127, 128, 512, 2048, 2049, 4096] {
            let mut a: Vec<u64> = (0..n).map(|_| rng.next_u64()).collect();
            let mut b = a.clone();
            sort_u64_hashes(&mut a);
            b.sort_unstable();
            assert_eq!(a, b, "sort n={n}");
        }
    }
}
