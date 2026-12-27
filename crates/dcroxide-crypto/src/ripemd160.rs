// SPDX-License-Identifier: ISC
//! RIPEMD-160, mirroring dcrd's `crypto/ripemd160` package surface, plus
//! single-block 32-byte and horizontal multi-buffer SIMD `hash160` fast paths
//! verified against RustCrypto's `ripemd::Ripemd160`.

#![allow(clippy::arithmetic_side_effects)]

use ripemd::{Digest, Ripemd160};

use crate::blake256;

/// The RIPEMD-160 digest size in bytes (dcrd `ripemd160.Size`).
pub const SIZE: usize = 20;

const IV160: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

#[rustfmt::skip]
const R_LEFT: [usize; 80] = [
    0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15,
    7,  4, 13,  1, 10,  6, 15,  3, 12,  0,  9,  5,  2, 14, 11,  8,
    3, 10, 14,  4,  9, 15,  8,  1,  2,  7,  0,  6, 13, 11,  5, 12,
    1,  9, 11, 10,  0,  8, 12,  4, 13,  3,  7, 15, 14,  5,  6,  2,
    4,  0,  5,  9,  7, 12,  2, 10, 14,  1,  3,  8, 11,  6, 15, 13,
];

#[rustfmt::skip]
const R_RIGHT: [usize; 80] = [
    5, 14,  7,  0,  9,  2, 11,  4, 13,  6, 15,  8,  1, 10,  3, 12,
    6, 11,  3,  7,  0, 13,  5, 10, 14, 15,  8, 12,  4,  9,  1,  2,
    15, 5,  1,  3,  7, 14,  6,  9, 11,  8, 12,  2, 10,  0,  4, 13,
    8,  6,  4,  1,  3, 11, 15,  0,  5, 12,  2, 13,  9,  7, 10, 14,
    12, 15, 10, 4,  1,  5,  8,  7,  6,  2, 13, 14,  0,  3,  9, 11,
];

#[rustfmt::skip]
const S_LEFT: [u32; 80] = [
    11, 14, 15, 12,  5,  8,  7,  9, 11, 13, 14, 15,  6,  7,  9,  8,
     7,  6,  8, 13, 11,  9,  7, 15,  7, 12, 15,  9, 11,  7, 13, 12,
    11, 13,  6,  7, 14,  9, 13, 15, 14,  8, 13,  6,  5, 12,  7,  5,
    11, 12, 14, 15, 14, 15,  9,  8,  9, 14,  5,  6,  8,  6,  5, 12,
     9, 15,  5, 11,  6,  8, 13, 12,  5, 12, 13, 14, 11,  8,  5,  6,
];

#[rustfmt::skip]
const S_RIGHT: [u32; 80] = [
     8,  9,  9, 11, 13, 15, 15,  5,  7,  7,  8, 11, 14, 14, 12,  6,
     9, 13, 15,  7, 12,  8,  9, 11,  7,  7, 12,  7,  6, 15, 13, 11,
     9,  7, 15, 11,  8,  6,  6, 14, 12, 13,  5, 14, 13, 13,  7,  5,
    15,  5,  8, 11, 14, 14,  6, 14,  6,  9, 12,  9, 12,  5, 15,  8,
     8,  5, 12,  9, 12,  5, 14,  6,  8, 13,  6,  5, 15, 13, 11, 11,
];

const K_LEFT: [u32; 5] = [
    0x0000_0000,
    0x5a82_7999,
    0x6ed9_eba1,
    0x8f1b_bcdc,
    0xa953_fd4e,
];

const K_RIGHT: [u32; 5] = [
    0x50a2_8be6,
    0x5c4d_d124,
    0x6d70_3ef3,
    0x7a6d_76e9,
    0x0000_0000,
];

#[inline(always)]
fn f_scalar(group: usize, x: u32, y: u32, z: u32) -> u32 {
    match group {
        0 => x ^ y ^ z,
        1 => (x & y) | (!x & z),
        2 => (x | !y) ^ z,
        3 => (x & z) | (y & !z),
        _ => x ^ (y | !z),
    }
}

#[inline(always)]
fn compress_words_scalar(h: &mut [u32; 5], x: &[u32; 16]) {
    let [mut al, mut bl, mut cl, mut dl, mut el] = *h;
    let [mut ar, mut br, mut cr, mut dr, mut er] = *h;

    for j in 0..80 {
        let g = j / 16;
        let t = al
            .wrapping_add(f_scalar(g, bl, cl, dl))
            .wrapping_add(x[R_LEFT[j]])
            .wrapping_add(K_LEFT[g])
            .rotate_left(S_LEFT[j])
            .wrapping_add(el);
        al = el;
        el = dl;
        dl = cl.rotate_left(10);
        cl = bl;
        bl = t;

        let t = ar
            .wrapping_add(f_scalar(4 - g, br, cr, dr))
            .wrapping_add(x[R_RIGHT[j]])
            .wrapping_add(K_RIGHT[g])
            .rotate_left(S_RIGHT[j])
            .wrapping_add(er);
        ar = er;
        er = dr;
        dr = cr.rotate_left(10);
        cr = br;
        br = t;
    }

    let t = h[1].wrapping_add(cl).wrapping_add(dr);
    h[1] = h[2].wrapping_add(dl).wrapping_add(er);
    h[2] = h[3].wrapping_add(el).wrapping_add(ar);
    h[3] = h[4].wrapping_add(al).wrapping_add(br);
    h[4] = h[0].wrapping_add(bl).wrapping_add(cr);
    h[0] = t;
}

/// Fast single-block RIPEMD-160 over a fixed 32-byte input (such as a
/// BLAKE-256 digest inside `hash160`).
pub fn sum160_32(input: &[u8; 32]) -> [u8; SIZE] {
    let mut x = [0u32; 16];
    for (i, word) in x[..8].iter_mut().enumerate() {
        let base = i * 4;
        *word = u32::from_le_bytes([
            input[base],
            input[base + 1],
            input[base + 2],
            input[base + 3],
        ]);
    }
    x[8] = 0x0000_0080;
    x[14] = 32 * 8;
    let mut h = IV160;
    compress_words_scalar(&mut h, &x);
    let mut out = [0u8; SIZE];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// One-shot RIPEMD-160 digest of `data`.
pub fn sum160(data: &[u8]) -> [u8; SIZE] {
    if let Ok(arr) = <&[u8; 32]>::try_from(data) {
        return sum160_32(arr);
    }
    let mut hasher = Ripemd160::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Decred `Hash160(data) = RIPEMD160(BLAKE256(data))`.
pub fn hash160(data: &[u8]) -> [u8; SIZE] {
    let b = blake256::sum256(data);
    sum160_32(&b)
}

#[inline(always)]
fn add_l<const L: usize>(a: [u32; L], b: [u32; L]) -> [u32; L] {
    let mut r = [0u32; L];
    for i in 0..L {
        r[i] = a[i].wrapping_add(b[i]);
    }
    r
}

#[inline(always)]
fn add_l_const<const L: usize>(a: [u32; L], c: u32) -> [u32; L] {
    let mut r = [0u32; L];
    for i in 0..L {
        r[i] = a[i].wrapping_add(c);
    }
    r
}

#[inline(always)]
fn rotl_l<const L: usize>(a: [u32; L], shift: u32) -> [u32; L] {
    let mut r = [0u32; L];
    for i in 0..L {
        r[i] = a[i].rotate_left(shift);
    }
    r
}

#[inline(always)]
fn f_l<const L: usize>(group: usize, x: [u32; L], y: [u32; L], z: [u32; L]) -> [u32; L] {
    let mut r = [0u32; L];
    match group {
        0 => {
            for i in 0..L {
                r[i] = x[i] ^ y[i] ^ z[i];
            }
        }
        1 => {
            for i in 0..L {
                r[i] = (x[i] & y[i]) | (!x[i] & z[i]);
            }
        }
        2 => {
            for i in 0..L {
                r[i] = (x[i] | !y[i]) ^ z[i];
            }
        }
        3 => {
            for i in 0..L {
                r[i] = (x[i] & z[i]) | (y[i] & !z[i]);
            }
        }
        _ => {
            for i in 0..L {
                r[i] = x[i] ^ (y[i] | !z[i]);
            }
        }
    }
    r
}

#[inline(always)]
fn compress_words_lanes<const L: usize>(h: &mut [[u32; L]; 5], x: &[[u32; L]; 16]) {
    let [mut al, mut bl, mut cl, mut dl, mut el] = *h;
    let [mut ar, mut br, mut cr, mut dr, mut er] = *h;

    for j in 0..80 {
        let g = j / 16;
        let t = add_l(
            rotl_l(
                add_l_const(
                    add_l(add_l(al, f_l(g, bl, cl, dl)), x[R_LEFT[j]]),
                    K_LEFT[g],
                ),
                S_LEFT[j],
            ),
            el,
        );
        al = el;
        el = dl;
        dl = rotl_l(cl, 10);
        cl = bl;
        bl = t;

        let t = add_l(
            rotl_l(
                add_l_const(
                    add_l(add_l(ar, f_l(4 - g, br, cr, dr)), x[R_RIGHT[j]]),
                    K_RIGHT[g],
                ),
                S_RIGHT[j],
            ),
            er,
        );
        ar = er;
        er = dr;
        dr = rotl_l(cr, 10);
        cr = br;
        br = t;
    }

    let t = add_l(add_l(h[1], cl), dr);
    h[1] = add_l(add_l(h[2], dl), er);
    h[2] = add_l(add_l(h[3], el), ar);
    h[3] = add_l(add_l(h[4], al), br);
    h[4] = add_l(add_l(h[0], bl), cr);
    h[0] = t;
}

#[inline(always)]
fn extract_digests_lanes<const L: usize>(h: &[[u32; L]; 5]) -> [[u8; SIZE]; L] {
    let mut out = [[0u8; SIZE]; L];
    for (w, word) in h.iter().enumerate() {
        let base = w * 4;
        for lane in 0..L {
            out[lane][base..base + 4].copy_from_slice(&word[lane].to_le_bytes());
        }
    }
    out
}

#[inline(always)]
fn sum160_32_lanes<const L: usize>(inputs: &[[u8; 32]; L]) -> [[u8; SIZE]; L] {
    let mut h = [
        [IV160[0]; L],
        [IV160[1]; L],
        [IV160[2]; L],
        [IV160[3]; L],
        [IV160[4]; L],
    ];
    let mut x = [[0u32; L]; 16];
    for (w, word) in x[..8].iter_mut().enumerate() {
        let base = w * 4;
        for lane in 0..L {
            let inp = &inputs[lane];
            word[lane] =
                u32::from_le_bytes([inp[base], inp[base + 1], inp[base + 2], inp[base + 3]]);
        }
    }
    x[8] = [0x0000_0080; L];
    x[14] = [32 * 8; L];
    compress_words_lanes(&mut h, &x);
    extract_digests_lanes(&h)
}

#[inline(always)]
fn hash160_33_lanes<const L: usize>(pubkeys: &[[u8; 33]; L]) -> [[u8; SIZE]; L] {
    let b_words = blake256::sum256_33_words_lanes(pubkeys);
    let mut h = [
        [IV160[0]; L],
        [IV160[1]; L],
        [IV160[2]; L],
        [IV160[3]; L],
        [IV160[4]; L],
    ];
    let mut x = [[0u32; L]; 16];
    for w in 0..8 {
        for lane in 0..L {
            x[w][lane] = b_words[w][lane].swap_bytes();
        }
    }
    x[8] = [0x0000_0080; L];
    x[14] = [32 * 8; L];
    compress_words_lanes(&mut h, &x);
    extract_digests_lanes(&h)
}

/// Compute RIPEMD-160 over eight 32-byte inputs simultaneously.
pub fn sum160_32_x8(inputs: &[[u8; 32]; 8]) -> [[u8; SIZE]; 8] {
    sum160_32_lanes(inputs)
}

/// Compute RIPEMD-160 over four 32-byte inputs simultaneously.
pub fn sum160_32_x4(inputs: &[[u8; 32]; 4]) -> [[u8; SIZE]; 4] {
    sum160_32_lanes(inputs)
}

/// Fused horizontal 8-lane `hash160` (`RIPEMD160(BLAKE256(pk))`) over eight
/// 33-byte compressed public keys with zero intermediate byte spill.
pub fn hash160_33_x8(pubkeys: &[[u8; 33]; 8]) -> [[u8; SIZE]; 8] {
    hash160_33_lanes(pubkeys)
}

/// Fused horizontal 4-lane `hash160` (`RIPEMD160(BLAKE256(pk))`) over four
/// 33-byte compressed public keys with zero intermediate byte spill.
pub fn hash160_33_x4(pubkeys: &[[u8; 33]; 4]) -> [[u8; SIZE]; 4] {
    hash160_33_lanes(pubkeys)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Standard RIPEMD-160 test vectors from the original Bosselaers
    /// reference (same vectors dcrd's package inherited from x/crypto).
    #[test]
    fn reference_vectors() {
        let vectors: &[(&str, &str)] = &[
            ("", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
            ("a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
            ("abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
            ("message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
            ),
        ];
        for (input, want) in vectors {
            let got = sum160(input.as_bytes());
            let got_hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(&got_hex, want, "input {input:?}");
        }
    }

    #[test]
    fn fast_32_and_fused_hash160_match_reference() {
        let mut inputs32 = [[0u8; 32]; 8];
        let mut pks33 = [[0u8; 33]; 8];
        for lane in 0..8 {
            for (i, b) in inputs32[lane].iter_mut().enumerate() {
                *b = (lane * 37 + i * 13 + 5) as u8;
            }
            pks33[lane][0] = if lane % 2 == 0 { 0x02 } else { 0x03 };
            for (i, b) in pks33[lane].iter_mut().enumerate().skip(1) {
                *b = (lane * 53 + i * 19 + 11) as u8;
            }
        }

        let got32_8 = sum160_32_x8(&inputs32);
        let got32_4 = sum160_32_x4(&[inputs32[0], inputs32[1], inputs32[2], inputs32[3]]);
        for lane in 0..8 {
            let mut ref_h = Ripemd160::new();
            ref_h.update(inputs32[lane]);
            let want: [u8; 20] = ref_h.finalize().into();
            assert_eq!(sum160_32(&inputs32[lane]), want);
            assert_eq!(got32_8[lane], want);
            if lane < 4 {
                assert_eq!(got32_4[lane], want);
            }
        }

        let got_h160_8 = hash160_33_x8(&pks33);
        let got_h160_4 = hash160_33_x4(&[pks33[0], pks33[1], pks33[2], pks33[3]]);
        for lane in 0..8 {
            let b = blake256::sum256(&pks33[lane]);
            let mut ref_h = Ripemd160::new();
            ref_h.update(b);
            let want: [u8; 20] = ref_h.finalize().into();
            assert_eq!(hash160(&pks33[lane]), want);
            assert_eq!(got_h160_8[lane], want);
            if lane < 4 {
                assert_eq!(got_h160_4[lane], want);
            }
        }
    }
}
