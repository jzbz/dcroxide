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
fn compress_words_scalar(h: &mut [u32; 5], x: &[u32; 16]) {
    let [mut al, mut bl, mut cl, mut dl, mut el] = *h;
    let [mut ar, mut br, mut cr, mut dr, mut er] = *h;

    macro_rules! step_l {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:expr, $r:expr, $s:expr, $k:expr) => {{
            $a = $a
                .wrapping_add($f)
                .wrapping_add(x[$r])
                .wrapping_add($k)
                .rotate_left($s)
                .wrapping_add($e);
            $c = $c.rotate_left(10);
        }};
    }
    macro_rules! step_r {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:expr, $r:expr, $s:expr, $k:expr) => {{
            $a = $a
                .wrapping_add($f)
                .wrapping_add(x[$r])
                .wrapping_add($k)
                .rotate_left($s)
                .wrapping_add($e);
            $c = $c.rotate_left(10);
        }};
    }
    macro_rules! f0 {
        ($x:expr, $y:expr, $z:expr) => {
            $x ^ $y ^ $z
        };
    }
    macro_rules! f1 {
        ($x:expr, $y:expr, $z:expr) => {
            ($x & $y) | (!$x & $z)
        };
    }
    macro_rules! f2 {
        ($x:expr, $y:expr, $z:expr) => {
            ($x | !$y) ^ $z
        };
    }
    macro_rules! f3 {
        ($x:expr, $y:expr, $z:expr) => {
            ($x & $z) | ($y & !$z)
        };
    }
    macro_rules! f4 {
        ($x:expr, $y:expr, $z:expr) => {
            $x ^ ($y | !$z)
        };
    }

    // Group 0 (rounds 0..16): left f0 (K=0), right f4 (K=0x50a28be6).
    macro_rules! g0 {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $ra:ident, $rb:ident, $rc:ident, $rd:ident, $re:ident, $j:expr) => {{
            step_l!(
                $a,
                $b,
                $c,
                $d,
                $e,
                f0!($b, $c, $d),
                R_LEFT[$j],
                S_LEFT[$j],
                0x0000_0000u32
            );
            step_r!(
                $ra,
                $rb,
                $rc,
                $rd,
                $re,
                f4!($rb, $rc, $rd),
                R_RIGHT[$j],
                S_RIGHT[$j],
                0x50a2_8be6u32
            );
        }};
    }
    g0!(al, bl, cl, dl, el, ar, br, cr, dr, er, 0);
    g0!(el, al, bl, cl, dl, er, ar, br, cr, dr, 1);
    g0!(dl, el, al, bl, cl, dr, er, ar, br, cr, 2);
    g0!(cl, dl, el, al, bl, cr, dr, er, ar, br, 3);
    g0!(bl, cl, dl, el, al, br, cr, dr, er, ar, 4);
    g0!(al, bl, cl, dl, el, ar, br, cr, dr, er, 5);
    g0!(el, al, bl, cl, dl, er, ar, br, cr, dr, 6);
    g0!(dl, el, al, bl, cl, dr, er, ar, br, cr, 7);
    g0!(cl, dl, el, al, bl, cr, dr, er, ar, br, 8);
    g0!(bl, cl, dl, el, al, br, cr, dr, er, ar, 9);
    g0!(al, bl, cl, dl, el, ar, br, cr, dr, er, 10);
    g0!(el, al, bl, cl, dl, er, ar, br, cr, dr, 11);
    g0!(dl, el, al, bl, cl, dr, er, ar, br, cr, 12);
    g0!(cl, dl, el, al, bl, cr, dr, er, ar, br, 13);
    g0!(bl, cl, dl, el, al, br, cr, dr, er, ar, 14);
    g0!(al, bl, cl, dl, el, ar, br, cr, dr, er, 15);

    // Group 1 (rounds 16..32): left f1 (K=0x5a827999), right f3 (K=0x5c4dd124).
    macro_rules! g1 {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $ra:ident, $rb:ident, $rc:ident, $rd:ident, $re:ident, $j:expr) => {{
            step_l!(
                $a,
                $b,
                $c,
                $d,
                $e,
                f1!($b, $c, $d),
                R_LEFT[$j],
                S_LEFT[$j],
                0x5a82_7999u32
            );
            step_r!(
                $ra,
                $rb,
                $rc,
                $rd,
                $re,
                f3!($rb, $rc, $rd),
                R_RIGHT[$j],
                S_RIGHT[$j],
                0x5c4d_d124u32
            );
        }};
    }
    g1!(el, al, bl, cl, dl, er, ar, br, cr, dr, 16);
    g1!(dl, el, al, bl, cl, dr, er, ar, br, cr, 17);
    g1!(cl, dl, el, al, bl, cr, dr, er, ar, br, 18);
    g1!(bl, cl, dl, el, al, br, cr, dr, er, ar, 19);
    g1!(al, bl, cl, dl, el, ar, br, cr, dr, er, 20);
    g1!(el, al, bl, cl, dl, er, ar, br, cr, dr, 21);
    g1!(dl, el, al, bl, cl, dr, er, ar, br, cr, 22);
    g1!(cl, dl, el, al, bl, cr, dr, er, ar, br, 23);
    g1!(bl, cl, dl, el, al, br, cr, dr, er, ar, 24);
    g1!(al, bl, cl, dl, el, ar, br, cr, dr, er, 25);
    g1!(el, al, bl, cl, dl, er, ar, br, cr, dr, 26);
    g1!(dl, el, al, bl, cl, dr, er, ar, br, cr, 27);
    g1!(cl, dl, el, al, bl, cr, dr, er, ar, br, 28);
    g1!(bl, cl, dl, el, al, br, cr, dr, er, ar, 29);
    g1!(al, bl, cl, dl, el, ar, br, cr, dr, er, 30);
    g1!(el, al, bl, cl, dl, er, ar, br, cr, dr, 31);

    // Group 2 (rounds 32..48): left f2 (K=0x6ed9eba1), right f2 (K=0x6d703ef3).
    macro_rules! g2 {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $ra:ident, $rb:ident, $rc:ident, $rd:ident, $re:ident, $j:expr) => {{
            step_l!(
                $a,
                $b,
                $c,
                $d,
                $e,
                f2!($b, $c, $d),
                R_LEFT[$j],
                S_LEFT[$j],
                0x6ed9_eba1u32
            );
            step_r!(
                $ra,
                $rb,
                $rc,
                $rd,
                $re,
                f2!($rb, $rc, $rd),
                R_RIGHT[$j],
                S_RIGHT[$j],
                0x6d70_3ef3u32
            );
        }};
    }
    g2!(dl, el, al, bl, cl, dr, er, ar, br, cr, 32);
    g2!(cl, dl, el, al, bl, cr, dr, er, ar, br, 33);
    g2!(bl, cl, dl, el, al, br, cr, dr, er, ar, 34);
    g2!(al, bl, cl, dl, el, ar, br, cr, dr, er, 35);
    g2!(el, al, bl, cl, dl, er, ar, br, cr, dr, 36);
    g2!(dl, el, al, bl, cl, dr, er, ar, br, cr, 37);
    g2!(cl, dl, el, al, bl, cr, dr, er, ar, br, 38);
    g2!(bl, cl, dl, el, al, br, cr, dr, er, ar, 39);
    g2!(al, bl, cl, dl, el, ar, br, cr, dr, er, 40);
    g2!(el, al, bl, cl, dl, er, ar, br, cr, dr, 41);
    g2!(dl, el, al, bl, cl, dr, er, ar, br, cr, 42);
    g2!(cl, dl, el, al, bl, cr, dr, er, ar, br, 43);
    g2!(bl, cl, dl, el, al, br, cr, dr, er, ar, 44);
    g2!(al, bl, cl, dl, el, ar, br, cr, dr, er, 45);
    g2!(el, al, bl, cl, dl, er, ar, br, cr, dr, 46);
    g2!(dl, el, al, bl, cl, dr, er, ar, br, cr, 47);

    // Group 3 (rounds 48..64): left f3 (K=0x8f1bbcdc), right f1 (K=0x7a6d76e9).
    macro_rules! g3 {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $ra:ident, $rb:ident, $rc:ident, $rd:ident, $re:ident, $j:expr) => {{
            step_l!(
                $a,
                $b,
                $c,
                $d,
                $e,
                f3!($b, $c, $d),
                R_LEFT[$j],
                S_LEFT[$j],
                0x8f1b_bcdcu32
            );
            step_r!(
                $ra,
                $rb,
                $rc,
                $rd,
                $re,
                f1!($rb, $rc, $rd),
                R_RIGHT[$j],
                S_RIGHT[$j],
                0x7a6d_76e9u32
            );
        }};
    }
    g3!(cl, dl, el, al, bl, cr, dr, er, ar, br, 48);
    g3!(bl, cl, dl, el, al, br, cr, dr, er, ar, 49);
    g3!(al, bl, cl, dl, el, ar, br, cr, dr, er, 50);
    g3!(el, al, bl, cl, dl, er, ar, br, cr, dr, 51);
    g3!(dl, el, al, bl, cl, dr, er, ar, br, cr, 52);
    g3!(cl, dl, el, al, bl, cr, dr, er, ar, br, 53);
    g3!(bl, cl, dl, el, al, br, cr, dr, er, ar, 54);
    g3!(al, bl, cl, dl, el, ar, br, cr, dr, er, 55);
    g3!(el, al, bl, cl, dl, er, ar, br, cr, dr, 56);
    g3!(dl, el, al, bl, cl, dr, er, ar, br, cr, 57);
    g3!(cl, dl, el, al, bl, cr, dr, er, ar, br, 58);
    g3!(bl, cl, dl, el, al, br, cr, dr, er, ar, 59);
    g3!(al, bl, cl, dl, el, ar, br, cr, dr, er, 60);
    g3!(el, al, bl, cl, dl, er, ar, br, cr, dr, 61);
    g3!(dl, el, al, bl, cl, dr, er, ar, br, cr, 62);
    g3!(cl, dl, el, al, bl, cr, dr, er, ar, br, 63);

    // Group 4 (rounds 64..80): left f4 (K=0xa953fd4e), right f0 (K=0).
    macro_rules! g4 {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $ra:ident, $rb:ident, $rc:ident, $rd:ident, $re:ident, $j:expr) => {{
            step_l!(
                $a,
                $b,
                $c,
                $d,
                $e,
                f4!($b, $c, $d),
                R_LEFT[$j],
                S_LEFT[$j],
                0xa953_fd4eu32
            );
            step_r!(
                $ra,
                $rb,
                $rc,
                $rd,
                $re,
                f0!($rb, $rc, $rd),
                R_RIGHT[$j],
                S_RIGHT[$j],
                0x0000_0000u32
            );
        }};
    }
    g4!(bl, cl, dl, el, al, br, cr, dr, er, ar, 64);
    g4!(al, bl, cl, dl, el, ar, br, cr, dr, er, 65);
    g4!(el, al, bl, cl, dl, er, ar, br, cr, dr, 66);
    g4!(dl, el, al, bl, cl, dr, er, ar, br, cr, 67);
    g4!(cl, dl, el, al, bl, cr, dr, er, ar, br, 68);
    g4!(bl, cl, dl, el, al, br, cr, dr, er, ar, 69);
    g4!(al, bl, cl, dl, el, ar, br, cr, dr, er, 70);
    g4!(el, al, bl, cl, dl, er, ar, br, cr, dr, 71);
    g4!(dl, el, al, bl, cl, dr, er, ar, br, cr, 72);
    g4!(cl, dl, el, al, bl, cr, dr, er, ar, br, 73);
    g4!(bl, cl, dl, el, al, br, cr, dr, er, ar, 74);
    g4!(al, bl, cl, dl, el, ar, br, cr, dr, er, 75);
    g4!(el, al, bl, cl, dl, er, ar, br, cr, dr, 76);
    g4!(dl, el, al, bl, cl, dr, er, ar, br, cr, 77);
    g4!(cl, dl, el, al, bl, cr, dr, er, ar, br, 78);
    g4!(bl, cl, dl, el, al, br, cr, dr, er, ar, 79);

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

/// Fused scalar `hash160` (`RIPEMD160(BLAKE256(pk))`) over a single 33-byte
/// compressed public key with zero intermediate byte spill.
pub fn hash160_33(pk: &[u8; 33]) -> [u8; SIZE] {
    let b_words = blake256::sum256_33_words(pk);
    let mut x = [0u32; 16];
    for i in 0..8 {
        x[i] = b_words[i].swap_bytes();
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

/// Decred `Hash160(data) = RIPEMD160(BLAKE256(data))`.
pub fn hash160(data: &[u8]) -> [u8; SIZE] {
    if let Ok(pk) = <&[u8; 33]>::try_from(data) {
        return hash160_33(pk);
    }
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
