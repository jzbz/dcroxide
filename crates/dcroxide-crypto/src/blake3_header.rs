// SPDX-License-Identifier: ISC
//! Fixed 180-byte BLAKE3 PoW header hashing (DCP0011 `PowHashV2`) with
//! safe-Rust horizontal multi-buffer SIMD (`blake3_headers_180_x8` and
//! `blake3_headers_180_x4`).
//!
//! Every Decred block header is 180 bytes: a single BLAKE3 chunk of three
//! 64-byte blocks (`64 + 64 + 52`), requiring no chunk-tree stack and only
//! three compressions per lane. Transposed `[u32; L]` state words let the
//! compiler auto-vectorize across 128-bit or 256-bit SIMD registers under
//! `#![forbid(unsafe_code)]`.

// Hash-core arithmetic: indices are fixed constants and wrapping ops are
// explicit wherever the BLAKE3 compression function wraps modulo 2^32.
#![allow(clippy::arithmetic_side_effects)]

/// BLAKE3 digest length in bytes.
pub const OUT_LEN: usize = 32;

/// Fixed byte length of a serialized Decred block header.
pub const HEADER_LEN: usize = 180;

const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const FLAG_CHUNK_START: u32 = 1 << 0;
const FLAG_CHUNK_END: u32 = 1 << 1;
const FLAG_ROOT: u32 = 1 << 3;

#[rustfmt::skip]
const ROUND_SCHEDULES: [[usize; 16]; 7] = [
    [0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15],
    [2,  6,  3, 10,  7,  0,  4, 13,  1, 11, 12,  5,  9, 14, 15,  8],
    [3,  4, 10, 12, 13,  2,  7, 14,  6,  5,  9,  0, 11, 15,  8,  1],
    [10, 7, 12,  9, 14,  3, 13, 15,  4,  0, 11,  2,  5,  8,  1,  6],
    [12, 13, 9, 11, 15, 10, 14,  8,  7,  2,  5,  3,  0,  1,  6,  4],
    [9, 14, 11,  5,  8, 12, 15,  1, 13,  3,  0, 10,  2,  6,  4,  7],
    [11, 15, 5,  0,  1,  9,  8,  6, 14, 10,  2, 12,  3,  4,  7, 13],
];

#[inline(always)]
fn add_lanes<const L: usize>(a: [u32; L], b: [u32; L]) -> [u32; L] {
    let mut r = [0u32; L];
    for i in 0..L {
        r[i] = a[i].wrapping_add(b[i]);
    }
    r
}

#[inline(always)]
fn xor_lanes<const L: usize>(a: [u32; L], b: [u32; L]) -> [u32; L] {
    let mut r = [0u32; L];
    for i in 0..L {
        r[i] = a[i] ^ b[i];
    }
    r
}

#[inline(always)]
fn rotr_lanes<const L: usize, const N: u32>(a: [u32; L]) -> [u32; L] {
    let mut r = [0u32; L];
    for i in 0..L {
        r[i] = a[i].rotate_right(N);
    }
    r
}

#[inline(always)]
fn compress_lanes<const L: usize>(
    cv: &mut [[u32; L]; 8],
    m: &[[u32; L]; 16],
    block_len: u32,
    flags: u32,
) {
    let [
        mut v0,
        mut v1,
        mut v2,
        mut v3,
        mut v4,
        mut v5,
        mut v6,
        mut v7,
    ] = *cv;
    let mut v8 = [IV[0]; L];
    let mut v9 = [IV[1]; L];
    let mut v10 = [IV[2]; L];
    let mut v11 = [IV[3]; L];
    let mut v12 = [0u32; L];
    let mut v13 = [0u32; L];
    let mut v14 = [block_len; L];
    let mut v15 = [flags; L];

    macro_rules! g {
        ($a:ident, $b:ident, $c:ident, $d:ident, $mx:expr, $my:expr) => {
            $a = add_lanes(add_lanes($a, $b), $mx);
            $d = rotr_lanes::<L, 16>(xor_lanes($d, $a));
            $c = add_lanes($c, $d);
            $b = rotr_lanes::<L, 12>(xor_lanes($b, $c));
            $a = add_lanes(add_lanes($a, $b), $my);
            $d = rotr_lanes::<L, 8>(xor_lanes($d, $a));
            $c = add_lanes($c, $d);
            $b = rotr_lanes::<L, 7>(xor_lanes($b, $c));
        };
    }

    macro_rules! round {
        ($r:expr) => {{
            const S: &[usize; 16] = &ROUND_SCHEDULES[$r];
            g!(v0, v4, v8, v12, m[S[0]], m[S[1]]);
            g!(v1, v5, v9, v13, m[S[2]], m[S[3]]);
            g!(v2, v6, v10, v14, m[S[4]], m[S[5]]);
            g!(v3, v7, v11, v15, m[S[6]], m[S[7]]);
            g!(v0, v5, v10, v15, m[S[8]], m[S[9]]);
            g!(v1, v6, v11, v12, m[S[10]], m[S[11]]);
            g!(v2, v7, v8, v13, m[S[12]], m[S[13]]);
            g!(v3, v4, v9, v14, m[S[14]], m[S[15]]);
        }};
    }

    round!(0);
    round!(1);
    round!(2);
    round!(3);
    round!(4);
    round!(5);
    round!(6);

    cv[0] = xor_lanes(v0, v8);
    cv[1] = xor_lanes(v1, v9);
    cv[2] = xor_lanes(v2, v10);
    cv[3] = xor_lanes(v3, v11);
    cv[4] = xor_lanes(v4, v12);
    cv[5] = xor_lanes(v5, v13);
    cv[6] = xor_lanes(v6, v14);
    cv[7] = xor_lanes(v7, v15);
}

#[inline(always)]
fn blake3_headers_180_lanes<const L: usize>(headers: &[[u8; HEADER_LEN]; L]) -> [[u8; OUT_LEN]; L] {
    let mut cv = [
        [IV[0]; L], [IV[1]; L], [IV[2]; L], [IV[3]; L], [IV[4]; L], [IV[5]; L], [IV[6]; L],
        [IV[7]; L],
    ];
    let mut m = [[0u32; L]; 16];

    // Block 0: bytes 0..64 (CHUNK_START)
    for (w, word) in m.iter_mut().enumerate() {
        let base = w * 4;
        for lane in 0..L {
            let h = &headers[lane];
            word[lane] = u32::from_le_bytes([h[base], h[base + 1], h[base + 2], h[base + 3]]);
        }
    }
    compress_lanes(&mut cv, &m, 64, FLAG_CHUNK_START);

    // Block 1: bytes 64..128 (flags = 0)
    for (w, word) in m.iter_mut().enumerate() {
        let base = 64 + w * 4;
        for lane in 0..L {
            let h = &headers[lane];
            word[lane] = u32::from_le_bytes([h[base], h[base + 1], h[base + 2], h[base + 3]]);
        }
    }
    compress_lanes(&mut cv, &m, 64, 0);

    // Block 2: bytes 128..180 (52 bytes = 13 words + 3 zero words, CHUNK_END | ROOT)
    for (w, word) in m[..13].iter_mut().enumerate() {
        let base = 128 + w * 4;
        for lane in 0..L {
            let h = &headers[lane];
            word[lane] = u32::from_le_bytes([h[base], h[base + 1], h[base + 2], h[base + 3]]);
        }
    }
    m[13] = [0u32; L];
    m[14] = [0u32; L];
    m[15] = [0u32; L];
    compress_lanes(&mut cv, &m, 52, FLAG_CHUNK_END | FLAG_ROOT);

    let mut out = [[0u8; OUT_LEN]; L];
    for (w, word) in cv.iter().enumerate() {
        let base = w * 4;
        for lane in 0..L {
            out[lane][base..base + 4].copy_from_slice(&word[lane].to_le_bytes());
        }
    }
    out
}

/// Compute BLAKE3 (`PowHashV2`) for a single 180-byte block header.
pub fn blake3_header_180(header: &[u8; HEADER_LEN]) -> [u8; OUT_LEN] {
    let mut cv = IV;
    let mut m = [0u32; 16];

    #[inline(always)]
    fn compress_scalar(cv: &mut [u32; 8], m: &[u32; 16], block_len: u32, flags: u32) {
        let [
            mut v0,
            mut v1,
            mut v2,
            mut v3,
            mut v4,
            mut v5,
            mut v6,
            mut v7,
        ] = *cv;
        let mut v8 = IV[0];
        let mut v9 = IV[1];
        let mut v10 = IV[2];
        let mut v11 = IV[3];
        let mut v12 = 0u32;
        let mut v13 = 0u32;
        let mut v14 = block_len;
        let mut v15 = flags;

        macro_rules! g {
            ($a:ident, $b:ident, $c:ident, $d:ident, $mx:expr, $my:expr) => {
                $a = $a.wrapping_add($b).wrapping_add($mx);
                $d = ($d ^ $a).rotate_right(16);
                $c = $c.wrapping_add($d);
                $b = ($b ^ $c).rotate_right(12);
                $a = $a.wrapping_add($b).wrapping_add($my);
                $d = ($d ^ $a).rotate_right(8);
                $c = $c.wrapping_add($d);
                $b = ($b ^ $c).rotate_right(7);
            };
        }

        macro_rules! round {
            ($r:expr) => {{
                const S: &[usize; 16] = &ROUND_SCHEDULES[$r];
                g!(v0, v4, v8, v12, m[S[0]], m[S[1]]);
                g!(v1, v5, v9, v13, m[S[2]], m[S[3]]);
                g!(v2, v6, v10, v14, m[S[4]], m[S[5]]);
                g!(v3, v7, v11, v15, m[S[6]], m[S[7]]);
                g!(v0, v5, v10, v15, m[S[8]], m[S[9]]);
                g!(v1, v6, v11, v12, m[S[10]], m[S[11]]);
                g!(v2, v7, v8, v13, m[S[12]], m[S[13]]);
                g!(v3, v4, v9, v14, m[S[14]], m[S[15]]);
            }};
        }

        round!(0);
        round!(1);
        round!(2);
        round!(3);
        round!(4);
        round!(5);
        round!(6);

        cv[0] = v0 ^ v8;
        cv[1] = v1 ^ v9;
        cv[2] = v2 ^ v10;
        cv[3] = v3 ^ v11;
        cv[4] = v4 ^ v12;
        cv[5] = v5 ^ v13;
        cv[6] = v6 ^ v14;
        cv[7] = v7 ^ v15;
    }

    for (w, word) in m.iter_mut().enumerate() {
        let base = w * 4;
        *word = u32::from_le_bytes([
            header[base],
            header[base + 1],
            header[base + 2],
            header[base + 3],
        ]);
    }
    compress_scalar(&mut cv, &m, 64, FLAG_CHUNK_START);

    for (w, word) in m.iter_mut().enumerate() {
        let base = 64 + w * 4;
        *word = u32::from_le_bytes([
            header[base],
            header[base + 1],
            header[base + 2],
            header[base + 3],
        ]);
    }
    compress_scalar(&mut cv, &m, 64, 0);

    for (w, word) in m[..13].iter_mut().enumerate() {
        let base = 128 + w * 4;
        *word = u32::from_le_bytes([
            header[base],
            header[base + 1],
            header[base + 2],
            header[base + 3],
        ]);
    }
    m[13] = 0;
    m[14] = 0;
    m[15] = 0;
    compress_scalar(&mut cv, &m, 52, FLAG_CHUNK_END | FLAG_ROOT);

    let mut out = [0u8; OUT_LEN];
    for (w, word) in cv.iter().enumerate() {
        out[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Compute BLAKE3 (`PowHashV2`) simultaneously for eight 180-byte headers.
pub fn blake3_headers_180_x8(headers: &[[u8; HEADER_LEN]; 8]) -> [[u8; OUT_LEN]; 8] {
    blake3_headers_180_lanes(headers)
}

/// Compute BLAKE3 (`PowHashV2`) simultaneously for four 180-byte headers.
pub fn blake3_headers_180_x4(headers: &[[u8; HEADER_LEN]; 4]) -> [[u8; OUT_LEN]; 4] {
    blake3_headers_180_lanes(headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kat_and_lane_parity() {
        // Official BLAKE3 test vector for 180 bytes of `i % 251`, matching
        // dcrd's `lukechampine.com/blake3` and `dcroxide-wire`.
        let kat_hdr: [u8; HEADER_LEN] = core::array::from_fn(|i| (i % 251) as u8);
        let z = blake3_header_180(&kat_hdr);
        let z_hex: String = z.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            z_hex,
            "0147415f175cc3336f70466c43558133769c06815ddcaf30a55d11158efe90b9"
        );

        let mut batch8 = [[0u8; HEADER_LEN]; 8];
        for (lane, hdr) in batch8.iter_mut().enumerate() {
            for (i, b) in hdr.iter_mut().enumerate() {
                *b = (lane
                    .wrapping_mul(73)
                    .wrapping_add(i.wrapping_mul(31))
                    .wrapping_add(17)) as u8;
            }
        }
        let got8 = blake3_headers_180_x8(&batch8);
        for lane in 0..8 {
            assert_eq!(got8[lane], blake3_header_180(&batch8[lane]));
        }

        let batch4: [[u8; HEADER_LEN]; 4] = [batch8[0], batch8[1], batch8[2], batch8[3]];
        let got4 = blake3_headers_180_x4(&batch4);
        for lane in 0..4 {
            assert_eq!(got4[lane], got8[lane]);
        }
    }
}
