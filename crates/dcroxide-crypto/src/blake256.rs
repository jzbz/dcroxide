// SPDX-License-Identifier: ISC
// Vendored from dcr-rs (https://github.com/jzbz/dcr-rs) at commit fd32c1a,
// ISC licensed. Known-answer vectors regenerated against dcrd
// `crypto/blake256` v1.1.0 via
// `tools/oracle`; see also `tests/oracle_differential.rs`.
//
// UPSTREAM DELTA, DELIBERATELY NOT TAKEN: dcr-rs later added a `Drop` impl
// zeroizing `buf` and `h`, so that hashing secret material does not leave it
// in freed memory. That is right for dcr-rs, which is signing firmware and
// runs raw scalars through this hasher. It does not transfer to the dcroxide
// full node binary: the node holds no wallet private keys, and RPC credentials
// go through `Hmac<Sha256>` (see `dcroxide-rpc` `http.rs`), so nothing secret
// reaches BLAKE-256 in the node — it hashes txids, block hashes, merkle nodes
// and getwork data. (Note: the library-only client DC-net helper
// `dcroxide_mixing::dcnet::sr_mix_pads` does hash shared-secret padding seeds
// through BLAKE-256; the node does not invoke client mixing.) Adopting a
// zeroizing `Drop` would add a compiler fence to every hasher drop on the
// hottest primitive in the codebase, and dcr-rs's own comment notes the cost
// is "measurably so on short inputs", which is precisely this workload:
// 32-byte merkle nodes and 180-byte headers, millions per sync. Re-evaluate
// if the node ever starts hashing secret material through BLAKE-256.
//! BLAKE-256 (the SHA-3 finalist, 14 rounds) — NOT BLAKE2/BLAKE3.
//!
//! Decred hashes *everything* with this: transaction IDs, block hashes
//! (pre-BLAKE3-PoW), sighashes, address Hash160 (`ripemd160(blake256(x))`)
//! and the base58check checksum (`blake256(blake256(x))[..4]`). It is the
//! single most load-bearing primitive in the project, so it is vendored here
//! and pinned by known-answer vectors generated from dcrd's `crypto/blake256`
//! Go package for every padding path (see the test module), plus a live
//! differential test against the dcrd oracle in `tools/oracle`.
//!
//! Reference: dcrd `crypto/blake256` (Go), original BLAKE spec.

// Hash-core arithmetic: loop indices are bounded by fixed block/state sizes,
// the bit counter cannot overflow u64 for any physical message, and wrapping
// ops are already explicit where the algorithm calls for them.
#![allow(clippy::arithmetic_side_effects)]

/// Digest length in bytes.
pub const OUT_LEN: usize = 32;
const BLOCK_LEN: usize = 64;

#[rustfmt::skip]
const IV: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

// Fractional bits of pi — the BLAKE round constants.
#[rustfmt::skip]
const C: [u32; 16] = [
    0x243f_6a88, 0x85a3_08d3, 0x1319_8a2e, 0x0370_7344,
    0xa409_3822, 0x299f_31d0, 0x082e_fa98, 0xec4e_6c89,
    0x4528_21e6, 0x38d0_1377, 0xbe54_66cf, 0x34e9_0c6c,
    0xc0ac_29b7, 0xc97c_50dd, 0x3f84_d5b5, 0xb547_0917,
];

#[rustfmt::skip]
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Incremental BLAKE-256 hasher.
///
/// ```
/// let mut h = dcroxide_crypto::blake256::Blake256::new();
/// h.update(b"hello ");
/// h.update(b"world");
/// assert_eq!(h.finalize(), dcroxide_crypto::blake256::sum256(b"hello world"));
/// ```
#[derive(Clone)]
pub struct Blake256 {
    h: [u32; 8],
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    /// Message bits compressed so far (full blocks only).
    compressed_bits: u64,
}

impl Default for Blake256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake256 {
    /// Fresh hasher state.
    pub fn new() -> Self {
        Blake256 {
            h: IV,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
            compressed_bits: 0,
        }
    }

    /// Compress one 64-byte block. `counter` is the total message bit length
    /// this block commits to (0 for a padding-only final block — the BLAKE
    /// edge case).
    ///
    /// The fourteen rounds are written out, each with its permutation row
    /// as a constant, so every message word is read from a fixed slot and
    /// every round constant is an immediate.  A loop over `SIGMA` loads
    /// sixteen indices a round and reaches the message and the constants
    /// through them: on m3 on 2026-10-11 that form hashed 16 KiB inputs
    /// at 343 MB/s and 250-byte ones at 264, and this one at 560 and 429.
    fn compress(&mut self, block: &[u8; BLOCK_LEN], counter: u64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }

        let t0 = counter as u32;
        let t1 = (counter >> 32) as u32;

        // salt is always zero in Decred's usage.
        let [
            mut v0,
            mut v1,
            mut v2,
            mut v3,
            mut v4,
            mut v5,
            mut v6,
            mut v7,
        ] = self.h;
        let mut v8 = C[0];
        let mut v9 = C[1];
        let mut v10 = C[2];
        let mut v11 = C[3];
        let mut v12 = C[4] ^ t0;
        let mut v13 = C[5] ^ t0;
        let mut v14 = C[6] ^ t1;
        let mut v15 = C[7] ^ t1;

        macro_rules! g {
            ($a:ident, $b:ident, $c:ident, $d:ident, $x:expr, $y:expr) => {
                $a = $a.wrapping_add($b).wrapping_add($x);
                $d = ($d ^ $a).rotate_right(16);
                $c = $c.wrapping_add($d);
                $b = ($b ^ $c).rotate_right(12);
                $a = $a.wrapping_add($b).wrapping_add($y);
                $d = ($d ^ $a).rotate_right(8);
                $c = $c.wrapping_add($d);
                $b = ($b ^ $c).rotate_right(7);
            };
        }

        // One round with permutation row `$r`.  Each G mixes in
        // m[S[2i]] ^ C[S[2i+1]] then m[S[2i+1]] ^ C[S[2i]].  The row is
        // bound by reference so an unoptimized build indexes the table
        // in place and does not copy the row to the stack at every use.
        #[rustfmt::skip]
        macro_rules! round {
            ($r:expr) => {{
                const S: &[usize; 16] = &SIGMA[$r];
                g!(v0, v4, v8,  v12, m[S[0]]  ^ C[S[1]],  m[S[1]]  ^ C[S[0]]);
                g!(v1, v5, v9,  v13, m[S[2]]  ^ C[S[3]],  m[S[3]]  ^ C[S[2]]);
                g!(v2, v6, v10, v14, m[S[4]]  ^ C[S[5]],  m[S[5]]  ^ C[S[4]]);
                g!(v3, v7, v11, v15, m[S[6]]  ^ C[S[7]],  m[S[7]]  ^ C[S[6]]);
                g!(v0, v5, v10, v15, m[S[8]]  ^ C[S[9]],  m[S[9]]  ^ C[S[8]]);
                g!(v1, v6, v11, v12, m[S[10]] ^ C[S[11]], m[S[11]] ^ C[S[10]]);
                g!(v2, v7, v8,  v13, m[S[12]] ^ C[S[13]], m[S[13]] ^ C[S[12]]);
                g!(v3, v4, v9,  v14, m[S[14]] ^ C[S[15]], m[S[15]] ^ C[S[14]]);
            }};
        }

        // Fourteen rounds: the ten rows, then the first four again.
        round!(0);
        round!(1);
        round!(2);
        round!(3);
        round!(4);
        round!(5);
        round!(6);
        round!(7);
        round!(8);
        round!(9);
        round!(0);
        round!(1);
        round!(2);
        round!(3);

        // salt == 0, so the salt XOR terms vanish.
        self.h[0] ^= v0 ^ v8;
        self.h[1] ^= v1 ^ v9;
        self.h[2] ^= v2 ^ v10;
        self.h[3] ^= v3 ^ v11;
        self.h[4] ^= v4 ^ v12;
        self.h[5] ^= v5 ^ v13;
        self.h[6] ^= v6 ^ v14;
        self.h[7] ^= v7 ^ v15;
    }

    /// Absorb message bytes. May be called any number of times.
    pub fn update(&mut self, mut data: &[u8]) {
        // Top up a partially filled buffer first.
        if self.buf_len > 0 {
            let take = (BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == BLOCK_LEN {
                self.compressed_bits += (BLOCK_LEN as u64) * 8;
                let block = self.buf;
                self.compress(&block, self.compressed_bits);
                self.buf_len = 0;
            }
            if data.is_empty() {
                // Everything fit in the buffer; don't let the remainder logic
                // below clobber buf_len.
                return;
            }
        }

        // Full blocks straight from the input.  `as_chunks` hands back
        // `&[u8; BLOCK_LEN]` already, which is what `compress` takes, so
        // the block goes in without the copy through a local array that
        // `chunks_exact` forced.
        let (blocks, rem) = data.as_chunks::<BLOCK_LEN>();
        for block in blocks {
            self.compressed_bits += (BLOCK_LEN as u64) * 8;
            self.compress(block, self.compressed_bits);
        }

        self.buf[..rem.len()].copy_from_slice(rem);
        self.buf_len = rem.len();
    }

    /// Consume the hasher and return the 32-byte digest.
    pub fn finalize(mut self) -> [u8; OUT_LEN] {
        let rem = self.buf_len;
        let total_bits = self.compressed_bits + (rem as u64) * 8;

        // Padding: 0x80, zeros, a 0x01 terminator bit before the 64-bit BE
        // length. If the remainder leaves no room for the 9 trailing bytes,
        // emit two blocks.
        let mut last = [0u8; BLOCK_LEN];
        last[..rem].copy_from_slice(&self.buf[..rem]);
        last[rem] = 0x80;

        if rem <= 55 {
            // Single final block holds data bits + length.
            last[55] |= 0x01;
            last[56..].copy_from_slice(&total_bits.to_be_bytes());
            // The counter must reflect the message bits in THIS block: zero
            // for a padding-only block (message was a multiple of 64 bytes).
            let counter = if rem == 0 && total_bits != 0 {
                0
            } else {
                total_bits
            };
            self.compress(&last, counter);
        } else {
            // First padding block carries the remaining data bits (counter =
            // total), second block is length-only (counter = 0).
            self.compress(&last, total_bits);
            let mut tail = [0u8; BLOCK_LEN];
            tail[55] |= 0x01;
            tail[56..].copy_from_slice(&total_bits.to_be_bytes());
            self.compress(&tail, 0);
        }

        let mut out = [0u8; OUT_LEN];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }
}

/// One-shot BLAKE-256.
pub fn sum256(data: &[u8]) -> [u8; OUT_LEN] {
    let mut st = Blake256::new();
    st.update(data);
    st.finalize()
}

/// `blake256(blake256(x))` — used by the base58check checksum and `OP_HASH256`.
pub fn sum256d(data: &[u8]) -> [u8; OUT_LEN] {
    sum256(&sum256(data))
}

/// Number of parallel lanes in the transposed multi-buffer hasher.
pub const LANES: usize = 8;

#[inline(always)]
fn add8(a: [u32; LANES], b: [u32; LANES]) -> [u32; LANES] {
    let mut r = [0u32; LANES];
    for i in 0..LANES {
        r[i] = a[i].wrapping_add(b[i]);
    }
    r
}

#[inline(always)]
fn xor8(a: [u32; LANES], b: [u32; LANES]) -> [u32; LANES] {
    let mut r = [0u32; LANES];
    for i in 0..LANES {
        r[i] = a[i] ^ b[i];
    }
    r
}

#[inline(always)]
fn xor8_const(a: [u32; LANES], c: u32) -> [u32; LANES] {
    let mut r = [0u32; LANES];
    for i in 0..LANES {
        r[i] = a[i] ^ c;
    }
    r
}

#[inline(always)]
fn rotr8<const N: u32>(a: [u32; LANES]) -> [u32; LANES] {
    let mut r = [0u32; LANES];
    for i in 0..LANES {
        r[i] = a[i].rotate_right(N);
    }
    r
}

/// Compress eight 64-byte blocks simultaneously across transposed `[u32; 8]`
/// state words so the compiler auto-vectorizes across 256-bit SIMD registers
/// in safe Rust. Lanes with `mask[lane] == 0` leave `h[*][lane]` unchanged.
fn compress_x8(
    h: &mut [[u32; LANES]; 8],
    blocks: &[[u8; BLOCK_LEN]; LANES],
    counters: &[u64; LANES],
    mask: &[u32; LANES],
) {
    let mut m = [[0u32; LANES]; 16];
    for (lane, block) in blocks.iter().enumerate() {
        for (w, word) in m.iter_mut().enumerate() {
            let base = w * 4;
            word[lane] = u32::from_be_bytes([
                block[base],
                block[base + 1],
                block[base + 2],
                block[base + 3],
            ]);
        }
    }

    let mut t0 = [0u32; LANES];
    let mut t1 = [0u32; LANES];
    for lane in 0..LANES {
        t0[lane] = counters[lane] as u32;
        t1[lane] = (counters[lane] >> 32) as u32;
    }

    let [
        mut v0,
        mut v1,
        mut v2,
        mut v3,
        mut v4,
        mut v5,
        mut v6,
        mut v7,
    ] = *h;
    let mut v8 = [C[0]; LANES];
    let mut v9 = [C[1]; LANES];
    let mut v10 = [C[2]; LANES];
    let mut v11 = [C[3]; LANES];
    let mut v12 = xor8_const(t0, C[4]);
    let mut v13 = xor8_const(t0, C[5]);
    let mut v14 = xor8_const(t1, C[6]);
    let mut v15 = xor8_const(t1, C[7]);

    macro_rules! g8 {
        ($a:ident, $b:ident, $c:ident, $d:ident, $x:expr, $y:expr) => {
            $a = add8(add8($a, $b), $x);
            $d = rotr8::<16>(xor8($d, $a));
            $c = add8($c, $d);
            $b = rotr8::<12>(xor8($b, $c));
            $a = add8(add8($a, $b), $y);
            $d = rotr8::<8>(xor8($d, $a));
            $c = add8($c, $d);
            $b = rotr8::<7>(xor8($b, $c));
        };
    }

    #[rustfmt::skip]
    macro_rules! round8 {
        ($r:expr) => {{
            const S: &[usize; 16] = &SIGMA[$r];
            g8!(v0, v4, v8,  v12, xor8_const(m[S[0]],  C[S[1]]),  xor8_const(m[S[1]],  C[S[0]]));
            g8!(v1, v5, v9,  v13, xor8_const(m[S[2]],  C[S[3]]),  xor8_const(m[S[3]],  C[S[2]]));
            g8!(v2, v6, v10, v14, xor8_const(m[S[4]],  C[S[5]]),  xor8_const(m[S[5]],  C[S[4]]));
            g8!(v3, v7, v11, v15, xor8_const(m[S[6]],  C[S[7]]),  xor8_const(m[S[7]],  C[S[6]]));
            g8!(v0, v5, v10, v15, xor8_const(m[S[8]],  C[S[9]]),  xor8_const(m[S[9]],  C[S[8]]));
            g8!(v1, v6, v11, v12, xor8_const(m[S[10]], C[S[11]]), xor8_const(m[S[11]], C[S[10]]));
            g8!(v2, v7, v8,  v13, xor8_const(m[S[12]], C[S[13]]), xor8_const(m[S[13]], C[S[12]]));
            g8!(v3, v4, v9,  v14, xor8_const(m[S[14]], C[S[15]]), xor8_const(m[S[15]], C[S[14]]));
        }};
    }

    round8!(0);
    round8!(1);
    round8!(2);
    round8!(3);
    round8!(4);
    round8!(5);
    round8!(6);
    round8!(7);
    round8!(8);
    round8!(9);
    round8!(0);
    round8!(1);
    round8!(2);
    round8!(3);

    let hi = [v8, v9, v10, v11, v12, v13, v14, v15];
    let lo = [v0, v1, v2, v3, v4, v5, v6, v7];
    for w in 0..8 {
        for lane in 0..LANES {
            h[w][lane] ^= (lo[w][lane] ^ hi[w][lane]) & mask[lane];
        }
    }
}

#[inline]
fn extract_digests_x8(h: &[[u32; LANES]; 8]) -> [[u8; OUT_LEN]; LANES] {
    let mut out = [[0u8; OUT_LEN]; LANES];
    for (w, word) in h.iter().enumerate() {
        let base = w * 4;
        for lane in 0..LANES {
            out[lane][base..base + 4].copy_from_slice(&word[lane].to_be_bytes());
        }
    }
    out
}

#[inline]
fn total_compression_blocks(len: usize) -> usize {
    let full = len / BLOCK_LEN;
    let rem = len % BLOCK_LEN;
    if rem <= 55 { full + 1 } else { full + 2 }
}

#[inline]
fn nth_padded_block(data: &[u8], block_idx: usize) -> ([u8; BLOCK_LEN], u64) {
    let full = data.len() / BLOCK_LEN;
    let rem = data.len() % BLOCK_LEN;
    let total_bits = (data.len() as u64) * 8;
    if block_idx < full {
        let start = block_idx * BLOCK_LEN;
        let mut blk = [0u8; BLOCK_LEN];
        blk.copy_from_slice(&data[start..start + BLOCK_LEN]);
        let counter = ((block_idx + 1) as u64) * ((BLOCK_LEN as u64) * 8);
        return (blk, counter);
    }
    if block_idx == full {
        let start = full * BLOCK_LEN;
        let mut last = [0u8; BLOCK_LEN];
        last[..rem].copy_from_slice(&data[start..]);
        last[rem] = 0x80;
        if rem <= 55 {
            last[55] |= 0x01;
            last[56..].copy_from_slice(&total_bits.to_be_bytes());
            let counter = if rem == 0 && total_bits != 0 {
                0
            } else {
                total_bits
            };
            return (last, counter);
        }
        return (last, total_bits);
    }
    // Second padding block when `rem > 55`.
    let mut tail = [0u8; BLOCK_LEN];
    tail[55] |= 0x01;
    tail[56..].copy_from_slice(&total_bits.to_be_bytes());
    (tail, 0)
}

/// Hash eight fixed-size byte arrays of identical length `N` simultaneously
/// across 8 SIMD-friendly lanes (e.g. `N = 64` for merkle pairs / `tx_hash_full`,
/// `N = 180` for `BlockHeader`s).
pub fn sum256_array_x8<const N: usize>(inputs: &[[u8; N]; LANES]) -> [[u8; OUT_LEN]; LANES] {
    let mut h = [
        [IV[0]; LANES],
        [IV[1]; LANES],
        [IV[2]; LANES],
        [IV[3]; LANES],
        [IV[4]; LANES],
        [IV[5]; LANES],
        [IV[6]; LANES],
        [IV[7]; LANES],
    ];
    let all_active = [u32::MAX; LANES];
    let blocks = total_compression_blocks(N);
    for b in 0..blocks {
        let mut blks = [[0u8; BLOCK_LEN]; LANES];
        let mut counters = [0u64; LANES];
        for lane in 0..LANES {
            let (blk, c) = nth_padded_block(&inputs[lane], b);
            blks[lane] = blk;
            counters[lane] = c;
        }
        compress_x8(&mut h, &blks, &counters, &all_active);
    }
    extract_digests_x8(&h)
}

/// Hash eight arbitrary-length byte slices simultaneously across 8
/// SIMD-friendly lanes, masking completed lanes once their final padding
/// block has been absorbed.
pub fn sum256_slices_x8(inputs: [&[u8]; LANES]) -> [[u8; OUT_LEN]; LANES] {
    let mut h = [
        [IV[0]; LANES],
        [IV[1]; LANES],
        [IV[2]; LANES],
        [IV[3]; LANES],
        [IV[4]; LANES],
        [IV[5]; LANES],
        [IV[6]; LANES],
        [IV[7]; LANES],
    ];
    let mut lane_blocks = [0usize; LANES];
    let mut max_blocks = 0usize;
    for lane in 0..LANES {
        let b = total_compression_blocks(inputs[lane].len());
        lane_blocks[lane] = b;
        if b > max_blocks {
            max_blocks = b;
        }
    }
    for b in 0..max_blocks {
        let mut blks = [[0u8; BLOCK_LEN]; LANES];
        let mut counters = [0u64; LANES];
        let mut mask = [0u32; LANES];
        for lane in 0..LANES {
            if b < lane_blocks[lane] {
                let (blk, c) = nth_padded_block(inputs[lane], b);
                blks[lane] = blk;
                counters[lane] = c;
                mask[lane] = u32::MAX;
            }
        }
        compress_x8(&mut h, &blks, &counters, &mask);
    }
    extract_digests_x8(&h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Known-answer vectors generated from dcrd's `crypto/blake256` Go package
    /// over the pattern `data[i] = i as u8`. Lengths chosen to hit every
    /// padding path: empty, short, the 55/56 single-vs-double padding-block
    /// boundary, exact block multiples, and multi-block messages.
    const DCRD_KATS: &[(usize, &str)] = &[
        (
            0,
            "716f6e863f744b9ac22c97ec7b76ea5f5908bc5b2f67c61510bfc4751384ea7a",
        ),
        (
            1,
            "0ce8d4ef4dd7cd8d62dfded9d4edb0a774ae6a41929a74da23109e8f11139c87",
        ),
        (
            32,
            "7b436b39de7d670e0cfe96d08f3c7651897d2502d71b37f031566e2bacbf4d16",
        ),
        (
            54,
            "6df0b232d9b4e86db83389705549c7f562b0700f7832d8a45062c7a87f550b59",
        ),
        (
            55,
            "d7ec78bc615d99e41d371cf6401449969144b5f789bde014a9aeafd8987257f2",
        ),
        (
            56,
            "26ca422697c9fabc642129b1a5669be07fb0a3c31f14f1c7859e048ad5958e44",
        ),
        (
            57,
            "dc195afd20d35ee995b7ccc090ff139b6ca0782ff7188acfb08c9420ad71daa3",
        ),
        (
            63,
            "cfce445066d35322557b432540bd2f0af4caf9f426568236d9944426a5df792a",
        ),
        (
            64,
            "4432b2c1e983b0c326583516920f3949c2acf5d85a99353601228cab40c867bc",
        ),
        (
            65,
            "106cdd00dc14e257b1130d026b9fcc2c5ecbaae08fec13af0002ad6054c7bbd5",
        ),
        (
            119,
            "7271691baf3f4ea7795006522897316eccd614816fa4fe10c546c11e882ac016",
        ),
        (
            120,
            "6b4831d9c2ab2403b17ce7063f804ce559db6951563678294acd9a0a418bab35",
        ),
        (
            121,
            "bf3937b82aa6021d6dc77a967f5ded0387ab11a1b325325c1eb098260655c76c",
        ),
        (
            127,
            "1446de0b1bc379c8b05fef5b9af281f322904af57c217351057cc955fd89d58a",
        ),
        (
            128,
            "70a7b33d6d251c06757362fa717d0b19ceb0ebdccf48300a98156b5bb6b8c9a5",
        ),
        (
            129,
            "e382768b94ee0f9e7539b78c6252dbd3dcf54bc53de9670a02d85b6fc92d7e76",
        ),
        (
            200,
            "c4d944c2b1c00a8ee627726b35d4cd7fe018de090bc637553cc782e25f974cba",
        ),
    ];

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| i as u8).collect()
    }

    #[test]
    fn dcrd_generated_kats() {
        for &(n, want) in DCRD_KATS {
            assert_eq!(hex(&sum256(&pattern(n))), want, "one-shot, len {n}");
        }
    }

    #[test]
    fn incremental_matches_one_shot_for_every_split() {
        // Feed each KAT message in two pieces at every possible split point:
        // the buffered/full-block/remainder paths in update() all get hit.
        for &(n, want) in DCRD_KATS {
            let data = pattern(n);
            for split in 0..=n {
                let mut h = Blake256::new();
                h.update(&data[..split]);
                h.update(&data[split..]);
                assert_eq!(hex(&h.finalize()), want, "len {n}, split {split}");
            }
        }
    }

    #[test]
    fn incremental_byte_at_a_time() {
        let data = pattern(200);
        let mut h = Blake256::new();
        for b in &data {
            h.update(core::slice::from_ref(b));
        }
        assert_eq!(h.finalize(), sum256(&data));
    }

    #[test]
    fn empty_string_kat() {
        // Canonical BLAKE-256 known-answer test.
        assert_eq!(
            hex(&sum256(b"")),
            "716f6e863f744b9ac22c97ec7b76ea5f5908bc5b2f67c61510bfc4751384ea7a"
        );
    }

    #[test]
    fn single_zero_byte_kat() {
        assert_eq!(
            hex(&sum256(&[0u8])),
            "0ce8d4ef4dd7cd8d62dfded9d4edb0a774ae6a41929a74da23109e8f11139c87"
        );
    }

    #[test]
    fn double_hash_kat() {
        // blake256d("") == blake256(blake256("")).
        assert_eq!(sum256d(b""), sum256(&sum256(b"")));
    }

    /// The counter's high word.  `t1` stays zero until 2^32 bits
    /// (512 MiB) have gone through one hasher, so no vector above reaches
    /// the two state words it is mixed into, and neither does the oracle
    /// test, whose inputs stop at 4096 bytes.  Each case starts from the
    /// IV with the bit count preset, as if that much had been compressed
    /// already: 100 bytes then take a data block and one padding block,
    /// 120 bytes a data block and two, and every block but the last of
    /// the second case carries a nonzero `t1`.  The digests are dcrd's:
    /// `crypto/blake256` v1.1.0, a `Hasher256` unmarshalled from a fresh
    /// state with its counter set to the same value.
    #[test]
    fn counter_high_word_is_mixed_in() {
        const PRESET_BITS: u64 = 0x0123_4567_0000_0000;
        const WANT: &[(usize, &str)] = &[
            (
                100,
                "85a10ef230333bbbeac87954dcd32fdaaf688df953e5921ffc8ea735894e3903",
            ),
            (
                120,
                "a28af7595426f09407906dffba0872dbbcdfa3edba307da49830427c67ae62b6",
            ),
        ];
        for &(n, want) in WANT {
            let mut h = Blake256::new();
            h.compressed_bits = PRESET_BITS;
            h.update(&pattern(n));
            assert_eq!(hex(&h.finalize()), want, "preset counter, len {n}");
        }
    }

    #[test]
    fn x8_matches_single_lane_across_all_padding_boundaries() {
        let lens: [usize; 17] = [
            0, 1, 32, 54, 55, 56, 57, 63, 64, 65, 119, 120, 121, 127, 128, 180, 333,
        ];
        let patterns: Vec<Vec<u8>> = lens
            .iter()
            .enumerate()
            .map(|(k, &n)| {
                (0..n)
                    .map(|i| (i.wrapping_mul(17).wrapping_add(k * 31)) as u8)
                    .collect()
            })
            .collect();
        for start in 0..patterns.len() {
            let slices: [&[u8]; LANES] =
                core::array::from_fn(|lane| patterns[(start + lane) % patterns.len()].as_slice());
            let got = sum256_slices_x8(slices);
            for lane in 0..LANES {
                assert_eq!(
                    got[lane],
                    sum256(slices[lane]),
                    "slices_x8 start={start} lane={lane}"
                );
            }
        }

        let arr64: [[u8; 64]; LANES] = core::array::from_fn(|lane| {
            core::array::from_fn(|i| (i.wrapping_add(lane * 13)) as u8)
        });
        let got64 = sum256_array_x8(&arr64);
        for lane in 0..LANES {
            assert_eq!(got64[lane], sum256(&arr64[lane]));
        }

        let arr180: [[u8; 180]; LANES] = core::array::from_fn(|lane| {
            core::array::from_fn(|i| (i.wrapping_mul(7).wrapping_add(lane * 29)) as u8)
        });
        let got180 = sum256_array_x8(&arr180);
        for lane in 0..LANES {
            assert_eq!(got180[lane], sum256(&arr180[lane]));
        }
    }
}
