// SPDX-License-Identifier: ISC
//! The deterministic ticket lottery PRNG and index selection (dcrd stake
//! `lottery.go`). The treap-backed `fetchWinners` belongs to the ticket
//! state piece and is not here.

use alloc::format;
use alloc::vec::Vec;

use dcroxide_chainhash::{Hash, hash_36, hash_188, hash_array_x4, hash_array_x8, hash_h};

use crate::error::{ErrorKind, RuleError, stake_rule_error};

/// A constant derived from the hex representation of pi, mixed with the
/// caller-provided seed when initializing the PRNG (dcrd `seedConst`).
const SEED_CONST: [u8; 8] = [0x24, 0x3F, 0x6A, 0x88, 0x85, 0xA3, 0x08, 0xD3];

/// A deterministic pseudorandom number generator over BLAKE-256 producing
/// u32s from an initial seed (dcrd `Hash256PRNG`).
pub struct Hash256Prng {
    /// The seed used to initialize.
    seed: Hash,
    /// Position in the cached hash.
    hash_idx: usize,
    /// Position in the hash iterator.
    idx: u64,
    /// Cached last hash used.
    last_hash: Hash,
}

/// Zero-allocation initialization vector for a serialized 180-byte block header.
#[inline]
pub fn calc_hash256_prng_iv_180(header_bytes: &[u8; 180]) -> Hash {
    let mut buf = [0u8; 188];
    buf[..180].copy_from_slice(header_bytes);
    buf[180..188].copy_from_slice(&SEED_CONST);
    hash_188(&buf)
}

/// Batched 8-lane/4-lane SIMD initialization vectors for serialized 180-byte
/// block headers.
pub fn calc_hash256_prng_iv_batch(headers: &[[u8; 180]]) -> Vec<Hash> {
    let mut out = Vec::with_capacity(headers.len());
    let (chunks8, rem8) = headers.as_chunks::<8>();
    for chunk in chunks8 {
        let mut bufs = [[0u8; 188]; 8];
        for (dst, src) in bufs.iter_mut().zip(chunk.iter()) {
            dst[..180].copy_from_slice(src);
            dst[180..188].copy_from_slice(&SEED_CONST);
        }
        out.extend_from_slice(&hash_array_x8(&bufs));
    }
    let (chunks4, rem) = rem8.as_chunks::<4>();
    for chunk in chunks4 {
        let mut bufs = [[0u8; 188]; 4];
        for (dst, src) in bufs.iter_mut().zip(chunk.iter()) {
            dst[..180].copy_from_slice(src);
            dst[180..188].copy_from_slice(&SEED_CONST);
        }
        out.extend_from_slice(&hash_array_x4(&bufs));
    }
    for hdr in rem {
        out.push(calc_hash256_prng_iv_180(hdr));
    }
    out
}

/// The initialization vector for a given seed (dcrd `CalcHash256PRNGIV`);
/// usable with [`Hash256Prng::from_iv`] to reproduce
/// [`Hash256Prng::new`]'s stream.
pub fn calc_hash256_prng_iv(seed: &[u8]) -> Hash {
    if let Ok(hdr) = <&[u8; 180]>::try_from(seed) {
        return calc_hash256_prng_iv_180(hdr);
    }
    if seed.len() <= 248 {
        let mut buf = [0u8; 256];
        buf[..seed.len()].copy_from_slice(seed);
        #[allow(
            clippy::arithmetic_side_effects,
            reason = "seed.len() <= 248, so + 8 <= 256"
        )]
        let end = seed.len() + SEED_CONST.len();
        buf[seed.len()..end].copy_from_slice(&SEED_CONST);
        return hash_h(&buf[..end]);
    }
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "seed is held in memory and SEED_CONST.len() == 8"
    )]
    let mut buf = Vec::with_capacity(seed.len() + SEED_CONST.len());
    buf.extend_from_slice(seed);
    buf.extend_from_slice(&SEED_CONST);
    hash_h(&buf)
}

/// Precompute the rejection lower bound `2^32 % upper_bound` for repeated
/// [`Hash256Prng::uniform_random_with_min`] draws with the same `upper_bound`.
#[inline]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "upper_bound >= 2 past the early return, so % has a nonzero unsigned divisor"
)]
pub fn calc_uniform_min(upper_bound: u32) -> u32 {
    if upper_bound < 2 {
        return 0;
    }
    if upper_bound > 0x8000_0000 {
        1u32.wrapping_add(!upper_bound)
    } else {
        (0xFFFF_FFFFu32
            .wrapping_sub(upper_bound.wrapping_mul(2))
            .wrapping_add(1))
            % upper_bound
    }
}

impl Hash256Prng {
    /// A PRNG from a precomputed initialization vector (dcrd
    /// `NewHash256PRNGFromIV`).
    pub fn from_iv(iv: Hash) -> Hash256Prng {
        Hash256Prng {
            seed: iv,
            hash_idx: 0,
            idx: 0,
            last_hash: iv,
        }
    }

    /// A PRNG from a seed (dcrd `NewHash256PRNG`).
    pub fn new(seed: &[u8]) -> Hash256Prng {
        Hash256Prng::from_iv(calc_hash256_prng_iv(seed))
    }

    /// A hash referencing the current state (dcrd `StateHash`).
    pub fn state_hash(&self) -> Hash {
        let mut final_state = [0u8; 32 + 4 + 1];
        final_state[..32].copy_from_slice(&self.last_hash.0);
        final_state[32..36].copy_from_slice(&(self.idx as u32).to_be_bytes());
        final_state[36] = self.hash_idx as u8;
        hash_h(&final_state)
    }

    /// Outlined 1-in-8 rehash path for [`Self::hash256_rand`].
    #[cold]
    #[inline(never)]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "idx <= 0xFFFF_FFFF before its increment (reset immediately on overflow)"
    )]
    fn advance_block(&mut self) {
        let mut buf = [0u8; 36];
        buf[..32].copy_from_slice(&self.seed.0);
        buf[32..].copy_from_slice(&(self.idx as u32).to_be_bytes());
        self.last_hash = hash_36(&buf);
        self.idx += 1;
        self.hash_idx = 0;

        if self.idx > 0xFFFF_FFFF {
            self.seed = hash_h(&self.seed.0);
            self.last_hash = self.seed;
            self.idx = 0;
        }
    }

    /// The next random u32, updating the state (dcrd `Hash256Rand`).
    #[inline]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "hash_idx stays in 0..=7 (reset once it passes 7), so start + 4 <= 32"
    )]
    pub fn hash256_rand(&mut self) -> u32 {
        let start = self.hash_idx * 4;
        let r = u32::from_be_bytes(
            self.last_hash.0[start..start + 4]
                .try_into()
                .expect("4 bytes"),
        );
        self.hash_idx += 1;

        if self.hash_idx > 7 {
            self.advance_block();
        }

        r
    }

    /// A random value in `[0, upper_bound)` using a hoisted rejection bound
    /// from [`calc_uniform_min`].
    #[inline]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "upper_bound >= 2 past the early return, so % has a nonzero unsigned divisor"
    )]
    pub fn uniform_random_with_min(&mut self, upper_bound: u32, min: u32) -> u32 {
        if upper_bound < 2 {
            return 0;
        }
        loop {
            let r = self.hash256_rand();
            if r >= min {
                return r % upper_bound;
            }
        }
    }

    /// A random value in `[0, upper_bound)` avoiding modulo bias (dcrd
    /// `UniformRandom`, ported from arc4random_uniform).
    #[inline]
    pub fn uniform_random(&mut self, upper_bound: u32) -> u32 {
        if upper_bound < 2 {
            return 0;
        }
        let min = calc_uniform_min(upper_bound);
        self.uniform_random_with_min(upper_bound, min)
    }
}

/// Zero-allocation version of [`find_ticket_idxs`] writing `out.len()` unique
/// ticket indexes directly into `out`.
pub fn find_ticket_idxs_into(
    size: usize,
    prng: &mut Hash256Prng,
    out: &mut [usize],
) -> Result<(), RuleError> {
    let n = out.len();
    if size < n {
        return Err(stake_rule_error(
            ErrorKind::FindTicketIdxs,
            format!("cannot pick {n} unique ticket indexes from a live tickets size of {size}"),
        ));
    }

    const MAX: u64 = 0xFFFF_FFFF;
    if size as u64 > MAX {
        return Err(stake_rule_error(
            ErrorKind::FindTicketIdxs,
            format!("live tickets size ({size}) exceeds maximum allowed ({MAX})"),
        ));
    }
    let sz = size as u32;
    let min = calc_uniform_min(sz);

    let mut filled = 0usize;
    while filled < n {
        let r = prng.uniform_random_with_min(sz, min) as usize;
        if !out[..filled].contains(&r) {
            out[filled] = r;
            #[allow(clippy::arithmetic_side_effects, reason = "filled < n <= out.len()")]
            {
                filled += 1;
            }
        }
    }
    Ok(())
}

/// Find `n` unique ticket indexes from a live ticket pool of the given
/// size (dcrd `findTicketIdxs`; private there but exercised through the
/// public PRNG, exposed here for the ticket-state machinery and tests).
pub fn find_ticket_idxs(
    size: usize,
    n: u16,
    prng: &mut Hash256Prng,
) -> Result<Vec<usize>, RuleError> {
    let count = usize::from(n);
    if size < count {
        return Err(stake_rule_error(
            ErrorKind::FindTicketIdxs,
            format!("cannot pick {n} unique ticket indexes from a live tickets size of {size}"),
        ));
    }
    let mut list = alloc::vec![0usize; count];
    find_ticket_idxs_into(size, prng, &mut list)?;
    Ok(list)
}
