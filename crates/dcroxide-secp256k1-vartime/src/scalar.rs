// SPDX-License-Identifier: ISC AND MIT
//
// Derived from libsecp256k1 src/scalar_4x64_impl.h (Copyright (c) 2013,
// 2014 Pieter Wuille), src/scalar_4x64.h (Copyright (c) 2014 Pieter
// Wuille) and src/scalar_impl.h (Copyright (c) 2014 Pieter Wuille), as
// vendored by secp256k1-sys 0.14.1.  MIT; see NOTICE.
//
//! Integers mod the group order N in libsecp256k1's 4x64 representation,
//! the portable C paths of `scalar_4x64_impl.h` (its x86_64 assembly
//! blocks at :352-604 and :683-817 are not ported: the pure-Rust rule
//! forbids them, and the libsecp256k1 the node ran before did not build
//! them either).  Public data only: everything here is variable time where
//! that is convenient.
//!
//! Beside bytes in and out, addition, negation, multiplication and the
//! inverse, the multiply's pieces are here: bit access for the wNAF
//! builder, the split of a scalar at bit 128 (`split_128`, for the
//! generator's two tables), and the GLV split by the endomorphism
//! (`split_lambda`, scalar_impl.h:142-180) with its rounded product
//! `mul_shift_var`.  Builds with debug assertions check every GLV split
//! against the identity and the bounds that libsecp256k1's proof gives
//! (`split_lambda_verify`, scalar_impl.h:287-317).

#[cfg(any(debug_assertions, test))]
use core::cmp::Ordering;
use core::ops::{Add, Mul, Neg};

/// N's limbs, little-endian (`SECP256K1_N_0..3`, scalar_4x64_impl.h:16-19).
const N: [u64; 4] = [
    0xBFD2_5E8C_D036_4141,
    0xBAAE_DCE6_AF48_A03B,
    0xFFFF_FFFF_FFFF_FFFE,
    0xFFFF_FFFF_FFFF_FFFF,
];
/// 2^256 - N, limb by limb (`SECP256K1_N_C_0..2`, scalar_4x64_impl.h:22-24).
const N_C_0: u64 = (!N[0]).wrapping_add(1);
const N_C_1: u64 = !N[1];
const N_C_2: u64 = 1;

/// An integer mod the secp256k1 group order N, always fully reduced
/// (below N).  Every operation on it is variable time: it is for public
/// values (signature components, hashes, the scalars of a verification)
/// and never for a private key or a nonce.
#[derive(Clone, Copy, Debug)]
pub struct Scalar {
    /// Limbs, little-endian, the value below N.
    d: [u64; 4],
}

impl PartialEq for Scalar {
    /// `scalar_eq` (scalar_4x64_impl.h:886-891): the limbs are canonical,
    /// so equal values have equal limbs.
    fn eq(&self, other: &Self) -> bool {
        self.d == other.d
    }
}

impl Eq for Scalar {}

/// The accumulator of libsecp256k1's `muladd`/`sumadd`/`extract` macros
/// (scalar_4x64_impl.h:285-349): (c0, c1, c2), 192 bits.
struct Acc {
    c0: u64,
    c1: u64,
    c2: u64,
}

impl Acc {
    /// `muladd(a,b)` (:288-301): add a*b to (c0,c1,c2).
    #[inline(always)]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "the macro's bounds: a u64 by u64 product fits u128, its high \
                  half is at most 2^64-2 so adding c0's carry cannot wrap, and \
                  c2 never overflows by the callers' contract (:299), asserted \
                  in debug"
    )]
    fn muladd(&mut self, a: u64, b: u64) {
        let t = u128::from(a) * u128::from(b);
        let mut th = (t >> 64) as u64; // at most 0xFFFFFFFFFFFFFFFE
        let tl = t as u64;
        let (c0, o) = self.c0.overflowing_add(tl); // overflow is handled on the next line
        self.c0 = c0;
        th += u64::from(o); // at most 0xFFFFFFFFFFFFFFFF
        let (c1, o) = self.c1.overflowing_add(th); // overflow is handled on the next line
        self.c1 = c1;
        self.c2 += u64::from(o); // never overflows by contract (verified in the next line)
        debug_assert!((self.c1 >= th) || (self.c2 != 0));
    }

    /// `muladd_fast(a,b)` (:304-316): add a*b to (c0,c1); c1 must not
    /// overflow.
    #[inline(always)]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "the macro's bounds: the product fits u128, its high half \
                  plus c0's carry fits u64, and c1 does not overflow by the \
                  callers' contract (:314), asserted in debug"
    )]
    fn muladd_fast(&mut self, a: u64, b: u64) {
        let t = u128::from(a) * u128::from(b);
        let mut th = (t >> 64) as u64; // at most 0xFFFFFFFFFFFFFFFE
        let tl = t as u64;
        let (c0, o) = self.c0.overflowing_add(tl); // overflow is handled on the next line
        self.c0 = c0;
        th += u64::from(o); // at most 0xFFFFFFFFFFFFFFFF
        self.c1 += th; // never overflows by contract (verified in the next line)
        debug_assert!(self.c1 >= th);
    }

    /// `sumadd(a)` (:319-325): add a to (c0,c1,c2).
    #[inline(always)]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "c2 never overflows by the callers' contract (:324)"
    )]
    fn sumadd(&mut self, a: u64) {
        let (c0, over) = self.c0.overflowing_add(a); // overflow is handled on the next line
        self.c0 = c0;
        let (c1, o) = self.c1.overflowing_add(u64::from(over)); // overflow is handled on the next line
        self.c1 = c1;
        self.c2 += u64::from(o); // never overflows by contract
    }

    /// `sumadd_fast(a)` (:328-333): add a to (c0,c1); c1 must not overflow
    /// and c2 must be 0.
    #[inline(always)]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "c1 does not overflow by the callers' contract (:331), \
                  asserted in debug"
    )]
    fn sumadd_fast(&mut self, a: u64) {
        let (c0, o) = self.c0.overflowing_add(a); // overflow is handled on the next line
        self.c0 = c0;
        self.c1 += u64::from(o); // never overflows by contract (verified the next line)
        debug_assert!((self.c1 != 0) | (self.c0 >= a));
        debug_assert!(self.c2 == 0);
    }

    /// `extract(n)` (:336-341): take c0 and shift the accumulator down a
    /// word.
    #[inline(always)]
    fn extract(&mut self) -> u64 {
        let n = self.c0;
        self.c0 = self.c1;
        self.c1 = self.c2;
        self.c2 = 0;
        n
    }

    /// `extract_fast(n)` (:344-349): the same when c2 is 0.
    #[inline(always)]
    fn extract_fast(&mut self) -> u64 {
        let n = self.c0;
        self.c0 = self.c1;
        self.c1 = 0;
        debug_assert!(self.c2 == 0);
        n
    }
}

impl Scalar {
    /// Zero.
    pub const ZERO: Self = Self { d: [0; 4] };
    /// One (tests).
    #[cfg(test)]
    pub(crate) const ONE: Self = Self { d: [1, 0, 0, 0] };

    /// `SECP256K1_SCALAR_CONST` (scalar_4x64.h:17): eight big-endian
    /// 32-bit words.  The value must be below N, which is why this is
    /// crate-internal.
    #[must_use]
    pub(crate) const fn from_be_u32(w: [u32; 8]) -> Self {
        Self {
            d: [
                join32(w[6], w[7]),
                join32(w[4], w[5]),
                join32(w[2], w[3]),
                join32(w[0], w[1]),
            ],
        }
    }

    /// The limbs, little-endian.
    #[cfg(test)]
    #[inline(always)]
    #[must_use]
    pub(crate) const fn limbs(&self) -> &[u64; 4] {
        &self.d
    }

    /// `SECP256K1_SCALAR_VERIFY` (`scalar_verify`, scalar_impl.h:42-46):
    /// the value is below N.  Debug builds only; it reads and never writes.
    #[inline(always)]
    fn verify(&self) {
        debug_assert!(!check_overflow(&self.d), "scalar >= N");
    }

    /// `scalar_set_int` (scalar_4x64_impl.h:32-39), for the tests.
    #[cfg(test)]
    pub(crate) const fn from_u32(v: u32) -> Self {
        Self {
            d: [v as u64, 0, 0, 0],
        }
    }

    /// `scalar_get_bits_limb32` (scalar_4x64_impl.h:41-48): `count` bits
    /// at `offset`, within one 32-bit-aligned word.
    #[cfg(test)]
    #[inline(always)]
    #[must_use]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "count in 1..=32 and offset <= 256 - count (asserted in \
                  debug), so the shifts are below 64 and the index below 4"
    )]
    pub(crate) fn get_bits_limb32(&self, offset: u32, count: u32) -> u32 {
        self.verify();
        debug_assert!(count > 0 && count <= 32);
        debug_assert!(offset <= 256 - count);
        debug_assert!((offset + count - 1) >> 5 == offset >> 5);
        ((self.d[(offset >> 6) as usize] >> (offset & 0x3F)) as u32) & (0xFFFF_FFFF >> (32 - count))
    }

    /// `scalar_get_bits_var` (scalar_4x64_impl.h:50-62): `count` bits at
    /// `offset`, possibly across a limb boundary.
    #[cfg(test)]
    #[inline(always)]
    #[must_use]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "count in 1..=32 and offset <= 256 - count (asserted in \
                  debug): the shifts are below 64, and the second limb is \
                  read only when the bits cross into it, so its index is \
                  below 4"
    )]
    pub(crate) fn get_bits_var(&self, offset: u32, count: u32) -> u32 {
        self.verify();
        debug_assert!(count > 0 && count <= 32);
        debug_assert!(offset <= 256 - count);
        let lo = (offset >> 6) as usize;
        let sh = offset & 0x3F;
        if (offset + count - 1) >> 6 == offset >> 6 {
            ((self.d[lo] >> sh) as u32) & (0xFFFF_FFFF >> (32 - count))
        } else {
            debug_assert!(lo + 1 < 4);
            debug_assert!(sh > 0);
            (((self.d[lo] >> sh) | (self.d[lo + 1] << (64 - sh))) as u32)
                & (0xFFFF_FFFF >> (32 - count))
        }
    }

    /// `scalar_set_b32` (:147-159): big-endian bytes mod N, by one
    /// conditional subtraction (exact, since 2^256 < 2N), and whether the
    /// bytes were at or above N.
    #[inline]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "byte offsets i + k with i in {0, 8, 16, 24} and k <= 7, \
                  below 32"
    )]
    pub(crate) fn set_b32(b32: &[u8; 32]) -> (Self, bool) {
        let rd = |i: usize| {
            u64::from_be_bytes([
                b32[i],
                b32[i + 1],
                b32[i + 2],
                b32[i + 3],
                b32[i + 4],
                b32[i + 5],
                b32[i + 6],
                b32[i + 7],
            ])
        };
        let mut d = [rd(24), rd(16), rd(8), rd(0)];
        let over = check_overflow(&d);
        reduce(&mut d, over);
        let r = Self { d };
        r.verify();
        (r, over)
    }

    /// The scalar with these big-endian bytes, or `None` if they are at or
    /// above N.
    #[inline]
    #[must_use]
    pub fn from_be_bytes(b: &[u8; 32]) -> Option<Self> {
        let (r, over) = Self::set_b32(b);
        if over { None } else { Some(r) }
    }

    /// These big-endian bytes mod N: one conditional subtraction, which is
    /// exact for any 256-bit value since 2^256 < 2N.
    #[inline]
    #[must_use]
    pub fn reduce_be_bytes(b: &[u8; 32]) -> Self {
        Self::set_b32(b).0
    }

    /// The value's 32 big-endian bytes (`scalar_get_b32`, :161-168).
    #[inline]
    #[must_use]
    pub fn to_be_bytes(&self) -> [u8; 32] {
        self.verify();
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&self.d[3].to_be_bytes());
        b[8..16].copy_from_slice(&self.d[2].to_be_bytes());
        b[16..24].copy_from_slice(&self.d[1].to_be_bytes());
        b[24..32].copy_from_slice(&self.d[0].to_be_bytes());
        b
    }

    /// Whether the value is zero (`scalar_is_zero`, :170-174).
    #[inline(always)]
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.verify();
        (self.d[0] | self.d[1] | self.d[2] | self.d[3]) == 0
    }

    /// `scalar_negate` (:176-195): -a mod N, with 0 -> 0 through the
    /// `nonzero` mask.
    #[inline]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "the C's u128 carry chain: each step adds at most two u64 \
                  terms and a carry below 2^64, so it stays below 2^66; \
                  N[0] + 1 is a constant that does not wrap"
    )]
    pub(crate) fn negate(&self) -> Self {
        let a = &self.d;
        let nonzero = if self.is_zero() { 0 } else { u64::MAX };
        self.verify();
        let mut r = [0u64; 4];
        let mut t = u128::from(!a[0]) + u128::from(N[0] + 1);
        r[0] = (t as u64) & nonzero;
        t >>= 64;
        t += u128::from(!a[1]) + u128::from(N[1]);
        r[1] = (t as u64) & nonzero;
        t >>= 64;
        t += u128::from(!a[2]) + u128::from(N[2]);
        r[2] = (t as u64) & nonzero;
        t >>= 64;
        t += u128::from(!a[3]) + u128::from(N[3]);
        r[3] = (t as u64) & nonzero;
        let r = Self { d: r };
        r.verify();
        r
    }

    /// `scalar_add` (:96-120): a + b mod N, and whether a + b reached N.
    #[inline]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "the C's u128 carry chain of two u64 terms and a carry per \
                  limb, below 2^65; the overflow word is a carry bit plus \
                  one, at most 1 for inputs below N (asserted in debug)"
    )]
    fn add_overflow(&self, b: &Self) -> (Self, bool) {
        let (a, bd) = (&self.d, &b.d);
        self.verify();
        b.verify();
        let mut r = [0u64; 4];
        let mut t = u128::from(a[0]) + u128::from(bd[0]);
        r[0] = t as u64;
        t >>= 64;
        t += u128::from(a[1]) + u128::from(bd[1]);
        r[1] = t as u64;
        t >>= 64;
        t += u128::from(a[2]) + u128::from(bd[2]);
        r[2] = t as u64;
        t >>= 64;
        t += u128::from(a[3]) + u128::from(bd[3]);
        r[3] = t as u64;
        t >>= 64;
        let overflow = (t as u64) + u64::from(check_overflow(&r));
        debug_assert!(overflow == 0 || overflow == 1);
        reduce(&mut r, overflow == 1);
        let r = Self { d: r };
        r.verify();
        (r, overflow == 1)
    }

    /// `scalar_mul` (:859-868): `mul_512` then `reduce_512`.
    #[inline]
    fn mul(&self, b: &Self) -> Self {
        self.verify();
        b.verify();
        let l = mul_512(&self.d, &b.d);
        let r = Self { d: reduce_512(&l) };
        r.verify();
        r
    }

    /// `scalar_cadd_bit` (scalar_4x64_impl.h:122-145), branching on the
    /// flag where the C masks: adds 2^bit when `flag`.  The sum must stay
    /// below 2^256 (and below N, as `verify` checks), which
    /// `mul_shift_var`, the one caller, guarantees.
    #[cfg(test)]
    #[inline(always)]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "bit < 256 (asserted in debug), so the shift is below 64 \
                  and the index below 4; the u128 carry chain adds two u64 \
                  terms and a carry per limb, below 2^65"
    )]
    fn cadd_bit(&mut self, bit: u32, flag: bool) {
        self.verify();
        debug_assert!(bit < 256);
        if !flag {
            return;
        }
        let limb = (bit >> 6) as usize;
        let add = 1u64 << (bit & 0x3F);
        let mut t: u128 = 0;
        for (i, d) in self.d.iter_mut().enumerate() {
            t += u128::from(*d) + if i == limb { u128::from(add) } else { 0 };
            *d = t as u64;
            t >>= 64;
        }
        debug_assert!(t == 0);
        self.verify();
    }

    /// `scalar_split_128` (scalar_4x64_impl.h:870-884): the low and high
    /// 128-bit halves, so that self = lo + 2^128 * hi.
    #[cfg(test)]
    #[inline(always)]
    #[must_use]
    pub(crate) fn split_128(&self) -> (Self, Self) {
        self.verify();
        (
            Self {
                d: [self.d[0], self.d[1], 0, 0],
            },
            Self {
                d: [self.d[2], self.d[3], 0, 0],
            },
        )
    }

    /// The low and high 128-bit halves directly as `(lo, hi)` `u128`s.
    #[inline(always)]
    #[must_use]
    pub(crate) fn split_128_u128(&self) -> (u128, u128) {
        self.verify();
        (
            u128::from(self.d[0]) | (u128::from(self.d[1]) << 64),
            u128::from(self.d[2]) | (u128::from(self.d[3]) << 64),
        )
    }

    /// `scalar_mul_shift_var` (scalar_4x64_impl.h:893-913): round(self * b
    /// / 2^shift) for shift >= 256, rounding half up by adding the bit just
    /// below the cut.
    #[cfg(test)]
    #[inline]
    #[must_use]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "256 <= shift < 512 for every caller (asserted >= 256 in \
                  debug): the limb indices shiftlimbs + 3 and (shift - 1) \
                  >> 6 are below 8 wherever the guards read them, and the \
                  shifts are below 64"
    )]
    pub(crate) fn mul_shift_var(&self, b: &Self, shift: u32) -> Self {
        self.verify();
        b.verify();
        debug_assert!(shift >= 256);
        let l = mul_512(&self.d, &b.d);
        let shiftlimbs = (shift >> 6) as usize;
        let shiftlow = shift & 0x3F;
        let shifthigh = 64 - shiftlow;
        let hi = |i: usize| if shiftlow != 0 { l[i] << shifthigh } else { 0 };
        let mut r = Self { d: [0; 4] };
        r.d[0] = if shift < 512 {
            (l[shiftlimbs] >> shiftlow) | if shift < 448 { hi(1 + shiftlimbs) } else { 0 }
        } else {
            0
        };
        r.d[1] = if shift < 448 {
            (l[1 + shiftlimbs] >> shiftlow) | if shift < 384 { hi(2 + shiftlimbs) } else { 0 }
        } else {
            0
        };
        r.d[2] = if shift < 384 {
            (l[2 + shiftlimbs] >> shiftlow) | if shift < 320 { hi(3 + shiftlimbs) } else { 0 }
        } else {
            0
        };
        r.d[3] = if shift < 320 {
            l[3 + shiftlimbs] >> shiftlow
        } else {
            0
        };
        r.cadd_bit(
            0,
            (l[((shift - 1) >> 6) as usize] >> ((shift - 1) & 0x3f)) & 1 == 1,
        );
        r.verify();
        r
    }

    /// Signed 128-bit GLV decomposition `self = (+/- k1) + (+/- k2) * lambda
    /// (mod N)` using `mul_shift_384` and exact signed lattice reconstruction
    /// modulo 2^129 (zero modular `Scalar::mul` reductions since `|r1|, |r2| <
    /// 2^128 << N/2` and `a1 = b2`, `a2 = b2 + (-b1)`).
    #[inline]
    #[must_use]
    pub(crate) fn split_lambda_u128(&self) -> SplitLambda {
        self.verify();
        let c1 = mul_shift_384(&self.d, &G1.d);
        let c2 = mul_shift_384(&self.d, &G2.d);

        // Exact signed lattice remainders in (-2^128, 2^128):
        //   r2 = c1*(-b1) - c2*b2
        //   r1 = k - (c1*a1 + c2*a2) = k - (c1*b2 + c2*b2 + c2*(-b1))
        let p_c1_mb1 = mul_mod_129(c1, MINUS_B1_U128);
        let p_c2_b2 = mul_mod_129(c2, B2_U128);
        let r2 = p_c1_mb1.sub(p_c2_b2);

        let p_c1_b2 = mul_mod_129(c1, B2_U128);
        let p_c2_mb1 = mul_mod_129(c2, MINUS_B1_U128);
        let k129 = U129 {
            lo: u128::from(self.d[0]) | (u128::from(self.d[1]) << 64),
            hi: (self.d[2] & 1) as u8,
        };
        let r1 = k129.sub(p_c1_b2.add(p_c2_b2).add(p_c2_mb1));

        let k1_neg = r1.hi != 0;
        let k2_neg = r2.hi != 0;
        let split = SplitLambda {
            k1: if k1_neg { r1.lo.wrapping_neg() } else { r1.lo },
            k1_neg,
            k2: if k2_neg { r2.lo.wrapping_neg() } else { r2.lo },
            k2_neg,
        };
        #[cfg(debug_assertions)]
        {
            let (s1, s2) = split.to_scalars();
            split_lambda_verify(&s1, &s2, self);
        }
        split
    }

    /// `scalar_split_lambda` (scalar_impl.h:142-180): (r1, r2) with r1 +
    /// lambda * r2 = self mod N, each of r1 and r2 either below 2^128 or
    /// with its negation below 2^128 (the proof at :182-286).
    #[cfg(test)]
    #[inline]
    #[must_use]
    pub(crate) fn split_lambda(&self) -> (Self, Self) {
        self.split_lambda_u128().to_scalars()
    }

    /// `scalar_to_signed62` (:952-962).
    #[inline]
    fn to_signed62(self) -> crate::modinv64::Signed62 {
        const M62: u64 = u64::MAX >> 2;
        let [a0, a1, a2, a3] = self.d;
        self.verify();
        crate::modinv64::Signed62 {
            v: [
                (a0 & M62) as i64,
                (((a0 >> 62) | (a1 << 2)) & M62) as i64,
                (((a1 >> 60) | (a2 << 4)) & M62) as i64,
                (((a2 >> 58) | (a3 << 6)) & M62) as i64,
                (a3 >> 56) as i64,
            ],
        }
    }

    /// `scalar_from_signed62` (:932-950): limbs in [0, 2^62) and a value
    /// below N, as modinv64 returns them.  `None` if the value is not below
    /// N, which only a modinv64 bug could give; the caller falls back.
    #[inline]
    fn from_signed62(a: &crate::modinv64::Signed62) -> Option<Self> {
        let [a0, a1, a2, a3, a4] = a.v.map(|x| x as u64);
        // The output from modinv64{_var} should be normalized to range [0,modulus), and
        // have limbs in [0,2^62). The modulus is < 2^256, so the top limb must be below 2^(256-62*4).
        debug_assert!(a0 >> 62 == 0);
        debug_assert!(a1 >> 62 == 0);
        debug_assert!(a2 >> 62 == 0);
        debug_assert!(a3 >> 62 == 0);
        debug_assert!(a4 >> 8 == 0);
        let d = [
            a0 | (a1 << 62),
            (a1 >> 2) | (a2 << 60),
            (a2 >> 4) | (a3 << 58),
            (a3 >> 6) | (a4 << 56),
        ];
        if check_overflow(&d) {
            None
        } else {
            Some(Self { d })
        }
    }

    /// The inverse mod N, in variable time (`scalar_inverse_var`,
    /// :984-997, by safegcd); zero gives zero, as in libsecp256k1.
    ///
    /// `None` if the safegcd loop passes its cap of 24 outer iterations,
    /// twice the 12 its proof allows, or if the result is not below N.
    /// Neither can happen by that proof; a caller on the consensus path
    /// takes another inverse on `None` instead of trusting this one.
    #[inline]
    #[must_use]
    pub fn try_inverse_var(&self) -> Option<Self> {
        self.verify();
        let s = crate::modinv64::modinv64_var(&self.to_signed62(), &MODINFO_SCALAR)?;
        let r = Self::from_signed62(&s)?;
        debug_assert_eq!(r.is_zero(), self.is_zero());
        Some(r)
    }

    /// Montgomery batch inversion mod `N`: writes `xs[i]^-1` (or `0` for `0`)
    /// into `out[i]` using a single [`Self::try_inverse_var`] and `3*(m-1)`
    /// scalar multiplications. Returns `None` only if the single inversion
    /// declines past its cap.
    ///
    /// # Panics
    ///
    /// If `xs.len() != out.len()`.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "i walks backwards while i > 0 and stays within xs.len()"
    )]
    #[must_use]
    pub fn batch_inv_var(xs: &[Self], out: &mut [Self]) -> Option<()> {
        assert_eq!(xs.len(), out.len());
        let len = xs.len();
        let mut last = usize::MAX;
        for i in 0..len {
            xs[i].verify();
            if xs[i].is_zero() {
                out[i] = Self::ZERO;
            } else {
                out[i] = if last == usize::MAX {
                    xs[i]
                } else {
                    Scalar::mul(&out[last], &xs[i])
                };
                last = i;
            }
        }
        if last == usize::MAX {
            return Some(());
        }
        let mut inv = out[last].try_inverse_var()?;
        let mut i = last;
        while i > 0 {
            i -= 1;
            if !xs[i].is_zero() {
                let prev = out[i];
                out[last] = Scalar::mul(&prev, &inv);
                inv = Scalar::mul(&inv, &xs[last]);
                last = i;
            }
        }
        out[last] = inv;
        Some(())
    }

    /// `scalar_add` with its overflow flag (tests).
    #[cfg(test)]
    pub(crate) fn add_with_overflow_for_tests(&self, b: &Self) -> (Self, bool) {
        self.add_overflow(b)
    }

    /// The signed62 limbs (tests).
    #[cfg(test)]
    pub(crate) fn to_signed62_for_tests(self) -> crate::modinv64::Signed62 {
        self.to_signed62()
    }

    /// `from_signed62` on limbs a test chose (tests).
    #[cfg(test)]
    pub(crate) fn from_signed62_for_tests(a: &crate::modinv64::Signed62) -> Option<Self> {
        Self::from_signed62(a)
    }

    /// [`Scalar::try_inverse_var`] also returning modinv64's outer
    /// iteration count (tests).
    #[cfg(test)]
    pub(crate) fn inverse_var_counted(&self) -> Option<(Self, u32)> {
        let (s, n) = crate::modinv64::modinv64_var_counted(&self.to_signed62(), &MODINFO_SCALAR)?;
        Some((Self::from_signed62(&s)?, n))
    }
}

impl Add for Scalar {
    type Output = Self;

    /// a + b mod N (`scalar_add`).
    #[inline]
    fn add(self, rhs: Self) -> Self {
        self.add_overflow(&rhs).0
    }
}

impl Mul for Scalar {
    type Output = Self;

    /// a * b mod N (`scalar_mul`).
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Scalar::mul(&self, &rhs)
    }
}

impl Neg for Scalar {
    type Output = Self;

    /// -a mod N, with -0 = 0 (`scalar_negate`).
    #[inline]
    fn neg(self) -> Self {
        self.negate()
    }
}

/// The scalar modinv64 parameters (`const_modinfo_scalar`,
/// scalar_4x64_impl.h:964-967): N in signed62 form and N^-1 mod 2^62.
pub(crate) const MODINFO_SCALAR: crate::modinv64::ModInfo = crate::modinv64::ModInfo {
    modulus: crate::modinv64::Signed62 {
        v: [0x3FD2_5E8C_D036_4141, 0x2ABB_739A_BD22_80EE, -0x15, 0, 256],
    },
    modulus_inv62: 0x34F2_0099_AA77_4EC1,
};

/// Signed 128-bit GLV decomposition `k = (+/- k1) + (+/- k2) * lambda (mod N)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SplitLambda {
    pub(crate) k1: u128,
    pub(crate) k1_neg: bool,
    pub(crate) k2: u128,
    pub(crate) k2_neg: bool,
}

impl SplitLambda {
    #[cfg(any(debug_assertions, test))]
    pub(crate) fn to_scalars(self) -> (Scalar, Scalar) {
        let from_u128 = |v: u128, neg: bool| {
            let s = Scalar {
                d: [v as u64, (v >> 64) as u64, 0, 0],
            };
            if neg { s.negate() } else { s }
        };
        (
            from_u128(self.k1, self.k1_neg),
            from_u128(self.k2, self.k2_neg),
        )
    }
}

/// 129-bit unsigned integer mod 2^129 for exact signed GLV lattice reconstruction.
#[derive(Clone, Copy)]
struct U129 {
    lo: u128,
    hi: u8,
}

impl U129 {
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        let (lo, carry) = self.lo.overflowing_add(rhs.lo);
        Self {
            lo,
            hi: (self.hi ^ rhs.hi ^ u8::from(carry)) & 1,
        }
    }

    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        let (lo, borrow) = self.lo.overflowing_sub(rhs.lo);
        Self {
            lo,
            hi: (self.hi ^ rhs.hi ^ u8::from(borrow)) & 1,
        }
    }
}

/// Exact low 129 bits `(x * y) mod 2^129` using 3 `64x64 -> 128` products.
#[inline(always)]
fn mul_mod_129(x: u128, y: u128) -> U129 {
    let x0 = x as u64;
    let x1 = (x >> 64) as u64;
    let y0 = y as u64;
    let y1 = (y >> 64) as u64;

    let p00 = u128::from(x0).wrapping_mul(u128::from(y0));
    let p01 = u128::from(x0).wrapping_mul(u128::from(y1));
    let p10 = u128::from(x1).wrapping_mul(u128::from(y0));

    let mid = (p00 >> 64)
        .wrapping_add(u128::from(p01 as u64))
        .wrapping_add(u128::from(p10 as u64));
    let lo = u128::from(p00 as u64) | (u128::from(mid as u64) << 64);
    let top = ((mid >> 64) as u64) ^ ((p01 >> 64) as u64) ^ ((p10 >> 64) as u64) ^ (x1 & y1);
    U129 {
        lo,
        hi: (top & 1) as u8,
    }
}

/// `round((a * b) / 2^384)` for 4x64 limbs `a < N` and `b in {G1, G2}`,
/// extracting only limbs `l5..l7` without storing `l0..l4`.
#[inline(always)]
fn mul_shift_384(a: &[u64; 4], b: &[u64; 4]) -> u128 {
    let mut c = Acc {
        c0: 0,
        c1: 0,
        c2: 0,
    };

    c.muladd_fast(a[0], b[0]);
    let _ = c.extract_fast();
    c.muladd(a[0], b[1]);
    c.muladd(a[1], b[0]);
    let _ = c.extract();
    c.muladd(a[0], b[2]);
    c.muladd(a[1], b[1]);
    c.muladd(a[2], b[0]);
    let _ = c.extract();
    c.muladd(a[0], b[3]);
    c.muladd(a[1], b[2]);
    c.muladd(a[2], b[1]);
    c.muladd(a[3], b[0]);
    let _ = c.extract();
    c.muladd(a[1], b[3]);
    c.muladd(a[2], b[2]);
    c.muladd(a[3], b[1]);
    let _ = c.extract();
    c.muladd(a[2], b[3]);
    c.muladd(a[3], b[2]);
    let l5 = c.extract();
    c.muladd_fast(a[3], b[3]);
    let l6 = c.extract_fast();
    debug_assert!(c.c1 == 0);
    let l7 = c.c0;

    let base = (u128::from(l7) << 64) | u128::from(l6);
    let round = u128::from(l5 >> 63);
    debug_assert!(base.checked_add(round).is_some());
    base.wrapping_add(round)
}

/// `-b1` of the GLV lattice basis as a `u128`.
const MINUS_B1_U128: u128 = 0xE443_7ED6_010E_8828_6F54_7FA9_0ABF_E4C3;
/// `b2` of the GLV lattice basis as a `u128`.
const B2_U128: u128 = 0x3086_D221_A7D4_6BCD_E86C_90E4_9284_EB15;

/// lambda, a primitive cube root of unity mod N, the scalar of the
/// endomorphism (x, y) -> (beta*x, y) (scalar_impl.h:83-86).
#[cfg(any(debug_assertions, test))]
pub(crate) const LAMBDA: Scalar = Scalar::from_be_u32([
    0x5363_AD4C,
    0xC05C_30E0,
    0xA526_1C02,
    0x8812_645A,
    0x122E_22EA,
    0x2081_6678,
    0xDF02_967C,
    0x1B23_BD72,
]);
/// -b1 of the lattice basis (scalar_impl.h:144-147).
#[cfg(test)]
pub(crate) const MINUS_B1: Scalar = Scalar::from_be_u32([
    0,
    0,
    0,
    0,
    0xE443_7ED6,
    0x010E_8828,
    0x6F54_7FA9,
    0x0ABF_E4C3,
]);
/// -b2 of the lattice basis (scalar_impl.h:148-151).
#[cfg(test)]
pub(crate) const MINUS_B2: Scalar = Scalar::from_be_u32([
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0xFFFF_FFFE,
    0x8A28_0AC5,
    0x0774_346D,
    0xD765_CDA8,
    0x3DB1_562C,
]);
/// g1 = round(2^384 * b2 / N) (scalar_impl.h:152-155).
pub(crate) const G1: Scalar = Scalar::from_be_u32([
    0x3086_D221,
    0xA7D4_6BCD,
    0xE86C_90E4,
    0x9284_EB15,
    0x3DAA_8A14,
    0x71E8_CA7F,
    0xE893_209A,
    0x45DB_B031,
]);
/// g2 = round(2^384 * (-b1) / N) (scalar_impl.h:156-159).
pub(crate) const G2: Scalar = Scalar::from_be_u32([
    0xE443_7ED6,
    0x010E_8828,
    0x6F54_7FA9,
    0x0ABF_E4C4,
    0x2212_08AC,
    0x9DF5_06C6,
    0x1571_B4AE,
    0x8AC4_7F71,
]);

/// (a1 + a2 + 1)/2, the bound on |r1| (scalar_impl.h:292-296),
/// little-endian.
#[cfg(any(debug_assertions, test))]
pub(crate) const K1_BOUND: [u64; 4] = [0x2016_D0B9_17E4_DD77, 0xA2A8_918C_A85B_AFE2, 0, 0];
/// (-b1 + b2)/2 + 1, the bound on |r2| (scalar_impl.h:298-302),
/// little-endian.
#[cfg(any(debug_assertions, test))]
pub(crate) const K2_BOUND: [u64; 4] = [0x2BE0_8846_CEA2_67ED, 0x8A65_287B_D471_79FB, 0, 0];

/// `scalar_split_lambda_verify` (scalar_impl.h:287-317): r1 + lambda * r2
/// = k, and each of r1 and r2, or its negation, is below its bound.
/// Builds with debug assertions and tests only; it reads and asserts.
#[cfg(any(debug_assertions, test))]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "Scalar's operators are arithmetic mod N"
)]
pub(crate) fn split_lambda_verify(r1: &Scalar, r2: &Scalar, k: &Scalar) {
    let s = LAMBDA * *r2 + *r1;
    assert!(s == *k, "split_lambda: r1 + lambda*r2 != k");
    let n1 = r1.negate();
    assert!(
        cmp_limbs(&r1.d, &K1_BOUND) == Ordering::Less
            || cmp_limbs(&n1.d, &K1_BOUND) == Ordering::Less,
        "split_lambda: |r1| above (a1 + a2 + 1)/2"
    );
    let n2 = r2.negate();
    assert!(
        cmp_limbs(&r2.d, &K2_BOUND) == Ordering::Less
            || cmp_limbs(&n2.d, &K2_BOUND) == Ordering::Less,
        "split_lambda: |r2| above (-b1 + b2)/2 + 1"
    );
}

/// Little-endian 4-limb integers compared, as the C's `memcmp_var` on
/// their big-endian encodings.
#[cfg(any(debug_assertions, test))]
fn cmp_limbs(a: &[u64; 4], b: &[u64; 4]) -> Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    Ordering::Equal
}

/// (hi << 32) | lo.
const fn join32(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | lo as u64
}

/// `scalar_check_overflow` (scalar_4x64_impl.h:64-74): whether d >= N.
#[inline(always)]
fn check_overflow(d: &[u64; 4]) -> bool {
    let mut yes = false;
    let mut no = false;
    no |= d[3] < N[3]; // No need for a > check.
    no |= d[2] < N[2];
    yes |= (d[2] > N[2]) & !no;
    no |= d[1] < N[1];
    yes |= (d[1] > N[1]) & !no;
    yes |= (d[0] >= N[0]) & !no;
    yes
}

/// `scalar_reduce` (scalar_4x64_impl.h:76-94): subtract N once if
/// `overflow`, by adding 2^256 - N and dropping the carry out of the top.
#[inline(always)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "the C's u128 carry chain of at most two u64 terms and a carry, \
              below 2^65; o * N_C_i is 0 or N_C_i"
)]
fn reduce(d: &mut [u64; 4], overflow: bool) {
    let o = u64::from(overflow);
    let mut t = u128::from(d[0]) + u128::from(o * N_C_0);
    d[0] = t as u64;
    t >>= 64;
    t += u128::from(d[1]) + u128::from(o * N_C_1);
    d[1] = t as u64;
    t >>= 64;
    t += u128::from(d[2]) + u128::from(o * N_C_2);
    d[2] = t as u64;
    t >>= 64;
    t += u128::from(d[3]);
    d[3] = t as u64;
}

/// `scalar_mul_512`'s C path (scalar_4x64_impl.h:818-849): the full
/// 512-bit product, little-endian.
#[inline(always)]
pub(crate) fn mul_512(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    // 160 bit accumulator.
    let mut c = Acc {
        c0: 0,
        c1: 0,
        c2: 0,
    };
    let mut l8 = [0u64; 8];

    // l8[0..7] = a[0..3] * b[0..3].
    c.muladd_fast(a[0], b[0]);
    l8[0] = c.extract_fast();
    c.muladd(a[0], b[1]);
    c.muladd(a[1], b[0]);
    l8[1] = c.extract();
    c.muladd(a[0], b[2]);
    c.muladd(a[1], b[1]);
    c.muladd(a[2], b[0]);
    l8[2] = c.extract();
    c.muladd(a[0], b[3]);
    c.muladd(a[1], b[2]);
    c.muladd(a[2], b[1]);
    c.muladd(a[3], b[0]);
    l8[3] = c.extract();
    c.muladd(a[1], b[3]);
    c.muladd(a[2], b[2]);
    c.muladd(a[3], b[1]);
    l8[4] = c.extract();
    c.muladd(a[2], b[3]);
    c.muladd(a[3], b[2]);
    l8[5] = c.extract();
    c.muladd_fast(a[3], b[3]);
    l8[6] = c.extract_fast();
    debug_assert!(c.c1 == 0);
    l8[7] = c.c0;
    l8
}

/// `scalar_reduce_512`'s C path (scalar_4x64_impl.h:605-676): a 512-bit
/// value mod N, folding 2^256 = N_C mod N three times and subtracting N
/// at most once.
#[inline(always)]
#[allow(
    clippy::arithmetic_side_effects,
    reason = "the C's bounds: m6 <= 1 and p4 <= 2 (asserted in debug), so \
              p4 * N_C_i fits u128 and each step of the final u128 carry \
              chain stays below 2^130; c0 + m6 <= 2"
)]
pub(crate) fn reduce_512(l: &[u64; 8]) -> [u64; 4] {
    let (n0, n1, n2, n3) = (l[4], l[5], l[6], l[7]);

    // Reduce 512 bits into 385.
    // m[0..6] = l[0..3] + n[0..3] * SECP256K1_N_C.
    let mut c = Acc {
        c0: l[0],
        c1: 0,
        c2: 0,
    };
    c.muladd_fast(n0, N_C_0);
    let m0 = c.extract_fast();
    c.sumadd_fast(l[1]);
    c.muladd(n1, N_C_0);
    c.muladd(n0, N_C_1);
    let m1 = c.extract();
    c.sumadd(l[2]);
    c.muladd(n2, N_C_0);
    c.muladd(n1, N_C_1);
    c.sumadd(n0);
    let m2 = c.extract();
    c.sumadd(l[3]);
    c.muladd(n3, N_C_0);
    c.muladd(n2, N_C_1);
    c.sumadd(n1);
    let m3 = c.extract();
    c.muladd(n3, N_C_1);
    c.sumadd(n2);
    let m4 = c.extract();
    c.sumadd_fast(n3);
    let m5 = c.extract_fast();
    debug_assert!(c.c0 <= 1);
    let m6 = c.c0;

    // Reduce 385 bits into 258.
    // p[0..4] = m[0..3] + m[4..6] * SECP256K1_N_C.
    let mut c = Acc {
        c0: m0,
        c1: 0,
        c2: 0,
    };
    c.muladd_fast(m4, N_C_0);
    let p0 = c.extract_fast();
    c.sumadd_fast(m1);
    c.muladd(m5, N_C_0);
    c.muladd(m4, N_C_1);
    let p1 = c.extract();
    c.sumadd(m2);
    c.muladd(m6, N_C_0);
    c.muladd(m5, N_C_1);
    c.sumadd(m4);
    let p2 = c.extract();
    c.sumadd_fast(m3);
    c.muladd_fast(m6, N_C_1);
    c.sumadd_fast(m5);
    let p3 = c.extract_fast();
    let p4 = c.c0 + m6;
    debug_assert!(p4 <= 2);

    // Reduce 258 bits into 256.
    // r[0..3] = p[0..3] + p[4] * SECP256K1_N_C.
    let mut r = [0u64; 4];
    let mut c128 = u128::from(p0) + u128::from(N_C_0) * u128::from(p4);
    r[0] = c128 as u64;
    c128 >>= 64;
    c128 += u128::from(p1) + u128::from(N_C_1) * u128::from(p4);
    r[1] = c128 as u64;
    c128 >>= 64;
    c128 += u128::from(p2) + u128::from(p4);
    r[2] = c128 as u64;
    c128 >>= 64;
    c128 += u128::from(p3);
    r[3] = c128 as u64;
    let cc = (c128 >> 64) as u64;

    // Final reduction of r.
    let over = cc + u64::from(check_overflow(&r));
    debug_assert!(over <= 1);
    reduce(&mut r, over == 1);
    r
}
