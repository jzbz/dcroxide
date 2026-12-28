// SPDX-License-Identifier: ISC
//! The crate's points at its API edge: [`Affine`], always on the curve,
//! never infinity, both coordinates normalized, and [`Point`], an opaque
//! Jacobian point with an infinity flag, the result of [`ecmult_var`];
//! and [`Fallback`], the answer of a step that declined.  All inputs are
//! public; everything is variable time.

pub use crate::ecmult::PreparedPoint;
use crate::field::Fe;
use crate::group::{Ge, Gej};
use crate::scalar::Scalar;

/// A curve point in affine coordinates: on the curve, never infinity, and
/// both coordinates **normalized** (canonical limbs, value below p).
/// Every constructor establishes it and debug builds assert it; every
/// reader (`y_is_odd`, `to_be_bytes`, equality) relies on it.
#[derive(Clone, Copy, Debug)]
pub struct Affine(Ge);

impl PartialEq for Affine {
    /// Equality of the normalized limbs; nothing derived reaches the
    /// field's debug bookkeeping.
    fn eq(&self, other: &Self) -> bool {
        self.0.x.raw().n == other.0.x.raw().n && self.0.y.raw().n == other.0.y.raw().n
    }
}

impl Eq for Affine {}

impl Affine {
    /// Debug builds: not infinity, both coordinates claimed normalized.
    #[inline(always)]
    fn check(&self) {
        debug_assert!(!self.0.infinity);
        #[cfg(debug_assertions)]
        assert!(self.0.x.is_normalized_claim() && self.0.y.is_normalized_claim());
    }

    /// From a group element that is on the curve, not infinity and
    /// normalized (debug-asserted).
    #[inline(always)]
    #[must_use]
    fn from_ge_unchecked(g: Ge) -> Self {
        let r = Self(g);
        r.check();
        r
    }

    /// The inner group element (tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn as_ge(&self) -> &Ge {
        &self.0
    }

    /// The point (x, y), each given big-endian; `None` unless both are
    /// below p and y^2 = x^3 + 7 (`ge_set_xy` and `ge_is_valid_var`).
    #[must_use]
    pub fn from_be_coordinates(x: &[u8; 32], y: &[u8; 32]) -> Option<Self> {
        let x = Fe::set_b32_limit(x)?;
        let y = Fe::set_b32_limit(y)?;
        let g = Ge::set_xy(&x, &y);
        if !g.is_valid_var() {
            return None;
        }
        Some(Self::from_ge_unchecked(g))
    }

    /// Key decompression, as dcrd's `DecompressY`: the point whose x is
    /// given big-endian and whose y has the parity `y_odd`, or `None` when
    /// x is not below p (checked before any field arithmetic) or x^3 + 7 is
    /// not a square.  libsecp256k1's `ge_set_xo_var`, normalizing y before
    /// reading its parity and again after negating it.
    #[must_use]
    pub fn decompress_var(x: &[u8; 32], y_odd: bool) -> Option<Self> {
        let x = Fe::set_b32_limit(x)?;
        let g = Ge::set_xo_var(&x, y_odd)?;
        Some(Self::from_ge_unchecked(g))
    }

    /// Whether a curve point exists with big-endian x-coordinate `x` (`x < p`
    /// and `x^3 + 7` is a quadratic residue mod `p`), without computing `y`.
    #[inline]
    #[must_use]
    pub fn is_valid_x_var(x: &[u8; 32]) -> bool {
        let Some(x) = Fe::set_b32_limit(x) else {
            return false;
        };
        Ge::has_valid_x_var(&x)
    }

    /// (x, y), each big-endian.
    #[must_use]
    pub fn to_be_bytes(&self) -> ([u8; 32], [u8; 32]) {
        self.check();
        (self.0.x.get_b32(), self.0.y.get_b32())
    }

    /// Whether y is odd.
    #[must_use]
    pub fn y_is_odd(&self) -> bool {
        self.check();
        self.0.y.is_odd()
    }

    /// Precompute window-5 odd-multiple tables `(Q, lambda*Q)` sharing a
    /// single `global_z` denominator for repeated [`ecmult_prepared_var`]
    /// calls against this point.
    #[inline]
    #[must_use]
    pub fn prepare(&self) -> PreparedPoint {
        self.check();
        PreparedPoint::from_ge(&self.0)
    }
}

/// A curve point in Jacobian coordinates with an explicit infinity flag:
/// what [`ecmult_var`] returns.  Opaque; it answers whether it is
/// infinity, whether its affine x is a given value without an inversion,
/// and its affine form with one.
#[derive(Clone, Copy, Debug)]
pub struct Point(Gej);

impl Point {
    /// The point at infinity.
    pub const INFINITY: Self = Self(Gej::INFINITY);

    /// Wraps a Jacobian point (tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_gej(g: Gej) -> Self {
        Self(g)
    }

    /// The inner Jacobian point (tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn as_gej(&self) -> &Gej {
        &self.0
    }

    /// Whether this is the point at infinity (the flag).
    #[inline(always)]
    #[must_use]
    pub fn is_infinity(&self) -> bool {
        self.0.is_infinity()
    }

    /// Whether the affine x of this point equals x, given big-endian:
    /// libsecp256k1's `gej_eq_x_var`, X == x * Z^2, with no inversion.
    /// False at infinity.  x is parsed with the limit check and not
    /// reduced, so x >= p gives false, and builds with debug assertions
    /// stop on it, since no caller passes one: ECDSA verification passes r
    /// below N, and r + N only once r is below P - N.
    #[inline]
    #[must_use]
    pub fn x_equals_var(&self, x_be: &[u8; 32]) -> bool {
        if self.0.is_infinity() {
            return false;
        }
        let Some(x) = Fe::set_b32_limit(x_be) else {
            debug_assert!(false, "x_equals_var: x >= p");
            return false;
        };
        self.0.eq_x_var(&x)
    }

    /// One field inversion (libsecp256k1's `ge_set_gej_var`), then x and y
    /// normalized, as dcrd's `ToAffine` does: `Ok(None)` at infinity,
    /// `Ok(Some(_))` otherwise, and `Err(Fallback)` only if the inversion
    /// passes modinv64's release iteration cap, which the safegcd bound
    /// rules out.  The cap is never an answer: a caller that took it for
    /// infinity would turn a decline into a wrong "invalid".
    #[inline]
    pub fn to_affine_var(&self) -> Result<Option<Affine>, Fallback> {
        if self.0.is_infinity() {
            return Ok(None);
        }
        let g = Ge::set_gej_var(&self.0).ok_or(Fallback)?;
        debug_assert!(!g.infinity);
        Ok(Some(Affine::from_ge_unchecked(g)))
    }

    /// Parity of the affine y-coordinate (`y.is_odd()`) without computing or
    /// normalizing affine `x`: `Ok(None)` at infinity, `Ok(Some(odd))`
    /// otherwise, and `Err(Fallback)` only if modinv64 declines past its cap.
    #[inline]
    pub fn affine_y_is_odd_var(&self) -> Result<Option<bool>, Fallback> {
        Ge::affine_y_is_odd_var(&self.0).ok_or(Fallback)
    }
}

/// The arithmetic declined and the caller must compute the answer another
/// way: modinv64's release iteration cap, which the safegcd bound rules
/// out for every input.  It exists so that a bug in that argument costs
/// time, never a verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fallback;

/// Maximum number of arbitrary points accepted by [`ecmult_batch_var`].
pub const MAX_BATCH_POINTS: usize = crate::ecmult::MAX_BATCH_POINTS;

/// ng*G + na*A, by libsecp256k1's Straus loop over the static window-12
/// tables of G and 2^128*G.  `None` only if the wNAF builder declines a
/// half of the GLV split, which libsecp256k1's bound proof rules out;
/// callers fall back, and the tests require `Some`.
#[inline]
#[must_use]
pub fn ecmult_var(a: &Affine, na: &Scalar, ng: &Scalar) -> Option<Point> {
    a.check();
    crate::ecmult::ecmult_var(&a.0, na, ng).map(Point)
}

/// `ng*G + a` using only the static window-12 generator tables followed by a
/// single affine addition of `a`.
#[inline]
#[must_use]
pub fn ecmult_gen_add_var(a: &Affine, ng: &Scalar) -> Option<Point> {
    a.check();
    crate::ecmult::ecmult_gen_add_var(&a.0, ng).map(Point)
}

/// Convert a batch of Jacobian [`Point`]s into normalized [`Affine`] points
/// (or `None` at infinity) using Montgomery's trick (one field inversion per
/// chunk of up to [`MAX_BATCH_POINTS`] points).
///
/// Returns `Err(Fallback)` if `points.len() != out.len()` or if the field
/// inversion declines past `modinv64`'s iteration cap.
#[inline]
pub fn points_to_affine_batch_var(
    points: &[Point],
    out: &mut [Option<Affine>],
) -> Result<(), Fallback> {
    if points.len() != out.len() {
        return Err(Fallback);
    }
    let mut gej_buf = [Gej::INFINITY; MAX_BATCH_POINTS];
    let mut ge_buf = [Ge::INFINITY; MAX_BATCH_POINTS];
    for (p_chunk, out_chunk) in points
        .chunks(MAX_BATCH_POINTS)
        .zip(out.chunks_mut(MAX_BATCH_POINTS))
    {
        let n = p_chunk.len();
        for (dst, src) in gej_buf[..n].iter_mut().zip(p_chunk.iter()) {
            *dst = src.0;
        }
        Ge::set_all_gej_var(&mut ge_buf[..n], &gej_buf[..n]).ok_or(Fallback)?;
        for (dst, g) in out_chunk.iter_mut().zip(ge_buf[..n].iter_mut()) {
            if g.infinity {
                *dst = None;
            } else {
                g.normalize_var();
                *dst = Some(Affine::from_ge_unchecked(*g));
            }
        }
    }
    Ok(())
}

/// `ng*G + na*A` reusing a precomputed [`PreparedPoint`] for `A` (produced by
/// [`Affine::prepare`]).
#[inline]
#[must_use]
pub fn ecmult_prepared_var(a: &PreparedPoint, na: &Scalar, ng: &Scalar) -> Option<Point> {
    crate::ecmult::ecmult_prepared_var(a, na, ng).map(Point)
}

/// Batch multi-scalar multiplication `ng*G + sum_k(scalars[k] * points[k])`
/// for up to [`MAX_BATCH_POINTS`] affine points, sharing a single 129-step
/// Straus doubling loop and a single Montgomery batch field inversion.
///
/// Returns `None` if `points.len() != scalars.len()`, `points.len() >
/// MAX_BATCH_POINTS`, or any underlying wNAF/inversion step declines.
#[inline]
#[must_use]
pub fn ecmult_batch_var(points: &[Affine], scalars: &[Scalar], ng: &Scalar) -> Option<Point> {
    if points.len() != scalars.len() || points.len() > MAX_BATCH_POINTS {
        return None;
    }
    let mut ge_pts = [Ge::INFINITY; MAX_BATCH_POINTS];
    for (dst, src) in ge_pts.iter_mut().zip(points.iter()) {
        src.check();
        *dst = src.0;
    }
    crate::ecmult::ecmult_batch_var(&ge_pts[..points.len()], scalars, ng).map(Point)
}
