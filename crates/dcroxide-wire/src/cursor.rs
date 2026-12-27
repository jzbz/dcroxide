// SPDX-License-Identifier: ISC
//! A byte-slice cursor providing the primitive little-endian reads the wire
//! codecs are built from (dcrd's `readElement` fast paths, minus `io.Reader`).

use crate::error::WireError;

/// A forward-only cursor over a byte slice.
#[derive(Debug, Clone)]
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Cursor { buf, pos: 0 }
    }

    /// Bytes consumed so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Bytes remaining.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "pos <= buf.len(): pos only advances in take, by n <= remaining()"
    )]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Remaining unread bytes.
    #[inline]
    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    /// Advance the cursor by `n` bytes (caller must ensure `n <= self.remaining()`).
    #[inline]
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "debug-asserted n <= remaining(), so pos + n <= buf.len()"
    )]
    pub(crate) fn advance(&mut self, n: usize) {
        debug_assert!(n <= self.remaining());
        self.pos += n;
    }

    /// Take `n` bytes as a slice.
    ///
    /// A short read fails the way dcrd's reads over a byte reader do:
    /// with Go's `io.EOF` when no bytes are left at all, and
    /// `io.ErrUnexpectedEOF` when only some are (`shortRead`,
    /// `io.ReadFull`).
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "pos + n <= buf.len(): take returns early unless remaining() >= n"
    )]
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.remaining() < n {
            if self.remaining() == 0 {
                return Err(WireError::Eof);
            }
            return Err(WireError::UnexpectedEof);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Take a fixed-size byte array.
    pub fn take_array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// Read a `u8`.
    pub fn read_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take_array::<1>()?[0])
    }

    /// Read a little-endian `u16`.
    pub fn read_u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(self.take_array()?))
    }

    /// Read a little-endian `u32`.
    pub fn read_u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.take_array()?))
    }

    /// Read a little-endian `u64`.
    pub fn read_u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.take_array()?))
    }
}
