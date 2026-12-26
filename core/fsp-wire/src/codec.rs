//! Reading and writing structures (Appendix G.1).
//!
//! Structures are the concatenation of their fields in the order listed,
//! with no padding and no self-description. A variable-length field is
//! preceded by its length as a `u16`. A list is preceded by its count.

use crate::WireError;

/// Reads fields from the front of a byte string.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Starts reading at the beginning of `bytes`.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The bytes not yet read.
    pub fn rest(&self) -> &'a [u8] {
        self.rest
    }

    /// Takes the next `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if n > self.rest.len() {
            return Err(WireError::Truncated);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    /// Takes the next `N` bytes as an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    /// Takes a `u8`.
    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.array::<1>()?[0])
    }

    /// Takes a little-endian `u16`.
    pub fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    /// Takes a little-endian `u32`.
    pub fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// Takes a little-endian `u64`.
    pub fn u64(&mut self) -> Result<u64, WireError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// Takes a variable-length field: a `u16` length, then that many bytes.
    pub fn var_bytes(&mut self) -> Result<&'a [u8], WireError> {
        let len = self.u16()? as usize;
        self.bytes(len)
    }

    /// Succeeds only if every byte has been read.
    pub fn finish(self) -> Result<(), WireError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}

/// A structure with a wire encoding.
#[cfg(feature = "alloc")]
pub trait Wire: Sized {
    /// Appends the encoding to `out`. Fails if a field is too long, or a
    /// list has too many items, for its length prefix or for the protocol's
    /// limits.
    fn write(&self, out: &mut alloc::vec::Vec<u8>) -> Result<(), WireError>;

    /// Reads one structure from the front of `r`, checking everything that
    /// can be checked without keys or outside knowledge.
    fn read(r: &mut Reader<'_>) -> Result<Self, WireError>;

    /// The encoding as a new byte string.
    fn to_bytes(&self) -> Result<alloc::vec::Vec<u8>, WireError> {
        let mut out = alloc::vec::Vec::new();
        self.write(&mut out)?;
        Ok(out)
    }

    /// Decodes a byte string that holds exactly one structure.
    fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        let value = Self::read(&mut r)?;
        r.finish()?;
        Ok(value)
    }
}

/// Appends a variable-length field: a `u16` length, then the bytes.
#[cfg(feature = "alloc")]
pub fn put_var_bytes(out: &mut alloc::vec::Vec<u8>, bytes: &[u8]) -> Result<(), WireError> {
    let len = u16::try_from(bytes.len()).map_err(|_| WireError::TooLong)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_fields_in_order() {
        let bytes = [1, 2, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 2, 0, 9, 8, 7];
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.u16(), Ok(2));
        assert_eq!(r.u32(), Ok(3));
        assert_eq!(r.u64(), Ok(4));
        assert_eq!(r.var_bytes(), Ok(&[9u8, 8][..]));
        assert_eq!(r.clone().finish(), Err(WireError::TrailingBytes));
        assert_eq!(r.u8(), Ok(7));
        assert_eq!(r.clone().finish(), Ok(()));
        assert_eq!(r.u8(), Err(WireError::Truncated));
    }

    #[test]
    fn a_length_beyond_the_input_is_truncation() {
        let mut r = Reader::new(&[5, 0, 1, 2]);
        assert_eq!(r.var_bytes(), Err(WireError::Truncated));
    }
}
