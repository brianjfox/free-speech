use core::fmt;

/// Why a solution could not be decoded, encoded, or accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowError {
    /// An encoded solution whose length is not the one the parameters fix.
    WrongLength,
    /// Padding bits after the last packed index were not zero.
    NonZeroPadding,
    /// A solution that does not have `2^k` indices.
    IndexCount,
    /// An index that does not fit in the index width of the parameters.
    IndexOutOfRange,
    /// An index that appears more than once.
    DuplicateIndex,
    /// A pair of subtrees whose first indices are not in increasing order.
    OutOfOrder,
    /// A pair of subtrees whose hash values do not agree on the digit that
    /// their level of the tree requires.
    NoCollision,
    /// Hash values that do not sum to zero.
    NonZeroSum,
}

impl fmt::Display for PowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongLength => "encoded solution has the wrong length",
            Self::NonZeroPadding => "padding is not zero",
            Self::IndexCount => "wrong number of indices",
            Self::IndexOutOfRange => "index out of range",
            Self::DuplicateIndex => "duplicate index",
            Self::OutOfOrder => "indices violate the ordering constraint",
            Self::NoCollision => "hash values do not collide on the required digit",
            Self::NonZeroSum => "hash values do not sum to zero",
        })
    }
}

impl core::error::Error for PowError {}
