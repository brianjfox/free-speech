use core::fmt;

/// Why a sequence of bytes could not be decoded, or a value could not be
/// encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// A cell kind that this version does not define.
    UnknownCellKind(u8),
    /// A key type that this version does not define.
    UnknownKeyType(u8),
    /// A command code that this version does not define.
    UnknownCommand(u8),
    /// A structure version that this implementation does not support.
    UnsupportedVersion(u8),
    /// A length field larger than the space that holds the data.
    LengthOutOfRange,
    /// Bytes that must be zero were not.
    NonZeroPadding,
    /// Flag bits that this version does not define were set.
    UnknownFlags(u8),
    /// More data than the structure can carry.
    TooLong,
    /// A fragment that does not continue the message being reassembled.
    FragmentMismatch,
    /// A reassembled message larger than the receiver allows.
    MessageTooLarge,
    /// A host name or whitelist pattern not in the form the protocol requires.
    BadHostName,
    /// The input ended before the structure did.
    Truncated,
    /// Bytes were left over after the structure ended.
    TrailingBytes,
    /// A field holds a value the protocol does not allow there.
    InvalidValue,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCellKind(k) => write!(f, "unknown cell kind {k}"),
            Self::UnknownKeyType(k) => write!(f, "unknown key type {k}"),
            Self::UnknownCommand(c) => write!(f, "unknown command {c:#04x}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported version {v}"),
            Self::LengthOutOfRange => f.write_str("length field out of range"),
            Self::NonZeroPadding => f.write_str("padding is not zero"),
            Self::UnknownFlags(b) => write!(f, "unknown flag bits {b:#04x}"),
            Self::TooLong => f.write_str("data too long for the structure"),
            Self::FragmentMismatch => f.write_str("fragment does not continue the message"),
            Self::BadHostName => f.write_str("host name is not in the required form"),
            Self::Truncated => f.write_str("input ends before the structure does"),
            Self::TrailingBytes => f.write_str("bytes left over after the structure"),
            Self::InvalidValue => f.write_str("field value not allowed"),
            Self::MessageTooLarge => f.write_str("reassembled message exceeds the limit"),
        }
    }
}

impl core::error::Error for WireError {}
