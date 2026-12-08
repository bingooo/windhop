use std::io;
use thiserror::Error;

/// Errors produced by Windhop Protocol v1 encoding, decoding, and authentication.
#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),

    #[error("unexpected end of buffer: needed {needed} bytes, had {available}")]
    UnexpectedEof { needed: usize, available: usize },

    #[error("invalid protocol version: expected 0x01, got 0x{0:02x}")]
    InvalidVersion(u8),

    #[error("invalid QUIC stream magic: expected 0x57, got 0x{0:02x}")]
    InvalidMagic(u8),

    #[error("invalid command byte: 0x{0:02x}")]
    InvalidCommand(u8),

    #[error("invalid stream status byte: 0x{0:02x}")]
    InvalidStatus(u8),

    #[error("invalid address type: 0x{0:02x}")]
    InvalidAddressType(u8),

    #[error("invalid domain: {0}")]
    InvalidDomain(&'static str),

    #[error("invalid port: port must not be 0")]
    InvalidPort,

    #[error("padding length {0} exceeds maximum allowed ({1})")]
    PaddingTooLarge(usize, usize),

    #[error("UDP payload length {0} exceeds maximum allowed ({1})")]
    PayloadTooLarge(usize, usize),

    #[error("unsupported datagram flags: 0x{0:02x}")]
    UnsupportedFlags(u8),

    #[error("invalid authentication token encoding")]
    InvalidAuthTokenEncoding,
}

pub type Result<T> = std::result::Result<T, ProtoError>;
