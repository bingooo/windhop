//! Windhop Protocol v1 wire format codecs (SPEC §4 and §5).

use bytes::{Buf, BufMut, Bytes, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::addr::TargetAddr;
use crate::auth::{AUTH_TOKEN_LEN, AuthToken};
use crate::error::{ProtoError, Result};

/// Windhop protocol version 1.
pub const PROTO_VERSION_V1: u8 = 0x01;

/// First byte of a raw Windhop QUIC bidirectional proxy stream (`'W'`).
pub const QUIC_STREAM_MAGIC: u8 = 0x57;

/// Default HTTP/3 authentication endpoint path.
pub const DEFAULT_AUTH_PATH: &str = "/_whp";

/// HTTP/3 authentication & bandwidth negotiation header names.
pub const HEADER_AUTH: &str = "x-windhop-auth";
pub const HEADER_RX: &str = "x-windhop-rx";
pub const HEADER_TX: &str = "x-windhop-tx";
pub const HEADER_PAD: &str = "x-windhop-pad";

/// Standard ALPN protocols for mimicry.
pub const ALPN_H3: &[u8] = b"h3";
pub const ALPN_H2: &[u8] = b"h2";
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Maximum accepted header padding length (guards against malicious 64KiB padding stalls).
pub const MAX_HEADER_PAD_LEN: usize = 4096;

/// Maximum UDP payload size per single UDP frame.
pub const MAX_UDP_PAYLOAD_LEN: usize = 65507;

/// Datagram flag for a complete unfragmented UDP packet.
pub const DATAGRAM_FLAG_COMPLETE: u8 = 0x00;

/// Proxy stream command byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    /// Raw bidirectional TCP forwarding.
    TcpConnect = 0x01,
    /// Length-prefixed UDP frames over stream (oversized UDP fallback or TCP transport).
    UdpStream = 0x02,
}

impl TryFrom<u8> for Command {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x01 => Ok(Self::TcpConnect),
            0x02 => Ok(Self::UdpStream),
            other => Err(ProtoError::InvalidCommand(other)),
        }
    }
}

/// Server stream response status (QUIC mode, SPEC §4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StreamStatus {
    /// Connected to target; remaining stream bytes are raw payload.
    Ok = 0x00,
    /// Target dial failed or timed out.
    Failed = 0x01,
    /// Target rejected by policy (e.g., SSRF protection).
    Rejected = 0x02,
}

impl TryFrom<u8> for StreamStatus {
    type Error = ProtoError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x00 => Ok(Self::Ok),
            0x01 => Ok(Self::Failed),
            0x02 => Ok(Self::Rejected),
            other => Err(ProtoError::InvalidStatus(other)),
        }
    }
}

/// Generates random printable ASCII padding (`!`-`~`) of length in `min_len..=max_len`.
/// Used for `X-Windhop-Pad` HTTP/3 headers (`32..=256`).
pub fn random_ascii_pad(min_len: usize, max_len: usize) -> String {
    let mut rng = rand::rng();
    let len = if min_len >= max_len {
        min_len
    } else {
        rng.random_range(min_len..=max_len)
    };
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        // Printable non-whitespace ASCII: 0x21 ('!') ..= 0x7E ('~')
        let ch = rng.random_range(0x21u8..=0x7Eu8) as char;
        out.push(ch);
    }
    out
}

/// Generates random byte padding of length in `min_len..=max_len`.
pub fn random_bytes_pad(min_len: usize, max_len: usize) -> Vec<u8> {
    let mut rng = rand::rng();
    let len = if min_len >= max_len {
        min_len
    } else {
        rng.random_range(min_len..=max_len)
    };
    let mut out = vec![0u8; len];
    rng.fill(&mut out[..]);
    out
}

// ============================================================================
// 1. QUIC Client & Server Stream Headers (SPEC §4.3)
// ============================================================================

/// QUIC client stream header (SPEC §4.3):
/// `Magic(0x57, 1B) | Cmd(1B) | TargetAddr | PadLen(2B BE) | RandomPad`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicClientStreamHeader {
    pub cmd: Command,
    pub target: TargetAddr,
    pub pad: Vec<u8>,
}

impl QuicClientStreamHeader {
    /// Creates a new header with random padding in `0..=128` bytes.
    pub fn new(cmd: Command, target: TargetAddr) -> Self {
        Self {
            cmd,
            target,
            pad: random_bytes_pad(0, 128),
        }
    }

    pub fn encoded_len(&self) -> usize {
        1 + 1 + self.target.encoded_len() + 2 + self.pad.len()
    }

    pub fn encode(&self, buf: &mut impl BufMut) -> Result<()> {
        if self.pad.len() > MAX_HEADER_PAD_LEN || self.pad.len() > u16::MAX as usize {
            return Err(ProtoError::PaddingTooLarge(
                self.pad.len(),
                MAX_HEADER_PAD_LEN,
            ));
        }
        buf.put_u8(QUIC_STREAM_MAGIC);
        buf.put_u8(self.cmd as u8);
        self.target.encode(buf)?;
        buf.put_u16(self.pad.len() as u16);
        buf.put_slice(&self.pad);
        Ok(())
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let mut buf = Vec::with_capacity(self.encoded_len());
        self.encode(&mut buf)?;
        writer.write_all(&buf).await?;
        Ok(())
    }

    /// Reads the complete header including leading `Magic(0x57)`.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let magic = reader.read_u8().await?;
        if magic != QUIC_STREAM_MAGIC {
            return Err(ProtoError::InvalidMagic(magic));
        }
        Self::read_after_magic(reader).await
    }

    /// Reads the header assuming the leading `Magic(0x57)` byte has already been consumed.
    pub async fn read_after_magic<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let cmd = Command::try_from(reader.read_u8().await?)?;
        let target = TargetAddr::read_from(reader).await?;
        let pad_len = reader.read_u16().await? as usize;
        if pad_len > MAX_HEADER_PAD_LEN {
            return Err(ProtoError::PaddingTooLarge(pad_len, MAX_HEADER_PAD_LEN));
        }
        let mut pad = vec![0u8; pad_len];
        if pad_len > 0 {
            reader.read_exact(&mut pad).await?;
        }
        Ok(Self { cmd, target, pad })
    }
}

/// QUIC server stream response header (SPEC §4.3):
/// `Status(1B) | PadLen(1B) | RandomPad`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicServerStreamHeader {
    pub status: StreamStatus,
    pub pad: Vec<u8>,
}

impl QuicServerStreamHeader {
    pub fn ok() -> Self {
        Self {
            status: StreamStatus::Ok,
            pad: random_bytes_pad(0, 64),
        }
    }

    pub fn with_status(status: StreamStatus) -> Self {
        Self {
            status,
            pad: Vec::new(),
        }
    }

    pub fn encode(&self, buf: &mut impl BufMut) -> Result<()> {
        if self.pad.len() > u8::MAX as usize {
            return Err(ProtoError::PaddingTooLarge(self.pad.len(), u8::MAX as usize));
        }
        buf.put_u8(self.status as u8);
        buf.put_u8(self.pad.len() as u8);
        buf.put_slice(&self.pad);
        Ok(())
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let mut buf = Vec::with_capacity(2 + self.pad.len());
        self.encode(&mut buf)?;
        writer.write_all(&buf).await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let status = StreamStatus::try_from(reader.read_u8().await?)?;
        let pad_len = reader.read_u8().await? as usize;
        let mut pad = vec![0u8; pad_len];
        if pad_len > 0 {
            reader.read_exact(&mut pad).await?;
        }
        Ok(Self { status, pad })
    }
}

// ============================================================================
// 2. QUIC UDP Datagram & UDP-over-Stream Framing (SPEC §4.4)
// ============================================================================

/// QUIC RFC 9221 Datagram wire format (SPEC §4.4):
/// `SessionID(4B BE) | Flags(1B) | TargetAddr | UDP Payload`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicDatagram {
    pub session_id: u32,
    pub flags: u8,
    pub target: TargetAddr,
    pub payload: Bytes,
}

impl QuicDatagram {
    pub fn new(session_id: u32, target: TargetAddr, payload: Bytes) -> Self {
        Self {
            session_id,
            flags: DATAGRAM_FLAG_COMPLETE,
            target,
            payload,
        }
    }

    /// Returns the total encoded byte size of this datagram.
    pub fn encoded_len(&self) -> usize {
        4 + 1 + self.target.encoded_len() + self.payload.len()
    }

    /// Encodes the datagram into a fresh `Bytes` buffer.
    pub fn encode_bytes(&self) -> Result<Bytes> {
        if self.payload.len() > MAX_UDP_PAYLOAD_LEN {
            return Err(ProtoError::PayloadTooLarge(
                self.payload.len(),
                MAX_UDP_PAYLOAD_LEN,
            ));
        }
        let mut buf = BytesMut::with_capacity(self.encoded_len());
        buf.put_u32(self.session_id);
        buf.put_u8(self.flags);
        self.target.encode(&mut buf)?;
        buf.put_slice(&self.payload);
        Ok(buf.freeze())
    }

    /// Decodes a datagram from `Bytes`, zero-copy slicing the UDP payload.
    pub fn decode_bytes(mut data: Bytes) -> Result<Self> {
        if data.len() < 5 {
            return Err(ProtoError::UnexpectedEof {
                needed: 5,
                available: data.len(),
            });
        }
        let session_id = data.get_u32();
        let flags = data.get_u8();
        if flags != DATAGRAM_FLAG_COMPLETE {
            return Err(ProtoError::UnsupportedFlags(flags));
        }
        let target = TargetAddr::decode(&mut data)?;
        if data.len() > MAX_UDP_PAYLOAD_LEN {
            return Err(ProtoError::PayloadTooLarge(data.len(), MAX_UDP_PAYLOAD_LEN));
        }
        Ok(Self {
            session_id,
            flags,
            target,
            payload: data,
        })
    }
}

/// UDP-over-Stream frame (SPEC §4.4, used with `Cmd = 0x02` on QUIC or TCP):
/// `TargetAddr | PayloadLen(2B BE) | UDP Payload`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpFrame {
    pub target: TargetAddr,
    pub payload: Bytes,
}

impl UdpFrame {
    pub fn new(target: TargetAddr, payload: Bytes) -> Self {
        Self { target, payload }
    }

    pub fn encoded_len(&self) -> usize {
        self.target.encoded_len() + 2 + self.payload.len()
    }

    pub fn encode(&self, buf: &mut impl BufMut) -> Result<()> {
        if self.payload.len() > MAX_UDP_PAYLOAD_LEN {
            return Err(ProtoError::PayloadTooLarge(
                self.payload.len(),
                MAX_UDP_PAYLOAD_LEN,
            ));
        }
        self.target.encode(buf)?;
        buf.put_u16(self.payload.len() as u16);
        buf.put_slice(&self.payload);
        Ok(())
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let mut buf = Vec::with_capacity(self.encoded_len());
        self.encode(&mut buf)?;
        writer.write_all(&buf).await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let target = TargetAddr::read_from(reader).await?;
        let payload_len = reader.read_u16().await? as usize;
        if payload_len > MAX_UDP_PAYLOAD_LEN {
            return Err(ProtoError::PayloadTooLarge(
                payload_len,
                MAX_UDP_PAYLOAD_LEN,
            ));
        }
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            reader.read_exact(&mut payload).await?;
        }
        Ok(Self {
            target,
            payload: Bytes::from(payload),
        })
    }
}

// ============================================================================
// 3. TCP TLS 1.3 Fallback Initial Header (SPEC §5.2)
// ============================================================================

/// TCP TLS 1.3 fallback client header (SPEC §5.2):
/// `AuthToken(32B) | Ver(1B=0x01) | Cmd(1B) | TargetAddr | PadLen(2B BE) | RandomPad`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpClientHeader {
    pub auth_token: AuthToken,
    pub version: u8,
    pub cmd: Command,
    pub target: TargetAddr,
    pub pad: Vec<u8>,
}

impl TcpClientHeader {
    /// Creates a v1 TCP header with recommended `32..=256` bytes random padding.
    pub fn new(auth_token: AuthToken, cmd: Command, target: TargetAddr) -> Self {
        Self {
            auth_token,
            version: PROTO_VERSION_V1,
            cmd,
            target,
            pad: random_bytes_pad(32, 256),
        }
    }

    pub fn encoded_len(&self) -> usize {
        AUTH_TOKEN_LEN + 1 + 1 + self.target.encoded_len() + 2 + self.pad.len()
    }

    pub fn encode(&self, buf: &mut impl BufMut) -> Result<()> {
        if self.version != PROTO_VERSION_V1 {
            return Err(ProtoError::InvalidVersion(self.version));
        }
        if self.pad.len() > MAX_HEADER_PAD_LEN || self.pad.len() > u16::MAX as usize {
            return Err(ProtoError::PaddingTooLarge(
                self.pad.len(),
                MAX_HEADER_PAD_LEN,
            ));
        }
        buf.put_slice(self.auth_token.as_bytes());
        buf.put_u8(self.version);
        buf.put_u8(self.cmd as u8);
        self.target.encode(buf)?;
        buf.put_u16(self.pad.len() as u16);
        buf.put_slice(&self.pad);
        Ok(())
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let mut buf = Vec::with_capacity(self.encoded_len());
        self.encode(&mut buf)?;
        writer.write_all(&buf).await?;
        Ok(())
    }

    /// Reads the full TCP client header including the 32-byte `AuthToken`.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut token_bytes = [0u8; AUTH_TOKEN_LEN];
        reader.read_exact(&mut token_bytes).await?;
        Self::read_after_auth(reader, AuthToken(token_bytes)).await
    }

    /// Reads the remainder of the TCP client header after the 32-byte `AuthToken` has
    /// already been read and verified from the fallback prefix buffer.
    pub async fn read_after_auth<R: AsyncRead + Unpin>(
        reader: &mut R,
        auth_token: AuthToken,
    ) -> Result<Self> {
        let version = reader.read_u8().await?;
        if version != PROTO_VERSION_V1 {
            return Err(ProtoError::InvalidVersion(version));
        }
        let cmd = Command::try_from(reader.read_u8().await?)?;
        let target = TargetAddr::read_from(reader).await?;
        let pad_len = reader.read_u16().await? as usize;
        if pad_len > MAX_HEADER_PAD_LEN {
            return Err(ProtoError::PaddingTooLarge(pad_len, MAX_HEADER_PAD_LEN));
        }
        let mut pad = vec![0u8; pad_len];
        if pad_len > 0 {
            reader.read_exact(&mut pad).await?;
        }
        Ok(Self {
            auth_token,
            version,
            cmd,
            target,
            pad,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn quic_client_and_server_stream_headers_roundtrip() {
        let hdr = QuicClientStreamHeader::new(
            Command::TcpConnect,
            TargetAddr::domain("cloudflare.com", 443).unwrap(),
        );
        let mut buf = Vec::new();
        hdr.write_to(&mut buf).await.unwrap();
        assert_eq!(buf[0], QUIC_STREAM_MAGIC);

        let mut cursor = buf.as_slice();
        let decoded = QuicClientStreamHeader::read_from(&mut cursor).await.unwrap();
        assert_eq!(decoded, hdr);
        assert!(cursor.is_empty());

        // Also test read_after_magic
        let mut after_magic = &buf[1..];
        let decoded2 = QuicClientStreamHeader::read_after_magic(&mut after_magic)
            .await
            .unwrap();
        assert_eq!(decoded2, hdr);

        // Server response header
        for status in [StreamStatus::Ok, StreamStatus::Failed, StreamStatus::Rejected] {
            let shdr = QuicServerStreamHeader {
                status,
                pad: vec![0xAA, 0xBB, 0xCC],
            };
            let mut sbuf = Vec::new();
            shdr.write_to(&mut sbuf).await.unwrap();
            let mut scursor = sbuf.as_slice();
            let sdec = QuicServerStreamHeader::read_from(&mut scursor).await.unwrap();
            assert_eq!(sdec, shdr);
        }
    }

    #[test]
    fn quic_datagram_roundtrip_and_errors() {
        let dgram = QuicDatagram::new(
            0x1234_5678,
            TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8), 53),
            Bytes::from_static(b"dns-query-payload"),
        );
        let wire = dgram.encode_bytes().unwrap();
        assert_eq!(wire.len(), dgram.encoded_len());

        let decoded = QuicDatagram::decode_bytes(wire).unwrap();
        assert_eq!(decoded, dgram);

        // Unsupported flags
        let mut bad = BytesMut::from(&[0, 0, 0, 1, 0x01, 0x01, 8, 8, 8, 8, 0, 53][..]);
        assert!(matches!(
            QuicDatagram::decode_bytes(bad.split().freeze()),
            Err(ProtoError::UnsupportedFlags(0x01))
        ));
    }

    #[tokio::test]
    async fn udp_frame_roundtrip() {
        let frame = UdpFrame::new(
            TargetAddr::domain("dns.google", 53).unwrap(),
            Bytes::from(vec![0x5Au8; 1500]),
        );
        let mut buf = Vec::new();
        frame.write_to(&mut buf).await.unwrap();
        let mut cursor = buf.as_slice();
        let decoded = UdpFrame::read_from(&mut cursor).await.unwrap();
        assert_eq!(decoded, frame);
    }

    #[tokio::test]
    async fn tcp_client_header_roundtrip_and_invalid_version() {
        let token = AuthToken([0x77u8; 32]);
        let hdr = TcpClientHeader::new(
            token,
            Command::TcpConnect,
            TargetAddr::domain("speed.cloudflare.com", 443).unwrap(),
        );
        assert!(hdr.pad.len() >= 32 && hdr.pad.len() <= 256);

        let mut buf = Vec::new();
        hdr.write_to(&mut buf).await.unwrap();

        let mut cursor = buf.as_slice();
        let decoded = TcpClientHeader::read_from(&mut cursor).await.unwrap();
        assert_eq!(decoded, hdr);

        // Tamper version byte (index 32)
        buf[32] = 0x02;
        let mut bad_cursor = buf.as_slice();
        assert!(matches!(
            TcpClientHeader::read_from(&mut bad_cursor).await,
            Err(ProtoError::InvalidVersion(0x02))
        ));
    }

    #[test]
    fn random_ascii_pad_properties() {
        for _ in 0..50 {
            let p = random_ascii_pad(32, 256);
            assert!(p.len() >= 32 && p.len() <= 256);
            assert!(p.bytes().all(|b| (0x21..=0x7E).contains(&b)));
        }
    }
}
