//! Compact binary target address encoding (`TargetAddr`) per SPEC §3.
//!
//! | `ATYP` (1B) | Meaning | Payload | Port (2B BE) |
//! | :---: | :--- | :--- | :---: |
//! | `0x01` | IPv4 | 4 bytes | `u16` |
//! | `0x03` | Domain | `1B Len (1..=255)` + ASCII domain | `u16` |
//! | `0x04` | IPv6 | 16 bytes | `u16` |

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{Buf, BufMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{ProtoError, Result};

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

/// A validated proxy destination address (IPv4, Domain, or IPv6) with a non-zero port.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ipv4(Ipv4Addr, u16),
    Domain(String, u16),
    Ipv6(Ipv6Addr, u16),
}

impl TargetAddr {
    /// Creates a `TargetAddr::Domain` after validating domain syntax and port.
    pub fn domain(host: impl Into<String>, port: u16) -> Result<Self> {
        let host = host.into();
        validate_domain(&host)?;
        if port == 0 {
            return Err(ProtoError::InvalidPort);
        }
        Ok(Self::Domain(host, port))
    }

    /// Creates a `TargetAddr` from a `SocketAddr`, rejecting port 0.
    pub fn from_socket_addr(addr: SocketAddr) -> Result<Self> {
        if addr.port() == 0 {
            return Err(ProtoError::InvalidPort);
        }
        Ok(match addr {
            SocketAddr::V4(v4) => Self::Ipv4(*v4.ip(), v4.port()),
            SocketAddr::V6(v6) => Self::Ipv6(*v6.ip(), v6.port()),
        })
    }

    /// Validates all invariants of this `TargetAddr` (domain length/ASCII, non-zero port).
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Ipv4(_, port) | Self::Ipv6(_, port) => {
                if *port == 0 {
                    return Err(ProtoError::InvalidPort);
                }
            }
            Self::Domain(host, port) => {
                validate_domain(host)?;
                if *port == 0 {
                    return Err(ProtoError::InvalidPort);
                }
            }
        }
        Ok(())
    }

    /// Returns the destination port.
    pub fn port(&self) -> u16 {
        match self {
            Self::Ipv4(_, p) | Self::Domain(_, p) | Self::Ipv6(_, p) => *p,
        }
    }

    /// Returns the `SocketAddr` if this is an IP address (not a domain).
    pub fn as_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Ipv4(ip, p) => Some(SocketAddr::new(IpAddr::V4(*ip), *p)),
            Self::Ipv6(ip, p) => Some(SocketAddr::new(IpAddr::V6(*ip), *p)),
            Self::Domain(_, _) => None,
        }
    }

    /// Returns the exact encoded wire length in bytes.
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Ipv4(_, _) => 1 + 4 + 2,
            Self::Domain(d, _) => 1 + 1 + d.len() + 2,
            Self::Ipv6(_, _) => 1 + 16 + 2,
        }
    }

    /// Encodes the address into a byte buffer.
    pub fn encode(&self, buf: &mut impl BufMut) -> Result<()> {
        self.validate()?;
        match self {
            Self::Ipv4(ip, port) => {
                buf.put_u8(ATYP_IPV4);
                buf.put_slice(&ip.octets());
                buf.put_u16(*port);
            }
            Self::Domain(domain, port) => {
                buf.put_u8(ATYP_DOMAIN);
                buf.put_u8(domain.len() as u8);
                buf.put_slice(domain.as_bytes());
                buf.put_u16(*port);
            }
            Self::Ipv6(ip, port) => {
                buf.put_u8(ATYP_IPV6);
                buf.put_slice(&ip.octets());
                buf.put_u16(*port);
            }
        }
        Ok(())
    }

    /// Decodes a `TargetAddr` from a byte buffer, advancing `buf`.
    pub fn decode(buf: &mut impl Buf) -> Result<Self> {
        if buf.remaining() < 1 {
            return Err(ProtoError::UnexpectedEof {
                needed: 1,
                available: 0,
            });
        }
        let atyp = buf.get_u8();
        match atyp {
            ATYP_IPV4 => {
                if buf.remaining() < 6 {
                    return Err(ProtoError::UnexpectedEof {
                        needed: 6,
                        available: buf.remaining(),
                    });
                }
                let mut octets = [0u8; 4];
                buf.copy_to_slice(&mut octets);
                let port = buf.get_u16();
                let addr = Self::Ipv4(Ipv4Addr::from(octets), port);
                addr.validate()?;
                Ok(addr)
            }
            ATYP_DOMAIN => {
                if buf.remaining() < 1 {
                    return Err(ProtoError::UnexpectedEof {
                        needed: 1,
                        available: 0,
                    });
                }
                let len = buf.get_u8() as usize;
                if len == 0 {
                    return Err(ProtoError::InvalidDomain("domain length must be 1..=255"));
                }
                if buf.remaining() < len + 2 {
                    return Err(ProtoError::UnexpectedEof {
                        needed: len + 2,
                        available: buf.remaining(),
                    });
                }
                let mut raw = vec![0u8; len];
                buf.copy_to_slice(&mut raw);
                let port = buf.get_u16();
                let domain = std::str::from_utf8(&raw)
                    .map_err(|_| ProtoError::InvalidDomain("domain is not valid UTF-8/ASCII"))?
                    .to_owned();
                let addr = Self::Domain(domain, port);
                addr.validate()?;
                Ok(addr)
            }
            ATYP_IPV6 => {
                if buf.remaining() < 18 {
                    return Err(ProtoError::UnexpectedEof {
                        needed: 18,
                        available: buf.remaining(),
                    });
                }
                let mut octets = [0u8; 16];
                buf.copy_to_slice(&mut octets);
                let port = buf.get_u16();
                let addr = Self::Ipv6(Ipv6Addr::from(octets), port);
                addr.validate()?;
                Ok(addr)
            }
            other => Err(ProtoError::InvalidAddressType(other)),
        }
    }

    /// Asynchronously writes this `TargetAddr` to an `AsyncWrite`.
    pub async fn write_to<W: AsyncWrite + Unpin>(&self, writer: &mut W) -> Result<()> {
        let mut buf = Vec::with_capacity(self.encoded_len());
        self.encode(&mut buf)?;
        writer.write_all(&buf).await?;
        Ok(())
    }

    /// Asynchronously reads and validates a `TargetAddr` from an `AsyncRead`.
    pub async fn read_from<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let atyp = reader.read_u8().await?;
        match atyp {
            ATYP_IPV4 => {
                let mut buf = [0u8; 6];
                reader.read_exact(&mut buf).await?;
                let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                let port = u16::from_be_bytes([buf[4], buf[5]]);
                let addr = Self::Ipv4(ip, port);
                addr.validate()?;
                Ok(addr)
            }
            ATYP_DOMAIN => {
                let len = reader.read_u8().await? as usize;
                if len == 0 {
                    return Err(ProtoError::InvalidDomain("domain length must be 1..=255"));
                }
                let mut raw = vec![0u8; len + 2];
                reader.read_exact(&mut raw).await?;
                let port = u16::from_be_bytes([raw[len], raw[len + 1]]);
                raw.truncate(len);
                let domain = String::from_utf8(raw)
                    .map_err(|_| ProtoError::InvalidDomain("domain is not valid UTF-8/ASCII"))?;
                let addr = Self::Domain(domain, port);
                addr.validate()?;
                Ok(addr)
            }
            ATYP_IPV6 => {
                let mut buf = [0u8; 18];
                reader.read_exact(&mut buf).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[..16]);
                let port = u16::from_be_bytes([buf[16], buf[17]]);
                let addr = Self::Ipv6(Ipv6Addr::from(octets), port);
                addr.validate()?;
                Ok(addr)
            }
            other => Err(ProtoError::InvalidAddressType(other)),
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip, port) => write!(f, "{ip}:{port}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
            Self::Ipv6(ip, port) => write!(f, "[{ip}]:{port}"),
        }
    }
}

/// Validates domain constraints from SPEC §3:
/// length `1..=255`, printable ASCII without control characters, NUL, or whitespace.
pub fn validate_domain(domain: &str) -> Result<()> {
    let bytes = domain.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(ProtoError::InvalidDomain("domain length must be 1..=255"));
    }
    if bytes
        .iter()
        .any(|&b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace() || b == 0)
    {
        return Err(ProtoError::InvalidDomain(
            "domain contains non-ASCII, control, whitespace, or NUL character",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;

    #[tokio::test]
    async fn roundtrip_all_variants() {
        let cases = vec![
            TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443),
            TargetAddr::Domain("example.com".to_string(), 80),
            TargetAddr::Ipv6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111), 53),
        ];

        for addr in cases {
            // Sync buffer encode/decode
            let mut buf = BytesMut::new();
            addr.encode(&mut buf).unwrap();
            assert_eq!(buf.len(), addr.encoded_len());
            let mut reader_buf = buf.clone().freeze();
            let decoded = TargetAddr::decode(&mut reader_buf).unwrap();
            assert_eq!(decoded, addr);
            assert_eq!(reader_buf.len(), 0);

            // Async read/write
            let mut wire = Vec::new();
            addr.write_to(&mut wire).await.unwrap();
            assert_eq!(wire.as_slice(), buf.as_ref());
            let mut cursor = wire.as_slice();
            let async_decoded = TargetAddr::read_from(&mut cursor).await.unwrap();
            assert_eq!(async_decoded, addr);
            assert!(cursor.is_empty());
        }
    }

    #[test]
    fn rejects_invalid_addresses() {
        // Port 0
        assert!(TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 0).validate().is_err());
        assert!(TargetAddr::domain("example.com", 0).is_err());

        // Empty domain & >255 domain
        assert!(TargetAddr::domain("", 443).is_err());
        assert!(TargetAddr::domain("a".repeat(256), 443).is_err());
        assert!(TargetAddr::domain("a".repeat(255), 443).is_ok());

        // Control chars / NUL / whitespace / non-ASCII
        assert!(TargetAddr::domain("evil\0.com", 80).is_err());
        assert!(TargetAddr::domain("evil\r\n.com", 80).is_err());
        assert!(TargetAddr::domain("evil .com", 80).is_err());
        assert!(TargetAddr::domain("中文.com", 80).is_err());

        // Wire decoding invalid ATYP & truncated buffers
        let mut bad_atyp = &[0x05u8, 1, 2, 3, 4, 0, 80][..];
        assert!(matches!(
            TargetAddr::decode(&mut bad_atyp),
            Err(ProtoError::InvalidAddressType(0x05))
        ));

        let mut bad_port = &[ATYP_IPV4, 1, 1, 1, 1, 0, 0][..];
        assert!(matches!(
            TargetAddr::decode(&mut bad_port),
            Err(ProtoError::InvalidPort)
        ));

        let mut trunc = &[ATYP_IPV4, 1, 1][..];
        assert!(matches!(
            TargetAddr::decode(&mut trunc),
            Err(ProtoError::UnexpectedEof { .. })
        ));
    }
}
