//! Windhop Protocol v1 Authentication (RFC 8446 TLS Keying Material Exporter).
//!
//! ```text
//! K           = SHA-256("windhop-v1-psk:" || PSK)
//! SessionSeed = TLS-Exporter("EXPORTER-windhop-v1", "", 32)
//! AuthToken   = HMAC-SHA256(K, SessionSeed)
//! ```

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

use crate::error::{ProtoError, Result};

/// RFC 8446 TLS Exporter label for Windhop v1 (ASCII, 20 bytes).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-windhop-v1";

/// RFC 8446 TLS Exporter context (empty, allowing multi-key server verification after a single export).
pub const EXPORTER_CONTEXT: &[u8] = b"";

/// Length of the exported TLS session seed in bytes.
pub const SESSION_SEED_LEN: usize = 32;

/// Length of the derived authentication token in bytes.
pub const AUTH_TOKEN_LEN: usize = 32;

const PSK_DERIVE_PREFIX: &[u8] = b"windhop-v1-psk:";

type HmacSha256 = Hmac<Sha256>;

/// Normalized 32-byte master authentication key derived from a pre-shared key (`PSK`).
#[derive(Clone)]
pub struct PskKey([u8; 32]);

impl std::fmt::Debug for PskKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PskKey([REDACTED])")
    }
}

impl PskKey {
    /// Derives `K = SHA-256("windhop-v1-psk:" || psk)`.
    pub fn from_psk(psk: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(PSK_DERIVE_PREFIX);
        hasher.update(psk);
        let digest = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        Self(key)
    }

    /// Convenience wrapper for UTF-8 PSK strings.
    pub fn from_str_psk(psk: &str) -> Self {
        Self::from_psk(psk.as_bytes())
    }

    /// Returns the raw 32-byte normalized key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives the per-connection 32-byte `AuthToken = HMAC-SHA256(K, SessionSeed)`.
    pub fn derive_token(&self, session_seed: &[u8; SESSION_SEED_LEN]) -> AuthToken {
        let mut mac =
            HmacSha256::new_from_slice(&self.0).expect("HMAC-SHA256 accepts 32-byte keys");
        mac.update(session_seed);
        let result = mac.finalize().into_bytes();
        let mut out = [0u8; AUTH_TOKEN_LEN];
        out.copy_from_slice(&result);
        AuthToken(out)
    }

    /// Verifies a candidate token in constant time.
    pub fn verify_token(
        &self,
        session_seed: &[u8; SESSION_SEED_LEN],
        candidate: &[u8; AUTH_TOKEN_LEN],
    ) -> bool {
        let expected = self.derive_token(session_seed);
        bool::from(expected.0.ct_eq(candidate))
    }
}

/// 32-byte per-session authentication token.
#[derive(Clone, Copy)]
pub struct AuthToken(pub [u8; AUTH_TOKEN_LEN]);

impl std::fmt::Debug for AuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthToken([REDACTED])")
    }
}

impl AuthToken {
    /// Returns the raw 32-byte token.
    pub fn as_bytes(&self) -> &[u8; AUTH_TOKEN_LEN] {
        &self.0
    }

    /// Encodes the token as Base64URL without padding (for `X-Windhop-Auth` HTTP/3 header).
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// Decodes a Base64URL (no-pad) string into an `AuthToken`.
    pub fn from_base64url(encoded: &str) -> Result<Self> {
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|_| ProtoError::InvalidAuthTokenEncoding)?;
        if bytes.len() != AUTH_TOKEN_LEN {
            return Err(ProtoError::InvalidAuthTokenEncoding);
        }
        let mut arr = [0u8; AUTH_TOKEN_LEN];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl ConstantTimeEq for AuthToken {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for AuthToken {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for AuthToken {}

/// Multi-key constant-time authentication verifier.
///
/// Always evaluates every configured key without short-circuiting, avoiding timing leaks
/// about key count or matching index.
#[derive(Clone, Debug)]
pub struct AuthVerifier {
    keys: Vec<PskKey>,
}

impl AuthVerifier {
    /// Creates a verifier from a list of normalized `PskKey`s.
    pub fn new(keys: Vec<PskKey>) -> Self {
        Self { keys }
    }

    /// Creates a verifier from raw UTF-8 PSK strings.
    pub fn from_psks<'a, I>(psks: I) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        Self {
            keys: psks.into_iter().map(PskKey::from_str_psk).collect(),
        }
    }

    /// Returns true if no keys are configured.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Verifies a raw 32-byte candidate token against all configured keys in constant time.
    pub fn verify_bytes(
        &self,
        session_seed: &[u8; SESSION_SEED_LEN],
        candidate: &[u8; AUTH_TOKEN_LEN],
    ) -> bool {
        let mut matched = Choice::from(0u8);
        for key in &self.keys {
            let expected = key.derive_token(session_seed);
            matched |= expected.0.ct_eq(candidate);
        }
        bool::from(matched)
    }

    /// Verifies a Base64URL-encoded `X-Windhop-Auth` header value.
    pub fn verify_base64url(&self, session_seed: &[u8; SESSION_SEED_LEN], header_val: &str) -> bool {
        match AuthToken::from_base64url(header_val.trim()) {
            Ok(token) => self.verify_bytes(session_seed, token.as_bytes()),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psk_normalization_and_token_derivation() {
        let k1 = PskKey::from_str_psk("super-secret-psk");
        let k2 = PskKey::from_psk(b"super-secret-psk");
        assert_eq!(k1.as_bytes(), k2.as_bytes());

        let seed_a = [0x11u8; SESSION_SEED_LEN];
        let seed_b = [0x22u8; SESSION_SEED_LEN];

        let tok_a = k1.derive_token(&seed_a);
        let tok_b = k1.derive_token(&seed_b);

        // Session-bound: different TLS session seeds must yield distinct tokens.
        assert_ne!(tok_a, tok_b);
        assert!(k1.verify_token(&seed_a, tok_a.as_bytes()));
        assert!(!k1.verify_token(&seed_b, tok_a.as_bytes()));
    }

    #[test]
    fn base64url_roundtrip_and_invalid_inputs() {
        let key = PskKey::from_str_psk("test-key");
        let seed = [0xABu8; 32];
        let token = key.derive_token(&seed);
        let b64 = token.to_base64url();
        assert_eq!(b64.len(), 43); // 32 bytes base64url without padding = 43 chars
        assert!(!b64.contains('='));

        let decoded = AuthToken::from_base64url(&b64).expect("valid b64");
        assert_eq!(decoded, token);

        assert!(AuthToken::from_base64url("short").is_err());
        assert!(AuthToken::from_base64url("!!!invalid!!!").is_err());
    }

    #[test]
    fn multi_key_verifier() {
        let verifier = AuthVerifier::from_psks(["alpha", "beta", "gamma"]);
        let seed = [0x42u8; 32];

        let tok_beta = PskKey::from_str_psk("beta").derive_token(&seed);
        let tok_unknown = PskKey::from_str_psk("delta").derive_token(&seed);

        assert!(verifier.verify_bytes(&seed, tok_beta.as_bytes()));
        assert!(verifier.verify_base64url(&seed, &tok_beta.to_base64url()));
        assert!(!verifier.verify_bytes(&seed, tok_unknown.as_bytes()));
        assert!(!verifier.verify_base64url(&seed, &tok_unknown.to_base64url()));
        assert!(!verifier.verify_base64url(&seed, "not-valid-base64"));
    }
}
