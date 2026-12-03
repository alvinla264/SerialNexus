//! Compact LAN pairing keys: encoding, strict framing, and the
//! exporter-bound mutual proof.
//!
//! A **compact key** is a 128-bit pre-shared secret shown as exactly 22
//! characters of the Bitcoin base58 alphabet. It is not a truncated long
//! `snx1` key: it authenticates a mutual HMAC-SHA256 proof over the existing
//! TLS 1.3 connection, bound to that connection's RFC 9266 `tls-exporter`.
//!
//! Everything here is deliberately strict: fixed 16-byte keys, 22-character
//! canonical base58, `deny_unknown_fields` frames, canonical unpadded
//! base64url, exact field lengths. A malformed compact frame is fatal and is
//! never retried as a legacy frame.

use std::fmt;
use std::time::{Duration, Instant};

use base64::Engine as _;
use ring::rand::SecureRandom;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::share::{PairedHost, PairingSecret};

/// Exact compact-key length in bytes.
pub const COMPACT_KEY_BYTES: usize = 16;
/// Exact compact-key length in display characters.
pub const COMPACT_KEY_CHARS: usize = 22;
/// Version of the compact envelope.
pub const COMPACT_VERSION: u32 = 2;
/// Most compact authentication failures before new compact pairing pauses.
pub const MAX_COMPACT_FAILURES: u32 = 5;
/// How long a compact pairing pause lasts.
pub const COMPACT_PAUSE_SECS: u64 = 60;
/// Longest display name a compact hello may carry.
pub const MAX_COMPACT_NAME_CHARS: usize = 64;

/// Per-frame compact bounds (bytes), excluding the 4-byte length prefix.
pub const MAX_COMPACT_HELLO_BYTES: usize = 512;
pub const MAX_COMPACT_CHALLENGE_BYTES: usize = 256;
pub const MAX_COMPACT_CONFIRM_BYTES: usize = 256;
pub const MAX_COMPACT_RESULT_BYTES: usize = 8 * 1024;
pub const MAX_COMPACT_ERROR_BYTES: usize = 256;

/// Domain-separation label for the authentication transcript.
pub const COMPACT_TRANSCRIPT_LABEL: &[u8] = b"SNX2-COMPACT-AUTH-v2";
/// HKDF salt prefix for one capability of the compact key.
pub const COMPACT_SALT_LABEL: &[u8] = b"SNX2 compact capability v1";

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Why a compact key could not be generated or read.
///
/// No variant or message ever holds key material or echoes the pasted text.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CompactKeyError {
    #[error("this is not a compact sharing key")]
    NotAKey,
    #[error("the compact sharing key has the wrong length")]
    BadLength,
    #[error("the compact sharing key uses a character outside the base58 alphabet")]
    BadAlphabet,
    #[error("the compact sharing key encodes more than 128 bits")]
    OutOfRange,
    #[error("could not obtain system randomness")]
    NoRandomness,
}

/// One 128-bit compact pairing key.
///
/// `Debug` never prints the value; `Drop` overwrites it on a best-effort basis
/// (the design makes no claim of guaranteed erasure).
#[derive(Clone, PartialEq, Eq)]
pub struct CompactKey {
    bytes: [u8; COMPACT_KEY_BYTES],
}

impl CompactKey {
    /// Generate a fresh key from `ring::rand::SystemRandom`.
    pub fn generate() -> Result<Self, CompactKeyError> {
        let mut bytes = [0u8; COMPACT_KEY_BYTES];
        ring::rand::SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| CompactKeyError::NoRandomness)?;
        Ok(Self { bytes })
    }

    /// Build from exact 16 bytes (used for KATs and decoded material).
    pub fn from_bytes(bytes: [u8; COMPACT_KEY_BYTES]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; COMPACT_KEY_BYTES] {
        &self.bytes
    }

    /// Encode as exactly 22 base58 characters (fixed width, left-padded `1`).
    pub fn encode(&self) -> String {
        let mut number = u128::from_be_bytes(self.bytes);
        let mut digits = [0u8; COMPACT_KEY_CHARS];
        for index in (0..COMPACT_KEY_CHARS).rev() {
            digits[index] = BASE58_ALPHABET[(number % 58) as usize];
            number /= 58;
        }
        // 58^22 > 2^128, so the fixed width always fits and `number` is 0.
        String::from_utf8(digits.to_vec()).expect("base58 is ASCII")
    }

    /// Parse exactly 22 canonical base58 characters into 16 bytes.
    ///
    /// Surrounding ASCII whitespace is trimmed; internal whitespace, grouping,
    /// padding, case folding or any other repair is refused.
    pub fn decode(text: &str) -> Result<Self, CompactKeyError> {
        let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
        if text.is_empty() || !text.is_ascii() {
            return Err(CompactKeyError::NotAKey);
        }
        let chars = text.as_bytes();
        if chars.len() != COMPACT_KEY_CHARS {
            return Err(CompactKeyError::BadLength);
        }
        let mut number: u128 = 0;
        for &byte in chars {
            let digit = match BASE58_ALPHABET.iter().position(|&symbol| symbol == byte) {
                Some(digit) => digit as u128,
                None => return Err(CompactKeyError::BadAlphabet),
            };
            number = number
                .checked_mul(58)
                .and_then(|value| value.checked_add(digit))
                .ok_or(CompactKeyError::OutOfRange)?;
        }
        Ok(Self {
            bytes: number.to_be_bytes(),
        })
    }

    /// Alias for [`CompactKey::decode`].
    pub fn parse(text: &str) -> Result<Self, CompactKeyError> {
        Self::decode(text)
    }
}

impl Drop for CompactKey {
    fn drop(&mut self) {
        for byte in &mut self.bytes {
            // Volatile keeps the wipe from being optimised away; this is still
            // only best effort (the design records that limit).
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

impl fmt::Debug for CompactKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CompactKey(<redacted>)")
    }
}

impl Serialize for CompactKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for CompactKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        CompactKey::decode(&text).map_err(serde::de::Error::custom)
    }
}

/// Which role a compact key pairs as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactRole {
    Human,
    Ai,
}

impl CompactRole {
    pub fn as_byte(self) -> u8 {
        match self {
            CompactRole::Human => 1,
            CompactRole::Ai => 2,
        }
    }

    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(CompactRole::Human),
            2 => Some(CompactRole::Ai),
            _ => None,
        }
    }
}

/// What a compact proof is for. Purpose and role enter the HKDF extract salt
/// and the transcript, so a session proof can never be replayed as enrollment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactPurpose {
    Session,
    Enroll,
}

impl CompactPurpose {
    pub fn as_byte(self) -> u8 {
        match self {
            CompactPurpose::Session => 1,
            CompactPurpose::Enroll => 2,
        }
    }
}

/// Rate-limit state for compact authentication of one sharing identity.
///
/// One counter covers both roles and every peer. It is shared with a prepared
/// endpoint handover (never copied) and replaced with the keys on Refresh.
#[derive(Clone, Debug)]
pub struct CompactAuth {
    failures: u32,
    paused_until: Option<Instant>,
}

impl Default for CompactAuth {
    fn default() -> Self {
        Self::new()
    }
}

impl CompactAuth {
    pub fn new() -> Self {
        Self {
            failures: 0,
            paused_until: None,
        }
    }

    /// Check and lazily expire the pause. Returns the remaining whole seconds
    /// when compact pairing is paused right now.
    pub fn pause_remaining(&mut self, now: Instant) -> Option<u64> {
        match self.paused_until {
            Some(deadline) if now < deadline => {
                let remaining = deadline.saturating_duration_since(now);
                // Round up so a client is never told "0 s" while still paused.
                Some(remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0))
            }
            Some(_) => {
                // Lazy local expiry: clear both fields, change nothing else.
                self.paused_until = None;
                self.failures = 0;
                None
            }
            None => None,
        }
    }

    /// Count one failed proof. Returns `true` when this failure started the
    /// pause (the fifth consecutive failure).
    pub fn record_failure(&mut self, now: Instant) -> bool {
        // A stale pause must be cleared before counting.
        if self.pause_remaining(now).is_some() {
            return false;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures >= MAX_COMPACT_FAILURES {
            self.failures = 0;
            self.paused_until = Some(now + Duration::from_secs(COMPACT_PAUSE_SECS));
            true
        } else {
            false
        }
    }

    /// A verifying proof resets the counter and leaves no pause.
    pub fn record_success(&mut self) {
        self.failures = 0;
        self.paused_until = None;
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }
}

// ---- frames --------------------------------------------------------------

macro_rules! cx_marker {
    ($name:ident, $literal:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
        enum $name {
            #[serde(rename = $literal)]
            Only,
        }
    };
}

cx_marker!(CxHello, "h");
cx_marker!(CxChallenge, "c");
cx_marker!(CxConfirm, "p");
cx_marker!(CxResult, "r");
cx_marker!(CxError, "e");

/// Client's first compact frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactHello {
    cx: CxHello,
    pub v: u32,
    pub role: CompactRole,
    pub purpose: CompactPurpose,
    pub nc: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_string"
    )]
    pub name: Option<String>,
}

fn present_string<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

/// Host's challenge with a fresh nonce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactChallenge {
    cx: CxChallenge,
    pub v: u32,
    pub ns: String,
}

/// Client's tag over the transcript.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactConfirm {
    cx: CxConfirm,
    pub v: u32,
    pub tag: String,
}

/// Host's proof and optional authenticated payload octets.
///
fn required_payload<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    match value {
        Some(value) => Ok(Some(value)),
        None => Err(serde::de::Error::custom(
            "payload_b64 must be present and non-null",
        )),
    }
}

/// `Debug` redacts `payload_b64`: an enrollment payload carries the session AI
/// credential and must never reach a log through a derived debug line.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactResult {
    cx: CxResult,
    pub v: u32,
    pub tag: String,
    #[serde(deserialize_with = "required_payload")]
    pub payload_b64: Option<String>,
}

/// Why the host closed a compact exchange early.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactErrorCode {
    /// Compact pairing is paused after too many failed proofs.
    Paused,
    /// The proof did not verify, or the role/purpose matrix refused it.
    Refused,
    /// This host does not support the compact exchange (for example TLS 1.2).
    Unsupported,
}

/// The one bounded error frame. Never authenticated and never grants anything.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactError {
    cx: CxError,
    pub v: u32,
    pub code: CompactErrorCode,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_retry_after"
    )]
    pub retry_after_seconds: Option<u64>,
}

fn deserialize_retry_after<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct RetryVisitor;
    impl<'de> serde::de::Visitor<'de> for RetryVisitor {
        type Value = Option<u64>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a positive retry hint, or no field at all")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Err(E::custom("retry_after_seconds must be a number, not null"))
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Err(E::custom("retry_after_seconds must be a number, not null"))
        }
        fn visit_some<D2: Deserializer<'de>>(self, inner: D2) -> Result<Self::Value, D2::Error> {
            u64::deserialize(inner).map(Some)
        }
    }
    deserializer.deserialize_option(RetryVisitor)
}

/// Authenticated enrollment payload: the normal session AI credential plus the
/// paired host. The reused inner types keep their existing lenient shape; the
/// terminal re-validates every field it uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactEnrolled {
    pub host: PairedHost,
    pub secret: PairingSecret,
}

impl CompactError {
    pub fn paused(retry_after_seconds: u64) -> Self {
        Self {
            cx: CxError::Only,
            v: COMPACT_VERSION,
            code: CompactErrorCode::Paused,
            retry_after_seconds: Some(retry_after_seconds),
        }
    }

    pub fn refused() -> Self {
        Self {
            cx: CxError::Only,
            v: COMPACT_VERSION,
            code: CompactErrorCode::Refused,
            retry_after_seconds: None,
        }
    }

    pub fn unsupported() -> Self {
        Self {
            cx: CxError::Only,
            v: COMPACT_VERSION,
            code: CompactErrorCode::Unsupported,
            retry_after_seconds: None,
        }
    }

    /// `paused` must carry a bounded retry hint; the other codes must not.
    pub fn validate(&self) -> Result<(), CompactFrameError> {
        if self.v != COMPACT_VERSION {
            return Err(CompactFrameError);
        }
        match (self.code, self.retry_after_seconds) {
            (CompactErrorCode::Paused, Some(seconds)) if seconds <= 3600 => Ok(()),
            (CompactErrorCode::Paused, _) => Err(CompactFrameError),
            (_, None) => Ok(()),
            (_, Some(_)) => Err(CompactFrameError),
        }
    }
}

/// A compact frame, already strictly parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompactFrame {
    Hello(CompactHello),
    Challenge(CompactChallenge),
    Confirm(CompactConfirm),
    Result(CompactResult),
    Error(CompactError),
}

/// The classification of one first frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteFirstFrame {
    /// No top-level `cx`: the existing `RemoteAuth` path.
    Legacy,
    /// A compact envelope, strictly parsed from the same bytes.
    Compact,
}

/// A compact frame that failed strict validation. Always fatal: never retry as
/// a legacy frame, never repair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid compact frame")]
pub struct CompactFrameError;

/// Decode a canonical unpadded base64url field with an exact decoded length.
pub fn decode_canonical_base64url(text: &str, expected_len: Option<usize>) -> Option<Vec<u8>> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let decoded = engine.decode(text).ok()?;
    // Re-encode: padded or standard-alphabet spellings must be refused rather
    // than trusted to the decoder's leniency.
    if engine.encode(&decoded) != text {
        return None;
    }
    if let Some(expected) = expected_len {
        if decoded.len() != expected {
            return None;
        }
    }
    Some(decoded)
}

/// Encode bytes as canonical unpadded base64url.
pub fn encode_canonical_base64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn valid_name(name: &Option<String>) -> bool {
    match name {
        None => true,
        Some(name) => name.chars().count() <= MAX_COMPACT_NAME_CHARS,
    }
}

/// A display name never authorizes anything, so control bytes are replaced
/// rather than used to refuse an otherwise valid pairing (design §6.2/#11c).
pub fn sanitized_display_name(name: &str) -> String {
    name.chars()
        .take(MAX_COMPACT_NAME_CHARS)
        .map(|ch| {
            if ch.is_control() || ch == '\u{7f}' {
                '\u{fffd}'
            } else {
                ch
            }
        })
        .collect()
}

impl CompactHello {
    pub fn new(
        nc: [u8; 16],
        role: CompactRole,
        purpose: CompactPurpose,
        name: Option<String>,
    ) -> Self {
        Self {
            cx: CxHello::Only,
            v: COMPACT_VERSION,
            role,
            purpose,
            nc: encode_canonical_base64url(&nc),
            name,
        }
    }

    pub fn nonce(&self) -> Option<[u8; 16]> {
        let decoded = decode_canonical_base64url(&self.nc, Some(16))?;
        decoded.try_into().ok()
    }

    pub fn validate(&self) -> Result<(), CompactFrameError> {
        if self.v != COMPACT_VERSION || self.nonce().is_none() || !valid_name(&self.name) {
            return Err(CompactFrameError);
        }
        Ok(())
    }
}

impl CompactChallenge {
    pub fn new(ns: [u8; 16]) -> Self {
        Self {
            cx: CxChallenge::Only,
            v: COMPACT_VERSION,
            ns: encode_canonical_base64url(&ns),
        }
    }

    pub fn nonce(&self) -> Option<[u8; 16]> {
        let decoded = decode_canonical_base64url(&self.ns, Some(16))?;
        let nonce: [u8; 16] = decoded.try_into().ok()?;
        // An all-zero host nonce is refused as defence in depth.
        if nonce == [0u8; 16] {
            return None;
        }
        Some(nonce)
    }

    pub fn validate(&self) -> Result<(), CompactFrameError> {
        if self.v != COMPACT_VERSION || self.nonce().is_none() {
            return Err(CompactFrameError);
        }
        Ok(())
    }
}

impl CompactConfirm {
    pub fn new(tag: [u8; 32]) -> Self {
        Self {
            cx: CxConfirm::Only,
            v: COMPACT_VERSION,
            tag: encode_canonical_base64url(&tag),
        }
    }

    pub fn tag(&self) -> Option<[u8; 32]> {
        let decoded = decode_canonical_base64url(&self.tag, Some(32))?;
        decoded.try_into().ok()
    }

    pub fn validate(&self) -> Result<(), CompactFrameError> {
        if self.v != COMPACT_VERSION || self.tag().is_none() {
            return Err(CompactFrameError);
        }
        Ok(())
    }
}

impl fmt::Debug for CompactResult {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompactResult")
            .field("cx", &"r")
            .field("v", &self.v)
            .field("tag", &"<redacted>")
            .field(
                "payload_b64",
                &if self.payload_b64.is_some() {
                    "<redacted>"
                } else {
                    "<none>"
                },
            )
            .finish()
    }
}

impl CompactResult {
    pub fn new(tag: [u8; 32], payload: Option<&[u8]>) -> Self {
        Self {
            cx: CxResult::Only,
            v: COMPACT_VERSION,
            tag: encode_canonical_base64url(&tag),
            payload_b64: payload.map(encode_canonical_base64url),
        }
    }

    pub fn tag(&self) -> Option<[u8; 32]> {
        let decoded = decode_canonical_base64url(&self.tag, Some(32))?;
        decoded.try_into().ok()
    }

    /// The authenticated payload octets, decoded canonically. Never parsed
    /// before the host tag has been verified.
    pub fn payload(&self) -> Option<Option<Vec<u8>>> {
        match &self.payload_b64 {
            None => Some(None),
            Some(text) => decode_canonical_base64url(text, None).map(Some),
        }
    }

    pub fn validate(&self) -> Result<(), CompactFrameError> {
        if self.v != COMPACT_VERSION
            || self.tag().is_none()
            || self.payload_b64.is_none()
            || self.payload().is_none()
        {
            return Err(CompactFrameError);
        }
        Ok(())
    }
}

impl CompactEnrolled {
    /// Validate the fields the terminal relies on before offering to save.
    pub fn validate(&self) -> Result<(), CompactFrameError> {
        if self.secret.role != crate::share::PairingRole::Ai {
            return Err(CompactFrameError);
        }
        // A long AI credential is exactly 32 bytes encoded canonically with
        // the padded standard alphabet. This rejects a hostile host trying to
        // make the terminal save the 22-character compact key as a credential.
        let credential =
            crate::decode_bytes(&self.secret.credential).map_err(|_| CompactFrameError)?;
        if credential.len() != 32 || crate::encode_bytes(&credential) != self.secret.credential {
            return Err(CompactFrameError);
        }
        if self.host.ca_cert_der_b64.is_empty()
            || self.host.host_name.parse::<std::net::IpAddr>().is_err()
        {
            return Err(CompactFrameError);
        }
        let ca = crate::decode_bytes(&self.host.ca_cert_der_b64).map_err(|_| CompactFrameError)?;
        if ca.is_empty() {
            return Err(CompactFrameError);
        }
        // The CA must be usable as a trust anchor, not merely non-empty DER:
        // parse it before the terminal ever offers to save the entry.
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(ca))
            .map_err(|_| CompactFrameError)?;
        let pin = &self.host.host_cert_fingerprint_sha256;
        if pin.len() != 64
            || !pin
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(CompactFrameError);
        }
        Ok(())
    }
}

/// Decode the exact original bytes, preserving duplicate/unknown-field
/// rejection. Semantic validation (including the supported version) follows.
fn decode_compact(body: &[u8], tag: &str) -> Result<CompactFrame, CompactFrameError> {
    let frame = match tag {
        "h" => {
            if body.len() > MAX_COMPACT_HELLO_BYTES {
                return Err(CompactFrameError);
            }
            let hello: CompactHello =
                serde_json::from_slice(body).map_err(|_| CompactFrameError)?;
            CompactFrame::Hello(hello)
        }
        "c" => {
            if body.len() > MAX_COMPACT_CHALLENGE_BYTES {
                return Err(CompactFrameError);
            }
            let challenge: CompactChallenge =
                serde_json::from_slice(body).map_err(|_| CompactFrameError)?;
            CompactFrame::Challenge(challenge)
        }
        "p" => {
            if body.len() > MAX_COMPACT_CONFIRM_BYTES {
                return Err(CompactFrameError);
            }
            let confirm: CompactConfirm =
                serde_json::from_slice(body).map_err(|_| CompactFrameError)?;
            CompactFrame::Confirm(confirm)
        }
        "r" => {
            if body.len() > MAX_COMPACT_RESULT_BYTES {
                return Err(CompactFrameError);
            }
            let result: CompactResult =
                serde_json::from_slice(body).map_err(|_| CompactFrameError)?;
            CompactFrame::Result(result)
        }
        "e" => {
            if body.len() > MAX_COMPACT_ERROR_BYTES {
                return Err(CompactFrameError);
            }
            let error: CompactError =
                serde_json::from_slice(body).map_err(|_| CompactFrameError)?;
            CompactFrame::Error(error)
        }
        _ => return Err(CompactFrameError),
    };
    Ok(frame)
}

impl CompactFrame {
    fn validate(&self) -> Result<(), CompactFrameError> {
        match self {
            Self::Hello(frame) => frame.validate(),
            Self::Challenge(frame) => frame.validate(),
            Self::Confirm(frame) => frame.validate(),
            Self::Result(frame) => frame.validate(),
            Self::Error(frame) => frame.validate(),
        }
    }

    fn version_mut(&mut self) -> &mut u32 {
        match self {
            Self::Hello(frame) => &mut frame.v,
            Self::Challenge(frame) => &mut frame.v,
            Self::Confirm(frame) => &mut frame.v,
            Self::Result(frame) => &mut frame.v,
            Self::Error(frame) => &mut frame.v,
        }
    }
}

fn parse_compact(body: &[u8], tag: &str) -> Result<CompactFrame, CompactFrameError> {
    let frame = decode_compact(body, tag)?;
    frame.validate()?;
    Ok(frame)
}

/// Whether the *only* validation failure is an unsupported version. This is
/// diagnostic only; it never accepts a frame or retries authentication. The
/// exact original envelope passes the same bounded, duplicate-aware decoder
/// as authentication, including escaped field names.
pub fn compact_version_mismatch(body: &[u8]) -> bool {
    if body.len() > MAX_COMPACT_RESULT_BYTES {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let Some(tag) = value.get("cx").and_then(|tag| tag.as_str()) else {
        return false;
    };
    let Ok(mut frame) = decode_compact(body, tag) else {
        return false;
    };
    if *frame.version_mut() == COMPACT_VERSION {
        return false;
    }
    *frame.version_mut() = COMPACT_VERSION;
    frame.validate().is_ok()
}

/// The §6.2 dispatch: does this first frame select the compact path, and if so
/// what is it? A compact frame with any validation failure is fatal.
pub fn classify_remote_frame(body: &[u8]) -> Result<Option<CompactFrame>, CompactFrameError> {
    // Parse only to test for a top-level `cx` string; the value is never used
    // for data, authorization or re-serialisation.
    let value: serde_json::Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        // A Value-rejected body may still be a valid lenient legacy
        // RemoteAuth. Only a raw top-level-looking `"cx"` keeps the compact
        // path fatal; post-auth has_top_level_cx still fails closed.
        Err(_) => {
            // A Value-rejected body can still be a legacy RemoteAuth, but a
            // top-level `cx` (including an escaped spelling such as
            // `"\u0063x"`) must stay on the fatal compact path. Decode keys
            // structurally; never use a byte substring as the boundary.
            if raw_top_level_has_cx(body) {
                return Err(CompactFrameError);
            }
            return Ok(None);
        }
    };
    let Some(object) = value.as_object() else {
        return Ok(None);
    };
    let Some(cx) = object.get("cx") else {
        return Ok(None);
    };
    let Some(tag) = cx.as_str() else {
        // A non-string `cx` is a compact-path frame and is fatal.
        return Err(CompactFrameError);
    };
    if !matches!(tag, "h" | "c" | "p" | "r" | "e") {
        return Err(CompactFrameError);
    }
    // Strict-parse the SAME bytes, never a re-serialised value.
    parse_compact(body, tag).map(Some)
}

/// Decode top-level object keys without requiring the whole value to parse.
/// JSON allows `"\u0063x"`; a byte substring check would miss it.
fn raw_top_level_has_cx(body: &[u8]) -> bool {
    fn skip_ws(body: &[u8], mut index: usize) -> usize {
        while index < body.len() && body[index].is_ascii_whitespace() {
            index += 1;
        }
        index
    }
    fn skip_string(body: &[u8], mut index: usize) -> usize {
        debug_assert_eq!(body.get(index), Some(&b'"'));
        index += 1;
        while index < body.len() {
            match body[index] {
                b'\\' => index = (index + 2).min(body.len()),
                b'"' => return index + 1,
                _ => index += 1,
            }
        }
        index
    }
    fn skip_value(body: &[u8], mut index: usize) -> usize {
        let mut depth = 0usize;
        while index < body.len() {
            match body[index] {
                b'"' => index = skip_string(body, index),
                b'{' | b'[' => {
                    depth += 1;
                    index += 1;
                }
                b'}' | b']' if depth > 0 => {
                    depth -= 1;
                    index += 1;
                }
                b',' | b'}' if depth == 0 => return index,
                _ => index += 1,
            }
        }
        index
    }
    let mut index = skip_ws(body, 0);
    if body.get(index) != Some(&b'{') {
        return false;
    }
    index += 1;
    loop {
        index = skip_ws(body, index);
        if body.get(index) != Some(&b'"') {
            return false;
        }
        let start = index;
        index = skip_string(body, index);
        let key = serde_json::from_slice::<String>(&body[start..index]).ok();
        if key.as_deref() == Some("cx") {
            return true;
        }
        index = skip_ws(body, index);
        if body.get(index) != Some(&b':') {
            return false;
        }
        index = skip_ws(body, index + 1);
        index = skip_value(body, index);
        index = skip_ws(body, index);
        match body.get(index) {
            Some(b',') => index += 1,
            Some(b'}') => return false,
            _ => return false,
        }
    }
}

/// True when a frame carries a top-level `cx` key (used by the post-auth
/// decoder, where any such frame is fatal on both authenticated paths).
pub fn has_top_level_cx(body: &[u8]) -> bool {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(value) => value
            .as_object()
            .is_some_and(|object| object.contains_key("cx")),
        // The Value parser can reject a field value (for example 1e400) while
        // the permissive request parser can skip it. Decode top-level keys
        // structurally, including escaped `cx`, instead of failing every such
        // legacy request or routing an escaped compact frame to legacy auth.
        Err(_) => raw_top_level_has_cx(body),
    }
}

// ---- derivation ----------------------------------------------------------

struct Len32;

impl ring::hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf_expand(prk: &ring::hkdf::Prk, label: &[u8]) -> [u8; 32] {
    let info: [&[u8]; 1] = [label];
    let okm = prk
        .expand(&info, Len32)
        .expect("HKDF-SHA256 expand of 32 bytes always succeeds");
    let mut output = [0u8; 32];
    okm.fill(&mut output)
        .expect("32-byte output matches the key type");
    output
}

/// Derive the two directional HMAC keys for one role and purpose.
///
/// The capability (`role`, `purpose`) is in the extract salt; the expansion
/// info is only the direction, so a tag made for one capability never
/// verifies for the other.
pub fn compact_direction_keys(
    key: &CompactKey,
    role: CompactRole,
    purpose: CompactPurpose,
) -> ([u8; 32], [u8; 32]) {
    let mut salt = Vec::with_capacity(COMPACT_SALT_LABEL.len() + 2);
    salt.extend_from_slice(COMPACT_SALT_LABEL);
    salt.push(role.as_byte());
    salt.push(purpose.as_byte());
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, &salt);
    let prk = salt.extract(key.as_bytes());
    (
        hkdf_expand(&prk, b"client-to-host"),
        hkdf_expand(&prk, b"host-to-client"),
    )
}

/// Build the fixed-width 86-byte transcript.
pub fn compact_transcript(
    role: CompactRole,
    purpose: CompactPurpose,
    nc: &[u8; 16],
    ns: &[u8; 16],
    ekm: &[u8; 32],
) -> [u8; 86] {
    let mut transcript = [0u8; 86];
    let mut offset = 0;
    transcript[offset..offset + COMPACT_TRANSCRIPT_LABEL.len()]
        .copy_from_slice(COMPACT_TRANSCRIPT_LABEL);
    offset += COMPACT_TRANSCRIPT_LABEL.len();
    transcript[offset] = role.as_byte();
    offset += 1;
    transcript[offset] = purpose.as_byte();
    offset += 1;
    transcript[offset..offset + 16].copy_from_slice(nc);
    offset += 16;
    transcript[offset..offset + 16].copy_from_slice(ns);
    offset += 16;
    transcript[offset..offset + 32].copy_from_slice(ekm);
    transcript
}

fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let tag = ring::hmac::sign(&key, message);
    let mut output = [0u8; 32];
    output.copy_from_slice(tag.as_ref());
    output
}

/// Compute the client tag over the transcript.
pub fn compact_client_tag(
    key: &CompactKey,
    role: CompactRole,
    purpose: CompactPurpose,
    transcript: &[u8; 86],
) -> [u8; 32] {
    let (client_key, _) = compact_direction_keys(key, role, purpose);
    compact_client_tag_with_key(&client_key, transcript)
}

/// Compute the client tag from an already-derived direction key.
pub fn compact_client_tag_with_key(client_key: &[u8; 32], transcript: &[u8; 86]) -> [u8; 32] {
    hmac(client_key, transcript)
}

/// Compute the host tag: `HMAC(k_h2c, transcript || client_tag || SHA256(payload))`.
pub fn compact_host_tag(
    key: &CompactKey,
    role: CompactRole,
    purpose: CompactPurpose,
    transcript: &[u8; 86],
    client_tag: &[u8; 32],
    payload: &[u8],
) -> [u8; 32] {
    let (_, host_key) = compact_direction_keys(key, role, purpose);
    compact_host_tag_with_key(&host_key, transcript, client_tag, payload)
}

/// Compute the host tag from an already-derived direction key.
pub fn compact_host_tag_with_key(
    host_key: &[u8; 32],
    transcript: &[u8; 86],
    client_tag: &[u8; 32],
    payload: &[u8],
) -> [u8; 32] {
    let payload_hash = ring::digest::digest(&ring::digest::SHA256, payload);
    let mut message = Vec::with_capacity(86 + 32 + 32);
    message.extend_from_slice(transcript);
    message.extend_from_slice(client_tag);
    message.extend_from_slice(payload_hash.as_ref());
    hmac(host_key, &message)
}

/// Constant-time equality for 32-byte tags.
pub fn tags_equal(left: &[u8; 32], right: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    left.ct_eq(right).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn hex32(text: &str) -> [u8; 32] {
        hex(text).try_into().unwrap()
    }

    #[test]
    fn base58_vectors_are_exact() {
        let vectors = [
            ("000102030405060708090a0b0c0d0e0f", "112drXXUifSrRnXLGbXg8E"),
            ("00000000000000000000000000000000", "1111111111111111111111"),
            ("ffffffffffffffffffffffffffffffff", "YcVfxkQb6JRzqk5kF2tNLv"),
            ("80000000000000000000000000000000", "GokLUsho3eiVvNYNd1wgfy"),
        ];
        for (bytes, encoded) in vectors {
            let raw: [u8; 16] = hex(bytes).try_into().unwrap();
            let key = CompactKey::from_bytes(raw);
            assert_eq!(key.encode(), encoded);
            let parsed = CompactKey::decode(encoded).expect("decodes");
            assert_eq!(parsed.as_bytes(), &raw);
        }
    }

    #[test]
    fn base58_is_bijective_over_a_deterministic_boundary_and_bit_corpus() {
        use std::collections::BTreeSet;
        let mut corpus = BTreeSet::new();
        corpus.insert([0; 16]);
        corpus.insert([255; 16]);
        for bit in 0..128 {
            let value = 1u128 << bit;
            for n in [value - 1, value, value.saturating_add(1), !value] {
                corpus.insert(n.to_be_bytes());
            }
        }
        // Exercise every repeated byte and every byte value at every position.
        for byte in 0..=255 {
            corpus.insert([byte; 16]);
            for position in 0..16 {
                let mut raw = [0; 16];
                raw[position] = byte;
                corpus.insert(raw);
            }
        }
        let mut state = 0x93a5_4c17_f021_b68d_81e7_062b_dc49_a35fu128;
        for _ in 0..8192 {
            state ^= state << 23;
            state ^= state >> 17;
            state ^= state << 26;
            corpus.insert(state.to_be_bytes());
        }
        let mut encoded = BTreeSet::new();
        for raw in &corpus {
            let text = CompactKey::from_bytes(*raw).encode();
            assert!(text.len() == 22, "codec lost fixed width");
            assert!(
                text.bytes().all(|b| BASE58_ALPHABET.contains(&b)),
                "codec used a non-alphabet digit"
            );
            let decoded = CompactKey::decode(&text).expect("encoded corpus value refused");
            assert!(decoded.as_bytes() == raw, "codec round trip changed bytes");
            assert!(decoded.encode() == text, "codec is not canonical");
            assert!(encoded.insert(text), "distinct inputs collided");
        }
        assert!(
            encoded.len() == corpus.len() && corpus.len() > 12000,
            "corpus coverage or injectivity lost"
        );
        // Generate strings independently of the encoder too. Accepted members
        // must retain all 22 digits, rejected members must be out of range.
        let mut state = 0x19ab_27cdu64;
        for _ in 0..8192 {
            let mut text = String::new();
            for _ in 0..22 {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                text.push(BASE58_ALPHABET[(state >> 32) as usize % 58] as char);
            }
            match CompactKey::decode(&text) {
                Ok(key) => assert!(
                    key.encode() == text,
                    "decoder accepted a noncanonical alias"
                ),
                Err(error) => assert!(
                    error == CompactKeyError::OutOfRange,
                    "alphabet member failed for another reason"
                ),
            }
        }
    }

    #[test]
    fn base58_boundary_and_repairs_are_refused() {
        // 58^22 > 2^128: this value is exactly 2^128 and must be refused.
        assert_eq!(
            CompactKey::decode("YcVfxkQb6JRzqk5kF2tNLw"),
            Err(CompactKeyError::OutOfRange)
        );
        assert_eq!(
            CompactKey::decode("112drXXUifSrRnXLGbXg8"),
            Err(CompactKeyError::BadLength)
        );
        assert_eq!(
            CompactKey::decode("112dr-XXUifSrRnXLGbXg8"),
            Err(CompactKeyError::BadAlphabet)
        );
        // Grouped form is never repaired.
        assert!(CompactKey::decode("112dr-XXUifS-rRnXL-GbXg8E").is_err());
        // Whitespace is trimmed only around the whole value.
        assert!(CompactKey::decode(" 112drXXUifSrRnXLGbXg8E\n").is_ok());
        assert!(CompactKey::decode("112drXXU ifSrRnXLGbXg8E").is_err());
    }

    #[test]
    fn derivation_matches_the_independent_kat() {
        let key =
            CompactKey::from_bytes(hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap());
        let nc: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let ns: [u8; 16] = hex("101112131415161718191a1b1c1d1e1f").try_into().unwrap();
        let ekm: [u8; 32] = hex("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f")
            .try_into()
            .unwrap();
        let transcript =
            compact_transcript(CompactRole::Ai, CompactPurpose::Enroll, &nc, &ns, &ekm);
        let payload = b"ENROLLED-CREDENTIAL-AND-CA:";
        let client = compact_client_tag(&key, CompactRole::Ai, CompactPurpose::Enroll, &transcript);
        assert!(
            client == hex32("d24034d5009b48c5e7680c228f11f9dd90a75ab98267838d93b0d7457a8488e0"),
            "AI client KAT mismatch"
        );
        let host = compact_host_tag(
            &key,
            CompactRole::Ai,
            CompactPurpose::Enroll,
            &transcript,
            &client,
            payload,
        );
        assert!(
            host == hex32("754c5ffda63bf947bc234837eedf78de99832c87e42a28a8ecf15366be6a1d0d"),
            "AI host KAT mismatch"
        );

        let transcript =
            compact_transcript(CompactRole::Human, CompactPurpose::Session, &nc, &ns, &ekm);
        let client = compact_client_tag(
            &key,
            CompactRole::Human,
            CompactPurpose::Session,
            &transcript,
        );
        assert!(
            client == hex32("8ba8b642b9354ae29e24bc713a2c9cd8071d7ca067a64d85ad81c9cad75d3b48"),
            "Human client KAT mismatch"
        );
        let host = compact_host_tag(
            &key,
            CompactRole::Human,
            CompactPurpose::Session,
            &transcript,
            &client,
            b"",
        );
        assert!(
            host == hex32("52c3a04e58c1699e7da2ae8f7ee4b6825057722e34bb1be7ba74cdebbe225f42"),
            "Human host KAT mismatch"
        );
    }

    #[test]
    fn one_key_separates_capabilities_and_directions() {
        let key = CompactKey::from_bytes([0xABu8; 16]);
        let nc = [1u8; 16];
        let ns = [2u8; 16];
        let ekm = [3u8; 32];
        let session_t =
            compact_transcript(CompactRole::Human, CompactPurpose::Session, &nc, &ns, &ekm);
        let enroll_t = compact_transcript(CompactRole::Ai, CompactPurpose::Enroll, &nc, &ns, &ekm);
        let (session_c2h, session_h2c) =
            compact_direction_keys(&key, CompactRole::Human, CompactPurpose::Session);
        let (enroll_c2h, enroll_h2c) =
            compact_direction_keys(&key, CompactRole::Ai, CompactPurpose::Enroll);
        let directions = [session_c2h, session_h2c, enroll_c2h, enroll_h2c];
        let mut master = [0; 32];
        master[..16].copy_from_slice(key.as_bytes());
        for (i, derived) in directions.iter().enumerate() {
            for other in &directions[i + 1..] {
                assert!(derived != other, "capability/direction keys collided");
            }
            // Compare equal-width master material, not unequal-length slices.
            assert!(*derived != master, "master material reused");
        }
        let session_client = compact_client_tag(
            &key,
            CompactRole::Human,
            CompactPurpose::Session,
            &session_t,
        );
        let enroll_client =
            compact_client_tag(&key, CompactRole::Ai, CompactPurpose::Enroll, &enroll_t);
        assert!(session_client != enroll_client, "capability tags collided");
        // A recorded session tag cannot be relabelled as enrollment even with
        // the enrollment transcript.
        assert!(!tags_equal(&session_client, &enroll_client));
        let enroll_host = compact_host_tag(
            &key,
            CompactRole::Ai,
            CompactPurpose::Enroll,
            &enroll_t,
            &enroll_client,
            b"payload",
        );
        assert!(!tags_equal(&session_client, &enroll_host));
    }

    #[test]
    fn kat_binds_every_transcript_byte_and_host_only_field_in_both_capabilities() {
        let key = CompactKey::from_bytes(std::array::from_fn(|i| i as u8));
        let nc = std::array::from_fn(|i| i as u8);
        let ns = std::array::from_fn(|i| (i + 16) as u8);
        let ekm = std::array::from_fn(|i| (i + 32) as u8);
        let capabilities = [
            (CompactRole::Human, CompactPurpose::Session, b"".as_slice()),
            (
                CompactRole::Ai,
                CompactPurpose::Enroll,
                b"ENROLLED-CREDENTIAL-AND-CA:".as_slice(),
            ),
        ];
        for (role, purpose, payload) in capabilities {
            let transcript = compact_transcript(role, purpose, &nc, &ns, &ekm);
            let client = compact_client_tag(&key, role, purpose, &transcript);
            let host = compact_host_tag(&key, role, purpose, &transcript, &client, payload);
            for field in 0..5 {
                let mut changed_nc = nc;
                let mut changed_ns = ns;
                let mut changed_ekm = ekm;
                let mut changed_role = role;
                let mut changed_purpose = purpose;
                match field {
                    0 => changed_nc[0] ^= 1,
                    1 => changed_ns[0] ^= 1,
                    2 => changed_ekm[0] ^= 1,
                    3 => {
                        changed_role = if role == CompactRole::Human {
                            CompactRole::Ai
                        } else {
                            CompactRole::Human
                        }
                    }
                    _ => {
                        changed_purpose = if purpose == CompactPurpose::Session {
                            CompactPurpose::Enroll
                        } else {
                            CompactPurpose::Session
                        }
                    }
                }
                let changed = compact_transcript(
                    changed_role,
                    changed_purpose,
                    &changed_nc,
                    &changed_ns,
                    &changed_ekm,
                );
                assert!(
                    !tags_equal(&client, &compact_client_tag(&key, role, purpose, &changed)),
                    "transcript builder omitted an input field"
                );
                assert!(
                    !tags_equal(
                        &host,
                        &compact_host_tag(&key, role, purpose, &changed, &client, payload)
                    ),
                    "host transcript builder omitted an input field"
                );
            }
            let mut changed_master = *key.as_bytes();
            changed_master[0] ^= 1;
            let changed_key = CompactKey::from_bytes(changed_master);
            assert!(
                !tags_equal(
                    &client,
                    &compact_client_tag(&changed_key, role, purpose, &transcript)
                ),
                "client proof omitted master key"
            );
            assert!(
                !tags_equal(
                    &host,
                    &compact_host_tag(&changed_key, role, purpose, &transcript, &client, payload)
                ),
                "host proof omitted master key"
            );
            // Covers label, version, role, purpose, both nonces and exporter,
            // independently, including every byte within each bound field.
            for index in 0..transcript.len() {
                let mut changed = transcript;
                changed[index] ^= 1;
                assert!(
                    !tags_equal(&client, &compact_client_tag(&key, role, purpose, &changed)),
                    "client tag omitted transcript material"
                );
                assert!(
                    !tags_equal(
                        &host,
                        &compact_host_tag(&key, role, purpose, &changed, &client, payload)
                    ),
                    "host tag omitted transcript material"
                );
            }
            let mut changed_client = client;
            changed_client[0] ^= 1;
            assert!(
                !tags_equal(
                    &host,
                    &compact_host_tag(&key, role, purpose, &transcript, &changed_client, payload)
                ),
                "host tag omitted client proof"
            );
            let mut changed_payload = payload.to_vec();
            changed_payload.push(0);
            assert!(
                !tags_equal(
                    &host,
                    &compact_host_tag(&key, role, purpose, &transcript, &client, &changed_payload)
                ),
                "host tag omitted payload hash"
            );
            let (other_role, other_purpose) = if role == CompactRole::Human {
                (CompactRole::Ai, CompactPurpose::Enroll)
            } else {
                (CompactRole::Human, CompactPurpose::Session)
            };
            assert!(
                !tags_equal(
                    &client,
                    &compact_client_tag(&key, other_role, other_purpose, &transcript)
                ),
                "cross-capability client verifier accepted"
            );
            assert!(
                !tags_equal(
                    &host,
                    &compact_host_tag(
                        &key,
                        other_role,
                        other_purpose,
                        &transcript,
                        &client,
                        payload
                    )
                ),
                "cross-capability host verifier accepted"
            );
        }
    }

    #[test]
    fn dispatch_is_strict_and_never_falls_back() {
        let hello = CompactHello::new([7u8; 16], CompactRole::Human, CompactPurpose::Session, None);
        let body = serde_json::to_vec(&hello).unwrap();
        assert!(matches!(
            classify_remote_frame(&body).unwrap(),
            Some(CompactFrame::Hello(_))
        ));

        // A hybrid compact + legacy frame is routed to the compact path and
        // refused as an unknown field, never retried as RemoteAuth.
        let mut hybrid: serde_json::Value = serde_json::from_slice(&body).unwrap();
        hybrid
            .as_object_mut()
            .unwrap()
            .insert("credential".into(), serde_json::json!("x"));
        assert_eq!(
            classify_remote_frame(&serde_json::to_vec(&hybrid).unwrap()),
            Err(CompactFrameError)
        );

        // Legacy frames do not select the compact path.
        assert_eq!(
            classify_remote_frame(br#"{"credential":"x","protocol":1}"#).unwrap(),
            None
        );

        // Unknown `cx`, a non-string `cx`, a duplicate and a wrong version are
        // all fatal.
        for body in [
            br#"{"cx":"z","v":2}"#.as_slice(),
            br#"{"cx":1,"v":2}"#.as_slice(),
            br#"{"cx":"h","cx":"h","v":2,"role":"human","purpose":"session","nc":"AAAAAAAAAAAAAAAAAAAAAA"}"#.as_slice(),
        ] {
            assert_eq!(classify_remote_frame(body), Err(CompactFrameError));
        }
        let mut bad = hello.clone();
        bad.v = 1;
        assert_eq!(
            classify_remote_frame(&serde_json::to_vec(&bad).unwrap()),
            Err(CompactFrameError)
        );

        // Canonical base64url: padded and standard-alphabet spellings fail.
        let mut padded = hello;
        padded.nc = "BwcHBwcHBwcHBwcHBwcHBw".into(); // 16 bytes as base64url, no pad
        assert!(classify_remote_frame(&serde_json::to_vec(&padded).unwrap()).is_ok());
        padded.nc = "BwcHBwcHBwcHBwcHBwcHBw==".into();
        assert_eq!(
            classify_remote_frame(&serde_json::to_vec(&padded).unwrap()),
            Err(CompactFrameError)
        );
    }

    #[test]
    fn an_optional_name_must_be_a_string_when_present() {
        let hello = CompactHello::new([2; 16], CompactRole::Human, CompactPurpose::Session, None);
        let body = serde_json::to_string(&hello).expect("hello");
        assert!(classify_remote_frame(body.as_bytes()).is_ok());
        for value in ["null", "false", "0", "[]", "{}"] {
            let malformed = body.replacen('{', &format!("{{\"name\":{value},"), 1);
            assert!(
                classify_remote_frame(malformed.as_bytes()).is_err(),
                "present name must be a string"
            );
        }
    }

    #[test]
    fn required_result_payload_is_enforced_before_proof_or_payload_processing() {
        let tag = encode_canonical_base64url(&[7; 32]);
        for suffix in [
            "",
            ",\"payload_b64\":null",
            ",\"payload_b64\":false",
            ",\"payload_b64\":0",
        ] {
            let body = format!("{{\"cx\":\"r\",\"v\":2,\"tag\":\"{tag}\"{suffix}}}");
            assert!(
                classify_remote_frame(body.as_bytes()).is_err(),
                "a required result payload was accepted"
            );
            assert!(
                !compact_version_mismatch(body.as_bytes()),
                "malformed payload earned a diagnostic"
            );
        }
        let valid = serde_json::to_vec(&CompactResult::new([7; 32], Some(b""))).expect("result");
        assert!(
            classify_remote_frame(&valid).is_ok_and(|frame| frame.is_some()),
            "present empty payload must parse"
        );
        assert!(
            CompactResult::new([7; 32], None).validate().is_err(),
            "in-memory null payload must also fail validation"
        );
    }

    #[test]
    fn version_diagnostics_validate_the_original_duplicate_aware_envelope() {
        let hello = CompactHello::new([3; 16], CompactRole::Human, CompactPurpose::Session, None);
        let original = serde_json::to_string(&hello).expect("hello");
        let wrong_version = original.replace("\"v\":2", "\"v\":1");
        assert!(compact_version_mismatch(wrong_version.as_bytes()));
        let escaped = wrong_version
            .replace("\"v\"", "\"\\u0076\"")
            .replace("\"cx\"", "\"\\u0063x\"");
        assert!(
            compact_version_mismatch(escaped.as_bytes()),
            "escaped valid keys are structural fields"
        );
        for malformed in [
            wrong_version.replacen('{', "{\"v\":1,", 1),
            wrong_version.replacen('{', "{\"\\u0076\":1,", 1),
            wrong_version.replacen('{', "{\"cx\":\"h\",", 1),
            wrong_version.replacen('{', "{\"\\u0063x\":\"h\",", 1),
            wrong_version.replacen('{', "{\"extra\":0,", 1),
            wrong_version.replace("\"v\":1", "\"v\":null"),
            wrong_version.replace("\"v\":1", "\"v\":\"1\""),
            wrong_version.replace(&hello.nc, "AA"),
            wrong_version.replace("\"human\"", "\"invalid\""),
        ] {
            assert!(
                !compact_version_mismatch(malformed.as_bytes()),
                "malformed original envelope earned a version diagnostic"
            );
            assert!(
                classify_remote_frame(malformed.as_bytes()).is_err(),
                "malformed compact envelope escaped classification"
            );
        }
        assert!(!compact_version_mismatch(original.as_bytes()));
    }

    #[test]
    fn error_frame_validate_is_bounded() {
        assert!(CompactError::paused(60).validate().is_ok());
        assert!(CompactError::refused().validate().is_ok());
        assert!(CompactError::unsupported().validate().is_ok());
        let mut bad = CompactError::paused(60);
        bad.retry_after_seconds = None;
        assert!(bad.validate().is_err());
        let mut bad = CompactError::paused(60);
        bad.retry_after_seconds = Some(3601);
        assert!(bad.validate().is_err());
        let mut bad = CompactError::refused();
        bad.retry_after_seconds = Some(1);
        assert!(bad.validate().is_err());
    }

    #[test]
    fn cooldown_counts_five_then_pauses_once() {
        let now = Instant::now();
        let mut auth = CompactAuth::new();
        for _ in 0..4 {
            assert!(!auth.record_failure(now));
        }
        assert_eq!(auth.pause_remaining(now), None);
        assert!(auth.record_failure(now));
        assert_eq!(auth.pause_remaining(now), Some(60));
        // A paused attempt neither counts nor extends.
        assert!(!auth.record_failure(now + Duration::from_secs(1)));
        assert_eq!(auth.pause_remaining(now + Duration::from_secs(59)), Some(1));
        // Lazy expiry clears the pause.
        assert_eq!(auth.pause_remaining(now + Duration::from_secs(60)), None);
        assert_eq!(auth.failures(), 0);
        auth.record_success();
        assert!(!auth.record_failure(now));
        assert_eq!(auth.failures(), 1);
    }

    #[test]
    fn a_compact_hybrid_after_authentication_is_fatal_on_both_paths() {
        // The permissive request parser would accept this as a Ping; the
        // explicit post-auth top-level `cx` check refuses it.
        let hybrid = br#"{"id":7,"method":"ping","cx":"e","v":2,"code":"refused"}"#;
        assert_eq!(
            crate::RemoteRequestMessage::decode(hybrid)
                .unwrap_err()
                .to_string(),
            "compact frame after authentication"
        );
        // A bare RemoteAuth has no id, so it fails the request parse too.
        assert!(
            crate::RemoteRequestMessage::decode(br#"{"credential":"x","protocol":1}"#).is_err()
        );
        // A legacy-auth/request hybrid with no cx keeps today's permissive
        // request parsing: it is the request it names.
        let legacy_hybrid = br#"{"id":9,"method":"ping","credential":"x","protocol":1}"#;
        assert!(crate::RemoteRequestMessage::decode(legacy_hybrid).is_ok());
        // The Value parser rejects 1e400 while the permissive request parser
        // can skip it. Post-auth must still fail closed on the top-level cx.
        let parse_failure = br#"{"id":7,"method":"ping","cx":"e","v":2,"ignored":1e400}"#;
        assert!(crate::RemoteRequestMessage::decode(parse_failure).is_err());
        // An escaped cx is still fatal even when an unrelated value makes the
        // Value parser fail.
        let escaped_parse_failure = br#"{"\u0063x":"e","id":7,"method":"ping","ignored":1e400}"#;
        assert!(crate::RemoteRequestMessage::decode(escaped_parse_failure).is_err());
    }

    #[test]
    fn an_escaped_cx_is_fatal_even_when_the_value_does_not_parse() {
        let body = br#"{"\u0063x":"h","v":2,"credential":"x","protocol":1,"ignored":1e400}"#;
        assert_eq!(classify_remote_frame(body), Err(CompactFrameError));
        let legacy = br#"{"credential":"x","protocol":1,"ignored":1e400}"#;
        assert_eq!(classify_remote_frame(legacy), Ok(None));
    }

    #[test]
    fn twenty_concurrent_failures_count_exactly_five_and_pause_once() {
        use std::sync::{Arc, Mutex};
        let auth = Arc::new(Mutex::new(CompactAuth::new()));
        let now = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..20 {
            let auth = Arc::clone(&auth);
            handles.push(std::thread::spawn(move || {
                auth.lock().expect("auth").record_failure(now)
            }));
        }
        let pauses = handles
            .into_iter()
            .map(|handle| handle.join().expect("join"))
            .filter(|paused| *paused)
            .count();
        assert_eq!(pauses, 1, "the fifth failure starts the pause once");
        let mut auth = auth.lock().expect("auth");
        assert_eq!(auth.failures(), 0);
        assert_eq!(auth.pause_remaining(now), Some(60));
    }

    #[test]
    fn direction_separation_and_reflection() {
        let key = CompactKey::from_bytes([3u8; 16]);
        let nc = [4u8; 16];
        let ns = [5u8; 16];
        let ekm = [6u8; 32];
        let transcript =
            compact_transcript(CompactRole::Human, CompactPurpose::Session, &nc, &ns, &ekm);
        let (client_key, host_key) =
            compact_direction_keys(&key, CompactRole::Human, CompactPurpose::Session);
        assert_ne!(client_key, host_key);
        let client = compact_client_tag(
            &key,
            CompactRole::Human,
            CompactPurpose::Session,
            &transcript,
        );
        let host = compact_host_tag(
            &key,
            CompactRole::Human,
            CompactPurpose::Session,
            &transcript,
            &client,
            b"payload",
        );
        assert_ne!(client, host, "a client tag is never a host tag");
        // A different exporter (a different TLS connection) changes the tag.
        let other_ekm = [9u8; 32];
        let other = compact_transcript(
            CompactRole::Human,
            CompactPurpose::Session,
            &nc,
            &ns,
            &other_ekm,
        );
        assert_ne!(
            client,
            compact_client_tag(&key, CompactRole::Human, CompactPurpose::Session, &other)
        );
    }

    #[test]
    fn a_value_parse_failure_never_falls_back_to_legacy() {
        // serde_json::Value rejects 1e400, while the permissive legacy parser
        // can skip it as an unknown field. The dispatcher must fail closed.
        let hybrid = br#"{"cx":"h","v":2,"credential":"x","protocol":1,"ignored":1e400}"#;
        assert!(serde_json::from_slice::<serde_json::Value>(hybrid).is_err());
        assert_eq!(classify_remote_frame(hybrid), Err(CompactFrameError));
        assert!(serde_json::from_slice::<crate::RemoteAuth>(hybrid).is_ok());
        // A legacy frame with no cx and a Value-rejected number keeps today's
        // lenient RemoteAuth path; only a raw cx marker is fatal.
        let legacy = br#"{"credential":"x","protocol":1,"ignored":1e400}"#;
        assert_eq!(classify_remote_frame(legacy), Ok(None));
        assert!(serde_json::from_slice::<crate::RemoteAuth>(legacy).is_ok());
    }

    #[test]
    fn an_explicit_null_retry_field_is_not_a_valid_error_frame() {
        let body = br#"{"cx":"e","v":2,"code":"refused","retry_after_seconds":null}"#;
        assert_eq!(classify_remote_frame(body), Err(CompactFrameError));
        let paused = br#"{"cx":"e","v":2,"code":"paused","retry_after_seconds":null}"#;
        assert_eq!(classify_remote_frame(paused), Err(CompactFrameError));
        let ok = br#"{"cx":"e","v":2,"code":"paused","retry_after_seconds":60}"#;
        assert!(classify_remote_frame(ok).is_ok());
    }

    #[test]
    fn key_debug_and_errors_never_hold_the_value() {
        let key = CompactKey::from_bytes([9u8; 16]);
        let debug = format!("{key:?}");
        assert!(!debug.contains(&key.encode()));
        let error = CompactKey::decode("bad").unwrap_err().to_string();
        assert!(!error.contains(&key.encode()));
    }
}

#[cfg(test)]
mod extra_boundary_tests {
    use super::*;

    #[test]
    fn base58_boundaries_grouping_and_secret_free_errors_are_refused() {
        for (index, (text, expected)) in [
            ("YcVfxkQb6JRzqk5kF2tNLw", CompactKeyError::OutOfRange),
            ("1111 1111 1111 1111 1111", CompactKeyError::BadLength),
        ]
        .into_iter()
        .enumerate()
        {
            let error = CompactKey::decode(text).expect_err(&format!("invalid key {index}"));
            assert_eq!(error, expected);
            assert!(!format!("{error}").contains(text));
        }
        let key = CompactKey::from_bytes([0u8; 16]);
        assert_eq!(key.encode(), "1111111111111111111111");
        let trimmed = format!("  {}  ", key.encode());
        assert_eq!(CompactKey::decode(&trimmed).expect("trimmed"), key);
    }

    #[test]
    fn hello_names_are_bounded_and_sanitised_without_affecting_authorization() {
        assert!(valid_name(&None));
        assert!(valid_name(&Some("remote".into())));
        assert!(valid_name(&Some("a".repeat(64))));
        assert!(!valid_name(&Some("a".repeat(65))));
        // Bounded control bytes are display-only: sanitised, never refused.
        assert!(valid_name(&Some("bad\nname".into())));
        assert!(valid_name(&Some("bad\u{7f}".into())));
        assert_eq!(sanitized_display_name("bad\nname"), "bad\u{fffd}name");
        assert_eq!(sanitized_display_name("bad\u{7f}"), "bad\u{fffd}");
        assert_eq!(
            sanitized_display_name("ok\u{1b}[31mname"),
            "ok\u{fffd}[31mname"
        );
        assert_eq!(sanitized_display_name(&"x".repeat(80)), "x".repeat(64));
    }

    #[test]
    fn every_compact_struct_rejects_unknown_duplicate_and_wrong_shapes() {
        let bad = [
            br#"{"cx":"h","v":2,"role":"human","purpose":"session","nc":"AAAAAAAAAAAAAAAAAAAAAA","extra":1}"#.as_slice(),
            br#"{"cx":"h","cx":"h","v":2,"role":"human","purpose":"session","nc":"AAAAAAAAAAAAAAAAAAAAAA"}"#.as_slice(),
            br#"{"cx":"h","v":1,"role":"human","purpose":"session","nc":"AAAAAAAAAAAAAAAAAAAAAA"}"#.as_slice(),
            br#"{"cx":"h","v":3,"role":"human","purpose":"session","nc":"AAAAAAAAAAAAAAAAAAAAAA"}"#.as_slice(),
            br#"{"cx":"h","v":2,"role":"robot","purpose":"session","nc":"AAAAAAAAAAAAAAAAAAAAAA"}"#.as_slice(),
            br#"{"cx":"h","v":2,"role":"human","purpose":"Controller","nc":"AAAAAAAAAAAAAAAAAAAAAA"}"#.as_slice(),
            br#"{"cx":"h","v":2,"role":"human","purpose":"session","nc":"short"}"#.as_slice(),
            br#"{"cx":"h","v":2,"role":"human","purpose":"session","nc":"AAAAAAAAAAAAAAAAAAAAAA","name":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#.as_slice(),
            br#"{"cx":"e","v":2,"code":"refused","retry_after_seconds":null}"#.as_slice(),
            br#"{"cx":"r","v":2,"tag":"AA","payload_b64":null}"#.as_slice(),
            br#"{"cx":"p","v":2,"tag":"AA"}"#.as_slice(),
        ];
        for body in bad {
            assert!(
                classify_remote_frame(body).is_err(),
                "accepted invalid compact frame: {}",
                String::from_utf8_lossy(body)
            );
        }
    }
}
