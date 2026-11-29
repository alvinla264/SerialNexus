//! Bounded wire access to the actual listener, for cases the normal client
//! correctly refuses to construct. No frame bodies or TLS material in errors.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::Serialize;
use serial_nexus_protocol::share::{read_frame, MAX_REMOTE_FRAME_BYTES};
use serial_nexus_protocol::{
    classify_remote_frame, compact_client_tag, compact_host_tag, compact_transcript, encode_frame,
    tags_equal, CompactConfirm, CompactErrorCode, CompactFrame, CompactHello, CompactKey,
    CompactPurpose, CompactRole, RemoteAuthResult,
};

pub const IO_LIMIT: Duration = Duration::from_secs(2);
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-Channel-Binding";

pub type Peer = StreamOwned<ClientConnection, TcpStream>;

pub struct Listener {
    pub bind: SocketAddr,
    config: Arc<ClientConfig>,
}

impl Listener {
    pub fn pinned_ca(bind: SocketAddr, ca: &str) -> Result<Self, String> {
        let cert = base64::engine::general_purpose::STANDARD
            .decode(ca)
            .map_err(|_| "invalid CA encoding")?;
        let mut roots = RootCertStore::empty();
        roots
            .add(cert.into())
            .map_err(|_| "invalid CA for wire probe")?;
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| "cannot configure wire probe TLS 1.3")?
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            bind,
            config: Arc::new(config),
        })
    }

    /// The compact entry point's own trust profile, the one the production
    /// remote adapter uses for a compact connection with no saved peer: TLS
    /// 1.3 only, the restricted accept-any-certificate verifier, resumption
    /// disabled. The host's proof over the compact transcript is what
    /// authenticates the host, exactly as in `RemoteClient::connect_compact`.
    /// Used only for the replay fixtures, whose CA is never enrolled.
    pub fn accept_any(bind: SocketAddr) -> Result<Self, String> {
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| "cannot configure wire probe TLS 1.3")?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(TrustTheHostProof))
                .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            bind,
            config: Arc::new(config),
        })
    }

    pub fn connect(&self) -> Result<Peer, String> {
        let mut tcp = TcpStream::connect_timeout(&self.bind, IO_LIMIT)
            .map_err(|_| "cannot dial listener for wire probe")?;
        set_timeout(&tcp)?;
        let server_name = rustls::pki_types::ServerName::IpAddress(self.bind.ip().into());
        let mut conn = ClientConnection::new(Arc::clone(&self.config), server_name)
            .map_err(|_| "cannot create wire probe TLS session")?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)
                .map_err(|_| "wire probe TLS handshake failed")?;
        }
        Ok(StreamOwned::new(conn, tcp))
    }
}

/// The replay fixtures present a self-generated certificate the client has
/// never enrolled, so the compact entry point's restricted verifier is used:
/// TLS 1.3 only, and `check_session_result` below must still verify the
/// host's proof before anything counts as accepted. Mirrors the production
/// `AcceptAnyCert` in `serial-nexus-client`, behaviour for behaviour: a
/// wrong-purpose or downgraded use is impossible here because the same
/// listener only ever speaks the compact proof flow.
#[derive(Debug)]
struct TrustTheHostProof;

impl rustls::client::danger::ServerCertVerifier for TrustTheHostProof {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn set_timeout(tcp: &TcpStream) -> Result<(), String> {
    tcp.set_read_timeout(Some(IO_LIMIT))
        .and_then(|()| tcp.set_write_timeout(Some(IO_LIMIT)))
        .map_err(|_| "cannot bound wire probe I/O".into())
}

pub fn frame(body: &[u8], stream: &mut impl Write) -> Result<(), String> {
    let len = u32::try_from(body.len()).map_err(|_| "wire probe body too long")?;
    write(stream, &len.to_be_bytes())?;
    write(stream, body)
}

pub fn write(stream: &mut impl Write, bytes: &[u8]) -> Result<(), String> {
    stream
        .write_all(bytes)
        .and_then(|()| stream.flush())
        .map_err(|_| "wire probe send failed".into())
}

pub fn send(stream: &mut impl Write, msg: &impl Serialize) -> Result<(), String> {
    write(
        stream,
        &encode_frame(msg).map_err(|_| "wire probe encoding failed")?,
    )
}

pub fn recv(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    read_frame(stream, MAX_REMOTE_FRAME_BYTES)
        .map_err(|_| "wire probe did not receive a complete bounded frame")?
        .ok_or_else(|| "wire probe got EOF instead of a frame".into())
}

pub fn compact(stream: &mut impl Read) -> Result<CompactFrame, String> {
    classify_remote_frame(&recv(stream)?)
        .map_err(|_| "wire probe received malformed compact response")?
        .ok_or_else(|| "wire probe expected compact response".into())
}

pub fn expect_error(stream: &mut impl Read, code: CompactErrorCode) -> Result<(), String> {
    if matches!(compact(stream)?, CompactFrame::Error(error) if error.code == code) {
        closed(stream)
    } else {
        Err("wire probe did not receive the expected compact error".into())
    }
}

/// The core may shut down its TCP socket without TLS close_notify. Rustls
/// reports that as UnexpectedEof. A read deadline is never evidence of close.
pub fn closed(stream: &mut impl Read) -> Result<(), String> {
    match stream.read(&mut [0u8]) {
        Ok(0) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
            ) =>
        {
            Ok(())
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Err("wire probe timed out instead of observing EOF".into())
        }
        Err(_) => Err("wire probe failed for a reason other than EOF".into()),
        Ok(_) => Err("wire probe unexpectedly received bytes instead of EOF".into()),
    }
}

pub fn exporter(peer: &Peer) -> Result<[u8; 32], String> {
    peer.conn
        .export_keying_material([0; 32], EXPORTER_LABEL, Some(b""))
        .map_err(|_| "cannot obtain wire probe TLS exporter".into())
}

pub fn challenge(peer: &mut Peer, hello: &CompactHello) -> Result<[u8; 16], String> {
    send(peer, hello)?;
    match compact(peer)? {
        CompactFrame::Challenge(challenge) => {
            challenge.nonce().ok_or_else(|| "invalid host nonce".into())
        }
        _ => Err("wire probe expected the real host challenge".into()),
    }
}

pub fn prove_human(
    peer: &mut Peer,
    key: &CompactKey,
    nc: &[u8; 16],
    ns: &[u8; 16],
    ekm: &[u8; 32],
) -> Result<CompactConfirm, String> {
    let role = CompactRole::Human;
    let purpose = CompactPurpose::Session;
    let transcript = compact_transcript(role, purpose, nc, ns, ekm);
    let tag = compact_client_tag(key, role, purpose, &transcript);
    let confirm = CompactConfirm::new(tag);
    send(peer, &confirm)?;
    verify_human(peer, key, &transcript, &tag)?;
    Ok(confirm)
}

fn verify_human(
    peer: &mut Peer,
    key: &CompactKey,
    transcript: &[u8; 86],
    tag: &[u8; 32],
) -> Result<(), String> {
    let CompactFrame::Result(result) = compact(peer)? else {
        return Err("wire probe did not authenticate a Human session".into());
    };
    check_session_result(result, key, transcript, tag)
}

/// Verify the host's proof over `transcript`, and the session payload's role
/// and version, before anything counts as an accepted session.
fn check_session_result(
    result: serial_nexus_protocol::CompactResult,
    key: &CompactKey,
    transcript: &[u8; 86],
    tag: &[u8; 32],
) -> Result<(), String> {
    let payload = result
        .payload()
        .flatten()
        .ok_or("wire probe result had no payload")?;
    let host_tag = compact_host_tag(
        key,
        CompactRole::Human,
        CompactPurpose::Session,
        transcript,
        tag,
        &payload,
    );
    if !result
        .tag()
        .is_some_and(|actual| tags_equal(&actual, &host_tag))
    {
        return Err("wire probe did not verify the host proof".into());
    }
    let result: RemoteAuthResult =
        serde_json::from_slice(&payload).map_err(|_| "wire probe got invalid session payload")?;
    if result.role != serial_nexus_protocol::PairingRole::Human
        || result.protocol != serial_nexus_protocol::share::SHARE_PROTOCOL_VERSION
    {
        return Err("wire probe got wrong session role or version".into());
    }
    Ok(())
}

/// The replay fixture pins its host nonce to this value (design §12.1 row 6a);
/// asserting it proves the listener really is the fixture, so the later
/// refusals are attributable to the exporter and to nothing else.
pub const PINNED_HOST_NONCE: [u8; 16] = [0x53; 16];
const REPLAY_CLIENT_NONCE: [u8; 16] = [0x43; 16];

/// Probe §12.1 row 6a against a replay fixture. Connection&nbsp;1 completes the
/// full compact proof and its confirm frame is recorded byte for byte;
/// connection&nbsp;2 is a fresh TLS session that replays the identical hello and
/// the identical confirm, so `nc` and `ns` are fixed and only the exported
/// keying material differs.
///
/// With `omit_exporter` false (the fixture still binds the exporter), the
/// replay must be refused; with `omit_exporter` true (the fixture's
/// no-exporter control), the identical replay must be **accepted**: together
/// the two arms prove it is the exporter alone that refuses the replay.
/// A read deadline is never accepted as evidence in either direction.
pub fn probe_replay(
    listener: &Listener,
    key: &CompactKey,
    omit_exporter: bool,
    expect_replay_accepted: bool,
) -> Result<(), String> {
    let role = CompactRole::Human;
    let purpose = CompactPurpose::Session;
    let hello = CompactHello::new(REPLAY_CLIENT_NONCE, role, purpose, None);

    let mut first = listener.connect()?;
    let ns = challenge(&mut first, &hello)?;
    if ns != PINNED_HOST_NONCE {
        return Err("the replay fixture did not answer with the pinned host nonce".into());
    }
    let bound_exporter = exporter(&first)?;
    let ekm = if omit_exporter {
        [0u8; 32]
    } else {
        bound_exporter
    };
    let transcript = compact_transcript(role, purpose, &REPLAY_CLIENT_NONCE, &ns, &ekm);
    let tag = compact_client_tag(key, role, purpose, &transcript);
    let confirm = CompactConfirm::new(tag);
    let recorded = encode_frame(&confirm).map_err(|_| "replay probe cannot encode the confirm")?;
    send(&mut first, &confirm)?;
    verify_human(&mut first, key, &transcript, &tag)?;
    drop(first);

    let mut second = listener.connect()?;
    let ns = challenge(&mut second, &hello)?;
    if ns != PINNED_HOST_NONCE {
        return Err("the replay fixture pinned nonce changed mid-probe".into());
    }
    let second_exporter = exporter(&second)?;
    if second_exporter == bound_exporter {
        return Err("the second TLS connection reused the first exporter".into());
    }
    write(&mut second, &recorded)?;
    if expect_replay_accepted {
        let CompactFrame::Result(result) = compact(&mut second)? else {
            return Err("the no-exporter control did not accept the replayed confirm".into());
        };
        check_session_result(result, key, &transcript, &tag)
    } else {
        refuse_replayed_confirm(&mut second)
    }
}

/// The refused replay must end in the host closing without having granted a
/// session: a silent close, or a compact error frame followed by a close. A
/// Result frame (or anything else readable) is a granted session; a read
/// deadline is a wedge, never evidence of refusal.
fn refuse_replayed_confirm(peer: &mut impl Read) -> Result<(), String> {
    match read_frame(peer, MAX_REMOTE_FRAME_BYTES) {
        Ok(Some(bytes)) => match classify_remote_frame(&bytes) {
            Ok(Some(CompactFrame::Error(_))) => closed(peer),
            _ => Err("the replayed confirm was not cleanly refused".into()),
        },
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Err("the replayed confirm drew neither a frame nor a close".into())
        }
        Err(_) => Err("the replayed confirm drew a malformed frame".into()),
        Ok(None) => Ok(()),
    }
}

/// Send a confirm bound to *this* connection's exporter and prove the host
/// refuses it because its own exporter differs: the relayed proof must never
/// authenticate, but a timeout is not evidence of refusal.
pub fn probe_relay_refusal(
    peer: &mut Peer,
    key: &CompactKey,
    ns: &[u8; 16],
) -> Result<bool, String> {
    let nc = [0x11; 16];
    let role = CompactRole::Human;
    let purpose = CompactPurpose::Session;
    let ekm = exporter(peer)?;
    let transcript = compact_transcript(role, purpose, &nc, ns, &ekm);
    let tag = compact_client_tag(key, role, purpose, &transcript);
    send(peer, &CompactConfirm::new(tag))?;
    let reply = recv(peer).map_err(|_| "the relayed confirm produced no bounded answer")?;
    match classify_remote_frame(&reply) {
        // A well-formed refusal (an error frame) still proves no session was
        // granted; only a Result frame would mean the relay succeeded.
        Ok(Some(CompactFrame::Error(error)))
            if error.code == serial_nexus_protocol::CompactErrorCode::Refused =>
        {
            closed(peer).map(|()| true)
        }
        Ok(Some(CompactFrame::Result(_))) => Ok(false),
        _ => Err("the relayed confirm received a malformed reply".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_reply_is_eof_but_one_reply_byte_fails() {
        assert!(closed(&mut &b""[..]).is_ok(), "EOF must pass");
        assert!(closed(&mut &b"x"[..]).is_err(), "data is not EOF");
    }

    #[test]
    fn read_timeout_cannot_count_as_listener_eof() {
        struct TimedOut;
        impl Read for TimedOut {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::TimedOut.into())
            }
        }
        assert!(closed(&mut TimedOut).is_err(), "a timeout is not EOF");
    }

    #[test]
    fn a_replayed_confirm_is_refused_only_by_a_close_or_an_error_frame() {
        // A silent close after the replayed confirm proves no session.
        assert!(refuse_replayed_confirm(&mut &b""[..]).is_ok());
        // A compact error frame followed by a close proves no session
        // (the exact error object is the host's choice, the code is not).
        let error = encode_frame(&serial_nexus_protocol::CompactError::refused()).expect("encode");
        let mut refused = error.as_slice();
        assert!(refuse_replayed_confirm(&mut refused).is_ok());
        // A Result frame is the opposite of a refusal.
        let result = encode_frame(&serial_nexus_protocol::CompactResult::new(
            [1u8; 32],
            Some(b"{}"),
        ))
        .expect("encode");
        assert!(refuse_replayed_confirm(&mut result.as_slice()).is_err());
        // A read deadline is a wedge, never refusal evidence.
        struct TimedOut;
        impl Read for TimedOut {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::TimedOut.into())
            }
        }
        assert!(refuse_replayed_confirm(&mut TimedOut).is_err());
    }

    #[test]
    fn the_replay_nonce_pair_matches_the_frozen_fixture_contract() {
        // The fixture (core helper) pins ns and the probe pins nc; the values
        // are fixed test material, not secrets.
        assert_eq!(PINNED_HOST_NONCE, [0x53u8; 16]);
        assert_ne!(PINNED_HOST_NONCE, [0u8; 16]);
    }
}
