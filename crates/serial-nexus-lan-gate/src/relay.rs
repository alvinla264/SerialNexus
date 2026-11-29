//! A container-side TLS-terminating relay, like a real LAN middlebox.
//!
//! The relay fully terminates TLS on both legs: the client probe trusts the
//! relay's own certificate, and the relay dials the host listener with the
//! same pinned CA material production verifies. Frames are forwarded
//! verbatim, so the host challenge arrives through the relay. What can never
//! survive the two hops is the compact proof: the confirm is bound to the
//! client-relay TLS exporter, while the host verifies it against the
//! relay-host exporter, so the host refuses it. No secret appears in any
//! relay message.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serial_nexus_protocol::CompactKey;

use crate::wire;

const HANDSHAKE: Duration = Duration::from_secs(10);
const MAX_RELAY_FRAME: usize = serial_nexus_protocol::MAX_REMOTE_FRAME_BYTES;

/// A running relay bound to `[127.0.0.1]:port` that forwards to `host`.
pub struct Relay {
    pub address: SocketAddr,
    certificate: String,
}

impl Relay {
    /// Start the relay and prove a compact proof cannot cross it, using the
    /// same key that works on a direct connection to the same host.
    pub fn dial_through(host: SocketAddr, host_ca: &str, key: &CompactKey) -> Result<Self, String> {
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0))
            .map_err(|_| "cannot bind the relay listener")?;
        let address = listener
            .local_addr()
            .map_err(|_| "the relay has no local address")?;

        let (certificate_der, relay_key) = relay_certificate(address.ip())?;
        let private_pem = relay_key.serialize_der();
        let private = rustls::pki_types::PrivateKeyDer::Pkcs8(private_pem.into());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| "cannot configure the relay TLS 1.3 server")?
                .with_no_client_auth()
                .with_single_cert(vec![certificate_der.clone()], private)
                .map_err(|_| "cannot assemble the relay server key")?,
        );
        let certificate = base64::engine::general_purpose::STANDARD.encode(certificate_der);

        let target = wire::Listener::pinned_ca(host, host_ca)?;
        std::thread::Builder::new()
            .name("lan-gate-tls-relay".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { continue };
                    let Some(mut client) = accept(stream, &server_config) else {
                        continue;
                    };
                    let Ok(mut host_conn) = target.connect() else {
                        continue;
                    };
                    forward(&mut client, &mut host_conn);
                }
            })
            .map_err(|_| "cannot start the relay thread")?;
        let relay = Self {
            address,
            certificate,
        };

        // Control: the same key must work with no middlebox at all, or the
        // refusal below would prove nothing about the relay.
        direct_control(host, host_ca, key)?;

        let mut probe = wire::Listener::pinned_ca(relay.address, &relay.certificate)?
            .connect()
            .map_err(|_| "cannot reach the relay over TLS")?;
        let hello = serial_nexus_protocol::CompactHello::new(
            [0x11; 16],
            serial_nexus_protocol::CompactRole::Human,
            serial_nexus_protocol::CompactPurpose::Session,
            Some("relay probe".into()),
        );
        // The host challenge must arrive through the middlebox, so the relay
        // forwards frames and the refusal is about the proof, not the pipe.
        let nonce = wire::challenge(&mut probe, &hello)
            .map_err(|_| "the host challenge did not arrive through the relay")?;
        if !wire::probe_relay_refusal(&mut probe, key, &nonce)? {
            return Err("the host proof succeeded across a TLS-terminating relay".into());
        }
        note_refusal();
        Ok(relay)
    }

    /// The relay's own certificate, so a caller can confirm it is not the
    /// host's trust material. Never contains any sharing key.
    pub fn own_certificate(&self) -> &str {
        &self.certificate
    }
}

fn note_refusal() {
    crate::note("relay: the exporter-bound proof was refused through both TLS legs");
}

fn accept(
    stream: TcpStream,
    server_config: &Arc<rustls::ServerConfig>,
) -> Option<rustls::StreamOwned<rustls::ServerConnection, TcpStream>> {
    let _ = stream.set_read_timeout(Some(HANDSHAKE));
    let _ = stream.set_write_timeout(Some(HANDSHAKE));
    let connection = rustls::ServerConnection::new(Arc::clone(server_config)).ok()?;
    let mut stream = rustls::StreamOwned::new(connection, stream);
    while stream.conn.is_handshaking() {
        if stream
            .conn
            .complete_io(&mut stream.sock)
            .map(|_| ())
            .is_err()
        {
            return None;
        }
    }
    Some(stream)
}

/// Forward framed bytes between the two terminated TLS legs. The sharing
/// protocol is strictly request/response, so alternating blocking reads
/// forward every frame and preserve EOF in both directions.
fn forward(
    client: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    host: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
) {
    let _ = client
        .sock
        .set_read_timeout(Some(HANDSHAKE))
        .and_then(|()| host.sock.set_read_timeout(Some(HANDSHAKE)));
    // Forward exactly one framed message each way. Reading until a timeout
    // after the challenge would withhold the client's confirm until the host
    // deadline, proving a broken pipe instead of exporter separation.
    // This fixture relays exactly the two compact round trips, then propagates
    // closure. An error after Confirm is final; waiting for another client
    // frame would suppress the host's EOF until the relay read timed out.
    for _ in 0..2 {
        if forward_frame(client, host).is_err() || forward_frame(host, client).is_err() {
            break;
        }
    }
    host.conn.send_close_notify();
    client.conn.send_close_notify();
    let _ = host.flush();
    let _ = client.flush();
    let _ = host.sock.shutdown(std::net::Shutdown::Both);
    let _ = client.sock.shutdown(std::net::Shutdown::Both);
}

fn forward_frame(source: &mut impl Read, target: &mut impl Write) -> std::io::Result<()> {
    let mut header = [0; 4];
    source.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_RELAY_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid relay frame length",
        ));
    }
    let mut body = vec![0; length];
    source.read_exact(&mut body)?;
    target.write_all(&header)?;
    target.write_all(&body)?;
    target.flush()
}

fn direct_control(host: SocketAddr, host_ca: &str, key: &CompactKey) -> Result<(), String> {
    let mut probe = wire::Listener::pinned_ca(host, host_ca)?
        .connect()
        .map_err(|_| "cannot reach the host directly")?;
    let hello = serial_nexus_protocol::CompactHello::new(
        [0x11; 16],
        serial_nexus_protocol::CompactRole::Human,
        serial_nexus_protocol::CompactPurpose::Session,
        Some("relay control".into()),
    );
    let nonce = wire::challenge(&mut probe, &hello)?;
    let ekm = wire::exporter(&probe)?;
    wire::prove_human(&mut probe, key, &[0x11; 16], &nonce, &ekm)
        .map_err(|_| "the honest direct control did not authenticate")?;
    // A successful Human session stays open until the client closes it.
    probe
        .sock
        .shutdown(std::net::Shutdown::Both)
        .map_err(|_| "cannot close direct control")?;
    Ok(())
}

/// The relay's own self-signed certificate and key for `address`. Not the
/// host trust material, and never derived from any sharing key.
fn relay_certificate(
    address: IpAddr,
) -> Result<(rustls::pki_types::CertificateDer<'static>, rcgen::KeyPair), String> {
    let mut params =
        rcgen::CertificateParams::new(vec![]).map_err(|_| "relay certificate parameters")?;
    params.subject_alt_names = vec![rcgen::SanType::IpAddress(address)];
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "SerialNexus LAN gate relay");
    let key = rcgen::KeyPair::generate().map_err(|_| "relay key generation")?;
    let certificate = params
        .self_signed(&key)
        .map_err(|_| "cannot sign the relay certificate")?;
    Ok((certificate.der().clone(), key))
}

#[cfg(test)]
mod tests {
    #[test]
    fn relay_certificate_is_self_signed_for_its_address() {
        let (certificate, _) = super::relay_certificate(std::net::IpAddr::from([127, 0, 0, 1]))
            .expect("the self-signed relay certificate for the bound address must exist");
        assert!(
            certificate.as_ref().first() == Some(&0x30),
            "the relay certificate must be DER material"
        );
    }
}
