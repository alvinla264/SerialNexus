//! The §13 framing corpus goes over TLS to the real core, using original JSON
//! octets for duplicate properties (including escaped spellings).

use serde_json::{json, Value};
use serial_nexus_protocol::compact::{
    MAX_COMPACT_CHALLENGE_BYTES, MAX_COMPACT_CONFIRM_BYTES, MAX_COMPACT_ERROR_BYTES,
    MAX_COMPACT_HELLO_BYTES, MAX_COMPACT_RESULT_BYTES,
};
use serial_nexus_protocol::share::{RemoteAuth, MAX_REMOTE_FRAME_BYTES, SHARE_PROTOCOL_VERSION};
use serial_nexus_protocol::{
    CompactChallenge, CompactConfirm, CompactError, CompactErrorCode, CompactHello, CompactKey,
    CompactPurpose, CompactResult, CompactRole, PairingRole, PairingSecret, RemoteAuthResult,
    ResponseData, ServerMessage,
};

use crate::wire::{self, Listener, Peer};

const NC: [u8; 16] = [0x42; 16];

pub fn run(listener: &Listener, key: &CompactKey, secret: &PairingSecret) -> Result<(), String> {
    let hello = CompactHello::new(
        NC,
        CompactRole::Human,
        CompactPurpose::Session,
        Some("fixture".into()),
    );
    let auth = RemoteAuth {
        credential: secret.credential.clone(),
        protocol: SHARE_PROTOCOL_VERSION,
        client: None,
    };
    let hello_json = value(&hello)?;
    let confirm = value(&CompactConfirm::new([0x42; 32]))?;
    let challenge = value(&CompactChallenge::new([0x24; 16]))?;
    let result = value(&CompactResult::new([0x42; 32], Some(b"{}")))?;
    let refused = value(&CompactError::refused())?;
    let paused = json!({"cx":"e","v":2,"code":"paused","retry_after_seconds":60});

    for (phase, envelope, limit, fields) in [
        (
            "first",
            &hello_json,
            MAX_COMPACT_HELLO_BYTES,
            &["cx", "v", "role", "purpose", "nc", "name"][..],
        ),
        (
            "confirm",
            &confirm,
            MAX_COMPACT_CONFIRM_BYTES,
            &["cx", "v", "tag"][..],
        ),
        (
            "wrong-direction challenge",
            &challenge,
            MAX_COMPACT_CHALLENGE_BYTES,
            &["cx", "v", "ns"][..],
        ),
        (
            "wrong-direction result",
            &result,
            MAX_COMPACT_RESULT_BYTES,
            &["cx", "v", "tag", "payload_b64"][..],
        ),
        (
            "wrong-direction error",
            &paused,
            MAX_COMPACT_ERROR_BYTES,
            &["cx", "v", "code", "retry_after_seconds"][..],
        ),
    ] {
        let probe = |body: &[u8]| {
            let mut peer = listener.connect()?;
            if phase != "first" {
                wire::challenge(&mut peer, &hello)?;
            }
            wire::frame(body, &mut peer)?;
            wire::closed(&mut peer)
        };
        for field in fields {
            for (mutation, body) in [
                ("literal duplicate", duplicate(envelope, field, false)),
                ("escaped duplicate", duplicate(envelope, field, true)),
                (
                    "explicit null",
                    changed(envelope, field, Value::Null).to_string(),
                ),
                (
                    "wrong type",
                    changed(envelope, field, json!({})).to_string(),
                ),
            ] {
                probe(body.as_bytes())
                    .map_err(|error| format!("{phase}: {mutation} {field}: {error}"))?;
            }
            // Hello.name is optional. A paused error's retry is required.
            if *field != "name" {
                let mut missing = envelope.clone();
                missing
                    .as_object_mut()
                    .ok_or("invalid corpus envelope")?
                    .remove(*field);
                probe(missing.to_string().as_bytes())
                    .map_err(|error| format!("{phase}: missing {field}: {error}"))?;
            }
        }
        let unknown = changed(envelope, "extra", json!(1));
        probe(unknown.to_string().as_bytes())
            .map_err(|error| format!("{phase}: unknown field: {error}"))?;
        let mut oversize = envelope.to_string().into_bytes();
        oversize.resize(limit + 1, b' ');
        probe(&oversize).map_err(|error| format!("{phase}: oversized compact body: {error}"))?;
    }

    let mut hybrid = hello_json.clone();
    hybrid["credential"] = json!(auth.credential);
    hybrid["protocol"] = json!(auth.protocol);
    for (label, body) in [
        ("legacy/compact hybrid", hybrid.clone()),
        (
            "wrong-version legacy/compact hybrid",
            changed(&hybrid, "v", json!(1)),
        ),
        (
            "unknown discriminator",
            changed(&hello_json, "cx", json!("z")),
        ),
        ("unknown role", changed(&hello_json, "role", json!("root"))),
        (
            "unknown purpose",
            changed(&hello_json, "purpose", json!("admin")),
        ),
        (
            "padded nonce",
            changed(
                &hello_json,
                "nc",
                json!(format!(
                    "{}==",
                    hello_json["nc"].as_str().ok_or("missing corpus nonce")?
                )),
            ),
        ),
        (
            "standard-alphabet nonce",
            changed(&hello_json, "nc", json!("/////////////////////w")),
        ),
        (
            "wrong nonce length",
            changed(&hello_json, "nc", json!("AA")),
        ),
        (
            "noncanonical tail bits",
            changed(&hello_json, "nc", json!("AAAAAAAAAAAAAAAAAAAAAB")),
        ),
        (
            "long display name",
            changed(&hello_json, "name", json!("a".repeat(65))),
        ),
        ("negative version", changed(&hello_json, "v", json!(-1))),
        ("fractional version", changed(&hello_json, "v", json!(2.5))),
    ] {
        reject_first(listener, body.to_string().as_bytes())
            .map_err(|error| format!("{label}: {error}"))?;
    }
    // A bounded name with control bytes is display-only: it is sanitised and
    // stored, never used to refuse an otherwise valid pairing, so the host
    // answers with a Challenge instead of closing.
    {
        let mut peer = listener.connect()?;
        let body = changed(&hello_json, "name", json!("x\x1by")).to_string();
        wire::frame(body.as_bytes(), &mut peer)
            .map_err(|error| format!("control in display name: {error}"))?;
        match wire::compact(&mut peer) {
            Ok(serial_nexus_protocol::CompactFrame::Challenge(_)) => {}
            other => {
                return Err(format!(
                    "control in display name was not admitted as display-only: {other:?}"
                ))
            }
        }
    }
    for (label, body) in [
        ("malformed JSON", &b"{"[..]),
        ("non-object JSON", &b"[]"[..]),
        ("challenge before Hello", challenge.to_string().as_bytes()),
        ("confirm before Hello", confirm.to_string().as_bytes()),
        ("result before Hello", result.to_string().as_bytes()),
        ("error before Hello", refused.to_string().as_bytes()),
    ] {
        reject_first(listener, body).map_err(|error| format!("{label}: {error}"))?;
    }

    for version in [1, 3] {
        let old = changed(&hello_json, "v", json!(version));
        let old_json = old.to_string();
        let escaped = old_json
            .replace("\"v\"", "\"\\u0076\"")
            .replace("\"cx\"", "\"\\u0063x\"");
        for body in [&old_json, &escaped] {
            let mut peer = listener.connect()?;
            wire::frame(body.as_bytes(), &mut peer)?;
            wire::expect_error(&mut peer, CompactErrorCode::Unsupported)?;
        }
        for body in [
            duplicate(&old, "v", true),
            duplicate(&old, "cx", true),
            changed(&old, "name", Value::Null).to_string(),
        ] {
            reject_first(listener, body.as_bytes())
                .map_err(|error| format!("malformed wrong-version hello: {error}"))?;
        }
    }

    for (label, prefix, truncated) in [
        ("zero length", 0u32.to_be_bytes().to_vec(), false),
        (
            "oversized remote length",
            ((MAX_REMOTE_FRAME_BYTES as u32) + 1).to_be_bytes().to_vec(),
            false,
        ),
        ("truncated header", vec![0, 0, 0], true),
        (
            "truncated body",
            [32u32.to_be_bytes().as_slice(), b"{"].concat(),
            true,
        ),
    ] {
        let mut peer = listener.connect()?;
        wire::write(&mut peer, &prefix)?;
        if truncated {
            // Mark the input direction finished without dropping the reader.
            peer.conn.send_close_notify();
            wire::write(&mut peer, b"")?;
        }
        wire::closed(&mut peer).map_err(|error| format!("{label}: {error}"))?;
    }

    for (label, body) in [
        ("legacy RemoteAuth after Hello", value(&auth)?),
        ("second Hello", hello_json),
        ("challenge in confirm slot", challenge),
        ("result in confirm slot", result.clone()),
        ("error in confirm slot", refused.clone()),
        (
            "unknown error code",
            changed(&refused, "code", json!("later")),
        ),
        (
            "paused error missing retry",
            json!({"cx":"e","v":2,"code":"paused"}),
        ),
        (
            "refused error with retry",
            changed(&refused, "retry_after_seconds", json!(10)),
        ),
        (
            "padded result payload",
            changed(&result, "payload_b64", json!("e30=")),
        ),
        (
            "missing result payload",
            json!({"cx":"r","v":2,"tag":confirm["tag"]}),
        ),
        (
            "noncanonical confirm tag",
            changed(&confirm, "tag", json!("AA=")),
        ),
        ("wrong-version confirm", changed(&confirm, "v", json!(1))),
    ] {
        let mut peer = listener.connect()?;
        wire::challenge(&mut peer, &hello)?;
        wire::frame(body.to_string().as_bytes(), &mut peer)?;
        wire::closed(&mut peer).map_err(|error| format!("{label}: {error}"))?;
    }

    // A legacy-auth/ordinary-request hybrid with no cx is intentionally valid
    // *after* authentication. A CX hybrid is never allowed after either path.
    for compact in [false, true] {
        for body in [
            None,
            Some(json!({"id":7,"method":"ping","cx":"e","v":2,"code":"refused"})),
            Some(value(&auth)?),
            Some(value(&hello)?),
        ] {
            let mut peer = listener.connect()?;
            if compact {
                let mut hello = hello.clone();
                hello.name = Some("renamed display-only client".into());
                let ns = wire::challenge(&mut peer, &hello)?;
                let ekm = wire::exporter(&peer)?;
                wire::prove_human(&mut peer, key, &NC, &ns, &ekm)?;
            } else {
                let mut auth = value(&auth)?;
                auth["extra"] = json!(1);
                wire::frame(auth.to_string().as_bytes(), &mut peer)?;
                let reply: RemoteAuthResult = serde_json::from_slice(&wire::recv(&mut peer)?)
                    .map_err(|_| "valid Long authentication was not accepted")?;
                if reply.protocol != SHARE_PROTOCOL_VERSION || reply.role != PairingRole::Ai {
                    return Err("Long auth control selected wrong protocol or role".into());
                }
            }
            if let Some(body) = body {
                wire::frame(body.to_string().as_bytes(), &mut peer)?;
                wire::closed(&mut peer)?;
            } else {
                let mut hybrid = value(&auth)?;
                hybrid["id"] = json!(7);
                hybrid["method"] = json!("ping");
                wire::frame(hybrid.to_string().as_bytes(), &mut peer)?;
                pong(&mut peer)?;
            }
        }
    }
    Ok(())
}

fn pong(peer: &mut Peer) -> Result<(), String> {
    if matches!(
        serde_json::from_slice(&wire::recv(peer)?),
        Ok(ServerMessage::Response {
            id: 7,
            result: ResponseData::Pong
        })
    ) {
        Ok(())
    } else {
        Err("valid no-cx hybrid did not reach Ping".into())
    }
}

fn reject_first(listener: &Listener, body: &[u8]) -> Result<(), String> {
    let mut peer = listener.connect()?;
    wire::frame(body, &mut peer)?;
    wire::closed(&mut peer)
}

fn value<T: serde::Serialize>(value: &T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|_| "cannot build corpus envelope".into())
}

fn changed(value: &Value, field: &str, replacement: Value) -> Value {
    let mut changed = value.clone();
    changed[field] = replacement;
    changed
}

fn duplicate(value: &Value, field: &str, escape: bool) -> String {
    let key = if escape {
        format!("\\u{:04x}{}", field.as_bytes()[0], &field[1..])
    } else {
        field.into()
    };
    format!("{{\"{key}\":{},{}", value[field], &value.to_string()[1..])
}
