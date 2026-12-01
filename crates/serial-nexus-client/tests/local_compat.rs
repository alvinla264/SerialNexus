//! Mixed-version owner operations at the real Unix-socket client boundary.
use std::collections::BTreeMap;
use std::io::{BufReader, Write};
use std::os::unix::net::UnixListener;
use std::thread;
use std::time::Duration;

use serial_nexus_client::{Client, ClientError, ClientInfo};
use serial_nexus_protocol::{
    decode_line, encode_line, read_line, ErrorBody, ErrorCode, Request, RequestMessage,
    ResponseData, ServerMessage, ShareBind, MAX_MESSAGE_BYTES,
};
use tempfile::tempdir;

#[test]
fn legacy_core_refuses_owner_key_operations_before_wire_and_keeps_local_reader_alive() {
    assert_owner_operations_rejected(None);
}

#[test]
fn explicitly_disabled_compact_capability_also_prevents_owner_mutations() {
    assert_owner_operations_rejected(Some(false));
}

fn assert_owner_operations_rejected(capability: Option<bool>) {
    let dir = tempdir().expect("temporary socket directory");
    let socket = dir.path().join("legacy-core.sock");
    let listener = UnixListener::bind(&socket).expect("bind legacy core");
    let server = thread::spawn(move || {
        let (mut writer, _) = listener.accept().expect("accept local client");
        writer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("bound test server read");
        let mut reader = BufReader::new(writer.try_clone().expect("clone socket"));
        let line = read_line(&mut reader, MAX_MESSAGE_BYTES)
            .expect("read Hello")
            .expect("Hello frame");
        let hello: RequestMessage = decode_line(&line).expect("decode Hello");
        assert!(matches!(hello.request, Request::Hello(_)));
        // Literal pre-compact Hello: no new capability and no protocol bump.
        let mut reply = serde_json::json!({
            "type": "response", "id": hello.id,
            "result": { "kind": "hello", "data": {
                "client_id": 7, "protocol": 1, "core_version": "legacy-core",
                "socket": "legacy-core.sock", "limits": {
                    "read_default_lines": 50, "read_max_lines": 2000,
                    "write_default_timeout_ms": 1000, "write_max_timeout_ms": 30000,
                    "control_idle_ms": 300000, "history_max_lines": 2000
                }
            }}
        });
        if let Some(enabled) = capability {
            reply["result"]["data"]["compact_sharing"] = serde_json::json!(enabled);
        }
        writer
            .write_all(&encode_line(&reply).expect("encode legacy Hello"))
            .expect("write legacy Hello");
        let mut local_requests = 0;
        let mut owner_requests = 0;
        while let Some(line) =
            read_line(&mut reader, MAX_MESSAGE_BYTES).expect("read local request")
        {
            let request: RequestMessage = decode_line(&line).expect("decode local request");
            let response = if matches!(request.request, Request::ListDevices) {
                local_requests += 1;
                ServerMessage::Response {
                    id: request.id,
                    result: ResponseData::Devices(serial_nexus_protocol::DevicesResult {
                        devices: Vec::new(),
                    }),
                }
            } else {
                owner_requests += 1;
                ServerMessage::Error {
                    id: request.id,
                    error: ErrorBody::new(ErrorCode::Unsupported, "legacy test core"),
                }
            };
            writer
                .write_all(&encode_line(&response).expect("encode response"))
                .expect("write response");
        }
        (local_requests, owner_requests)
    });

    let client = Client::connect_to_socket(socket, ClientInfo::human("compat-test"))
        .expect("new client accepts legacy Hello for ordinary local operations");
    assert_eq!(client.hello().protocol, 1);
    assert!(!client.hello().compact_sharing);
    assert!(client
        .list_devices()
        .expect("initial local discovery")
        .devices
        .is_empty());
    let bind = ShareBind {
        address: std::net::Ipv4Addr::LOCALHOST.into(),
        port: 7331,
        scope_id: 0,
    };
    let operations = [
        client.start_sharing(bind, Vec::new()).map(|_| ()),
        client
            .start_sharing_expected(bind, Vec::new(), BTreeMap::new())
            .map(|_| ()),
        client.rotate_share_keys().map(|_| ()),
        client
            .prepare_share_rebind_expected(bind, Vec::new(), BTreeMap::new())
            .map(|_| ()),
        client
            .commit_share_rebind("unused-test-token".into())
            .map(|_| ()),
    ];
    assert!(client.is_connected());
    assert!(client
        .list_devices()
        .expect("local discovery after refusals")
        .devices
        .is_empty());
    drop(client);
    let (local_requests, owner_requests) = server.join().expect("legacy core exits cleanly");
    assert_eq!(local_requests, 2);
    assert_eq!(
        owner_requests, 0,
        "no sharing mutation may reach the legacy core"
    );
    for result in operations {
        let error = match result {
            Err(error) => error,
            Ok(()) => panic!("legacy owner operation unexpectedly succeeded"),
        };
        assert!(matches!(error, ClientError::Server(_)));
        assert_eq!(error.code(), Some(ErrorCode::Unsupported));
        assert!(error
            .to_string()
            .contains("core does not support compact sharing"));
        assert!(error.to_string().contains("restart"));
    }
}
