// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

use serde_json::{Value, json};

use super::*;

fn envelope(json: &Value) -> Envelope {
    serde_json::from_value(json.clone()).unwrap()
}

/// Decodes a server payload from a spec example, re-encodes it and checks that
/// the result is the same JSON.
fn server_round_trip(example: &Value) -> ServerPayload {
    let env = envelope(example);
    let payload = ServerPayload::from_envelope(env.clone()).unwrap();
    assert_eq!(&payload.to_envelope(env.s), &env);
    assert_eq!(
        &serde_json::to_value(payload.to_envelope(env.s)).unwrap(),
        example
    );
    payload
}

fn client_round_trip(example: &Value) -> ClientPayload {
    let env = envelope(example);
    let payload = ClientPayload::from_envelope(env.clone()).unwrap();
    assert_eq!(payload.to_envelope(), env);
    assert_eq!(
        &serde_json::to_value(payload.to_envelope()).unwrap(),
        example
    );
    payload
}

#[test]
fn hello_spec_example() {
    let payload = server_round_trip(&json!({
        "n": "core", "op": 1, "d": {"heartbeat_interval": 45000}, "s": 0
    }));
    assert_eq!(
        payload,
        ServerPayload::Hello(Hello {
            heartbeat_interval: 45000
        })
    );
}

#[test]
fn identify_spec_example() {
    let payload = client_round_trip(&json!({
        "n": "core", "op": 2, "d": {"token": "a9144379a161e1fcf6b07801b70db6d6c481"}
    }));
    assert_eq!(
        payload,
        ClientPayload::Identify(Identify {
            token: "a9144379a161e1fcf6b07801b70db6d6c481".into()
        })
    );
}

#[test]
fn identify_ack_spec_example() {
    let payload = server_round_trip(&json!({
        "n": "core", "op": 12, "d": {"token": "a9144379a161e1fcf6b07801b70db6d6c481"}
    }));
    assert!(matches!(payload, ServerPayload::IdentifyAck(_)));
}

#[test]
fn service_channel_spec_examples() {
    let sub = client_round_trip(&json!({
        "n": "core", "op": 8, "d": {"action": "subscribe", "service": "service_name"}
    }));
    assert_eq!(
        sub,
        ClientPayload::ServiceChannel(ServiceChannel {
            action: ChannelAction::Subscribe,
            service: "service_name".into()
        })
    );
    let failed = server_round_trip(&json!({
        "n": "core", "op": 9, "s": 1,
        "d": {"action": "subscribe", "service": "service_name", "success": false,
              "error": "Service not found"}
    }));
    assert_eq!(
        failed,
        ServerPayload::ServiceChannelAck(ServiceChannelAck {
            action: ChannelAction::Subscribe,
            service: "service_name".into(),
            success: false,
            error: Some("Service not found".into()),
        })
    );
    let ok = server_round_trip(&json!({
        "n": "core", "op": 9, "s": 1,
        "d": {"action": "unsubscribe", "service": "service_name", "success": true}
    }));
    assert!(matches!(
        ok,
        ServerPayload::ServiceChannelAck(ServiceChannelAck { error: None, .. })
    ));
}

#[test]
fn service_channel_action_must_be_known() {
    let env = envelope(&json!({
        "n": "core", "op": 8, "d": {"action": "toggle", "service": "x"}
    }));
    let err = ClientPayload::from_envelope(env).unwrap_err();
    assert!(matches!(err, DecodeError::InvalidPayload(_)));
    assert_eq!(err.close_code(), CloseCode::InvalidPayload);
}

#[test]
fn new_session_spec_example() {
    let payload = server_round_trip(&json!({
        "n": "core", "op": 3, "s": 1,
        "d": {"cert": "-----BEGIN CERTIFICATE-----\nMIIBIjANB..."}
    }));
    assert_eq!(
        payload,
        ServerPayload::NewSession(NewSession {
            cert: CertPem("-----BEGIN CERTIFICATE-----\nMIIBIjANB...".into())
        })
    );
}

#[test]
fn certificate_invalidation_accepts_string_numbers() {
    // The spec example quotes the numbers although the table says uint64.
    let env = envelope(&json!({
        "n": "core", "op": 4, "s": 1,
        "d": {"serial": "11704583652649", "invalidSince": "1737379403",
              "signature": "8eacd92192bacc57bb5df3c7922e93bbc8b3f683f5dec9224353b102fa2f2a75"}
    }));
    let ServerPayload::ActorCertificateInvalidation(inv) =
        ServerPayload::from_envelope(env).unwrap()
    else {
        panic!("wrong variant");
    };
    assert_eq!(inv.serial, 11_704_583_652_649);
    assert_eq!(inv.invalid_since, 1_737_379_403);
    // Encoded as numbers, as in the field table.
    let out = serde_json::to_value(&inv).unwrap();
    assert_eq!(out["serial"], json!(11_704_583_652_649_u64));
    assert_eq!(out["invalidSince"], json!(1_737_379_403_u64));
    // Numbers decode too.
    let again: ActorCertificateInvalidation = serde_json::from_value(out).unwrap();
    assert_eq!(again, inv);
}

#[test]
fn resume_spec_example() {
    let payload = client_round_trip(&json!({
        "n": "core", "op": 5, "d": {"s": 12, "token": "aDHsdfghihn2n0c634tnlxibnd2tz09y8m7kbxti7rg"}
    }));
    assert_eq!(
        payload,
        ClientPayload::Resume(Resume {
            s: 12,
            token: "aDHsdfghihn2n0c634tnlxibnd2tz09y8m7kbxti7rg".into()
        })
    );
}

#[test]
fn resumed_carries_replayed_events() {
    let example = json!({
        "n": "core", "op": 10,
        "d": [
            {"n": "core", "op": 6, "d": {"cert": "pem", "oldInvalidSince": 1_630_012_713}, "s": 4},
            {"n": "https://polyproto.org/chat", "op": 1, "d": {"x": 1}, "s": 5}
        ]
    });
    let payload = server_round_trip(&example);
    let ServerPayload::Resumed(events) = payload else {
        panic!("wrong variant")
    };
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].s, Some(5));
    assert!(matches!(events[1].n, GatewayNamespace::Extension(_)));
}

#[test]
fn server_certificate_change_spec_example() {
    let payload = server_round_trip(&json!({
        "n": "core", "op": 6, "s": 1,
        "d": {"cert": "-----BEGIN CERTIFICATE-----\nMIIBIjANB...", "oldInvalidSince": 1_630_012_713}
    }));
    assert!(matches!(payload, ServerPayload::ServerCertificateChange(_)));
}

#[test]
fn heartbeat_spec_examples() {
    let beat = client_round_trip(&json!({"n": "core", "op": 0, "d": 213}));
    assert_eq!(beat, ClientPayload::Heartbeat(Some(213)));
    // null means nothing received yet, and must stay on the wire.
    let none = client_round_trip(&json!({"n": "core", "op": 0, "d": null}));
    assert_eq!(none, ClientPayload::Heartbeat(None));
    let ack = server_round_trip(&json!({"n": "core", "op": 7, "s": 1}));
    assert_eq!(ack, ServerPayload::HeartbeatAck);
    let request = server_round_trip(&json!({"n": "core", "op": 11, "d": {}}));
    assert_eq!(request, ServerPayload::HeartbeatRequest);
}

#[test]
fn heartbeat_payload_must_be_number_or_null() {
    let env = envelope(&json!({"n": "core", "op": 0, "d": "x"}));
    assert!(matches!(
        ClientPayload::from_envelope(env),
        Err(DecodeError::InvalidPayload(_))
    ));
}

#[test]
fn continuity_mode_change_spec_examples() {
    let entered = server_round_trip(&json!({
        "n": "core", "op": 13, "s": 42, "d": {"mode": "entered", "profile": "restricted"}
    }));
    assert_eq!(
        entered,
        ServerPayload::ContinuityModeChange(ContinuityModeChange::Entered {
            profile: ContinuityProfile::Restricted
        })
    );
    let left = server_round_trip(&json!({"n": "core", "op": 13, "s": 43, "d": {"mode": "left"}}));
    assert_eq!(
        left,
        ServerPayload::ContinuityModeChange(ContinuityModeChange::Left { reason: None })
    );
    let recovered = server_round_trip(&json!({
        "n": "core", "op": 13, "s": 46, "d": {"mode": "left", "reason": "recovered"}
    }));
    assert_eq!(
        recovered,
        ServerPayload::ContinuityModeChange(ContinuityModeChange::Left {
            reason: Some(LeftReason::Recovered)
        })
    );
    for profile in ["availability", "baseline"] {
        server_round_trip(&json!({
            "n": "core", "op": 13, "s": 44, "d": {"mode": "entered", "profile": profile}
        }));
    }
    // `entered` without a profile is invalid.
    let bad = envelope(&json!({"n": "core", "op": 13, "d": {"mode": "entered"}, "s": 1}));
    assert!(ServerPayload::from_envelope(bad).is_err());
}

#[test]
fn unknown_core_opcode_is_reported() {
    let env = envelope(&json!({"n": "core", "op": 99, "d": {}}));
    let err = ClientPayload::from_envelope(env).unwrap_err();
    assert_eq!(err, DecodeError::UnknownOpcode(99));
    assert_eq!(err.close_code(), CloseCode::UnknownOpcode);
}

#[test]
fn server_only_opcodes_are_not_valid_from_a_client() {
    let env = envelope(&json!({"n": "core", "op": 1, "d": {"heartbeat_interval": 1}}));
    assert_eq!(
        ClientPayload::from_envelope(env).unwrap_err(),
        DecodeError::UnknownOpcode(1)
    );
}

#[test]
fn extension_namespaces_pass_through() {
    let example = json!({"n": "https://polyproto.org/chat", "op": 7, "d": {"a": 1}});
    let payload = client_round_trip(&example);
    assert!(matches!(payload, ClientPayload::Extension(_)));
}

#[test]
fn core_namespace_is_not_normalised_to_a_uri() {
    let env = envelope(&json!({"n": "core", "op": 0, "d": null}));
    assert_eq!(env.n, GatewayNamespace::Core);
    assert_eq!(serde_json::to_value(&env).unwrap()["n"], "core");
}

#[test]
fn invalid_namespace_is_rejected() {
    assert!(serde_json::from_value::<Envelope>(json!({"n": "", "op": 0})).is_err());
}

#[test]
fn opcode_numbers_match_the_spec_table() {
    let table = [
        (0, Opcode::Heartbeat),
        (1, Opcode::Hello),
        (2, Opcode::Identify),
        (3, Opcode::NewSession),
        (4, Opcode::ActorCertificateInvalidation),
        (5, Opcode::Resume),
        (6, Opcode::ServerCertificateChange),
        (7, Opcode::HeartbeatAck),
        (8, Opcode::ServiceChannel),
        (9, Opcode::ServiceChannelAck),
        (10, Opcode::Resumed),
        (11, Opcode::HeartbeatRequest),
        (12, Opcode::IdentifyAck),
        (13, Opcode::ContinuityModeChange),
    ];
    for (number, opcode) in table {
        assert_eq!(Opcode::from_u16(number), Some(opcode));
        assert_eq!(u16::from(opcode), number);
    }
    assert_eq!(Opcode::from_u16(14), None);
}

#[test]
fn close_codes_match_the_spec_table() {
    let table = [
        (4000, CloseCode::UnknownError, true),
        (4001, CloseCode::UnknownOpcode, true),
        (4002, CloseCode::InvalidPayload, true),
        (4003, CloseCode::NotAuthenticated, false),
        (4004, CloseCode::InvalidAuthentication, false),
        (4005, CloseCode::AlreadyAuthenticated, false),
        (4006, CloseCode::Reserved, false),
        (4007, CloseCode::InvalidSequenceNumber, true),
        (4008, CloseCode::RateLimited, false),
        (4009, CloseCode::Timeout, true),
        (4010, CloseCode::Unresumeable, false),
    ];
    for (number, code, resumable) in table {
        assert_eq!(CloseCode::from_u16(number), Some(code));
        assert_eq!(u16::from(code), number);
        assert_eq!(code.eligible_for_resume(), resumable, "{number}");
    }
    assert_eq!(CloseCode::from_u16(4011), None);
    assert_eq!(CloseCode::from_u16(1000), None);
}

// §10.7.6: the invalidation is signed with the revoked certificate's key over
// invalidSince followed by serial.
#[test]
fn invalidation_is_signed_by_the_revoked_key() {
    use crate::keys::SigningKey;
    use crate::test_utils;
    let mut hs = test_utils::home_server_with_key(SigningKey::from_test_seed([1; 32]), "a.test");
    let actor = hs.issue_actor_with_key(SigningKey::from_test_seed([2; 32]), "al@a.test", "s1");
    let serial = u64::from(2u8);
    let event = ActorCertificateInvalidation::sign(&actor.key, serial, test_utils::NOW + 5);
    assert_eq!(event.serial, serial);
    assert_eq!(
        ActorCertificateInvalidation::signing_string(test_utils::NOW + 5, serial),
        format!("{}2", test_utils::NOW + 5)
    );
    event.verify(&actor.cert).unwrap();

    // Another key, another time or another serial do not verify.
    let forged = ActorCertificateInvalidation::sign(
        &SigningKey::from_test_seed([3; 32]),
        serial,
        test_utils::NOW + 5,
    );
    assert!(forged.verify(&actor.cert).is_err());
    let moved = ActorCertificateInvalidation {
        invalid_since: test_utils::NOW + 6,
        ..event.clone()
    };
    assert!(moved.verify(&actor.cert).is_err());
    let other = ActorCertificateInvalidation { serial: 3, ..event };
    assert!(other.verify(&actor.cert).is_err());
}

#[test]
fn invalidation_signature_survives_the_wire() {
    use crate::keys::SigningKey;
    let key = SigningKey::from_test_seed([2; 32]);
    let event = ActorCertificateInvalidation::sign(&key, 7, 100);
    let back: ActorCertificateInvalidation =
        serde_json::from_value(serde_json::to_value(&event).unwrap()).unwrap();
    assert_eq!(back, event);
    assert!(event.signature.chars().all(|c| c.is_ascii_hexdigit()));
}
