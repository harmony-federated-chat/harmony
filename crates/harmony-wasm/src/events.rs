// SPDX-FileCopyrightText: 2026 Harmony contributors
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Gateway events as the JSON objects the JavaScript callback receives.

use harmony_client::gateway::GatewayEvent;
use serde_json::{Value, json};

/// The object for `event`: `{type: "connected", resumed}`, `{type: "event", envelope}` (the
/// server's envelope as sent on the wire), `{type: "disconnected", code, reason}` or
/// `{type: "closed", code, reason}`. `code` is `null` if there was none.
#[must_use]
pub fn event_json(event: &GatewayEvent) -> Value {
    match event {
        GatewayEvent::Connected { resumed } => json!({"type": "connected", "resumed": resumed}),
        GatewayEvent::Event(payload) => {
            json!({"type": "event", "envelope": payload.to_envelope(None)})
        }
        GatewayEvent::Disconnected { code, reason } => {
            json!({"type": "disconnected", "code": code, "reason": reason})
        }
        GatewayEvent::Closed { code, reason } => {
            json!({"type": "closed", "code": code, "reason": reason})
        }
        other => json!({"type": "unknown", "debug": format!("{other:?}")}),
    }
}

#[cfg(test)]
mod tests {
    use harmony_core::gateway::{Envelope, ServerPayload};

    use super::*;

    #[test]
    fn events_become_tagged_objects() {
        assert_eq!(
            event_json(&GatewayEvent::Connected { resumed: false }),
            json!({"type": "connected", "resumed": false})
        );
        assert_eq!(
            event_json(&GatewayEvent::Disconnected {
                code: None,
                reason: "connection lost".into()
            }),
            json!({"type": "disconnected", "code": null, "reason": "connection lost"})
        );
        assert_eq!(
            event_json(&GatewayEvent::Closed {
                code: Some(4004),
                reason: "authentication failed".into()
            }),
            json!({"type": "closed", "code": 4004, "reason": "authentication failed"})
        );
        let envelope: Envelope = serde_json::from_value(
            json!({"n": "harmony-chat", "op": 0, "d": {"t": "community.create"}, "s": 3}),
        )
        .unwrap();
        let event = event_json(&GatewayEvent::Event(ServerPayload::Extension(
            envelope.clone(),
        )));
        assert_eq!(event["type"], "event");
        assert_eq!(event["envelope"], serde_json::to_value(&envelope).unwrap());
    }
}
