# Specification coverage

Conformance status against polyproto core v1.0-beta.16.

| Spec section | Status | Tests |
|---|---|---|
| §3.1 Federation IDs | Implemented | `crates/harmony-core/src/fid.rs` (unit tests) |
| §3.2 Session IDs | Implemented (uniqueness/reuse rules are server state, not enforced by the type) | `crates/harmony-core/src/session_id.rs` (unit tests) |
| §3.3 polyproto Distinguished Names | Implemented | `crates/harmony-core/src/dn/tests.rs` |
| §3.4 Persona identifiers | Not started | |
| §3.5 Extension namespaces | Implemented (collision with endorsed extensions is a registry concern, not checked) | `crates/harmony-core/src/namespace/tests.rs` |
| §4.5 JSON and canonicalization | Implemented (RFC 8785 JCS, I-JSON checks, canonical-form verification) | `crates/harmony-core/src/canonical_json.rs` (unit tests, RFC 8785 vectors) |

Places where the specification is ambiguous and the stricter reading was
implemented are listed in [spec-notes.md](spec-notes.md).
