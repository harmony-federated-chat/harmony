# Interop tests against polyproto-rs

Test-only crate that runs Harmony (`harmony-core`) against `polyproto-rs`, the Polyphony reference
SDK, in both directions: certificates and requests, signatures, canonical JSON, identifiers. It is
not part of the workspace (`[workspace]` in its own `Cargo.toml`, its own `Cargo.lock`) and not
part of `make check`. Run it with `make interop` (pass `INTEROP_ARGS="--test jcs"` to select).

## Licences

The test code in this directory is Apache-2.0 OR MIT, like the rest of Harmony. The dependency
`polyproto` is **MPL-2.0**. It is used as an unmodified library from crates.io and none of its
code is copied into Harmony. Nothing is sent upstream.

## Version

`polyproto =0.22.0-alpha.3` (2026-11-19). Harmony implements core v1.0-beta.16. polyproto-rs
0.21.0, the latest stable release, targets beta.13 and has no Ed25519 backend; the alpha is the
newest code and ships one. Neither tracks beta.16 (for example its key trial is still the old
`trial` + `expires` shape, without the beta.16 challenge string). Differences are in
`docs/spec-notes.md`, section "Interop with polyproto-rs".

## What is covered

| File | Direction |
|---|---|
| `harmony_to_polyproto.rs` | Harmony CSRs and certificates read by polyproto-rs and by a generic X.509 reader |
| `polyproto_to_harmony.rs` | polyproto-rs CSRs and certificates read by Harmony (rejected as non-hybrid) |
| `signatures.rs` | message, challenge and key trial signatures, Ed25519 part, both ways |
| `jcs.rs` | RFC 8785 vectors through both implementations |
| `identifiers.rs` | FID, session ID and pDN edge cases |

Several tests assert a known incompatibility of polyproto-rs (named so, with the reason in a
comment). They are expected to start failing when polyproto-rs fixes the behaviour.
