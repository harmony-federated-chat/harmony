# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Project skeleton: Cargo workspace (`harmony-core`, `harmony-client`,
  `harmony-wasm`, `harmony-server`), SvelteKit web client, dev container,
  Makefile and REUSE-compliant licensing.
- `harmony-server` serves `GET /healthz`.
- Postgres support with embedded migrations, `GET /readyz`, static web client
  serving with single-page-app fallback, and a `healthcheck` subcommand.
- Server `Containerfile`, `compose.yaml` (server, PostgreSQL, Pocket ID),
  `.env.example` and an end-to-end `make smoke` test.
- `harmony-core`: federation IDs (`fid`, §3.1), session IDs (`session_id`, §3.2),
  polyproto Distinguished Names (`dn`, §3.3), extension namespaces (`namespace`,
  §3.5) and RFC 8785 JSON canonicalization with verification (`canonical_json`, §4.5).
- `docs/spec-notes.md`: ambiguities in the specification and how they are read.
- Server: typed configuration (env and TOML), structured logging with request IDs,
  problem+json error model, extension route layout, `/.well-known/polyproto-core`,
  capabilities registry and endpoint, zstd compression, body limit and timeout.
