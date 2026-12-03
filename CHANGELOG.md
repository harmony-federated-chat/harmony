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
