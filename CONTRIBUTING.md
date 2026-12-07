# Contributing

## Workflow

- Develop test-first: write a failing test, then the code that makes it pass.
- Run `make check` before every commit. It runs formatting, clippy
  (`-D warnings`), `reuse lint`, all Rust tests, the database tests and the full build
  including the WASM target. The desktop and web apps have their own repositories and checks.
- Keep commits focused. Use short, imperative, conventional-style subjects, for
  example `core: parse ID-Cert extensions` or `web: add login page`.
- No DCO or CLA is required.

## Licensing

Every source file starts with an SPDX copyright line (`2026 Harmony contributors`)
and a licence identifier: `Apache-2.0 OR MIT` for the libraries,
`AGPL-3.0-or-later` for `harmony-server`. Copy the header from a
neighbouring file.

Files that cannot carry a header are listed in `REUSE.toml`. Do not copy code
from projects under an incompatible licence.

## Specification

The specification is the authority. Cite the section (for example `core §6.7`)
in code comments and tests where behaviour comes from it, and update
`docs/spec-coverage.md` when coverage changes. The chat spec itself lives in the harmony-spec repository.
