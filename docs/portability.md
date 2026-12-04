<!--
SPDX-FileCopyrightText: 2026 Harmony contributors
SPDX-License-Identifier: Apache-2.0 OR MIT
-->

# Portability of the clients

The SDK (`harmony-client`) and the desktop app (`harmony-desktop`) are written to stay easy to
port to Windows and macOS. Harmony ships no builds for them yet; this is what keeps the door open.

## Rules

- Platform-specific code sits behind `cfg(...)` with a fallback for every other platform.
  No bare `std::os::unix`, no `xdg-open`, no hard-coded `/home` paths.
- Opening files and addresses: the `open` crate. Data and Downloads folders: `dirs`.
- Keychain: `keyring` with the Secret Service on Linux, `apple-native` on macOS and
  `windows-native` on Windows (target-specific dependencies in `crates/harmony-desktop/Cargo.toml`).
- File dialogs: `rfd` (XDG portal on Linux, native dialogs elsewhere).
- New client dependencies must build on all three systems.

## Checks

- Windows: `make check-windows` (part of `make check`) runs
  `cargo check -p harmony-desktop -p harmony-client --target x86_64-pc-windows-gnu` in the dev
  container, which has mingw and the Rust target. It type-checks only: nothing is linked or run,
  so no C code is compiled for Windows and the Windows SDK isn't needed. A real Windows
  build (`cargo build`) would additionally need mingw to compile the C parts of the crypto
  dependencies (aws-lc-rs, ring) and has not been tried.
- macOS: there is no check, because compiling for `*-apple-darwin` needs the Apple SDK, which
  can't be redistributed in a container. Until a Mac (or a CI runner with one) is available, macOS
  support rests on the rules above. Known unknowns: the `apple-native` keyring backend, the
  `rfd` native dialogs and `iced`'s macOS window settings are untested here.
