# Extensions framework (core §13)

Every p2 extension the server serves, `harmony-chat` and `harmony-admin` included, goes
through one registry (`harmony_server::extensions::ExtensionRegistry`).

## Server

```rust
Extension::versioned("my-ext", "1.2.0", "/.p2/my-ext/v1", router)
    .depends_on("harmony-chat", "0.1")   // §13.4 syntax: 1, 1.0 or 1.0.0
    .endpoint(Endpoint::get("/.p2/my-ext/v1/ping"))
```

At startup the registry refuses (panics in `router_with`, returns `RegistryError` from
`ExtensionRegistry::new`):

- the same namespace and version twice;
- overlapping base paths (§13.5: an extension must not take over another's routes);
- a dependency that is not registered, fits no registered version, or fits only yanked versions;
- dependency cycles.

Dependencies on the core namespace are not checked (core is always there and its version
`1.0-beta.16` is not Semantic Versioning).

`GET /.p2/core/v1/capabilities` has one entry per namespace: `versions` (oldest first, yanked
excluded), `yanked` (omitted when empty) and `dependencies` by version (omitted when empty). A
yanked version (`Extension::yanked`) stays mounted: yanking only deprecates (§13.3.1).

## Client

`harmony_client::extensions::fetch` reads the response; `ServerCapabilities::negotiate(namespace,
&VersionReq)` picks the highest fitting, non-yanked version or returns an `ExtensionError`
(`Missing`, `IncompatibleVersion`, `Yanked`). `ChatClient::start` calls `chat::check_server`
first and fails with `ChatError::Extension` unless the server offers `harmony-chat` `0.1.x`.
Versions and requirements live in `harmony_core::extension` (`Version`, `VersionReq`).

## Continuity (core §11)

The continuity profiles are look-up tables an extension may extend, never narrow (§11.2). The
server has `harmony_core::continuity::Operation` for the core operations. An extension that
stores things for foreign actors decides which of its writes are "non-sensitive" (§11.2.3), and
how it marks what it accepted that way (`degradedContinuity`). To resolve such records it writes
a row in `continuity_resolutions` in the same transaction as the content and implements
`federation::continuity::Applier` for the outcome; `harmony-chat` does this for messages (see
its §9.3 and docs/spec-notes.md).
