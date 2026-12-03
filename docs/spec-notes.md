# Spec notes

Places where the pinned spec (core v1.0-beta.16) is silent or ambiguous, and
what Harmony does about it.

## HTTP error format (§5)

Core defines no error body for HTTP responses (the gateway has close codes and
an `error` string, §10, but HTTP does not). The API documentation is the only
place it could live. Harmony uses RFC 9457 `application/problem+json` for every
error on `/.p2/` and `/.well-known/`:

```json
{
  "type": "urn:harmony:error:not_found",
  "title": "Not Found",
  "status": 404,
  "code": "not_found",
  "detail": "no such route",
  "errors": [{ "field": "name", "message": "must not be empty" }]
}
```

`code` is the machine-readable error code (a snake case enum, see
`ErrorCode`), `detail` and `errors` are optional. Internals such as SQL errors
are logged and never sent. If the API documentation later defines a format,
`ApiError` is the one place to change.

## Capabilities (§5.7)

The spec defers the payload to the API documentation and the route is not in
core.md. Harmony serves `GET /.p2/core/v1/capabilities` with

```json
{
  "capabilities": [{ "namespace": "urn:oid:1.3.6.1.4.1.61536.1.1", "versions": ["1.0-beta.16"] }],
  "endpoints": [{ "method": "GET", "path": "/.p2/core/v1/capabilities" }]
}
```

The two lists correspond to the two bullets in §5.7 (capabilities formatted per
§3.5, supported API endpoints). Versions use the spec's number without the
leading `v`.

## `.well-known` (§5.2)

- The example gives `"api": "[actual domain name]/.p2/core/"` without a scheme
  and without `v1`, while the base path in the header table is `/.p2/core/v1/`
  and §3.5 says HTTPS is assumed when a scheme is missing. Harmony writes the
  value as in the example: `host[:port]/.p2/core/`, taken from
  `HARMONY_PUBLIC_URL`. A plain-HTTP development server therefore cannot be
  described, because the scheme is lost.
- The server certificate is fetched from `[actual domain name]/.p2/core/idcert/server`
  in §5.2 point 5, but the other routes sit under `/.p2/core/v1/`. Harmony
  mounts the stub at `/.p2/core/v1/idcert/server` and answers 501 until server
  keys exist.
- `oidc_discovery` is REQUIRED but the spec does not say what a server without
  an identity provider does. Harmony answers 503 `not_configured` rather than
  inventing a value.
- The document is served with `Access-Control-Allow-Origin: *`, because
  browser clients read it cross-origin. The spec does not mention CORS.

## Compression (§5.6)

The section is an unfinished TODO. Harmony implements its TL;DR: zstd is
offered on the HTTP API, uncompressed stays available, and request bodies may
be zstd compressed. Recommended zstd levels are only relevant for the gateway,
which is not built yet; HTTP responses use the library default level.
