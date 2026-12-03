<!--
SPDX-FileCopyrightText: 2026 Harmony contributors
SPDX-License-Identifier: Apache-2.0 OR MIT
-->

# Specification notes

Ambiguities or inconsistencies in polyproto core v1.0-beta.16, and how Harmony
reads them. Where the text allows several readings, the stricter one is used.

## §3.1 Federation IDs

- **Regular expression is a hint.** The spec says it "can be used to validate"
  FIDs and that matching "does not guarantee that the ID is valid". The regex is
  also not anchored at the start (`\b`). Harmony matches the whole string and
  additionally enforces DNS label rules: labels of 1 to 63 characters that do not
  start or end with `-`, a domain of at most 253 characters, and a port of 1 to
  65535 (the regex admits `:99999` and `:0`).
- **Case-insensitive.** Input may use upper case; it is normalised to lowercase
  on parsing so that equality and the text form are canonical.

## §3.2 Session IDs

- The sentence "Session IDs are 1-32 characters long and." is cut off. Harmony
  reads it as 1 to 32 characters, each any `IA5String` character (U+0000 to
  U+007F, control characters included).

## §3.3 polyproto Distinguished Names

- **Contradiction on `dc`.** A pDN "MUST have at least one `dc`", but if a server
  has no domain names "the `dc` field SHOULD be omitted". Harmony requires at
  least one `dc` always.
- **`dc` and the FID.** The spec says `dc` carries the domain under which the
  home server can be reached and that `UID` is the full FID, but does not say the
  two must agree. Harmony requires, for actor pDNs, that the `dc` labels equal the
  labels of the `UID`'s domain (port excluded), in the same order as written in
  the DN string.
- **Order of RDNs.** Not specified. Harmony writes `cn`, `UID`,
  `uniqueIdentifier`, other attributes, then `dc`, most specific domain label
  first (RFC 4514 order), and accepts any order when parsing.
- **OIDs.** A commented-out passage claims `UID` and `uniqueIdentifier` share one
  OID. Harmony identifies the attributes by name (`cn`, `UID`,
  `uniqueIdentifier`, `dc`, case-insensitive) in the string form; the OID mapping
  is a certificate-level concern for a later milestone.
- **Partial actor attributes.** A pDN with some but not all of `cn`, `UID` and
  `uniqueIdentifier` is rejected: it is neither a valid actor nor a valid home
  server pDN.
- The text form uses RFC 4514 syntax. Multi-valued RDNs, quoted values and
  `#`-hex values are rejected; unescaped leading and trailing spaces too.

## §3.5 Extension Namespaces

- **Scheme detection.** "When no scheme is given, HTTPS MUST be assumed" does not
  say how to tell `example.com:8443/x` (host and port) from `scheme:rest`.
  Harmony treats `prefix:` followed only by digits (and then end, `/`, `?` or
  `#`) as host and port. A genuine URI such as `tel:5551234` is therefore read as
  host `tel`, port 5551234 and rejected as an invalid port; write
  `tel:+5551234`.
- Scheme and host are lowercased (RFC 3986 §6.2.2.1); the rest is kept as given.
  `http` and `https` URIs must have an authority.

## §4.5 JSON and Canonicalization

- RFC 8785 requires I-JSON input (§3.1: no duplicate member names). Harmony
  rejects duplicates and integers beyond ±2^53, instead of letting a parser
  silently pick one value or round.
- "If the serialization of a received JSON payload does not match its JCS-canonical
  form byte-for-byte" is implemented as `canonical_json::verify`, which parses
  the payload strictly, canonicalizes it and compares bytes.
