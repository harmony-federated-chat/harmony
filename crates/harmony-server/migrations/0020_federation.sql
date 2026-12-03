-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Foreign-server sessions (core 6.8): the FSATs this server issued to actors of
-- other servers after a key trial. Only the SHA-256 of the token is stored.
-- An ID-Cert, and so a session, has at most one active token (core 6.4).
CREATE TABLE foreign_sessions (
    id uuid PRIMARY KEY,
    fid text NOT NULL,
    domain text NOT NULL,
    session_id text NOT NULL,
    -- Decimal serial number of the ID-Cert the key trial used.
    cert_serial text NOT NULL,
    token_hash bytea NOT NULL UNIQUE,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    -- When the certificate's status was last confirmed with its home server.
    checked_at bigint NOT NULL,
    revoked_at bigint,
    revoked_reason text
);
CREATE UNIQUE INDEX foreign_sessions_active ON foreign_sessions (fid, session_id)
    WHERE revoked_at IS NULL;
CREATE INDEX foreign_sessions_cert ON foreign_sessions (fid, cert_serial)
    WHERE revoked_at IS NULL;

-- Key trial challenge strings (core 4.6): each nonce is used once.
CREATE TABLE key_trial_challenges (
    nonce text PRIMARY KEY,
    expires_at bigint NOT NULL,
    used_at bigint
);

-- Replacements of the home server's own ID-Cert (core 9.3), kept so clients
-- that were offline at the time are told when they connect.
CREATE TABLE server_cert_changes (
    id bigserial PRIMARY KEY,
    cert_pem text NOT NULL,
    old_invalid_since bigint NOT NULL,
    changed_at bigint NOT NULL
);
