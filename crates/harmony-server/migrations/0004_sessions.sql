-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Witnessed OIDC login (core 6.1), session records (6.4.1) and the sensitive
-- action challenges (6.6). Secrets (state, authorization codes, HSATs) are
-- stored only as SHA-256 hashes.

-- One row per started login, between the authorize request and the IdP
-- callback. Consumed (deleted) by the callback.
CREATE TABLE login_attempts (
    state_hash bytea PRIMARY KEY,
    nonce text NOT NULL,
    idp_code_verifier text NOT NULL,
    redirect_uri text NOT NULL,
    client_state text,
    code_challenge text NOT NULL,
    client_hint text,
    expires_at timestamptz NOT NULL
);

-- Session records. A row without session_id/id_cert_serial is a pending
-- session (core 6.4.1). token_hash is null until the HSAT is delivered.
CREATE TABLE sessions (
    id uuid PRIMARY KEY,
    actor_fid text NOT NULL,
    oidc_iss text NOT NULL,
    oidc_sub text NOT NULL,
    oidc_sid text,
    oidc_scopes text NOT NULL DEFAULT '',
    token_hash bytea UNIQUE,
    session_id text,
    id_cert_serial bigint,
    id_cert_expires_at timestamptz,
    issued_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    client_hint text,
    initial_id_cert_issued boolean NOT NULL DEFAULT false,
    revoked_at timestamptz
);
CREATE INDEX sessions_actor_idx ON sessions (actor_fid) WHERE revoked_at IS NULL;
CREATE INDEX sessions_oidc_idx ON sessions (oidc_iss, oidc_sub) WHERE revoked_at IS NULL;

-- Authorization codes the home server hands to public clients.
CREATE TABLE auth_codes (
    code_hash bytea PRIMARY KEY,
    session_id uuid NOT NULL REFERENCES sessions (id),
    redirect_uri text NOT NULL,
    code_challenge text NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);

-- Challenge nonces (core 6.6.1). "Stored forever", so nothing deletes them.
CREATE TABLE sensitive_challenges (
    nonce text PRIMARY KEY,
    session_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz
);

-- Back-channel logout tokens already seen (OIDC Back-Channel Logout 1.0, 2.6).
CREATE TABLE backchannel_jtis (
    iss text NOT NULL,
    jti text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (iss, jti)
);
