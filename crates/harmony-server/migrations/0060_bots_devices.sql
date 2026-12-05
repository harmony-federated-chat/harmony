-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Automated actors (core 6.9) and the device authorization flow (core 6.10).

-- An automated actor is an account like any other (`actors` row, so ID-Certs, chat and the
-- gateway work unchanged) that a person owns. It has no identity provider login: it signs in
-- with an API key.
CREATE TABLE bots (
    -- The id of its `actors` row.
    id uuid PRIMARY KEY,
    owner_fid text NOT NULL,
    localpart text NOT NULL,
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz
);
CREATE INDEX bots_owner_idx ON bots (owner_fid) WHERE deleted_at IS NULL;

-- API keys. Only the SHA-256 hash is stored; `hint` is the last characters, to tell keys apart.
CREATE TABLE bot_keys (
    id uuid PRIMARY KEY,
    bot_id uuid NOT NULL REFERENCES bots (id),
    name text NOT NULL,
    key_hash bytea NOT NULL UNIQUE,
    hint text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX bot_keys_bot_idx ON bot_keys (bot_id);

-- The sessions a key made, so that revoking the key ends them.
CREATE TABLE bot_sessions (
    session_id uuid PRIMARY KEY REFERENCES sessions (id),
    key_id uuid NOT NULL REFERENCES bot_keys (id)
);
CREATE INDEX bot_sessions_key_idx ON bot_sessions (key_id);

-- Pending and answered device authorizations. The device code and the HSAT are stored only
-- as hashes (the HSAT of an approved flow is created when the device collects it).
CREATE TABLE device_authorizations (
    id uuid PRIMARY KEY,
    device_code_hash bytea NOT NULL UNIQUE,
    user_code text NOT NULL,
    client_hint text,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
    approved_by text,
    -- The pending session record made at approval; the device gets its HSAT.
    session_id uuid REFERENCES sessions (id),
    token_issued_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    last_poll_at timestamptz,
    poll_interval integer NOT NULL DEFAULT 5
);
-- A user code is unique among the ones still waiting.
CREATE UNIQUE INDEX device_authorizations_user_code_idx
    ON device_authorizations (user_code) WHERE status = 'pending';
