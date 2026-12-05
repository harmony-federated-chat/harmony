-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Migrations (core 12).

-- Redirects (12.2.1): one per source actor, valid for one target, confirmed by both sides.
CREATE TABLE redirects (
    source_fid text PRIMARY KEY,
    target_fid text NOT NULL,
    source_confirmed boolean NOT NULL DEFAULT false,
    target_confirmed boolean NOT NULL DEFAULT false,
    permanent boolean NOT NULL DEFAULT false,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Re-signing grants (12.3): the old actor lets the new actor re-sign messages signed with
-- the verified keys. `active` is set when the key trials passed.
CREATE TABLE resign_grants (
    old_fid text NOT NULL,
    new_fid text NOT NULL,
    allowed_keys text[] NOT NULL,
    serials bigint[] NOT NULL,
    active boolean NOT NULL DEFAULT false,
    expires_at bigint NOT NULL DEFAULT 0,
    last_commit_at bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (old_fid, new_fid)
);

-- Messages that core stores for migration (imports, and what extensions hand over). Re-signing
-- adds a row with `resigned_from` pointing at the original; the original stays.
CREATE TABLE migration_messages (
    row_id bigserial PRIMARY KEY,
    message_id text NOT NULL,
    owner_fid text NOT NULL,
    cert_serial bigint NOT NULL,
    id_cert text NOT NULL,
    signature text NOT NULL,
    content jsonb NOT NULL,
    resigned_from bigint REFERENCES migration_messages (row_id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_fid, message_id, cert_serial)
);
CREATE INDEX migration_messages_owner ON migration_messages (owner_fid, row_id);

-- RawR resources (12.6).
CREATE TABLE rawr_resources (
    id text PRIMARY KEY,
    owner_fid text NOT NULL,
    content_type text NOT NULL,
    data bytea NOT NULL,
    private boolean NOT NULL DEFAULT false,
    allowlist text[] NOT NULL DEFAULT '{}',
    denylist text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX rawr_resources_owner ON rawr_resources (owner_fid);
