-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Device approval (harmony-chat §4.2.7). `approved`: the actor's approval statements have a
-- chain to this session (checked by this server; on a host, for foreign devices, fetched from
-- their provider). `legacy`: the device existed before approvals; it keeps its place in the
-- groups it is in, but is added to no new group until approved (by migration or a prompt).
ALTER TABLE chat_devices
    ADD COLUMN approved boolean NOT NULL DEFAULT false,
    ADD COLUMN legacy boolean NOT NULL DEFAULT false,
    ADD COLUMN approval_checked_at bigint NOT NULL DEFAULT 0;
UPDATE chat_devices SET legacy = true;

-- The signed approval statements of local actors, as their devices posted them (JCS text).
CREATE TABLE chat_device_approvals (
    id bigserial PRIMARY KEY,
    fid text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('root', 'device', 'vault')),
    session_id text,
    statement text NOT NULL,
    signature_hash bytea NOT NULL,
    issued_at bigint NOT NULL,
    created_at bigint NOT NULL,
    UNIQUE (fid, signature_hash)
);
CREATE INDEX chat_device_approvals_fid ON chat_device_approvals (fid, id);

-- How a session signed in, for the new-sign-in notice: `browser` (passkey or emailed code at
-- the identity provider), `device_flow` (approved by another device; `sign_in_approver` names
-- its session record), `new_device_link` (a link the user made on a device, which
-- `sign_in_approver` names), `admin_link` (an administrator's link was outstanding), `bot`.
ALTER TABLE sessions
    ADD COLUMN sign_in_method text,
    ADD COLUMN sign_in_approver uuid;

-- One-time login links made through Harmony (`admin`: by an administrator for a user; `own`:
-- by a user for a new device). The first sign-in of the person while one is outstanding is
-- attributed to it. Users see the administrator links in Settings, Sessions.
CREATE TABLE login_links (
    id uuid PRIMARY KEY,
    oidc_sub text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('admin', 'own')),
    created_by text NOT NULL,
    created_by_session uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    session_record uuid
);
CREATE INDEX login_links_sub_idx ON login_links (oidc_sub, created_at);
