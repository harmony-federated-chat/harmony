-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Web Push subscriptions and notification settings (spec §2.21).

-- One subscription per device (session) of an actor on this host.
CREATE TABLE chat_push_subscriptions (
    id text PRIMARY KEY,
    fid text NOT NULL,
    session_id text NOT NULL,
    endpoint text NOT NULL,
    p256dh text NOT NULL,
    auth text NOT NULL,
    created_at bigint NOT NULL,
    UNIQUE (fid, session_id)
);
CREATE INDEX chat_push_subscriptions_fid ON chat_push_subscriptions (fid);

-- A member's notification level and mute per community or channel (DMs are channels).
CREATE TABLE chat_notification_settings (
    fid text NOT NULL,
    scope text NOT NULL CHECK (scope IN ('community', 'channel')),
    scope_id text NOT NULL,
    community_id text,
    level text CHECK (level IN ('all', 'mentions', 'none')),
    muted_until bigint,
    PRIMARY KEY (fid, scope, scope_id)
);

-- The host's VAPID private key (P-256, 32 bytes), generated at first use. One row.
CREATE TABLE chat_push_vapid (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    secret bytea NOT NULL
);
