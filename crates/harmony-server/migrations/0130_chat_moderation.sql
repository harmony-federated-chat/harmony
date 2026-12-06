-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Moderation (chat spec v0.2 §2.11-§2.14): the audit log, slow mode, member timeouts and
-- auto-moderation. An existing community starts with an empty log, no slow mode, no timeouts and
-- no rules: nothing is reconstructed.

CREATE TABLE chat_audit_log (
    id text PRIMARY KEY,
    community_id text NOT NULL REFERENCES chat_communities (id) ON DELETE CASCADE,
    actor text NOT NULL,
    action text NOT NULL,
    target_type text NOT NULL,
    target_id text,
    channel_id text,
    changes jsonb,
    reason text,
    created_at bigint NOT NULL
);
CREATE INDEX chat_audit_log_community ON chat_audit_log (community_id, id DESC);
CREATE INDEX chat_audit_log_created ON chat_audit_log (created_at);

ALTER TABLE chat_channels ADD COLUMN slowmode_seconds integer NOT NULL DEFAULT 0;

-- The time of each member's last accepted message per slow-mode channel.
CREATE TABLE chat_slowmode_last (
    channel_id text NOT NULL REFERENCES chat_channels (id) ON DELETE CASCADE,
    fid text NOT NULL,
    last_at bigint NOT NULL,
    PRIMARY KEY (channel_id, fid)
);

CREATE TABLE chat_member_timeouts (
    community_id text NOT NULL,
    fid text NOT NULL,
    until bigint NOT NULL,
    set_by text NOT NULL,
    reason text,
    PRIMARY KEY (community_id, fid),
    FOREIGN KEY (community_id, fid) REFERENCES chat_members (community_id, fid) ON DELETE CASCADE
);

-- The host rules on metadata (§2.14a).
CREATE TABLE chat_automod_host (
    community_id text PRIMARY KEY REFERENCES chat_communities (id) ON DELETE CASCADE,
    rules jsonb NOT NULL,
    updated_at bigint NOT NULL
);

-- The encrypted content rules of a channel (§2.14b): an envelope the host cannot read.
CREATE TABLE chat_automod_rules (
    channel_id text PRIMARY KEY REFERENCES chat_channels (id) ON DELETE CASCADE,
    envelope jsonb NOT NULL,
    updated_by text NOT NULL,
    updated_at bigint NOT NULL
);

ALTER TABLE chat_reports ADD COLUMN automod_rule text;
