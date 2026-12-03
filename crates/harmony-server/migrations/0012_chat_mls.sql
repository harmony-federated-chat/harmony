-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- MLS delivery service. All MLS objects are opaque base64url text to the server.

CREATE TABLE chat_key_packages (
    id bigserial PRIMARY KEY,
    fid text NOT NULL,
    session_id text NOT NULL,
    key_package text NOT NULL,
    last_resort boolean NOT NULL DEFAULT false,
    created_at bigint NOT NULL
);
CREATE INDEX chat_key_packages_device ON chat_key_packages (fid, session_id);

CREATE TABLE chat_groups (
    group_id text PRIMARY KEY,
    kind text NOT NULL,
    community_id text,
    scope_id text,
    channel_id text,
    fid text,
    epoch bigint NOT NULL DEFAULT 0,
    archived boolean NOT NULL DEFAULT false,
    group_info text NOT NULL,
    created_at bigint NOT NULL,
    last_commit_at bigint NOT NULL
);
CREATE INDEX chat_groups_scope ON chat_groups (community_id, scope_id);

-- R(g): the devices that are leaves of the group.
CREATE TABLE chat_group_members (
    group_id text NOT NULL REFERENCES chat_groups (group_id) ON DELETE CASCADE,
    fid text NOT NULL,
    session_id text NOT NULL,
    joined_epoch bigint NOT NULL,
    PRIMARY KEY (group_id, fid, session_id)
);

CREATE TABLE chat_commits (
    group_id text NOT NULL REFERENCES chat_groups (group_id) ON DELETE CASCADE,
    epoch bigint NOT NULL,
    commit text NOT NULL,
    kind text NOT NULL,
    sender_fid text NOT NULL,
    sender_session text NOT NULL,
    created_at bigint NOT NULL,
    PRIMARY KEY (group_id, epoch)
);

CREATE TABLE chat_welcomes (
    id text PRIMARY KEY,
    group_id text NOT NULL,
    epoch bigint NOT NULL,
    fid text NOT NULL,
    session_id text NOT NULL,
    welcome text NOT NULL,
    created_at bigint NOT NULL
);
CREATE INDEX chat_welcomes_device ON chat_welcomes (fid, session_id);

CREATE TABLE chat_app_messages (
    id text PRIMARY KEY,
    group_id text NOT NULL,
    epoch bigint NOT NULL,
    sender_fid text NOT NULL,
    sender_session text NOT NULL,
    rcpt_fid text NOT NULL,
    rcpt_session text NOT NULL,
    message text NOT NULL,
    acked boolean NOT NULL DEFAULT false,
    created_at bigint NOT NULL
);
CREATE INDEX chat_app_messages_rcpt ON chat_app_messages (rcpt_fid, rcpt_session, id);

-- Leases: one device is asked to create a group or to commit pending changes.
CREATE TABLE chat_leases (
    id text PRIMARY KEY,
    kind text NOT NULL, -- 'group_needed' or 'reconcile'
    group_id text,
    group_kind text,
    community_id text,
    scope_id text,
    channel_id text,
    fid text,
    device_fid text NOT NULL,
    device_session text NOT NULL,
    epoch bigint,
    adds jsonb NOT NULL DEFAULT '[]',
    removes jsonb NOT NULL DEFAULT '[]',
    rotate boolean NOT NULL DEFAULT false,
    expires_at bigint NOT NULL,
    used boolean NOT NULL DEFAULT false
);
CREATE INDEX chat_leases_group ON chat_leases (group_id);

CREATE TABLE chat_stale_leaves (
    group_id text NOT NULL,
    leaf_index integer NOT NULL,
    reporter_fid text NOT NULL,
    reporter_session text NOT NULL,
    created_at bigint NOT NULL,
    PRIMARY KEY (group_id, leaf_index)
);

CREATE TABLE chat_history_requests (
    id text PRIMARY KEY,
    channel_id text NOT NULL,
    requester_fid text NOT NULL,
    requester_session text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL
);

CREATE TABLE chat_history_entries (
    request_id text NOT NULL REFERENCES chat_history_requests (id) ON DELETE CASCADE,
    group_id text NOT NULL,
    epoch bigint NOT NULL,
    fulfilled boolean NOT NULL DEFAULT false,
    PRIMARY KEY (request_id, group_id, epoch)
);
