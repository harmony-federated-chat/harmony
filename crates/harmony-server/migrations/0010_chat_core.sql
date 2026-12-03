-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- harmony-chat (docs/spec/harmony-chat.md): communities, roles, members, channels.
-- FIDs are plain text (no foreign keys to actors): members can come from any server.

CREATE TABLE chat_communities (
    id text PRIMARY KEY,
    name text NOT NULL,
    description text,
    icon text,
    owner text NOT NULL,
    created_at bigint NOT NULL
);

CREATE TABLE chat_roles (
    id text PRIMARY KEY,
    community_id text NOT NULL REFERENCES chat_communities (id) ON DELETE CASCADE,
    name text NOT NULL,
    color integer,
    position integer NOT NULL,
    permissions bigint NOT NULL,
    hoist boolean NOT NULL DEFAULT false,
    mentionable boolean NOT NULL DEFAULT false
);
CREATE INDEX chat_roles_community ON chat_roles (community_id);

CREATE TABLE chat_members (
    community_id text NOT NULL REFERENCES chat_communities (id) ON DELETE CASCADE,
    fid text NOT NULL,
    nick text,
    joined_at bigint NOT NULL,
    PRIMARY KEY (community_id, fid)
);
CREATE INDEX chat_members_fid ON chat_members (fid);

CREATE TABLE chat_member_roles (
    community_id text NOT NULL,
    fid text NOT NULL,
    role_id text NOT NULL REFERENCES chat_roles (id) ON DELETE CASCADE,
    PRIMARY KEY (community_id, fid, role_id),
    FOREIGN KEY (community_id, fid) REFERENCES chat_members (community_id, fid) ON DELETE CASCADE
);

-- Community channels, categories and DMs share one table (community_id is NULL for DMs).
CREATE TABLE chat_channels (
    id text PRIMARY KEY,
    community_id text REFERENCES chat_communities (id) ON DELETE CASCADE,
    type text NOT NULL,
    name text,
    topic text,
    parent_id text,
    position integer NOT NULL DEFAULT 0,
    overwrites jsonb NOT NULL DEFAULT '[]',
    inherit_overwrites boolean NOT NULL DEFAULT true,
    group_id text,
    scope_id text,
    last_message_id text,
    owner text,
    icon text,
    created_at bigint NOT NULL
);
CREATE INDEX chat_channels_community ON chat_channels (community_id);

CREATE TABLE chat_dm_recipients (
    channel_id text NOT NULL REFERENCES chat_channels (id) ON DELETE CASCADE,
    fid text NOT NULL,
    PRIMARY KEY (channel_id, fid)
);
CREATE INDEX chat_dm_recipients_fid ON chat_dm_recipients (fid);

CREATE TABLE chat_invites (
    code text PRIMARY KEY,
    community_id text NOT NULL REFERENCES chat_communities (id) ON DELETE CASCADE,
    channel_id text,
    inviter text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint,
    max_uses integer,
    uses integer NOT NULL DEFAULT 0
);

CREATE TABLE chat_bans (
    community_id text NOT NULL REFERENCES chat_communities (id) ON DELETE CASCADE,
    fid text NOT NULL,
    reason text,
    banned_by text NOT NULL,
    created_at bigint NOT NULL,
    PRIMARY KEY (community_id, fid)
);

-- Provider side.
CREATE TABLE chat_spaces (
    fid text NOT NULL,
    key text NOT NULL,
    host text NOT NULL,
    kind text NOT NULL,
    id text NOT NULL,
    position integer NOT NULL DEFAULT 0,
    PRIMARY KEY (fid, key)
);

CREATE TABLE chat_blocks (
    fid text NOT NULL,
    blocked text NOT NULL,
    PRIMARY KEY (fid, blocked)
);

CREATE TABLE chat_profiles (
    fid text PRIMARY KEY,
    display_name text,
    avatar text,
    bot boolean NOT NULL DEFAULT false
);

CREATE TABLE chat_images (
    id text PRIMARY KEY,
    owner text NOT NULL,
    content_type text NOT NULL,
    data bytea NOT NULL,
    created_at bigint NOT NULL
);

CREATE TABLE chat_inbox (
    id text PRIMARY KEY,
    fid text NOT NULL,
    from_fid text NOT NULL,
    kind text NOT NULL,
    host text NOT NULL,
    channel_id text NOT NULL,
    created_at bigint NOT NULL
);
CREATE INDEX chat_inbox_fid ON chat_inbox (fid, id);

-- Devices (sessions) the server knows. On a provider these are its own actors' devices; on a
-- host they are also the devices of foreign members it has seen.
CREATE TABLE chat_devices (
    fid text NOT NULL,
    session_id text NOT NULL,
    client_hint text,
    keeper boolean NOT NULL DEFAULT false,
    retired boolean NOT NULL DEFAULT false,
    last_seen bigint NOT NULL,
    created_at bigint NOT NULL,
    PRIMARY KEY (fid, session_id)
);
