-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- DM message requests (spec §3.3.1, v0.2).
--
-- A participant of a DM joins its MLS group only when they accept. Rows that exist before this
-- migration are accepted, so existing DMs keep working untouched.
ALTER TABLE chat_dm_recipients ADD COLUMN accepted boolean NOT NULL DEFAULT true;

-- Inbox items of kind `dm.request` carry the sealed first message (spec §4.3.8, §5.13).
ALTER TABLE chat_inbox ADD COLUMN channel_type text NOT NULL DEFAULT 'dm';
ALTER TABLE chat_inbox ADD COLUMN request jsonb;
ALTER TABLE chat_inbox ADD COLUMN ignored boolean NOT NULL DEFAULT false;

-- The current DM request key of each actor (the signed statement, §4.3.8).
CREATE TABLE chat_request_keys (
    fid text PRIMARY KEY,
    key_id text NOT NULL,
    issued_at bigint NOT NULL,
    statement jsonb NOT NULL
);

-- Who may send the actor a DM without a request: the setting, the per-community toggles and
-- the people the actor has agreed to hear from (spec §3.3.1).
CREATE TABLE chat_dm_settings (
    fid text PRIMARY KEY,
    dm_from text NOT NULL DEFAULT 'nobody'
);
CREATE TABLE chat_dm_community_allow (
    fid text NOT NULL,
    community_id text NOT NULL,
    allow boolean NOT NULL,
    PRIMARY KEY (fid, community_id)
);
CREATE TABLE chat_dm_consent (
    fid text NOT NULL,
    peer text NOT NULL,
    source text NOT NULL,
    created_at bigint NOT NULL,
    PRIMARY KEY (fid, peer)
);

-- Everyone who already shares a DM is in each other's consent list (existing DMs are accepted).
INSERT INTO chat_dm_consent (fid, peer, source, created_at)
SELECT a.fid, b.fid, 'migration', 0
FROM chat_dm_recipients a
JOIN chat_dm_recipients b ON a.channel_id = b.channel_id AND a.fid <> b.fid
ON CONFLICT DO NOTHING;

-- Reports of a request (spec §5.13): the item with its sealed payload, for the operator.
CREATE TABLE chat_dm_request_reports (
    id text PRIMARY KEY,
    reporter text NOT NULL,
    from_fid text NOT NULL,
    item jsonb NOT NULL,
    note text,
    created_at bigint NOT NULL
);
