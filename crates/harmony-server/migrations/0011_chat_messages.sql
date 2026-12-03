-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Envelopes of every kind (message, edit, reaction). The host never sees plaintext.
CREATE TABLE chat_messages (
    id text PRIMARY KEY,
    channel_id text NOT NULL REFERENCES chat_channels (id) ON DELETE CASCADE,
    kind text NOT NULL,
    target_id text,
    author text NOT NULL,
    session_id text NOT NULL,
    cert_serial text NOT NULL,
    group_id text NOT NULL,
    epoch bigint NOT NULL,
    nonce text NOT NULL,
    ciphertext text NOT NULL,
    client_ref text NOT NULL,
    client_ts bigint NOT NULL,
    attachment_ids jsonb NOT NULL DEFAULT '[]',
    mentioned text[] NOT NULL DEFAULT '{}',
    mention_hints jsonb,
    reaction_tag text,
    signature text NOT NULL,
    created_at bigint NOT NULL,
    UNIQUE (author, channel_id, client_ref)
);
CREATE INDEX chat_messages_channel ON chat_messages (channel_id, id);
CREATE INDEX chat_messages_target ON chat_messages (target_id) WHERE target_id IS NOT NULL;
CREATE UNIQUE INDEX chat_messages_reaction_once
    ON chat_messages (target_id, reaction_tag, author) WHERE kind = 'reaction';

CREATE TABLE chat_attachments (
    id text PRIMARY KEY,
    channel_id text NOT NULL REFERENCES chat_channels (id) ON DELETE CASCADE,
    uploader text NOT NULL,
    size bigint NOT NULL,
    sha256 text NOT NULL,
    uploaded boolean NOT NULL DEFAULT false,
    message_id text,
    created_at bigint NOT NULL
);
CREATE INDEX chat_attachments_message ON chat_attachments (message_id);

CREATE TABLE chat_read_states (
    channel_id text NOT NULL REFERENCES chat_channels (id) ON DELETE CASCADE,
    fid text NOT NULL,
    last_read_id text,
    PRIMARY KEY (channel_id, fid)
);

CREATE TABLE chat_reports (
    id text PRIMARY KEY,
    community_id text,
    channel_id text NOT NULL,
    reporter text NOT NULL,
    reason text NOT NULL,
    comment text,
    status text NOT NULL DEFAULT 'open',
    note text,
    evidence jsonb NOT NULL,
    created_at bigint NOT NULL
);
CREATE INDEX chat_reports_community ON chat_reports (community_id, status);
