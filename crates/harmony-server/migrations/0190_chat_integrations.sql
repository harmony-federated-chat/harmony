-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Webhooks and bot commands (spec §2.20). Webhook messages are plaintext to the host.
CREATE TABLE chat_webhooks (
    id text PRIMARY KEY,
    community_id text NOT NULL REFERENCES chat_communities (id) ON DELETE CASCADE,
    channel_id text NOT NULL REFERENCES chat_channels (id) ON DELETE CASCADE,
    name text NOT NULL,
    avatar_url text,
    -- SHA-256 of the secret token; the token itself is shown once.
    token_hash bytea NOT NULL,
    created_by text NOT NULL,
    created_at bigint NOT NULL
);
CREATE INDEX chat_webhooks_community ON chat_webhooks (community_id);
CREATE INDEX chat_webhooks_channel ON chat_webhooks (channel_id);

-- A webhook message is a `chat_messages` row with these set (its envelope columns are empty);
-- `webhook` is `{ name, avatar_url, content }`. No foreign key: messages outlive the webhook.
ALTER TABLE chat_messages ADD COLUMN webhook_id text;
ALTER TABLE chat_messages ADD COLUMN webhook jsonb;

-- The slash commands a bot offers in a community, as sent (a JSON array).
CREATE TABLE chat_bot_commands (
    community_id text NOT NULL REFERENCES chat_communities (id) ON DELETE CASCADE,
    bot text NOT NULL,
    commands jsonb NOT NULL,
    updated_at bigint NOT NULL,
    PRIMARY KEY (community_id, bot)
);
