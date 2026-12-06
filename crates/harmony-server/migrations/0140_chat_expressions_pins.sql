-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Custom emoji, stickers and pins (chat spec v0.2 §2.16, §2.17). The image of an emoji or
-- sticker is a public image (`chat_images`) with the same id. An existing community starts with
-- none of these.

CREATE TABLE chat_emoji (
    id text PRIMARY KEY,
    community_id text NOT NULL REFERENCES chat_communities (id) ON DELETE CASCADE,
    name text NOT NULL,
    animated boolean NOT NULL,
    mime text NOT NULL,
    size integer NOT NULL,
    created_by text NOT NULL,
    created_at bigint NOT NULL,
    UNIQUE (community_id, name)
);

CREATE TABLE chat_stickers (
    id text PRIMARY KEY,
    community_id text NOT NULL REFERENCES chat_communities (id) ON DELETE CASCADE,
    name text NOT NULL,
    description text,
    animated boolean NOT NULL,
    mime text NOT NULL,
    size integer NOT NULL,
    created_by text NOT NULL,
    created_at bigint NOT NULL,
    UNIQUE (community_id, name)
);

-- Deleting a message deletes its pin.
CREATE TABLE chat_pins (
    channel_id text NOT NULL REFERENCES chat_channels (id) ON DELETE CASCADE,
    message_id text NOT NULL REFERENCES chat_messages (id) ON DELETE CASCADE,
    pinned_by text NOT NULL,
    pinned_at bigint NOT NULL,
    PRIMARY KEY (channel_id, message_id)
);
CREATE INDEX chat_pins_recent ON chat_pins (channel_id, pinned_at DESC);
