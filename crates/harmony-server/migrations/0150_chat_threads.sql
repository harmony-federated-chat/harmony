-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Threads, forum posts and announcement channels (chat spec v0.2 §2.18). A thread is a field of
-- a message of its channel, not a channel of its own: it shares the channel's MLS group.

CREATE TABLE chat_threads (
    id text PRIMARY KEY,
    channel_id text NOT NULL REFERENCES chat_channels (id) ON DELETE CASCADE,
    name text NOT NULL,
    owner text NOT NULL,
    -- The channel message the thread started from; gone when that message is deleted.
    origin_message_id text REFERENCES chat_messages (id) ON DELETE SET NULL,
    -- Forum posts: the post's first message (set right after the message is stored).
    first_message_id text,
    archived boolean NOT NULL DEFAULT false,
    locked boolean NOT NULL DEFAULT false,
    auto_archive_minutes integer NOT NULL DEFAULT 1440,
    last_activity_at bigint NOT NULL,
    created_at bigint NOT NULL
);
CREATE INDEX chat_threads_channel ON chat_threads (channel_id, last_activity_at DESC);
CREATE UNIQUE INDEX chat_threads_origin ON chat_threads (origin_message_id)
    WHERE origin_message_id IS NOT NULL;

-- Deleting a thread deletes its messages.
ALTER TABLE chat_messages
    ADD COLUMN thread_id text REFERENCES chat_threads (id) ON DELETE CASCADE;
CREATE INDEX chat_messages_thread ON chat_messages (thread_id, id) WHERE thread_id IS NOT NULL;

CREATE TABLE chat_thread_reads (
    thread_id text NOT NULL REFERENCES chat_threads (id) ON DELETE CASCADE,
    fid text NOT NULL,
    last_read_id text,
    PRIMARY KEY (thread_id, fid)
);

-- Existing communities get threads: CREATE_THREADS and SEND_MESSAGES_IN_THREADS (bits 26, 27)
-- for `@everyone` (the role whose id is the community's id).
UPDATE chat_roles SET permissions = permissions | 201326592 WHERE id = community_id;
