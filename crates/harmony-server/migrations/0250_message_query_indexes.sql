-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A thread's messages were counted at every send and listing: keep the count.
ALTER TABLE chat_threads ADD COLUMN message_count bigint NOT NULL DEFAULT 0;
UPDATE chat_threads t SET message_count = m.n
    FROM (SELECT thread_id, count(*) AS n FROM chat_messages
          WHERE thread_id IS NOT NULL AND kind = 'message' GROUP BY thread_id) m
    WHERE t.id = m.thread_id;

CREATE FUNCTION chat_count_thread_messages() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- In the order of the ids: two purges at once must not lock threads crosswise.
    PERFORM 1 FROM chat_threads
        WHERE id IN (SELECT thread_id FROM changed WHERE kind = 'message')
        ORDER BY id FOR NO KEY UPDATE;
    UPDATE chat_threads t
        SET message_count = t.message_count + CASE TG_OP WHEN 'INSERT' THEN m.n ELSE -m.n END
        FROM (SELECT thread_id, count(*) AS n FROM changed
              WHERE thread_id IS NOT NULL AND kind = 'message' GROUP BY thread_id) m
        WHERE t.id = m.thread_id;
    RETURN NULL;
END $$;
CREATE TRIGGER chat_messages_counted_in AFTER INSERT ON chat_messages
    REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION chat_count_thread_messages();
CREATE TRIGGER chat_messages_counted_out AFTER DELETE ON chat_messages
    REFERENCING OLD TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION chat_count_thread_messages();

-- Unread mentions of a thread.
CREATE INDEX chat_messages_thread_mentions ON chat_messages (thread_id, id)
    WHERE thread_id IS NOT NULL AND kind = 'message' AND mentioned <> '{}';
-- The auto-moderation rate rule.
CREATE INDEX chat_messages_author_recent ON chat_messages (author, created_at)
    WHERE kind = 'message';
