-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Web Push deliveries waiting for a retry (spec §2.21.6): they survive a restart and end at
-- their expiry (created + TTL).
CREATE TABLE chat_push_jobs (
    id text PRIMARY KEY,
    sub_id text NOT NULL REFERENCES chat_push_subscriptions (id) ON DELETE CASCADE,
    payload bytea NOT NULL,
    urgent boolean NOT NULL,
    topic text NOT NULL,
    -- Attempts made so far.
    attempt integer NOT NULL,
    next_attempt_at bigint NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL
);
CREATE INDEX chat_push_jobs_due ON chat_push_jobs (next_attempt_at);
