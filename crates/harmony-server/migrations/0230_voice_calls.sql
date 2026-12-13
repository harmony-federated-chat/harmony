-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Records of ended DM and group-DM calls (harmony-voice §3.4), kept for the retention period
-- (90 days). Live calls are in memory: a call cannot outlive the host process.
CREATE TABLE voice_calls (
    id text PRIMARY KEY,
    channel_id text NOT NULL REFERENCES chat_channels (id) ON DELETE CASCADE,
    started_by text NOT NULL,
    started_at bigint NOT NULL,
    ended_at bigint NOT NULL,
    joined text[] NOT NULL DEFAULT '{}',
    declined text[] NOT NULL DEFAULT '{}',
    missed text[] NOT NULL DEFAULT '{}'
);

CREATE INDEX voice_calls_channel ON voice_calls (channel_id, started_at DESC, id DESC);
CREATE INDEX voice_calls_ended ON voice_calls (ended_at);
