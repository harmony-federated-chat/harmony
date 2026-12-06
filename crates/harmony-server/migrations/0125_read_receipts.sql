-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Visible read receipts (spec §2.10.1, v0.2). `read_at` is when the position last moved forward.
ALTER TABLE chat_read_states ADD COLUMN read_at bigint;
CREATE INDEX chat_read_states_recent ON chat_read_states (channel_id, read_at DESC);

-- The opt-out. `channel_id = ''` is the actor's setting; any other value is a per-DM override.
CREATE TABLE chat_receipt_prefs (
    fid text NOT NULL,
    channel_id text NOT NULL DEFAULT '',
    send boolean NOT NULL,
    PRIMARY KEY (fid, channel_id)
);
