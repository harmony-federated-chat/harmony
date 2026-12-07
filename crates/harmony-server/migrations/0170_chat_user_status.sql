-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Custom status and activity of an actor on this host (spec §2.19). `expires_at` mirrors the
-- custom status's expiry so housekeeping can find expired ones.
CREATE TABLE chat_user_status (
    fid text PRIMARY KEY,
    custom jsonb,
    activity jsonb,
    expires_at bigint
);
CREATE INDEX chat_user_status_expiry ON chat_user_status (expires_at) WHERE expires_at IS NOT NULL;
