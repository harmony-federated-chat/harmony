-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A stale-leaf report the host verified (spec §4.4.6) names the device whose credential is no
-- longer valid; the next lease removes it.
ALTER TABLE chat_stale_leaves
    ADD COLUMN fid text,
    ADD COLUMN session_id text;
