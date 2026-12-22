-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The lease ran out without a commit or a group: its device is asked after the others, until it
-- commits to the group.
ALTER TABLE chat_leases ADD COLUMN expired boolean NOT NULL DEFAULT false;
CREATE INDEX chat_leases_device ON chat_leases (device_fid, device_session) WHERE NOT used;
