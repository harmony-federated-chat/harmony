-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Profile bio and banner (chat spec 2.11.1), the community banner, the banner of a persona, and
-- the persona certificate a DM participant presents in a DM (2.11.5). All optional.
ALTER TABLE chat_profiles ADD COLUMN bio text, ADD COLUMN banner text;
ALTER TABLE chat_communities ADD COLUMN banner text;
ALTER TABLE personas ADD COLUMN banner text;
ALTER TABLE chat_dm_recipients ADD COLUMN persona jsonb;
