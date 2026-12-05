-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The persona a member presents in a community: a persona certificate (statement and signature)
-- the member signed for this community. NULL: the member shows as the root identity.
ALTER TABLE chat_members ADD COLUMN persona jsonb;
