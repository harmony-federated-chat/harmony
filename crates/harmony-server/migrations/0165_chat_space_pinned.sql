-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The channels a user pinned in a community, in their order: `pinned` on the community's space.
ALTER TABLE chat_spaces ADD COLUMN pinned text[] NOT NULL DEFAULT '{}';
