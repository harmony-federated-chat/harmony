-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The move statement the source signed with its redirect (harmony-chat 8.4), handed to the
-- confirmed target.
ALTER TABLE redirects ADD COLUMN statement jsonb;
