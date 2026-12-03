-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Reserved by the spec (§10.1): which servers' actors may join. Stored and returned only; it is
-- enforced once federation (M5) lands.
ALTER TABLE chat_communities
    ADD COLUMN federation_policy jsonb NOT NULL DEFAULT '{"mode":"open","domains":[]}';
