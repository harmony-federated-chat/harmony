-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The keys that revoked more than this host keeps (harmony-chat §4.2.7): until that is settled no
-- device of the actor is approved, also if the provider does not show those revocations any more.
ALTER TABLE chat_foreign_revocations ADD COLUMN overfull jsonb NOT NULL DEFAULT '[]';
