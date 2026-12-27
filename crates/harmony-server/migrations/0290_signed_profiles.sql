-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The profile as its actor signed it (harmony-chat §2.11.7), as JSON text so that nothing in it
-- changes; NULL while the plain fields are not the signed ones. signed_version is the highest
-- version there ever was, also when `signed` is gone.
ALTER TABLE chat_profiles ADD COLUMN signed text, ADD COLUMN signed_version bigint;
