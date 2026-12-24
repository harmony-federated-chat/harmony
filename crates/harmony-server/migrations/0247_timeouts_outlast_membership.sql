-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A timeout stays with the community and the person: leaving and joining again does not end it
-- (harmony-chat §2.14). Ended ones are removed by the sweep; a deleted community takes its own.
ALTER TABLE chat_member_timeouts
    DROP CONSTRAINT chat_member_timeouts_community_id_fid_fkey,
    ADD CONSTRAINT chat_member_timeouts_community_id_fkey
        FOREIGN KEY (community_id) REFERENCES chat_communities (id) ON DELETE CASCADE;
