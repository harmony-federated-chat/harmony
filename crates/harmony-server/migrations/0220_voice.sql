-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- harmony-voice (spec harmony-voice.md).

-- Server mute and deafen are stored per member and community, not per connection: they persist
-- across leaves and joins until a moderator clears them, survive leaving the community and are
-- cleared by a ban (§2.2).
CREATE TABLE voice_member_states (
    community_id text NOT NULL REFERENCES chat_communities (id) ON DELETE CASCADE,
    fid text NOT NULL,
    server_mute boolean NOT NULL DEFAULT false,
    server_deaf boolean NOT NULL DEFAULT false,
    PRIMARY KEY (community_id, fid)
);

-- A host that starts supporting harmony-voice adds CONNECT | SPEAK | VIDEO (bits 18-20) to the
-- @everyone role of existing communities once (§2.1). Admins can remove them again.
UPDATE chat_roles SET permissions = permissions | 1835008 WHERE id = community_id;
