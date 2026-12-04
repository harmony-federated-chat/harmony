-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Personal invites (kind `dm`) open a DM with the inviter and belong to no community.
ALTER TABLE chat_invites ALTER COLUMN community_id DROP NOT NULL;
ALTER TABLE chat_invites ADD COLUMN kind text NOT NULL DEFAULT 'community';
CREATE INDEX chat_invites_dm ON chat_invites (inviter) WHERE kind = 'dm';

-- Who used a personal invite, so that one person counts once.
CREATE TABLE chat_invite_uses (
    code text NOT NULL REFERENCES chat_invites (code) ON DELETE CASCADE,
    fid text NOT NULL,
    PRIMARY KEY (code, fid)
);

-- Signup tokens made at the identity provider for an invite. A token that has not expired
-- holds one of the invite's places (`max_uses`).
CREATE TABLE invite_signups (
    id bigserial PRIMARY KEY,
    code text NOT NULL,
    token_id text NOT NULL,
    created_at bigint NOT NULL,
    expires_at bigint NOT NULL
);
CREATE INDEX invite_signups_code ON invite_signups (code, expires_at);
