-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Personas (core 3.4, 8): per actor, a persona ID (never `root`, which is the actor itself),
-- its profile data and the SHA-256 hash of the secret that lets others read it (8.2).
CREATE TABLE personas (
    actor_fid text NOT NULL,
    pid text NOT NULL,
    display_name text,
    bio text,
    avatar text,
    secret_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (actor_fid, pid),
    CHECK (pid <> 'root')
);
