-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The profile picture this server last sent to the bundled Pocket ID, per account. No row: it
-- never sent one (or removed it there again), so the picture at Pocket ID is left alone.
CREATE TABLE idp_pictures (
    actor_id uuid PRIMARY KEY REFERENCES actors (id),
    image text NOT NULL
);
