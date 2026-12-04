-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A `dm` is unique per pair of actors on a host (spec §5.6). `pair_key` holds the two FIDs,
-- sorted and joined by `|`; the partial unique index makes the check-and-insert in `POST /dms`
-- atomic. Existing duplicates keep a NULL key, except the oldest of each pair.
ALTER TABLE chat_channels ADD COLUMN pair_key text;

WITH pairs AS (
    SELECT c.id, string_agg(r.fid, '|' ORDER BY r.fid) AS key
    FROM chat_channels c
    JOIN chat_dm_recipients r ON r.channel_id = c.id
    WHERE c.type = 'dm'
    GROUP BY c.id
), first AS (
    SELECT DISTINCT ON (key) id, key FROM pairs ORDER BY key, id
)
UPDATE chat_channels c SET pair_key = first.key FROM first WHERE c.id = first.id;

CREATE UNIQUE INDEX chat_channels_dm_pair ON chat_channels (pair_key) WHERE pair_key IS NOT NULL;
