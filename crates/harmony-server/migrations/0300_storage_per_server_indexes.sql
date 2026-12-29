-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The storage counts per other server: what is stored by the domain, without port, of whose it
-- is. The expressions are those of the queries.
CREATE INDEX chat_images_server
    ON chat_images ((split_part(split_part(lower(owner), '@', 2), ':', 1)));
CREATE INDEX chat_attachments_server
    ON chat_attachments ((split_part(split_part(lower(uploader), '@', 2), ':', 1)));
