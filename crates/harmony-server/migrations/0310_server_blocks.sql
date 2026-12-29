-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Other servers an administrator blocked, on top of HARMONY_FEDERATION_BLOCK. `domain` is
-- lowercase and without a port; `subdomains` covers everything below it too.
CREATE TABLE server_blocks (
    domain text PRIMARY KEY,
    subdomains boolean NOT NULL DEFAULT true,
    note text,
    created_by text NOT NULL,
    created_at bigint NOT NULL
);

-- A device of a server that was blocked: in no group until it signs in again.
ALTER TABLE chat_devices ADD COLUMN shut_out boolean NOT NULL DEFAULT false;
