-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The first administrator, appointed once through ADMIN_EMAIL: the identity provider's user
-- ID, and the address it was appointed for. A single row.
CREATE TABLE server_admin (
    id smallint PRIMARY KEY CHECK (id = 1),
    user_id text NOT NULL,
    email text NOT NULL
);
