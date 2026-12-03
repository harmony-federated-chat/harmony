-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Credentials that tie Harmony to its identity provider. A single row. The
-- secrets are never logged.
CREATE TABLE idp_config (
    id smallint PRIMARY KEY CHECK (id = 1),
    client_id text NOT NULL,
    client_secret text NOT NULL,
    scim_token text NOT NULL,
    admin_setup_done boolean NOT NULL DEFAULT false
);
