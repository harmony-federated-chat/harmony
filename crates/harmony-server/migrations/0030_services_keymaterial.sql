-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The actor-scoped service table (core 7.2, 7.3): which server provides which service for an
-- actor. At most one provider per service is the primary one.
CREATE TABLE actor_services (
    actor_fid text NOT NULL,
    service text NOT NULL,
    url text NOT NULL,
    is_primary boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (actor_fid, service, url)
);
CREATE UNIQUE INDEX actor_services_primary ON actor_services (actor_fid, service) WHERE is_primary;

-- Whether the server registered its default services for the actor (once), so that an actor who
-- deletes one is not registered again.
ALTER TABLE actors ADD COLUMN services_defaulted boolean NOT NULL DEFAULT false;

-- Encrypted private identity keys (core 9.8), one per ID-Cert serial. The server cannot read them.
CREATE TABLE key_backups (
    actor_fid text NOT NULL,
    serial bigint NOT NULL,
    key_data text NOT NULL,
    encryption_algorithms text[] NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (actor_fid, serial)
);
