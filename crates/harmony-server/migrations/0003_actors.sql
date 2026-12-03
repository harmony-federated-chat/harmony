-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Local actor accounts, provisioned by SCIM (core 6.2). Rows are never deleted:
-- a SCIM DELETE sets deleted_at, so a federation ID or external ID is never
-- handed to somebody else.
CREATE TABLE actors (
    -- The SCIM id.
    id uuid PRIMARY KEY,
    -- The SCIM externalId: the identity provider's stable subject, which
    -- the OIDC login maps back to the account (core 6.2.1).
    external_id text NOT NULL,
    -- The SCIM userName as the identity provider last pushed it.
    user_name text NOT NULL,
    -- The FID localpart (core 3.1), lowercase. Equals user_name, lowercased,
    -- unless a manual override is persisted (core 6.3.1).
    localpart text NOT NULL,
    -- The scope p2:core:fid:manage:persist: SCIM userName changes no longer
    -- change the localpart.
    localpart_persist boolean NOT NULL DEFAULT false,
    display_name text,
    given_name text,
    family_name text,
    -- The first (primary) email, for filtering.
    email text,
    -- All SCIM emails, as pushed.
    emails jsonb NOT NULL DEFAULT '[]',
    -- SCIM active. False: the account may not sign in.
    active boolean NOT NULL DEFAULT true,
    -- Core 6.5: pending until the first ID-Cert is issued, then active.
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active')),
    -- SCIM meta.version, also the ETag.
    version bigint NOT NULL DEFAULT 1,
    deleted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT actors_external_id_key UNIQUE (external_id),
    CONSTRAINT actors_localpart_key UNIQUE (localpart)
);
CREATE UNIQUE INDEX actors_user_name_key ON actors (lower(user_name));

CREATE TABLE groups (
    id uuid PRIMARY KEY,
    external_id text,
    display_name text NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT groups_external_id_key UNIQUE (external_id)
);

CREATE TABLE group_members (
    group_id uuid NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    actor_id uuid NOT NULL REFERENCES actors (id),
    PRIMARY KEY (group_id, actor_id)
);
CREATE INDEX group_members_actor_idx ON group_members (actor_id);
