-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A FID localpart that ever belonged to an actor is never given to another one: communities,
-- messages and foreign servers know people by their FID. `actor_id` is null for a name whose
-- former owner is not known; nobody gets such a name.
CREATE TABLE reserved_localparts (
    localpart text PRIMARY KEY,
    actor_id uuid,
    reserved_at timestamptz NOT NULL DEFAULT now()
);

-- Names in use now, deleted accounts included, belong to their holder.
INSERT INTO reserved_localparts (localpart, actor_id)
SELECT localpart, id FROM actors;

-- Names left behind by earlier renames. The first session under a name tells whose it was,
-- where the identity provider's subject is the external ID (the bundled Pocket ID).
INSERT INTO reserved_localparts (localpart, actor_id)
SELECT DISTINCT ON (split_part(s.actor_fid, '@', 1)) split_part(s.actor_fid, '@', 1), a.id
FROM sessions s LEFT JOIN actors a ON a.external_id = s.oidc_sub
ORDER BY split_part(s.actor_fid, '@', 1), s.issued_at
ON CONFLICT DO NOTHING;

INSERT INTO reserved_localparts (localpart)
SELECT DISTINCT split_part(fid, '@', 1) FROM id_certs
ON CONFLICT DO NOTHING;

-- Sessions of somebody who was renamed before this, under a name that another account holds
-- now, would sign in as that account.
UPDATE sessions s SET revoked_at = now()
FROM actors holder, actors own
WHERE s.revoked_at IS NULL
    AND holder.localpart = split_part(s.actor_fid, '@', 1)
    AND own.external_id = s.oidc_sub
    AND own.id <> holder.id;

-- Every path that names an actor (SCIM, bots) goes through here.
CREATE FUNCTION reserve_localpart() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.localpart = OLD.localpart THEN
            RETURN NEW;
        END IF;
    END IF;
    INSERT INTO reserved_localparts (localpart, actor_id) VALUES (NEW.localpart, NEW.id)
    ON CONFLICT DO NOTHING;
    IF NOT EXISTS (SELECT 1 FROM reserved_localparts
                   WHERE localpart = NEW.localpart AND actor_id = NEW.id) THEN
        RAISE unique_violation USING
            MESSAGE = 'localpart belongs or belonged to another account',
            CONSTRAINT = 'actors_localpart_key';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER actors_reserve_localpart BEFORE INSERT OR UPDATE OF localpart ON actors
    FOR EACH ROW EXECUTE FUNCTION reserve_localpart();
