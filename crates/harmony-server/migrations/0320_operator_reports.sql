-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The server administrator's report inbox, and closing communities.

-- Whom a report is about, so that lists need not read `evidence`. The domain is lowercase and
-- without a port. Both hold whatever a client sent.
ALTER TABLE chat_reports
    ADD COLUMN author text
        GENERATED ALWAYS AS (evidence -> 0 -> 'envelope' ->> 'author') STORED,
    ADD COLUMN author_domain text
        GENERATED ALWAYS AS (regexp_replace(lower(split_part(
            evidence -> 0 -> 'envelope' ->> 'author', '@', 2)), ':[0-9]+$', '')) STORED;
-- The community's name as of the report, or of its deletion: reports outlive it.
ALTER TABLE chat_reports ADD COLUMN community_name text;
ALTER TABLE chat_dm_request_reports
    ADD COLUMN from_domain text
        GENERATED ALWAYS AS (regexp_replace(lower(split_part(from_fid, '@', 2)), ':[0-9]+$', '')) STORED;

-- Reports of a whole server. `domain` is lowercase and without a port.
CREATE TABLE chat_server_reports (
    id text PRIMARY KEY,
    domain text NOT NULL,
    reporter text NOT NULL,
    reason text NOT NULL,
    comment text,
    created_at bigint NOT NULL
);

-- What an administrator made of a report (`kind`: message, request or server). Without a row
-- it is open.
CREATE TABLE operator_report_states (
    kind text NOT NULL,
    id text NOT NULL,
    status text NOT NULL,
    note text,
    updated_by text NOT NULL,
    updated_at bigint NOT NULL,
    PRIMARY KEY (kind, id)
);

CREATE INDEX chat_reports_newest ON chat_reports (created_at DESC, id DESC)
    WHERE automod_rule IS NULL;
CREATE INDEX chat_reports_domain ON chat_reports (author_domain, created_at DESC, id DESC)
    WHERE automod_rule IS NULL;
CREATE INDEX chat_dm_request_reports_newest ON chat_dm_request_reports (created_at DESC, id DESC);
CREATE INDEX chat_dm_request_reports_domain
    ON chat_dm_request_reports (from_domain, created_at DESC, id DESC);
CREATE INDEX chat_server_reports_newest ON chat_server_reports (created_at DESC, id DESC);
CREATE INDEX chat_server_reports_domain
    ON chat_server_reports (domain, created_at DESC, id DESC);
CREATE INDEX chat_server_reports_reporter ON chat_server_reports (reporter, domain);

-- A closed community is served to nobody; its memberships and messages stay.
ALTER TABLE chat_communities
    ADD COLUMN closed_at bigint,
    ADD COLUMN closed_by text,
    ADD COLUMN closed_note text;
CREATE INDEX chat_communities_closed ON chat_communities (id) WHERE closed_at IS NOT NULL;
