-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Continuity (core 11). A foreign session is either an FSAT session or a baseline (BSAT) session
-- (11.2.1); `continuity` is the profile it was last told it is in (NULL: normal rules).
ALTER TABLE foreign_sessions
    ADD COLUMN token_kind text NOT NULL DEFAULT 'fsat',
    ADD COLUMN continuity text;

-- Copies of foreign actors' ID-Certs and the home server certificate that vouched for them,
-- kept when a session starts. Baseline sessions need to know a certificate that can no longer be
-- checked (11.2.1), and degraded messages need it to be resolved later (11.4).
CREATE TABLE foreign_certs (
    fid text NOT NULL,
    cert_serial text NOT NULL,
    session_id text NOT NULL,
    cert_pem text NOT NULL,
    home_pem text NOT NULL,
    saved_at bigint NOT NULL,
    PRIMARY KEY (fid, cert_serial)
);

-- The durable resolution record of every message accepted as degradedContinuity (11.4): the
-- serial of the ID-Cert and the send time, committed before the message is delivered. The
-- subject says what the record resolves, so extensions other than chat can use it.
CREATE TABLE continuity_resolutions (
    id uuid PRIMARY KEY,
    fid text NOT NULL,
    cert_serial text NOT NULL,
    subject text NOT NULL,
    subject_id text NOT NULL,
    sent_at bigint NOT NULL,
    recorded_at bigint NOT NULL,
    resolved_state text,
    resolved_at bigint
);
CREATE INDEX continuity_resolutions_open ON continuity_resolutions (fid, cert_serial)
    WHERE resolved_state IS NULL;
CREATE INDEX continuity_resolutions_subject ON continuity_resolutions (subject, subject_id);

-- The verification state (core 9.5.3) a host knows for every stored message: currentVerified
-- unless it was accepted under the availability profile (11.2.3).
ALTER TABLE chat_messages ADD COLUMN verification text NOT NULL DEFAULT 'currentVerified';
