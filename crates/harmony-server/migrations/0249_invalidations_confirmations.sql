-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Signed notices that another server's ID-Cert is invalid (core 9.2), kept over restarts.
CREATE TABLE foreign_revocations (
    fid text NOT NULL,
    cert_serial text NOT NULL,
    invalidated_at bigint NOT NULL,
    -- When the certificate runs out anyway (UNIX seconds), if known.
    expires_at bigint,
    PRIMARY KEY (fid, cert_serial)
);

-- A target's confirmation that the source has not asked for (core 12.2.1): one for each
-- target, apart from the source's own redirect.
CREATE TABLE redirect_confirmations (
    target_fid text PRIMARY KEY,
    source_fid text NOT NULL
);
CREATE INDEX redirect_confirmations_source ON redirect_confirmations (source_fid);
