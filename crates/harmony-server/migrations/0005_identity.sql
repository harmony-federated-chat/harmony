-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Serial numbers of every ID-Cert this server issues, home server and actors
-- alike (core §4.3: unique across all certificates of the server).
CREATE SEQUENCE id_cert_serial_seq AS bigint START 1;

-- The home server's own self-signed ID-Cert: a single row. The private key is
-- never stored here, it lives in the data directory (see docs/configuration.md).
CREATE TABLE server_identity (
    id smallint PRIMARY KEY CHECK (id = 1),
    serial bigint NOT NULL,
    cert_der bytea NOT NULL,
    not_before bigint NOT NULL,
    not_after bigint NOT NULL
);

-- ID-Certs issued to actor sessions (core §6.7, §9.1). A session has one
-- initial certificate and any number of renewals and rotations, so
-- (fid, session_id) is not unique, but the initial one is.
CREATE TABLE id_certs (
    serial bigint PRIMARY KEY,
    fid text NOT NULL,
    session_id text NOT NULL,
    cert_der bytea NOT NULL,
    not_before bigint NOT NULL,
    not_after bigint NOT NULL,
    initial boolean NOT NULL,
    invalidated_at bigint,
    issued_at bigint NOT NULL
);
CREATE UNIQUE INDEX id_certs_initial ON id_certs (fid, session_id) WHERE initial;
CREATE INDEX id_certs_actor ON id_certs (fid, session_id, serial);
