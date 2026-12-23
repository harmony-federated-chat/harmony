-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- A vault whose key was revoked is frozen and stays readable next to the one that takes its place
-- (harmony-chat §4.9.4). An actor has any number of frozen ones and at most one in use.
ALTER TABLE chat_vault_wrappers ADD COLUMN vault_id text;
ALTER TABLE chat_vault_records ADD COLUMN vault_id text;
UPDATE chat_vault_wrappers w SET vault_id = v.vault_id FROM chat_vaults v WHERE v.fid = w.fid;
UPDATE chat_vault_records r SET vault_id = v.vault_id FROM chat_vaults v WHERE v.fid = r.fid;

ALTER TABLE chat_vault_wrappers
    DROP CONSTRAINT chat_vault_wrappers_fid_fkey,
    DROP CONSTRAINT chat_vault_wrappers_pkey;
ALTER TABLE chat_vault_records
    DROP CONSTRAINT chat_vault_records_fid_fkey,
    DROP CONSTRAINT chat_vault_records_pkey;

ALTER TABLE chat_vaults
    DROP CONSTRAINT chat_vaults_pkey,
    ADD PRIMARY KEY (fid, vault_id),
    -- The fingerprint of its approver key, if the client said so.
    ADD COLUMN approver bytea,
    ADD COLUMN frozen_at bigint,
    -- When a client said that another vault has everything that is in this frozen one.
    ADD COLUMN finished_at bigint;
CREATE UNIQUE INDEX chat_vaults_in_use ON chat_vaults (fid) WHERE frozen_at IS NULL;
CREATE INDEX chat_vaults_finished ON chat_vaults (finished_at) WHERE finished_at IS NOT NULL;

ALTER TABLE chat_vault_wrappers
    ALTER COLUMN vault_id SET NOT NULL,
    ADD PRIMARY KEY (fid, vault_id, id),
    ADD FOREIGN KEY (fid, vault_id) REFERENCES chat_vaults (fid, vault_id) ON DELETE CASCADE;
ALTER TABLE chat_vault_records
    ALTER COLUMN vault_id SET NOT NULL,
    ADD PRIMARY KEY (fid, vault_id, id),
    ADD FOREIGN KEY (fid, vault_id) REFERENCES chat_vaults (fid, vault_id) ON DELETE CASCADE;
