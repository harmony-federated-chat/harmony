-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The vault: an encrypted key backup the provider stores for its actors.
CREATE TABLE chat_vaults (
    fid text PRIMARY KEY,
    vault_id text NOT NULL,
    created_at bigint NOT NULL
);

CREATE TABLE chat_vault_wrappers (
    fid text NOT NULL REFERENCES chat_vaults (fid) ON DELETE CASCADE,
    id text NOT NULL,
    data jsonb NOT NULL,
    PRIMARY KEY (fid, id)
);

CREATE TABLE chat_vault_records (
    fid text NOT NULL REFERENCES chat_vaults (fid) ON DELETE CASCADE,
    id text NOT NULL,
    nonce text NOT NULL,
    ciphertext text NOT NULL,
    created_at bigint NOT NULL,
    PRIMARY KEY (fid, id)
);
