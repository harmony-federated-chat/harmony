-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Signed revocations (harmony-chat §4.2.7) are stored in the same list as the approvals.
ALTER TABLE chat_device_approvals
    DROP CONSTRAINT chat_device_approvals_kind_check,
    ADD CONSTRAINT chat_device_approvals_kind_check
        CHECK (kind IN ('root', 'device', 'vault', 'revoke'));

-- The revocations this host accepted from the providers of foreign actors: they stay in force
-- also if the provider serves them no more. One row per actor, at most 50 revocations in it,
-- all of the root with this date.
CREATE TABLE chat_foreign_revocations (
    fid text PRIMARY KEY,
    root_issued_at bigint NOT NULL,
    revocations jsonb NOT NULL
);
