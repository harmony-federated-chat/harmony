-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The newest open sign-ins and key trials are kept when there are too many: find the rest
-- without sorting the table.
CREATE INDEX login_attempts_expires_at ON login_attempts (expires_at);
CREATE INDEX key_trial_challenges_open ON key_trial_challenges (expires_at) WHERE used_at IS NULL;
