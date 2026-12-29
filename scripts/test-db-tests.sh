#!/bin/sh
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# The database-backed tests. Needs HARMONY_TEST_DATABASE_URL pointing at a throwaway PostgreSQL
# (max_connections=1000). Run by `make test-db` (in the dev container) and by CI.
set -e
: "${HARMONY_TEST_DATABASE_URL:?set HARMONY_TEST_DATABASE_URL}"
cargo test -p harmony-server --test readyz --test repo --test idp_store --test scim --test idcert --test server_identity \
	--test bots --test server_blocks --test operator_reports --test chat_communities --test chat_messages --test chat_mls --test chat_mls_strict --test cleanup --test chat_disk_full --test chat_access --test chat_permissions --test chat_limits --test chat_approval --test chat_misc --test invite_signup --test chat_dm_invites --test chat_dm_requests --test chat_read_receipts --test chat_personas --test chat_moderation --test chat_profiles --test chat_signed_profiles --test idp_picture --test invite_preview --test chat_expressions --test chat_threads --test chat_status --test chat_presence --test chat_integrations --test chat_push \
	--test sessions_repo --test oidc_login --test federation --test federation_client --test continuity \
	--test chat_federation --test admin --test services --test personas --test keymaterial --test migration --test voice --test voice_calls --test voice_media -- --nocapture
# deactivation writes IdP credentials, so it runs after idp_store (which expects none).
cargo test -p harmony-server --test deactivation -- --nocapture
HARMONY_TEST_PORTED=1 cargo test -p harmony-server --test continuity -- --nocapture
cargo test -p harmony-client --test chat_e2e --test revoke_e2e --test chat_federation_e2e --test chat_federation_ported_e2e --test bots_devices_e2e --test services --test personas --test migration --test signed_profiles_e2e -- --nocapture
