-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- What a device waiting for approval (harmony-chat §4.2.7) offers its approved devices: the
-- commitment to its comparison-code nonce, and the proof that it holds the secret of a
-- new-device link. Both base64url; the server only relays them.
ALTER TABLE chat_devices
    ADD COLUMN pairing_commitment text,
    ADD COLUMN pairing_link_proof text;
