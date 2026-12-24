-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The sum of a person's attachment storage (chat spec 5.11.1), a person's images, and the
-- webhook pictures that the sweep of unused images reads.
CREATE INDEX chat_attachments_uploader ON chat_attachments (uploader);
CREATE INDEX chat_images_owner ON chat_images (owner);
CREATE INDEX chat_messages_webhook_avatar ON chat_messages ((webhook->>'avatar_url'))
    WHERE webhook->>'avatar_url' IS NOT NULL;
