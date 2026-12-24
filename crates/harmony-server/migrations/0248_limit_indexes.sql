-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The sum of a person's attachment storage (chat spec 5.11.1) and a person's images.
CREATE INDEX chat_attachments_uploader ON chat_attachments (uploader);
CREATE INDEX chat_images_owner ON chat_images (owner);
-- Since when nothing refers to an image (chat spec 5.12); NULL while something does.
ALTER TABLE chat_images ADD COLUMN unused_since bigint;
-- Whether anything ever referred to it: one that was never used is deleted sooner. The images
-- from before this column count as used.
ALTER TABLE chat_images ADD COLUMN was_used boolean NOT NULL DEFAULT true;
ALTER TABLE chat_images ALTER COLUMN was_used SET DEFAULT false;
