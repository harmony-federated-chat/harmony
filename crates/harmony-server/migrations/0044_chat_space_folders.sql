-- SPDX-FileCopyrightText: 2026 Harmony contributors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Folders in the space list: a folder is a space of kind `folder` with a name and a colour, and
-- community spaces name the folder they sit in.
ALTER TABLE chat_spaces
    ADD COLUMN name text,
    ADD COLUMN color text,
    ADD COLUMN folder text;
