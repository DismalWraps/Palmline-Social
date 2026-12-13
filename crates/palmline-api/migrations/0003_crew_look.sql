-- SPDX-License-Identifier: GPL-3.0-or-later
-- A crew's look (name, tag, emblem) is locked for a while after it was
-- made and after every change (CREW_LOOK_COOLDOWN_HOURS). NULL: the crew
-- has kept the look it was made with; the lock counts from created_at.

ALTER TABLE crews ADD COLUMN look_changed_at timestamptz;
