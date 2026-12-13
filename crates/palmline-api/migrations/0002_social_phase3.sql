-- SPDX-License-Identifier: GPL-3.0-or-later
-- Palmline social, phase 3: friends, presence, invites, crews, chat,
-- moderation, the hubs' stats, sync and achievements. The tables exist
-- since 0001; this adds what their endpoints need.

-- Accounts: a global chat mute (moderation) and the opt-in switches of
-- the sync features (all off until the player turns them on).
ALTER TABLE accounts
    ADD COLUMN chat_muted_until  timestamptz,
    ADD COLUMN sync_settings     boolean NOT NULL DEFAULT false,
    ADD COLUMN sync_saves        boolean NOT NULL DEFAULT false,
    ADD COLUMN sync_achievements boolean NOT NULL DEFAULT false;

-- Friends ------------------------------------------------------------------

CREATE INDEX friend_requests_to ON friend_requests (to_id);

-- Reports and moderation ---------------------------------------------------

ALTER TABLE reports
    ADD COLUMN crew_id    bigint REFERENCES crews (id) ON DELETE SET NULL,
    ADD COLUMN session_id bigint;
CREATE INDEX reports_open ON reports (status, created_at);
CREATE INDEX reports_target ON reports (target_id);

ALTER TABLE moderation_actions DROP CONSTRAINT moderation_actions_kind_check;
ALTER TABLE moderation_actions ADD CONSTRAINT moderation_actions_kind_check
    CHECK (kind IN ('warn', 'chat_mute', 'suspend', 'ban', 'unban', 'rename', 'delete_message'));
ALTER TABLE moderation_actions ADD COLUMN report_id bigint REFERENCES reports (id) ON DELETE SET NULL;

-- Invites --------------------------------------------------------------------

ALTER TABLE invites ADD CONSTRAINT invites_state_check CHECK (state IN ('open', 'accepted', 'declined', 'revoked', 'gone'));
CREATE INDEX invites_to ON invites (to_id, state);
CREATE INDEX invites_session ON invites (session_id);
CREATE UNIQUE INDEX invites_one_open ON invites (session_id, to_id) WHERE state IN ('open', 'accepted');

-- Crews ----------------------------------------------------------------------

CREATE UNIQUE INDEX crew_invites_one ON crew_invites (crew_id, to_id);
CREATE INDEX crew_invites_to ON crew_invites (to_id);
CREATE INDEX crews_name_key_prefix ON crews (name_key text_pattern_ops);

-- The hubs' last reported counters (no account, no address).
CREATE TABLE hub_stats (
    hub_id           text PRIMARY KEY,
    boot             text NOT NULL,
    at               timestamptz NOT NULL DEFAULT now(),
    sessions         integer NOT NULL,
    seats            integer NOT NULL,
    in_bytes         bigint NOT NULL,
    out_bytes        bigint NOT NULL,
    in_datagrams     bigint NOT NULL,
    out_datagrams    bigint NOT NULL,
    binds_refused    bigint NOT NULL,
    progress_blocked bigint NOT NULL
);

-- Sync ---------------------------------------------------------------------

-- A revision counter, so a launcher asks only for what changed.
CREATE SEQUENCE settings_rev;
ALTER TABLE settings_kv ADD COLUMN rev bigint NOT NULL DEFAULT nextval('settings_rev');
CREATE INDEX settings_kv_rev ON settings_kv (account_id, rev);

-- Saves: encrypted at rest (XChaCha20-Poly1305; the nonce is kept here),
-- the version the uploading PC started from, whether the launcher
-- encrypted it itself (sync passphrase: the server cannot read it).
ALTER TABLE save_versions
    ADD COLUMN nonce            bytea,
    ADD COLUMN base_id          bigint,
    ADD COLUMN client_encrypted boolean NOT NULL DEFAULT false;
