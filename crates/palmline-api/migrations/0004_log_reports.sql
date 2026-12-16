-- SPDX-License-Identifier: GPL-3.0-or-later
-- Log reports a player's launcher sends after a session, by the player's
-- choice (no account). The zip itself lies encrypted in LOG_REPORTS_DIR
-- as <id>.bin; this row holds what the admin list shows and the hash of
-- the delete token. No address of the sender is stored, here or anywhere.

CREATE TABLE log_reports (
    id               text PRIMARY KEY,
    number           text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    launcher_version text NOT NULL DEFAULT '',
    runtime_build    text NOT NULL DEFAULT '',
    card             text NOT NULL DEFAULT '',
    exit_code        text NOT NULL DEFAULT '',
    session_secs     text NOT NULL DEFAULT '',
    size_bytes       integer NOT NULL,
    files            integer NOT NULL,
    unpacked_bytes   bigint NOT NULL,
    delete_hash      bytea NOT NULL,
    nonce            bytea NOT NULL
);

CREATE INDEX log_reports_created ON log_reports (created_at);
