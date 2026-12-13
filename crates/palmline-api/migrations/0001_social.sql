-- SPDX-License-Identifier: GPL-3.0-or-later
-- Palmline social: the whole v1 schema. Tables of later phases (friends,
-- crews, sync, achievements, anti-cheat) are created now so that export,
-- delete and retention cover them from the start.
--
-- Rules: no IP address in any table; internal ids are never shown (the
-- public id is); every account-owned row goes when its account goes
-- (ON DELETE CASCADE), except reports about a player, which are kept
-- pseudonymised (SET NULL) for abuse handling.

-- 3.1 Accounts and login ---------------------------------------------------

CREATE TABLE accounts (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    public_id       bigint NOT NULL UNIQUE,
    display_name    text NOT NULL,
    name_key        text NOT NULL,
    -- NULL until the first change (the first one is free)
    name_changed_at timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    -- pending: signed up, recovery code not typed back yet (dropped after 1 h)
    status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'suspended', 'deleting')),
    suspended_until timestamptz,
    delete_after    timestamptz,
    -- Written only by server code paths (public lobbies, later the economy).
    level           integer NOT NULL DEFAULT 1,
    xp              bigint NOT NULL DEFAULT 0,
    active_crew_id  bigint,
    -- 'p:<n>' (a preset) or 'discord'
    avatar          text NOT NULL DEFAULT 'p:0',
    -- Discord avatar hash, kept only while avatar = 'discord'
    discord_avatar  text,
    privacy         jsonb NOT NULL DEFAULT '{}'::jsonb
);
-- A name is unique by its skeleton among accounts that hold it.
CREATE UNIQUE INDEX accounts_name_key ON accounts (name_key);
CREATE INDEX accounts_name_key_prefix ON accounts (name_key text_pattern_ops);

CREATE TABLE password_logins (
    account_id   bigint PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    login_key    text NOT NULL UNIQUE,
    hash         text NOT NULL,
    changed_at   timestamptz NOT NULL DEFAULT now(),
    failed_count integer NOT NULL DEFAULT 0,
    failed_since timestamptz,
    locked_until timestamptz
);

CREATE TABLE discord_logins (
    account_id bigint PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    discord_id text NOT NULL UNIQUE,
    linked_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE recovery_codes (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    idx        smallint NOT NULL,
    code_hash  text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz,
    UNIQUE (account_id, idx)
);

-- Sign-ups waiting for a recovery code to be typed back.
CREATE TABLE pending_signups (
    account_id    bigint PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    confirm_hash  bytea NOT NULL UNIQUE,
    confirm_index smallint NOT NULL,
    device_label  text NOT NULL,
    expires_at    timestamptz NOT NULL
);

CREATE TABLE emails (
    account_id  bigint PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    address     text NOT NULL,
    verified_at timestamptz,
    added_at    timestamptz NOT NULL DEFAULT now()
);

-- A device is one signed-in launcher: one refresh token family.
CREATE TABLE devices (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id   bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    label        text NOT NULL,
    method       text NOT NULL CHECK (method IN ('password', 'discord', 'recovery', 'signup')),
    signed_in_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz
);
CREATE INDEX devices_account ON devices (account_id);

CREATE TABLE refresh_tokens (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    device_id   bigint NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    token_hash  bytea NOT NULL UNIQUE,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    replaced_at timestamptz
);
CREATE INDEX refresh_tokens_device ON refresh_tokens (device_id);

CREATE TABLE pending_logins (
    id              text PRIMARY KEY,
    poll_hash       bytea NOT NULL,
    state_secret    text NOT NULL,
    confirm_code    text NOT NULL,
    state           text NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'done', 'needs_name', 'linked', 'failed', 'finished')),
    fail_reason     text,
    device_label    text NOT NULL,
    discord_id      text,
    discord_avatar  text,
    account_id      bigint REFERENCES accounts (id) ON DELETE CASCADE,
    link_account_id bigint REFERENCES accounts (id) ON DELETE CASCADE,
    signup_hash     bytea,
    last_poll_at    timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL
);

CREATE TABLE security_events (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    kind       text NOT NULL,
    at         timestamptz NOT NULL DEFAULT now(),
    detail     jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX security_events_account ON security_events (account_id, at);
CREATE INDEX security_events_at ON security_events (at);

-- 3.2 Social (endpoints in phase 3) ----------------------------------------

CREATE TABLE friendships (
    a     bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    b     bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    since timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (a, b),
    CHECK (a < b)
);
CREATE INDEX friendships_b ON friendships (b);

CREATE TABLE friend_requests (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    from_id    bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    to_id      bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (from_id, to_id)
);

CREATE TABLE blocks (
    blocker_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    blocked_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (blocker_id, blocked_id)
);
CREATE INDEX blocks_blocked ON blocks (blocked_id);

-- 3.4 Crews (endpoints in phase 4) -----------------------------------------

CREATE TABLE crews (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    public_id    bigint NOT NULL UNIQUE,
    name         text NOT NULL,
    name_key     text NOT NULL UNIQUE,
    tag          text NOT NULL UNIQUE,
    motto        text NOT NULL DEFAULT '',
    emblem       jsonb NOT NULL DEFAULT '{}'::jsonb,
    join_mode    text NOT NULL DEFAULT 'invite' CHECK (join_mode IN ('invite', 'request', 'open')),
    created_by   bigint REFERENCES accounts (id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    member_count integer NOT NULL DEFAULT 0
);
ALTER TABLE accounts ADD CONSTRAINT accounts_active_crew FOREIGN KEY (active_crew_id) REFERENCES crews (id) ON DELETE SET NULL;

CREATE TABLE crew_members (
    crew_id          bigint NOT NULL REFERENCES crews (id) ON DELETE CASCADE,
    account_id       bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    role             text NOT NULL CHECK (role IN ('leader', 'officer', 'member')),
    joined_at        timestamptz NOT NULL DEFAULT now(),
    chat_muted_until timestamptz,
    PRIMARY KEY (crew_id, account_id)
);
CREATE INDEX crew_members_account ON crew_members (account_id);

CREATE TABLE crew_invites (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    crew_id    bigint NOT NULL REFERENCES crews (id) ON DELETE CASCADE,
    to_id      bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    by_id      bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

CREATE TABLE crew_messages (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    crew_id    bigint NOT NULL REFERENCES crews (id) ON DELETE CASCADE,
    author_id  bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    body       text,
    created_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz,
    deleted_by bigint REFERENCES accounts (id) ON DELETE SET NULL
);
CREATE INDEX crew_messages_crew ON crew_messages (crew_id, created_at);
CREATE INDEX crew_messages_at ON crew_messages (created_at);

-- Reports: the reporter's rows go with the reporter; reports *about* a
-- deleted player are kept pseudonymised (target_id NULL) up to 180 days.
CREATE TABLE reports (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    reporter_id     bigint REFERENCES accounts (id) ON DELETE CASCADE,
    target_id       bigint REFERENCES accounts (id) ON DELETE SET NULL,
    context         text NOT NULL CHECK (context IN ('profile', 'crew_chat', 'session', 'crew')),
    crew_message_id bigint REFERENCES crew_messages (id) ON DELETE SET NULL,
    snapshot        text NOT NULL DEFAULT '',
    reason          text NOT NULL,
    note            text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    status          text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
    handled_at      timestamptz,
    action          text
);

CREATE TABLE moderation_actions (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    target_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    kind      text NOT NULL CHECK (kind IN ('warn', 'chat_mute', 'suspend', 'ban', 'unban', 'rename')),
    reason    text NOT NULL DEFAULT '',
    until     timestamptz,
    by_admin  text NOT NULL,
    at        timestamptz NOT NULL DEFAULT now()
);

-- 3.3 Sessions --------------------------------------------------------------

CREATE TABLE sessions (
    id               bigint PRIMARY KEY,
    host_id          bigint REFERENCES accounts (id) ON DELETE SET NULL,
    name             text NOT NULL,
    lobby_type       text NOT NULL CHECK (lobby_type IN ('public', 'crew', 'friends', 'private')),
    mods_allowed     boolean NOT NULL DEFAULT false,
    -- Only public lobbies count for anything global.
    rewards          boolean NOT NULL,
    crew_id          bigint REFERENCES crews (id) ON DELETE SET NULL,
    max_players      smallint NOT NULL,
    palmline_version text NOT NULL,
    protocol_version integer NOT NULL,
    game_build       text NOT NULL,
    hub              text NOT NULL,
    state            text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'live', 'ended')),
    end_reason       text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    live_at          timestamptz,
    ended_at         timestamptz
);
CREATE INDEX sessions_host ON sessions (host_id) WHERE state <> 'ended';
CREATE INDEX sessions_ended ON sessions (ended_at) WHERE state = 'ended';

-- Seats handed out by the API: one per account and session.
CREATE TABLE session_seats (
    session_id     bigint NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    peer           smallint NOT NULL,
    account_id     bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    issued_at      timestamptz NOT NULL DEFAULT now(),
    ticket_expires timestamptz NOT NULL,
    bound          boolean NOT NULL DEFAULT false,
    freed_at       timestamptz,
    PRIMARY KEY (session_id, peer),
    UNIQUE (session_id, account_id)
);

-- Who was in a session (from the hub's events); kept 30 days.
CREATE TABLE session_members (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id bigint NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    peer       smallint NOT NULL,
    joined_at  timestamptz NOT NULL DEFAULT now(),
    in_game_at timestamptz,
    left_at    timestamptz,
    why        text
);
CREATE INDEX session_members_session ON session_members (session_id);
CREATE INDEX session_members_account ON session_members (account_id);

CREATE TABLE session_bans (
    session_id bigint NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    PRIMARY KEY (session_id, account_id)
);

CREATE TABLE invites (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    session_id bigint NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    from_id    bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    to_id      bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    state      text NOT NULL DEFAULT 'open'
);

-- MP play time and stats: written only from public lobbies' progress.
CREATE TABLE play_time (
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    day        date NOT NULL,
    mp_seconds bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, day)
);

CREATE TABLE mp_stats (
    account_id      bigint PRIMARY KEY REFERENCES accounts (id) ON DELETE CASCADE,
    sessions_joined integer NOT NULL DEFAULT 0,
    sessions_hosted integer NOT NULL DEFAULT 0,
    distance_m      bigint NOT NULL DEFAULT 0,
    kills           bigint NOT NULL DEFAULT 0
);

-- The hub link: the last event taken per hub run, so a resent event is
-- applied once.
CREATE TABLE hub_cursors (
    hub_id   text NOT NULL,
    boot     text NOT NULL,
    seq      bigint NOT NULL,
    seen_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (hub_id, boot)
);

-- 9A.5 Anti-cheat and bans ---------------------------------------------------

CREATE TABLE release_builds (
    version    text PRIMARY KEY,
    protocol   integer NOT NULL,
    exe_blake3 text NOT NULL,
    manifest   jsonb NOT NULL DEFAULT '{}'::jsonb,
    signature  text,
    added_at   timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

CREATE TABLE game_builds (
    blake3    text PRIMARY KEY,
    label     text NOT NULL,
    accepted  boolean NOT NULL DEFAULT true,
    added_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE violations (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    session_id bigint,
    kind       text NOT NULL,
    weight     real NOT NULL,
    detail     jsonb NOT NULL DEFAULT '{}'::jsonb,
    at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX violations_account ON violations (account_id);
CREATE INDEX violations_at ON violations (at);

CREATE TABLE attest_results (
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    session_id bigint,
    at         timestamptz NOT NULL DEFAULT now(),
    result     text NOT NULL,
    findings   jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX attest_results_account ON attest_results (account_id);

CREATE TABLE device_hashes (
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    s1 bytea, s2 bytea, s3 bytea, s4 bytea, s5 bytea,
    seen_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX device_hashes_account ON device_hashes (account_id);

CREATE TABLE bans (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('public', 'full')),
    reason     text NOT NULL,
    evidence   jsonb NOT NULL DEFAULT '{}'::jsonb,
    until      timestamptz,
    by_admin   text NOT NULL,
    source     text NOT NULL DEFAULT 'review' CHECK (source IN ('review', 'device_match')),
    state      text NOT NULL DEFAULT 'active' CHECK (state IN ('pending', 'active', 'lifted')),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX bans_account ON bans (account_id);

CREATE TABLE ban_fingerprints (
    ban_id bigint NOT NULL REFERENCES bans (id) ON DELETE CASCADE,
    s1 bytea, s2 bytea, s3 bytea, s4 bytea, s5 bytea
);

CREATE TABLE appeals (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    ban_id      bigint NOT NULL REFERENCES bans (id) ON DELETE CASCADE,
    text        text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    state       text NOT NULL DEFAULT 'open',
    answer      text,
    answered_at timestamptz,
    by_admin    text
);

-- 13 Sync and 14 achievements (phase 4b) -----------------------------------

CREATE TABLE settings_kv (
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    scope      text NOT NULL,
    key        text NOT NULL,
    value      text NOT NULL,
    changed_at timestamptz NOT NULL,
    device     text NOT NULL,
    PRIMARY KEY (account_id, scope, key)
);

CREATE TABLE settings_history (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    scope      text NOT NULL,
    key        text NOT NULL,
    value      text NOT NULL,
    changed_at timestamptz NOT NULL,
    device     text NOT NULL
);
CREATE INDEX settings_history_key ON settings_history (account_id, scope, key);

CREATE TABLE save_versions (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id  bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    profile     text NOT NULL,
    slot        text NOT NULL,
    blake3      text NOT NULL,
    size_bytes  bigint NOT NULL,
    title       text,
    saved_at    timestamptz,
    progress    real,
    autosave    boolean NOT NULL DEFAULT false,
    device      text NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT now(),
    blob        bytea NOT NULL
);
CREATE INDEX save_versions_slot ON save_versions (account_id, profile, slot);

CREATE TABLE story_achievements (
    account_id  bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    id          text NOT NULL,
    percent     real NOT NULL,
    unlocked_at timestamptz,
    source      text NOT NULL DEFAULT 'game',
    PRIMARY KEY (account_id, id)
);

CREATE TABLE mp_achievements (
    account_id  bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    id          text NOT NULL,
    progress    real NOT NULL DEFAULT 0,
    unlocked_at timestamptz,
    PRIMARY KEY (account_id, id)
);
