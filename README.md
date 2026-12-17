# palmline-social

The server side of Palmline's online play: the **session hub** and the
**social API** (accounts, login, profiles, sessions and their tickets,
friends, presence, invites, crews and their chat, and the opt-in sync of
settings, saves and achievements).

In a hub session every player's game talks only to the hub. The hub runs the
session itself (the session logic of Palmline's `palmline-net`), so no player
hosts it, no player learns another player's IP address, a session holds up
to 16 players, and the hub can check what it relays.

Status: **phase 3, local only.** The hub, the API with its Postgres database,
own accounts and Discord login (against a fake Discord), friends, presence,
session invites, crews, crew chat, moderation and the sync tables run on one
PC with Docker Compose. There is no public server yet; the launchers' social
screens follow in the next phase.

## Layout

| Crate | What it is |
|---|---|
| `crates/palmline-social-proto` | Tickets (Ed25519, checked by the hub with the public key alone), bundle minting, key files. Re-exports the frame, bundle and identity formats of `palmline-net`'s `hub` module, which the game builds from too. |
| `crates/palmline-hub` | The hub: one UDP port, sessions opened and joined by ticket, the session logic run on the server, limits, timeouts, plausibility checks, events to the API over the internal channel. Binary `palmline-hub`. |
| `crates/palmline-api` | The API (axum + Postgres): accounts, login, tokens, Discord, profiles, export and deletion, sessions and their tickets, friends, blocks and reports, the event stream and presence, invites, crews and crew chat, the word filter, settings/save/achievement sync, the hubs' internal channel. Binaries `palmline-api`, `palmline-admin` (admin command line) and `palmline-fake-discord` (development only). |
| `crates/palmline-bots` | Headless players (honest and cheating), the loopback tests, the load test. Binary `palmline-bots`. |

## Building

The session logic comes from Palmline's runtime repository (larp-rt): the
workspace expects a checkout of it, or a link to one, at `deps/larp-rt`, on
a branch that has `palmline-net`'s `hub` module.

```sh
git clone <larp-rt repository> deps/larp-rt      # or a symlink / junction to a checkout
cargo test --workspace
cargo build --release
```

## The local stack (Docker Compose)

Postgres, the API, the hub and a fake Discord on one PC. Everything the
stack writes lives in a folder **you** choose outside this repository, named
by `PALMLINE_SOCIAL_DEV`: `secrets/` (development keys and passwords) and
`pg/` (the database).

```sh
export PALMLINE_SOCIAL_DEV=/path/to/social-dev        # PowerShell: $env:PALMLINE_SOCIAL_DEV = "D:\path\to\social-dev"

# 1. Development secrets (once; refuses to overwrite).
cargo run -p palmline-api --bin palmline-admin -- dev-secrets --dir "$PALMLINE_SOCIAL_DEV/secrets"

# 2. Build and start (the larp-rt checkout comes from deps/larp-rt, or PALMLINE_LARP_RT).
docker compose up -d --build

# 3. Look.
curl http://127.0.0.1:8080/v1/meta
docker compose logs -f api hub
```

| Service | Address | |
|---|---|---|
| `api` | `http://127.0.0.1:8080` | the public API; the hubs' channel (8081) stays inside the compose network |
| `hub` | `127.0.0.1:27660/udp` | games and bots join here with bundles from the API |
| `db` | `127.0.0.1:15432` (`PALMLINE_PG_PORT`) | for tests and `palmline-admin` on the PC |
| `fake-discord` | `http://127.0.0.1:8090` | a stand-in for Discord's login, development only |

`secrets/host.env` holds the `DATABASE_URL` for programs on the PC:

```sh
set -a; . "$PALMLINE_SOCIAL_DEV/secrets/host.env"; set +a
cargo test --workspace                                  # with the database tests
cargo run -p palmline-api --bin palmline-admin -- users list
cargo run -p palmline-api --bin palmline-admin -- jobs run
docker compose down                                     # the data stays in pg/
```

Without `DATABASE_URL` the database tests are skipped with a message; the
unit tests always run.

### Without Docker

The hub alone, with tickets made by hand (no API):

```sh
palmline-hub dev-keys --dir ../social-dev
palmline-hub serve --dir ../social-dev --bind 127.0.0.1:27660
palmline-hub mint-ticket --dir ../social-dev --session 1 --peer 0 --role lead --lobby private --name Alice
palmline-hub mint-ticket --dir ../social-dev --session 1 --peer 1 --lobby private --name Bob
palmline-bots join --ticket <ticket> --mode walk
palmline-bots load --bots 16 --secs 30 --mode drive      # runs its own hub
```

A game joins with `PALMLINE_MP=hub` and `PALMLINE_MP_TICKET=<bundle>`.

## The API (v1)

JSON in and out, at most 16 KiB a request (synced settings up to 320 KiB,
save uploads up to 4 MiB as raw bytes); errors are
`{ "error": "<code>", "message": "…" }`. Signed-in calls send
`Authorization: Bearer <access token>`.

| Area | Endpoints |
|---|---|
| Server | `GET /healthz`, `GET /v1/meta` |
| Sign-up | `GET /v1/auth/register/challenge` (proof of work), `POST /v1/auth/register`, `POST /v1/auth/register/confirm` |
| Login | `POST /v1/auth/login`, `/refresh`, `/logout`, `/recover` |
| Discord | `POST /v1/auth/discord/begin`, `GET …/callback`, `POST …/poll`, `POST …/finish`; `POST /v1/me/discord/begin`, `DELETE /v1/me/discord` |
| Account | `GET`/`PATCH`/`DELETE /v1/me`, `POST /v1/me/password`, `/me/password-login`, `/me/recovery-codes`, `GET /v1/me/devices`, `DELETE /v1/me/devices/{id}`, `GET /v1/me/security`, `GET /v1/me/export` |
| Players | `GET /v1/players?name=`, `GET /v1/players/{id}`, `GET /v1/players/{id}/avatar` |
| Sessions | `POST /v1/sessions`, `GET`/`DELETE /v1/sessions/{id}`, `POST /v1/sessions/{id}/join`, `POST /v1/sessions/{id}/kick`, `POST /v1/sessions/{id}/invite`, `GET /v1/sessions/joinable` |
| Invites | `GET /v1/invites`, `POST /v1/invites/{id}/accept`, `POST /v1/invites/{id}/decline` |
| Events | `GET /v1/events` (WebSocket), `GET /v1/events/poll?after=&wait=` (long poll), `POST /v1/presence` |
| Friends | `GET /v1/friends`, `POST /v1/friends/requests`, `DELETE /v1/friends/requests/{id}`, `POST …/{id}/accept`, `POST …/{id}/decline`, `DELETE /v1/friends/{id}` |
| Blocks, reports | `GET /v1/blocks`, `PUT`/`DELETE /v1/blocks/{id}`, `POST /v1/reports` |
| Crews | `POST`/`GET /v1/crews`, `GET`/`PATCH`/`DELETE /v1/crews/{id}`, `POST /v1/crews/{id}/invites`, `POST /v1/crews/{id}/requests`, `POST /v1/crews/invites/{id}/accept`, `…/decline`, `PUT`/`DELETE /v1/crews/{id}/members/{player}`, `POST …/members/{player}/mute`, `GET`/`POST /v1/crews/{id}/messages`, `DELETE /v1/crews/{id}/messages/{mid}`, `GET /v1/me/crews`, `PUT /v1/me/active-crew` |
| Log reports | `POST /v1/log-reports` (no account), `DELETE /v1/log-reports/{id}` (with its delete token); the project's view `GET /admin/log-reports`, `GET`/`DELETE /admin/log-reports/{id}` (see **Log reports**) |
| Sync | `GET`/`PUT /v1/me/sync`; `GET`/`PUT`/`DELETE /v1/sync/settings`, `GET /v1/sync/settings/history/{scope}/{key}`; `GET`/`DELETE /v1/sync/saves`, `PUT`/`DELETE /v1/sync/saves/{profile}/{slot}`, `GET /v1/sync/saves/{profile}/{slot}/{version}`; `GET /v1/sync/achievements`, `PUT`/`DELETE /v1/sync/achievements/story` |

- **Accounts need no email.** A login ID, a password (argon2id with a
  server pepper) and a display name; a small proof of work at sign-up. Ten
  one-time recovery codes are shown once, and the player types one back to
  finish the sign-up.
- **Tokens:** access tokens live 15 minutes (an HMAC format of our own,
  checked without the database); refresh tokens live 30 days, rotate on
  every use, and a reused one ends its device.
- **The website** signs in with the same endpoints and the header
  `X-Palmline-Web: 1`. Its refresh token is never in a body: it is an
  `HttpOnly; Secure; SameSite=Strict` cookie on `/v1/auth` only, and the
  access token stays in the page's memory. An access token issued that way
  is refused for any change that comes without the header (403
  `web_header_needed`). Without the header nothing changes: the launcher
  gets its tokens in the body as before, and a cookie is ignored.
- **Discord:** the launcher opens the browser and polls; nothing listens on
  the PC. The API keeps only the Discord user ID (and the avatar hash for
  the Discord avatar, served through the API). Outgoing HTTPS goes through
  the system's `curl`, so the API links no TLS library.
- **Sessions:** `POST /v1/sessions` returns the lead's bundle,
  `…/join` a member's; the lobby type is signed in. The hub reports joins,
  leaves, kicks, violations and progress back; **only public sessions write
  play time and stats**, checked by the hub and again by the API.
- **Who may join:** a public session by its ID; a friends session as the
  host's friend, a crew session as a member of the session's crew, and any
  non-public session with an invite. Knowing a session's ID is not enough:
  to anyone else it does not exist (404). The host and seated players may
  invite; the invited player's privacy (invites from nobody, friends or
  everyone) and blocks are checked. An invite lasts 15 minutes until
  accepted, then for the session's life. `GET /v1/sessions/joinable` lists
  the friends' and crew sessions the player may join, with invites first.
- **Friends and blocks:** requests (a request back makes friends at once),
  at most 250 friends. A block works both ways: it ends the friendship and
  open requests, hides presence, and refuses invites, crew invites and
  requests; the blocked player is not told.
- **Reports:** about a player, a crew, a crew chat message or a session,
  with a reason from a fixed list; the server keeps its own copy of what
  was reported. They land in the moderation queue (`palmline-admin
  reports`).
- **Event stream:** one WebSocket per device (`hello` with the access token
  first), or the long poll with the same events. Events carry a sequence
  number; a client that fell too far behind gets `reset` and reloads.
  Kinds: `presence`, `friend_request`, `friend_added`, `friend_removed`,
  `invite`, `invite_gone`, `session`, `kicked`, `crew_update`,
  `crew_invite`, `crew_message`, `crew_message_deleted`, `notice`,
  `signed_out`.
- **Presence:** online, away and story come from the launcher (a heartbeat
  every minute or so; silent for 150 s means offline); "in session" comes
  from the hub. Friends and crew mates see it as the player's privacy
  allows (`online`: friends or nobody; "appear offline" hides it). The
  session's ID is shown only to those who may join it.
- **Crews:** names of 3 to 24 characters (unique by their skeleton, so
  look-alikes are taken), tags of 2 to 4 letters or digits, an emblem as
  JSON in the built-in editor's format (stored and checked, at most 8
  layers), open, request or invite joining, leader, officers and members,
  at most 5 crews per player, one of them active (its tag goes into
  tickets). Chat: at most 500 characters, history for 90 days, deletion by
  the writer or officers, mutes, reports, rate limits.
- **Crew look lock:** name, tag and emblem stay as they are for 7 days
  after a crew is made and after each change (several of them in one
  request count as one change); a change in that time is refused with
  `crew_look_locked` and `retry_at`, and the crew card's
  `look_editable_at` says when it opens. Motto and join mode stay free.
  Set by `CREW_LOOK_COOLDOWN_HOURS` (default 168, 0 turns it off).
- **Word filter:** empty unless `BLOCKED_WORDS_FILE` names a list; a
  starter list is in `config/blocked-words.starter.txt` (in the image at
  `/etc/palmline/blocked-words.starter.txt`). Chat words are masked, names
  with a listed word are refused.
- **Sync (opt-in per kind):** settings last writer wins per key, with a
  short history; saves are versioned per slot, encrypted at rest
  (XChaCha20-Poly1305, a key per account from `SAVE_KEY`), within a quota
  (`SAVE_QUOTA_MB`), and an upload whose base is not the newest version is
  refused with `save_conflict`, never overwriting silently. Achievements:
  story ones are merged per ID (the earliest unlock wins) and marked as
  reported by the game; online ones are granted only by the server, from
  public sessions.
- **Privacy:** the export holds every row about the account (cloud saves
  decrypted); deletion
  waits 14 days (signing in cancels it); jobs drop crew chat after 90 days,
  ended sessions after 30, security events after 90.

## Log reports

A launcher sends the logs of a session here only when its player said yes
to it (asked once in the launcher, off by default, changed under Settings →
Logs); it is independent of Social and needs no account. The launcher packs
the logs into a zip first and replaces the user's folder and name, the
computer's name, the game's folder and IP addresses in every file.

- **Upload:** `POST /v1/log-reports`, the zip as the raw body
  (`Content-Type: application/zip`), with optional headers `X-Report-Number`
  (the number the launcher shows its player, e.g. `PL-7F3A9C`),
  `X-Launcher-Version`, `X-Runtime-Build`, `X-Card`, `X-Exit-Code`,
  `X-Session-Secs` (printable ASCII, trimmed and cut to 16 to 96 signs).
  Answer 201: `{ "id": "LR-…", "delete_token": "<64 hex>", "expires_at": … }`.
- **Checks** before anything is kept: at most 1 MiB (`413 too_large`); a
  valid zip (`bad_zip`: no zip64, no parts, no encryption, stored or
  deflated only, each entry unpacked and checked against its size and CRC);
  at most 64 entries (`too_many_files`); names that are relative paths of
  plain signs ending in `.log`, `.txt`, `.json`, `.ini`, `.out` or `.err`,
  or `MANIFEST` (`bad_entry`: no `..`, no absolute paths, no other files);
  all entries together at most 32 MiB unpacked: unpacking stops there, so a
  zip bomb ends as `zip_too_big`.
- **Rate limit:** `LOG_REPORTS_PER_HOUR` (6) uploads per source address an
  hour (`429 rate_limited` with `Retry-After`). The address is held in
  memory for that only: it is not stored with the report, not written to
  the database and not logged (the API logs no client address at all).
- **Stored:** the zip encrypted (XChaCha20-Poly1305 under
  `LOG_REPORTS_KEY`, bound to the report's id) as
  `<LOG_REPORTS_DIR>/<id>.bin`, and a row in `log_reports`: id, report
  number, time, launcher version, runtime build, card, exit code, session
  length, sizes, file count and the SHA-256 of the delete token. Nothing
  else, no account.
- **Deletion:** `DELETE /v1/log-reports/{id}` with
  `Authorization: Bearer <delete token>` (204; a wrong token or an unknown
  id is 404). A background task deletes reports older than
  `LOG_REPORTS_RETENTION_DAYS` (30), and files no row knows.
- **The project's view:** with `LOG_REPORTS_ADMIN_TOKEN` set (at least 32
  characters, from the environment or `LOG_REPORTS_ADMIN_TOKEN_FILE`;
  never in the repository), `GET /admin/log-reports` lists the newest 500
  (date, id, number, launcher version, build, card, exit code, sizes) as
  JSON, `GET /admin/log-reports/{id}` downloads one zip and
  `DELETE /admin/log-reports/{id}` removes one, each with
  `Authorization: Bearer <admin token>`. Without the token these paths do
  not exist (404). A player who asks for deletion by report number: find
  the id by its `number` in the list and delete it.
- **Off** without `LOG_REPORTS_DIR`: uploads get `503 log_reports_off`, and
  `/v1/meta` says `"log_reports": false`.

```sh
curl -s -H "Authorization: Bearer $LOG_REPORTS_ADMIN_TOKEN" http://127.0.0.1:8080/admin/log-reports
curl -s -H "Authorization: Bearer $LOG_REPORTS_ADMIN_TOKEN" -o report.zip http://127.0.0.1:8080/admin/log-reports/LR-…
```

In the compose stack the reports lie in `$PALMLINE_SOCIAL_DEV/log-reports`
(mounted at `/data/log-reports`); `palmline-admin dev-secrets` writes a
development `LOG_REPORTS_ADMIN_TOKEN` into `secrets/api.env` (an older
`api.env` has none: add the line by hand, any 64 hex digits). On a server,
the folder must be writable by the API's user (uid 10001 in the image);
keep it out of backups that are kept longer than 30 days.

| Variable | Meaning | Default |
|---|---|---|
| `LOG_REPORTS_DIR` | the folder of the encrypted reports; unset: log reports are off | off |
| `LOG_REPORTS_ADMIN_TOKEN` / `LOG_REPORTS_ADMIN_TOKEN_FILE` | the admin view's token (at least 32 characters) | none: no admin view |
| `LOG_REPORTS_KEY` | 64 hex digits: the at-rest key | derived from `PASSWORD_PEPPER` |
| `LOG_REPORTS_RETENTION_DAYS` | days a report is kept | 30 |
| `LOG_REPORTS_PER_HOUR` | uploads per address an hour (0: no limit) | 6 |

## Admin

`palmline-admin` runs where the database is reachable (`DATABASE_URL`):
`users list|show`, `suspend`, `unsuspend`, `ban --kind public|full`,
`unban`, `bans list`, `warn`, `mute`, `reports list|show|close|act`,
`delete-message`, `hubs list`, `builds list|add|revoke` (a stub),
`jobs run`, `migrate`, `dev-secrets`. Bans are set by a person; the running
hubs are told through the API, and players get a `notice` (or
`signed_out`) on their event stream.

```sh
palmline-admin reports list                          # the open queue
palmline-admin reports act 12 mute --minutes 60 --reason "spam in crew chat"
palmline-admin reports act 13 ban --kind public --days 7 --reason cheating
```

## How a session works

1. The API (or, in development, `mint-ticket`) makes a **bundle** per seat: the hub's address, the lobby type, the seat,
   the player's name and crew tag, a signed **ticket** and a netcode
   **connect token** whose user data carries the player's account and name.
2. The game sends `BIND` with the ticket (padded to 300 bytes). The hub
   checks the signature, expiry and single use, binds the address to the
   seat and answers `BIND_OK` with a rebind key. The lead's ticket opens the
   session; members wait until it is open.
3. The game's netcode packets travel in `DATA` frames. The hub hands them to
   the session logic under a virtual address (`[fd50:6c6d::<seat>]:1`); the
   real address never leaves the hub's memory and is never logged.
4. If the game's address changes (NAT, network switch), it sends `REBIND`,
   signed with its key; the seat moves without a new ticket.
5. A seat silent for 10 s is dropped; a session without seats for 30 s
   closes. The lead's clock and weather go to everyone; the session outlives
   the lead.

## Lobby types

`public`, `crew`, `friends`, `private`, signed into the ticket. **Only public
lobbies count for anything global** (account level, XP, money, goods, the
stock exchange, stats, achievements); the others keep their own local state.
The hub reports progress only for public sessions, and runs its plausibility
checks (speed per motion and vehicle class, teleports without a reason the
server knows; refused states are not relayed; repeated violations kick) only
there: in the other lobbies the host may allow mods.

## Security notes

- No answer to an unknown sender is larger than what it sent, and it gets at
  most one refusal every 5 seconds.
- Rate limits per seat (datagrams and bytes), on signature checks, sessions
  and bound addresses; the session logic adds its message limits.
- Development keys are made at run time into a folder you choose; never
  commit them (`*.secret` and `.env` are ignored).
- No table stores an IP address (log reports included). The API keeps
  client addresses in memory for its rate limits only; the hub keeps them in
  memory to reach the games.

## Licence

GPL-3.0-or-later (see `LICENSE`). Dependencies are MIT, BSD, ISC, Zlib or
dual MIT/Apache-2.0 (taken under MIT); see `deny.toml`.
