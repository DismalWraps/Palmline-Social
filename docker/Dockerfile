# syntax=docker/dockerfile:1
# Images for the local development stack (docker-compose.yml): the API
# (with palmline-admin and the fake Discord) and the hub. The session
# logic comes from a larp-rt checkout passed as the build context "larp".

FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY --from=larp Cargo.toml deps/larp-rt/Cargo.toml
COPY --from=larp crates/palmline-net deps/larp-rt/crates/palmline-net
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY patches patches
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p palmline-api -p palmline-hub \
 && mkdir /out \
 && cp target/release/palmline-api target/release/palmline-admin target/release/palmline-fake-discord target/release/palmline-hub /out/

FROM debian:bookworm-slim AS runtime
# curl: the API's outgoing HTTPS to Discord (no TLS library is linked).
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 palmline
COPY --from=build /out/ /usr/local/bin/
# The word filter's starter list (used only if BLOCKED_WORDS_FILE names it).
COPY config/blocked-words.starter.txt /etc/palmline/blocked-words.starter.txt
USER palmline

FROM runtime AS hub
ENTRYPOINT ["palmline-hub"]

FROM runtime AS api
ENTRYPOINT ["palmline-api"]
