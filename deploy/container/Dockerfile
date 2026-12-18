# syntax=docker/dockerfile:1
#
# Build from the repository root:
#   docker build -f deploy/container/Dockerfile -t ghcr.io/OWNER/backdrill:TAG .
# With Postgres server binaries for `type = "postgres"` checks (PGDG apt repo;
# match PG_MAJOR to the version that wrote your dumps, or newer):
#   docker build -f deploy/container/Dockerfile --build-arg WITH_POSTGRES=true \
#     --build-arg PG_MAJOR=17 -t ghcr.io/OWNER/backdrill:TAG-postgres .
#
# The image runs as an unprivileged user (uid 10001) by default. The postgres
# check needs root (it drops to the policy's run_as user, backdrill-pg, with
# runuser): run that variant with `--user 0` / runAsUser: 0, see
# deploy/kubernetes/cronjob-postgres.yaml.

# Base images are pinned by digest; Dependabot proposes updates.
FROM rust:1-bookworm@sha256:348bbd81d9ca743b08e1093f830fb4c0460cedbf34e99689bb8f68872a33efd8 AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# `backdrill init` embeds examples/policy.toml at compile time.
COPY examples ./examples
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
    && install -m 0755 target/release/backdrill /usr/local/bin/backdrill \
    && /usr/local/bin/backdrill --version

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG WITH_POSTGRES=false
ARG PG_MAJOR=17

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates restic; \
    if [ "$WITH_POSTGRES" = "true" ]; then \
        apt-get install -y --no-install-recommends postgresql-common; \
        # Binaries only: never create a cluster at install time.
        sed -ri 's/^#?\s*create_main_cluster\s*=.*/create_main_cluster = false/' \
            /etc/postgresql-common/createcluster.conf; \
        grep -q '^create_main_cluster = false' /etc/postgresql-common/createcluster.conf; \
        /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y; \
        apt-get install -y --no-install-recommends \
            "postgresql-${PG_MAJOR}" "postgresql-client-${PG_MAJOR}"; \
        test -x "/usr/lib/postgresql/${PG_MAJOR}/bin/initdb"; \
        # Dedicated unprivileged OS user for the throwaway cluster (run_as).
        useradd --system --uid 10002 --user-group --no-create-home \
            --home-dir /nonexistent --shell /usr/sbin/nologin backdrill-pg; \
    fi; \
    rm -rf /var/lib/apt/lists/*; \
    useradd --system --uid 10001 --user-group --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin backdrill; \
    install -d -m 0755 /etc/backdrill; \
    install -d -m 0700 -o backdrill -g backdrill /var/lib/backdrill; \
    # 0711: the postgres run_as user must be able to traverse the scratch dir.
    install -d -m 0711 -o backdrill -g backdrill /scratch

COPY --from=builder /usr/local/bin/backdrill /usr/local/bin/backdrill
COPY examples/policy.toml /usr/share/doc/backdrill/policy.toml
COPY LICENSE /usr/share/doc/backdrill/LICENSE

USER 10001:10001
WORKDIR /var/lib/backdrill
ENTRYPOINT ["/usr/local/bin/backdrill"]
CMD ["run", "-c", "/etc/backdrill/backdrill.toml"]
