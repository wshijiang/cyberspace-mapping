# syntax=docker/dockerfile:1
# Supply the separately checked-out frontend as --build-context frontend=PATH.
FROM node:26.12.0-bookworm-slim@sha256:742a0fe7320e09e0321222b68165e6ac731d30470e7ea7f98f9bfc3a6e1034fe AS frontend-builder
WORKDIR /frontend
RUN npm install --global pnpm@11.9.0
COPY --from=frontend package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc ./
RUN pnpm install --frozen-lockfile
COPY --from=frontend src ./src
COPY --from=frontend public ./public
COPY --from=frontend LICENSE ./LICENSE
COPY --from=frontend index.html login.html search.html asset.html vite.config.js jsconfig.json tailwindcss.config.js ./
RUN node --test src/utils/*.test.js && pnpm test:targets && pnpm build
RUN test -f dist/index.html && test -f dist/login.html && test -f dist/search.html && test -f dist/asset.html && test -d dist/assets
RUN printf 'node=%s\npnpm=%s\n' "$(node --version | sed 's/^v//')" "$(pnpm --version)" > /frontend/frontend-build-info

FROM rust:1.99.0-bookworm@sha256:114c7a4425406451c2866b6aafe69fe29b1b298832db1277d411ac73c82d04d6 AS rust-chef
WORKDIR /build
# Keep checks/tests runnable without large debug and incremental caches.
ENV CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
RUN rustup component add rustfmt clippy
RUN apt-get update && apt-get install -y --no-install-recommends cmake libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
RUN cargo install --locked --version 0.1.78 cargo-chef

FROM rust-chef AS rust-planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY crates ./crates
COPY examples ./examples
COPY build.rs ./
RUN cargo chef prepare --recipe-path recipe.json

FROM rust-chef AS rust-dependencies
COPY --from=rust-planner /build/recipe.json ./recipe.json
# Ordinary layers persist in the GHA mode=max cache, including compiled dependencies.
# Match each validation/build command so both test and release dependencies are warm.
RUN cargo chef cook --locked --clippy --workspace --all-targets --recipe-path recipe.json
RUN cargo chef cook --locked --workspace --all-targets --recipe-path recipe.json
RUN cargo chef cook --locked --workspace --release --recipe-path recipe.json

FROM rust-dependencies AS rust-builder
# Restore the real manifests and build script after cargo-chef's dummy project.
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY crates ./crates
COPY examples ./examples
COPY build.rs ./
ENV NM_PUBLIC_CONFIG_FIELDS_FILE=src/public_config_fields.txt
COPY docker/config.example.toml ./config.toml
COPY docker/config.example.toml ./docker/config.example.toml

COPY source/database ./source/database
COPY source/wordlists/subdomains-small.txt ./source/wordlists/subdomains-small.txt
COPY source/open_source_projects.json ./source/open_source_projects.json
COPY templates ./templates
COPY assets/fonts ./assets/fonts
COPY docs/OPEN_API.md docs/OPEN_API_MANAGEMENT.md docs/OPEN_API_IMPLEMENTATION.md ./docs/
COPY docs/open-api/openapi.json ./docs/open-api/openapi.json
COPY docs/examples/product-rules-fixtures.json ./docs/examples/product-rules-fixtures.json

# Always validate the real sources; correctness never depends on a warm cache.
RUN cargo fmt --all --check
RUN cargo clippy --locked --workspace --all-targets
RUN cargo test --locked --workspace --all-targets
RUN cargo build --locked --workspace --release && mkdir /out && install -m 0755 target/release/cyberspace-mapping-server /out/cyberspace-mapping-server
RUN printf 'rust=%s\n' "$(rustc --version | cut -d ' ' -f 2)" > /out/rust-build-info

FROM debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587 AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 curl && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 network-mapping && useradd --uid 10001 --gid 10001 --no-create-home network-mapping \
    && install -d -o 10001 -g 10001 /var/lib/cyberspace-mapping /var/lib/cyberspace-mapping/maxmind /var/lib/cyberspace-mapping/scanner-diagnostics /var/lib/cyberspace-mapping/data-import /var/lib/cyberspace-mapping/data-export /var/log/cyberspace-mapping \
    && install -d -m 0700 -o 10001 -g 10001 /var/lib/cyberspace-mapping/intel-cache \
    && install -d /opt/cyberspace-mapping /etc/cyberspace-mapping \
    && ln -s cyberspace-mapping /opt/network-mapping \
    && ln -s cyberspace-mapping /etc/network-mapping \
    && ln -s cyberspace-mapping /var/lib/network-mapping \
    && ln -s cyberspace-mapping /var/log/network-mapping
WORKDIR /opt/cyberspace-mapping
COPY --from=rust-builder /out/cyberspace-mapping-server ./bin/cyberspace-mapping-server
RUN ln -s cyberspace-mapping-server ./bin/network_mapping_server
COPY --chmod=0555 docker/healthcheck.sh ./bin/healthcheck
COPY source/database ./source/database
COPY source/open_source_projects.json ./source/open_source_projects.json
COPY templates ./templates
COPY LICENSE ./licenses/LICENSE
COPY docs/*.sql ./docs/
RUN find source/database docs -type f -name '*.sql' -print0 | sort -z | xargs -0 sha256sum > SQL-SHA256SUMS \
    && sha256sum --check SQL-SHA256SUMS
COPY assets/fonts/Noto-LICENSE.txt assets/fonts/Apache-2.0.txt ./licenses/
COPY --from=rust-builder /out/rust-build-info ./rust-build-info
USER 10001:10001
EXPOSE 9999
ENV SERVER_TLS_NAME=localhost NM_DEPLOYMENT=docker \
    NM_INTEL_LOCAL_ROOT=/var/lib/cyberspace-mapping/intel \
    NM_INTEL_CACHE_ROOT=/var/lib/cyberspace-mapping/intel-cache
# /healthz reports cached PostgreSQL/Elasticsearch readiness without diagnostics.
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 CMD ["/opt/cyberspace-mapping/bin/healthcheck"]
ENTRYPOINT ["/opt/cyberspace-mapping/bin/cyberspace-mapping-server"]
CMD ["--config-source", "env"]

FROM runtime AS server-only
USER root
ARG VERSION=development
ARG REVISION=unknown
ARG TARGETARCH
LABEL org.opencontainers.image.title="cyberspace-mapping-server" \
      org.opencontainers.image.source="https://github.com/wshijiang/network-mapping" \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.revision=$REVISION
RUN printf 'server-version=%s\nserver-commit=%s\narchitecture=%s\n' "$VERSION" "$REVISION" "$TARGETARCH" > BUILD-INFO \
    && cat rust-build-info >> BUILD-INFO \
    && rm rust-build-info
USER 10001:10001

FROM runtime AS bundled
USER root
COPY --from=frontend-builder /frontend/dist ./frontend/dist
COPY --from=frontend-builder /frontend/LICENSE ./licenses/frontend-LICENSE
COPY --from=frontend-builder /frontend/frontend-build-info ./frontend-build-info
ARG VERSION=development
ARG REVISION=unknown
ARG FRONTEND_REVISION=unknown
ARG FRONTEND_VERSION=unknown
ARG TARGETARCH
LABEL org.opencontainers.image.title="cyberspace-mapping-server" \
      org.opencontainers.image.source="https://github.com/wshijiang/network-mapping" \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.revision=$REVISION \
      io.cyberspace-mapping.frontend.revision=$FRONTEND_REVISION \
      io.cyberspace-mapping.frontend.version=$FRONTEND_VERSION
RUN printf 'server-version=%s\nserver-commit=%s\nfrontend-version=%s\nfrontend-commit=%s\narchitecture=%s\n' "$VERSION" "$REVISION" "$FRONTEND_VERSION" "$FRONTEND_REVISION" "$TARGETARCH" > BUILD-INFO \
    && cat rust-build-info frontend-build-info >> BUILD-INFO \
    && rm rust-build-info frontend-build-info
USER 10001:10001
