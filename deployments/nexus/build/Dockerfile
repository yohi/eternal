# syntax=docker/dockerfile:1
# Isolated, reproducible build of a pinned Nexus source commit for the Eternal
# systemd deployment. The image is never run as a service: its filesystem is
# exported with `--output type=local` and installed root-owned and read-only
# under <NX_BASE_DIR>/releases/<commit>/ by `eternalctl nexus install-release`.
#
# Provenance: full source commit (verified) + pinned base image digest +
# upstream package-lock.json (npm ci). Node.js is shipped with the release so
# the host runtime version is pinned with the artifact.

FROM node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS build
ARG NEXUS_REPOSITORY=https://github.com/yohi/nexus.git
ARG NEXUS_COMMIT
RUN test -n "$NEXUS_COMMIT" || (echo "NEXUS_COMMIT build argument is required" >&2; exit 1)
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git python3 make g++ \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git init -q . \
    && git fetch -q --depth 1 "$NEXUS_REPOSITORY" "$NEXUS_COMMIT" \
    && git -c advice.detachedHead=false checkout -q --detach FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "$NEXUS_COMMIT" \
    && rm -rf .git
ENV npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
RUN npm ci --ignore-scripts \
    && npm rebuild better-sqlite3 esbuild tree-sitter tree-sitter-c tree-sitter-c-sharp \
      tree-sitter-cpp tree-sitter-go tree-sitter-java tree-sitter-python tree-sitter-rust \
    && npm run build \
    && npm prune --omit=dev \
    && test -x dist/bin/nexus.js
RUN printf '{"commit":"%s","node":"%s","baseImage":"%s"}\n' \
      "$NEXUS_COMMIT" "$(node --version)" \
      "node:24-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8" \
      > /src/ETERNAL_BUILDINFO.json

FROM scratch AS export
# The target is exported as files, never run; keep any accidental image use non-root.
USER 10001:10001
COPY --from=build /usr/local/bin/node /node/bin/node
COPY --from=build /src/ETERNAL_BUILDINFO.json /ETERNAL_BUILDINFO.json
COPY --from=build /src/package.json /src/package-lock.json /app/
COPY --from=build /src/dist /app/dist
COPY --from=build /src/node_modules /app/node_modules
COPY --from=build /src/packages /app/packages
COPY --from=build /src/LICENSE /src/NOTICE /app/
