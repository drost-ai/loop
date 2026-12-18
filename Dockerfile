# Drost Loop Customer Defense Plane (`synthesizer` + networkless `workbench`).
# Licensed under the Apache License, Version 2.0 (Copyright 2026 Trinity Cloud Inc. dba Drost).

ARG SENTRY_GIT_URL=https://github.com/drost-ai/sentry.git
ARG SENTRY_REF=main

FROM golang:1.27-bookworm AS sentry-match-build
ARG SENTRY_GIT_URL
ARG SENTRY_REF
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git clone --depth 1 --branch "${SENTRY_REF}" "${SENTRY_GIT_URL}" sentry
WORKDIR /src/sentry
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sentry-match ./cmd/sentry-match

FROM python:3.12-slim AS python-build
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir uv
ENV UV_PROJECT_ENVIRONMENT=/opt/drost-loop UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1
WORKDIR /src/loop
COPY pyproject.toml README.md LICENSE NOTICE LICENSING.md ./
COPY drost_loop ./drost_loop
RUN uv sync --no-dev --no-editable

FROM python:3.12-slim
LABEL org.opencontainers.image.title="drost-loop" \
      org.opencontainers.image.description="Drost Loop: adversarially-synthesized detections and verified runtime shields" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="Trinity Cloud Inc. dba Drost" \
      org.opencontainers.image.source="https://github.com/drost-ai/loop"

RUN apt-get update \
    && apt-get install -y --no-install-recommends jq ripgrep gawk file ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 10001 drostloop \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin synthesizer \
    && useradd --uid 10002 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin workbench \
    && mkdir -p /cases /run/workbench /var/lib/drost-loop /usr/share/licenses/drost-loop \
    && chown 10001:10001 /cases /var/lib/drost-loop && chmod 0755 /cases && chmod 0700 /var/lib/drost-loop \
    && chown 10002:10001 /run/workbench && chmod 0770 /run/workbench

COPY LICENSE NOTICE LICENSING.md /usr/share/licenses/drost-loop/
COPY --from=python-build /opt/drost-loop /opt/drost-loop
COPY --from=sentry-match-build /out/sentry-match /usr/local/bin/sentry-match
# Loop refuses a sentry-match that cannot read exact request bytes or structured v2 predicates.
RUN chmod 0755 /usr/local/bin/sentry-match \
    && /usr/local/bin/sentry-match -features | grep -q '"body_base64"' \
    && /usr/local/bin/sentry-match -features | grep -q '"body_multipart"' \
    && /usr/local/bin/sentry-match -features | grep -q '"body_encoding_dispatch"' \
    && /usr/local/bin/sentry-match -features | grep -q '"body_form"' \
    && /usr/local/bin/sentry-match -features | grep -q '"body_stream"' \
    && /usr/local/bin/sentry-match -features | grep -q '"field_length"' \
    && /usr/local/bin/sentry-match -features | grep -q '"field_negation"' \
    && /usr/local/bin/sentry-match -features | grep -q '"json_lone_surrogate"' \
    && /usr/local/bin/sentry-match -features | grep -q '"multipart_strict_boundary"' \
    && /usr/local/bin/sentry-match -features | grep -q '"path_case_insensitive"'
COPY providers.yaml /etc/drost-loop/providers.yaml

ENV PATH=/opt/drost-loop/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
ENTRYPOINT ["drost-loop"]
