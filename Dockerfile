# One image for every role (api / watcher / migrate / backup); compose picks the command.
# Actions builds it and pushes it to ghcr.io/drewsum/traffic_cop (.github/workflows/release.yml).

FROM node:24-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM python:3.12-slim-bookworm
COPY --from=ghcr.io/astral-sh/uv:0.11.17 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PATH=/app/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1

# pg_dump and pg_restore for `tcop backup` and `tcop restore`, from PostgreSQL's own apt
# repository: they must be at least the server's major version (16), and Debian's are 15.
# conntrack and iproute2 for `tcop sensor` (docs/lan-traffic.md).
ADD https://www.postgresql.org/media/keys/ACCC4CF8.asc /usr/share/keyrings/pgdg.asc
RUN chmod 644 /usr/share/keyrings/pgdg.asc \
 && echo "deb [signed-by=/usr/share/keyrings/pgdg.asc] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main" > /etc/apt/sources.list.d/pgdg.list \
 && apt-get update \
 && apt-get install -y --no-install-recommends postgresql-client-16 conntrack iproute2 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app/backend
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY backend/ ./
RUN uv sync --frozen --no-dev

COPY --from=web /web/dist /app/web-dist
ENV TCOP_WEB_DIST_DIR=/app/web-dist

ARG GIT_SHA=dev
ENV TCOP_GIT_SHA=$GIT_SHA

# /geoip holds the downloaded GeoIP databases. Owned by tcop so a new named volume mounted
# there starts out writable by it (Docker copies the ownership into the empty volume).
RUN useradd --system --uid 10001 tcop && mkdir /geoip && chown tcop /geoip
USER tcop
EXPOSE 8000
CMD ["tcop", "api"]
