#!/usr/bin/env bash
# Full local test run: lint, backend unit + DB integration tests, web lint and build.
# This repo is private, so nothing runs in GitHub Actions: run this before pushing (the
# pre-commit hook runs the quick part of it on every commit).
#
# DB tests use a separate `tcop_test` database in the compose `db` container, so your dev
# data is never touched. The db container is started if it isn't running.
set -euo pipefail
cd "$(dirname "$0")/.."

set -a; source ./.env; set +a

docker compose up -d --wait db >/dev/null
docker compose exec -T db psql -qtA -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -c "SELECT 1 FROM pg_database WHERE datname = 'tcop_test'" | grep -q 1 \
  || docker compose exec -T db psql -q -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "CREATE DATABASE tcop_test"

export TCOP_TEST_DATABASE_URL="postgresql+psycopg://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:${TCOP_DB_PUBLISH_PORT:-5435}/tcop_test"

(cd backend && uv run ruff check . && uv run ruff format --check . && uv run pytest -q "$@")
(cd web && npm run -s lint && npm run -s build >/dev/null)
echo "all checks passed"
