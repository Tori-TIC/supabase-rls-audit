#!/usr/bin/env bash
# Runs supabase-rls-audit.sql the way the GitHub Action does. Also usable locally:
#   INPUT_MIGRATIONS_PATH=supabase/migrations INPUT_SCRATCH_DATABASE_URL=postgres://... bash action/run.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_SQL="${AUDIT_SQL:-$HERE/../supabase-rls-audit.sql}"

MIGRATIONS="${INPUT_MIGRATIONS_PATH:-supabase/migrations}"
LIVE_URL="${INPUT_DATABASE_URL:-}"
SCRATCH_URL="${INPUT_SCRATCH_DATABASE_URL:-}"
FAIL_ON="$(printf '%s' "${INPUT_FAIL_ON_SEVERITY:-high}" | tr '[:upper:]' '[:lower:]')"
DEFAULT_GRANTS="${INPUT_DEFAULT_GRANTS:-true}"
IMAGE="${INPUT_POSTGRES_IMAGE:-postgres:16}"
REPORT="${INPUT_REPORT_PATH:-rls-audit-report.csv}"

case "$FAIL_ON" in critical|high|medium|info|none) ;; *)
  echo "::error::fail-on-severity must be critical, high, medium, info or none (got '$FAIL_ON')"; exit 2;; esac

command -v psql >/dev/null 2>&1 || {
  echo "psql not found, installing postgresql-client"
  sudo apt-get update -qq && sudo apt-get install -y -qq postgresql-client >/dev/null; }
command -v python3 >/dev/null 2>&1 || { echo "::error::python3 is required"; exit 2; }

CID=""
cleanup() { [ -n "$CID" ] && docker rm -f "$CID" >/dev/null 2>&1 || true; }
trap cleanup EXIT

MIGRATION_ERRORS=0
MIGRATIONS_FOR_REPORT=""

if [ -n "$LIVE_URL" ]; then
  echo "::add-mask::$LIVE_URL"
  TARGET="$LIVE_URL"
  echo "Auditing the database given in database-url (read-only transaction, nothing is applied)."
else
  [ -d "$MIGRATIONS" ] || { echo "::error::migrations-path '$MIGRATIONS' is not a folder"; exit 2; }
  mapfile -t FILES < <(find "$MIGRATIONS" -maxdepth 1 -type f -name '*.sql' | LC_ALL=C sort)
  [ "${#FILES[@]}" -gt 0 ] || { echo "::error::no .sql files in '$MIGRATIONS'"; exit 2; }

  if [ -n "$SCRATCH_URL" ]; then
    echo "::add-mask::$SCRATCH_URL"
    TARGET="$SCRATCH_URL"
  else
    command -v docker >/dev/null 2>&1 || { echo "::error::Docker is not available. Pass scratch-database-url (an empty, disposable PostgreSQL) or run on an ubuntu runner."; exit 2; }
    echo "Starting a throwaway PostgreSQL ($IMAGE)"
    CID="$(docker run -d --rm -e POSTGRES_PASSWORD=audit -p 127.0.0.1::5432 "$IMAGE")"
    PORT="$(docker port "$CID" 5432/tcp | head -n1 | sed 's/.*://')"
    TARGET="postgresql://postgres:audit@127.0.0.1:${PORT}/postgres"
    for _ in $(seq 1 90); do
      # the official image restarts once after init, so wait for the second "ready"
      if [ "$(docker logs "$CID" 2>&1 | grep -c 'database system is ready to accept connections')" -ge 2 ] \
         && psql "$TARGET" -X -q -c 'select 1' >/dev/null 2>&1; then break; fi
      sleep 1
    done
    psql "$TARGET" -X -q -c 'select 1' >/dev/null 2>&1 || { echo "::error::throwaway PostgreSQL did not start"; docker logs "$CID" 2>&1 | tail -n 20; exit 2; }
  fi

  psql "$TARGET" -X -q -v ON_ERROR_STOP=1 -f "$HERE/bootstrap.sql" >/dev/null
  [ "$DEFAULT_GRANTS" = "true" ] && psql "$TARGET" -X -q -v ON_ERROR_STOP=1 -f "$HERE/default_grants.sql" >/dev/null

  echo "Applying ${#FILES[@]} migration file(s) in name order"
  for f in "${FILES[@]}"; do
    # Keep going on errors: a migration that needs something plain PostgreSQL lacks (an extension,
    # a Supabase-only schema) should not hide the findings in the rest. Errors are reported.
    errs="$(psql "$TARGET" -X -q -v ON_ERROR_STOP=0 -f "$f" 2>&1 >/dev/null | grep -E 'ERROR:' || true)"
    if [ -n "$errs" ]; then
      n="$(printf '%s\n' "$errs" | wc -l | tr -d ' ')"
      MIGRATION_ERRORS=$((MIGRATION_ERRORS + n))
      while IFS= read -r line; do
        echo "::warning file=$f::Migration statement failed to apply, so the audit may not see what it creates:$(printf '%s' "${line#*ERROR:}" | sed 's/^ *//; s/^/ /')"
      done <<< "$errs"
    fi
  done
  MIGRATIONS_FOR_REPORT="$MIGRATIONS"
fi

echo "Running the audit"
RAW="$(mktemp)"
{ printf 'begin read only;\n\\pset format csv\n'; cat "$AUDIT_SQL"; printf '\ncommit;\n'; } \
  | psql "$TARGET" -X -q -v ON_ERROR_STOP=1 > "$RAW" \
  || { echo "::error::the audit query failed (needs PostgreSQL 15 or newer)"; exit 2; }

RLS_FAIL_ON="$FAIL_ON" RLS_MIGRATION_ERRORS="$MIGRATION_ERRORS" RLS_MIGRATIONS="$MIGRATIONS_FOR_REPORT" \
RLS_REPORT="$REPORT" RLS_SHOW_LINK="${INPUT_SHOW_FIXES_LINK:-true}" \
  python3 "$HERE/report.py" "$RAW"
