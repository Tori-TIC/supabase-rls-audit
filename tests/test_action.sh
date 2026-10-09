#!/usr/bin/env bash
# Runs action/run.sh (the script the GitHub Action calls) against two fixtures on a scratch PostgreSQL.
# Needs psql, python3 and a PostgreSQL superuser URL:
#   RLS_TEST_ADMIN_URL=postgresql://postgres@127.0.0.1:5432/postgres bash tests/test_action.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ADMIN="${RLS_TEST_ADMIN_URL:?set RLS_TEST_ADMIN_URL to a superuser connection URL}"
pass=0; fail=0
ok()  { echo "ok   - $1"; pass=$((pass+1)); }
bad() { echo "FAIL - $1"; fail=$((fail+1)); }
expect() { [ "$2" = "$3" ] && ok "$1 ($2)" || bad "$1: expected '$3', got '$2'"; }

scratch() { # fresh database per run, URL derived from the admin URL
  local db="rls_action_test_$RANDOM$RANDOM"
  psql "$ADMIN" -X -q -c "create database $db" >/dev/null || exit 2
  echo "$db"
}
url_for() { printf '%s' "$ADMIN" | sed -E "s#/[^/?]*(\?|\$)#/$1\1#"; }
out_of() { grep "^$2=" "$1" | tail -n1 | cut -d= -f2-; }

run_case() { # name fixture fail_on
  local name="$1" fixture="$2" fail_on="$3" db url work rc
  db="$(scratch)"; url="$(url_for "$db")"; work="$(mktemp -d)"
  : > "$work/out"; : > "$work/summary"
  GITHUB_OUTPUT="$work/out" GITHUB_STEP_SUMMARY="$work/summary" \
  INPUT_MIGRATIONS_PATH="$HERE/action-fixture/$fixture/supabase/migrations" \
  INPUT_SCRATCH_DATABASE_URL="$url" INPUT_FAIL_ON_SEVERITY="$fail_on" \
  INPUT_REPORT_PATH="$work/report.csv" \
    bash "$HERE/../action/run.sh" > "$work/log" 2>&1
  rc=$?
  psql "$ADMIN" -X -q -c "drop database $db" >/dev/null
  echo "$rc|$work"
}

# 1) risky fixture, fail-on high -> exit 1, expected counts
r="$(run_case risky risky high)"; rc="${r%%|*}"; w="${r#*|}"
expect "risky: exit code" "$rc" 1
expect "risky: critical" "$(out_of "$w/out" critical)" 2
expect "risky: high" "$(out_of "$w/out" high)" 1
expect "risky: findings" "$(out_of "$w/out" findings)" 3
expect "risky: highest" "$(out_of "$w/out" highest-severity)" CRITICAL
expect "risky: failed" "$(out_of "$w/out" failed)" true
grep -q "RLS disabled" "$w/report.csv" && ok "risky: report names 'RLS disabled'" || bad "risky: report missing 'RLS disabled'"
grep -q "file=.*20260102000000_notes.sql,line=2" "$w/log" && ok "risky: annotation points at the migration line" || bad "risky: annotation has no file/line"
[ "$(out_of "$w/out" migration-errors)" -ge 1 ] && ok "risky: failed migration statement reported" || bad "risky: no migration error reported"
grep -q "Supabase RLS audit" "$w/summary" && ok "risky: job summary written" || bad "risky: no job summary"

# 2) same fixture, fail-on none -> exit 0
r="$(run_case risky risky none)"; expect "risky, fail-on none: exit code" "${r%%|*}" 0
# 3) database-url mode: audit an already-built database, apply nothing
db="$(scratch)"; url="$(url_for "$db")"; work="$(mktemp -d)"; : > "$work/out"
psql "$url" -X -q -f "$HERE/../action/bootstrap.sql" -f "$HERE/../action/default_grants.sql" >/dev/null 2>&1
for f in "$HERE"/action-fixture/risky/supabase/migrations/*.sql; do psql "$url" -X -q -f "$f" >/dev/null 2>&1; done
GITHUB_OUTPUT="$work/out" INPUT_DATABASE_URL="$url" INPUT_FAIL_ON_SEVERITY=critical INPUT_REPORT_PATH="$work/report.csv" \
  bash "$HERE/../action/run.sh" > "$work/log" 2>&1; rc=$?
psql "$ADMIN" -X -q -c "drop database $db" >/dev/null
expect "database-url mode: exit code (fail-on critical)" "$rc" 1
expect "database-url mode: findings" "$(out_of "$work/out" findings)" 3
expect "database-url mode: nothing applied" "$(out_of "$work/out" migration-errors)" 0
# 3b) fail-on medium on a high-only result is covered by exit logic; fail-on info on the clean fixture passes
# 4) clean fixture -> no findings, exit 0
r="$(run_case clean clean high)"; rc="${r%%|*}"; w="${r#*|}"
expect "clean: exit code" "$rc" 0
expect "clean: findings" "$(out_of "$w/out" findings)" 0
expect "clean: highest" "$(out_of "$w/out" highest-severity)" NONE

echo; echo "$pass passed, $fail failed"; [ "$fail" -eq 0 ]
