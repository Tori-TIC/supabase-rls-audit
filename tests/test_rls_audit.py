"""Test the Supabase RLS auditor against a real, throwaway PostgreSQL.

Two kinds of test, because a security check can be wrong in two ways:

1. THE AUDIT: tables whose policies are known safe must produce no finding, and tables whose
   policies are known dangerous must produce exactly the right one. A check that fires on safe
   code trains people to ignore it; a check that misses the real hole is worse than none.

2. THE BEHAVIOUR the findings describe. It is not enough for the audit to flag a table; the claim
   it makes about that table has to be TRUE. So each claim is proven by acting as a signed-in user
   (SET ROLE authenticated, with a JWT subject set the way Supabase does) and watching what
   PostgreSQL actually allows. These proofs also cover the fixes published for errors 42501 and
   42P17.

Needs PostgreSQL. The simplest source is the pgserver package (pip install pgserver), which ships
real PostgreSQL binaries and runs a private server in a temporary folder that is deleted after.

    python test_rls_audit.py                  # tests ../supabase-rls-audit.sql
    python test_rls_audit.py path/to/audit.sql
    python test_rls_audit.py --baseline OLD.sql   # print what an audit reports, assert nothing
"""
from __future__ import annotations

import csv
import io
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_AUDIT = HERE.parent / "supabase-rls-audit.sql"

A = "11111111-1111-1111-1111-111111111111"   # a signed-in user
B = "22222222-2222-2222-2222-222222222222"   # someone else
C = "33333333-3333-3333-3333-333333333333"   # A's teammate
D = "44444444-4444-4444-4444-444444444444"   # on another team
TEAM_1 = "aaaaaaaa-0000-0000-0000-000000000001"
TEAM_2 = "aaaaaaaa-0000-0000-0000-000000000002"

# A Supabase-shaped database: the anon/authenticated/service_role roles, an auth.uid() that reads
# the JWT subject, and the default grants Supabase gives every table in public (the API roles get
# ALL privileges, and row level security is what actually gates them).
SUPABASE_SHAPE = """
create role anon nologin noinherit;
create role authenticated nologin noinherit;
create role service_role nologin noinherit bypassrls;
create schema auth;
create function auth.uid() returns uuid language sql stable as $$
  select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid
$$;
grant usage on schema auth to anon, authenticated, service_role;
grant execute on function auth.uid() to anon, authenticated, service_role;
grant usage on schema public to anon, authenticated, service_role;
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
"""

OWN = "(select auth.uid()) = user_id"

# table -> (policies, expected findings as {(severity, check-name prefix)})
FIXTURES: dict[str, tuple[str, set]] = {
    "rls_off": ("", {("CRITICAL", "RLS disabled")}),
    "no_policies": ("enable", {("HIGH", "RLS on, zero policies")}),
    # The pattern the old check 3 called a hole. PostgreSQL reuses USING as the check for an
    # UPDATE policy with no WITH CHECK, so this is SAFE and must produce nothing.
    "update_using_only": ("enable\n"
                          f"create policy r on public.update_using_only for select to authenticated using ({OWN});\n"
                          f"create policy i on public.update_using_only for insert to authenticated with check ({OWN});\n"
                          f"create policy u on public.update_using_only for update to authenticated using ({OWN});",
                          set()),
    # The pattern that REALLY lets one user write as another: an insert check that is always true.
    "insert_check_true": ("enable\n"
                          f"create policy r on public.insert_check_true for select to authenticated using ({OWN});\n"
                          "create policy i on public.insert_check_true for insert to authenticated with check (true);",
                          {("HIGH", "Insert policy checks nothing")}),
    # Same, but with no TO clause the policy applies to PUBLIC, which includes signed-out visitors.
    "insert_check_true_public": ("enable\n"
                                 f"create policy r on public.insert_check_true_public for select to authenticated using ({OWN});\n"
                                 "create policy i on public.insert_check_true_public for insert with check (true);",
                                 {("CRITICAL", "Insert policy checks nothing")}),
    "update_check_true": ("enable\n"
                          f"create policy r on public.update_check_true for select to authenticated using ({OWN});\n"
                          f"create policy u on public.update_check_true for update to authenticated using ({OWN}) with check (true);",
                          {("MEDIUM", "Update policy checks nothing")}),
    # Where an always-true UPDATE check really bites: other users' rows are readable, so the SELECT
    # policy no longer stops a user handing their row to someone else.
    "update_check_true_public_read": ("enable\n"
                          "create policy r on public.update_check_true_public_read for select to authenticated using (true);\n"
                          f"create policy u on public.update_check_true_public_read for update to authenticated using ({OWN}) with check (true);",
                          {("MEDIUM", "Update policy checks nothing"), ("MEDIUM", "Readable by everyone")}),
    # A filtered DELETE only reaches rows the user can READ, so an always-true DELETE condition is
    # held back by a narrower SELECT policy (MEDIUM) and wide open when rows are readable (HIGH).
    "delete_using_true": (f"insert into public.delete_using_true (user_id, body) values ('{B}', 'a row of B');\n"
                          "enable\n"
                          f"create policy r on public.delete_using_true for select to authenticated using ({OWN});\n"
                          "create policy d on public.delete_using_true for delete to authenticated using (true);",
                          {("MEDIUM", "Any row open to")}),
    "delete_using_true_public_read": (
                          f"insert into public.delete_using_true_public_read (user_id, body) values ('{B}', 'a row of B');\n"
                          "enable\n"
                          "create policy r on public.delete_using_true_public_read for select to authenticated using (true);\n"
                          "create policy d on public.delete_using_true_public_read for delete to authenticated using (true);",
                          {("HIGH", "Any row open to"), ("MEDIUM", "Readable by everyone")}),
    "select_using_true": ("enable\n"
                          "create policy r on public.select_using_true for select to anon, authenticated using (true);",
                          {("MEDIUM", "Readable by everyone")}),
    # An INSERT policy with no WITH CHECK contributes no condition, so on its own it grants nothing.
    "insert_no_check": ("enable\n"
                        f"create policy r on public.insert_no_check for select to authenticated using ({OWN});\n"
                        "create policy i on public.insert_no_check for insert to authenticated;",
                        {("INFO", "Insert policy grants nothing")}),
    "good": ("enable\n"
             f"create policy r on public.good for select to authenticated using ({OWN});\n"
             f"create policy i on public.good for insert to authenticated with check ({OWN});\n"
             f"create policy u on public.good for update to authenticated using ({OWN}) with check ({OWN});\n"
             f"create policy d on public.good for delete to authenticated using ({OWN});",
             set()),
    # For the 42501 proof about .insert().select(): an insert policy but no select policy.
    "insert_no_select": ("enable\n"
                         f"create policy i on public.insert_no_select for insert to authenticated with check ({OWN});",
                         set()),
    # For the 42501 proof about upserts: insert and select policies, no update policy yet.
    "upsert_t": ("enable\n"
                 f"create policy i on public.upsert_t for insert to authenticated with check ({OWN});\n"
                 f"create policy r on public.upsert_t for select to authenticated using ({OWN});",
                 set()),
    # v1.3: a table created after Supabase stops granting new tables to the API roles. The
    # policies are right, but authenticated holds no privilege, so the app gets 42501
    # "permission denied for table" and the policies never run.
    "grant_missing": ("enable\n"
                      f"create policy r on public.grant_missing for select to authenticated using ({OWN});\n"
                      f"create policy i on public.grant_missing for insert to authenticated with check ({OWN});\n"
                      "revoke all on public.grant_missing from anon, authenticated;",
                      {("HIGH", "API role has no grant")}),
    # The same policies with the grants in place: nothing to report.
    "grant_present": ("enable\n"
                      f"create policy r on public.grant_present for select to authenticated using ({OWN});\n"
                      f"create policy i on public.grant_present for insert to authenticated with check ({OWN});",
                      set()),
    # Only the privilege a policy needs counts: select granted, update policy present, no update grant.
    "grant_partial": ("enable\n"
                      f"create policy r on public.grant_partial for select to authenticated using ({OWN});\n"
                      f"create policy u on public.grant_partial for update to authenticated using ({OWN});\n"
                      "revoke all on public.grant_partial from anon, authenticated;\n"
                      "grant select on public.grant_partial to authenticated;",
                      {("HIGH", "API role has no grant")}),
    # The new Supabase default done right: authenticated granted, anon not, policies for
    # authenticated only (and a PUBLIC policy, which is checked for authenticated only).
    "grant_auth_only": ("enable\n"
                        f"create policy r on public.grant_auth_only for select to authenticated using ({OWN});\n"
                        f"create policy i on public.grant_auth_only for insert with check ({OWN});\n"
                        "revoke all on public.grant_auth_only from anon;",
                        set()),
    # A policy written for anon, with anon's privileges gone.
    "grant_missing_anon": ("enable\n"
                           "create policy r on public.grant_missing_anon for select to anon using (true);\n"
                           "revoke all on public.grant_missing_anon from anon;",
                           {("HIGH", "API role has no grant"), ("MEDIUM", "Readable by everyone")}),
    # Column privileges count: select on some columns is still a select privilege.
    "grant_columns": ("enable\n"
                      f"create policy r on public.grant_columns for select to authenticated using ({OWN});\n"
                      "revoke all on public.grant_columns from anon, authenticated;\n"
                      "grant select (id, user_id, body) on public.grant_columns to authenticated;",
                      set()),
    # RLS off, but neither API role holds any privilege: closed today (proven), so MEDIUM, not CRITICAL.
    "rls_off_no_grants": ("revoke all on public.rls_off_no_grants from anon, authenticated;",
                          {("MEDIUM", "RLS disabled")}),
}
UPSERT_ID = "bbbbbbbb-0000-0000-0000-000000000001"


# ------------------------------------------------------------------ server

class Pg:
    def __init__(self):
        import pgserver                                 # imported here so --help works without it
        from pgserver.postgres_server import POSTGRES_BIN_PATH
        self._tmp = tempfile.TemporaryDirectory(prefix="rls_audit_test_")
        self.srv = pgserver.get_server(self._tmp.name, cleanup_mode="delete")
        self.psql_bin = str(POSTGRES_BIN_PATH / "psql")
        self.uri = self.srv.get_uri()

    def run(self, sql: str) -> tuple[str, str]:
        """Run a psql script. Returns (stdout, stderr); errors land in stderr WITH their SQLSTATE."""
        p = subprocess.run([self.psql_bin, "-X", "-q", "-v", "ON_ERROR_STOP=0", self.uri],
                           input=("\\set VERBOSITY verbose\n" + sql).encode(),
                           capture_output=True)
        return p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

    def close(self):
        try:
            self.srv.cleanup()
        except Exception:
            pass
        try:
            self._tmp.cleanup()
        except Exception:
            pass


# Views run with the rights of the role that created them unless security_invoker is on, so a view
# over a protected table can return rows its reader could never select directly.
VIEWS = f"""
create table public.notes (id uuid primary key default gen_random_uuid(), user_id uuid, body text);
insert into public.notes (user_id, body) values ('{A}', 'note of A'), ('{B}', 'note of B');
alter table public.notes enable row level security;
create policy r on public.notes for select to authenticated using ({OWN});
create view public.notes_view as select * from public.notes;
create view public.notes_view_safe with (security_invoker = on) as select * from public.notes;
create view public.notes_mine as select * from public.notes where user_id = (select auth.uid());
create view public.notes_mine_checked as select * from public.notes where user_id = (select auth.uid()) with local check option;
create view public.notes_mine_readonly as select n.* from public.notes n cross join (select 1 as one) x where n.user_id = (select auth.uid());
create view public.notes_mine_revoked as select * from public.notes where user_id = (select auth.uid());
revoke insert, update, delete on public.notes_mine_revoked from anon, authenticated;
"""
# A view that filters by the signed-in user is safe to READ. Whether it is a hole depends on whether
# the API roles can WRITE through it with no check option: only notes_mine can.
VIEW_EXPECT = {"notes": set(), "notes_view": {("HIGH", "View skips RLS")}, "notes_view_safe": set(),
               "notes_mine": {("HIGH", "View writes skip RLS")}, "notes_mine_checked": set(),
               "notes_mine_readonly": set(), "notes_mine_revoked": set()}


def build(pg: Pg) -> None:
    out, err = pg.run(SUPABASE_SHAPE)
    if "ERROR" in err:
        raise SystemExit("could not build the Supabase-shaped database:\n" + err)
    for table, (policies, _) in FIXTURES.items():
        sql = (f"create table public.{table} (id uuid primary key default gen_random_uuid(), "
               f"user_id uuid, body text);\n"
               f"insert into public.{table} (user_id, body) values ('{A}', 'a row of A');\n")
        sql += policies.replace("enable", f"alter table public.{table} enable row level security;")
        out, err = pg.run(sql)
        if "ERROR" in err:
            raise SystemExit(f"fixture {table} failed:\n{err}")
    out, err = pg.run(VIEWS)
    if "ERROR" in err:
        raise SystemExit("view fixtures failed:\n" + err)


def audit(pg: Pg, audit_sql: str) -> list[dict]:
    out, err = pg.run("\\pset format csv\n" + audit_sql)
    if "ERROR" in err:
        raise SystemExit("the audit itself errored:\n" + err)
    rows = list(csv.DictReader(io.StringIO(out)))
    return rows


def as_user(pg: Pg, uid: str | None, sql: str, role: str = "authenticated") -> tuple[str, str]:
    """Run SQL as an API role, with the JWT subject set the way Supabase sets it. Returns
    (value, stderr): the LAST non-empty line of output, so the set_config echo is never read as
    the answer."""
    claim = f"select set_config('request.jwt.claim.sub', '{uid}', false);\n" if uid else ""
    out, err = pg.run(f"\\pset tuples_only on\nset role {role};\n{claim}{sql}")
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    return (lines[-1] if lines else ""), err


# ------------------------------------------------------------------- checks

class Result:
    def __init__(self):
        self.ok = 0
        self.fail = 0

    def want(self, label: str, cond: bool, detail: str = "") -> None:
        print(("  ok   " if cond else "  FAIL ") + label + ("" if cond or not detail else "\n         " + detail))
        if cond:
            self.ok += 1
        else:
            self.fail += 1


def check_audit(pg: Pg, rows: list[dict], r: Result) -> None:
    print("the audit, table by table:")
    by_table: dict[str, set] = {}
    for row in rows:
        table = (row.get("object") or "").split(".")[-1]
        by_table.setdefault(table, set()).add((row.get("severity"), row.get("check") or ""))
    expectations = {t: e for t, (_, e) in FIXTURES.items()}
    expectations.update(VIEW_EXPECT)
    for table, expected in expectations.items():
        got = by_table.get(table, set())
        matched = all(any(s == es and c.startswith(ec) for s, c in got) for es, ec in expected)
        extra = [(s, c) for s, c in got if not any(s == es and c.startswith(ec) for es, ec in expected)]
        label = f"{table}: expect {sorted(expected) or 'nothing'}"
        r.want(label, matched and not extra, f"got {sorted(got) or 'nothing'}")
    stray = set(by_table) - set(expectations)
    r.want("no findings about anything outside the fixtures", not stray, f"stray: {sorted(stray)}")

    out, err = pg.run("begin read only;\n\\pset format csv\n" + AUDIT_SQL + "\ncommit;")
    r.want("the audit runs inside a READ ONLY transaction (it writes nothing)",
           "ERROR" not in err, err.strip()[:300])

    # The agent skill carries its own copy so its folder works on its own. Two copies of one file
    # drift unless something checks, so this does.
    skill_copy = HERE.parent / "skills" / "supabase-rls-audit" / "supabase-rls-audit.sql"
    if skill_copy.exists():
        r.want("the agent skill's copy of the audit is identical to the one tested",
               skill_copy.read_text(encoding="utf-8") == AUDIT_SQL, "the two copies have drifted apart")

    # A copy-paste fix that errors is a broken promise. Every fix the audit prints must execute;
    # each runs in its own transaction and is rolled back, so nothing here changes the fixtures.
    broken = []
    for row in rows:
        fix = row.get("fix") or ""
        o, e = pg.run(f"begin;\n{fix}\nrollback;")
        if "ERROR" in e:
            broken.append(f"{row.get('object')} [{row.get('check')}]: {e.strip()[:160]}")
    r.want(f"every printed fix executes cleanly ({len(rows)} fixes, each rolled back)", not broken,
           "; ".join(broken[:3]))


def check_behaviour(pg: Pg, r: Result) -> None:
    print("what PostgreSQL actually allows, acting as a signed-in user:")

    # Every fixture table starts with exactly one row, owned by A.
    out, err = as_user(pg, None, "select count(*) from public.rls_off;", role="anon")
    r.want("RLS disabled: a signed-out visitor reads A's row", out == "1" and "ERROR" not in err,
           f"out={out!r} err={err.strip()[:200]}")
    out, err = as_user(pg, None, "insert into public.rls_off (user_id, body) values (null, 'x');", role="anon")
    r.want("RLS disabled: a signed-out visitor writes a row", "ERROR" not in err, err.strip()[:300])
    out, err = as_user(pg, B, f"select count(*) from public.select_using_true where user_id = '{A}';")
    r.want("readable by everyone: B reads A's row", out == "1" and "ERROR" not in err,
           f"out={out!r} err={err.strip()[:200]}")
    out, err = as_user(pg, None, f"select count(*) from public.select_using_true where user_id = '{A}';",
                       role="anon")
    r.want("readable by everyone: so does a signed-out visitor", out == "1" and "ERROR" not in err,
           f"out={out!r} err={err.strip()[:200]}")

    out, err = as_user(pg, A, f"update public.update_using_only set user_id = '{B}' where user_id = '{A}';")
    r.want("UPDATE policy with USING and no WITH CHECK: A cannot hand a row to B (USING is reused as the check)",
           "42501" in err and "new row violates row-level security policy" in err, err.strip()[:300])

    out, err = as_user(pg, A, f"insert into public.insert_check_true (user_id, body) values ('{B}', 'written as B');")
    r.want("INSERT policy WITH CHECK (true): A CAN write a row as B (the real hole)",
           "ERROR" not in err, err.strip()[:300])

    out, err = as_user(pg, None, f"insert into public.insert_check_true_public (user_id, body) values ('{B}', 'x');",
                       role="anon")
    r.want("the same policy with no TO clause: a signed-out visitor CAN write too",
           "ERROR" not in err, err.strip()[:300])

    out, err = as_user(pg, A, f"update public.update_check_true set user_id = '{B}' where user_id = '{A}';")
    r.want("UPDATE ... WITH CHECK (true) with an own-rows SELECT policy: A still CANNOT hand a row to B "
           "(a filtered UPDATE must also pass the SELECT policy)", "42501" in err, err.strip()[:300])
    out, err = as_user(pg, A,
                       f"update public.update_check_true_public_read set user_id = '{B}' where user_id = '{A}';")
    r.want("the same UPDATE policy on a publicly readable table: A CAN hand a row to B",
           "ERROR" not in err, err.strip()[:300])

    as_user(pg, A, f"delete from public.delete_using_true where user_id = '{B}';")
    left, _ = pg.run(f"\\pset tuples_only on\nselect count(*) from public.delete_using_true where user_id = '{B}';")
    r.want("DELETE USING (true) with an own-rows SELECT policy: A's filtered delete cannot reach B's row",
           left.strip() == "1", f"B rows left: {left.strip()!r}")
    as_user(pg, A, f"delete from public.delete_using_true_public_read where user_id = '{B}';")
    left, _ = pg.run(f"\\pset tuples_only on\nselect count(*) from public.delete_using_true_public_read where user_id = '{B}';")
    r.want("the same DELETE policy on a publicly readable table: A deletes B's row",
           left.strip() == "0", f"B rows left: {left.strip()!r}")

    out, err = as_user(pg, A, f"insert into public.insert_no_check (user_id, body) values ('{A}', 'x');")
    r.want("INSERT policy with no WITH CHECK grants nothing: even A's own row is refused with 42501",
           "42501" in err, err.strip()[:300])

    out, err = as_user(pg, A, "select count(*) from public.no_policies;")
    r.want("RLS on, zero policies: a read returns NOTHING and no error", out == "0" and "ERROR" not in err,
           f"out={out.strip()!r} err={err.strip()[:200]}")
    out, err = as_user(pg, A, f"insert into public.no_policies (user_id, body) values ('{A}', 'x');")
    r.want("RLS on, zero policies: a write fails with 42501", "42501" in err, err.strip()[:300])

    out, err = as_user(pg, None, f"insert into public.good (user_id, body) values ('{A}', 'x');", role="anon")
    r.want("anon's default table grant does NOT bypass RLS: a signed-out insert is refused with 42501",
           "42501" in err, err.strip()[:300])

    out, err = as_user(pg, A, f"insert into public.insert_no_select (user_id, body) values ('{A}', 'x');")
    r.want("insert with an insert policy but no select policy: a plain insert succeeds",
           "ERROR" not in err, err.strip()[:300])
    out, err = as_user(pg, A, f"insert into public.insert_no_select (user_id, body) values ('{A}', 'x') returning id;")
    r.want("the same insert WITH RETURNING (what .insert().select() sends) fails with 42501",
           "42501" in err and "new row violates row-level security policy" in err, err.strip()[:300])

    upsert = (f"insert into public.upsert_t (id, user_id, body) values ('{UPSERT_ID}', '{A}', 'v2') "
              "on conflict (id) do update set body = excluded.body;")
    out, err = as_user(pg, A, f"insert into public.upsert_t (id, user_id, body) values ('{UPSERT_ID}', '{A}', 'v1');")
    r.want("upsert setup: A inserts A's row", "ERROR" not in err, err.strip()[:300])
    out, err = as_user(pg, A, upsert)
    r.want("an upsert that hits an existing row, with no update policy, fails with 42501",
           "42501" in err, err.strip()[:300])
    pg.run(f"create policy u on public.upsert_t for update to authenticated using ({OWN}) with check ({OWN});")
    out, err = as_user(pg, A, upsert)
    r.want("the same upsert succeeds once the update policy exists", "ERROR" not in err, err.strip()[:300])

    out, err = as_user(pg, A, "select count(*) from public.good;")
    r.want("a correct table: A sees A's row", out == "1", f"out={out.strip()!r} err={err.strip()[:200]}")

    out, err = as_user(pg, A, "select count(*) from public.notes;")
    r.want("the protected table: A sees only A's note (1)", out == "1", f"out={out.strip()!r}")
    out, err = as_user(pg, A, "select count(*) from public.notes_view;")
    r.want("a view without security_invoker LEAKS: A sees both notes (2)", out == "2",
           f"out={out.strip()!r} err={err.strip()[:200]}")
    out, err = as_user(pg, A, "select count(*) from public.notes_view_safe;")
    r.want("the same view with security_invoker = on: A sees only A's note (1)", out == "1",
           f"out={out.strip()!r} err={err.strip()[:200]}")

    # A view that FILTERS by the signed-in user: safe to read, a hole to write (v1.2). Every write is
    # judged by reading the table back as its owner, never by the absence of an error.
    def owner_count(where: str) -> str:
        o, _ = pg.run(f"\\pset tuples_only on\nselect count(*) from public.notes where {where};")
        return o.strip()

    out, err = as_user(pg, A, "select count(*) from public.notes_mine;")
    r.want("a view that filters by auth.uid() is safe to READ: A sees only A's note (1)", out == "1",
           f"out={out.strip()!r} err={err.strip()[:200]}")
    as_user(pg, A, f"insert into public.notes_mine (user_id, body) values ('{B}', 'planted as B');")
    r.want("but writes through it skip RLS: A inserts a row carrying B's id",
           owner_count(f"body = 'planted as B' and user_id = '{B}'") == "1", "no planted row")
    as_user(pg, A, f"update public.notes_mine set user_id = '{B}' where body = 'note of A';")
    r.want("and A moves A's own row over to B",
           owner_count(f"body = 'note of A' and user_id = '{B}'") == "1", "row not moved")
    pg.run(f"delete from public.notes where body = 'planted as B';\n"
           f"update public.notes set user_id = '{A}' where body = 'note of A';")
    _, err = as_user(pg, A, f"insert into public.notes_mine_checked (user_id, body) values ('{B}', 'x');")
    r.want("the same view WITH LOCAL CHECK OPTION refuses the write (44000)",
           "44000" in err and owner_count("body = 'x'") == "0", err.strip()[:200])
    o, err = pg.run(f"begin;\nalter view public.notes_mine set (security_invoker = on);\n"
                    f"set local role authenticated;\n"
                    f"select set_config('request.jwt.claim.sub', '{A}', true);\n"
                    f"insert into public.notes_mine (user_id, body) values ('{B}', 'after the fix');\nrollback;")
    r.want("the printed fix closes it: with security_invoker on, the same write is refused (42501)",
           "42501" in err and owner_count("body = 'after the fix'") == "0", err.strip()[:200])


GRANT_FIX_NOTE = "\n-- row level security still decides which rows; grant only what the app needs."


def check_grant_finding(pg: Pg, rows: list[dict], r: Result) -> None:
    """v1.3 'API role has no grant': the claim (42501 before, policies never run) and the printed fix, proven."""
    print("API role has no grant (v1.3), acting as the API roles:")
    by = {(row.get("object"), row.get("check")): row for row in rows}
    row = by.get(("public.grant_missing", "API role has no grant"))
    r.want("grant_missing: exactly one 'API role has no grant' row, for authenticated",
           row is not None and sum(1 for k in by if k[0] == "public.grant_missing") == 1, str(row)[:200])
    if row is None:
        return
    r.want("its fix is the GRANT for exactly what the policies need (select and insert)",
           row["fix"].replace("\r\n", "\n") == "grant select, insert on public.grant_missing to authenticated;" + GRANT_FIX_NOTE, repr(row["fix"]))
    r.want("its finding names the real error text", "42501 permission denied for table grant_missing" in row["finding"],
           row["finding"][:200])

    out, err = as_user(pg, A, "select body from public.grant_missing;")
    r.want("before the fix: the owner's SELECT fails with 42501 'permission denied for table grant_missing', "
           "although the select policy would let them read it",
           "42501" in err and "permission denied for table grant_missing" in err and "row-level security" not in err,
           (out + err).strip()[:300])
    out, err = as_user(pg, A, f"insert into public.grant_missing (user_id, body) values ('{A}', 'x');")
    r.want("before the fix: the owner's INSERT, which passes the insert policy, fails the same way",
           "42501" in err and "permission denied for table grant_missing" in err, err.strip()[:300])

    # Run the printed fix, then act as each user, then re-run the audit, all in one transaction that is
    # rolled back so the fixtures stay as they were.
    def after_fix(uid: str, sql: str) -> tuple[str, str]:
        o, e = pg.run(f"\\pset tuples_only on\nbegin;\n{row['fix']}\nset local role authenticated;\n"
                      f"select set_config('request.jwt.claim.sub', '{uid}', true);\n{sql}\nrollback;")
        lines = [line.strip() for line in o.splitlines() if line.strip()]
        return (lines[-1] if lines else ""), e

    out, err = after_fix(A, "select body from public.grant_missing;")
    r.want("after the printed fix: the owner reads their row", out == "a row of A" and "ERROR" not in err,
           (out + err).strip()[:300])
    out, err = after_fix(B, "select count(*) from public.grant_missing;")
    r.want("after the printed fix: another user gets 0 rows and no error (RLS still filters)",
           out == "0" and "ERROR" not in err, (out + err).strip()[:300])
    out, err = after_fix(A, f"insert into public.grant_missing (user_id, body) values ('{A}', 'x') returning body;")
    r.want("after the printed fix: the owner's insert succeeds", out == "x" and "ERROR" not in err, (out + err).strip()[:300])
    out, err = after_fix(A, f"insert into public.grant_missing (user_id, body) values ('{B}', 'y');")
    r.want("after the printed fix: a row that fails the insert policy gets the RLS message, not the grant one",
           "new row violates row-level security policy" in err and "permission denied for table" not in err,
           err.strip()[:300])
    o, e = pg.run("begin;\n" + row["fix"] + "\n\\pset format csv\n" + AUDIT_SQL + "\nrollback;")
    again = [x for x in csv.DictReader(io.StringIO(o[o.find("severity,"):]))
             if x.get("object") == "public.grant_missing"]
    r.want("after the printed fix the audit reports nothing for grant_missing", "ERROR" not in e and not again,
           (str(again) + e)[:300])

    out, err = as_user(pg, A, "select count(*) from public.grant_partial;")
    r.want("grant_partial: SELECT works (granted)", out == "1" and "ERROR" not in err, (out + err).strip()[:200])
    out, err = as_user(pg, A, "update public.grant_partial set body = 'z';")
    r.want("grant_partial: UPDATE fails with 42501 'permission denied for table grant_partial'",
           "permission denied for table grant_partial" in err, err.strip()[:300])
    part = by.get(("public.grant_partial", "API role has no grant"))
    r.want("grant_partial: the fix grants only the missing update",
           part is not None and part["fix"].replace("\r\n", "\n") == "grant update on public.grant_partial to authenticated;" + GRANT_FIX_NOTE,
           repr(part and part["fix"]))

    out, err = as_user(pg, None, "select count(*) from public.grant_missing_anon;", role="anon")
    r.want("grant_missing_anon: a signed-out read fails with 'permission denied for table grant_missing_anon'",
           "permission denied for table grant_missing_anon" in err, err.strip()[:300])
    out, err = as_user(pg, A, "select count(*) from public.grant_columns;")
    r.want("grant_columns: column-level SELECT is enough, the read works (not reported, correctly)",
           out == "1" and "ERROR" not in err, (out + err).strip()[:200])
    out, err = as_user(pg, A, "select count(*) from public.grant_auth_only;")
    r.want("grant_auth_only: the signed-in user reads (not reported, correctly)", out == "1" and "ERROR" not in err,
           (out + err).strip()[:200])

    # Check 1 assumes the default grants. Without them, RLS off is closed today and open after a grant.
    for role in ("anon", "authenticated"):
        out, err = as_user(pg, A if role == "authenticated" else None,
                           "select count(*) from public.rls_off_no_grants;", role=role)
        r.want(f"rls_off_no_grants: {role} is refused with 'permission denied for table' (RLS off is not a leak yet)",
               "permission denied for table rls_off_no_grants" in err, (out + err).strip()[:300])
    o, err = pg.run("\\pset tuples_only on\nbegin;\ngrant select on public.rls_off_no_grants to anon;\n"
                    "set local role anon;\nselect body from public.rls_off_no_grants;\nrollback;")
    r.want("rls_off_no_grants: one grant later, a signed-out visitor reads every row (why it is still MEDIUM)",
           "a row of A" in o and "ERROR" not in err, (o + err).strip()[:300])


RECURSION = f"""
create table public.members (team_id uuid, user_id uuid);
alter table public.members enable row level security;
insert into public.members values ('{TEAM_1}', '{A}'), ('{TEAM_1}', '{C}'), ('{TEAM_2}', '{D}');
create policy "members read their teams" on public.members
for select to authenticated
using ( team_id in (select m.team_id from public.members m where m.user_id = (select auth.uid())) );
"""

# EXACTLY the fix published on the 42P17 page. If this changes, change the page.
RECURSION_FIX = """
create schema if not exists private;

create or replace function private.my_team_ids()
returns setof uuid
language sql
stable
security definer
set search_path = ''
as $$
  select team_id from public.members where user_id = (select auth.uid())
$$;

revoke all on function private.my_team_ids() from public;
grant usage on schema private to authenticated;
grant execute on function private.my_team_ids() to authenticated;

drop policy "members read their teams" on public.members;
create policy "members read their teams" on public.members
for select to authenticated
using ( team_id in (select private.my_team_ids()) );
"""


def check_recursion(pg: Pg, r: Result) -> None:
    print("42P17, and the published fix:")
    out, err = pg.run(RECURSION)
    r.want("recursion fixture builds", "ERROR" not in err, err.strip()[:300])
    out, err = as_user(pg, A, "select count(*) from public.members;")
    r.want("a policy that reads its own table raises 42P17 infinite recursion",
           "42P17" in err and "infinite recursion detected in policy" in err, err.strip()[:300])
    out, err = pg.run(RECURSION_FIX)
    r.want("the published fix applies cleanly", "ERROR" not in err, err.strip()[:300])
    out, err = as_user(pg, A, "select count(*) from public.members;")
    r.want("after the fix A sees exactly A's team (2 rows: A and a teammate), not the other team",
           out == "2" and "ERROR" not in err, f"out={out.strip()!r} err={err.strip()[:200]}")
    out, err = as_user(pg, D, "select count(*) from public.members;")
    r.want("and D sees only D's own team (1 row)", out == "1", f"out={out.strip()!r} err={err.strip()[:200]}")


RECIPES = HERE.parent / "fix-recipes.sql"

# Placeholders named exactly as the recipes name them, so every recipe runs as written.
RECIPE_STAGE = """
create table public.your_table (id uuid primary key default gen_random_uuid(), user_id uuid, body text);
create view public.your_view as select * from public.your_table;
create policy "your insert policy" on public.your_table for insert to authenticated with check (true);
create policy "your update policy" on public.your_table for update to authenticated using (true);
create policy "your delete policy" on public.your_table for delete to authenticated using (true);
create policy "your read policy" on public.your_table for select to authenticated using (true);
create schema storage;
create table storage.objects (id uuid primary key default gen_random_uuid(), bucket_id text, name text, owner uuid);
alter table storage.objects enable row level security;
"""


def _flat(s: str) -> str:
    return " ".join(s.split())


def check_recipes(pg: Pg, r: Result) -> None:
    print("the paid fix recipes:")
    if not RECIPES.exists():
        print("  skip fix-recipes.sql is not in this folder (it ships in the paid pack)")
        return
    text = RECIPES.read_text(encoding="utf-8")
    out, err = pg.run(RECIPE_STAGE)
    r.want("recipe placeholders build", "ERROR" not in err, err.strip()[:300])

    import re
    blocks = re.split(r"(?m)^-- -{20,}\n(?=-- (?:FIX|ERROR|HARDENING|VERIFY))", text)
    broken = []
    for block in blocks:
        title = next((ln for ln in block.splitlines() if ln.startswith("-- ") and ln[3:4].isupper()), "header")
        o, e = pg.run(f"begin;\n{block}\nrollback;")
        if "ERROR" in e:
            broken.append(f"{title.strip()[:60]}: {e.strip()[:160]}")
    r.want(f"every recipe block runs as written ({len(blocks)} blocks, each rolled back)", not broken,
           "; ".join(broken[:3]))

    r.want("the 42P17 recipe is exactly the fix proven above", _flat(RECURSION_FIX) in _flat(text),
           "fix-recipes.sql and RECURSION_FIX have drifted apart")

    o, e = pg.run("begin;\n"
                  "alter policy i on public.insert_check_true with check ((select auth.uid()) = user_id);\n"
                  "set role authenticated;\n"
                  f"select set_config('request.jwt.claim.sub', '{A}', true);\n"
                  f"insert into public.insert_check_true (user_id, body) values ('{B}', 'x');\n"
                  "rollback;")
    r.want("FIX 3 closes the insert hole: after it, A can no longer write a row as B",
           "42501" in e, e.strip()[:300])


def page_sql(html_path: Path) -> list[str]:
    """The literal SQL a page publishes: every <pre class="term sql"> block, unescaped."""
    import html
    import re
    text = html_path.read_text(encoding="utf-8")
    return [html.unescape(m) for m in re.findall(r'<pre class="term sql">(.*?)</pre>', text, re.S)]


PAGE_STAGE = """
create table public.profiles (id uuid primary key default gen_random_uuid(), user_id uuid, body text);
alter table public.profiles enable row level security;
"""


def check_pages(pg: Pg, r: Result, pages: Path) -> None:
    print("the SQL the answer pages publish:")
    p42501 = pages / "supabase-42501-row-level-security.html"
    p42p17 = pages / "supabase-42p17-infinite-recursion.html"
    for p in (p42501, p42p17):
        r.want(f"{p.name} is present", p.exists())
    if not (p42501.exists() and p42p17.exists()):
        return
    out, err = pg.run(PAGE_STAGE)
    r.want("page placeholders build", "ERROR" not in err, err.strip()[:300])
    blocks = page_sql(p42501)
    broken = []
    for b in blocks:
        o, e = pg.run(f"begin;\n{b}\nrollback;")
        if "ERROR" in e:
            broken.append(f"{b.strip()[:50]}: {e.strip()[:150]}")
    r.want(f"every SQL block on the 42501 page runs as written ({len(blocks)} blocks, each rolled back)",
           len(blocks) >= 6 and not broken, "; ".join(broken[:3]) or f"only {len(blocks)} blocks found")
    b17 = page_sql(p42p17)
    r.want("the 42P17 page shows exactly the recursive policy that was proven to raise 42P17",
           len(b17) == 2 and _flat(b17[0]) in _flat(RECURSION), f"{len(b17)} blocks found")
    r.want("the 42P17 page's fix is exactly the fix proven above",
           len(b17) == 2 and _flat(b17[1]) == _flat(RECURSION_FIX), "the page and the proven fix have drifted")


AUDIT_SQL = ""


def main(argv: list[str]) -> int:
    global AUDIT_SQL
    baseline = "--baseline" in argv
    pages = None
    if "--pages" in argv:
        i = argv.index("--pages")
        pages = Path(argv[i + 1])
        argv = argv[:i] + argv[i + 2:]
    args = [a for a in argv if not a.startswith("--")]
    path = Path(args[0]) if args else DEFAULT_AUDIT
    AUDIT_SQL = path.read_text(encoding="utf-8")
    pg = Pg()
    try:
        build(pg)
        rows = audit(pg, AUDIT_SQL)
        if baseline:
            print(f"what {path.name} reports ({len(rows)} rows):")
            for row in rows:
                print(f"  {row.get('severity'):8} {row.get('object'):38} {row.get('check')}")
            return 0
        r = Result()
        check_audit(pg, rows, r)
        check_behaviour(pg, r)
        check_grant_finding(pg, rows, r)
        check_recursion(pg, r)
        check_recipes(pg, r)
        if pages:
            check_pages(pg, r, pages)
        print(f"\n{r.ok} passed, {r.fail} failed")
        return 1 if r.fail else 0
    finally:
        pg.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
