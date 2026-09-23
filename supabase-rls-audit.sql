-- ============================================================================
--  Supabase RLS Security Auditor  v1.1
--  by TIC Association  ·  https://ticassociation.com/supabase-rls-audit
-- ----------------------------------------------------------------------------
--  WHAT THIS DOES
--  Paste this whole file into your Supabase SQL editor and run it. It reads
--  your database's own catalog (read-only, it changes NOTHING) and returns a
--  prioritized list of the row-level-security mistakes that most often let
--  one user read or write another user's data, or leave a table wide open.
--
--  SAFE TO RUN: this script only SELECTs from system catalogs. It does not
--  read your rows, write anything, or change any setting. It even runs inside
--  a READ ONLY transaction. Read the code and see for yourself.
--
--  HOW TO READ THE RESULT
--  One row per finding, worst first. Columns:
--    severity   CRITICAL > HIGH > MEDIUM > INFO
--    object     the table or view the finding is about
--    check      which rule fired
--    finding    what is wrong, in plain words
--    fix        a copy-paste starting point (review before running)
--
--  Nothing returned = no findings for the patterns below. That is good, and
--  it is not a full penetration test.
--
--  v1.1 (2026-09-24). Every check is now tested against a real PostgreSQL,
--  with policies known to be safe (must produce nothing) and known to be
--  dangerous (must produce the right finding), and every claim a finding
--  makes is proven by acting as a signed-in user. That testing corrected v1.0:
--    - v1.0 flagged an UPDATE policy with USING and no WITH CHECK as a hole.
--      It is not: PostgreSQL reuses USING as the check. v1.1 instead flags the
--      policy whose check is ALWAYS TRUE, which is the one that really lets a
--      user write rows with any values.
--    - v1.0 reported every default Supabase grant to the anon role, three rows
--      per table. Row level security already gates those grants, so v1.1 only
--      reports anon when a policy actually lets signed-out visitors in.
--    - v1.1 adds views that run with their creator's rights and skip RLS.
--  Needs PostgreSQL 15 or newer for the view check's fix (Supabase is 15+).
-- ============================================================================

with pol as (
  -- One row per policy on a public table, plus the condition PostgreSQL
  -- actually checks NEW rows against: WITH CHECK when present, otherwise
  -- USING for UPDATE and ALL policies. An INSERT policy has no USING to fall
  -- back on, so an INSERT policy with no WITH CHECK contributes no condition.
  select p.*,
         case when p.cmd = 'INSERT' then p.with_check
              else coalesce(p.with_check, p.qual) end as effective_check,
         ('public' = any(p.roles) or 'anon' = any(p.roles)) as reaches_anon
  from pg_policies p
  where p.schemaname = 'public'
),
findings as (

  -- 1) CRITICAL: RLS is disabled on a public table.
  select 1 as ord, 'CRITICAL' as severity,
         format('%I.%I', schemaname, tablename) as object,
         'RLS disabled' as check_name,
         'Row Level Security is OFF on this table. Supabase gives its API roles access to tables in the public schema by default, so without RLS anyone holding your public (anon or publishable) key can read and write every row. This is the most common way AI-built apps leak data.' as finding,
         format('alter table %I.%I enable row level security;%s-- then add policies for what users may do: with RLS on and no policy, every request is refused.',
                schemaname, tablename, chr(10)) as fix
  from pg_tables
  where schemaname = 'public' and rowsecurity = false

  union all

  -- 2) CRITICAL / HIGH: an INSERT (or ALL) policy whose check is always true.
  --    Proven: a signed-in user can insert a row carrying another user's id,
  --    and with no TO clause a signed-out visitor can insert too.
  select 2,
         case when reaches_anon then 'CRITICAL' else 'HIGH' end,
         format('%I.%I', schemaname, tablename),
         case when cmd = 'ALL' then 'Insert policy checks nothing (ALL policy)' else 'Insert policy checks nothing' end,
         format('Policy "%s" lets %s insert rows, and the check PostgreSQL applies to each new row is always true, so they can insert rows with any values, including another user''s id. That is how one user ends up creating data that appears to belong to someone else.',
                policyname,
                case when reaches_anon then 'anyone, including signed-out visitors,' else 'any signed-in user it applies to' end),
         format('-- replace the always-true check with an ownership check, for example:%s'
                'alter policy "%s" on %I.%I with check ((select auth.uid()) = user_id);',
                chr(10), policyname, schemaname, tablename)
  from pol
  where cmd in ('INSERT', 'ALL')
    and btrim(coalesce(effective_check, '')) = 'true'

  union all

  -- 3) HIGH: RLS is ON but the table has no policies at all.
  --    Proven: reads return nothing, inserts fail with 42501.
  select 3, 'HIGH',
         format('%I.%I', t.schemaname, t.tablename),
         'RLS on, zero policies',
         'Row Level Security is on but this table has no policies, so PostgreSQL denies everything by default: reads return no rows and inserts fail with error 42501. Usually RLS was switched on and the policies were never written.',
         format('-- example: let each user read and write only their own rows%s'
                'create policy "read own rows" on %I.%I for select to authenticated using ((select auth.uid()) = user_id);%s'
                'create policy "insert own rows" on %I.%I for insert to authenticated with check ((select auth.uid()) = user_id);',
                chr(10), t.schemaname, t.tablename, chr(10), t.schemaname, t.tablename)
  from pg_tables t
  where t.schemaname = 'public'
    and t.rowsecurity = true
    and not exists (select 1 from pg_policies p
                    where p.schemaname = t.schemaname and p.tablename = t.tablename)

  union all

  -- 4) HIGH / MEDIUM: an UPDATE, DELETE or ALL policy whose condition is
  --    always true. A filtered UPDATE or DELETE only reaches rows the user can
  --    READ, so this is HIGH when other users' rows are readable too, and
  --    MEDIUM when a narrower SELECT policy is still holding the line.
  select 4,
         case when exists (select 1 from pol s
                           where s.schemaname = p.schemaname and s.tablename = p.tablename
                             and s.cmd in ('SELECT', 'ALL')
                             and btrim(coalesce(s.qual, '')) = 'true')
              then 'HIGH' else 'MEDIUM' end,
         format('%I.%I', p.schemaname, p.tablename),
         format('Any row open to %s', p.cmd),
         format('Policy "%s" uses a condition that is always true for %s, so the only thing stopping %s from %s other users'' rows is your SELECT policy: a filtered %s only reaches rows the user can read. If other users'' rows are readable, they can be %s.',
                p.policyname, p.cmd,
                case when p.reaches_anon then 'anyone, including signed-out visitors,' else 'a signed-in user' end,
                case p.cmd when 'UPDATE' then 'changing' when 'DELETE' then 'deleting' else 'changing or deleting' end,
                case p.cmd when 'ALL' then 'UPDATE or DELETE' else p.cmd end,
                case p.cmd when 'UPDATE' then 'changed' when 'DELETE' then 'deleted' else 'changed or deleted' end),
         format('-- replace the always-true condition with an ownership check, for example:%s'
                'alter policy "%s" on %I.%I using ((select auth.uid()) = user_id);',
                chr(10), p.policyname, p.schemaname, p.tablename)
  from pol p
  where p.cmd in ('UPDATE', 'DELETE', 'ALL')
    and btrim(coalesce(p.qual, '')) = 'true'

  union all

  -- 5) HIGH: a view that runs with its creator's rights, not the reader's.
  --    Proven: through such a view a user read rows RLS hid from them.
  select 5, 'HIGH',
         format('%I.%I', n.nspname, c.relname),
         'View skips RLS',
         'This view runs with the rights of the role that created it, not the user who queries it, so it can return rows that the row level security on its tables would hide from that user.',
         format('alter view %I.%I set (security_invoker = on);', n.nspname, c.relname)
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public'
    and c.relkind = 'v'
    and not exists (select 1 from unnest(coalesce(c.reloptions, '{}'::text[])) o
                    where lower(o) in ('security_invoker=true', 'security_invoker=on',
                                       'security_invoker=1', 'security_invoker=yes'))

  union all

  -- 6) MEDIUM: an UPDATE policy whose check is always true.
  --    Proven both ways: with a narrower SELECT policy a user still cannot
  --    hand a row to someone else; on a publicly readable table they can.
  select 6, 'MEDIUM',
         format('%I.%I', schemaname, tablename),
         'Update policy checks nothing',
         format('Policy "%s" lets %s update rows, and the check PostgreSQL applies to the new version of a row is always true, so they can write any values into the rows it lets them update. Whether they can also hand a row to another user depends on your SELECT policy: if other users'' rows are readable, they can.',
                policyname,
                case when reaches_anon then 'anyone, including signed-out visitors,' else 'any signed-in user it applies to' end),
         format('-- replace the always-true check with an ownership check, for example:%s'
                'alter policy "%s" on %I.%I with check ((select auth.uid()) = user_id);',
                chr(10), policyname, schemaname, tablename)
  from pol
  where cmd = 'UPDATE'
    and btrim(coalesce(effective_check, '')) = 'true'

  union all

  -- 7) MEDIUM: rows readable by everyone the policy applies to.
  select 7, 'MEDIUM',
         format('%I.%I', schemaname, tablename),
         'Readable by everyone',
         format('Policy "%s" lets %s read every row in this table. Fine if the data is genuinely public; a leak if it holds anything private.',
                policyname,
                case when reaches_anon then 'anyone, including signed-out visitors,' else 'every signed-in user it applies to' end),
         format('-- if this table holds private data, replace the always-true condition, for example:%s'
                'alter policy "%s" on %I.%I using ((select auth.uid()) = user_id);',
                chr(10), policyname, schemaname, tablename)
  from pol
  where cmd = 'SELECT'
    and btrim(coalesce(qual, '')) = 'true'

  union all

  -- 8) INFO: an INSERT policy with no WITH CHECK grants nothing.
  --    Proven: even a user inserting their own row is refused with 42501.
  select 8, 'INFO',
         format('%I.%I', schemaname, tablename),
         'Insert policy grants nothing',
         format('Policy "%s" is an INSERT policy with no WITH CHECK. PostgreSQL takes no condition from it, so on its own it allows no inserts at all. If inserts to this table fail with error 42501, this is a likely reason.',
                policyname),
         format('alter policy "%s" on %I.%I with check ((select auth.uid()) = user_id);',
                policyname, schemaname, tablename)
  from pol
  where cmd = 'INSERT'
    and with_check is null

)

select severity, object, check_name as "check", finding, fix
from findings
order by case severity when 'CRITICAL' then 1 when 'HIGH' then 2 when 'MEDIUM' then 3 else 4 end,
         ord, object;
