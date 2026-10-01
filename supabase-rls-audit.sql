-- ============================================================================
--  Supabase RLS Security Auditor  v1.3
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
--  v1.3 (2026-10-01). Supabase stops granting new tables in the public
--  schema to its API roles automatically. A table whose policies let a role
--  in, but where that role holds no privilege, fails with 42501 "permission
--  denied for table" before any policy runs. v1.3 reports it as "API role has
--  no grant" with the GRANT that fixes it. And a table with RLS off that the
--  API roles hold no privilege on is refused to them today (tested), so it
--  is now MEDIUM, not CRITICAL: it opens the moment someone grants it.
--
--  v1.2 (2026-09-24). A view that filters its rows by the signed-in user is
--  safe to READ, but if it runs with its creator's rights and can be written
--  through, writes skip RLS: tested, a signed-in user inserted a row as
--  another user and moved their own row to another user. v1.2 reports that
--  as "View writes skip RLS" instead of calling the view a read leak, and no
--  longer reports a filtered view that cannot be written through or that has
--  a check option.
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
  --    MEDIUM instead when neither anon nor authenticated holds any privilege
  --    on it (proven: the API gets 42501 and reads nothing), because then the
  --    table is closed today and opens the moment someone grants it.
  select 1 as ord,
         case when t.api_closed then 'MEDIUM' else 'CRITICAL' end as severity,
         format('%I.%I', t.schemaname, t.tablename) as object,
         'RLS disabled' as check_name,
         case when t.api_closed
              then 'Row Level Security is OFF on this table, but right now neither the anon nor the authenticated role holds any privilege on it, so the API is refused with 42501 permission denied for table. The moment someone grants them access, for example to make that error go away, anyone holding your public key can read and write every row. Turn RLS on and write policies before granting.'
              else 'Row Level Security is OFF on this table and your API roles (anon or authenticated) hold privileges on it, so nothing filters their requests: whatever those privileges allow, they can do to every row, for anyone holding your public (anon or publishable) key or signed in. This is the most common way AI-built apps leak data.'
         end as finding,
         format('alter table %I.%I enable row level security;%s-- then add policies for what users may do: with RLS on and no policy, every request is refused.',
                t.schemaname, t.tablename, chr(10)) as fix
  from (
    select pt.schemaname, pt.tablename,
           -- the API roles exist and neither can select, insert, update or delete
           (exists (select 1 from pg_roles r where r.rolname in ('anon', 'authenticated'))
            and not exists (select 1 from pg_roles r
                            where r.rolname in ('anon', 'authenticated')
                              and (has_any_column_privilege(r.oid, format('%I.%I', pt.schemaname, pt.tablename)::regclass, 'SELECT')
                                or has_any_column_privilege(r.oid, format('%I.%I', pt.schemaname, pt.tablename)::regclass, 'INSERT')
                                or has_any_column_privilege(r.oid, format('%I.%I', pt.schemaname, pt.tablename)::regclass, 'UPDATE')
                                or has_table_privilege(r.oid, format('%I.%I', pt.schemaname, pt.tablename)::regclass, 'DELETE')))) as api_closed
    from pg_tables pt
    where pt.schemaname = 'public' and pt.rowsecurity = false
  ) t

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
  --    Two different holes, both proven:
  --    - a view with no filter by the signed-in user returns rows RLS hid;
  --    - a view that DOES filter by the signed-in user is safe to read, but if
  --      the API roles can write through it, the writes skip RLS: a user
  --      inserted a row as another user and moved their own row to another
  --      user. A check option or security_invoker refuses both.
  --    A filtered view that cannot be written through, or that has a check
  --    option, is not reported.
  select 5, 'HIGH',
         format('%I.%I', v.nspname, v.relname),
         case when v.filters_by_user then 'View writes skip RLS' else 'View skips RLS' end,
         case when v.filters_by_user
              then 'This view filters its rows by the signed-in user, so reading through it is limited to their rows. But it runs with the rights of the role that created it, and it can be written through, so those writes skip row level security: a signed-in user can insert rows carrying another user''s id, or move one of their own rows to another user.'
              else 'This view runs with the rights of the role that created it, not the user who queries it, and nothing in it filters by the signed-in user, so it can return rows that the row level security on its tables would hide from that user.'
                   || case when v.writable then ' It can also be written through, and those writes skip row level security too.' else '' end
         end,
         case when v.filters_by_user
              then format('alter view %I.%I set (security_invoker = on);%s-- or keep the view''s rights and refuse rows outside its filter: alter view %I.%I set (check_option = local);',
                          v.nspname, v.relname, chr(10), v.nspname, v.relname)
              else format('alter view %I.%I set (security_invoker = on);', v.nspname, v.relname)
         end
  from (
    select n.nspname, c.relname,
           -- "filters by the signed-in user": its WHERE clause mentions auth.uid() or auth.jwt()
           coalesce(pg_get_viewdef(c.oid) ~* '\mwhere\M.*\mauth\.(uid|jwt)\s*\(', false) as filters_by_user,
           -- the API roles can write through it: auto-updatable and granted INSERT or UPDATE
           ((pg_relation_is_updatable(c.oid::regclass, false) & 12) <> 0
             and coalesce(has_table_privilege((select oid from pg_roles where rolname = 'authenticated'), c.oid, 'INSERT')
                       or has_table_privilege((select oid from pg_roles where rolname = 'authenticated'), c.oid, 'UPDATE')
                       or has_table_privilege((select oid from pg_roles where rolname = 'anon'), c.oid, 'INSERT')
                       or has_table_privilege((select oid from pg_roles where rolname = 'anon'), c.oid, 'UPDATE'), false)) as writable,
           exists (select 1 from unnest(coalesce(c.reloptions, '{}'::text[])) o
                   where lower(o) like 'check_option=%') as has_check_option
    from pg_class c
    join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public'
      and c.relkind = 'v'
      and not exists (select 1 from unnest(coalesce(c.reloptions, '{}'::text[])) o
                      where lower(o) in ('security_invoker=true', 'security_invoker=on',
                                         'security_invoker=1', 'security_invoker=yes'))
  ) v
  where not v.filters_by_user
     or (v.writable and not v.has_check_option)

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

  union all

  -- 9) HIGH: a policy lets an API role in, but the role holds no privilege
  --    for that command on the table. PostgreSQL checks privileges before
  --    any policy, so the app gets 42501 "permission denied for table" and
  --    the policies never run. Proven: refused before the printed grant,
  --    working after it, with RLS still filtering rows. Supabase stops
  --    granting new public tables to the API roles automatically, so tables
  --    created after that change reaches a project start this way.
  --    A policy names the role it is for: anon or authenticated explicitly,
  --    or no TO clause (PUBLIC), which is checked for authenticated only. An
  --    ALL policy needs SELECT. Tables with RLS off are left to check 1.
  select 9, 'HIGH',
         format('%I.%I', g.schemaname, g.tablename),
         'API role has no grant',
         format('Policies on this table let the %s role %s rows, but that role has no %s privilege on the table, so the app gets error 42501 permission denied for table %s and the policies never run. Supabase no longer grants new tables in the public schema to the API roles automatically, so a table created after that change starts this way.',
                g.rolname,
                string_agg(lower(g.priv), ', ' order by g.n),
                string_agg(g.priv, ', ' order by g.n),
                g.tablename),
         format('grant %s on %I.%I to %I;%s-- row level security still decides which rows; grant only what the app needs.',
                string_agg(lower(g.priv), ', ' order by g.n),
                g.schemaname, g.tablename, g.rolname, chr(10))
  from (
    select distinct p.schemaname, p.tablename, r.rolname, need.priv, need.n
    from pol p
    join pg_tables t on t.schemaname = p.schemaname and t.tablename = p.tablename and t.rowsecurity
    join pg_roles r on r.rolname in ('anon', 'authenticated')
                   and (r.rolname = any(p.roles) or (r.rolname = 'authenticated' and 'public' = any(p.roles)))
    cross join lateral (select case p.cmd when 'ALL' then 'SELECT' else p.cmd end as priv) c
    cross join lateral (select c.priv,
                               array_position(array['SELECT', 'INSERT', 'UPDATE', 'DELETE'], c.priv) as n) need
    where not case need.priv
                when 'DELETE' then has_table_privilege(r.oid, format('%I.%I', p.schemaname, p.tablename)::regclass, 'DELETE')
                else has_any_column_privilege(r.oid, format('%I.%I', p.schemaname, p.tablename)::regclass, need.priv)
              end
  ) g
  group by g.schemaname, g.tablename, g.rolname

)

select severity, object, check_name as "check", finding, fix
from findings
order by case severity when 'CRITICAL' then 1 when 'HIGH' then 2 when 'MEDIUM' then 3 else 4 end,
         ord, object;
