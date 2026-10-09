-- A view over notes runs with its creator's rights.
create view public.all_notes as select id, user_id, body from public.notes;
-- A scheduled job that plain PostgreSQL cannot run: this statement is reported as a warning.
create extension if not exists pg_cron;
