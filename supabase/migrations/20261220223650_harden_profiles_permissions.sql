-- Phase 9, PostgreSQL 17. Keep the existing RLS policies and registration trigger.
-- The API reads profiles under the user's JWT. No direct service_role access is needed.
revoke all privileges on table public.profiles from public, anon, authenticated, service_role;

-- Explicit columns avoid automatically exposing future fields. PostgREST's merge-duplicates
-- sets every supplied column, including id. RLS checks both old and new id.
-- Only the signup trigger or the database default supplies created_at.
grant select (id, full_name, avatar_url, created_at, last_sign_in_at),
      insert (id, full_name, avatar_url),
      update (id, full_name, avatar_url, last_sign_in_at)
  on table public.profiles to authenticated;

-- The existing auth.users trigger runs this function as its owner.
-- All application relations in its body are schema-qualified.
revoke all privileges on function public.handle_new_user() from public, anon, authenticated, service_role;
alter function public.handle_new_user() set search_path = pg_catalog, pg_temp;

-- Fail closed on unexpected inherited privileges without changing role memberships.
do $profiles$
declare
  client_role text;
begin
  if not (select relrowsecurity from pg_catalog.pg_class where oid='public.profiles'::regclass)
    or exists (select from pg_catalog.pg_roles where rolname='authenticated' and (rolsuper or rolbypassrls))
    or not exists (select from pg_catalog.pg_trigger
                   where tgrelid='auth.users'::regclass and tgname='on_auth_user_created'
                     and tgfoid='public.handle_new_user()'::regprocedure and tgenabled in ('O','A')) then
    raise exception 'Expected protected profiles table and active registration trigger';
  end if;
  foreach client_role in array array['anon','authenticated','service_role'] loop
    if pg_catalog.has_table_privilege(client_role,'public.profiles',
         'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
      or pg_catalog.has_function_privilege(client_role,'public.handle_new_user()','EXECUTE')
      or (client_role<>'authenticated' and pg_catalog.has_any_column_privilege(
          client_role,'public.profiles','SELECT,INSERT,UPDATE,REFERENCES')) then
      raise exception 'Unexpected effective profiles privileges for %', client_role;
    end if;
  end loop;
  if pg_catalog.has_column_privilege('authenticated','public.profiles','created_at','INSERT,UPDATE')
    or pg_catalog.has_column_privilege('authenticated','public.profiles','last_sign_in_at','INSERT')
    or pg_catalog.has_any_column_privilege('authenticated','public.profiles',
          'REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION,UPDATE WITH GRANT OPTION') then
    raise exception 'Unexpected authenticated column grants on profiles';
  end if;
end;
$profiles$;
