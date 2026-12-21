-- Synthetic accounts only. Run via scripts/phase9/verify-sql.py on the disposable stack.
begin;
do $test$
declare
  who text;
  col text;
  privilege text;
  expected boolean;
begin
  if current_setting('dataplus.local_sql_test', true) is distinct from 'enabled' then
    raise exception 'Refusing to run outside the local SQL test harness.';
  end if;
  if not (select relrowsecurity from pg_class where oid='public.profiles'::regclass)
    or (select count(*) from pg_policies where schemaname='public' and tablename='profiles') <> 3
    or exists (select from pg_roles where rolname in ('anon','authenticated') and (rolbypassrls or rolsuper)) then
    raise exception 'Unexpected profiles RLS configuration';
  end if;
  foreach who in array array['anon','authenticated','service_role'] loop
    foreach privilege in array array['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER','MAINTAIN'] loop
      if has_table_privilege(who,'public.profiles',privilege) then
        raise exception 'Unexpected table grant for %: %', who, privilege;
      end if;
    end loop;
    foreach col in array array['id','full_name','avatar_url','created_at','last_sign_in_at'] loop
      foreach privilege in array array['SELECT','INSERT','UPDATE','REFERENCES'] loop
        expected := who='authenticated' and (privilege='SELECT'
                     or (privilege='UPDATE' and col<>'created_at')
                     or (privilege='INSERT' and col in ('id','full_name','avatar_url')));
        if has_column_privilege(who,'public.profiles',col,privilege) is distinct from expected
          or has_column_privilege(who,'public.profiles',col,privilege || ' WITH GRANT OPTION') then
          raise exception 'Column grant mismatch for %: % on %', who, privilege, col;
        end if;
      end loop;
    end loop;
    if has_function_privilege(who,'public.handle_new_user()','EXECUTE') then
      raise exception 'Direct trigger function grant for %', who;
    end if;
  end loop;
  if exists (
    select from pg_class c cross join lateral aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a
    where c.oid='public.profiles'::regclass and a.grantee=0
  ) or exists (
    select from pg_proc p cross join lateral aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    where p.oid='public.handle_new_user()'::regprocedure and a.grantee=0
  ) then raise exception 'PUBLIC grant on profiles or its trigger function'; end if;
end;
$test$;

-- Do not execute TRUNCATE, TRIGGER or MAINTAIN. The checks above test effective grants.
do $test$
declare
  a uuid := gen_random_uuid();
  b uuid := gen_random_uuid();
begin
  perform set_config('dataplus.profile_a',a::text,true);
  perform set_config('dataplus.profile_b',b::text,true);
  insert into auth.users (id,email,raw_user_meta_data,created_at)
    values (a, a::text || '@example.invalid','{"full_name":"Alpha"}', now() - interval '7 days'),
           (b, b::text || '@example.invalid','{"full_name":"Beta"}', now());
  if (select count(*) from public.profiles where (id=a and full_name='Alpha') or (id=b and full_name='Beta'))<>2 then
    raise exception 'Signup trigger failed';
  end if;
end;
$test$;

set local role anon;
do $test$
begin
  begin
    perform id from public.profiles limit 1;
    raise exception 'Anonymous SELECT succeeded';
  exception when insufficient_privilege then null;
  end;
  begin
    update public.profiles set full_name='denied' where id=current_setting('dataplus.profile_a')::uuid;
    raise exception 'Anonymous UPDATE succeeded';
  exception when insufficient_privilege then null;
  end;
end;
$test$;
reset role;

set local role authenticated;
do $test$
declare
  a uuid := current_setting('dataplus.profile_a')::uuid;
  b uuid := current_setting('dataplus.profile_b')::uuid;
  profile public.profiles;
begin
  perform set_config('request.jwt.claim.sub',a::text,true);
  perform set_config('request.jwt.claims',jsonb_build_object('role','authenticated','sub',a)::text,true);
  if auth.uid() is distinct from a or not row_security_active('public.profiles') then
    raise exception 'Authenticated test context missing';
  end if;
  select * into strict profile from public.profiles;
  if profile.id<>a or profile.full_name<>'Alpha' then raise exception 'Cross-user SELECT'; end if;
  if profile.created_at is distinct from now() - interval '7 days' then
    raise exception 'Signup did not preserve the Auth timestamp';
  end if;
  update public.profiles set last_sign_in_at=now() where id=a;
  if not found then raise exception 'Sign-in timestamp update blocked'; end if;
  -- PostgREST merge-duplicates writes every supplied column, including the conflict key.
  insert into public.profiles (id,full_name,avatar_url)
    values (a,'Alpha edited','avatar.png')
    on conflict (id) do update set id=excluded.id, full_name=excluded.full_name,
      avatar_url=excluded.avatar_url;
  if not exists (select from public.profiles where id=a and full_name='Alpha edited'
                 and avatar_url='avatar.png' and last_sign_in_at is not null
                 and created_at=profile.created_at) then
    raise exception 'Profile upsert failed';
  end if;
  begin
    update public.profiles set created_at=now() where id=a;
    raise exception 'Authenticated timestamp UPDATE succeeded';
  exception when insufficient_privilege then null;
  end;
  begin
    insert into public.profiles (id,created_at) values (a,now())
      on conflict (id) do update set created_at=excluded.created_at;
    raise exception 'Authenticated timestamp UPSERT succeeded';
  exception when insufficient_privilege then null;
  end;
  update public.profiles set full_name='denied' where id=b;
  if found then raise exception 'Cross-user UPDATE succeeded'; end if;
  begin
    update public.profiles set id=gen_random_uuid() where id=a;
    raise exception 'Owner reassignment succeeded';
  exception when insufficient_privilege then null;
  end;
  begin
    insert into public.profiles (id,full_name) values (b,'denied')
      on conflict (id) do update set full_name=excluded.full_name;
    raise exception 'Cross-user UPSERT succeeded';
  exception when insufficient_privilege then null;
  end;
  begin
    delete from public.profiles where id=a;
    raise exception 'Authenticated DELETE succeeded';
  exception when insufficient_privilege then null;
  end;
end;
$test$;
reset role;

-- Simulate a missing profile only for the freshly created second fixture.
do $test$
declare
  b uuid := current_setting('dataplus.profile_b')::uuid;
begin
  delete from public.profiles where id=b and full_name='Beta';
  if not found then raise exception 'Second fixture was modified'; end if;
end;
$test$;

set local role authenticated;
do $test$
declare
  b uuid := current_setting('dataplus.profile_b')::uuid;
begin
  perform set_config('request.jwt.claim.sub',b::text,true);
  perform set_config('request.jwt.claims',jsonb_build_object('role','authenticated','sub',b)::text,true);
  begin
    insert into public.profiles (id,last_sign_in_at) values (b,now());
    raise exception 'Unexpected INSERT on last_sign_in_at';
  exception when insufficient_privilege then null;
  end;
  begin
    insert into public.profiles (id,created_at) values (b,now() - interval '1 year');
    raise exception 'Authenticated timestamp INSERT succeeded';
  exception when insufficient_privilege then null;
  end;
  insert into public.profiles (id,full_name,avatar_url) values (b,'Restored',null)
    on conflict (id) do update set id=excluded.id, full_name=excluded.full_name,
      avatar_url=excluded.avatar_url;
  if (select count(*) from public.profiles)<>1 or not exists (
    select from public.profiles where id=b and full_name='Restored' and created_at=now()
  ) then raise exception 'Own profile recovery failed'; end if;
end;
$test$;
reset role;
rollback;
