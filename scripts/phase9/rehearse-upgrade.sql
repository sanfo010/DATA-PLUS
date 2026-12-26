-- Only on the empty local CLI stack created by the dedicated CI job.
-- All synthetic Auth, Storage metadata and application writes roll back together.
begin;
set local lock_timeout = '3s';
do $$
begin
  if current_setting('dataplus.local_sql_test', true) is distinct from 'enabled'
    or to_regclass('public.profiles') is not null
    or to_regclass('public.devices') is not null
    or exists (select from pg_tables where schemaname = 'public')
  then raise exception 'An empty local project is required'; end if;
end $$;
\ir ../../supabase/migrations/202611231347_create_profiles.sql
\ir ../../supabase/migrations/202611231430_create_wallet.sql
\ir ../../supabase/migrations/202611231431_repair_profile_access.sql
\ir ../../supabase/migrations/202611231432_profile_avatar_delete.sql
\ir ../../supabase/migrations/202611231700_create_devices_and_vpn_sessions.sql
\ir ../../supabase/migrations/202611241245_create_wireguard_device_peers_and_lab_sessions.sql

do $$
declare
  u uuid := gen_random_uuid();
  d uuid := gen_random_uuid();
  w uuid := gen_random_uuid();
  r uuid := gen_random_uuid();
  p uuid := gen_random_uuid();
begin
  insert into auth.users(id, email, raw_user_meta_data, created_at)
    values (u, u::text || '@example.invalid', '{"full_name":"Phase 9"}', now() - interval '1 day');
  insert into public.wallets(id,user_id,available_mb,reserved_mb,consumed_mb) values (w,u,13,7,2);
  insert into public.reservations(id,user_id,wallet_id,amount_mb) values (r,u,w,7);
  insert into public.transactions(user_id,wallet_id,reservation_id,kind,amount_mb)
    values (u,w,r,'reservation',7);
  insert into public.devices(id,user_id,device_name,platform,registration_key)
    values (d,u,'Synthetic device','android',gen_random_uuid());
  -- INSERT also creates the ninth row in vpn_session_events via the original trigger.
  insert into public.vpn_sessions(user_id,device_id,idempotency_key,status,stopped_at)
    values (u,d,gen_random_uuid(),'stopped',now());
  insert into public.wireguard_device_peers(id,user_id,device_id,public_key,assigned_ip)
    values (p,u,d,encode(decode(repeat('15',32),'hex'),'base64'),'10.78.0.10');
  insert into public.vpn_lab_sessions(user_id,device_id,peer_id,gateway_mode,idempotency_key,
                                      status,rx_bytes,tx_bytes,stopped_at)
    values (u,d,p,'device_peer',gen_random_uuid(),'stopped','9007199254740993','209',now());
end $$;

create temporary table baseline (relation_name text primary key, payload jsonb not null);
do $$
declare
  t text;
  row_data jsonb;
begin
  for t in select tablename from pg_tables where schemaname='public' order by tablename loop
    execute format('select jsonb_agg(to_jsonb(r)) from public.%I r',t) into row_data;
    if jsonb_array_length(row_data) is distinct from 1 then raise exception 'Missing fixture in %',t; end if;
    insert into baseline values (t,row_data);
  end loop;
  if (select count(*) from baseline) <> 9 then raise exception 'Expected nine baseline tables'; end if;
end $$;

create function pg_temp.assert_preserved(upgraded boolean) returns void language plpgsql as $$
declare
  old_row record;
  new_rows jsonb;
begin
  for old_row in select * from baseline loop
    execute format('select jsonb_agg(to_jsonb(r)) from public.%I r', old_row.relation_name) into new_rows;
    if upgraded and old_row.relation_name = 'wireguard_device_peers' then
      if new_rows #> '{0,gateway_identity}' is distinct from 'null'::jsonb then
        raise exception 'Legacy peer must have no inferred gateway identity';
      end if;
      new_rows := new_rows #- '{0,gateway_identity}';
    end if;
    if new_rows is distinct from old_row.payload then
      raise exception 'Changed data in %', old_row.relation_name;
    end if;
  end loop;
  if upgraded is distinct from (to_regclass('public.wireguard_device_peer_ip_reservations') is not null)
    or upgraded is distinct from (to_regclass('public.wireguard_device_peer_revocations') is not null)
    or upgraded is distinct from (to_regprocedure('public.get_wireguard_gateway_inventory(uuid)') is not null)
    or upgraded is distinct from (not has_column_privilege('authenticated','public.profiles','created_at','INSERT'))
  then raise exception 'Wrong upgrade or rollback state'; end if;
end $$;

select pg_temp.assert_preserved(false);
savepoint m6;
lock table public.profiles, public.wallets, public.reservations, public.transactions,
  public.devices, public.vpn_sessions, public.vpn_session_events, public.wireguard_device_peers,
  public.vpn_lab_sessions in access exclusive mode nowait;
\ir ../../supabase/migrations/202611291700_reserve_wireguard_device_peer_addresses.sql
\ir ../../supabase/migrations/202611301800_wireguard_peer_revocation_saga.sql
\ir ../../supabase/migrations/20261220083342_wireguard_gateway_inventory.sql
\ir ../../supabase/migrations/20261220223650_harden_profiles_permissions.sql
select pg_temp.assert_preserved(true);
rollback to m6;
select pg_temp.assert_preserved(false);
\echo PHASE9_UPGRADE_AND_ROLLBACK_OK
rollback;
