-- Run only against local Supabase after setting dataplus.local_sql_test=enabled.
-- Pass the local test password via dataplus.local_sql_test_password for dblink.
do $$
begin
  if current_setting('dataplus.local_sql_test', true) is distinct from 'enabled' then
    raise exception 'Refusing to run without the explicit local SQL-test guard.';
  end if;
end;
$$;

begin;

create extension if not exists dblink;

select set_config('request.jwt.claim.role', 'service_role', true);
select set_config('request.jwt.claim.sub', '00000000-0000-4000-8000-000000000001', true);
select set_config(
  'request.jwt.claims',
  '{"role":"service_role","sub":"00000000-0000-4000-8000-000000000001"}',
  true
);

do $$
declare
  -- Supabase's postgres role needs password authentication for dblink. Use
  -- the server's own address and port inside Docker, or its native socket.
  v_connection constant text := format(
    'host=%s port=%s dbname=%s user=%s connect_timeout=5 password=%s',
    coalesce(host(inet_server_addr()), split_part(current_setting('unix_socket_directories'), ',', 1)),
    current_setting('port'), current_database(), current_user,
    current_setting('dataplus.local_sql_test_password', true)
  );
  v_user_id constant uuid := '00000000-0000-4000-8000-000000000001';
  v_device_id constant uuid := '00000000-0000-4000-8000-000000000002';
  v_device_two_id constant uuid := '00000000-0000-4000-8000-000000000003';
  v_orphan_device_id constant uuid := '00000000-0000-4000-8000-000000000004';
  v_legacy_device_id constant uuid := '00000000-0000-4000-8000-000000000005';
  v_revoked_device_id constant uuid := '00000000-0000-4000-8000-000000000006';
  v_empty_device_id constant uuid := '00000000-0000-4000-8000-000000000007';
  v_unverified_device_id constant uuid := '00000000-0000-4000-8000-000000000008';
  v_active_reservation_device_id constant uuid := '00000000-0000-4000-8000-000000000009';
  v_collision_reservation_device_id constant uuid := '00000000-0000-4000-8000-000000000010';
  v_concurrent_empty_device_id constant uuid := '00000000-0000-4000-8000-000000000041';
  v_gateway_unavailable_device_id constant uuid := '00000000-0000-4000-8000-000000000042';
  v_mask_collision_peer_device_id constant uuid := '00000000-0000-4000-8000-000000000024';
  v_mask_collision_reservation_device_id constant uuid := '00000000-0000-4000-8000-000000000025';
  v_concurrency_user_id constant uuid := '00000000-0000-4000-8000-000000000022';
  v_concurrency_device_id constant uuid := '00000000-0000-4000-8000-000000000023';
  v_allocator_device_id constant uuid := '00000000-0000-4000-8000-000000000026';
  v_ipv6_collision_device_id constant uuid := '00000000-0000-4000-8000-000000000035';
  v_expired_lease_device_id constant uuid := '00000000-0000-4000-8000-000000000037';
  v_peer_id uuid;
  v_peer_two_id uuid;
  v_historical_peer_id uuid;
  v_legacy_peer_id uuid;
  v_legacy_operation_id uuid;
  v_legacy_target_id uuid;
  v_revoked_peer_id uuid;
  v_unverified_peer_id uuid;
  v_session_id uuid;
  v_legacy_session_id uuid;
  v_operation public.wireguard_device_peer_revocations;
  v_claim public.wireguard_device_peer_revocations;
  v_completed public.wireguard_device_peer_revocations;
  v_session public.vpn_lab_sessions;
  v_old_lease_token uuid;
  v_old_fencing_epoch bigint;
  v_error_raised boolean;
  v_lock_acquired boolean;
  v_target_count integer;
  v_target_source text;
  v_target_ambiguous boolean;
  v_reserved_ip text;
  v_target_id uuid;
  v_second_target_id uuid;
  v_snapshot_ip inet;
  v_attestation public.wireguard_device_peer_revocation_attestations;
  v_completed_at timestamptz;
  v_test_key constant text := repeat('A', 43) || '=';
  v_second_test_key constant text := repeat('I', 43) || '=';
begin
  if not exists (select 1 from pg_roles where rolname = 'service_role') then
    raise exception 'This test requires the local Supabase service_role.';
  end if;
  -- INET compares the shared network prefix before the host bits. Use
  -- reservation networks whose base is above the lower bound 10.78.0.10.
  if '10.78.0.10/24'::inet >= inet '10.78.0.10'
    or not ('10.78.0.10/32'::inet >= inet '10.78.0.10')
    or not ('10.78.0.15/30'::inet >= inet '10.78.0.10')
    or not ('10.78.0.15/30'::inet <= inet '10.78.0.254') then
    raise exception 'PostgreSQL inet ordering does not match the reservation range fixture assumptions.';
  end if;
  if not exists (
    select 1 from pg_class
    where oid = 'public.wireguard_device_peer_revocations'::regclass
      and relrowsecurity
  ) then
    raise exception 'Revocation operation RLS is not enabled.';
  end if;
  if exists (
    select 1
    from pg_class
    where oid in (
      'public.wireguard_device_peer_revocation_targets'::regclass,
      'public.wireguard_device_peer_revocation_attestations'::regclass,
      'public.wireguard_device_peer_revocation_manual_resolutions'::regclass,
      'public.wireguard_device_peer_revocation_finalization_authorizations'::regclass
    )
      and not relrowsecurity
  ) then
    raise exception 'Private revocation support tables must have RLS enabled.';
  end if;
  if has_table_privilege('service_role', 'public.wireguard_device_peer_revocation_targets', 'SELECT')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_revocation_targets', 'INSERT')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_revocation_targets', 'UPDATE')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_revocation_targets', 'DELETE')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_revocation_attestations', 'SELECT')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_revocation_attestations', 'INSERT')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_revocation_attestations', 'UPDATE')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_revocation_attestations', 'DELETE')
    or has_table_privilege('authenticated', 'public.wireguard_device_peer_revocation_attestations', 'SELECT')
    or has_table_privilege('authenticated', 'public.wireguard_device_peer_revocation_attestations', 'INSERT')
    or has_table_privilege('authenticated', 'public.wireguard_device_peer_revocation_attestations', 'UPDATE')
    or has_table_privilege('authenticated', 'public.wireguard_device_peer_revocation_attestations', 'DELETE')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_revocation_manual_resolutions', 'SELECT')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_revocation_finalization_authorizations', 'SELECT')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_ip_reservations', 'TRUNCATE')
    or not has_table_privilege('service_role', 'public.wireguard_device_peer_ip_reservations', 'DELETE')
    or not has_table_privilege('service_role', 'public.wireguard_device_peer_ip_reservations', 'INSERT')
    or has_table_privilege('anon', 'public.wireguard_device_peer_ip_reservations', 'DELETE')
    or has_table_privilege('authenticated', 'public.wireguard_device_peer_ip_reservations', 'DELETE')
    or has_table_privilege('anon', 'public.wireguard_device_peer_ip_reservations', 'TRUNCATE')
    or has_table_privilege('authenticated', 'public.wireguard_device_peer_ip_reservations', 'TRUNCATE')
    or has_table_privilege('authenticated', 'public.wireguard_device_peer_revocation_targets', 'SELECT')
    or has_function_privilege(
      'anon',
      'public.get_wireguard_peer_revocation_targets(uuid,uuid,bigint,integer)',
      'EXECUTE'
    )
    or has_function_privilege(
      'authenticated',
      'public.get_wireguard_peer_revocation_targets(uuid,uuid,bigint,integer)',
      'EXECUTE'
    )
    or has_function_privilege(
      'service_role',
      'public.get_wireguard_peer_revocation_targets(uuid,uuid,bigint,integer)',
      'EXECUTE'
    )
    or has_function_privilege(
      'anon',
      'public.get_wireguard_peer_revocation_targets_v2(uuid,uuid,bigint,integer)',
      'EXECUTE'
    )
    or has_function_privilege(
      'authenticated',
      'public.get_wireguard_peer_revocation_targets_v2(uuid,uuid,bigint,integer)',
      'EXECUTE'
    )
    or not has_function_privilege(
      'service_role',
      'public.get_wireguard_peer_revocation_targets_v2(uuid,uuid,bigint,integer)',
      'EXECUTE'
    )
    or has_function_privilege(
      'authenticated',
      'public.record_wireguard_peer_revocation_target_attestation(uuid,uuid,uuid,uuid,bigint,integer,text,text,text)',
      'EXECUTE'
    )
    or has_function_privilege(
      'service_role',
      'public.is_wireguard_peer_revocation_target_ambiguous(uuid,uuid)',
      'EXECUTE'
    )
    or has_function_privilege(
      'authenticated',
      'public.is_wireguard_peer_revocation_target_ambiguous(uuid,uuid)',
      'EXECUTE'
    )
    or not has_function_privilege(
      'service_role',
      'public.record_wireguard_peer_revocation_target_attestation(uuid,uuid,uuid,uuid,bigint,integer,text,text,text)',
      'EXECUTE'
    )
    or has_function_privilege(
      'service_role',
      'public.resolve_wireguard_peer_revocation_manual_review(uuid,text)',
      'EXECUTE'
    )
    or not has_function_privilege(
      'authenticated',
      'public.resolve_wireguard_peer_revocation_manual_review(uuid,text)',
      'EXECUTE'
    ) then
    raise exception 'Target snapshots and manual-resolution RPC grants are not restricted.';
  end if;
  if not exists (
    select 1
    from pg_proc v1
    join pg_proc v2
      on v2.oid = 'public.get_wireguard_peer_revocation_targets_v2(uuid,uuid,bigint,integer)'::regprocedure
    where v1.oid = 'public.get_wireguard_peer_revocation_targets(uuid,uuid,bigint,integer)'::regprocedure
      and v1.proowner = v2.proowner
      and v1.proowner <> (select oid from pg_roles where rolname = 'service_role')
      and v1.prosecdef
      and v2.prosecdef
      and v1.proconfig @> array['search_path=pg_catalog, public, auth, pg_temp']
      and v2.proconfig @> array['search_path=pg_catalog, public, auth, pg_temp']
      and has_function_privilege(v1.proowner, v1.oid, 'EXECUTE')
  ) then
    raise exception 'The V1 helper must remain executable only by the trusted V2 definer owner.';
  end if;
  if exists (
    select 1
    from pg_proc
    where oid in (
      'public.get_wireguard_peer_revocation_targets(uuid,uuid,bigint,integer)'::regprocedure,
      'public.get_wireguard_peer_revocation_targets_v2(uuid,uuid,bigint,integer)'::regprocedure
    )
      and 'private_key' = any(proargnames)
  ) then
    raise exception 'The worker target RPC must not expose private-key fields.';
  end if;
  if has_table_privilege('service_role', 'public.wireguard_device_peer_revocations', 'SELECT')
    or has_table_privilege('service_role', 'public.wireguard_device_peer_revocations', 'INSERT')
    or has_table_privilege('authenticated', 'public.wireguard_device_peer_revocations', 'SELECT') then
    raise exception 'Direct operation-table access must be revoked.';
  end if;
  if not has_function_privilege(
    'service_role',
    'public.begin_wireguard_peer_revocation(uuid,uuid,text,uuid,uuid,text)',
    'EXECUTE'
  ) or has_function_privilege(
    'authenticated',
    'public.begin_wireguard_peer_revocation(uuid,uuid,text,uuid,uuid,text)',
    'EXECUTE'
  ) then
    raise exception 'Revocation RPC grants are not restricted to service_role.';
  end if;
  if not has_function_privilege(
    'service_role',
    'public.reserve_wireguard_device_peer(uuid,text)',
    'EXECUTE'
  ) or has_function_privilege(
    'authenticated',
    'public.reserve_wireguard_device_peer(uuid,text)',
    'EXECUTE'
  ) then
    raise exception 'The reservation RPC grants are not restricted to service_role.';
  end if;

  -- The second connection tries the same user lock while this transaction holds it.
  perform public.dblink_connect('revocation_concurrency', v_connection);
  perform pg_advisory_xact_lock(hashtextextended(v_user_id::text, 0));
  select lock_acquired into v_lock_acquired
  from public.dblink(
    'revocation_concurrency',
    format(
      'select pg_try_advisory_xact_lock(%s)',
      hashtextextended(v_user_id::text, 0)
    )
  ) as concurrent_transaction(lock_acquired boolean);
  if v_lock_acquired then
    raise exception 'Concurrent transaction unexpectedly acquired the user serialization lock.';
  end if;
  perform public.dblink_disconnect('revocation_concurrency');

  insert into auth.users (
    id, aud, role, email, encrypted_password, email_confirmed_at,
    raw_app_meta_data, raw_user_meta_data, created_at, updated_at
  )
  values (
    v_user_id, 'authenticated', 'authenticated',
    'revocation-saga-local-test@example.invalid', '',
    clock_timestamp(), '{}'::jsonb, '{}'::jsonb, clock_timestamp(), clock_timestamp()
  );

  insert into auth.users (
    id, aud, role, email, encrypted_password, email_confirmed_at,
    raw_app_meta_data, raw_user_meta_data, created_at, updated_at
  )
  values (
    v_concurrency_user_id, 'authenticated', 'authenticated',
    'revocation-saga-concurrency@example.invalid', '',
    clock_timestamp(), '{}'::jsonb, '{}'::jsonb, clock_timestamp(), clock_timestamp()
  );

  insert into public.devices (id, user_id, device_name, platform, registration_key)
  values
    (v_device_id, v_user_id, 'Saga test device', 'unknown', '00000000-0000-4000-8000-000000000012'),
    (v_device_two_id, v_user_id, 'Saga manual review device', 'unknown', '00000000-0000-4000-8000-000000000013'),
    (v_orphan_device_id, v_user_id, 'Saga orphan peer device', 'unknown', '00000000-0000-4000-8000-000000000014'),
    (v_legacy_device_id, v_user_id, 'Saga legacy session device', 'unknown', '00000000-0000-4000-8000-000000000015'),
    (v_revoked_device_id, v_user_id, 'Saga legacy RPC device', 'unknown', '00000000-0000-4000-8000-000000000016'),
    (v_empty_device_id, v_user_id, 'Saga empty target device', 'unknown', '00000000-0000-4000-8000-000000000018'),
    (v_unverified_device_id, v_user_id, 'Saga unverified legacy device', 'unknown', '00000000-0000-4000-8000-000000000019'),
    (v_active_reservation_device_id, v_user_id, 'Saga active reservation device', 'unknown', '00000000-0000-4000-8000-000000000020'),
    (v_collision_reservation_device_id, v_user_id, 'Saga address collision device', 'unknown', '00000000-0000-4000-8000-000000000021'),
    (v_mask_collision_peer_device_id, v_user_id, 'Saga mask collision peer', 'unknown', '00000000-0000-4000-8000-000000000026'),
    (v_mask_collision_reservation_device_id, v_user_id, 'Saga mask collision reservation', 'unknown', '00000000-0000-4000-8000-000000000027'),
    (v_concurrency_device_id, v_user_id, 'Saga reservation concurrency device', 'unknown', '00000000-0000-4000-8000-000000000028'),
    (v_allocator_device_id, v_user_id, 'Saga normalized allocator device', 'unknown', '00000000-0000-4000-8000-000000000034'),
    (v_ipv6_collision_device_id, v_user_id, 'Saga IPv6 collision device', 'unknown', '00000000-0000-4000-8000-000000000038'),
    (v_expired_lease_device_id, v_user_id, 'Saga expired lease device', 'unknown', '00000000-0000-4000-8000-000000000040'),
    (v_concurrent_empty_device_id, v_user_id, 'Saga concurrent empty-inventory device', 'unknown', '00000000-0000-4000-8000-000000000043'),
    (v_gateway_unavailable_device_id, v_user_id, 'Saga unavailable-gateway device', 'unknown', '00000000-0000-4000-8000-000000000044');

  insert into public.wireguard_device_peers (
    user_id, device_id, key_version, public_key, assigned_ip
  )
  values (v_user_id, v_device_id, 1, v_test_key, '10.78.0.15')
  returning id into v_peer_id;

  insert into public.wireguard_device_peers (
    user_id, device_id, key_version, public_key, assigned_ip, status, revoked_at
  )
  values (
    v_user_id, v_device_id, 3, v_second_test_key, '10.78.0.11/32',
    'revoked', clock_timestamp()
  )
  returning id into v_historical_peer_id;

  insert into public.wireguard_device_peer_ip_reservations (device_id, public_key, assigned_ip)
  values (v_device_id, v_test_key, '10.78.0.15/30');

  insert into public.wireguard_device_peer_ip_reservations (device_id, public_key, assigned_ip)
  values (v_orphan_device_id, repeat('C', 43) || '=', '10.78.0.16');

  insert into public.wireguard_device_peer_ip_reservations (
    device_id, public_key, assigned_ip
  )
  values (v_collision_reservation_device_id, repeat('H', 43) || '=', '10.78.0.12/32');

  insert into public.wireguard_device_peers (
    user_id, device_id, key_version, public_key, assigned_ip, status, revoked_at
  )
  values (
    v_user_id, v_mask_collision_peer_device_id, 1, repeat('M', 43) || '=',
    '10.78.0.23/24', 'revoked', clock_timestamp()
  );
  insert into public.wireguard_device_peer_ip_reservations (
    device_id, public_key, assigned_ip
  )
  values (
    v_mask_collision_reservation_device_id, repeat('N', 43) || '=', '10.78.0.23/28'
  );
  -- The insert trigger locks the owner's ID until rollback. Assign this
  -- fixture to the second user afterwards so dblink can take that user's
  -- lock while the local transaction still sees the existing reservation.
  insert into public.wireguard_device_peer_ip_reservations (
    device_id, public_key, assigned_ip
  )
  values (v_concurrency_device_id, repeat('P', 43) || '=', '10.78.0.24');
  update public.devices set user_id = v_concurrency_user_id
  where id = v_concurrency_device_id;

  insert into public.wireguard_device_peers (
    user_id, device_id, key_version, public_key, assigned_ip
  )
  values (
    v_user_id, v_gateway_unavailable_device_id, 1, repeat('Q', 43) || '=', '10.78.0.41'
  );

  -- Model the shared user lock held by revocation while an idempotent reserve waits.
  -- This cannot fence a WSL enrollment already started outside the SQL transaction.
  perform public.dblink_connect('reservation_lock', v_connection);
  select locked into v_lock_acquired
  from public.dblink(
    'reservation_lock',
    format(
      'select pg_try_advisory_lock(%s)',
      hashtextextended(v_concurrency_user_id::text, 0)
    )
  ) as remote_lock(locked boolean);
  if v_lock_acquired is distinct from true then
    raise exception 'The concurrent reservation test could not acquire its serialization lock.';
  end if;
  perform set_config('lock_timeout', '100ms', true);
  v_error_raised := false;
  begin
    perform public.reserve_wireguard_device_peer(
      v_concurrency_device_id, repeat('P', 43) || '='
    );
  exception when sqlstate '55P03' then
    v_error_raised := true;
  end;
  perform set_config('lock_timeout', '0', true);
  if not v_error_raised then
    raise exception 'An idempotent reservation did not serialize on the user lock held by a concurrent revocation.';
  end if;
  select unlocked into v_lock_acquired
  from public.dblink(
    'reservation_lock',
    format(
      'select pg_advisory_unlock(%s)',
      hashtextextended(v_concurrency_user_id::text, 0)
    )
  ) as remote_unlock(unlocked boolean);
  if v_lock_acquired is distinct from true then
    raise exception 'The concurrent reservation test could not release its serialization lock.';
  end if;
  perform public.dblink_disconnect('reservation_lock');

  v_operation := public.begin_wireguard_peer_revocation(
    v_concurrency_user_id, v_concurrency_device_id, 'device',
    '00000000-0000-4000-8000-000000000029', null, null
  );
  v_error_raised := false;
  begin
    perform public.reserve_wireguard_device_peer(
      v_concurrency_device_id, repeat('P', 43) || '='
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'An idempotent reservation was returned after the serialized revocation began.';
  end if;
  v_error_raised := false;
  begin
    perform public.reserve_wireguard_device_peer(
      v_concurrency_device_id, repeat('S', 43) || '='
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select count(*) from public.wireguard_device_peer_ip_reservations
      where device_id = v_concurrency_device_id) <> 1 then
    raise exception 'A new reservation was inserted after the serialized revocation began.';
  end if;
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000030', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_concurrency_device_id
    or v_claim.scope <> 'device'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000030'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The concurrency fixture did not claim its expected revocation operation.';
  end if;
  v_operation := public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'test_concurrency_gate', 0, true
  );
  if v_operation.status <> 'manual_review' then
    raise exception 'The concurrency fixture did not become non-claimable after the reservation checks.';
  end if;

  v_reserved_ip := public.reserve_wireguard_device_peer(v_device_id, v_test_key);
  if v_reserved_ip::inet is distinct from inet '10.78.0.15/30' then
    raise exception 'An idempotent reservation for an active device changed its assigned address.';
  end if;
  update public.wireguard_device_peer_ip_allocator
  set next_host = 20
  where singleton = true;
  v_reserved_ip := public.reserve_wireguard_device_peer(
    v_active_reservation_device_id, repeat('L', 43) || '='
  );
  if v_reserved_ip::inet is distinct from inet '10.78.0.20/32'
    or not exists (
      select 1
      from public.wireguard_device_peer_ip_reservations
      where device_id = v_active_reservation_device_id
        and public_key = repeat('L', 43) || '='
        and assigned_ip = '10.78.0.20'::inet
    ) then
    raise exception 'A new IP reservation for an active device did not complete normally.';
  end if;
  update public.wireguard_device_peer_ip_allocator
  set next_host = 23
  where singleton = true;
  v_reserved_ip := public.reserve_wireguard_device_peer(
    v_allocator_device_id, repeat('T', 43) || '='
  );
  if v_reserved_ip::inet is distinct from inet '10.78.0.25/32'
    or not exists (
      select 1
      from public.wireguard_device_peer_ip_reservations
      where device_id = v_allocator_device_id
        and public_key = repeat('T', 43) || '='
        and host(assigned_ip) = '10.78.0.25'
    ) then
    raise exception 'The allocator reused a host address stored with a different CIDR prefix.';
  end if;

  v_error_raised := false;
  begin
    update public.wireguard_device_peer_ip_reservations
    set assigned_ip = '10.78.0.19'
    where device_id = v_device_id;
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select assigned_ip from public.wireguard_device_peer_ip_reservations
      where device_id = v_device_id) <> '10.78.0.15/30'::inet then
    raise exception 'An immutable device peer IP reservation was changed.';
  end if;

  insert into public.vpn_lab_sessions (
    user_id, device_id, peer_id, gateway_mode, idempotency_key, status
  )
  values (
    v_user_id, v_device_id, v_peer_id, 'device_peer',
    '00000000-0000-4000-8000-000000000021', 'connecting'
  )
  returning id into v_session_id;

  insert into public.wireguard_device_peers (
    user_id, device_id, key_version, public_key, assigned_ip
  )
  values (v_user_id, v_legacy_device_id, 1, repeat('E', 43) || '=', '10.78.0.13')
  returning id into v_legacy_peer_id;

  insert into public.vpn_sessions (user_id, device_id, idempotency_key, status)
  values (
    v_user_id, v_legacy_device_id,
    '00000000-0000-4000-8000-000000000017', 'connecting'
  )
  returning id into v_legacy_session_id;

  insert into public.wireguard_device_peers (
    user_id, device_id, key_version, public_key, assigned_ip, status, revoked_at
  )
  values (
    v_user_id, v_revoked_device_id, 1, repeat('F', 43) || '=', '10.78.0.14',
    'revoked', clock_timestamp()
  )
  returning id into v_revoked_peer_id;
  insert into public.wireguard_device_peer_ip_reservations (
    device_id, public_key, assigned_ip
  )
  values (v_revoked_device_id, repeat('J', 43) || '=', '10.78.0.22');
  update public.devices
  set status = 'revoked', revoked_at = clock_timestamp()
  where id = v_revoked_device_id;
  v_error_raised := false;
  begin
    perform public.reserve_wireguard_device_peer(
      v_revoked_device_id, repeat('J', 43) || '='
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select public_key from public.wireguard_device_peer_ip_reservations
      where device_id = v_revoked_device_id) <> repeat('J', 43) || '='
    or (select assigned_ip from public.wireguard_device_peer_ip_reservations
      where device_id = v_revoked_device_id) <> '10.78.0.22'::inet then
    raise exception 'An idempotent IP reservation was returned for a revoked device or its snapshot changed.';
  end if;
  v_error_raised := false;
  begin
    perform public.reserve_wireguard_device_peer(
      v_revoked_device_id, repeat('R', 43) || '='
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select count(*) from public.wireguard_device_peer_ip_reservations
      where device_id = v_revoked_device_id) <> 1 then
    raise exception 'A new IP reservation was created for a revoked device.';
  end if;

  insert into public.wireguard_device_peers (
    user_id, device_id, key_version, public_key, assigned_ip
  )
  values (
    v_user_id, v_unverified_device_id, 1, repeat('G', 43) || '=', '10.78.0.17/24'
  )
  returning id into v_unverified_peer_id;

  perform set_config('request.jwt.claim.role', 'authenticated', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"authenticated","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );
  v_error_raised := false;
  begin
    perform public.revoke_dataplus_device(v_unverified_device_id);
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select status from public.devices where id = v_unverified_device_id) <> 'active'
    or (select status from public.wireguard_device_peers where id = v_unverified_peer_id) <> 'active' then
    raise exception 'The legacy RPC reported success with an active peer lacking verified saga targets.';
  end if;
  v_error_raised := false;
  begin
    perform public.revoke_dataplus_device(v_revoked_device_id);
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select status from public.devices where id = v_revoked_device_id) <> 'revoked' then
    raise exception 'The legacy RPC accepted an already-revoked device without a completed device saga.';
  end if;
  perform set_config('request.jwt.claim.role', 'service_role', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"service_role","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );

  v_error_raised := false;
  begin
    update public.wireguard_device_peers
    set status = 'revoked', revoked_at = clock_timestamp()
    where id = v_legacy_peer_id;
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select status from public.wireguard_device_peers where id = v_legacy_peer_id) <> 'active' then
    raise exception 'A peer was revoked without a durable saga intent.';
  end if;

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_device_id, 'peer',
    '00000000-0000-4000-8000-000000000031', null, v_test_key
  );
  if v_operation.status <> 'pending' or v_operation.scope <> 'peer'
    or v_operation.peer_id is distinct from v_peer_id
    or v_operation.public_key_snapshot <> v_test_key then
    raise exception 'Peer revocation intent was not created in pending state.';
  end if;
  if (select status from public.wireguard_device_peers where id = v_peer_id) <> 'revoking' then
    raise exception 'The peer was not durably marked revoking.';
  end if;

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_device_id, 'device',
    '00000000-0000-4000-8000-000000000032', null, null
  );
  if v_operation.scope <> 'device' or v_operation.scope_revision <> 2 then
    raise exception 'Peer-to-device scope widening did not increment its revision.';
  end if;
  if (select count(*) from public.wireguard_device_peer_revocation_targets
      where operation_id = v_operation.id) <> 2
    or not exists (
      select 1 from public.wireguard_device_peer_revocation_targets
      where operation_id = v_operation.id and public_key_snapshot = v_test_key
    )
    or not exists (
      select 1 from public.wireguard_device_peer_revocation_targets
      where operation_id = v_operation.id and public_key_snapshot = v_second_test_key
    ) then
    raise exception 'Device scope did not capture multiple peer targets and the matching IP reservation key.';
  end if;

  v_error_raised := false;
  begin
    perform public.reserve_wireguard_device_peer(v_device_id, v_test_key);
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select count(*) from public.wireguard_device_peer_ip_reservations
      where device_id = v_device_id) <> 1 then
    raise exception 'An idempotent reservation bypassed an in-progress device revocation.';
  end if;
  v_error_raised := false;
  begin
    perform public.reserve_wireguard_device_peer(
      v_device_id, repeat('Q', 43) || '='
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select count(*) from public.wireguard_device_peer_ip_reservations
      where device_id = v_device_id) <> 1 then
    raise exception 'A new reservation bypassed an in-progress device revocation.';
  end if;

  select * into v_session
  from public.vpn_lab_sessions
  where id = v_session_id;
  if v_session.status <> 'connecting' then
    raise exception 'Beginning revocation prematurely closed the session.';
  end if;

  v_error_raised := false;
  begin
    update public.vpn_lab_sessions
    set status = 'connected'
    where id = v_session_id;
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select status from public.vpn_lab_sessions where id = v_session_id) <> 'connecting' then
    raise exception 'An existing device-peer session was allowed to start during revocation.';
  end if;

  v_error_raised := false;
  begin
    perform public.begin_device_peer_session(
      v_user_id, v_device_id, v_peer_id,
      '00000000-0000-4000-8000-000000000041'
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A new device-peer session was not blocked during revocation.';
  end if;

  v_error_raised := false;
  begin
    insert into public.vpn_lab_sessions (
      user_id, device_id, peer_id, gateway_mode, idempotency_key, status
    )
    values (
      v_user_id, v_device_id, v_peer_id, 'device_peer',
      '00000000-0000-4000-8000-000000000042', 'connecting'
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'Direct session insertion bypassed the revocation guard.';
  end if;

  v_error_raised := false;
  begin
    insert into public.wireguard_device_peers (
      user_id, device_id, key_version, public_key, assigned_ip
    )
    values (
      v_user_id, v_device_id, 2, repeat('D', 43) || '=', '10.78.0.12'
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'Peer enrollment was not blocked during revocation.';
  end if;

  v_error_raised := false;
  begin
    insert into public.wireguard_device_peer_ip_reservations (
      device_id, public_key, assigned_ip
    )
    values (v_device_id, repeat('H', 43) || '=', '10.78.0.18');
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'An IP reservation was added after the device target inventory was captured.';
  end if;
  perform set_config('request.jwt.claim.role', 'authenticated', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"authenticated","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );
  v_error_raised := false;
  begin
    perform public.request_dataplus_session(
      v_device_id, '00000000-0000-4000-8000-000000000051'
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'The legacy session RPC did not block a revoking device.';
  end if;
  v_error_raised := false;
  begin
    perform public.revoke_dataplus_device(v_device_id);
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'The legacy device-revocation RPC bypassed the saga.';
  end if;
  perform set_config('request.jwt.claim.role', 'service_role', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"service_role","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );

  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000061', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_device_id
    or v_claim.scope <> 'device'
    or v_claim.status <> 'processing'
    or v_claim.fencing_epoch <> 1
    or v_claim.scope_revision <> 2
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000061'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The operation claim did not set its lease and fencing metadata.';
  end if;
  v_old_lease_token := v_claim.lease_token;
  v_old_fencing_epoch := v_claim.fencing_epoch;

  select count(*), coalesce(bool_or(target_is_ambiguous), false)
  into v_target_count, v_target_ambiguous
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_target_count <> 2
    or v_target_ambiguous then
    raise exception 'The current worker lease did not return both immutable device targets without ambiguity.';
  end if;
  select target_id into v_target_id
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where public_key_snapshot = v_test_key;
  select target_id into v_second_target_id
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where public_key_snapshot = v_second_test_key;
  if v_target_id is null or v_second_target_id is null then
    raise exception 'The peer and historical peer snapshots were not both addressable targets.';
  end if;
  if not exists (
    select 1
    from public.get_wireguard_peer_revocation_targets_v2(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    ) targets
    where targets.operation_id = v_claim.id
      and targets.device_id = v_device_id
      and targets.scope = 'device'
      and targets.target_id = v_target_id
      and targets.peer_id = v_peer_id
      and targets.public_key_snapshot = v_test_key
      and targets.assigned_ip_snapshot = '10.78.0.15/32'::inet
      and targets.scope_revision = v_claim.scope_revision
      and targets.captured_scope_revision <= targets.scope_revision
      and targets.lease_owner = v_claim.lease_owner
      and targets.lease_token = v_claim.lease_token
      and targets.lease_expires_at = v_claim.lease_expires_at
      and targets.lease_expires_at > clock_timestamp()
      and targets.fencing_epoch = v_claim.fencing_epoch
      and not targets.target_is_ambiguous
  ) then
    raise exception 'The v2 target RPC did not return the current peer address snapshot with its lease and revision.';
  end if;
  if not exists (
    select 1
    from public.get_wireguard_peer_revocation_targets_v2(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    ) targets
    where targets.target_id = v_second_target_id
      and targets.assigned_ip_snapshot = '10.78.0.11/32'::inet
      and not targets.target_is_ambiguous
  ) then
    raise exception 'Different host addresses 10.78.0.15 and 10.78.0.11 were incorrectly treated as a collision.';
  end if;

  v_error_raised := false;
  begin
    perform 1
    from public.get_wireguard_peer_revocation_targets_v2(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, 1
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'The v2 target RPC returned an address snapshot for an obsolete scope revision.';
  end if;

  v_error_raised := false;
  begin
    update public.wireguard_device_peer_revocation_targets
    set public_key_snapshot = repeat('Z', 43) || '='
    where operation_id = v_claim.id;
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'An immutable target key snapshot was modified.';
  end if;
  v_error_raised := false;
  begin
    update public.wireguard_device_peer_revocation_targets
    set assigned_ip_snapshot = '10.78.0.99'
    where id = v_target_id;
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select assigned_ip_snapshot
      from public.wireguard_device_peer_revocation_targets
      where id = v_target_id) <> '10.78.0.15'::inet then
    raise exception 'An immutable target address snapshot was modified.';
  end if;

  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, 1
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A stale scope revision was accepted for finalization.';
  end if;

  v_error_raised := false;
  begin
    perform set_config('dataplus.revocation_operation_id', v_claim.id::text, true);
    update public.vpn_lab_sessions
    set status = 'stopped', stopped_at = clock_timestamp()
    where id = v_session_id;
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select status from public.vpn_lab_sessions where id = v_session_id) <> 'connecting' then
    raise exception 'A session was marked stopped before confirmed peer removal.';
  end if;
  perform set_config('dataplus.revocation_operation_id', '', true);

  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'Finalization succeeded before any target had a gateway attestation.';
  end if;

  v_error_raised := false;
  begin
    perform public.record_wireguard_peer_revocation_target_attestation(
      '00000000-0000-4000-8000-000000000101', v_claim.id, v_target_id,
      v_claim.lease_token, v_claim.fencing_epoch, 1, v_test_key,
      'peer_absent', 'test-wg-gateway'
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A target attestation with an obsolete scope revision was accepted.';
  end if;

  v_error_raised := false;
  begin
    perform public.record_wireguard_peer_revocation_target_attestation(
      '00000000-0000-4000-8000-000000000102', v_claim.id, v_target_id,
      v_claim.lease_token, v_claim.fencing_epoch - 1, v_claim.scope_revision,
      v_test_key, 'peer_absent', 'test-wg-gateway'
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A target attestation with an old fencing epoch was accepted.';
  end if;

  v_error_raised := false;
  begin
    perform public.record_wireguard_peer_revocation_target_attestation(
      '00000000-0000-4000-8000-000000000103', v_claim.id, v_target_id,
      v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision,
      v_second_test_key, 'peer_absent', 'test-wg-gateway'
    );
  exception when sqlstate '22000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'An attestation with a different public-key snapshot was accepted.';
  end if;

  v_attestation := public.record_wireguard_peer_revocation_target_attestation(
    '00000000-0000-4000-8000-000000000104', v_claim.id, v_target_id,
    v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision,
    v_test_key, 'peer_absent', 'test-wg-gateway'
  );
  if v_attestation.target_id <> v_target_id
    or v_attestation.public_key_snapshot <> v_test_key
    or v_attestation.verification_result <> 'peer_absent' then
    raise exception 'The successful per-target gateway attestation was not recorded accurately.';
  end if;
  v_error_raised := false;
  begin
    update public.wireguard_device_peer_revocation_attestations
    set gateway_identity = 'forged-gateway'
    where id = v_attestation.id;
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A recorded gateway attestation was mutable.';
  end if;
  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'Finalization succeeded while a second target remained unattested.';
  end if;
  v_error_raised := false;
  begin
    update public.wireguard_device_peers
    set status = 'revoked', revoked_at = clock_timestamp()
    where id = v_peer_id;
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select status from public.wireguard_device_peers where id = v_peer_id) <> 'revoking' then
    raise exception 'The peer could be marked revoked before gateway confirmation.';
  end if;

  v_error_raised := false;
  begin
    perform public.record_wireguard_peer_revocation_failure(
      v_claim.id, '00000000-0000-4000-8000-000000000099',
      v_claim.fencing_epoch, v_claim.scope_revision, 'gateway_unavailable', 0, false
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A stale lease token was accepted.';
  end if;

  v_operation := public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'gateway_unavailable', 0, false
  );
  if v_operation.status <> 'retryable' or v_operation.lease_token is not null then
    raise exception 'A retryable failure did not clear the lease.';
  end if;

  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000062', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_device_id
    or v_claim.scope <> 'device'
    or v_claim.scope_revision <> 2
    or v_claim.fencing_epoch <> 2
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000062'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'Retry did not advance the fencing epoch and issue a new token.';
  end if;

  v_error_raised := false;
  begin
    perform public.record_wireguard_peer_revocation_failure(
      v_claim.id, v_old_lease_token, v_old_fencing_epoch,
      v_claim.scope_revision, 'stale_worker', 0, false
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A stale worker remained able to mutate a reclaimed operation.';
  end if;
  v_error_raised := false;
  begin
    perform 1
    from public.get_wireguard_peer_revocation_targets_v2(
      v_claim.id, v_old_lease_token, v_old_fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A stale worker retrieved targets after its lease was reclaimed.';
  end if;
  v_error_raised := false;
  begin
    perform 1
    from public.get_wireguard_peer_revocation_targets_v2(
      v_claim.id, v_old_lease_token, v_old_fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'The v2 target RPC returned an address snapshot for an obsolete lease.';
  end if;
  v_error_raised := false;
  begin
    perform 1
    from public.get_wireguard_peer_revocation_targets_v2(
      v_claim.id, v_claim.lease_token, v_old_fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'The v2 target RPC returned an address snapshot for an obsolete fencing epoch.';
  end if;

  v_error_raised := false;
  begin
    perform public.record_wireguard_peer_revocation_target_attestation(
      '00000000-0000-4000-8000-000000000105', v_claim.id, v_target_id,
      v_old_lease_token, v_old_fencing_epoch, v_claim.scope_revision,
      v_test_key, 'peer_absent', 'test-wg-gateway'
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A stale worker recorded an attestation after its lease was reclaimed.';
  end if;

  perform public.record_wireguard_peer_revocation_target_attestation(
    '00000000-0000-4000-8000-000000000106', v_claim.id, v_target_id,
    v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision,
    v_test_key, 'peer_absent', 'test-wg-gateway'
  );
  perform public.record_wireguard_peer_revocation_target_attestation(
    '00000000-0000-4000-8000-000000000107', v_claim.id, v_second_target_id,
    v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision,
    v_second_test_key, 'peer_absent', 'test-wg-gateway'
  );

  v_completed := public.finalize_wireguard_peer_revocation(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision
  );
  if v_completed.status <> 'completed' or v_completed.completed_at is null then
    raise exception 'Verified revocation was not finalized.';
  end if;
  if (select status from public.wireguard_device_peers where id = v_peer_id) <> 'revoked'
    or (select status from public.wireguard_device_peers where id = v_historical_peer_id) <> 'revoked'
    or (select status from public.devices where id = v_device_id) <> 'revoked'
    or (select status from public.vpn_lab_sessions where id = v_session_id) <> 'stopped'
    or not exists (
      select 1
      from public.wireguard_device_peer_ip_reservations
      where device_id = v_device_id
        and public_key = v_test_key
        and assigned_ip = '10.78.0.15/30'::inet
    ) then
    raise exception 'Finalization did not persist peer, device, and session state.';
  end if;
  v_error_raised := false;
  begin
    perform public.begin_device_peer_session(
      v_user_id, v_device_id, v_peer_id,
      '00000000-0000-4000-8000-000000000052'
    );
  exception when sqlstate 'P0002' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A new session was accepted for the peer after completed revocation.';
  end if;
  v_error_raised := false;
  begin
    update public.wireguard_device_peers
    set status = 'active', revoked_at = null
    where id = v_peer_id;
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select status from public.wireguard_device_peers where id = v_peer_id) <> 'revoked' then
    raise exception 'A peer covered by a completed revocation was reactivated.';
  end if;

  if (select count(*) from public.vpn_lab_sessions where id = v_session_id) <> 1
    or (select count(*) from public.wireguard_device_peer_revocation_requests
      where operation_id = v_completed.id) <> 2 then
    raise exception 'Finalization deleted session or request history.';
  end if;
  perform set_config('request.jwt.claim.role', 'authenticated', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"authenticated","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );
  perform public.revoke_dataplus_device(v_device_id);
  if (select status from public.devices where id = v_device_id) <> 'revoked' then
    raise exception 'The legacy RPC did not return the already finalized device state.';
  end if;
  perform set_config('request.jwt.claim.role', 'service_role', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"service_role","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );
  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_device_id, 'peer',
    '00000000-0000-4000-8000-000000000031', v_peer_id, null
  );
  if v_operation.id <> v_completed.id or v_operation.status <> 'completed' then
    raise exception 'Repeating an idempotency key reopened a completed operation.';
  end if;

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_legacy_device_id, 'peer',
    '00000000-0000-4000-8000-000000000063', null, repeat('E', 43) || '='
  );
  v_legacy_operation_id := v_operation.id;
  if v_operation.peer_id is distinct from v_legacy_peer_id
    or v_operation.public_key_snapshot <> (repeat('E', 43) || '=')
    or (select status from public.wireguard_device_peers where id = v_legacy_peer_id) <> 'revoking' then
    raise exception 'A key-only request matching an existing peer did not preserve and revoke its true peer identity.';
  end if;
  v_error_raised := false;
  begin
    perform public.reserve_wireguard_device_peer(
      v_legacy_device_id, repeat('M', 43) || '='
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or exists (
      select 1
      from public.wireguard_device_peer_ip_reservations
      where device_id = v_legacy_device_id
    ) then
    raise exception 'The IP reservation RPC created a reservation during an active peer revocation.';
  end if;
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000064', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_legacy_device_id
    or v_claim.scope <> 'peer'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000064'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The legacy-session peer operation was not claimed.';
  end if;
  select coalesce(bool_or(target_is_ambiguous), true), count(*)
  into v_target_ambiguous, v_target_count
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_target_ambiguous
    or v_target_count <> 1
    or exists (
      select 1
      from public.wireguard_device_peer_ip_reservations
      where public_key = (select public_key from public.wireguard_device_peers
        where id = v_legacy_peer_id)
    ) then
    raise exception 'A peer without an IP reservation was not preserved as a unique target.';
  end if;
  select target_id into v_legacy_target_id
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where peer_id = v_legacy_peer_id;
  if v_legacy_target_id is null then
    raise exception 'The key-only existing-peer request did not return its resolved peer target.';
  end if;
  v_error_raised := false;
  begin
    perform public.begin_wireguard_peer_revocation(
      v_user_id, v_legacy_device_id, 'device',
      '00000000-0000-4000-8000-000000000069', null, null
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select scope from public.wireguard_device_peer_revocations where id = v_operation.id) <> 'peer' then
    raise exception 'A peer-to-device scope expansion bypassed an open legacy session.';
  end if;

  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
      v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select status from public.vpn_sessions where id = v_legacy_session_id) <> 'connecting' then
    raise exception 'Peer finalization ignored an open legacy session or marked it stopped.';
  end if;

  v_error_raised := false;
  begin
    update public.vpn_sessions
    set status = 'interrupted'
    where id = v_legacy_session_id;
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'An open legacy session transition was allowed during peer revocation.';
  end if;

  v_operation := public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'legacy_session_open', 0, true
  );
  if v_operation.status <> 'manual_review'
    or (select status from public.vpn_sessions where id = v_legacy_session_id) <> 'connecting'
    or (select status from public.wireguard_device_peers where id = v_legacy_peer_id) <> 'revoking' then
    raise exception 'An open legacy session was falsely treated as stopped or its peer as revoked.';
  end if;

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_empty_device_id, 'device',
    '00000000-0000-4000-8000-000000000065', null, null
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000066', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_empty_device_id
    or v_claim.scope <> 'device'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000066'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The empty-device operation was not claimed.';
  end if;
  select bool_or(target_is_ambiguous), count(*)
  into v_target_ambiguous, v_target_count
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_target_ambiguous or v_target_count <> 1 then
    raise exception 'A verified empty device inventory was not distinguished from an unverified target set.';
  end if;
  select target_source into v_target_source
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_target_source is distinct from 'empty_inventory'
    or exists (
      select 1
      from public.get_wireguard_peer_revocation_targets_v2(
        v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
      )
      where target_id is not null
        or peer_id is not null
        or public_key_snapshot is not null
        or assigned_ip_snapshot is not null
        or captured_scope_revision is not null
    )
    or exists (
      select 1 from public.wireguard_device_peers
      where user_id = v_user_id and device_id = v_empty_device_id
    )
    or exists (
      select 1 from public.wireguard_device_peer_ip_reservations
      where device_id = v_empty_device_id
    ) then
    raise exception 'The empty-inventory proof contained a synthetic peer or ignored SQL inventory.';
  end if;

  v_completed := public.finalize_wireguard_peer_revocation(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_completed.status <> 'completed'
    or v_completed.completed_lease_token <> v_claim.lease_token
    or (select status from public.devices where id = v_empty_device_id) <> 'revoked'
    or exists (
      select 1
      from public.wireguard_device_peer_revocation_attestations
      where operation_id = v_claim.id
    ) then
    raise exception 'A peerless device did not finalize from SQL proof alone without a fake attestation.';
  end if;

  v_completed_at := v_completed.completed_at;
  v_completed := public.finalize_wireguard_peer_revocation(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_completed.status <> 'completed'
    or v_completed.completed_at <> v_completed_at
    or v_completed.completed_lease_token <> v_claim.lease_token then
    raise exception 'Repeating finalization with the completed lease was not idempotent.';
  end if;
  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, gen_random_uuid(), v_claim.fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A different lease token replayed completed finalization.';
  end if;

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_concurrent_empty_device_id, 'peer',
    '00000000-0000-4000-8000-000000000045', null, repeat('S', 43) || '='
  );
  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_concurrent_empty_device_id, 'device',
    '00000000-0000-4000-8000-000000000046', null, null
  );
  if v_operation.scope <> 'device' or v_operation.scope_revision <> 2 then
    raise exception 'A concurrent device intent did not widen the pending peer operation.';
  end if;
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000047', 300, 1
  );
  if v_claim.id <> v_operation.id then
    raise exception 'The widened peer operation was not claimed.';
  end if;
  select count(*), coalesce(bool_or(target_is_ambiguous), true)
  into v_target_count, v_target_ambiguous
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where public_key_snapshot = repeat('S', 43) || '=';
  if v_target_count <> 1 or v_target_ambiguous then
    raise exception 'A concurrent key-only operation was incorrectly classified as an empty inventory.';
  end if;
  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A concurrent peer operation finalized without a target attestation.';
  end if;
  perform public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'concurrent_peer_intent', 0, true
  );

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_gateway_unavailable_device_id, 'device',
    '00000000-0000-4000-8000-000000000048', null, null
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000049', 300, 1
  );
  if v_claim.id <> v_operation.id then
    raise exception 'The gateway-unavailable target operation was not claimed.';
  end if;
  select target_id into v_target_id
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where public_key_snapshot = repeat('Q', 43) || '=';
  if v_target_id is null then
    raise exception 'The gateway-unavailable fixture did not produce an actual peer target.';
  end if;
  perform public.record_wireguard_peer_revocation_target_attestation(
    '00000000-0000-4000-8000-000000000050', v_claim.id, v_target_id,
    v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision,
    repeat('Q', 43) || '=', 'gateway_unreachable', 'test-wg-gateway'
  );
  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select status from public.devices where id = v_gateway_unavailable_device_id) <> 'active'
    or (select status from public.wireguard_device_peers
      where device_id = v_gateway_unavailable_device_id) <> 'revoking' then
    raise exception 'An unavailable gateway was treated as proof that its peer was absent.';
  end if;
  perform public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'gateway_unavailable', 0, true
  );

  perform set_config('request.jwt.claim.role', 'authenticated', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"authenticated","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );
  perform public.revoke_dataplus_device(v_empty_device_id);
  if (select status from public.devices where id = v_empty_device_id) <> 'revoked' then
    raise exception 'The compatibility RPC did not accept a completed empty-inventory saga.';
  end if;
  perform set_config('request.jwt.claim.role', 'service_role', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"service_role","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_revoked_device_id, 'peer',
    '00000000-0000-4000-8000-000000000067', v_revoked_peer_id, null
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000068', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_revoked_device_id
    or v_claim.scope <> 'peer'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000068'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The already-revoked device operation was not claimed.';
  end if;
  perform public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'manual_intervention_required', 0, true
  );
  perform set_config('request.jwt.claim.role', 'authenticated', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"authenticated","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );
  v_error_raised := false;
  begin
    perform public.revoke_dataplus_device(v_revoked_device_id);
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'The legacy revoke RPC reported success for an already-revoked device with an incomplete saga.';
  end if;
  perform set_config('request.jwt.claim.role', 'service_role', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"service_role","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );

  insert into public.wireguard_device_peers (
    user_id, device_id, key_version, public_key, assigned_ip, status, revoked_at
  )
  values (
    v_user_id, v_device_two_id, 1, repeat('B', 43) || '=', '10.78.0.12/24',
    'revoked', clock_timestamp()
  )
  returning id into v_peer_two_id;
  if exists (
    select 1
    from public.wireguard_device_peer_ip_reservations
    where public_key = repeat('B', 43) || '='
  ) then
    raise exception 'The peer-without-reservation fixture unexpectedly has a reservation.';
  end if;
  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_device_two_id, 'peer',
    '00000000-0000-4000-8000-000000000071', v_peer_two_id, null
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000072', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_device_two_id
    or v_claim.scope <> 'peer'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000072'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The peer-without-reservation operation was claimed with unexpected lease metadata.';
  end if;
  select coalesce(bool_or(target_is_ambiguous), false), count(*)
  into v_target_ambiguous, v_target_count
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if not v_target_ambiguous or v_target_count <> 1 then
    raise exception 'Different public keys sharing an address across peer and reservation tables were not ambiguous.';
  end if;
  if not exists (
    select 1
    from public.get_wireguard_peer_revocation_targets_v2(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    ) targets
    where targets.target_id = (
      select target.id
      from public.wireguard_device_peer_revocation_targets target
      where target.operation_id = v_claim.id
        and target.public_key_snapshot = repeat('B', 43) || '='
    )
      and targets.assigned_ip_snapshot = '10.78.0.12/24'::inet
      and targets.target_is_ambiguous
  ) then
    raise exception 'The /32-versus-/24 same-host collision was not preserved and reported by the target RPC.';
  end if;
  v_operation := public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'manual_intervention_required', 0, true
  );
  if v_operation.status <> 'manual_review' or v_operation.next_attempt_at is not null then
    raise exception 'Manual review did not remain a blocking terminal-for-worker state.';
  end if;

  v_error_raised := false;
  begin
    perform public.begin_device_peer_session(
      v_user_id, v_device_two_id, v_peer_two_id,
      '00000000-0000-4000-8000-000000000081'
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'Manual-review operation did not block new sessions.';
  end if;

  v_error_raised := false;
  begin
    perform public.resolve_wireguard_peer_revocation_manual_review(
      v_operation.id, 'Retry after checking the gateway state.'
    );
  exception when sqlstate '42501' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'The worker service role resolved manual review without operator authorization.';
  end if;

  perform set_config('request.jwt.claim.role', 'authenticated', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"authenticated","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );
  v_error_raised := false;
  begin
    perform public.resolve_wireguard_peer_revocation_manual_review(
      v_operation.id, 'Retry after checking the gateway state.'
    );
  exception when sqlstate '42501' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'An authenticated user without the trusted operator claim resolved manual review.';
  end if;

  perform set_config('request.jwt.claim.role', 'authenticated', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"authenticated","sub":"00000000-0000-4000-8000-000000000001","app_metadata":{"dataplus_revocation_operator":"true"}}',
    true
  );
  v_operation := public.resolve_wireguard_peer_revocation_manual_review(
    v_operation.id, 'Retry after checking the gateway state.'
  );
  if v_operation.status <> 'retryable'
    or v_operation.completed_at is not null
    or not exists (
      select 1
      from public.wireguard_device_peer_revocation_manual_resolutions resolution
      where resolution.operation_id = v_operation.id
        and resolution.operator_user_id = v_user_id
        and resolution.reason = 'Retry after checking the gateway state.'
    ) then
    raise exception 'Operator manual-review resolution was not audited or completed a revocation.';
  end if;
  perform set_config('request.jwt.claim.role', 'service_role', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"service_role","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );

  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000111', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_device_two_id
    or v_claim.scope <> 'peer'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 2
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000111'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The manual-review operation was not the selected claim.';
  end if;
  perform public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'awaiting_gateway_review', 0, true
  );

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_orphan_device_id, 'peer',
    '00000000-0000-4000-8000-000000000093', null, repeat('C', 43) || '='
  );
  if v_operation.peer_id is not null or v_operation.scope <> 'peer' then
    raise exception 'A genuinely orphaned key-only request invented a peer identity.';
  end if;
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000112', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_orphan_device_id
    or v_claim.scope <> 'peer'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000112'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The key-only orphan operation was not claimed with its expected lease metadata.';
  end if;
  select target_id into v_target_id
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where public_key_snapshot = repeat('C', 43) || '=';
  if v_target_id is null
    or (select peer_id from public.wireguard_device_peer_revocation_targets
      where id = v_target_id) is not null
    or (select assigned_ip_snapshot from public.wireguard_device_peer_revocation_targets
      where id = v_target_id) <> '10.78.0.16'::inet
    or (select target_source from public.wireguard_device_peer_revocation_targets
      where id = v_target_id) <> 'request' then
    raise exception 'The key-only orphan target lost its key/address snapshot or invented a peer id.';
  end if;
  if not exists (
    select 1
    from public.get_wireguard_peer_revocation_targets_v2(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    ) targets
    where targets.operation_id = v_claim.id
      and targets.target_id = v_target_id
      and targets.device_id = v_orphan_device_id
      and targets.scope = 'peer'
      and targets.peer_id is null
      and targets.public_key_snapshot = repeat('C', 43) || '='
      and targets.assigned_ip_snapshot = '10.78.0.16/32'::inet
      and targets.target_source = 'request'
      and targets.scope_revision = v_claim.scope_revision
      and targets.captured_scope_revision = v_claim.scope_revision
      and targets.lease_owner = v_claim.lease_owner
      and targets.lease_token = v_claim.lease_token
      and targets.lease_expires_at = v_claim.lease_expires_at
      and targets.lease_expires_at > clock_timestamp()
      and targets.fencing_epoch = v_claim.fencing_epoch
      and not targets.target_is_ambiguous
  ) then
    raise exception 'The v2 target RPC did not expose a coherent key-only orphan snapshot.';
  end if;
  select coalesce(bool_or(target_is_ambiguous), true), count(*)
  into v_target_ambiguous, v_target_count
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_target_ambiguous or v_target_count <> 1 then
    raise exception 'A unique key-only orphan target was incorrectly ambiguous or omitted.';
  end if;
  perform public.record_wireguard_peer_revocation_target_attestation(
    '00000000-0000-4000-8000-000000000113', v_claim.id, v_target_id,
    v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision,
    repeat('C', 43) || '=', 'peer_absent', 'test-wg-gateway'
  );
  v_completed := public.finalize_wireguard_peer_revocation(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_completed.status <> 'completed'
    or v_completed.peer_id is not null
    or (select status from public.devices where id = v_orphan_device_id) <> 'active' then
    raise exception 'The orphan key-only peer target was not finalized without changing device identity or state.';
  end if;
  v_error_raised := false;
  begin
    perform public.reserve_wireguard_device_peer(
      v_orphan_device_id, repeat('C', 43) || '='
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A completed key-only revocation still returned its idempotent IP reservation.';
  end if;
  v_error_raised := false;
  begin
    insert into public.wireguard_device_peers (
      user_id, device_id, key_version, public_key, assigned_ip
    )
    values (
      v_user_id, v_orphan_device_id, 1, repeat('C', 43) || '=', '10.78.0.19'
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or exists (
      select 1
      from public.wireguard_device_peers
      where public_key = repeat('C', 43) || '='
    ) then
    raise exception 'A key-only target was reused after its confirmed orphan revocation.';
  end if;

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_orphan_device_id, 'device',
    '00000000-0000-4000-8000-000000000091', null, null
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000092', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_orphan_device_id
    or v_claim.scope <> 'device'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000092'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The orphan-reservation device operation was not claimed.';
  end if;
  select target_id into v_target_id
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where public_key_snapshot = repeat('C', 43) || '=';
  if v_target_id is null
    or (select count(*) from public.wireguard_device_peer_revocation_targets
      where operation_id = v_operation.id) <> 1
    or (select target_source from public.wireguard_device_peer_revocation_targets
      where id = v_target_id) <> 'ip_reservation'
    or (select peer_id from public.wireguard_device_peer_revocation_targets
      where id = v_target_id) is not null then
    raise exception 'The orphan IP reservation was not captured as an immutable key-only target.';
  end if;
  if not exists (
    select 1
    from public.get_wireguard_peer_revocation_targets_v2(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    ) targets
    where targets.operation_id = v_claim.id
      and targets.target_id = v_target_id
      and targets.peer_id is null
      and targets.public_key_snapshot = repeat('C', 43) || '='
      and targets.assigned_ip_snapshot = '10.78.0.16/32'::inet
      and targets.target_source = 'ip_reservation'
      and targets.scope_revision = v_claim.scope_revision
      and targets.captured_scope_revision = v_claim.scope_revision
      and targets.lease_token = v_claim.lease_token
      and targets.fencing_epoch = v_claim.fencing_epoch
      and not targets.target_is_ambiguous
  ) then
    raise exception 'The v2 target RPC did not expose a coherent orphan-reservation snapshot.';
  end if;

  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A reservation-only target finalized without a gateway attestation.';
  end if;

  perform public.record_wireguard_peer_revocation_target_attestation(
    '00000000-0000-4000-8000-000000000108', v_claim.id, v_target_id,
    v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision,
    repeat('C', 43) || '=', 'peer_absent', 'test-wg-gateway'
  );
  v_completed := public.finalize_wireguard_peer_revocation(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_completed.status <> 'completed'
    or (select status from public.devices where id = v_orphan_device_id) <> 'revoked' then
    raise exception 'The orphan reservation was not finalized after its matching attestation.';
  end if;

  perform set_config('request.jwt.claim.role', 'authenticated', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"authenticated","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );
  perform public.revoke_dataplus_device(v_orphan_device_id);
  if (select status from public.devices where id = v_orphan_device_id) <> 'revoked' then
    raise exception 'The legacy RPC did not accept a fully attested completed device saga.';
  end if;
  perform set_config('request.jwt.claim.role', 'service_role', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"service_role","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );

  update public.vpn_sessions
  set status = 'stopping'
  where id = v_legacy_session_id;
  update public.vpn_sessions
  set status = 'stopped', stopped_at = clock_timestamp()
  where id = v_legacy_session_id;
  if (select status from public.vpn_sessions where id = v_legacy_session_id) <> 'stopped' then
    raise exception 'The legacy session was not explicitly stopped before retrying peer finalization.';
  end if;
  perform set_config('request.jwt.claim.role', 'authenticated', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"authenticated","sub":"00000000-0000-4000-8000-000000000001","app_metadata":{"dataplus_revocation_operator":"true"}}',
    true
  );
  v_operation := public.resolve_wireguard_peer_revocation_manual_review(
    v_legacy_operation_id, 'Legacy session was stopped before retrying peer removal.'
  );
  if v_operation.status <> 'retryable' or v_operation.completed_at is not null then
    raise exception 'Resolving legacy manual review finalized the peer instead of allowing a controlled retry.';
  end if;
  perform set_config('request.jwt.claim.role', 'service_role', true);
  perform set_config(
    'request.jwt.claims',
    '{"role":"service_role","sub":"00000000-0000-4000-8000-000000000001"}',
    true
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000117', 300, 1
  );
  if v_claim.id <> v_legacy_operation_id
    or v_claim.device_id <> v_legacy_device_id
    or v_claim.scope <> 'peer'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 2
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000117'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The key-only existing-peer operation was not reclaimed with its expected current lease.';
  end if;
  perform public.record_wireguard_peer_revocation_target_attestation(
    '00000000-0000-4000-8000-000000000118', v_claim.id, v_legacy_target_id,
    v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision,
    repeat('E', 43) || '=', 'peer_absent', 'test-wg-gateway'
  );
  v_completed := public.finalize_wireguard_peer_revocation(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_completed.status <> 'completed'
    or v_completed.peer_id is distinct from v_legacy_peer_id
    or (select status from public.wireguard_device_peers where id = v_legacy_peer_id) <> 'revoked'
    or (select status from public.devices where id = v_legacy_device_id) <> 'active'
    or (select status from public.vpn_sessions where id = v_legacy_session_id) <> 'stopped' then
    raise exception 'The key-only existing peer did not finalize by its true identity after verified session stop.';
  end if;
  v_error_raised := false;
  begin
    perform public.reserve_wireguard_device_peer(
      v_legacy_device_id, repeat('E', 43) || '='
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or exists (
      select 1
      from public.wireguard_device_peer_ip_reservations
      where device_id = v_legacy_device_id
    ) then
    raise exception 'A completed peer-scope revocation allowed the peer key to obtain a new reservation.';
  end if;
  v_error_raised := false;
  begin
    perform public.begin_device_peer_session(
      v_user_id, v_legacy_device_id, v_legacy_peer_id,
      '00000000-0000-4000-8000-000000000119'
    );
  exception when sqlstate 'P0002' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A new session was accepted for a peer revoked through its key-only identity.';
  end if;

  insert into public.wireguard_device_peer_ip_reservations (device_id, public_key, assigned_ip)
  values (v_unverified_device_id, repeat('G', 43) || '=', '10.78.0.18/28');
  v_error_raised := false;
  begin
    perform public.begin_wireguard_peer_revocation(
      v_user_id, v_unverified_device_id, 'peer',
      '00000000-0000-4000-8000-000000000134', null, repeat('G', 43) || '='
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or (select status from public.wireguard_device_peers where id = v_unverified_peer_id) <> 'active'
    or exists (
      select 1
      from public.wireguard_device_peer_revocation_requests
      where idempotency_key = '00000000-0000-4000-8000-000000000134'
    ) then
    raise exception 'Peer-key resolution accepted or persisted one key with different host addresses.';
  end if;
  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_unverified_device_id, 'device',
    '00000000-0000-4000-8000-000000000109', null, null
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000110', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_unverified_device_id
    or v_claim.scope <> 'device'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000110'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The same-key/different-address inventory operation had unexpected lease metadata.';
  end if;
  select coalesce(bool_or(target_is_ambiguous), false), count(*)
  into v_target_ambiguous, v_target_count
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if not v_target_ambiguous or v_target_count <> 1 then
    raise exception 'A key with different peer and reservation addresses was not marked ambiguous.';
  end if;
  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'A same-key/different-address target was finalized.';
  end if;
  perform public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'ambiguous_address_metadata', 0, true
  );

  if exists (
    select 1
    from public.wireguard_device_peers
    where public_key = repeat('K', 43) || '='
  ) or exists (
    select 1
    from public.wireguard_device_peer_ip_reservations
    where public_key = repeat('K', 43) || '='
  ) then
    raise exception 'The no-metadata key-only orphan fixture is not actually orphaned.';
  end if;
  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_active_reservation_device_id, 'peer',
    '00000000-0000-4000-8000-000000000114', null, repeat('K', 43) || '='
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000115', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_active_reservation_device_id
    or v_claim.scope <> 'peer'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000115'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The no-metadata key-only orphan claim had unexpected operation or lease metadata.';
  end if;
  select target_id into v_target_id
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where public_key_snapshot = repeat('K', 43) || '=';
  if v_target_id is null
    or (select peer_id from public.wireguard_device_peer_revocation_targets
      where id = v_target_id) is not null
    or (select assigned_ip_snapshot from public.wireguard_device_peer_revocation_targets
      where id = v_target_id) is not null
    or (select target_source from public.wireguard_device_peer_revocation_targets
      where id = v_target_id) <> 'request' then
    raise exception 'The unknown key-only target was assigned invented peer or address metadata.';
  end if;
  select coalesce(bool_or(target_is_ambiguous), true), count(*)
  into v_target_ambiguous, v_target_count
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_target_ambiguous or v_target_count <> 1 then
    raise exception 'The unique no-metadata key-only target was incorrectly ambiguous or omitted.';
  end if;
  perform public.record_wireguard_peer_revocation_target_attestation(
    '00000000-0000-4000-8000-000000000116', v_claim.id, v_target_id,
    v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision,
    repeat('K', 43) || '=', 'peer_absent', 'test-wg-gateway'
  );
  v_completed := public.finalize_wireguard_peer_revocation(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  );
  if v_completed.status <> 'completed'
    or v_completed.peer_id is not null
    or (select status from public.devices where id = v_active_reservation_device_id) <> 'active' then
    raise exception 'The unknown key-only target was not finalized without inventing a peer or revoking its device.';
  end if;

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_mask_collision_peer_device_id, 'device',
    '00000000-0000-4000-8000-000000000131', null, null
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000132', 300, 50
  ) claimed
  where claimed.id = v_operation.id;
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_mask_collision_peer_device_id
    or v_claim.scope <> 'device'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000132'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The /24-versus-/28 host collision operation did not receive its expected lease.';
  end if;
  select target_id, assigned_ip_snapshot
  into v_target_id, v_snapshot_ip
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where public_key_snapshot = repeat('M', 43) || '=';
  if v_target_id is null or v_snapshot_ip <> '10.78.0.23/24'::inet
    or not exists (
      select 1
      from public.get_wireguard_peer_revocation_targets_v2(
        v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
      ) targets
      where targets.target_id = v_target_id
        and targets.target_is_ambiguous
        and targets.assigned_ip_snapshot = '10.78.0.23/24'::inet
    ) then
    raise exception 'The /24-versus-/28 same-host collision was not reported as an ambiguous target.';
  end if;
  perform public.record_wireguard_peer_revocation_target_attestation(
    '00000000-0000-4000-8000-000000000133', v_claim.id, v_target_id,
    v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision,
    repeat('M', 43) || '=', 'peer_absent', 'test-wg-gateway'
  );
  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'An address-host collision with different CIDR prefixes was finalized.';
  end if;

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_ipv6_collision_device_id, 'device',
    '00000000-0000-4000-8000-000000000141', null, null
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000142', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_ipv6_collision_device_id
    or v_claim.scope <> 'device'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000142'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The synthetic IPv6 collision operation was not claimed with its expected lease.';
  end if;

  -- The peer/reservation source schemas are IPv4-only; these synthetic immutable
  -- targets exercise the generic INET snapshot collision logic directly.
  insert into public.wireguard_device_peer_revocation_targets (
    operation_id, user_id, device_id, public_key_snapshot,
    assigned_ip_snapshot, target_source, captured_scope_revision
  )
  values
    (v_operation.id, v_user_id, v_ipv6_collision_device_id, repeat('U', 43) || '=',
      '2001:db8::10/128', 'request', v_claim.scope_revision),
    (v_operation.id, v_user_id, v_ipv6_collision_device_id, repeat('V', 43) || '=',
      '2001:0db8:0:0:0:0:0:10/64', 'request', v_claim.scope_revision),
    (v_operation.id, v_user_id, v_ipv6_collision_device_id, repeat('W', 43) || '=',
      '2001:db8::20/128', 'request', v_claim.scope_revision),
    (v_operation.id, v_user_id, v_ipv6_collision_device_id, repeat('X', 43) || '=',
      '2001:db8::21/64', 'request', v_claim.scope_revision);

  select count(*), coalesce(bool_or(target_is_ambiguous), false)
  into v_target_count, v_target_ambiguous
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where public_key_snapshot in (repeat('U', 43) || '=', repeat('V', 43) || '=');
  if v_target_count <> 2 or not v_target_ambiguous then
    raise exception 'Equivalent IPv6 hosts with /128 and /64 prefixes were not detected as ambiguous.';
  end if;

  select count(*), coalesce(bool_or(target_is_ambiguous), false)
  into v_target_count, v_target_ambiguous
  from public.get_wireguard_peer_revocation_targets_v2(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch, v_claim.scope_revision
  )
  where public_key_snapshot in (repeat('W', 43) || '=', repeat('X', 43) || '=');
  if v_target_count <> 2 or v_target_ambiguous then
    raise exception 'Distinct IPv6 hosts were incorrectly treated as an address collision.';
  end if;
  perform public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'ambiguous_ipv6_inventory', 0, true
  );

  v_operation := public.begin_wireguard_peer_revocation(
    v_user_id, v_expired_lease_device_id, 'peer',
    '00000000-0000-4000-8000-000000000143', null, repeat('Y', 43) || '='
  );
  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000144', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.device_id <> v_expired_lease_device_id
    or v_claim.scope <> 'peer'
    or v_claim.scope_revision <> 1
    or v_claim.fencing_epoch <> 1
    or v_claim.lease_owner <> '00000000-0000-4000-8000-000000000144'
    or v_claim.lease_token is null
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'The expiring-lease operation was not claimed with its expected metadata.';
  end if;
  v_old_lease_token := v_claim.lease_token;
  v_old_fencing_epoch := v_claim.fencing_epoch;
  update public.wireguard_device_peer_revocations
  set lease_expires_at = clock_timestamp() - interval '1 second'
  where id = v_claim.id;

  v_error_raised := false;
  begin
    perform 1
    from public.get_wireguard_peer_revocation_targets_v2(
      v_claim.id, v_old_lease_token, v_old_fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'An expired lease without prior reclaim still exposed target snapshots.';
  end if;

  v_error_raised := false;
  begin
    perform public.finalize_wireguard_peer_revocation(
      v_claim.id, v_old_lease_token, v_old_fencing_epoch, v_claim.scope_revision
    );
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'An expired lease without prior reclaim was allowed to finalize.';
  end if;

  select * into v_claim
  from public.claim_wireguard_peer_revocations(
    '00000000-0000-4000-8000-000000000145', 300, 1
  );
  if v_claim.id <> v_operation.id
    or v_claim.fencing_epoch <> v_old_fencing_epoch + 1
    or v_claim.lease_token is null
    or v_claim.lease_token = v_old_lease_token
    or v_claim.lease_expires_at <= clock_timestamp() then
    raise exception 'An expired lease was not reclaimed with a fresh fencing epoch and token.';
  end if;
  perform public.record_wireguard_peer_revocation_failure(
    v_claim.id, v_claim.lease_token, v_claim.fencing_epoch,
    v_claim.scope_revision, 'expired_lease_test_complete', 0, true
  );
end;
$$;

set local role service_role;
do $$
declare
  v_error_raised boolean := false;
begin
  begin
    perform 1
    from public.get_wireguard_peer_revocation_targets(
      null, null, null, null
    );
  exception when insufficient_privilege then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'service_role directly executed the V1 target RPC.';
  end if;

  v_error_raised := false;
  begin
    perform 1
    from public.get_wireguard_peer_revocation_targets_v2(
      null, null, null, null
    );
  exception when sqlstate '22023' then
    v_error_raised := true;
  end;
  if not v_error_raised then
    raise exception 'service_role could not execute V2 through its internal V1 implementation.';
  end if;

  v_error_raised := false;
  begin
    delete from public.wireguard_device_peer_ip_reservations
    where public_key = repeat('A', 43) || '=';
  exception when sqlstate '55000' then
    v_error_raised := true;
  end;
  if not v_error_raised
    or not exists (
      select 1
      from public.wireguard_device_peer_ip_reservations
      where public_key = repeat('A', 43) || '='
    ) then
    raise exception 'A service_role DELETE bypassed the reservation immutability trigger.';
  end if;

  v_error_raised := false;
  begin
    execute 'truncate table public.wireguard_device_peer_ip_reservations';
  exception when insufficient_privilege then
    v_error_raised := true;
  end;
  if not v_error_raised
    or not exists (
      select 1
      from public.wireguard_device_peer_ip_reservations
      where public_key = repeat('A', 43) || '='
    ) then
    raise exception 'service_role TRUNCATE bypassed the reservation privilege restriction.';
  end if;
end;
$$;
reset role;

rollback;
