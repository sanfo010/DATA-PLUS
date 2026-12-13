-- Depends on 202611291700_reserve_wireguard_device_peer_addresses.sql.
-- Deploy with the backend that drives this durable saga and verifies gateway
-- inventory before completing targetful or SQL-proven empty device revocations.
do $$
begin
  if to_regclass('public.wireguard_device_peer_ip_reservations') is null then
    raise exception 'Apply 202611291700_reserve_wireguard_device_peer_addresses.sql before the revocation saga migration.';
  end if;
end;
$$;

alter table public.wireguard_device_peers
  drop constraint if exists wireguard_device_peers_status_check;
alter table public.wireguard_device_peers
  add constraint wireguard_device_peers_status_check
  check (status in ('active', 'revoking', 'revoked'));

create table public.wireguard_device_peer_revocations (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null,
  device_id uuid not null,
  peer_id uuid,
  public_key_snapshot text
    check (public_key_snapshot is null or public_key_snapshot ~ '^[A-Za-z0-9+/]{43}=$'),
  scope text not null check (scope in ('peer', 'device')),
  status text not null default 'pending'
    check (status in ('pending', 'processing', 'retryable', 'manual_review', 'completed')),
  idempotency_key uuid not null,
  attempt_count integer not null default 0 check (attempt_count >= 0),
  last_error_code text
    check (last_error_code is null or last_error_code ~ '^[a-z][a-z0-9_]{0,63}$'),
  last_attempt_at timestamptz,
  next_attempt_at timestamptz default clock_timestamp(),
  lease_owner uuid,
  lease_token uuid,
  lease_expires_at timestamptz,
  fencing_epoch bigint not null default 0 check (fencing_epoch >= 0),
  scope_revision integer not null default 1 check (scope_revision > 0),
  created_at timestamptz not null default clock_timestamp(),
  updated_at timestamptz not null default clock_timestamp(),
  completed_at timestamptz,
  completed_lease_token uuid,
  unique (user_id, idempotency_key),
  unique (id, user_id, device_id),
  foreign key (device_id, user_id)
    references public.devices (id, user_id) on delete restrict,
  foreign key (peer_id, user_id, device_id)
    references public.wireguard_device_peers (id, user_id, device_id) on delete restrict,
  check (
    (status = 'processing'
      and lease_owner is not null
      and lease_token is not null
      and lease_expires_at is not null)
    or
    (status <> 'processing'
      and lease_owner is null
      and lease_token is null
      and lease_expires_at is null)
  ),
  check (
    (status in ('pending', 'retryable') and next_attempt_at is not null)
    or (status not in ('pending', 'retryable') and next_attempt_at is null)
  ),
  check ((status = 'completed') = (completed_at is not null)),
  check ((status = 'completed') = (completed_lease_token is not null)),
  check (scope <> 'peer' or peer_id is not null or public_key_snapshot is not null)
);

create unique index wireguard_device_peer_revocations_one_open_device_idx
  on public.wireguard_device_peer_revocations (device_id)
  where status <> 'completed';
create index wireguard_device_peer_revocations_claim_idx
  on public.wireguard_device_peer_revocations
    (next_attempt_at, lease_expires_at, created_at)
  where status in ('pending', 'retryable', 'processing');
create index wireguard_device_peer_revocations_history_idx
  on public.wireguard_device_peer_revocations (user_id, device_id, created_at desc);

create table public.wireguard_device_peer_revocation_requests (
  id uuid primary key default gen_random_uuid(),
  operation_id uuid not null,
  user_id uuid not null,
  device_id uuid not null,
  requested_peer_id uuid,
  public_key_snapshot text
    check (public_key_snapshot is null or public_key_snapshot ~ '^[A-Za-z0-9+/]{43}=$'),
  requested_assigned_ip inet,
  requested_scope text not null check (requested_scope in ('peer', 'device')),
  idempotency_key uuid not null,
  created_at timestamptz not null default clock_timestamp(),
  check (
    requested_scope <> 'peer'
    or requested_peer_id is not null
    or public_key_snapshot is not null
  ),
  unique (user_id, idempotency_key),
  foreign key (operation_id, user_id, device_id)
    references public.wireguard_device_peer_revocations (id, user_id, device_id) on delete restrict,
  foreign key (requested_peer_id, user_id, device_id)
    references public.wireguard_device_peers (id, user_id, device_id) on delete restrict
);

create index wireguard_device_peer_revocation_requests_operation_idx
  on public.wireguard_device_peer_revocation_requests (operation_id, created_at);

create table public.wireguard_device_peer_revocation_targets (
  id uuid primary key default gen_random_uuid(),
  operation_id uuid not null,
  user_id uuid not null,
  device_id uuid not null,
  peer_id uuid,
  public_key_snapshot text
    check (public_key_snapshot is null or public_key_snapshot ~ '^[A-Za-z0-9+/]{43}=$'),
  assigned_ip_snapshot inet,
  target_source text not null check (target_source in ('peer', 'ip_reservation', 'request')),
  captured_scope_revision integer not null check (captured_scope_revision > 0),
  created_at timestamptz not null default clock_timestamp(),
  check (peer_id is not null or public_key_snapshot is not null),
  check (target_source <> 'peer' or peer_id is not null),
  check (target_source <> 'ip_reservation' or peer_id is null),
  unique (id, operation_id),
  foreign key (operation_id, user_id, device_id)
    references public.wireguard_device_peer_revocations (id, user_id, device_id) on delete restrict,
  foreign key (peer_id, user_id, device_id)
    references public.wireguard_device_peers (id, user_id, device_id) on delete restrict
);

create unique index wireguard_device_peer_revocation_targets_peer_idx
  on public.wireguard_device_peer_revocation_targets (operation_id, peer_id)
  where peer_id is not null;
create unique index wireguard_device_peer_revocation_targets_key_idx
  on public.wireguard_device_peer_revocation_targets (operation_id, public_key_snapshot)
  where public_key_snapshot is not null;
create index wireguard_device_peer_revocation_targets_operation_idx
  on public.wireguard_device_peer_revocation_targets (operation_id, captured_scope_revision);

create table public.wireguard_device_peer_revocation_attestations (
  id uuid primary key default gen_random_uuid(),
  verification_id uuid not null unique,
  operation_id uuid not null,
  target_id uuid not null,
  user_id uuid not null,
  device_id uuid not null,
  peer_id uuid,
  public_key_snapshot text not null
    check (public_key_snapshot ~ '^[A-Za-z0-9+/]{43}=$'),
  verification_result text not null
    check (verification_result in ('peer_absent', 'peer_present', 'ambiguous', 'gateway_unreachable')),
  gateway_identity text not null
    check (gateway_identity ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  fencing_epoch bigint not null check (fencing_epoch > 0),
  scope_revision integer not null check (scope_revision > 0),
  lease_token uuid not null,
  verified_at timestamptz not null default clock_timestamp(),
  foreign key (operation_id, user_id, device_id)
    references public.wireguard_device_peer_revocations (id, user_id, device_id) on delete restrict,
  foreign key (target_id, operation_id)
    references public.wireguard_device_peer_revocation_targets (id, operation_id) on delete restrict,
  unique (operation_id, target_id, lease_token, fencing_epoch, scope_revision)
);

create index wireguard_device_peer_revocation_attestations_target_idx
  on public.wireguard_device_peer_revocation_attestations
    (operation_id, target_id, fencing_epoch, scope_revision, verified_at desc);

create table public.wireguard_device_peer_revocation_manual_resolutions (
  id uuid primary key default gen_random_uuid(),
  operation_id uuid not null,
  operator_user_id uuid not null references auth.users(id) on delete restrict,
  reason text not null check (char_length(btrim(reason)) between 10 and 500),
  created_at timestamptz not null default clock_timestamp(),
  foreign key (operation_id)
    references public.wireguard_device_peer_revocations (id) on delete restrict
);

create table public.wireguard_device_peer_revocation_finalization_authorizations (
  transaction_id bigint not null,
  operation_id uuid not null,
  scope_revision integer not null,
  fencing_epoch bigint not null,
  lease_token uuid not null,
  primary key (transaction_id, operation_id),
  foreign key (operation_id)
    references public.wireguard_device_peer_revocations (id) on delete restrict
);

alter table public.wireguard_device_peer_revocations enable row level security;
alter table public.wireguard_device_peer_revocation_requests enable row level security;
alter table public.wireguard_device_peer_revocation_targets enable row level security;
alter table public.wireguard_device_peer_revocation_attestations enable row level security;
alter table public.wireguard_device_peer_revocation_manual_resolutions enable row level security;
alter table public.wireguard_device_peer_revocation_finalization_authorizations enable row level security;

revoke all on public.wireguard_device_peer_revocations,
  public.wireguard_device_peer_revocation_requests,
  public.wireguard_device_peer_revocation_targets,
  public.wireguard_device_peer_revocation_attestations,
  public.wireguard_device_peer_revocation_manual_resolutions,
  public.wireguard_device_peer_revocation_finalization_authorizations
  from public, anon, authenticated, service_role;
revoke truncate on public.wireguard_device_peer_ip_reservations from service_role;

comment on table public.wireguard_device_peer_revocations is
  'Durable, service-role-coordinated WireGuard revocation saga. Targetful completion requires verified gateway removal; an empty device inventory requires locked SQL proof.';
comment on table public.wireguard_device_peer_revocation_requests is
  'Idempotency aliases and peer-key snapshots retained when requests are coalesced or widened to device scope.';
comment on table public.wireguard_device_peer_revocation_targets is
  'Immutable peer, IP-reservation (including orphan reservation), and request key snapshots captured for a revocation operation and scope revision.';
comment on table public.wireguard_device_peer_revocation_attestations is
  'Append-only per-target gateway results. SQL validates identity, snapshot, lease, fencing epoch, revision and completeness; it cannot independently inspect WSL or cryptographically prove the backend statement.';
comment on table public.wireguard_device_peer_revocation_manual_resolutions is
  'Audited operator decisions that return manual-review operations to retryable; never completes a revocation.';

create or replace function public.guard_wireguard_peer_ip_reservation_revocation()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_device_id uuid;
  v_user_id uuid;
  v_device_status text;
begin
  if tg_op in ('UPDATE', 'DELETE') then
    raise exception using errcode = '55000',
      message = 'WireGuard peer IP reservations are immutable and cannot be changed or deleted.';
  end if;

  v_device_id := new.device_id;
  select device.user_id into v_user_id
  from public.devices device
  where device.id = v_device_id;
  if not found then
    raise exception using errcode = 'P0002', message = 'Reservation device not found.';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(v_user_id::text, 0));
  select device.status into v_device_status
  from public.devices device
  where device.id = v_device_id
  for update;
  if v_device_status is distinct from 'active' then
    raise exception using errcode = '55000',
      message = 'An active device is required for a WireGuard peer IP reservation.';
  end if;
  if exists (
    select 1
    from public.wireguard_device_peer_revocations operation
    where operation.device_id = v_device_id
      and operation.user_id = v_user_id
      and operation.status <> 'completed'
  ) then
    raise exception using errcode = '55000',
      message = 'Peer IP reservations are blocked during device revocation.';
  end if;
  return new;
end;
$$;

create trigger wireguard_device_peer_ip_reservations_revocation_guard
  before insert or update or delete on public.wireguard_device_peer_ip_reservations
  for each row execute function public.guard_wireguard_peer_ip_reservation_revocation();

-- Replace the allocator RPC so idempotent returns use the saga's lock order too.
create or replace function public.reserve_wireguard_device_peer(
  p_device_id uuid,
  p_public_key text
)
returns text
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_user_id uuid;
  v_locked_user_id uuid;
  v_device_status text;
  reserved_public_key text;
  reserved_ip inet;
  candidate_host integer;
  candidate_ip inet;
begin
  if p_device_id is null or p_public_key is null
    or p_public_key !~ '^[A-Za-z0-9+/]{43}=$' then
    raise exception using
      errcode = '22023',
      message = 'Invalid device peer reservation request.';
  end if;

  select device.user_id
  into v_user_id
  from public.devices device
  where device.id = p_device_id;
  if not found then
    raise exception using errcode = 'P0002', message = 'Device not found.';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(v_user_id::text, 0));

  select device.user_id, device.status
  into v_locked_user_id, v_device_status
  from public.devices device
  where device.id = p_device_id
  for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'Device not found.';
  end if;
  if v_locked_user_id is distinct from v_user_id then
    raise exception using errcode = '40001',
      message = 'Device ownership changed while reserving a peer address; retry.';
  end if;
  if v_device_status is distinct from 'active' then
    raise exception using errcode = '55000',
      message = 'An active device is required for a WireGuard peer reservation.';
  end if;
  if exists (
    select 1
    from public.wireguard_device_peer_revocations operation
    where operation.device_id = p_device_id
      and operation.user_id = v_user_id
      and operation.status <> 'completed'
  ) then
    raise exception using errcode = '55000',
      message = 'Peer IP reservations are blocked during device revocation.';
  end if;
  if exists (
    select 1
    from public.wireguard_device_peer_revocations operation
    join public.wireguard_device_peer_revocation_targets target
      on target.operation_id = operation.id
    where operation.device_id = p_device_id
      and operation.user_id = v_user_id
      and operation.status = 'completed'
      and target.public_key_snapshot = p_public_key
  ) then
    raise exception using errcode = '55000',
      message = 'A peer key covered by a completed revocation cannot be reserved or reused.';
  end if;

  select next_host
  into candidate_host
  from public.wireguard_device_peer_ip_allocator
  where singleton = true
  for update;
  if not found then
    raise exception using
      errcode = '55000',
      message = 'Device peer IP allocator is not initialized.';
  end if;

  select reservation.public_key, reservation.assigned_ip
  into reserved_public_key, reserved_ip
  from public.wireguard_device_peer_ip_reservations reservation
  where reservation.device_id = p_device_id;
  if found then
    if reserved_public_key <> p_public_key then
      raise exception using
        errcode = '55000',
        message = 'Device peer key rotation is not supported.';
    end if;
    return reserved_ip::text;
  end if;

  if exists (
    select 1
    from public.wireguard_device_peers peer
    where peer.public_key = p_public_key
  ) or exists (
    select 1
    from public.wireguard_device_peer_ip_reservations reservation
    where reservation.public_key = p_public_key
  ) then
    raise exception using
      errcode = '23505',
      message = 'WireGuard public key is already reserved.',
      constraint = 'wireguard_device_peers_public_key_key';
  end if;

  while candidate_host <= 254 loop
    candidate_ip := ('10.78.0.' || candidate_host::text)::inet;

    if not exists (
      select 1
      from public.wireguard_device_peers peer
      where host(peer.assigned_ip) = host(candidate_ip)
    ) and not exists (
      select 1
      from public.wireguard_device_peer_ip_reservations reservation
      where host(reservation.assigned_ip) = host(candidate_ip)
    ) then
      insert into public.wireguard_device_peer_ip_reservations (
        device_id, public_key, assigned_ip
      )
      values (p_device_id, p_public_key, candidate_ip);

      update public.wireguard_device_peer_ip_allocator
      set next_host = candidate_host + 1
      where singleton = true;

      return candidate_ip::text;
    end if;

    candidate_host := candidate_host + 1;
  end loop;

  update public.wireguard_device_peer_ip_allocator
  set next_host = 255
  where singleton = true;

  raise exception using
    errcode = '54000',
    message = 'WireGuard device peer address pool is exhausted.';
end;
$$;

create or replace function public.has_wireguard_peer_revocation_finalization_authorization(
  p_operation_id uuid
)
returns boolean
language sql
security definer
set search_path = pg_catalog, public, pg_temp
as $$
  select exists (
    select 1
    from public.wireguard_device_peer_revocation_finalization_authorizations authorization
    join public.wireguard_device_peer_revocations operation
      on operation.id = authorization.operation_id
    where authorization.transaction_id = pg_catalog.txid_current()
      and authorization.operation_id = p_operation_id
      and authorization.scope_revision = operation.scope_revision
      and authorization.fencing_epoch = operation.fencing_epoch
      and authorization.lease_token = operation.lease_token
      and operation.status = 'processing'
      and operation.lease_expires_at > pg_catalog.clock_timestamp()
  );
$$;

create or replace function public.reject_wireguard_revocation_target_mutation()
returns trigger
language plpgsql
set search_path = pg_catalog, public, pg_temp
as $$
begin
  raise exception using errcode = '55000', message = 'Revocation target and attestation records are immutable.';
  return old;
end;
$$;

create trigger wireguard_device_peer_revocation_targets_immutable
  before update or delete on public.wireguard_device_peer_revocation_targets
  for each row execute function public.reject_wireguard_revocation_target_mutation();

create trigger wireguard_device_peer_revocation_attestations_immutable
  before update or delete on public.wireguard_device_peer_revocation_attestations
  for each row execute function public.reject_wireguard_revocation_target_mutation();

create or replace function public.reject_wireguard_revocation_audit_mutation()
returns trigger
language plpgsql
set search_path = pg_catalog, public, pg_temp
as $$
begin
  raise exception using errcode = '55000', message = 'Manual-resolution audit records are immutable.';
  return old;
end;
$$;

create trigger wireguard_device_peer_revocation_manual_resolutions_immutable
  before update or delete on public.wireguard_device_peer_revocation_manual_resolutions
  for each row execute function public.reject_wireguard_revocation_audit_mutation();

create or replace function public.is_wireguard_peer_revocation_target_ambiguous(
  p_operation_id uuid,
  p_target_id uuid
)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, pg_temp
as $$
  with target_context as (
    select
      target.id,
      target.operation_id,
      target.user_id,
      target.device_id,
      target.peer_id,
      target.public_key_snapshot,
      target.assigned_ip_snapshot,
      target.target_source
    from public.wireguard_device_peer_revocation_targets target
    where target.operation_id = p_operation_id
      and target.id = p_target_id
  ),
  known_addresses as (
    select peer.user_id, peer.device_id, peer.public_key, peer.assigned_ip
    from public.wireguard_device_peers peer
    union all
    select device.user_id, reservation.device_id, reservation.public_key, reservation.assigned_ip
    from public.wireguard_device_peer_ip_reservations reservation
    join public.devices device on device.id = reservation.device_id
  ),
  target_addresses as (
    select context.public_key_snapshot, context.assigned_ip_snapshot as assigned_ip
    from target_context context
    where context.assigned_ip_snapshot is not null
    union
    select context.public_key_snapshot, known.assigned_ip
    from target_context context
    join known_addresses known
      on known.public_key = context.public_key_snapshot
     and known.device_id = context.device_id
  )
  select coalesce((
    select
      context.public_key_snapshot is null
      or (
        context.peer_id is not null
        and not exists (
          select 1
          from public.wireguard_device_peers peer
          where peer.id = context.peer_id
            and peer.user_id = context.user_id
            and peer.device_id = context.device_id
            and peer.public_key = context.public_key_snapshot
            and (
              context.assigned_ip_snapshot is null
              or host(peer.assigned_ip) = host(context.assigned_ip_snapshot)
            )
        )
      )
      or (
        context.target_source = 'ip_reservation'
        and not exists (
          select 1
          from public.wireguard_device_peer_ip_reservations reservation
          where reservation.device_id = context.device_id
            and reservation.public_key = context.public_key_snapshot
            and host(reservation.assigned_ip) = host(context.assigned_ip_snapshot)
        )
      )
      or exists (
        select 1
        from known_addresses known
        where known.public_key = context.public_key_snapshot
          and (
            known.user_id <> context.user_id
            or known.device_id <> context.device_id
            or context.assigned_ip_snapshot is null
            or host(known.assigned_ip) is distinct from host(context.assigned_ip_snapshot)
          )
      )
      or exists (
        select 1
        from target_addresses target_address
        join known_addresses other_address
          on host(other_address.assigned_ip) = host(target_address.assigned_ip)
         and other_address.public_key <> target_address.public_key_snapshot
      )
      or exists (
        select 1
        from target_addresses target_address
        join public.wireguard_device_peer_revocation_targets other_target
          on other_target.operation_id = context.operation_id
         and other_target.id <> context.id
         and host(other_target.assigned_ip_snapshot) = host(target_address.assigned_ip)
         and other_target.public_key_snapshot <> target_address.public_key_snapshot
      )
    from target_context context
  ), true);
$$;

create or replace function public.guard_wireguard_device_peer_revocation()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_device public.devices;
  v_operation_id uuid;
  v_operation_scope text;
  v_operation_peer_id uuid;
  v_operation_status text;
  v_has_operation boolean := false;
  v_has_finalization_authorization boolean := false;
begin
  if tg_op = 'INSERT' then
    perform pg_advisory_xact_lock(hashtextextended(new.user_id::text, 0));
    select * into v_device
    from public.devices
    where id = new.device_id and user_id = new.user_id
    for update;
    if not found then
      raise exception using errcode = 'P0002', message = 'Device not found for WireGuard peer.';
    end if;
    if new.status = 'active' and v_device.status <> 'active' then
      raise exception using errcode = '55000', message = 'An active device is required for a WireGuard peer.';
    end if;
  else
    if new.id is distinct from old.id
      or new.user_id is distinct from old.user_id
      or new.device_id is distinct from old.device_id
      or new.key_version is distinct from old.key_version
      or new.public_key is distinct from old.public_key
      or new.assigned_ip is distinct from old.assigned_ip
      or new.created_at is distinct from old.created_at then
      raise exception using errcode = '22000', message = 'WireGuard peer identity and key snapshots are immutable.';
    end if;
    if new.status is distinct from old.status
      and not pg_try_advisory_xact_lock(hashtextextended(new.user_id::text, 0)) then
      raise exception using errcode = '55P03', message = 'Concurrent device operation; retry the peer update.';
    end if;
  end if;

  select id, scope, peer_id, status
    into v_operation_id, v_operation_scope, v_operation_peer_id, v_operation_status
  from public.wireguard_device_peer_revocations
  where device_id = new.device_id and status <> 'completed';
  v_has_operation := found;

  if new.status = 'active' and exists (
    select 1
    from public.wireguard_device_peer_revocations operation
    join public.wireguard_device_peer_revocation_targets target
      on target.operation_id = operation.id
    where operation.user_id = new.user_id
      and operation.device_id = new.device_id
      and operation.status = 'completed'
      and (
        operation.scope = 'device'
        or target.public_key_snapshot = new.public_key
      )
  ) then
    raise exception using errcode = '55000',
      message = 'A peer key covered by a completed revocation cannot be reused or reactivated.';
  end if;

  if tg_op = 'INSERT' then
    if new.status = 'active' and v_has_operation then
      raise exception using errcode = '55000', message = 'WireGuard peer changes are blocked during device revocation.';
    elsif new.status = 'revoking' and (
      not v_has_operation
      or (v_operation_scope <> 'device' and v_operation_peer_id is distinct from new.id)
    ) then
      raise exception using errcode = '55000', message = 'A durable revocation operation is required.';
    elsif new.status = 'revoked' and v_has_operation then
      v_has_finalization_authorization :=
        public.has_wireguard_peer_revocation_finalization_authorization(v_operation_id);
      if not v_has_finalization_authorization or v_operation_status <> 'processing'
        or (v_operation_scope <> 'device' and v_operation_peer_id is distinct from new.id) then
        raise exception using errcode = '55000', message = 'Peer revocation must be finalized by its active saga.';
      end if;
    end if;
    return new;
  end if;

  if new.status = 'active' and new.status is distinct from old.status then
    if v_has_operation then
      raise exception using errcode = '55000', message = 'WireGuard peer changes are blocked during device revocation.';
    end if;
    if not exists (
      select 1
      from public.devices
      where id = new.device_id and user_id = new.user_id and status = 'active'
    ) then
      raise exception using errcode = '55000', message = 'An active device is required for a WireGuard peer.';
    end if;
  elsif new.status = 'revoking' and new.status is distinct from old.status then
    if not v_has_operation
      or (v_operation_scope <> 'device' and v_operation_peer_id is distinct from new.id) then
      raise exception using errcode = '55000', message = 'A durable revocation operation is required.';
    end if;
  elsif new.status = 'revoked' and new.status is distinct from old.status then
    if not v_has_operation then
      raise exception using errcode = '55000', message = 'A durable revocation operation is required before revoking a peer.';
    end if;
    v_has_finalization_authorization :=
      public.has_wireguard_peer_revocation_finalization_authorization(v_operation_id);
    if not v_has_finalization_authorization or v_operation_status <> 'processing'
      or (v_operation_scope <> 'device' and v_operation_peer_id is distinct from new.id) then
      raise exception using errcode = '55000', message = 'Peer revocation must be finalized by its active saga.';
    end if;
  end if;

  return new;
end;
$$;

create trigger wireguard_device_peers_revocation_guard
  before insert or update on public.wireguard_device_peers
  for each row execute function public.guard_wireguard_device_peer_revocation();

create or replace function public.guard_device_revocation_saga()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_operation_id uuid;
  v_operation_scope text;
  v_operation_status text;
  v_has_finalization_authorization boolean := false;
begin
  if new.status is not distinct from old.status
    or new.status not in ('active', 'revoked') then
    return new;
  end if;

  if not pg_try_advisory_xact_lock(hashtextextended(new.user_id::text, 0)) then
    raise exception using errcode = '55P03', message = 'Concurrent device operation; retry the device update.';
  end if;

  select id, scope, status
    into v_operation_id, v_operation_scope, v_operation_status
  from public.wireguard_device_peer_revocations
  where device_id = new.id and status <> 'completed';
  if not found then
    return new;
  end if;

  v_has_finalization_authorization :=
    public.has_wireguard_peer_revocation_finalization_authorization(v_operation_id);
  if new.status <> 'revoked'
    or not v_has_finalization_authorization
    or v_operation_scope <> 'device'
    or v_operation_status <> 'processing' then
    raise exception using errcode = '55000', message = 'Device changes are blocked during its revocation saga.';
  end if;

  return new;
end;
$$;

create trigger devices_revocation_saga_guard
  before update of status on public.devices
  for each row execute function public.guard_device_revocation_saga();

create or replace function public.guard_vpn_lab_session_revocation()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_operation_id uuid;
  v_operation_scope text;
  v_operation_peer_id uuid;
  v_operation_status text;
  v_has_finalization_authorization boolean := false;
  v_session_is_starting boolean := false;
  v_session_is_stopping boolean := false;
  v_session_status_changed boolean := false;
begin
  if tg_op = 'INSERT' then
    v_session_is_starting := new.status in (
      'requested', 'authorized', 'connecting', 'connected', 'interrupted'
    );
  else
    v_session_status_changed := new.status is distinct from old.status;
    v_session_is_starting := v_session_status_changed and new.status in (
      'requested', 'authorized', 'connecting', 'connected', 'interrupted'
    );
    v_session_is_stopping := v_session_status_changed and new.status = 'stopped';
  end if;

  if tg_op = 'INSERT' and not v_session_is_starting then
    return new;
  elsif tg_op = 'UPDATE' and not v_session_status_changed then
    return new;
  end if;

  if tg_op = 'INSERT' then
    perform pg_advisory_xact_lock(hashtextextended(new.user_id::text, 0));
    perform 1 from public.devices
    where id = new.device_id and user_id = new.user_id
    for update;
    if not found then
      raise exception using errcode = 'P0002', message = 'Device not found for VPN lab session.';
    end if;
  elsif new.status is distinct from old.status
    and not pg_try_advisory_xact_lock(hashtextextended(new.user_id::text, 0)) then
    raise exception using errcode = '55P03', message = 'Concurrent device operation; retry the session update.';
  end if;

  select id, scope, peer_id, status
    into v_operation_id, v_operation_scope, v_operation_peer_id, v_operation_status
  from public.wireguard_device_peer_revocations
  where device_id = new.device_id and status <> 'completed';
  if not found then
    return new;
  end if;

  if v_session_is_starting then
    raise exception using errcode = '55000', message = 'New WireGuard sessions are blocked during device revocation.';
  end if;

  if not v_session_is_stopping then
    return new;
  end if;

  v_has_finalization_authorization :=
    public.has_wireguard_peer_revocation_finalization_authorization(v_operation_id);
  if not v_has_finalization_authorization
    or v_operation_status <> 'processing'
    or (v_operation_scope <> 'device' and v_operation_peer_id is distinct from new.peer_id) then
    raise exception using errcode = '55000', message = 'A session cannot be marked stopped before verified peer removal.';
  end if;

  return new;
end;
$$;

create trigger vpn_lab_sessions_revocation_guard
  before insert or update on public.vpn_lab_sessions
  for each row execute function public.guard_vpn_lab_session_revocation();

create or replace function public.guard_legacy_vpn_session_revocation()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_status_changed boolean := false;
begin
  if tg_op = 'INSERT' then
    if new.status not in ('requested', 'authorized', 'connecting', 'connected', 'interrupted') then
      return new;
    end if;
    perform pg_advisory_xact_lock(hashtextextended(new.user_id::text, 0));
  else
    v_status_changed := new.status is distinct from old.status;
    if not v_status_changed then
      return new;
    end if;
    if not pg_try_advisory_xact_lock(hashtextextended(new.user_id::text, 0)) then
      raise exception using errcode = '55P03', message = 'Concurrent device operation; retry the legacy session update.';
    end if;
  end if;

  if new.status in ('requested', 'authorized', 'connecting', 'connected', 'interrupted')
    and exists (
      select 1
      from public.wireguard_device_peer_revocations operation
      where operation.device_id = new.device_id
        and operation.user_id = new.user_id
        and operation.status <> 'completed'
    ) then
    raise exception using errcode = '55000', message = 'Legacy VPN sessions are blocked during device revocation.';
  end if;

  return new;
end;
$$;

create trigger vpn_sessions_revocation_guard
  before insert or update on public.vpn_sessions
  for each row execute function public.guard_legacy_vpn_session_revocation();

create or replace function public.begin_wireguard_peer_revocation(
  p_user_id uuid,
  p_device_id uuid,
  p_scope text,
  p_idempotency_key uuid,
  p_peer_id uuid default null,
  p_public_key_snapshot text default null
)
returns public.wireguard_device_peer_revocations
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_device public.devices;
  v_peer public.wireguard_device_peers;
  v_operation public.wireguard_device_peer_revocations;
  v_request public.wireguard_device_peer_revocation_requests;
  v_peer_id uuid := p_peer_id;
  v_public_key text := p_public_key_snapshot;
  v_assigned_ip inet;
  v_scope text := p_scope;
  v_target_is_new boolean := false;
  v_scope_changed boolean := false;
  v_peer_match_count integer;
  v_metadata_device_count integer;
  v_metadata_ip_count integer;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception using errcode = '42501', message = 'Trusted backend service required.';
  end if;
  if p_user_id is null or p_device_id is null or p_idempotency_key is null
    or p_scope is null or p_scope not in ('peer', 'device') then
    raise exception using errcode = '22023', message = 'Invalid WireGuard revocation request.';
  end if;
  if p_public_key_snapshot is not null
    and p_public_key_snapshot !~ '^[A-Za-z0-9+/]{43}=$' then
    raise exception using errcode = '22023', message = 'Invalid WireGuard public key snapshot.';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(p_user_id::text, 0));
  select * into v_device
  from public.devices
  where id = p_device_id and user_id = p_user_id
  for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'Device not found for this account.';
  end if;

  if v_peer_id is not null then
    select * into v_peer
    from public.wireguard_device_peers
    where id = v_peer_id
      and user_id = p_user_id
      and device_id = p_device_id
    for update;
    if not found then
      raise exception using errcode = 'P0002', message = 'WireGuard peer not found for this device.';
    end if;
    if v_public_key is not null and v_public_key <> v_peer.public_key then
      raise exception using errcode = '22000', message = 'Peer key snapshot does not match stored peer metadata.';
    end if;
    v_public_key := v_peer.public_key;
    v_assigned_ip := v_peer.assigned_ip;
  elsif p_scope = 'peer' and v_public_key is null then
    raise exception using errcode = '22023', message = 'Peer scope requires a peer id or public key snapshot.';
  end if;

  if p_scope = 'peer' and v_peer_id is null and v_public_key is not null then
    select count(*) into v_peer_match_count
    from public.wireguard_device_peers peer
    where peer.public_key = v_public_key;
    if v_peer_match_count > 1 then
      raise exception using errcode = '55000',
        message = 'The public key matches multiple peer records and is ambiguous.';
    end if;
    if exists (
      select 1
      from public.wireguard_device_peers peer
      where peer.public_key = v_public_key
        and (peer.user_id <> p_user_id or peer.device_id <> p_device_id)
    ) then
      raise exception using errcode = '55000',
        message = 'The public key belongs to a different device and is ambiguous.';
    end if;
    if v_peer_match_count = 1 then
      select * into v_peer
      from public.wireguard_device_peers peer
      where peer.public_key = v_public_key
        and peer.user_id = p_user_id
        and peer.device_id = p_device_id
      for update;
      if not found then
        raise exception using errcode = '55000',
          message = 'The public key peer identity could not be resolved unambiguously.';
      end if;
      v_peer_id := v_peer.id;
      v_assigned_ip := v_peer.assigned_ip;
    end if;
  end if;

  if v_public_key is not null then
    select count(distinct metadata.device_id), count(distinct host(metadata.assigned_ip))
      into v_metadata_device_count, v_metadata_ip_count
    from (
      select peer.device_id, peer.assigned_ip
      from public.wireguard_device_peers peer
      where peer.public_key = v_public_key
      union all
      select reservation.device_id, reservation.assigned_ip
      from public.wireguard_device_peer_ip_reservations reservation
      where reservation.public_key = v_public_key
    ) metadata;
    if v_metadata_device_count > 1 or v_metadata_ip_count > 1 then
      raise exception using errcode = '55000',
        message = 'The public key has conflicting device or address metadata.';
    end if;
    if exists (
      select 1
      from public.wireguard_device_peers peer
      where peer.public_key = v_public_key and peer.device_id <> p_device_id
    ) or exists (
      select 1
      from public.wireguard_device_peer_ip_reservations reservation
      where reservation.public_key = v_public_key and reservation.device_id <> p_device_id
    ) then
      raise exception using errcode = '55000',
        message = 'The public key metadata belongs to a different device.';
    end if;
    if v_assigned_ip is null then
      select metadata.assigned_ip into v_assigned_ip
      from (
        select peer.assigned_ip
        from public.wireguard_device_peers peer
        where peer.public_key = v_public_key
          and peer.device_id = p_device_id
        union
        select reservation.assigned_ip
        from public.wireguard_device_peer_ip_reservations reservation
        where reservation.public_key = v_public_key
          and reservation.device_id = p_device_id
      ) metadata
      order by metadata.assigned_ip
      limit 1;
    end if;
  end if;

  select * into v_request
  from public.wireguard_device_peer_revocation_requests
  where user_id = p_user_id and idempotency_key = p_idempotency_key;
  if found then
    if v_request.device_id is distinct from p_device_id
      or v_request.requested_scope is distinct from p_scope
      or v_request.requested_peer_id is distinct from v_peer_id
      or v_request.public_key_snapshot is distinct from v_public_key
      or v_request.requested_assigned_ip is distinct from v_assigned_ip then
      raise exception using errcode = '22000', message = 'Revocation idempotency key was reused with different parameters.';
    end if;
    select * into v_operation
    from public.wireguard_device_peer_revocations
    where id = v_request.operation_id;
    return v_operation;
  end if;

  if p_scope = 'device' and exists (
    select 1
    from public.vpn_sessions
    where device_id = p_device_id
      and user_id = p_user_id
      and status in ('requested', 'authorized', 'connecting', 'connected', 'interrupted', 'stopping')
  ) then
    raise exception using errcode = '55000', message = 'Stop the existing account VPN session before revoking this device.';
  end if;

  select * into v_operation
  from public.wireguard_device_peer_revocations
  where device_id = p_device_id and status <> 'completed'
  for update;

  if found then
    select not exists (
      select 1
      from public.wireguard_device_peer_revocation_requests r
      where r.operation_id = v_operation.id
        and r.requested_peer_id is not distinct from v_peer_id
        and r.public_key_snapshot is not distinct from v_public_key
    ) into v_target_is_new;

    if v_operation.scope = 'peer' and (
      p_scope = 'device'
      or v_operation.peer_id is distinct from v_peer_id
      or v_operation.public_key_snapshot is distinct from v_public_key
    ) then
      v_scope := 'device';
      v_scope_changed := true;
    elsif v_operation.scope = 'device' then
      v_scope := 'device';
    end if;

    if v_scope_changed then
      update public.wireguard_device_peer_revocations
      set scope = 'device',
          scope_revision = scope_revision + 1,
          updated_at = clock_timestamp()
      where id = v_operation.id
      returning * into v_operation;
    elsif v_target_is_new then
      update public.wireguard_device_peer_revocations
      set scope_revision = scope_revision + 1,
          updated_at = clock_timestamp()
      where id = v_operation.id
      returning * into v_operation;
    end if;

    insert into public.wireguard_device_peer_revocation_requests (
      operation_id, user_id, device_id, requested_peer_id,
      public_key_snapshot, requested_assigned_ip, requested_scope, idempotency_key
    )
    values (
      v_operation.id, p_user_id, p_device_id, v_peer_id,
      v_public_key, v_assigned_ip, p_scope, p_idempotency_key
    );
  else
    insert into public.wireguard_device_peer_revocations (
      user_id, device_id, peer_id, public_key_snapshot, scope, idempotency_key
    )
    values (
      p_user_id, p_device_id, v_peer_id, v_public_key, p_scope, p_idempotency_key
    )
    returning * into v_operation;

    insert into public.wireguard_device_peer_revocation_requests (
      operation_id, user_id, device_id, requested_peer_id,
      public_key_snapshot, requested_assigned_ip, requested_scope, idempotency_key
    )
    values (
      v_operation.id, p_user_id, p_device_id, v_peer_id,
      v_public_key, v_assigned_ip, p_scope, p_idempotency_key
    );
  end if;

  if v_operation.scope = 'device' then
    insert into public.wireguard_device_peer_revocation_targets (
      operation_id, user_id, device_id, peer_id,
      public_key_snapshot, assigned_ip_snapshot, target_source, captured_scope_revision
    )
    select
      v_operation.id, peer.user_id, peer.device_id, peer.id,
      peer.public_key, peer.assigned_ip, 'peer', v_operation.scope_revision
    from public.wireguard_device_peers peer
    where peer.user_id = p_user_id
      and peer.device_id = p_device_id
      and not exists (
        select 1
        from public.wireguard_device_peer_revocation_targets target
        where target.operation_id = v_operation.id
          and (target.peer_id = peer.id or target.public_key_snapshot = peer.public_key)
      );

    insert into public.wireguard_device_peer_revocation_targets (
      operation_id, user_id, device_id, peer_id,
      public_key_snapshot, assigned_ip_snapshot, target_source, captured_scope_revision
    )
    select
      v_operation.id, p_user_id, reservation.device_id, null,
      reservation.public_key, reservation.assigned_ip, 'ip_reservation', v_operation.scope_revision
    from public.wireguard_device_peer_ip_reservations reservation
    where reservation.device_id = p_device_id
    on conflict (operation_id, public_key_snapshot)
      where public_key_snapshot is not null
      do nothing;
  end if;

  insert into public.wireguard_device_peer_revocation_targets (
    operation_id, user_id, device_id, peer_id,
    public_key_snapshot, assigned_ip_snapshot, target_source, captured_scope_revision
  )
  select
    request.operation_id, request.user_id, request.device_id,
    request.requested_peer_id, request.public_key_snapshot,
    request.requested_assigned_ip, 'request', v_operation.scope_revision
  from public.wireguard_device_peer_revocation_requests request
  where request.operation_id = v_operation.id
    and (request.requested_peer_id is not null or request.public_key_snapshot is not null)
    and not exists (
      select 1
      from public.wireguard_device_peer_revocation_targets target
      where target.operation_id = request.operation_id
        and (
          (request.requested_peer_id is not null and target.peer_id = request.requested_peer_id)
          or (request.public_key_snapshot is not null
            and target.public_key_snapshot = request.public_key_snapshot)
        )
    );

  if v_operation.scope = 'device' then
    update public.wireguard_device_peers
    set status = 'revoking'
    where device_id = p_device_id
      and user_id = p_user_id
      and status = 'active';
  elsif v_operation.peer_id is not null then
    update public.wireguard_device_peers
    set status = 'revoking'
    where id = v_operation.peer_id
      and user_id = p_user_id
      and device_id = p_device_id
      and status = 'active';
  end if;

  return v_operation;
end;
$$;

create or replace function public.begin_device_peer_session(
  p_user_id uuid,
  p_device_id uuid,
  p_peer_id uuid,
  p_idempotency_key uuid
)
returns public.vpn_lab_sessions
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_device public.devices;
  v_peer public.wireguard_device_peers;
  v_session public.vpn_lab_sessions;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception using errcode = '42501', message = 'Trusted backend service required.';
  end if;
  if p_user_id is null or p_device_id is null or p_peer_id is null or p_idempotency_key is null then
    raise exception using errcode = '22023', message = 'Invalid device peer session request.';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(p_user_id::text, 0));
  select * into v_device
  from public.devices
  where id = p_device_id and user_id = p_user_id and status = 'active'
  for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'An active owned device is required.';
  end if;

  if exists (
    select 1
    from public.wireguard_device_peer_revocations
    where device_id = p_device_id and status <> 'completed'
  ) then
    raise exception using errcode = '55000', message = 'New WireGuard sessions are blocked during device revocation.';
  end if;

  select * into v_peer
  from public.wireguard_device_peers
  where id = p_peer_id
    and user_id = p_user_id
    and device_id = p_device_id
    and status = 'active'
  for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'An active owned WireGuard peer is required.';
  end if;

  select * into v_session
  from public.vpn_lab_sessions
  where user_id = p_user_id and idempotency_key = p_idempotency_key;
  if found then
    if v_session.device_id is distinct from p_device_id
      or v_session.peer_id is distinct from p_peer_id
      or v_session.gateway_mode <> 'device_peer' then
      raise exception using errcode = '22000', message = 'Session idempotency key was reused with different parameters.';
    end if;
    return v_session;
  end if;

  insert into public.vpn_lab_sessions (
    user_id, device_id, peer_id, gateway_mode, idempotency_key, status
  )
  values (
    p_user_id, p_device_id, p_peer_id, 'device_peer', p_idempotency_key, 'connecting'
  )
  returning * into v_session;
  return v_session;
end;
$$;

create or replace function public.claim_wireguard_peer_revocations(
  p_worker_id uuid,
  p_lease_seconds integer,
  p_batch_size integer
)
returns setof public.wireguard_device_peer_revocations
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
begin
  if auth.role() is distinct from 'service_role' then
    raise exception using errcode = '42501', message = 'Trusted backend service required.';
  end if;
  if p_worker_id is null or p_lease_seconds is null or p_lease_seconds not between 5 and 900
    or p_batch_size is null
    or p_batch_size not between 1 and 50 then
    raise exception using errcode = '22023', message = 'Invalid revocation worker lease request.';
  end if;

  return query
  with candidates as (
    select id
    from public.wireguard_device_peer_revocations
    where (
      status in ('pending', 'retryable')
      and next_attempt_at <= clock_timestamp()
    ) or (
      status = 'processing'
      and lease_expires_at <= clock_timestamp()
    )
    order by coalesce(next_attempt_at, lease_expires_at, created_at), created_at
    for update skip locked
    limit p_batch_size
  )
  update public.wireguard_device_peer_revocations as operation
  set status = 'processing',
      attempt_count = operation.attempt_count + 1,
      last_attempt_at = clock_timestamp(),
      next_attempt_at = null,
      lease_owner = p_worker_id,
      lease_token = gen_random_uuid(),
      lease_expires_at = clock_timestamp() + make_interval(secs => p_lease_seconds),
      fencing_epoch = operation.fencing_epoch + 1,
      updated_at = clock_timestamp()
  from candidates
  where operation.id = candidates.id
  returning operation.*;
end;
$$;

create or replace function public.get_wireguard_peer_revocation_targets(
  p_operation_id uuid,
  p_lease_token uuid,
  p_fencing_epoch bigint,
  p_scope_revision integer
)
returns table (
  operation_id uuid,
  device_id uuid,
  scope text,
  scope_revision integer,
  fencing_epoch bigint,
  lease_owner uuid,
  lease_token uuid,
  lease_expires_at timestamptz,
  target_id uuid,
  peer_id uuid,
  public_key_snapshot text,
  target_source text,
  captured_scope_revision integer,
  target_is_ambiguous boolean
)
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_operation public.wireguard_device_peer_revocations;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception using errcode = '42501', message = 'Trusted backend service required.';
  end if;
  if p_operation_id is null or p_lease_token is null or p_fencing_epoch is null
    or p_scope_revision is null then
    raise exception using errcode = '22023', message = 'Invalid revocation target request.';
  end if;

  select * into v_operation
  from public.wireguard_device_peer_revocations
  where id = p_operation_id
  for share;
  if not found
    or v_operation.status <> 'processing'
    or v_operation.lease_token is distinct from p_lease_token
    or v_operation.fencing_epoch <> p_fencing_epoch
    or v_operation.scope_revision <> p_scope_revision
    or v_operation.lease_expires_at <= pg_catalog.clock_timestamp() then
    raise exception using errcode = '55000', message = 'Revocation lease or scope revision is stale.';
  end if;

  return query
  select
    v_operation.id,
    v_operation.device_id,
    v_operation.scope,
    v_operation.scope_revision,
    v_operation.fencing_epoch,
    v_operation.lease_owner,
    v_operation.lease_token,
    v_operation.lease_expires_at,
    target.id,
    target.peer_id,
    target.public_key_snapshot,
    target.target_source,
    target.captured_scope_revision,
    public.is_wireguard_peer_revocation_target_ambiguous(v_operation.id, target.id)
  from public.wireguard_device_peer_revocation_targets target
  where target.operation_id = v_operation.id
    and target.captured_scope_revision <= v_operation.scope_revision

  union all

  select
    v_operation.id,
    v_operation.device_id,
    v_operation.scope,
    v_operation.scope_revision,
    v_operation.fencing_epoch,
    v_operation.lease_owner,
    v_operation.lease_token,
    v_operation.lease_expires_at,
    null::uuid,
    null::uuid,
    null::text,
    null::text,
    'empty_inventory'::text,
    null::integer,
    false
  where not exists (
    select 1
    from public.wireguard_device_peer_revocation_targets target
    where target.operation_id = v_operation.id
  )
    and v_operation.scope = 'device'
    and v_operation.peer_id is null
    and v_operation.public_key_snapshot is null
    and exists (
      select 1
      from public.wireguard_device_peer_revocation_requests request
      where request.operation_id = v_operation.id
        and request.requested_scope = 'device'
        and request.requested_peer_id is null
        and request.public_key_snapshot is null
        and request.requested_assigned_ip is null
    )
    and not exists (
      select 1
      from public.wireguard_device_peer_revocation_requests request
      where request.operation_id = v_operation.id
        and (
          request.requested_peer_id is not null
          or request.public_key_snapshot is not null
          or request.requested_assigned_ip is not null
        )
    )
    and not exists (
      select 1
      from public.wireguard_device_peers peer
      where peer.user_id = v_operation.user_id
        and peer.device_id = v_operation.device_id
    )
    and not exists (
      select 1
      from public.wireguard_device_peer_ip_reservations reservation
      where reservation.device_id = v_operation.device_id
    )
    and not exists (
      select 1
      from public.wireguard_device_peer_revocations other_operation
      where other_operation.user_id = v_operation.user_id
        and other_operation.device_id = v_operation.device_id
        and other_operation.id <> v_operation.id
        and other_operation.status <> 'completed'
    )
  union all
  select
    v_operation.id,
    v_operation.device_id,
    v_operation.scope,
    v_operation.scope_revision,
    v_operation.fencing_epoch,
    v_operation.lease_owner,
    v_operation.lease_token,
    v_operation.lease_expires_at,
    null::uuid,
    null::uuid,
    null::text,
    null::text,
    null::integer,
    true
  where not exists (
    select 1
    from public.wireguard_device_peer_revocation_targets target
    where target.operation_id = v_operation.id
      and target.captured_scope_revision <= v_operation.scope_revision
  )
    and not (
      not exists (
        select 1
        from public.wireguard_device_peer_revocation_targets target
        where target.operation_id = v_operation.id
      )
      and v_operation.scope = 'device'
      and v_operation.peer_id is null
      and v_operation.public_key_snapshot is null
      and exists (
        select 1
        from public.wireguard_device_peer_revocation_requests request
        where request.operation_id = v_operation.id
          and request.requested_scope = 'device'
          and request.requested_peer_id is null
          and request.public_key_snapshot is null
          and request.requested_assigned_ip is null
      )
      and not exists (
        select 1
        from public.wireguard_device_peer_revocation_requests request
        where request.operation_id = v_operation.id
          and (
            request.requested_peer_id is not null
            or request.public_key_snapshot is not null
            or request.requested_assigned_ip is not null
          )
      )
      and not exists (
        select 1
        from public.wireguard_device_peers peer
        where peer.user_id = v_operation.user_id
          and peer.device_id = v_operation.device_id
      )
      and not exists (
        select 1
        from public.wireguard_device_peer_ip_reservations reservation
        where reservation.device_id = v_operation.device_id
      )
      and not exists (
        select 1
        from public.wireguard_device_peer_revocations other_operation
        where other_operation.user_id = v_operation.user_id
          and other_operation.device_id = v_operation.device_id
          and other_operation.id <> v_operation.id
          and other_operation.status <> 'completed'
      )
    );
end;
$$;

create or replace function public.get_wireguard_peer_revocation_targets_v2(
  p_operation_id uuid,
  p_lease_token uuid,
  p_fencing_epoch bigint,
  p_scope_revision integer
)
returns table (
  operation_id uuid,
  device_id uuid,
  scope text,
  scope_revision integer,
  fencing_epoch bigint,
  lease_owner uuid,
  lease_token uuid,
  lease_expires_at timestamptz,
  target_id uuid,
  peer_id uuid,
  public_key_snapshot text,
  assigned_ip_snapshot inet,
  target_source text,
  captured_scope_revision integer,
  target_is_ambiguous boolean
)
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
begin
  if auth.role() is distinct from 'service_role' then
    raise exception using errcode = '42501', message = 'Trusted backend service required.';
  end if;

  return query
  select
    targets.operation_id,
    targets.device_id,
    targets.scope,
    targets.scope_revision,
    targets.fencing_epoch,
    targets.lease_owner,
    targets.lease_token,
    targets.lease_expires_at,
    targets.target_id,
    targets.peer_id,
    targets.public_key_snapshot,
    snapshot.assigned_ip_snapshot,
    targets.target_source,
    targets.captured_scope_revision,
    targets.target_is_ambiguous
  from public.get_wireguard_peer_revocation_targets(
    p_operation_id, p_lease_token, p_fencing_epoch, p_scope_revision
  ) targets
  left join public.wireguard_device_peer_revocation_targets snapshot
    on snapshot.operation_id = targets.operation_id
   and snapshot.id = targets.target_id;
end;
$$;

create or replace function public.record_wireguard_peer_revocation_target_attestation(
  p_verification_id uuid,
  p_operation_id uuid,
  p_target_id uuid,
  p_lease_token uuid,
  p_fencing_epoch bigint,
  p_scope_revision integer,
  p_public_key_snapshot text,
  p_verification_result text,
  p_gateway_identity text
)
returns public.wireguard_device_peer_revocation_attestations
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_operation public.wireguard_device_peer_revocations;
  v_target public.wireguard_device_peer_revocation_targets;
  v_attestation public.wireguard_device_peer_revocation_attestations;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception using errcode = '42501', message = 'Trusted backend service required.';
  end if;
  if p_verification_id is null or p_operation_id is null or p_target_id is null
    or p_lease_token is null or p_fencing_epoch is null or p_scope_revision is null
    or p_public_key_snapshot is null or p_verification_result is null
    or p_gateway_identity is null then
    raise exception using errcode = '22023', message = 'A complete per-target gateway attestation is required.';
  end if;
  if p_public_key_snapshot !~ '^[A-Za-z0-9+/]{43}=$'
    or p_verification_result not in ('peer_absent', 'peer_present', 'ambiguous', 'gateway_unreachable')
    or p_gateway_identity !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' then
    raise exception using errcode = '22023', message = 'Invalid gateway attestation fields.';
  end if;

  select * into v_operation
  from public.wireguard_device_peer_revocations
  where id = p_operation_id
  for update;
  if not found
    or v_operation.status <> 'processing'
    or v_operation.lease_token is distinct from p_lease_token
    or v_operation.fencing_epoch <> p_fencing_epoch
    or v_operation.scope_revision <> p_scope_revision
    or v_operation.lease_expires_at <= pg_catalog.clock_timestamp() then
    raise exception using errcode = '55000', message = 'Revocation lease or scope revision is stale.';
  end if;

  select * into v_target
  from public.wireguard_device_peer_revocation_targets
  where id = p_target_id
    and operation_id = v_operation.id
    and captured_scope_revision <= v_operation.scope_revision
  for share;
  if not found then
    raise exception using errcode = 'P0002', message = 'Revocation target not found for this operation.';
  end if;
  if v_target.public_key_snapshot is distinct from p_public_key_snapshot then
    raise exception using errcode = '22000', message = 'Gateway attestation key does not match the immutable target snapshot.';
  end if;

  insert into public.wireguard_device_peer_revocation_attestations (
    verification_id, operation_id, target_id, user_id, device_id,
    peer_id, public_key_snapshot, verification_result, gateway_identity,
    fencing_epoch, scope_revision, lease_token
  )
  values (
    p_verification_id, v_operation.id, v_target.id, v_operation.user_id,
    v_operation.device_id, v_target.peer_id, v_target.public_key_snapshot,
    p_verification_result, p_gateway_identity, v_operation.fencing_epoch,
    v_operation.scope_revision, v_operation.lease_token
  )
  returning * into v_attestation;

  return v_attestation;
end;
$$;

create or replace function public.record_wireguard_peer_revocation_failure(
  p_operation_id uuid,
  p_lease_token uuid,
  p_fencing_epoch bigint,
  p_scope_revision integer,
  p_error_code text,
  p_retry_after_seconds integer,
  p_manual_review boolean default false
)
returns public.wireguard_device_peer_revocations
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_operation public.wireguard_device_peer_revocations;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception using errcode = '42501', message = 'Trusted backend service required.';
  end if;
  if p_operation_id is null or p_lease_token is null or p_fencing_epoch is null
    or p_scope_revision is null
    or p_error_code is null or p_error_code !~ '^[a-z][a-z0-9_]{0,63}$'
    or p_retry_after_seconds is null or p_retry_after_seconds not between 0 and 86400
    or p_manual_review is null then
    raise exception using errcode = '22023', message = 'Invalid revocation failure report.';
  end if;

  select * into v_operation
  from public.wireguard_device_peer_revocations
  where id = p_operation_id
  for update;
  if not found
    or v_operation.status <> 'processing'
    or v_operation.lease_token is distinct from p_lease_token
    or v_operation.fencing_epoch <> p_fencing_epoch
    or v_operation.scope_revision <> p_scope_revision
    or v_operation.lease_expires_at <= clock_timestamp() then
    raise exception using errcode = '55000', message = 'Revocation lease is stale or no longer owned.';
  end if;

  update public.wireguard_device_peer_revocations
  set status = case when p_manual_review then 'manual_review' else 'retryable' end,
      last_error_code = p_error_code,
      next_attempt_at = case
        when p_manual_review then null
        else clock_timestamp() + make_interval(secs => p_retry_after_seconds)
      end,
      lease_owner = null,
      lease_token = null,
      lease_expires_at = null,
      updated_at = clock_timestamp()
  where id = v_operation.id
  returning * into v_operation;
  return v_operation;
end;
$$;

create or replace function public.resolve_wireguard_peer_revocation_manual_review(
  p_operation_id uuid,
  p_reason text
)
returns public.wireguard_device_peer_revocations
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_identity record;
  v_operation public.wireguard_device_peer_revocations;
begin
  if auth.role() is distinct from 'authenticated'
    or auth.uid() is null
    or (auth.jwt() -> 'app_metadata' ->> 'dataplus_revocation_operator') is distinct from 'true' then
    raise exception using errcode = '42501', message = 'Trusted revocation operator required.';
  end if;
  if p_operation_id is null or p_reason is null
    or char_length(btrim(p_reason)) not between 10 and 500 then
    raise exception using errcode = '22023', message = 'A resolution reason between 10 and 500 characters is required.';
  end if;

  select user_id, device_id into v_identity
  from public.wireguard_device_peer_revocations
  where id = p_operation_id;
  if not found then
    raise exception using errcode = 'P0002', message = 'Revocation operation not found.';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(v_identity.user_id::text, 0));
  perform 1
  from public.devices
  where id = v_identity.device_id and user_id = v_identity.user_id
  for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'Revocation device not found.';
  end if;

  select * into v_operation
  from public.wireguard_device_peer_revocations
  where id = p_operation_id
  for update;
  if v_operation.status <> 'manual_review' then
    raise exception using errcode = '55000', message = 'Only manual-review operations can be resolved.';
  end if;

  insert into public.wireguard_device_peer_revocation_manual_resolutions (
    operation_id, operator_user_id, reason
  )
  values (v_operation.id, auth.uid(), btrim(p_reason));

  update public.wireguard_device_peer_revocations
  set status = 'retryable',
      next_attempt_at = pg_catalog.clock_timestamp(),
      updated_at = pg_catalog.clock_timestamp()
  where id = v_operation.id
  returning * into v_operation;
  return v_operation;
end;
$$;

create or replace function public.finalize_wireguard_peer_revocation(
  p_operation_id uuid,
  p_lease_token uuid,
  p_fencing_epoch bigint,
  p_scope_revision integer
)
returns public.wireguard_device_peer_revocations
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_operation public.wireguard_device_peer_revocations;
  v_user_id uuid;
  v_device_id uuid;
  v_has_targets boolean;
begin
  if auth.role() is distinct from 'service_role' then
    raise exception using errcode = '42501', message = 'Trusted backend service required.';
  end if;
  if p_operation_id is null or p_lease_token is null or p_fencing_epoch is null
    or p_scope_revision is null then
    raise exception using errcode = '22023', message = 'Current operation, lease, fencing epoch, and scope revision are required.';
  end if;

  select user_id, device_id into v_user_id, v_device_id
  from public.wireguard_device_peer_revocations
  where id = p_operation_id;
  if not found then
    raise exception using errcode = 'P0002', message = 'Revocation operation not found.';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(v_user_id::text, 0));
  perform 1
  from public.devices
  where id = v_device_id and user_id = v_user_id
  for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'Revocation device not found.';
  end if;

  select * into v_operation
  from public.wireguard_device_peer_revocations
  where id = p_operation_id
  for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'Revocation operation not found.';
  end if;
  if v_operation.status = 'completed' then
    if v_operation.completed_lease_token is distinct from p_lease_token
      or v_operation.fencing_epoch is distinct from p_fencing_epoch
      or v_operation.scope_revision is distinct from p_scope_revision then
      raise exception using errcode = '55000',
        message = 'Completed revocation does not match the finalizing lease.';
    end if;
    return v_operation;
  end if;
  if v_operation.status <> 'processing'
    or v_operation.lease_token is distinct from p_lease_token
    or v_operation.fencing_epoch <> p_fencing_epoch
    or v_operation.scope_revision <> p_scope_revision
    or v_operation.lease_expires_at <= clock_timestamp() then
    raise exception using errcode = '55000', message = 'Revocation lease or scope revision is stale.';
  end if;

  if exists (
    select 1
    from public.vpn_sessions legacy_session
    where legacy_session.device_id = v_operation.device_id
      and legacy_session.user_id = v_operation.user_id
      and legacy_session.status in (
        'requested', 'authorized', 'connecting', 'connected', 'interrupted', 'stopping'
      )
  ) then
    raise exception using errcode = '55000',
      message = 'An open legacy VPN session must be stopped before revocation can be finalized.';
  end if;

  select exists (
    select 1
    from public.wireguard_device_peer_revocation_targets target
    where target.operation_id = v_operation.id
      and target.captured_scope_revision <= v_operation.scope_revision
  ) into v_has_targets;

  if v_has_targets and exists (
    select 1
    from public.wireguard_device_peer_revocation_targets target
    where target.operation_id = v_operation.id
      and target.captured_scope_revision <= v_operation.scope_revision
      and (
        public.is_wireguard_peer_revocation_target_ambiguous(v_operation.id, target.id)
        or not exists (
          select 1
          from public.wireguard_device_peer_revocation_attestations attestation
          where attestation.operation_id = v_operation.id
            and attestation.target_id = target.id
            and attestation.user_id = v_operation.user_id
            and attestation.device_id = v_operation.device_id
            and attestation.peer_id is not distinct from target.peer_id
            and attestation.public_key_snapshot = target.public_key_snapshot
            and attestation.verification_result = 'peer_absent'
            and attestation.fencing_epoch = v_operation.fencing_epoch
            and attestation.scope_revision = v_operation.scope_revision
            and attestation.lease_token = v_operation.lease_token
            and attestation.verified_at >= v_operation.last_attempt_at
            and attestation.verified_at <= v_operation.lease_expires_at
        )
      )
  ) then
    raise exception using errcode = '55000',
      message = 'Every immutable target requires an unambiguous absence attestation for the current lease, fencing epoch, and scope revision.';
  end if;

  if not v_has_targets and (
    v_operation.scope <> 'device'
    or v_operation.peer_id is not null
    or v_operation.public_key_snapshot is not null
    or exists (
      select 1
      from public.wireguard_device_peer_revocation_targets target
      where target.operation_id = v_operation.id
    )
    or not exists (
      select 1
      from public.wireguard_device_peer_revocation_requests request
      where request.operation_id = v_operation.id
        and request.requested_scope = 'device'
        and request.requested_peer_id is null
        and request.public_key_snapshot is null
        and request.requested_assigned_ip is null
    )
    or exists (
      select 1
      from public.wireguard_device_peer_revocation_requests request
      where request.operation_id = v_operation.id
        and (
          request.requested_peer_id is not null
          or request.public_key_snapshot is not null
          or request.requested_assigned_ip is not null
        )
    )
    or exists (
      select 1
      from public.wireguard_device_peers peer
      where peer.user_id = v_operation.user_id
        and peer.device_id = v_operation.device_id
    )
    or exists (
      select 1
      from public.wireguard_device_peer_ip_reservations reservation
      where reservation.device_id = v_operation.device_id
    )
    or exists (
      select 1
      from public.wireguard_device_peer_revocations other_operation
      where other_operation.user_id = v_operation.user_id
        and other_operation.device_id = v_operation.device_id
        and other_operation.id <> v_operation.id
        and other_operation.status <> 'completed'
    )
    or exists (
      select 1
      from public.vpn_lab_sessions session
      where session.user_id = v_operation.user_id
        and session.device_id = v_operation.device_id
        and session.status in (
          'requested', 'authorized', 'connecting', 'connected', 'interrupted', 'stopping'
        )
    )
  ) then
    raise exception using errcode = '55000',
      message = 'A peerless device requires a locked, unambiguous empty SQL inventory.';
  end if;

  if v_operation.scope = 'device' and (
    exists (
      select 1
      from public.wireguard_device_peers peer
      where peer.device_id = v_operation.device_id
        and peer.user_id = v_operation.user_id
        and not exists (
          select 1
          from public.wireguard_device_peer_revocation_targets target
          where target.operation_id = v_operation.id
            and target.captured_scope_revision <= v_operation.scope_revision
            and target.public_key_snapshot = peer.public_key
        )
    )
    or exists (
      select 1
      from public.wireguard_device_peer_ip_reservations reservation
      where reservation.device_id = v_operation.device_id
        and not exists (
          select 1
          from public.wireguard_device_peer_revocation_targets target
          where target.operation_id = v_operation.id
            and target.captured_scope_revision <= v_operation.scope_revision
            and target.public_key_snapshot = reservation.public_key
        )
    )
  ) then
    raise exception using errcode = '55000',
      message = 'The device target inventory does not cover every peer and IP reservation.';
  end if;

  if v_has_targets and (
    select count(distinct attestation.gateway_identity)
    from public.wireguard_device_peer_revocation_attestations attestation
    where attestation.operation_id = v_operation.id
      and attestation.user_id = v_operation.user_id
      and attestation.device_id = v_operation.device_id
      and attestation.verification_result = 'peer_absent'
      and attestation.fencing_epoch = v_operation.fencing_epoch
      and attestation.scope_revision = v_operation.scope_revision
      and attestation.lease_token = v_operation.lease_token
  ) <> 1 then
    raise exception using errcode = '55000',
      message = 'All target attestations must identify the same verified gateway.';
  end if;

  insert into public.wireguard_device_peer_revocation_finalization_authorizations (
    transaction_id, operation_id, scope_revision, fencing_epoch, lease_token
  )
  values (
    pg_catalog.txid_current(), v_operation.id, v_operation.scope_revision,
    v_operation.fencing_epoch, v_operation.lease_token
  );

  if v_operation.scope = 'device' then
    update public.wireguard_device_peers
    set status = 'revoked',
        revoked_at = coalesce(revoked_at, clock_timestamp())
    where device_id = v_operation.device_id
      and user_id = v_operation.user_id
      and status in ('active', 'revoking');

    update public.devices
    set status = 'revoked',
        revoked_at = coalesce(revoked_at, clock_timestamp())
    where id = v_operation.device_id
      and user_id = v_operation.user_id
      and status <> 'revoked';

    update public.vpn_lab_sessions
    set status = 'stopped',
        stopped_at = coalesce(stopped_at, clock_timestamp()),
        updated_at = clock_timestamp()
    where device_id = v_operation.device_id
      and user_id = v_operation.user_id
      and status in ('requested', 'authorized', 'connecting', 'connected', 'interrupted', 'stopping');
  else
    if v_operation.peer_id is not null then
      update public.wireguard_device_peers
      set status = 'revoked',
          revoked_at = coalesce(revoked_at, clock_timestamp())
      where id = v_operation.peer_id
        and user_id = v_operation.user_id
        and device_id = v_operation.device_id
        and status in ('active', 'revoking');

      update public.vpn_lab_sessions
      set status = 'stopped',
          stopped_at = coalesce(stopped_at, clock_timestamp()),
          updated_at = clock_timestamp()
      where peer_id = v_operation.peer_id
        and user_id = v_operation.user_id
        and device_id = v_operation.device_id
        and status in ('requested', 'authorized', 'connecting', 'connected', 'interrupted', 'stopping');
    end if;
  end if;

  delete from public.wireguard_device_peer_revocation_finalization_authorizations
  where transaction_id = pg_catalog.txid_current()
    and operation_id = v_operation.id;

  update public.wireguard_device_peer_revocations
  set status = 'completed',
      next_attempt_at = null,
      lease_owner = null,
      lease_token = null,
      lease_expires_at = null,
      completed_lease_token = v_operation.lease_token,
      completed_at = clock_timestamp(),
      updated_at = clock_timestamp()
  where id = v_operation.id
  returning * into v_operation;
  return v_operation;
end;
$$;

create or replace function public.request_dataplus_session(
  p_device_id uuid,
  p_idempotency_key uuid
)
returns public.vpn_sessions
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_device public.devices;
  v_session public.vpn_sessions;
begin
  if v_user_id is null then
    raise exception using errcode = '28000', message = 'Authentication required';
  end if;
  if p_idempotency_key is null then
    raise exception using errcode = '22023', message = 'Idempotency key is required';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(v_user_id::text, 0));

  select * into v_session
  from public.vpn_sessions
  where user_id = v_user_id and idempotency_key = p_idempotency_key;
  if found then
    if v_session.device_id is distinct from p_device_id then
      raise exception using errcode = '22000', message = 'Session idempotency key was reused for a different device';
    end if;
    if exists (
      select 1
      from public.wireguard_device_peer_revocations
      where device_id = p_device_id and status <> 'completed'
    ) then
      raise exception using errcode = '55000', message = 'New sessions are blocked during device revocation.';
    end if;
    return v_session;
  end if;

  select * into v_device
  from public.devices
  where id = p_device_id and user_id = v_user_id and status = 'active'
  for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'An active device owned by this account is required';
  end if;

  if exists (
    select 1
    from public.wireguard_device_peer_revocations
    where device_id = v_device.id and status <> 'completed'
  ) then
    raise exception using errcode = '55000', message = 'New sessions are blocked during device revocation.';
  end if;

  if exists (
    select 1 from public.vpn_sessions
    where user_id = v_user_id
      and status in ('requested', 'authorized', 'connecting', 'connected', 'interrupted', 'stopping')
  ) then
    raise exception using errcode = '55000', message = 'This account already has an open session';
  end if;

  insert into public.vpn_sessions (user_id, device_id, idempotency_key)
  values (v_user_id, v_device.id, p_idempotency_key)
  returning * into v_session;
  return v_session;
end;
$$;

create or replace function public.revoke_dataplus_device(p_device_id uuid)
returns public.devices
language plpgsql
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_device public.devices;
  v_completed_operation public.wireguard_device_peer_revocations;
begin
  if v_user_id is null then
    raise exception using errcode = '28000', message = 'Authentication required';
  end if;

  perform pg_advisory_xact_lock(hashtextextended(v_user_id::text, 0));
  select * into v_device
  from public.devices
  where id = p_device_id and user_id = v_user_id
  for update;
  if not found then
    raise exception using errcode = 'P0002', message = 'Device not found';
  end if;

  if exists (
    select 1
    from public.wireguard_device_peer_revocations operation
    where operation.device_id = v_device.id
      and operation.user_id = v_user_id
      and operation.status <> 'completed'
  ) then
    raise exception using errcode = '55000',
      message = 'A durable device revocation is incomplete; the legacy RPC cannot report success.';
  end if;

  if exists (
    select 1 from public.vpn_sessions
    where device_id = v_device.id
      and user_id = v_user_id
      and status in ('requested', 'authorized', 'connecting', 'connected', 'interrupted', 'stopping')
  ) then
    raise exception using errcode = '55000', message = 'Stop the device session before revoking this device';
  end if;

  if exists (
    select 1 from public.vpn_lab_sessions
    where device_id = v_device.id
      and user_id = v_user_id
      and status in ('requested', 'authorized', 'connecting', 'connected', 'interrupted', 'stopping')
  ) then
    raise exception using errcode = '55000',
      message = 'Stop all lab sessions through the durable revocation saga before revoking this device.';
  end if;

  if exists (
    select 1 from public.wireguard_device_peers
    where device_id = v_device.id
      and user_id = v_user_id
      and status in ('active', 'revoking')
  ) then
    raise exception using errcode = '55000',
      message = 'Active or unverified peers require a completed device-scope revocation saga.';
  end if;

  select * into v_completed_operation
  from public.wireguard_device_peer_revocations
  where device_id = v_device.id
    and user_id = v_user_id
    and scope = 'device'
    and status = 'completed'
  order by completed_at desc
  limit 1;
  if not found then
    raise exception using errcode = '55000',
      message = 'Legacy device revocation cannot succeed without a completed device-scope saga.';
  end if;

  if exists (
    select 1
    from public.wireguard_device_peer_revocation_targets target
    where target.operation_id = v_completed_operation.id
      and (
        target.public_key_snapshot is null
        or not exists (
          select 1
          from public.wireguard_device_peer_revocation_attestations attestation
          where attestation.operation_id = v_completed_operation.id
            and attestation.target_id = target.id
            and attestation.peer_id is not distinct from target.peer_id
            and attestation.public_key_snapshot = target.public_key_snapshot
            and attestation.verification_result = 'peer_absent'
            and attestation.fencing_epoch = v_completed_operation.fencing_epoch
            and attestation.scope_revision = v_completed_operation.scope_revision
        )
      )
  ) then
    raise exception using errcode = '55000',
      message = 'The completed device saga contains an unverified target.';
  end if;

  if not exists (
    select 1
    from public.wireguard_device_peer_revocation_targets target
    where target.operation_id = v_completed_operation.id
  ) and (
    v_completed_operation.completed_lease_token is null
    or not exists (
      select 1
      from public.wireguard_device_peer_revocation_requests request
      where request.operation_id = v_completed_operation.id
        and request.requested_scope = 'device'
        and request.requested_peer_id is null
        and request.public_key_snapshot is null
        and request.requested_assigned_ip is null
    )
    or exists (
      select 1
      from public.wireguard_device_peer_revocation_requests request
      where request.operation_id = v_completed_operation.id
        and (
          request.requested_peer_id is not null
          or request.public_key_snapshot is not null
          or request.requested_assigned_ip is not null
        )
    )
    or exists (
      select 1
      from public.wireguard_device_peers peer
      where peer.user_id = v_user_id
        and peer.device_id = v_device.id
    )
    or exists (
      select 1
      from public.wireguard_device_peer_ip_reservations reservation
      where reservation.device_id = v_device.id
    )
  ) then
    raise exception using errcode = '55000',
      message = 'A peerless device requires a completed saga with a locked empty SQL inventory.';
  end if;

  if exists (
    select 1
    from public.wireguard_device_peers peer
    where peer.device_id = v_device.id
      and peer.user_id = v_user_id
      and not exists (
        select 1
        from public.wireguard_device_peer_revocation_targets target
        where target.operation_id = v_completed_operation.id
          and target.public_key_snapshot = peer.public_key
      )
  ) or exists (
    select 1
    from public.wireguard_device_peer_ip_reservations reservation
    where reservation.device_id = v_device.id
      and not exists (
        select 1
        from public.wireguard_device_peer_revocation_targets target
        where target.operation_id = v_completed_operation.id
          and target.public_key_snapshot = reservation.public_key
      )
  ) then
    raise exception using errcode = '55000',
      message = 'The completed device saga does not cover the current peer and IP-reservation inventory.';
  end if;

  if v_device.status <> 'revoked' then
    raise exception using errcode = '55000',
      message = 'The device must be finalized by the durable revocation saga.';
  end if;
  return v_device;
end;
$$;

revoke all on function public.guard_wireguard_device_peer_revocation() from public, anon, authenticated, service_role;
revoke all on function public.guard_device_revocation_saga() from public, anon, authenticated, service_role;
revoke all on function public.guard_vpn_lab_session_revocation() from public, anon, authenticated, service_role;
revoke all on function public.guard_legacy_vpn_session_revocation() from public, anon, authenticated, service_role;
revoke all on function public.guard_wireguard_peer_ip_reservation_revocation()
  from public, anon, authenticated, service_role;
revoke all on function public.has_wireguard_peer_revocation_finalization_authorization(uuid)
  from public, anon, authenticated, service_role;
revoke all on function public.reject_wireguard_revocation_target_mutation()
  from public, anon, authenticated, service_role;
revoke all on function public.reject_wireguard_revocation_audit_mutation()
  from public, anon, authenticated, service_role;
revoke all on function public.is_wireguard_peer_revocation_target_ambiguous(uuid, uuid)
  from public, anon, authenticated, service_role;
revoke all on function public.begin_wireguard_peer_revocation(uuid, uuid, text, uuid, uuid, text)
  from public, anon, authenticated;
revoke all on function public.begin_device_peer_session(uuid, uuid, uuid, uuid)
  from public, anon, authenticated;
revoke all on function public.claim_wireguard_peer_revocations(uuid, integer, integer)
  from public, anon, authenticated;
revoke all on function public.get_wireguard_peer_revocation_targets(uuid, uuid, bigint, integer)
  from public, anon, authenticated, service_role;
revoke all on function public.get_wireguard_peer_revocation_targets_v2(uuid, uuid, bigint, integer)
  from public, anon, authenticated;
revoke all on function public.record_wireguard_peer_revocation_target_attestation(
  uuid, uuid, uuid, uuid, bigint, integer, text, text, text
) from public, anon, authenticated;
revoke all on function public.record_wireguard_peer_revocation_failure(uuid, uuid, bigint, integer, text, integer, boolean)
  from public, anon, authenticated;
revoke all on function public.resolve_wireguard_peer_revocation_manual_review(uuid, text)
  from public, anon, service_role;
revoke all on function public.finalize_wireguard_peer_revocation(uuid, uuid, bigint, integer)
  from public, anon, authenticated;
revoke all on function public.request_dataplus_session(uuid, uuid) from public, anon, authenticated;
revoke all on function public.revoke_dataplus_device(uuid) from public, anon, service_role;
revoke all on function public.reserve_wireguard_device_peer(uuid, text)
  from public, anon, authenticated;

grant execute on function public.begin_wireguard_peer_revocation(uuid, uuid, text, uuid, uuid, text)
  to service_role;
grant execute on function public.begin_device_peer_session(uuid, uuid, uuid, uuid)
  to service_role;
grant execute on function public.claim_wireguard_peer_revocations(uuid, integer, integer)
  to service_role;
grant execute on function public.get_wireguard_peer_revocation_targets_v2(uuid, uuid, bigint, integer)
  to service_role;
grant execute on function public.record_wireguard_peer_revocation_target_attestation(
  uuid, uuid, uuid, uuid, bigint, integer, text, text, text
) to service_role;
grant execute on function public.record_wireguard_peer_revocation_failure(uuid, uuid, bigint, integer, text, integer, boolean)
  to service_role;
grant execute on function public.finalize_wireguard_peer_revocation(uuid, uuid, bigint, integer)
  to service_role;
grant execute on function public.resolve_wireguard_peer_revocation_manual_review(uuid, text)
  to authenticated;
grant execute on function public.request_dataplus_session(uuid, uuid) to authenticated;
grant execute on function public.revoke_dataplus_device(uuid) to authenticated;
grant execute on function public.reserve_wireguard_device_peer(uuid, text)
  to service_role;

comment on function public.begin_wireguard_peer_revocation(uuid, uuid, text, uuid, uuid, text) is
  'Creates or widens an idempotent durable revocation intent and immutable target snapshots. Peer-scope key-only requests resolve to an existing owned peer when possible; genuinely orphaned keys retain no invented peer id and require their own target attestation.';
comment on function public.begin_device_peer_session(uuid, uuid, uuid, uuid) is
  'Atomically creates a device-peer session only when no nonterminal device revocation exists.';
comment on function public.claim_wireguard_peer_revocations(uuid, integer, integer) is
  'Claims due revocations with SKIP LOCKED, a time-limited lease token, and a monotonic fencing epoch.';
comment on function public.get_wireguard_peer_revocation_targets(uuid, uuid, bigint, integer) is
  'Internal compatibility implementation used by get_wireguard_peer_revocation_targets_v2. Direct execution is revoked from workers because this result omits immutable address snapshots.';
comment on function public.get_wireguard_peer_revocation_targets_v2(uuid, uuid, bigint, integer) is
  'Returns immutable key and address snapshots only for the current unexpired worker lease, fencing epoch, and scope revision; orphan targets have null peer_id. A single empty_inventory sentinel is returned only for a device-scope intent whose SQL peer, reservation, and request inventory is empty; it is not a target and must never receive an attestation.';
comment on function public.record_wireguard_peer_revocation_target_attestation(
  uuid, uuid, uuid, uuid, bigint, integer, text, text, text
) is
  'Records one immutable result per actual target and lease; empty_inventory sentinels are not attestable. The gateway must verify absence and the trusted backend must reconcile its full inventory with all returned snapshots; any unrepresented or ambiguous gateway peer must stop completion. SQL checks target identity, snapshot, lease, fencing, revision, and completeness, but cannot independently inspect WSL or cryptographically prove the backend statement.';
comment on function public.finalize_wireguard_peer_revocation(uuid, uuid, bigint, integer) is
  'Targetful operations finalize only when every complete, unambiguous immutable target has a peer_absent attestation matching the current lease, fencing epoch, and scope revision. A targetless device operation finalizes only after locked SQL checks prove no peer, reservation, keyed request, open session, or competing operation exists; no gateway attestation is fabricated. Repeating the same completed lease returns the completed operation.';
comment on function public.resolve_wireguard_peer_revocation_manual_review(uuid, text) is
  'Requires app_metadata.dataplus_revocation_operator=true assigned by a trusted Auth admin; returns manual review to retryable with an audit record and never finalizes.';
comment on function public.request_dataplus_session(uuid, uuid) is
  'Creates a requested control-plane record only when no device revocation is active.';
comment on function public.reserve_wireguard_device_peer(uuid, text) is
  'Serializes every reservation request, including idempotent returns, with revocation using the shared user advisory lock and device row lock. The backend reserves before gateway mutation and the gateway scripts serialize enrollment and removal; SQL alone cannot fence an external command already in flight.';
comment on function public.revoke_dataplus_device(uuid) is
  'Compatibility-only RPC. It never performs gateway revocation and succeeds only after a completed device-scope saga with no open sessions. Every captured target must have a matching peer_absent attestation; a targetless completion must have the finalizer''s locked empty-SQL-inventory proof. Current backend routes use DevicePeerManager for both peer and device revocation, reconcile the complete gateway inventory, attest actual targets only, and call this RPC only after saga completion.';
