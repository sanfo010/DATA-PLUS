create table if not exists public.wireguard_device_peer_ip_allocator (
  singleton boolean primary key default true check (singleton),
  next_host integer not null check (next_host between 10 and 255)
);

insert into public.wireguard_device_peer_ip_allocator (singleton, next_host)
values (true, 10)
on conflict (singleton) do nothing;

create table if not exists public.wireguard_device_peer_ip_reservations (
  device_id uuid primary key
    references public.devices (id) on delete restrict,
  public_key text not null unique
    check (public_key ~ '^[A-Za-z0-9+/]{43}=$'),
  assigned_ip inet not null unique
    check (
      assigned_ip >= inet '10.78.0.10'
      and assigned_ip <= inet '10.78.0.254'
    ),
  created_at timestamptz not null default now()
);

alter table public.wireguard_device_peer_ip_allocator enable row level security;
alter table public.wireguard_device_peer_ip_reservations enable row level security;

revoke all on public.wireguard_device_peer_ip_allocator,
  public.wireguard_device_peer_ip_reservations
  from public, anon, authenticated;
grant all on public.wireguard_device_peer_ip_allocator,
  public.wireguard_device_peer_ip_reservations
  to service_role;

create or replace function public.reserve_wireguard_device_peer(
  p_device_id uuid,
  p_public_key text
)
returns text
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  reserved_device_id uuid;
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

  if not exists (
    select 1
    from public.devices
    where id = p_device_id
  ) then
    raise exception using
      errcode = 'P0002',
      message = 'Device not found.';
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

  select device_id, public_key, assigned_ip
  into reserved_device_id, reserved_public_key, reserved_ip
  from public.wireguard_device_peer_ip_reservations
  where device_id = p_device_id;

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
    from public.wireguard_device_peers
    where public_key = p_public_key
  ) or exists (
    select 1
    from public.wireguard_device_peer_ip_reservations
    where public_key = p_public_key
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
      from public.wireguard_device_peers
      where assigned_ip = candidate_ip
    ) and not exists (
      select 1
      from public.wireguard_device_peer_ip_reservations
      where assigned_ip = candidate_ip
    ) then
      insert into public.wireguard_device_peer_ip_reservations (
        device_id,
        public_key,
        assigned_ip
      )
      values (
        p_device_id,
        p_public_key,
        candidate_ip
      );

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

revoke all on function public.reserve_wireguard_device_peer(uuid, text)
  from public, anon, authenticated;
grant execute on function public.reserve_wireguard_device_peer(uuid, text)
  to service_role;

comment on table public.wireguard_device_peer_ip_reservations is
  'Service-role-only durable device peer key and IP reservations; allocations are serialized and never reused.';
comment on function public.reserve_wireguard_device_peer(uuid, text) is
  'Atomically reserves a stable public key and private lab IP for a device.';
