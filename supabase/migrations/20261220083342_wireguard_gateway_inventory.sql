-- Existing rows predate server fingerprints. Never infer one from an empty interface.
alter table public.wireguard_device_peers
  add column gateway_identity text
    check (gateway_identity ~ '^wgdpdev0:[0-9a-f]{64}$');

create function public.protect_wireguard_gateway_identity()
returns trigger
language plpgsql
set search_path = pg_catalog, pg_temp
as $$
begin
  if new.gateway_identity is distinct from old.gateway_identity then
    raise exception using errcode = '22000', message = 'WireGuard gateway identity is immutable.';
  end if;
  return new;
end;
$$;

revoke all on function public.protect_wireguard_gateway_identity() from public, anon, authenticated, service_role;
create trigger protect_wireguard_gateway_identity
  before update of gateway_identity on public.wireguard_device_peers
  for each row execute function public.protect_wireguard_gateway_identity();

-- An authorization snapshot for the one dedicated device interface in the lab.
-- Return one JSON value so PostgREST's row limit cannot truncate the inventory.
create function public.get_wireguard_gateway_inventory(p_device_id uuid default null)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, public, auth, pg_temp
as $$
begin
  if auth.role() is distinct from 'service_role' then
    raise exception using errcode = '42501', message = 'Trusted backend service required.';
  end if;

  return (
    select coalesce(jsonb_agg(to_jsonb(entry)), '[]'::jsonb)
    from (
      select d.id as device_id, d.user_id, p.id as peer_id, p.public_key, p.gateway_identity,
             host(p.assigned_ip) as assigned_ip, p.status as peer_status,
             d.status = 'active' and not exists (
               select from public.wireguard_device_peer_revocations r
               where r.device_id = d.id and (r.status <> 'completed' or r.scope = 'device')
             ) as device_allowed,
             p.id is not null and p.status = 'active' and masklen(p.assigned_ip) = 32
               and not exists (
                 select from public.wireguard_device_peer_ip_reservations ip
                 where (ip.device_id = d.id or ip.public_key = p.public_key
                        or host(ip.assigned_ip) = host(p.assigned_ip))
                   and (ip.device_id <> d.id or ip.public_key <> p.public_key
                        or host(ip.assigned_ip) <> host(p.assigned_ip))
               )
               and not exists (
                 select from public.wireguard_device_peers other
                 where other.id <> p.id and host(other.assigned_ip) = host(p.assigned_ip)
               )
               and not exists (
                 select from public.wireguard_device_peer_revocation_targets t
                 where t.public_key_snapshot = p.public_key
               ) as peer_allowed
      from public.devices d
      left join public.wireguard_device_peers p on p.device_id = d.id and p.user_id = d.user_id
      where case when p_device_id is null then p.id is not null else d.id = p_device_id end
    ) entry
  );
end;
$$;

revoke all on function public.get_wireguard_gateway_inventory(uuid) from public, anon, authenticated;
grant execute on function public.get_wireguard_gateway_inventory(uuid) to service_role;
