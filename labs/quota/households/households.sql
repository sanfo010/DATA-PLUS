-- Private synthetic lab. Never install in Supabase or a persistent application database.
begin;
do $$
begin
  if current_database() <> 'dataplus_quota_lab' or inet_server_addr() is not null
     or current_setting('listen_addresses') <> '' or to_regnamespace('auth') is not null
     or to_regclass('meter.lease') is null then
    raise exception 'Disposable quota lab required';
  end if;
end $$;

create role home_api nologin;
create schema house authorization quota_owner;
set local role quota_owner;
revoke all on schema house from public;
alter default privileges revoke execute on functions from public;

create table house.home (
  id uuid primary key default gen_random_uuid(),
  gateway meter.fingerprint unique not null,
  camera uuid unique not null default gen_random_uuid()
);
-- Synthetic identities. The broker holds a separate random credential per actor.
create table house.actor (
  id uuid primary key default gen_random_uuid(),
  home_id uuid not null references house.home,
  capability meter.fingerprint unique not null,
  kind text not null check(kind in ('owner','agent','member')),
  unique(home_id,id)
);
create unique index one_authority on house.actor(home_id,kind) where kind in ('owner','agent');

create table house.invite (
  home_id uuid primary key references house.home,
  proof meter.fingerprint not null,
  expires timestamptz not null,
  attempts int not null default 0 check(attempts between 0 and 5),
  consumed boolean not null default false
);
create table house.device (
  id uuid primary key default gen_random_uuid(),
  home_id uuid not null references house.home,
  member_id uuid not null,
  peer meter.fingerprint not null,
  status text not null default 'pending' check(status in ('pending','approved','revoked')),
  scope text check(scope in ('camera','files','internet')),
  foreign key(home_id,member_id) references house.actor(home_id,id),
  unique(home_id,id),
  unique(home_id,peer),
  check(status <> 'approved' or scope is not null)
);
create table house.session (
  id uuid primary key references meter.lease,
  home_id uuid not null,
  device_id uuid not null,
  controller uuid,
  foreign key(home_id,device_id) references house.device(home_id,id)
);

-- Only the test fixture can seed identities. Methods derive the home from the actor.
create function house.caller(k text) returns house.actor
language plpgsql stable set search_path=pg_catalog,pg_temp as $$
declare a house.actor;
begin
  select * into a from house.actor where capability=current_setting('dp.actor',true);
  if not found or (k <> 'any' and a.kind <> k) then raise exception 'denied'; end if;
  return a;
end $$;

create function house.issue(code_hash text) returns text
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare a house.actor := house.caller('agent');
begin
  insert into house.invite(home_id,proof,expires)
    values(a.home_id,code_hash,clock_timestamp()+interval '2 minutes')
    on conflict(home_id) do update set proof=excluded.proof, expires=excluded.expires,
      attempts=0, consumed=false;
  return 'issued';
end $$;

create function house.request(target uuid, code_hash text, key_hash text) returns text
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare a house.actor := house.caller('member'); i house.invite; d uuid;
begin
  if target is distinct from a.home_id then return 'denied'; end if;
  select * into i from house.invite where home_id=a.home_id for update;
  if not found or i.consumed or i.attempts>=5 or clock_timestamp()>=i.expires then return 'denied'; end if;
  if code_hash is distinct from i.proof then
    update house.invite set attempts=attempts+1 where home_id=a.home_id;
    -- An exception here would roll back the failed attempt.
    return 'denied';
  end if;
  update house.invite set consumed=true where home_id=a.home_id;
  insert into house.device(home_id,member_id,peer) values(a.home_id,a.id,key_hash)
    on conflict(home_id,peer) do nothing returning id into d;
  return coalesce(d::text,'denied');
end $$;

create function house.approve(d uuid, permission text, credit_bytes numeric) returns text
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare a house.actor := house.caller('owner');
begin
  if credit_bytes is null or credit_bytes<=0 then raise exception 'invalid quota'; end if;
  update house.device set status='approved',scope=permission
    where id=d and home_id=a.home_id and status='pending';
  if not found then raise exception 'denied'; end if;
  -- One wallet per device. The member never chooses the initial credit.
  insert into meter.wallet(owner_id,credit) values(d,credit_bytes);
  return 'approved';
end $$;

create function house.revoke_device(d uuid) returns text
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare a house.actor := house.caller('owner');
begin
  update house.device set status='revoked' where id=d and home_id=a.home_id;
  if not found then raise exception 'denied'; end if;
  -- A command is not evidence of physical removal. Keep the reservation.
  return 'revoked';
end $$;

create function house.devices() returns text
language plpgsql stable security definer set search_path=pg_catalog,pg_temp as $$
declare a house.actor := house.caller('any');
begin
  return (select coalesce(json_agg(json_build_object(
    'id',d.id,'status',d.status,'scope',d.scope,'member',d.member_id,
    'spent',w.spent::text,'held',w.held::text,'available',w.available::text,
    'session',l.id,'state',l.state) order by d.id),'[]'::json)::text
    from house.device d left join meter.wallet w on w.owner_id=d.id
    left join meter.lease l on l.owner_id=d.id and l.state<>'closed'
    where d.home_id=a.home_id and (a.kind='owner' or d.member_id=a.id));
end $$;

-- The original quota ledger indexes its peer globally. Derive a ledger identity
-- per household without changing the actual WireGuard public key fingerprint.
create function house.scoped_peer(h uuid, p text) returns text
language sql immutable strict set search_path=pg_catalog,pg_temp as $$
  select encode(sha256(convert_to('home-v1/' || h::text || '/' || p,'UTF8')),'hex')
$$;

create function house.start_session(d uuid, session_key uuid) returns text
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare a house.actor := house.caller('member'); dev house.device; g text; amount numeric;
begin
  select * into dev from house.device where id=d and member_id=a.id and home_id=a.home_id for update;
  if not found or dev.status<>'approved' then raise exception 'denied'; end if;
  if exists(select 1 from house.session s where s.id=session_key and s.home_id=a.home_id and s.device_id=d)
    then return (select state from meter.lease where id=session_key); end if;
  select gateway into g from house.home where id=a.home_id;
  select available into amount from meter.wallet where owner_id=d for update;
  if amount<=0 then raise exception 'no quota'; end if;
  perform meter.reserve(d,session_key,g,house.scoped_peer(dev.home_id,dev.peer),gen_random_uuid(),amount,0,0);
  insert into house.session(id,home_id,device_id) values(session_key,a.home_id,d);
  return 'active';
end $$;

-- Serialize permission checks against approval and revocation. A revoked/closing
-- session may still submit the final cumulative sample and confirm removal.
create function house.agent_lease(s uuid) returns meter.lease
language plpgsql set search_path=pg_catalog,pg_temp as $$
declare a house.actor := house.caller('agent'); l meter.lease;
begin
  select m.* into l from meter.lease m
  join house.session x on x.id=m.id and x.device_id=m.owner_id
  join house.device d on d.id=x.device_id and d.home_id=x.home_id and house.scoped_peer(d.home_id,d.peer)=m.peer
  join house.home h on h.id=d.home_id and h.gateway=m.gateway
  where m.id=s and x.home_id=a.home_id for update of d;
  if not found then raise exception 'denied'; end if;
  -- Refresh the ledger after any wait for the device lock.
  select * into strict l from meter.lease where id=s for update;
  return l;
end $$;

create function house.permit(s uuid) returns text
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare l meter.lease := house.agent_lease(s); dev house.device;
begin
  select * into dev from house.device where id=l.owner_id;
  if dev.status<>'approved' or l.state<>'active' then return 'stop'; end if;
  return json_build_object('home',dev.home_id,'gateway',l.gateway,'peer',dev.peer,'generation',l.generation,
    'scope',dev.scope,'camera',(select camera from house.home where id=dev.home_id),
    'budget',l.budget::text,'seq',l.seq::text,'rx',l.rx::text,'tx',l.tx::text)::text;
end $$;

-- A new process cannot silently reset an already-running budget to zero.
create function house.claim(s uuid, process_id uuid) returns text
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare response text := house.permit(s);
begin
  if response='stop' or process_id is null then raise exception 'inactive'; end if;
  update house.session set controller=process_id
    where id=s and (controller is null or controller=process_id);
  if not found then raise exception 'reconciliation required'; end if;
  return response;
end $$;

-- A revoke can win after reservation but before the first controller claim.
-- Only a trusted agent that checked the live peer list calls this function.
create function house.cancel_unclaimed(s uuid, observed_gateway text, absent_peer text) returns text
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare l meter.lease := house.agent_lease(s);
begin
  if observed_gateway is distinct from l.gateway or not exists(
    select 1 from house.session x join house.device d on d.id=x.device_id and d.home_id=x.home_id
    where x.id=s and x.controller is null and d.status='revoked' and d.peer=absent_peer
  ) then raise exception 'denied'; end if;
  if l.state='closed' then return 'closed'; end if;
  if l.seq<>0 or l.charged<>0 then raise exception 'reconciliation required'; end if;
  perform meter.observe(s,l.gateway,l.peer,l.generation,gen_random_uuid(),1,0,0,true);
  return meter.confirm_absent(s,l.gateway,l.peer,l.generation,1);
end $$;

create function house.record(s uuid, process_id uuid, gen uuid, event_key uuid, n bigint, rx numeric, tx numeric, ending boolean)
returns text language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare l meter.lease := house.agent_lease(s); result text;
begin
  if not exists(select 1 from house.session where id=s and controller=process_id) then raise exception 'denied'; end if;
  if rx+tx > l.budget then raise exception 'over quota'; end if;
  result := meter.observe(s,l.gateway,l.peer,gen,event_key,n,rx,tx,ending);
  if result='active' and exists(select 1 from house.device where id=l.owner_id and status='revoked')
    then return 'stop_required'; end if;
  return result;
end $$;

create function house.absent(s uuid, process_id uuid, gen uuid, n bigint) returns text
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare l meter.lease := house.agent_lease(s);
begin
  if not exists(select 1 from house.session where id=s and controller=process_id) then raise exception 'denied'; end if;
  return meter.confirm_absent(s,l.gateway,l.peer,gen,n);
end $$;

revoke all on all functions in schema house from public;
grant usage on schema house to home_api;
grant execute on function house.issue, house.request, house.approve, house.revoke_device,
  house.devices, house.start_session, house.permit, house.claim, house.cancel_unclaimed, house.record, house.absent to home_api;
commit;
