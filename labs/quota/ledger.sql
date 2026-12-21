-- Experiment only. Deliberately outside supabase/migrations.
begin;
do $$
begin
  if current_database() <> 'dataplus_quota_lab' or inet_server_addr() is not null
     or current_setting('listen_addresses') <> '' or to_regnamespace('auth') is not null then
    raise exception 'Private quota lab required';
  end if;
end $$;

create role quota_control nologin;
create role quota_reader nologin;
create role quota_client nologin;
create role quota_owner nologin;
create schema meter authorization quota_owner;
set local role quota_owner;
revoke all on schema meter from public;
alter default privileges revoke execute on functions from public;

create domain meter.fingerprint as text check (value ~ '^[a-f0-9]{64}$');
create domain meter.octets as numeric check (
  value >= 0 and value <= 18446744073709551615 and scale(value) = 0
);

-- Only the fixture owner can seed synthetic credit. All amounts are bytes.
create table meter.wallet (
  owner_id uuid primary key,
  credit meter.octets not null,
  held meter.octets not null default 0,
  spent meter.octets not null default 0,
  available numeric generated always as (credit - held - spent) stored check (available >= 0)
);
create table meter.lease (
  id uuid primary key,
  owner_id uuid not null references meter.wallet,
  gateway meter.fingerprint not null,
  peer meter.fingerprint not null,
  generation uuid not null,
  budget meter.octets not null check (budget > 0),
  charged meter.octets not null default 0 check (charged <= budget),
  base_rx meter.octets not null,
  base_tx meter.octets not null,
  rx meter.octets not null,
  tx meter.octets not null,
  seq bigint not null default 0 check (seq >= 0),
  state text not null default 'active' check (state in ('active','stop_required','closed')),
  opened_at timestamptz not null default clock_timestamp(),
  closed_at timestamptz,
  check ((state = 'closed') = (closed_at is not null))
);
create unique index one_open_peer on meter.lease(peer) where state <> 'closed';
create index by_wallet on meter.lease(owner_id, opened_at desc);

create table meter.event (
  session_id uuid not null references meter.lease,
  event_id uuid not null,
  seq bigint not null,
  rx meter.octets not null,
  tx meter.octets not null,
  stopping boolean not null,
  delta numeric not null,
  charged meter.octets not null,
  excess numeric generated always as (delta - charged) stored check (excess >= 0),
  recorded_at timestamptz not null default clock_timestamp(),
  primary key(session_id, event_id),
  unique(session_id, seq)
);

create function meter.reserve(u uuid, s uuid, g text, p text, gen uuid, amount numeric, start_rx numeric, start_tx numeric)
returns text language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  existing meter.lease;
begin
  perform 1 from meter.wallet where owner_id = u for update;
  if not found then raise exception 'missing wallet'; end if;
  select * into existing from meter.lease where id = s;
  if found then
    if (existing.owner_id, existing.gateway, existing.peer, existing.generation,
        existing.budget, existing.base_rx, existing.base_tx)
       is distinct from (u, g, p, gen, amount, start_rx, start_tx)
    then raise exception 'session binding mismatch'; end if;
    return existing.state;
  end if;
  update meter.wallet set held = held + amount where owner_id = u and available >= amount;
  if not found then raise exception 'insufficient credit'; end if;
  insert into meter.lease(id,owner_id,gateway,peer,generation,budget,base_rx,base_tx,rx,tx)
    values(s,u,g,p,gen,amount,start_rx,start_tx,start_rx,start_tx);
  return 'active';
end $$;

create function meter.observe(s uuid, g text, p text, gen uuid, p_event uuid, n bigint,
                              new_rx numeric, new_tx numeric, stop_requested boolean)
returns text language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  l meter.lease;
  prior meter.event;
  increase numeric;
  debit numeric;
  decision text;
begin
  select * into l from meter.lease where id = s for update;
  if not found or (l.gateway,l.peer,l.generation) is distinct from (g,p,gen)
  then raise exception 'source binding mismatch'; end if;
  select * into prior from meter.event where session_id = s and event_id = p_event;
  if found then
    if (prior.seq,prior.rx,prior.tx,prior.stopping) is distinct from (n,new_rx,new_tx,stop_requested)
    then raise exception 'event conflict'; end if;
    return l.state;
  end if;
  if l.state = 'closed' then raise exception 'session closed'; end if;
  if n is distinct from l.seq + 1 then raise exception 'invalid sequence'; end if;
  if new_rx is null or new_tx is null or new_rx < l.rx or new_tx < l.tx
    or greatest(new_rx,new_tx) > 18446744073709551615 or scale(new_rx) <> 0 or scale(new_tx) <> 0
  then raise exception 'invalid counter'; end if;
  increase := new_rx - l.rx + new_tx - l.tx;
  debit := least(increase, l.budget - l.charged);
  decision := case when stop_requested or l.state = 'stop_required' or debit + l.charged = l.budget
                   then 'stop_required' else 'active' end;
  insert into meter.event(session_id,event_id,seq,rx,tx,stopping,delta,charged)
    values(s,p_event,n,new_rx,new_tx,stop_requested,increase,debit);
  update meter.wallet set held = held - debit, spent = spent + debit where owner_id = l.owner_id;
  update meter.lease set rx = new_rx, tx = new_tx, seq = n, charged = charged + debit, state = decision
    where id = s;
  return decision;
end $$;

-- Only the trusted lab reader calls this after re-reading the live gateway.
create function meter.confirm_absent(s uuid, g text, p text, gen uuid, n bigint)
returns text language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
declare
  l meter.lease;
begin
  select * into l from meter.lease where id = s for update;
  if not found or (l.gateway,l.peer,l.generation) is distinct from (g,p,gen)
  then raise exception 'source binding mismatch'; end if;
  if n is distinct from l.seq then raise exception 'invalid sequence'; end if;
  if l.state = 'closed' then return 'closed'; end if;
  if l.state <> 'stop_required' then raise exception 'stop required'; end if;
  update meter.wallet set held = held - (l.budget - l.charged) where owner_id = l.owner_id;
  update meter.lease set state = 'closed', closed_at = clock_timestamp() where id = s;
  return 'closed';
end $$;

-- Recover the last committed decision without trusting an old notification.
create function meter.pending(s uuid, g text, p text, gen uuid)
returns table(status text, last_seq bigint)
language sql stable security definer set search_path = pg_catalog, pg_temp as $$
  select state, seq from meter.lease
    where (id,gateway,peer,generation) = (s,g,p,gen)
$$;

revoke all on all functions in schema meter from public;
grant usage on schema meter to quota_control, quota_reader;
grant execute on function meter.reserve to quota_control;
grant execute on function meter.observe, meter.confirm_absent, meter.pending to quota_reader;
commit;
