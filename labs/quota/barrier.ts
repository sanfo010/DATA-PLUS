import { randomUUID } from 'node:crypto'
import { setTimeout as delay } from 'node:timers/promises'
import { sql } from './postgres.js'

const rows = {
  wallet: ['meter.wallet', 'owner_id'],
  lease: ['meter.lease', 'id'],
  invitation: ['house.invite', 'home_id'],
  device: ['house.device', 'id'],
} as const

// Hold the row until TWO other backends actually wait on locks in this private DB.
// A serialized substitute cannot pass. Each run uses the only fixture in this test file.
export async function overlap<T>(row: keyof typeof rows, id: string, left: () => Promise<T>, right: () => Promise<T>) {
  const label = 'quota-' + randomUUID()
  const [table,key] = rows[row]
  const guard = sql(
    `begin;
    select 1 from ${table} where ${key}=:'id' for update;
    set local application_name=:'label';
    do $wait$
    declare until_time timestamptz := clock_timestamp() + interval '4 seconds';
    begin
      loop
        perform pg_stat_clear_snapshot();
        exit when (
          with recursive blocked(pid) as (
            select pg_backend_pid()
            union
            select a.pid from pg_stat_activity a join blocked b on b.pid = any(pg_blocking_pids(a.pid))
              where a.datname=current_database() and a.wait_event_type = 'Lock'
          ) select count(*) from blocked
        ) >= 3;
        if clock_timestamp() >= until_time then
          raise exception 'Two overlapping clients required';
        end if;
        perform pg_sleep(0.02);
      end loop;
    end $wait$;
    commit;`,
    { id, label },
  ).then(() => null, (err: Error) => err)
  for (let i = 0; i < 45; i++) {
    if ((await sql("select count(*) from pg_stat_activity where application_name=:'label' and state='active'", { label })) === '1') {
      const result = await Promise.allSettled([left(), right()])
      const err = await guard
      if (err) throw err
      return result
    }
    await delay(30)
  }
  throw (await guard) ?? Error('Missing guard')
}
