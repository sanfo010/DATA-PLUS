import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { overlap } from './barrier.js'
import test from 'node:test'
import { sql } from './postgres.js'
import { measure, reserve, resumeMeasurement, stopIfNeeded } from './traffic.js'

test('real overlapping reservations, duplicate delivery and parallel closure conserve credit', async () => {
  const owner = randomUUID()
  const devices = [14, 15].map(i => ({
    key: Buffer.alloc(32, i).toString('base64'), gateway: Buffer.alloc(32, 16).toString('base64'),
    generation: randomUUID(), session: randomUUID(),
  }))
  const show = (field: string) => field === 'transfer'
    ? devices.map(d => d.key + '\t0\t0').join('\n')
    : field === 'peers' ? '' : devices[0].gateway
  const balance = () => sql("select available,held,spent from meter.wallet where owner_id=:'owner'", { owner })
  await sql("insert into meter.wallet(owner_id,credit) values (:'owner',1000)", { owner })
  const open = (i: number) => reserve(devices[i], owner, 700n, show)
  const results = await overlap('wallet', owner, () => open(0), () => open(1))
  const index = results.findIndex(r => r.status === 'fulfilled' && r.value === 'active')
  assert.notEqual(index, -1)
  const other = results[1 - index]
  assert.equal(other.status, 'rejected')
  assert.match(String(other.reason), /insufficient credit/)
  assert.equal(await balance(), '300|700|0')
  const b = devices[index]
  const first = measure(b, 1n, f => f === 'transfer' ? b.key + '\t65\t35' : show(f), true)
  const both = (value: string) => Array(2).fill({ status: 'fulfilled', value })
  assert.deepEqual(await overlap('lease', b.session, first, resumeMeasurement(b, 1n)), both('stop_required'))
  assert.equal(await balance(), '300|600|100')
  assert.equal(await sql("select count(*) from meter.event where session_id=:'s'", {s: b.session}), '1')
  const close = () => stopIfNeeded(b, show, () => assert.fail('already absent'))
  assert.deepEqual(await overlap('lease', b.session, close, close), both('closed'))
  assert.equal(await balance(), '900|0|100')
  console.log('PASS two blocked SQL clients observed at each of three barriers. One debit, one release.')
})
