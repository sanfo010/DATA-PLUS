import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { sql } from './postgres.js'
import { readCounters, stopIfNeeded } from './traffic.js'

const key = Buffer.alloc(32, 8).toString('base64')
const other = Buffer.alloc(32, 7).toString('base64')
const gateway = Buffer.alloc(32, 9).toString('base64')
const snapshot = { gateway, key }
const wg =
  (rows: string, server = gateway) =>
  (field: string) =>
    field === 'transfer' ? rows : server

test('read only the expected peer with exact unsigned 64-bit counters', () => {
  const get = wg(other + '\t3\t5\n' + key + '\t18446744073709551615\t0')
  assert.deepEqual(readCounters(get, snapshot), { rx: '18446744073709551615', tx: '0' })
  for (const rows of [
    other + '\t1\t2',
    key + '\t1\t2\n' + key + '\t1\t2',
    key + '\t-1\t0',
    key + '\t18446744073709551616\t1',
    key + '\t1\t',
    key + '\t1.5\t2',
    key + '\t01\t2',
    '',
  ]) {
    assert.throws(() => readCounters(wg(rows), snapshot))
  }
  assert.throws(() => readCounters(wg(key + '\t1\t2', other), snapshot))
})

test('stop cannot release reserved credit on stale evidence, unavailable gateway or failed removal', async () => {
  const fp = (k: string) => createHash('sha256').update(k).digest('hex')
  const s = randomUUID(),
    u = randomUUID(),
    e = randomUUID()
  const params = { s, u, e, p: fp(key), gw: fp(gateway) }
  await sql("insert into meter.wallet(owner_id,credit) values (:'u',80)", params)
  await sql("set role quota_control; select meter.reserve(:'u',:'s',:'gw',:'p',:'e',65,0,0)", params)
  const binding = { ...snapshot, session: s, generation: e }
  await sql(
    "set role quota_reader; select meter.observe(:'s',:'gw',:'p',:'e',gen_random_uuid(),1,10,5,true)",
    params,
  )
  const state = () => sql("select available,held,spent from meter.wallet where owner_id=:'u'", params)
  let attempts = 0
  const remove = () => {
    attempts++
  }
  const live = (field: string) => (field === 'peers' ? key : gateway)
  for (const show of [
    live,
    () => {
      throw Error('offline')
    },
    () => other,
    (field: string) => (field === 'peers' ? 'garbage' : gateway),
  ]) {
    await assert.rejects(stopIfNeeded(binding, show, remove))
    assert.equal(await state(), '15|50|15')
  }
  assert.equal(attempts, 1)
  const absent = (field: string) => (field === 'peers' ? other : gateway)
  assert.equal(await stopIfNeeded(binding, absent, remove), 'closed')
  assert.equal(await stopIfNeeded(binding, absent, remove), 'closed')
  assert.equal(await state(), '65|0|15')
  assert.equal(attempts, 1)
})
