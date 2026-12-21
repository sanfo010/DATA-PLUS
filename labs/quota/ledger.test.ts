import { test, before } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { sql } from './postgres.js'

const alice = '00000000-0000-4000-8000-000000000001'
const bob = '00000000-0000-4000-8000-000000000002'
const gateway = '1'.repeat(64)
const peer = '2'.repeat(64)
const epoch = randomUUID()
const session = '00000000-0000-4000-8000-000000000003'
const first = '00000000-0000-4000-8000-000000000004'
const open = (id: string, user = alice, amount = 600, key = peer) =>
  sql(`set role quota_control; select meter.reserve(:'u', :'s', :'gw', :'p', :'e', :'n', 100, 50);`, {
    s: id,
    u: user,
    gw: gateway,
    p: key,
    e: epoch,
    n: String(amount),
  })
const sample = (
  id: string,
  event: string,
  seq: number,
  rx: string,
  tx: string,
  end = false,
  gen = epoch,
  key = peer,
  gw = gateway,
) =>
  sql(
    `set role quota_reader; select meter.observe(:'s', :'gw', :'p', :'e', :'event', :'seq', :'rx', :'tx', :'end');`,
    { s: id, gw, p: key, e: gen, event, seq: String(seq), rx, tx, end: String(end) },
  )
const close = (id: string, key = peer, seq = 2) =>
  sql(`set role quota_reader; select meter.confirm_absent(:'s', :'gw', :'p', :'e', :'seq');`, {
    s: id,
    gw: gateway,
    p: key,
    e: epoch,
    seq: String(seq),
  })
const balance = (u = alice) =>
  sql("select available, held, spent from meter.wallet where owner_id=:'u';", { u })
before(async () => {
  await sql(readFileSync('labs/quota/ledger.sql', 'utf8'))
  await sql("insert into meter.wallet(owner_id, credit) values (:'a',1000),(:'b',950);", { a: alice, b: bob })
})

test('duplicate opens reserve once, reject altered bindings and concurrent use of one peer', async () => {
  assert.deepEqual(await Promise.all([open(session), open(session)]), ['active', 'active'])
  await assert.rejects(open(session, bob), /binding/)
  await assert.rejects(open(session, alice, 599), /binding/)
  await assert.rejects(open(randomUUID(), bob), /unique/)
  assert.equal(await balance(), '400|600|0')
  assert.equal(await balance(bob), '950|0|0')
})

test('lost response and simultaneous delivery charge only the increase since the baseline', async () => {
  const send = () => sample(session, first, 1, '160', '90')
  assert.deepEqual(await Promise.all([send(), send()]), ['active', 'active'])
  await assert.rejects(sample(session, first, 1, '161', '90'), /conflict/)
  await assert.rejects(sample(session, first, 1, '160', '90', true), /conflict/)
  await assert.rejects(sample(session, randomUUID(), 1, '160', '90'), /sequence/)
  assert.equal(await balance(), '400|500|100')
  assert.equal(await sql('select count(*) from meter.event'), '1')
})

test('deny counter reset, skipped sequence, foreign peer, gateway or generation, and early release', async () => {
  const event = randomUUID()
  for (const request of [
    () => sample(session, event, 2, '159', '999'),
    () => sample(session, event, 2, '200', '89'),
    () => sample(session, event, 3, '200', '90'),
    () => sample(session, event, 2, '200', '90', false, randomUUID()),
    () => sample(session, event, 2, '200', '90', false, epoch, '3'.repeat(64)),
    () => sample(session, event, 2, '200', '90', false, epoch, peer, '3'.repeat(64)),
    () => sample(session, event, 2, '18446744073709551616', '90'),
    () => sample(session, event, 2, '201.3', '90'),
    () => close(session, peer, 1),
  ])
    await assert.rejects(request(), /counter|sequence|binding|stop/)
  assert.equal(await balance(), '400|500|100')
})

test('control and gateway roles cannot forge credit, edit history or swap privileges', async () => {
  for (const role of ['quota_control', 'quota_reader', 'quota_client']) {
    for (const query of [
      'update meter.wallet set credit=5000',
      'delete from meter.event',
      'select * from meter.lease',
    ]) {
      await assert.rejects(sql('set role ' + role + '; ' + query), /permission denied/)
    }
  }
  for (const role of ['quota_client', 'quota_control']) {
    await assert.rejects(
      sql(`set role ${role}; select meter.confirm_absent(null,null,null,null,1)`),
      /permission denied/,
    )
  }
  await assert.rejects(
    sql('set role quota_reader; select meter.reserve(null,null,null,null,null,1,0,0)'),
    /permission denied/,
  )
})

test('interruption after stop request holds the remainder until confirmed absence, once only', async () => {
  const event = randomUUID()
  assert.equal(await sample(session, event, 2, '161', '92', true), 'stop_required')
  assert.equal(await balance(), '400|497|103')
  await assert.rejects(close(session, '3'.repeat(64)), /binding/)
  await assert.rejects(close(session, peer, 1), /sequence/)
  assert.deepEqual(await Promise.all([close(session), close(session)]), ['closed', 'closed'])
  assert.equal(await sample(session, first, 1, '160', '90'), 'closed')
  assert.equal(await open(session), 'closed')
  await assert.rejects(sample(session, randomUUID(), 3, '170', '98'), /closed/)
  assert.equal(await balance(), '897|0|103')
})

test('parallel reservations cannot spend the same available bytes', async () => {
  const ids = [randomUUID(), randomUUID()]
  const keys = ['3'.repeat(64), '4'.repeat(64)]
  const results = await Promise.allSettled(ids.map((id, i) => open(id, bob, 700, keys[i])))
  const won = results.findIndex((r) => r.status === 'fulfilled')
  assert.notEqual(won, -1)
  const lost = results[1 - won]
  assert.equal(lost.status, 'rejected')
  assert.match(String(lost.reason), /insufficient/)
  assert.equal(await balance(bob), '250|700|0')
  const send = () => sample(ids[won], randomUUID(), 1, '9007199254740997', '51', false, epoch, keys[won])
  assert.equal(await send(), 'stop_required')
  assert.equal(await balance(bob), '250|0|700')
  assert.equal(
    await sql("select delta, charged, excess from meter.event where session_id=:'s'", { s: ids[won] }),
    '9007199254740898|700|9007199254740198',
  )
  assert.equal(await close(ids[won], keys[won], 1), 'closed')
})

test('zero delta, exact exhaustion and committed stop survive a process restart', async () => {
  const id = '00000000-0000-4000-8000-000000000005'
  await open(id, alice, 200)
  assert.equal(await sample(id, randomUUID(), 1, '100', '50'), 'active')
  assert.equal(await sample(id, randomUUID(), 2, '200', '150'), 'stop_required')
  assert.equal(await balance(), '697|0|303')
})
