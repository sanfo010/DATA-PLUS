import assert from 'node:assert/strict'
import test from 'node:test'
import { randomUUID } from 'node:crypto'
import { acceptedBytes } from './accepted.js'
import { sql } from './postgres.js'
import { measure, reserve, resumeMeasurement, stopIfNeeded } from './traffic.js'

const pub = (v: number) => Buffer.alloc(32, v).toString('base64')
const a = { key: pub(22), gateway: pub(23), session: randomUUID(), generation: randomUUID(), slot: 'a' as const }
const rowA = a.key + '\t10.78.0.10/32'
const rowB = pub(24) + '\t10.78.0.11/32'
function fixture(value: number, denied = 0) {
  return {
    publicKey: () => a.gateway,
    allowedIps: () => rowB + '\n' + rowA,
    counters: () => JSON.stringify({
      nftables: ['a_rx','a_tx','a_blocked','b_rx','b_tx','b_blocked'].map(name => ({
        counter: {
          family: 'inet', table: 'dpquota', name,
          bytes: name === 'a_blocked' ? denied * 84 : name.startsWith('a_') ? value : 0,
          packets: name === 'a_blocked' ? denied : name.startsWith('a_') ? value / 84 : 0,
        },
      })),
    }),
  }
}
test('IP readings require stable peer, gateway and exact address before and after the snapshot', () => {
  const source = fixture(168, 20)
  assert.deepEqual(acceptedBytes(source, a, 'a'), {rx: '168', tx: '168'})
  for (const invalid of [rowB, rowA + '\n' + rowA, rowA.replace('/32', '/24'),
    rowA + '\n' + rowB.replace('.11/', '.10/'), rowA.replace('.10/', '.11/')]) {
    assert.throws(() => acceptedBytes({...source, allowedIps: () => invalid}, a, 'a'))
  }
  let calls = 0
  assert.throws(() => acceptedBytes({...source, allowedIps: () => calls++ ? rowB : rowA}, a, 'a'))
  calls = 0
  assert.throws(() => acceptedBytes({...source, publicKey: () => ++calls === 4 ? pub(26) : a.gateway}, a, 'a'))
})

test('rejected packets never consume credit and a replay cannot change the unit or address', async () => {
  const owner = randomUUID()
  const balance = () => sql("select available,held,spent from meter.wallet where owner_id=:'owner'", {owner})
  await sql("insert into meter.wallet(owner_id,credit) values (:'owner',1000)", { owner })
  await assert.rejects(reserve(a, owner, 350n, fixture(84)), /fresh/)
  await assert.rejects(reserve(a, owner, 351n, fixture(0)), /fresh/)
  assert.equal(await reserve(a, owner, 350n, fixture(0)), 'active')
  assert.throws(() => measure(a, 1n, () => ''), /source mismatch/)
  assert.equal(await measure(a, 1n, fixture(168))(), 'active')
  assert.throws(() => resumeMeasurement({...a, slot: undefined}, 1n))
  assert.throws(() => resumeMeasurement({...a, slot: 'b'}, 1n))
  assert.equal(await measure(a, 2n, fixture(168, 20))(), 'active')
  assert.equal(await balance(), '650|14|336')
  assert.equal(await measure(a, 3n, fixture(168, 22), true)(), 'stop_required')
  assert.equal(await resumeMeasurement(a, 3n)(), 'stop_required')
  assert.equal(await balance(), '650|14|336')
  assert.equal(await stopIfNeeded(a, f => f === 'peers' ? '' : a.gateway, () => assert.fail()), 'closed')
  assert.equal(await balance(), '664|0|336')
})
