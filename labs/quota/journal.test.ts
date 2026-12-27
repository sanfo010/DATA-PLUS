import { test } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { sql } from './postgres.js'
import { measure, reserve, resumeMeasurement, stopIfNeeded } from './traffic.js'

const owner = randomUUID()
const b = {
  key: Buffer.alloc(32, 12).toString('base64'),
  gateway: Buffer.alloc(32, 13).toString('base64'),
  session: randomUUID(),
  generation: randomUUID(),
}
const show = (field: string) => field === 'transfer' ? b.key + '\t0\t0' : b.gateway
const summary = () => sql(
  "select available,held,spent,(select count(*) from meter.event where session_id=:'s') from meter.wallet where owner_id=:'o'",
  { s: b.session, o: owner },
)

// Only this disposable child is interrupted. No system or external service is stopped.
function interrupt(afterCommit: boolean) {
  const program = `
    import { measure } from './labs/quota/traffic.ts'
    const b = ${JSON.stringify(b)}
    const show = field => field === 'transfer' ? b.key + '\\t65\\t35' : b.gateway
    const send = measure(b, 1n, show)
    if (${afterCommit}) {
      if (await send() !== 'active') throw Error('unexpected state')
    }
    process.exit(71)
  `
  assert.throws(
    () => execFileSync(process.execPath, ['--import','tsx','--input-type=module','-e',program], { timeout: 15000 }),
    (e: NodeJS.ErrnoException & { status?: number }) => e.status === 71,
  )
}

test('durable reading survives producer exit before sending and after commit', async () => {
  await sql("insert into meter.wallet(owner_id,credit) values (:'o',1000)", { o: owner })
  assert.equal(await reserve(b, owner, 600n, show), 'active')
  interrupt(false)
  assert.equal(await summary(), '400|600|0|0')
  interrupt(true)
  assert.equal(await summary(), '400|500|100|1')
  assert.equal(await resumeMeasurement(b, 1n)(), 'active')
  assert.equal(await summary(), '400|500|100|1')
  assert.throws(() => measure(b, 1n, show), /conflict/)
  assert.throws(() => resumeMeasurement({ ...b, generation: randomUUID() }, 1n))
  assert.throws(() => resumeMeasurement({ ...b, key: Buffer.alloc(32, 8).toString('base64') }, 1n))
  assert.throws(() => resumeMeasurement(b, 2n))
  const end = (field: string) => field === 'transfer' ? b.key + '\t75\t45' : b.gateway
  assert.equal(await measure(b, 2n, end, true)(), 'stop_required')
  assert.equal(await resumeMeasurement(b, 1n)(), 'stop_required')
  assert.equal(await summary(), '400|480|120|2')
  const absent = (field: string) => field === 'peers' ? '' : b.gateway
  assert.equal(await stopIfNeeded(b, absent, () => assert.fail()), 'closed')
  assert.equal(await resumeMeasurement(b, 2n)(), 'closed')
  assert.equal(await summary(), '880|0|120|2')
})

test('a damaged record cannot be sent, replaced or silently reconstructed', () => {
  const fixture = { ...b, session: randomUUID() }
  measure(fixture, 1n, show)
  const file = join(process.env.QUOTA_SOCKET!, fixture.session + '.1.json')
  const data = readFileSync(file, 'utf8')
  assert.equal(statSync(file).mode & 0o077, 0)
  for (const raw of [b.key, b.gateway]) assert.ok(!data.includes(raw))
  const damaged = data.replace('"rx":"0"', '"rx":"1"')
  assert.notEqual(damaged, data)
  writeFileSync(file, damaged)
  assert.throws(() => resumeMeasurement(fixture, 1n))
  assert.throws(() => measure(fixture, 1n, show))
  assert.equal(readFileSync(file, 'utf8'), damaged)
})
