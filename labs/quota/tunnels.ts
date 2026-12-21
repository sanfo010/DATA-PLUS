import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createInterface } from 'node:readline'
import { sql } from './postgres.js'
import { measure, reserve, stopIfNeeded } from './traffic.js'

const root = process.argv[2]
const match = /^\/tmp\/dataplus-(wg|go)\.([a-zA-Z0-9]{8})$/.exec(root)
if (!match) throw new Error('Requires an isolated network lab')
const native = match[1] === 'wg'
const tag = match[2]
const key = (name: string) => readFileSync(root + '/' + name + '.pub', 'utf8').trim()
const gateway = key('devices/server')
const generation = randomUUID()
const device = (name: 'a' | 'b', ip: string) => ({
  name,
  ip,
  gateway,
  key: key(name),
  generation,
  session: randomUUID(),
  owner: randomUUID(),
})
const a = device('a', '10.78.0.10'),
  b = device('b', '10.78.0.11')
type Device = typeof a
const ns = (name: string) => ['-n', 'ip', 'netns', 'exec', 'dp9-' + tag + '-' + name]
function invoke(name: string, ...args: string[]) {
  if (!native && args[0] !== 'wg') throw new Error('Only the isolated wg client is allowed')
  const result = native
    ? spawnSync('sudo', [...ns(name), ...args], { encoding: 'utf8', timeout: 10000 })
    : spawnSync(root + '/bin/wg', args.slice(1), { encoding: 'utf8', timeout: 10000 })
  if (result.status !== 0 || result.stderr) throw new Error('Laboratory command failed: ' + args[0])
  return result.stdout.replace(/\n$/, '')
}
const show = (field: string) => invoke('g', 'wg', 'show', 'wgdpdev0', field)
const remove = (peer: string) => {
  invoke('g', 'wg', 'set', 'wgdpdev0', 'peer', peer, 'remove')
}
const dual = native ? null : spawn(root + '/bin/dual', [], { cwd: root, stdio: ['pipe', 'pipe', 'inherit'] })
const lines = dual && createInterface({ input: dual.stdout })[Symbol.asyncIterator]()
async function ping(d: Device, expected: 'blocked' | 'received') {
  if (dual && lines) {
    dual.stdin.write(d.name + ' ' + d.ip + '\n')
    assert.equal((await lines.next()).value, expected)
    return
  }
  assert.equal(invoke(d.name, 'wg', 'show', 'wgclient', 'public-key') === d.key, true)
  assert.equal(invoke(d.name, 'wg', 'show', 'wgclient', 'peers') === gateway, true)
  assert.match(invoke(d.name, 'ip', 'route', 'get', '10.78.0.1'), /dev wgclient\b/)
  const r = spawnSync(
    'sudo',
    [...ns(d.name), 'env', 'LC_ALL=C', 'ping', '-I', 'wgclient', '-n', '-c', '2', '-W', '2', '10.78.0.1'],
    { encoding: 'utf8', timeout: 10000 },
  )
  assert.equal(r.stderr, '')
  assert.equal(r.status, expected === 'received' ? 0 : 1)
  assert.match(
    r.stdout,
    expected === 'received'
      ? /2 packets transmitted, 2 received, 0% packet loss/
      : /2 packets transmitted, 0 received, 100% packet loss/,
  )
}

try {
  if (lines) assert.equal((await lines.next()).value, 'READY')
  if (native) {
    invoke('g', 'ip', 'link', 'add', 'wgdpdev0', 'type', 'wireguard')
    invoke('g', 'ip', 'addr', 'add', '10.78.0.1/24', 'dev', 'wgdpdev0')
    invoke('g', 'ip', 'link', 'set', 'wgdpdev0', 'up')
  }
  invoke('g', 'wg', 'set', 'wgdpdev0', 'private-key', root + '/devices/server.key', 'listen-port', '51821')
  for (const d of [a, b]) {
    await sql("insert into meter.wallet(owner_id,credit) values (:'u',1000000)", { u: d.owner })
    invoke('g', 'wg', 'set', 'wgdpdev0', 'peer', d.key, 'allowed-ips', d.ip + '/32')
    assert.equal(await reserve(d, d.owner, d === a ? 64n : 500000n, show), 'active')
    const endpoint = native ? (d === a ? '192.0.2.1:51821' : '192.0.2.5:51821') : '127.0.0.1:1'
    invoke(
      d.name,
      'wg',
      'set',
      native ? 'wgclient' : d.name,
      'private-key',
      root + '/' + d.name + '.key',
      'peer',
      gateway,
      'allowed-ips',
      '10.78.0.1/32',
      'endpoint',
      endpoint,
    )
    if (native) {
      invoke(d.name, 'ip', 'addr', 'add', d.ip + '/32', 'dev', 'wgclient')
      invoke(d.name, 'ip', 'link', 'set', 'wgclient', 'up')
      invoke(d.name, 'ip', 'route', 'add', '10.78.0.1/32', 'dev', 'wgclient', 'src', d.ip)
    }
    await ping(d, 'received')
  }
  console.log('PASS both clients reached gateway before threshold processing')
  const send = measure(a, 1n, show)
  assert.equal(await send(), 'stop_required')
  assert.equal(await send(), 'stop_required')
  assert.equal(await measure(b, 1n, show)(), 'active')
  const summary = await sql(
    `select delta,charged,excess from meter.event
     where session_id=:'s' and rx>0 and tx>0`,
    { s: a.session },
  )
  const [observed, charged, excess] = summary.split('|').map(BigInt)
  assert.equal(charged, 64n)
  assert.ok(observed > charged && excess === observed - charged)
  console.log('PASS A observed / charged / excess (bytes) = ' + summary)
  assert.equal(await stopIfNeeded(b, show, remove), 'active')
  assert.equal(await stopIfNeeded(a, show, remove), 'closed')
  assert.equal(await send(), 'closed')
  await ping(a, 'blocked')
  await ping(b, 'received')
  assert.equal(await measure(b, 2n, show, true)(), 'stop_required')
  // Interrupt the reader after the real device update, before reading back the peer list.
  const balance = () =>
    sql("select available, held, spent from meter.wallet where owner_id=:'u'", { u: b.owner })
  const before = await balance()
  assert.equal(before.split('|')[0], '500000')
  assert.ok(BigInt(before.split('|')[1]) > 0n)
  await assert.rejects(
    stopIfNeeded(b, show, (key) => {
      remove(key)
      throw Error('lost removal acknowledgement')
    }),
    /lost removal acknowledgement/,
  )
  assert.equal(await balance(), before)
  assert.equal(show('peers'), '')
  await ping(b, 'blocked')
  const duplicate = () => assert.fail('Must not remove a second time')
  assert.equal(await stopIfNeeded(b, show, duplicate), 'closed')
  const after = await balance()
  assert.equal(after.split('|')[1], '0')
  assert.equal(after.split('|')[2], before.split('|')[2])
  assert.equal(await stopIfNeeded(b, show, duplicate), 'closed')
  assert.equal(await balance(), after)
  console.log('PASS lost acknowledgement after removal retained credit until a new live inspection')
  assert.equal(
    await sql(
      `select count(*) from meter.wallet w where owner_id in (:'a',:'b')
    and spent>0 and held=0 and available+spent=credit`,
      { a: a.owner, b: b.owner },
    ),
    '2',
  )
  assert.equal(show('peers'), '')
  console.log('PASS A denied, B still usable, unused bytes returned after verified removal')
} finally {
  if (dual && dual.exitCode === null) {
    const closed = once(dual, 'exit')
    dual.stdin.end('end\n')
    assert.equal((await closed)[0], 0)
  }
}
