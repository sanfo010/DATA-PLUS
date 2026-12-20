import assert from 'node:assert/strict'
import { spawn, execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { readFileSync, renameSync } from 'node:fs'
import { createInterface } from 'node:readline'
import { runTraffic } from './traffic.js'

const root = process.env.WG_TEST_ROOT ?? ''
assert.match(root, /^\/tmp\/dataplus-go\.[A-Za-z0-9]{8}$/)
const scripts = root + '/scripts'
const wg = (...args: string[]) => execFileSync(root + '/bin/wg', args, { encoding: 'utf8' }).trim()
const ips = new Map<string, string>()

async function launch() {
  const child = spawn(root + '/bin/dual', [], { cwd: root, stdio: ['pipe', 'pipe', 'inherit'] })
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]()
  assert.equal((await lines.next()).value, 'READY')
  wg('set', 'wgdpdev0', 'private-key', root + '/devices/server.key', 'listen-port', '51821')
  return {
    async ping(name: string) {
      child.stdin.write(name + ' ' + ips.get(name) + '\n')
      return (await lines.next()).value
    },
    async stop() {
      if (child.exitCode !== null || child.signalCode) return
      const exit = once(child, 'exit')
      child.stdin.end('end\n')
      assert.equal((await exit)[0], 0)
    },
  }
}
console.log('Cloud test: real wireguard-go, in-memory transport and TUNs, simulated ip metadata')
let devices = await launch()
try {
  await runTraffic({
    control: { bash: ['bash'], scripts },
    publicKey: name => readFileSync(root + '/' + name + '.pub', 'utf8').trim(),
    async connect(name, ip, server) {
      ips.set(name, ip)
      wg('set', name, 'private-key', root + '/' + name + '.key', 'peer', server,
        'allowed-ips', '10.78.0.1/32', 'endpoint', '127.0.0.1:1')
    },
    async probe(name, expected) {
      assert.equal(await devices.ping(name), expected)
      if (expected === 'received') {
        assert.ok(Number(wg('show', name, 'latest-handshakes').split(/\s+/)[1]) > 0)
      }
    },
    async restart(id) {
      assert.match(id, /^[a-f0-9-]{36}$/)
      renameSync(root + '/devices/peers/' + id + '/revoked', root + '/lost-marker')
      await devices.stop()
      devices = await launch()
      execFileSync('bash', [scripts + '/setup-wg-device-gateway.sh'])
    },
  })
} finally {
  await devices.stop()
}
