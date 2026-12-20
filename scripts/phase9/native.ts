import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { runTraffic, type TrafficLab } from './traffic.js'

const root = process.argv[2]
const match = /^\/tmp\/dataplus-wg\.([A-Za-z0-9]{8})$/.exec(root)
if (!match) throw new Error('Missing temporary native laboratory.')
const ns = (name: string) => ['-n', 'ip', 'netns', 'exec', 'dp9-' + match[1] + '-' + name]
const scripts = root + '/scripts'
function invoke(name: string, ...args: string[]) {
  const result = spawnSync('sudo', [...ns(name), ...args], { encoding: 'utf8', timeout: 15_000 })
  if (result.status !== 0) throw new Error('Native lab command failed: ' + args[0] + ' in ' + name)
  return result.stdout.trim()
}
const publicKey = (name: string) => readFileSync(root + '/' + name + '.pub', 'utf8').trim()
const endpoint = (name: string) => (name === 'a' ? '192.0.2.1' : '192.0.2.5') + ':51821'
const serverIp = '10.78.0.1'
const registered = new Map<string, string>()

const native: TrafficLab = {
  control: { bash: ['sudo', ...ns('g'), 'bash'], scripts },
  publicKey,
  async connect(name, ip, server) {
    if (registered.has(name)) {
      // Reset only the client handshake, preserving its key, address and underlay.
      assert.ok(registered.get(name) === server)
      invoke(name, 'wg', 'set', 'wgclient', 'peer', server, 'remove')
    }
    invoke(name, 'wg', 'set', 'wgclient', 'private-key', root + '/' + name + '.key',
      'peer', server, 'allowed-ips', serverIp + '/32', 'endpoint', endpoint(name))
    invoke(name, 'ip', 'addr', 'replace', ip + '/32', 'dev', 'wgclient')
    invoke(name, 'ip', 'link', 'set', 'wgclient', 'up')
    invoke(name, 'ip', 'route', 'replace', serverIp + '/32', 'dev', 'wgclient', 'src', ip)
    registered.set(name, server)
  },
  async probe(name, expected) {
    // A down client, missing route, missing command or privilege error is not a successful denial.
    assert.ok(invoke(name, 'wg', 'show', 'wgclient', 'public-key') === publicKey(name))
    assert.ok(invoke(name, 'wg', 'show', 'wgclient', 'peers') === registered.get(name))
    assert.match(invoke(name, 'ip', 'route', 'get', serverIp), /dev wgclient\b/)
    const ping = spawnSync('sudo', [...ns(name), 'env', 'LC_ALL=C', 'ping', '-n', '-I', 'wgclient',
      '-c', '2', '-W', '2', serverIp], { encoding: 'utf8', timeout: 10_000 })
    if (expected === 'blocked') {
      assert.equal(ping.status, 1, 'Expected no ICMP answers on the revoked tunnel')
      assert.match(ping.stdout, /2 packets transmitted, 0 received, 100% packet loss/)
      assert.equal(ping.stderr.trim(), '', 'ICMP probe failed to send')
      return
    }
    assert.equal(ping.status, 0, 'The authorized tunnel must deliver ICMP traffic')
    assert.match(ping.stdout, /2 packets transmitted, 2 received, 0% packet loss/)
    const handshake = invoke(name, 'wg', 'show', 'wgclient', 'latest-handshakes').split(/\s+/)
    assert.ok(Number(handshake[1]) > 0, 'WireGuard handshake missing')
    const stats = invoke('g', 'wg', 'show', 'wgdpdev0', 'transfer').split('\n')
      .map(row => row.split(/\s+/)).find(row => row[0] === publicKey(name))
    assert.ok(stats && Number(stats[1]) > 0 && Number(stats[2]) > 0, 'No bidirectional traffic')
  },
  async restart(id) {
    assert.match(id, /^[a-f0-9-]{36}$/)
    invoke('g', 'bash', scripts + '/stop-wg-device-gateway.sh')
    assert.equal(invoke('g', 'wg', 'show', 'interfaces'), '')
    // Even without the local marker, SQL must prevent reloading A.
    invoke('g', 'mv', root + '/devices/peers/' + id + '/revoked', root + '/lost-marker')
    invoke('g', 'bash', scripts + '/setup-wg-device-gateway.sh')
  },
}
await runTraffic(native)
