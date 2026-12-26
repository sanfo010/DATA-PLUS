import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { setTimeout as sleep } from 'node:timers/promises'
import { readFileSync } from 'node:fs'
import { runTraffic, type TrafficLab } from './traffic.js'

const windows = process.argv[2] === '--hosted-wsl'
const wsl = ['--distribution', 'Ubuntu', '--user', 'root', '--exec']
function host(...args: string[]) {
  if (process.platform !== 'win32' || process.env.GITHUB_ACTIONS !== 'true'
    || process.env.RUNNER_ENVIRONMENT !== 'github-hosted'
    || process.env.GITHUB_REPOSITORY !== 'sanfo010/DATA-PLUS'
    || process.env.GITHUB_WORKFLOW !== 'Phase 9 - Windows WSL2 traffic and recovery') {
    throw new Error('Only the dedicated hosted Windows job may restart its temporary Ubuntu.')
  }
  const result = spawnSync('wsl.exe', args, { encoding: 'utf8', timeout: 45_000 })
  if (result.status !== 0) throw new Error('WSL lifecycle step failed: ' + args.at(-1) + ' / ' + result.stderr.slice(-300))
  return result.stdout.trim()
}
if (windows) host(...wsl, 'bash', 'scripts/phase9/windows-network.sh', 'initial')
const root = windows ? '/root/phase9' : process.argv[2]
const match = /^\/tmp\/dataplus-wg\.([A-Za-z0-9]{8})$/.exec(root)
if (!windows && !match) throw new Error('Missing temporary native laboratory.')
const runner = windows ? 'wsl.exe' : 'sudo'
const ns = (name: string) => windows
  ? [...wsl, 'ip', 'netns', 'exec', 'dp9-' + name]
  : ['-n', 'ip', 'netns', 'exec', 'dp9-' + match![1] + '-' + name]
const scripts = root + '/scripts'
function invoke(name: string, ...args: string[]) {
  const result = spawnSync(runner, [...ns(name), ...args], { encoding: 'utf8', timeout: 15_000 })
  if (result.status !== 0) throw new Error('Native lab command failed: ' + args[0] + ' in ' + name)
  return result.stdout.trim()
}
const publicKey = (name: string) => windows ? host(...wsl, 'cat', root + '/' + name + '.pub')
  : readFileSync(root + '/' + name + '.pub', 'utf8').trim()
const endpoint = (name: string) => (name === 'a' ? '192.0.2.1' : '192.0.2.5') + ':51821'
const serverIp = '10.78.0.1'
const registered = new Map<string, string>()

const native: TrafficLab = {
  control: { bash: [runner, ...ns('g'), 'bash'], scripts },
  publicKey,
  async connect(name, ip, server) {
    if (registered.has(name)) {
      // Reset only the client handshake, preserving its key, address and underlay.
      assert.ok(registered.get(name) === server)
      // A restarted WSL distribution has fresh client interfaces.
      if (!windows) invoke(name, 'wg', 'set', 'wgclient', 'peer', server, 'remove')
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
    const ping = spawnSync(runner, [...ns(name), 'env', 'LC_ALL=C', 'ping', '-n', '-I', 'wgclient',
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
    if (windows) {
      host('--terminate', 'Ubuntu')
      await sleep(3000)
      host(...wsl, 'bash', 'scripts/phase9/windows-network.sh', 'restart', id)
      console.log('PASS distinct WSL2 process namespace after restarting the gateway distribution')
      return
    }
    invoke('g', 'bash', scripts + '/stop-wg-device-gateway.sh')
    assert.equal(invoke('g', 'wg', 'show', 'interfaces'), '')
    // Even without the local marker, SQL must prevent reloading A.
    invoke('g', 'mv', root + '/devices/peers/' + id + '/revoked', root + '/lost-marker')
    invoke('g', 'bash', scripts + '/setup-wg-device-gateway.sh')
  },
}
await runTraffic(native)
