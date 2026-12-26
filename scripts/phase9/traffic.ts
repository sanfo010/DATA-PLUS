import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { setTimeout as sleep } from 'node:timers/promises'
import { createClient } from '@supabase/supabase-js'
import { DevicePeerManager } from '../../server/src/device-peers.js'
import { DevicePeerSessionManager } from '../../server/src/device-peer-sessions.js'
import { withGatewayControl, type DeviceWireGuardGateway, type LockedGateway } from '../../server/src/gateway-wsl-devices.js'
import { SupabaseLabRepository } from '../../server/src/lab-repository.js'
import { SupabaseUserDataService } from '../../server/src/supabase-data.js'

type Device = 'a' | 'b'
type Control = { bash: string[]; scripts: string }
export interface TrafficLab {
  control: Control
  publicKey(device: Device): string
  connect(device: Device, ip: string, server: string): Promise<void>
  probe(device: Device, expected: 'received' | 'blocked'): Promise<void>
  restart(revokedId: string): Promise<void>
}

function localConfig() {
  const cwd = process.env.PHASE9_STACK
  const hostedWSL = process.platform === 'win32' && process.env.RUNNER_ENVIRONMENT === 'github-hosted'
    && process.env.GITHUB_WORKFLOW === 'Phase 9 - Windows WSL2 traffic and recovery'
  if (!hostedWSL && !cwd) throw new Error('Missing disposable stack directory.')
  const status = hostedWSL
    ? spawnSync('wsl.exe', ['-d', 'Ubuntu-24.04', '-u', 'dp9', '--exec', 'bash',
      'scripts/phase9/windows-stack.sh', 'status'], { encoding: 'utf8', timeout: 30_000 })
    : spawnSync('supabase', ['status', '--env', '--output-format', 'json'], { cwd, encoding: 'utf8' })
  if (status.status !== 0) throw new Error('Supabase local status failed.')
  let stack
  try {
    stack = JSON.parse(status.stdout)
  } catch {
    throw new Error('Cannot read local Supabase CLI status.')
  }
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(stack.API_URL)
    || new URL(stack.DB_URL).hostname !== '127.0.0.1' || !stack.ANON_KEY || !stack.SERVICE_ROLE_KEY) {
    throw new Error('Only the local Supabase stack is supported.')
  }
  return {
    supabaseUrl: String(stack.API_URL), supabaseAnonKey: String(stack.ANON_KEY),
    supabaseServiceRoleKey: String(stack.SERVICE_ROLE_KEY), port: 3001, allowedOrigins: [],
  }
}

// Use the actual gateway command protocol and production scripts in a private test directory.
function gateway({ bash, scripts }: Control): DeviceWireGuardGateway {
  const [executable, ...args] = bash
  return {
    async exclusive<T>(work: (locked: LockedGateway) => Promise<T>) {
      const child = spawn(executable, [...args, scripts + '/wg-device-control.sh'])
      const closed = new Promise<number | null>(resolve => child.once('close', resolve))
      try {
        return await withGatewayControl(child, work)
      } finally {
        // A synchronous probe, restart or worker would otherwise block Node from
        // delivering stdin EOF to the controller that still holds peers.lock.
        assert.equal(await closed, 0, 'Gateway controller did not close cleanly')
      }
    },
    async getDeviceStatus(id) {
      const status = spawnSync(executable, [...args, scripts + '/status-wg-device.sh', id], { encoding: 'utf8' })
      assert.equal(status.status, 0, 'Could not read device status')
      const fields = new Map(status.stdout.trim().split('\n').map(line => {
        const split = line.indexOf('=')
        return [line.slice(0, split), line.slice(split + 1)] as const
      }))
      if (fields.get('found') === '0') return null
      assert.equal(fields.get('device_id'), id)
      const state = fields.get('status')
      assert.ok(state === 'active' || state === 'revoked')
      return {
        deviceId: id, publicKey: fields.get('public_key')!, assignedIp: fields.get('assigned_ip')!,
        status: state, interfaceLoaded: fields.get('interface_loaded') === '1',
        serverPublicKey: fields.get('server_public_key')!, listenPort: Number(fields.get('listen_port')),
        createdAt: fields.get('created_at')!, rxBytes: fields.get('rx_bytes')!, txBytes: fields.get('tx_bytes')!,
        handshakeAt: null,
      }
    },
  }
}

const auth = { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false }

// A distinct Node process exits while holding the SQL lease and the gateway lock.
// No failure RPC, fabricated proof, lease modification or shortcut to finalization.
if (process.argv[2] === '--stop-before-attestation') {
  const config = localConfig()
  const { control, uid, deviceId, accessToken } = JSON.parse(readFileSync(0, 'utf8'))
  const client = createClient(config.supabaseUrl, config.supabaseAnonKey, {
    auth, global: { headers: { Authorization: 'Bearer ' + accessToken } },
  })
  const repo = new SupabaseLabRepository(config)
  repo.attest = async () => process.exit(86)
  await new DevicePeerManager(gateway(control), repo)
    .revokeOnDeviceRemoval(uid, new SupabaseUserDataService(client), deviceId)
  throw new Error('Expected process interruption before attestation.')
}

export async function runTraffic(lab: TrafficLab) {
  const config = localConfig()
  const admin = createClient(config.supabaseUrl, config.supabaseServiceRoleKey, { auth })
  const client = createClient(config.supabaseUrl, config.supabaseAnonKey, { auth })
  const credentials = { email: randomUUID() + '@example.org', password: randomUUID() + 'Test9!' }
  const created = await admin.auth.admin.createUser({ ...credentials, email_confirm: true })
  if (created.error) throw new Error('Local test account creation failed.')
  const login = await client.auth.signInWithPassword(credentials)
  if (login.error) throw new Error('Local test login failed.')
  const uid = login.data.user.id
  const data = new SupabaseUserDataService(client)
  const repo = new SupabaseLabRepository(config)
  const wire = gateway(lab.control)
  const manager = new DevicePeerManager(wire, repo)
  const sessions = new DevicePeerSessionManager(wire, repo)
  const register = async (device: Device) => {
    const { id } = await data.registerDevice('Phase 9 ' + device, 'android', randomUUID())
    const key = lab.publicKey(device)
    const { peer, gateway: status } = await manager.enroll(uid, data, id, key)
    await lab.connect(device, peer.assigned_ip, status.serverPublicKey!)
    const session = await sessions.start(uid, data, { device_id: id, idempotency_key: randomUUID() })
    return { id, key, ip: peer.assigned_ip, session: session.id, server: status.serverPublicKey! }
  }
  const a = await register('a')
  const b = await register('b')
  assert.ok(a.key !== b.key && a.ip !== b.ip && a.server === b.server)
  async function inventory(expected: string[]) {
    const state = await wire.exclusive(locked => locked.inventory())
    assert.ok(state.serverPublicKey === a.server, 'Gateway identity changed')
    assert.equal(state.live.length, expected.length)
    assert.ok(expected.every(key => state.live.some(p => p.publicKey === key)), 'Unexpected WireGuard peers')
  }

  await inventory([a.key, b.key])
  await lab.probe('a', 'received')
  await lab.probe('b', 'received')
  console.log('PASS both authorized devices exchanged traffic with the gateway')

  const child = spawnSync(process.execPath, [
    '--import', 'tsx', fileURLToPath(import.meta.url), '--stop-before-attestation',
  ], {
    input: JSON.stringify({
      uid, deviceId: a.id, control: lab.control, accessToken: login.data.session.access_token,
    }),
    timeout: 60_000,
  })
  assert.equal(child.status, 86, 'Worker did not exit at the intended interruption point')
  assert.equal((await repo.getPeer(uid, a.id))?.status, 'revoking')
  assert.equal((await data.listDevices(uid)).find(row => row.id === a.id)?.status, 'active')
  assert.notEqual((await repo.getLabSession(uid, a.session))?.status, 'stopped')
  await inventory([b.key])
  await assert.rejects(manager.enroll(uid, data, a.id, a.key))
  await assert.rejects(sessions.start(uid, data, { device_id: a.id, idempotency_key: randomUUID() }))
  await lab.probe('a', 'blocked')
  await lab.probe('b', 'received')
  console.log('PASS worker interrupted after removal, A blocked and B reachable')

  const recovered = new DevicePeerManager(gateway(lab.control), new SupabaseLabRepository(config))
  const deadline = Date.now() + 130_000
  for (;;) {
    await recovered.recover()
    await inventory([b.key])
    if ((await repo.getPeer(uid, a.id))?.status === 'revoked') break
    assert.ok(Date.now() < deadline, 'Recovery did not reclaim the expired production lease')
    await sleep(5_000)
  }
  assert.equal((await data.listDevices(uid)).find(row => row.id === a.id)?.status, 'revoked')
  assert.equal((await repo.getLabSession(uid, a.session))?.status, 'stopped')
  assert.equal((await repo.getPeer(uid, b.id))?.status, 'active')
  assert.notEqual((await repo.getLabSession(uid, b.session))?.status, 'stopped')
  await lab.probe('a', 'blocked')
  await lab.probe('b', 'received')
  console.log('PASS new worker reclaimed the lease and SQL confirmed revocation of A only')

  await lab.restart(a.id)
  await inventory([])
  await new DevicePeerManager(gateway(lab.control), new SupabaseLabRepository(config)).recover()
  await inventory([b.key])
  // Initiate fresh handshakes with the same client identities, including A.
  await lab.connect('a', a.ip, a.server)
  await lab.connect('b', b.ip, b.server)
  await lab.probe('a', 'blocked')
  await lab.probe('b', 'received')
  await inventory([b.key])
  console.log('PASS gateway restart with stale files, A still blocked and B reachable')
}
