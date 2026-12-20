import assert from 'node:assert/strict'
import { once } from 'node:events'
import { after, before, test } from 'node:test'
import type { AddressInfo } from 'node:net'
import type {
  AuthenticatedContext,
  DeviceRecord,
  TokenAuthenticator,
  UserDataService,
} from '../src/contracts.js'
import { createApp } from '../src/app.js'
import { DevicePeerManager } from '../src/device-peers.js'
import { DevicePeerSessionManager } from '../src/device-peer-sessions.js'
import { randomUUID } from 'node:crypto'
import type { ServerConfig } from '../src/config.js'
import { DeviceGateway } from './support/device-gateway.js'
import { MemoryDevices } from './support/device-repository.js'

const userA = '00000000-0000-4000-8000-000000000001'
const userB = '00000000-0000-4000-8000-000000000002'
const deviceA = '10000000-0000-4000-8000-000000000001'
const deviceA2 = '10000000-0000-4000-8000-000000000003'
const deviceB = '10000000-0000-4000-8000-000000000002'

function accountDevice(userId: string, id: string): DeviceRecord {
  return {
    id,
    user_id: userId,
    device_name: 'Local test device',
    platform: 'android',
    status: 'active',
    created_at: new Date().toISOString(),
    last_seen_at: null,
    revoked_at: null,
  }
}

class DeviceData implements UserDataService {
  constructor(private readonly userId: string) {}
  async getProfile() { return null }
  async listDevices(userId: string) {
    if (userId !== this.userId) return []
    return this.userId === userA
      ? [accountDevice(userA, deviceA), accountDevice(userA, deviceA2)]
      : [accountDevice(userB, deviceB)]
  }
  async registerDevice(): Promise<never> { throw new Error('not used') }
  async revokeDevice(userId: string, id: string) {
    const found = (await this.listDevices(userId)).find((candidate) => candidate.id === id)
    if (!found) throw new Error('not found')
    return { ...found, status: 'revoked' as const, revoked_at: new Date().toISOString() }
  }
  async listSessions() { return [] }
  async getSession() { return null }
  async requestSession(): Promise<never> { throw new Error('not used') }
  async stopSession() { return null }
}

class DeviceAuthenticator implements TokenAuthenticator {
  async authenticate(token: string): Promise<AuthenticatedContext | null> {
    if (token === 'a') return { user: { id: userA, email: undefined }, data: new DeviceData(userA) }
    if (token === 'b') return { user: { id: userB, email: undefined }, data: new DeviceData(userB) }
    return null
  }
}

const config: ServerConfig = {
  port: 3001,
  supabaseUrl: 'https://project.example.test',
  supabaseAnonKey: 'test-publishable-key',
  allowedOrigins: [],
  wireGuardDevicesEnabled: true,
  wireGuardSessionPersistenceEnabled: true,
  wireGuardDeviceEndpoint: '198.51.100.10:51821',
}

let server: ReturnType<ReturnType<typeof createApp>['listen']>
let baseUrl = ''
let gateway: DeviceGateway
let repository: MemoryDevices

before(async () => {
  gateway = new DeviceGateway()
  repository = new MemoryDevices()
  server = createApp(config, {
    authenticator: new DeviceAuthenticator(),
    deviceGateway: gateway,
    labRepository: repository,
  }).listen(0, '127.0.0.1')
  await once(server, 'listening')
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/v1/devices`
})

after(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve())
  })
})

const headers = (token: string) => ({
  Authorization: `Bearer ${token}`,
  'Content-Type': 'application/json',
})

test('device peers are unique, owner-scoped, revocable independently, and configuration is public-only', async () => {
  const publicKeyA = Buffer.alloc(32, 11).toString('base64')
  const publicKeyA2 = Buffer.alloc(32, 12).toString('base64')
  const first = await fetch(`${baseUrl}/${deviceA}/wireguard`, {
    method: 'POST', headers: headers('a'), body: JSON.stringify({ public_key: publicKeyA }),
  })
  assert.equal(first.status, 201)
  const firstData = (await first.json()).data
  assert.equal(firstData.peer.public_key, gateway.peers.get(deviceA)?.publicKey)
  assert.equal(JSON.stringify(firstData).includes('private_key'), false)

  const second = await fetch(`${baseUrl}/${deviceA2}/wireguard`, {
    method: 'POST', headers: headers('a'), body: JSON.stringify({ public_key: publicKeyA2 }),
  })
  assert.equal(second.status, 201)
  const secondData = (await second.json()).data
  assert.notEqual(firstData.peer.public_key, secondData.peer.public_key)
  assert.notEqual(firstData.peer.assigned_ip, secondData.peer.assigned_ip)

  const privateKeySubmission = await fetch(`${baseUrl}/${deviceA2}/wireguard`, {
    method: 'POST',
    headers: headers('a'),
    body: JSON.stringify({ public_key: publicKeyA2, private_key: 'must-not-be-accepted' }),
  })
  assert.equal(privateKeySubmission.status, 400)
  assert.equal(JSON.stringify(await privateKeySubmission.json()).includes('must-not-be-accepted'), false)

  const listed = await fetch(`${baseUrl}/wireguard`, { headers: headers('a') })
  assert.equal(listed.status, 200)
  assert.equal((await listed.json()).data.length, 2)
  const otherList = await fetch(`${baseUrl}/wireguard`, { headers: headers('b') })
  assert.deepEqual((await otherList.json()).data, [])

  const crossOwner = await fetch(`${baseUrl}/${deviceA}/wireguard`, { headers: headers('b') })
  assert.equal(crossOwner.status, 404)
  const crossOwnerRevoke = await fetch(`${baseUrl}/${deviceA}/wireguard/revoke`, {
    method: 'POST', headers: headers('b'), body: '{}',
  })
  assert.equal(crossOwnerRevoke.status, 404)

  const configuration = await fetch(`${baseUrl}/${deviceA}/wireguard/configuration`, {
    headers: headers('a'),
  })
  assert.equal(configuration.status, 200)
  const configData = (await configuration.json()).data
  assert.equal(configData.peer_id, firstData.peer.id)
  assert.equal(configData.server_public_key, gateway.peers.get(deviceA)?.serverPublicKey)
  assert.equal(configData.endpoint, '198.51.100.10:51821')
  assert.equal(JSON.stringify(configData).includes('private_key'), false)

  const crossOwnerConfiguration = await fetch(
    `${baseUrl}/${deviceA}/wireguard/configuration`,
    { headers: headers('b') },
  )
  assert.equal(crossOwnerConfiguration.status, 404)

  const peerSessionResponse = await fetch(
    `${baseUrl.replace('/devices', '')}/device-peer-sessions`,
    {
      method: 'POST',
      headers: headers('a'),
      body: JSON.stringify({
        device_id: deviceA,
        idempotency_key: '30000000-0000-4000-8000-000000000001',
      }),
    },
  )
  assert.equal(peerSessionResponse.status, 201)
  const peerSession = (await peerSessionResponse.json()).data
  assert.equal(peerSession.user_id, userA)
  assert.equal(peerSession.device_id, deviceA)
  assert.equal(peerSession.peer_id, firstData.peer.id)
  assert.equal(peerSession.gateway_mode, 'device_peer')
  assert.equal(repository.sessions.get(peerSession.id)?.peer_id, firstData.peer.id)

  const pendingSession = await fetch(
    `${baseUrl.replace('/devices', '')}/device-peer-sessions/${peerSession.id}`,
    { headers: headers('a') },
  )
  assert.equal((await pendingSession.json()).data.status, 'connecting')
  const activePeer = gateway.peers.get(deviceA)!
  gateway.peers.set(deviceA, { ...activePeer, handshakeAt: new Date().toISOString() })
  const connectedSession = await fetch(
    `${baseUrl.replace('/devices', '')}/device-peer-sessions/${peerSession.id}`,
    { headers: headers('a') },
  )
  assert.equal((await connectedSession.json()).data.status, 'connected')

  const crossOwnerSession = await fetch(
    `${baseUrl.replace('/devices', '')}/device-peer-sessions/${peerSession.id}`,
    { headers: headers('b') },
  )
  assert.equal(crossOwnerSession.status, 404)

  const revoked = await fetch(`${baseUrl}/${deviceA}/wireguard/revoke`, {
    method: 'POST', headers: headers('a'), body: '{}',
  })
  assert.equal(revoked.status, 200)
  assert.equal((await revoked.json()).data.status, 'revoked')
  assert.equal(gateway.peers.get(deviceA)?.status, 'revoked')
  assert.equal(gateway.peers.get(deviceA2)?.status, 'active')
})

async function isolated() {
  const gateway = new DeviceGateway()
  const repo = new MemoryDevices()
  const data = new DeviceData(userA)
  const key = Buffer.alloc(32, 29).toString('base64')
  const restart = () => new DevicePeerManager(gateway, repo)
  const manager = restart()
  const enroll = () => manager.enroll(userA, data, deviceA, key)
  const revoke = () => manager.revoke(userA, data, deviceA)
  const { peer } = await enroll()
  return { gateway, repo, data, key, restart, enroll, revoke, peer }
}

test('removal failure is recoverable and blocks provisioning and sessions until verified', async () => {
  const f = await isolated()
  const remove = f.gateway.remove.bind(f.gateway)
  f.gateway.remove = async () => { throw new Error('offline') }
  await assert.rejects(f.revoke(), { code: 'revocation_pending' })
  assert.equal(f.repo.attested, false)
  assert.equal(f.repo.operation?.status, 'retryable')
  assert.equal((await f.repo.getPeer(userA, deviceA))?.status, 'revoking')
  const sessions = new DevicePeerSessionManager(f.gateway, f.repo)
  await assert.rejects(sessions.start(userA, f.data, {
    device_id: deviceA, idempotency_key: randomUUID(),
  }))
  await assert.rejects(f.enroll())
  f.gateway.remove = remove
  await f.restart().recover()
  assert.equal((await f.repo.getPeer(userA, deviceA))?.status, 'revoked')
  assert.equal((await f.revoke()).id, f.peer.id)
  assert.equal((await f.gateway.inventory()).live.length, 0)
})

test('a failed intent cannot mutate the gateway and a failed SQL read cannot restore access', async () => {
  const f = await isolated()
  f.repo.beginRevocation = async () => { throw new Error('database unavailable') }
  await assert.rejects(f.revoke())
  assert.equal((await f.gateway.inventory()).live.length, 1)
  await f.gateway.detach(f.key)
  const read = f.repo.authorizations.bind(f.repo)
  f.repo.authorizations = async () => { throw new Error('database unavailable') }
  await assert.rejects(f.restart().recover())
  assert.equal((await f.gateway.inventory()).live.length, 0)
  f.repo.authorizations = read
  await f.restart().recover()
  assert.equal((await f.gateway.inventory()).live.length, 1)
  f.repo.peers.clear()
  await f.restart().recover()
  assert.equal((await f.gateway.inventory()).live.length, 0)
})

test('revoked and revoking keys cannot be restored from stale files', async () => {
  const f = await isolated()
  await f.revoke()
  const stored = f.gateway.peers.get(deviceA)!
  stored.status = 'active'
  stored.interfaceLoaded = true
  await f.restart().recover()
  assert.equal(stored.interfaceLoaded, false)
  await f.restart().recover()
  assert.equal(stored.interfaceLoaded, false)
})

test('a key that reappears after attestation blocks finalization', async () => {
  const f = await isolated()
  f.repo.attest = async () => {
    f.repo.attested = true
    f.gateway.peers.get(deviceA)!.interfaceLoaded = true
  }
  await assert.rejects(f.revoke(), { code: 'revocation_pending' })
  assert.equal((await f.repo.getPeer(userA, deviceA))?.status, 'revoking')
  assert.equal(f.repo.operation?.status, 'retryable')
})

test('a stale target revision cannot remove a peer or supply an attestation', async () => {
  const f = await isolated()
  const targets = f.repo.targets.bind(f.repo)
  f.repo.targets = async op => (await targets(op)).map(row => ({ ...row, scope_revision: 0 }))
  await assert.rejects(f.revoke())
  assert.equal(f.repo.attested, false)
  assert.equal((await f.gateway.inventory()).live.length, 1)
})
