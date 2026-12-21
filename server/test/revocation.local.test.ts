import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { createClient } from '@supabase/supabase-js'
import { createApp } from '../src/app.js'
import { LabSessionManager } from '../src/lab-sessions.js'
import { UnconfiguredWireGuardGateway } from '../src/gateway.js'
import { SupabaseUserDataService } from '../src/supabase-data.js'
import { SupabaseLabRepository } from '../src/lab-repository.js'
import { DevicePeerManager } from '../src/device-peers.js'
import { DevicePeerSessionManager } from '../src/device-peer-sessions.js'
import { DeviceGateway } from './support/device-gateway.js'

const url = process.env.DATAPLUS_LOCAL_API
const enabled = Boolean(url)
async function fixture() {
  if (!url || !/^http:\/\/127\.0\.0\.1:\d+$/.test(url)) throw new Error('Isolated local Supabase required')
  const config = {
    port: 3001, allowedOrigins: [], supabaseUrl: url,
    supabaseAnonKey: process.env.DATAPLUS_LOCAL_ANON!,
    supabaseServiceRoleKey: process.env.DATAPLUS_LOCAL_SERVICE!,
  }
  const auth = { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false }
  const admin = createClient(url, config.supabaseServiceRoleKey, { auth })
  const client = createClient(url, config.supabaseAnonKey, { auth })
  const credentials = { email: randomUUID() + '@example.org', password: randomUUID() + 'Local9!' }
  const created = await admin.auth.admin.createUser({ ...credentials, email_confirm: true })
  if (created.error) throw created.error
  const login = await client.auth.signInWithPassword(credentials)
  if (login.error) throw login.error
  const uid = login.data.user.id
  const repo = new SupabaseLabRepository(config)
  const data = new SupabaseUserDataService(client, true)
  const device = await data.registerDevice('Local test', 'android', randomUUID())
  const id = device.id
  const key = randomBytes(32).toString('base64')
  const gateway = new DeviceGateway()
  const restart = () => new DevicePeerManager(gateway, new SupabaseLabRepository(config))
  const manager = new DevicePeerManager(gateway, repo)
  const enroll = () => manager.enroll(uid, data, id, key)
  const revoke = () => manager.revoke(uid, data, id)
  const sessions = new DevicePeerSessionManager(gateway, repo)
  const start = (token = randomUUID()) => sessions.start(uid, data, { device_id: id, idempotency_key: token })
  return {
    admin, client, uid, repo, data, id, key, gateway, restart, manager, enroll, revoke, start, config,
    accessToken: login.data.session.access_token,
  }
}

test('profile column grants support signup, the web upsert and JWT-scoped backend reads', { skip: !enabled }, async () => {
  const a = await fixture()
  const b = await fixture()
  const { data: original, error } = await a.client.from('profiles').select('*').eq('id', a.uid).single()
  assert.ifError(error)
  assert.equal(original?.id, a.uid)
  const signedIn = new Date().toISOString()
  assert.ifError((await a.client.from('profiles').update({ last_sign_in_at: signedIn }).eq('id', a.uid)).error)
  const changes = { id: a.uid, full_name: 'Edited', avatar_url: 'avatar.png' }
  assert.ifError((await a.client.from('profiles').upsert(changes)).error)
  const profile = await a.data.getProfile(a.uid)
  assert.equal(profile?.full_name, changes.full_name)
  assert.equal(profile?.avatar_url, changes.avatar_url)
  assert.equal(profile?.created_at, original!.created_at)
  assert.equal(Date.parse(profile!.last_sign_in_at!), Date.parse(signedIn))
  const forged = { created_at: '2000-01-01T00:00:00Z' }
  assert.equal((await a.client.from('profiles').update(forged).eq('id', a.uid)).error?.code, '42501')
  assert.equal((await a.client.from('profiles').upsert({ ...changes, ...forged })).error?.code, '42501')
  assert.ifError((await a.client.from('profiles').upsert({ ...changes, avatar_url: null })).error)
  const after = await a.data.getProfile(a.uid)
  assert.equal(after?.created_at, original!.created_at)
  assert.equal(after?.avatar_url, null)
  assert.equal(await b.data.getProfile(a.uid), null)
  assert.equal((await b.client.from('profiles').upsert(changes)).error?.code, '42501')
  assert.equal((await a.client.from('profiles').delete().eq('id', a.uid)).error?.code, '42501')
  assert.equal((await a.admin.from('profiles').select('id')).error?.code, '42501')
  assert.equal((await a.data.getProfile(a.uid))?.full_name, changes.full_name)
})

test('SQL intent precedes removal, stops sessions and survives stale disk data', { skip: !enabled }, async () => {
  const f = await fixture()
  const { peer } = await f.enroll()
  assert.equal((await f.enroll()).peer.id, peer.id)
  const session = await f.start()
  const remove = f.gateway.remove.bind(f.gateway)
  f.gateway.remove = async (id, key) => {
    assert.equal((await f.repo.getPeer(f.uid, id))?.status, 'revoking')
    await remove(id, key)
  }
  assert.equal((await f.revoke()).status, 'revoked')
  assert.equal((await f.revoke()).status, 'revoked')
  assert.equal((await f.repo.getLabSession(f.uid, session.id))?.status, 'stopped')
  f.gateway.remove = remove
  const stale = f.gateway.peers.get(f.id)!
  stale.status = 'active'
  await f.restart().recover()
  assert.equal(stale.interfaceLoaded, false)
  await assert.rejects(f.enroll())
  await f.manager.revokeOnDeviceRemoval(f.uid, f.data, f.id)
  assert.equal((await f.data.revokeDevice(f.uid, f.id)).status, 'revoked')
})

test('removal that leaves the peer live cannot finalize or allow a session', { skip: !enabled }, async () => {
  const f = await fixture()
  await f.enroll()
  const token = randomUUID()
  await f.start(token)
  const remove = f.gateway.remove.bind(f.gateway)
  f.gateway.remove = async () => { f.gateway.peers.get(f.id)!.status = 'revoked' }
  await assert.rejects(f.revoke())
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoking')
  await assert.rejects(f.start())
  await assert.rejects(f.start(token))
  await assert.rejects(f.enroll())
  f.gateway.remove = remove
  await sleep(2200)
  await f.restart().recover()
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoked')
  assert.equal((await f.gateway.inventory()).live.length, 0)
})

test('a lost Supabase response after removal is recovered with a fresh lease', { skip: !enabled }, async () => {
  const f = await fixture()
  await f.enroll()
  const original = f.repo.attest.bind(f.repo)
  f.repo.attest = async (...args) => {
    await original(...args)
    throw new Error('lost response')
  }
  await assert.rejects(f.revoke(), { code: 'revocation_pending' })
  assert.equal((await f.gateway.inventory()).live.length, 0)
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoking')
  await sleep(2200)
  await f.restart().recover()
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoked')
})

test('a crashed worker loses its lease, including after widening to device scope', { skip: !enabled }, async () => {
  const f = await fixture()
  const { peer } = await f.enroll()
  const operation = await f.repo.beginRevocation(f.uid, f.id, peer)
  const { data, error } = await f.admin.rpc('claim_wireguard_peer_revocations', {
    p_worker_id: randomUUID(), p_lease_seconds: 5, p_batch_size: 1,
  })
  if (error) throw error
  assert.equal(data[0].id, operation.id)
  const widened = await f.repo.beginRevocation(f.uid, f.id)
  assert.ok(widened.scope_revision > operation.scope_revision)
  await assert.rejects(f.repo.targets(data[0]))
  f.gateway.peers.get(f.id)!.interfaceLoaded = false
  await f.restart().recover()
  assert.equal((await f.gateway.inventory()).live.length, 0)
  await sleep(5100)
  await f.restart().recover()
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoked')
  assert.equal((await f.data.listDevices(f.uid))[0].status, 'revoked')
})

test('an offline gateway keeps durable intent and prevents even retries of a session', { skip: !enabled }, async () => {
  const f = await fixture()
  const { peer } = await f.enroll()
  const lock = f.gateway.exclusive.bind(f.gateway)
  f.gateway.exclusive = async () => { throw new Error('offline') }
  await assert.rejects(f.revoke(), { code: 'revocation_pending' })
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoking')
  await assert.rejects(f.repo.beginDeviceSession(peer, randomUUID()))
  await assert.rejects(f.repo.reserve(f.id, f.key))
  f.gateway.exclusive = lock
  await f.restart().recover()
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoked')
})

test('a concurrent intent between authorization and install rolls the peer back', { skip: !enabled }, async () => {
  const f = await fixture()
  const install = f.gateway.enroll.bind(f.gateway)
  f.gateway.enroll = async (...args) => {
    await f.repo.beginRevocation(f.uid, f.id)
    await install(...args)
  }
  await assert.rejects(f.enroll(), { code: 'peer_blocked' })
  assert.equal((await f.gateway.inventory()).live.length, 0)
  await f.restart().recover()
  await assert.rejects(f.enroll())
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoked')
})

test('an orphan IP reservation is removed by snapshot and cannot be recycled', { skip: !enabled }, async () => {
  const f = await fixture()
  const address = await f.repo.reserve(f.id, f.key)
  assert.equal(await f.repo.reserve(f.id, f.key), address)
  await f.gateway.enroll(f.id, f.key, address)
  await f.manager.revokeOnDeviceRemoval(f.uid, f.data, f.id)
  assert.equal((await f.gateway.inventory()).live.length, 0)
  assert.equal((await f.data.listDevices(f.uid))[0].status, 'revoked')
  await assert.rejects(f.repo.reserve(f.id, f.key))
})

test('empty SQL inventory still requires a known gateway and no fabricated attestation', { skip: !enabled }, async () => {
  const f = await fixture()
  const denied = await f.client.rpc('get_wireguard_gateway_inventory', { p_device_id: f.id })
  assert.ok(denied.error)
  let checks = 0
  const inventory = f.gateway.inventory.bind(f.gateway)
  f.gateway.inventory = async () => { checks++; return inventory() }
  f.repo.attest = async () => assert.fail('sentinel is not attestable')
  await f.manager.revokeOnDeviceRemoval(f.uid, f.data, f.id)
  assert.ok(checks >= 2)
  assert.equal((await f.data.listDevices(f.uid))[0].status, 'revoked')
})

test('a gateway identity change after attestation prevents finalization', { skip: !enabled }, async () => {
  const f = await fixture()
  await f.enroll()
  const inventory = f.gateway.inventory.bind(f.gateway)
  const attest = f.repo.attest.bind(f.repo)
  f.repo.attest = async (...args) => {
    await attest(...args)
    f.gateway.inventory = async () => ({ ...await inventory(), serverPublicKey: randomBytes(32).toString('base64') })
  }
  await assert.rejects(f.revoke(), { code: 'revocation_pending' })
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoking')
  f.gateway.inventory = inventory
  await sleep(2200)
  await f.restart().recover()
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoked')
})

test('unrepresented live keys prevent a peerless device from completing', { skip: !enabled }, async () => {
  const f = await fixture()
  await f.gateway.enroll(f.id, f.key, '10.78.0.249')
  await assert.rejects(f.manager.revokeOnDeviceRemoval(f.uid, f.data, f.id), { code: 'revocation_manual_review' })
  assert.equal((await f.data.listDevices(f.uid))[0].status, 'active')
  assert.equal((await f.repo.authorizations(f.id))[0].device_allowed, false)
  await assert.rejects(f.enroll())
})

test('authenticated HTTP routes complete both scopes and replay without reopening sessions', { skip: !enabled }, async () => {
  const f = await fixture()
  const app = createApp({
    ...f.config, wireGuardDevicesEnabled: true, wireGuardSessionPersistenceEnabled: true,
  }, { deviceGateway: f.gateway })
  const server = app.listen(0, '127.0.0.1')
  try {
    await once(server, 'listening')
    const address = server.address()
    assert.ok(address && typeof address !== 'string')
    const post = async (path: string, payload = {}) => {
      const response = await fetch('http://127.0.0.1:' + address.port + '/api/v1/' + path, {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + f.accessToken, 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const body = await response.json()
      return { status: response.status, data: body.data }
    }
    const path = 'devices/' + f.id
    assert.equal((await post(path + '/wireguard', { public_key: f.key })).status, 201)
    const session = { device_id: f.id, idempotency_key: randomUUID() }
    const opened = await post('device-peer-sessions', session)
    assert.equal(opened.status, 201)
    for (const suffix of ['/wireguard/revoke', '/wireguard/revoke', '/revoke', '/revoke']) {
      const result = await post(path + suffix)
      assert.equal(result.status, 200)
      assert.equal(result.data.status, 'revoked')
      assert.equal((await f.gateway.inventory()).live.length, 0)
    }
    assert.equal((await f.repo.getLabSession(f.uid, opened.data.id))?.status, 'stopped')
    assert.equal((await post('device-peer-sessions', session)).status, 404)
  } finally {
    server.close()
    await once(server, 'close')
  }
})

test('two concurrent requests serialize and a stale session update cannot reopen the row', { skip: !enabled }, async () => {
  const f = await fixture()
  await f.enroll()
  const session = await f.start()
  const stale = await f.repo.getLabSession(f.uid, session.id)
  assert.ok(stale)
  const [first, second] = await Promise.all([f.revoke(), f.restart().revoke(f.uid, f.data, f.id)])
  assert.equal(first.id, second.id)
  assert.equal(first.status, 'revoked')
  assert.equal(second.status, 'revoked')
  await assert.rejects(f.repo.updateLabSession({ ...stale, status: 'connected' }))
  assert.equal((await f.repo.getLabSession(f.uid, session.id))?.status, 'stopped')
})

test('a second provisioner waits for revocation and cannot re-activate a key', { skip: !enabled }, async () => {
  const f = await fixture()
  await f.enroll()
  const original = f.gateway.remove.bind(f.gateway)
  let attempted: Promise<void> | undefined
  f.gateway.remove = async (device, key) => {
    attempted = assert.rejects(f.restart().enroll(f.uid, f.data, f.id, f.key))
    await original(device, key)
  }
  await f.revoke()
  assert.ok(attempted)
  await attempted
  assert.equal((await f.gateway.inventory()).live.length, 0)
})

test('an empty replacement server cannot attest for the enrolled gateway', { skip: !enabled }, async () => {
  const f = await fixture()
  await f.enroll()
  const inventory = f.gateway.inventory.bind(f.gateway)
  const replacement = randomBytes(32).toString('base64')
  f.gateway.inventory = async () => ({ serverPublicKey: replacement, live: [], stored: [] })
  await assert.rejects(f.revoke(), { code: 'revocation_pending' })
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoking')
  f.gateway.inventory = inventory
  await sleep(2200)
  await f.restart().recover()
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoked')
})

test('a widened request removes every target before recording one attestation per key', { skip: !enabled }, async () => {
  const f = await fixture()
  await f.enroll()
  const other = randomBytes(32).toString('base64')
  const { error } = await f.admin.rpc('begin_wireguard_peer_revocation', {
    p_user_id: f.uid, p_device_id: f.id, p_scope: 'peer', p_idempotency_key: randomUUID(),
    p_peer_id: null, p_public_key_snapshot: other,
  })
  if (error) throw error
  const inventory = f.gateway.inventory.bind(f.gateway)
  const remove = f.gateway.remove.bind(f.gateway)
  const attest = f.repo.attest.bind(f.repo)
  const proofs = new Set<string>()
  let otherLive = true
  f.gateway.inventory = async () => {
    const state = await inventory()
    if (otherLive) state.live.push({ publicKey: other, assignedIp: '10.78.0.251' })
    return state
  }
  f.gateway.remove = async (id, key) => {
    if (key === other) otherLive = false
    else await remove(id, key)
  }
  f.repo.attest = async (op, target, identity) => {
    assert.equal((await f.gateway.inventory()).live.length, 0)
    proofs.add(target.public_key_snapshot!)
    await attest(op, target, identity)
  }
  await f.manager.revokeOnDeviceRemoval(f.uid, f.data, f.id)
  assert.deepEqual(proofs, new Set([f.key, other]))
  assert.equal((await f.data.listDevices(f.uid))[0].status, 'revoked')
})

test('server key is never enrolled and a pinned gateway cannot be replaced in SQL', { skip: !enabled }, async () => {
  const f = await fixture()
  const { serverPublicKey } = await f.gateway.inventory()
  await assert.rejects(f.manager.enroll(f.uid, f.data, f.id, serverPublicKey), { code: 'invalid_request' })
  assert.equal(await f.repo.getPeer(f.uid, f.id), null)
  const { peer } = await f.enroll()
  const { error } = await f.admin.from('wireguard_device_peers')
    .update({ gateway_identity: 'wgdpdev0:' + 'a'.repeat(64) })
    .eq('id', peer.id)
  assert.equal(error?.code, '22000')
  await f.revoke()
})

test('restart with open shared lab verifies shutdown and lets only SQL close the session', { skip: !enabled }, async () => {
  const f = await fixture()
  await f.enroll()
  const id = randomUUID()
  const now = new Date().toISOString()
  await f.repo.createLabSession({
    id, user_id: f.uid, device_id: f.id, peer_id: null,
    gateway_mode: 'shared_lab', idempotency_key: randomUUID(), status: 'connected',
    baseline_rx_bytes: '0', baseline_tx_bytes: '0', rx_bytes: '0', tx_bytes: '0',
    last_handshake_at: now, last_observed_at: now, created_at: now, updated_at: now,
    started_at: now, stopped_at: null,
  })
  await f.repo.beginRevocation(f.uid, f.id)
  let live = true
  const shared = new UnconfiguredWireGuardGateway()
  shared.getSessionStatus = async () => ({
    available: true, status: live ? 'connected' : 'stopped', observedAt: now,
    handshakeAt: now, rxBytes: '0', txBytes: '0', totalBytes: '0',
    serverPublicKey: null, peerPublicKey: null, endpoint: null,
  })
  shared.stopSession = async () => { live = false }
  const lab = new LabSessionManager(shared, f.repo)
  const finalize = f.repo.finalize.bind(f.repo)
  f.repo.finalize = async op => {
    assert.equal(live, false)
    assert.notEqual((await f.repo.getLabSession(f.uid, id))?.status, 'stopped')
    return finalize(op)
  }
  await new DevicePeerManager(f.gateway, f.repo, undefined, lab).recover()
  assert.equal(live, false)
  assert.equal((await f.repo.getLabSession(f.uid, id))?.status, 'stopped')
  assert.equal((await f.repo.getPeer(f.uid, f.id))?.status, 'revoked')
})
