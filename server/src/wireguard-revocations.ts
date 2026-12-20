import { createHash, randomUUID } from 'node:crypto'
import type { LabSessionManager } from './lab-sessions.js'
import { ApiError } from './errors.js'
import type { DeviceWireGuardGateway, GatewayInventory, LockedGateway } from './gateway-wsl-devices.js'
import type { Authorization, DeviceRepository, Revocation, Target, WireGuardDevicePeer } from './lab-contracts.js'

const pending = () => new ApiError(503, 'WireGuard revocation has not been verified yet.', 'revocation_pending')
const review = () => new ApiError(409, 'WireGuard inventory requires operator review.', 'revocation_manual_review')
export const validAddress = (ip: string) => /^10\.78\.0\.(?:[1-9]\d|1\d\d|2[0-4]\d|25[0-4])$/.test(ip)
export const validKey = (key: string) => /^[A-Za-z0-9+/]{43}=$/.test(key)
  && Buffer.from(key, 'base64').toString('base64') === key && key !== Buffer.alloc(32).toString('base64')

export function gatewayIdentity(server: string) {
  if (!validKey(server)) throw pending()
  return 'wgdpdev0:' + createHash('sha256').update(server).digest('hex')
}

function authorized(row: Authorization) {
  return row.device_allowed === true && row.peer_allowed === true && row.peer_status === 'active'
    && row.peer_id && row.public_key && validKey(row.public_key) && row.assigned_ip && validAddress(row.assigned_ip)
}

export async function requirePermission(
  repo: Pick<DeviceRepository, 'authorizations'>, peer: WireGuardDevicePeer, server?: string,
) {
  const rows = await repo.authorizations(peer.device_id)
  if (peer.status !== 'active' || !rows.some(row => authorized(row) && row.peer_id === peer.id
    && (server === undefined || row.gateway_identity === null || row.gateway_identity === gatewayIdentity(server))
    && row.device_id === peer.device_id && row.user_id === peer.user_id
    && row.public_key === peer.public_key && row.assigned_ip === peer.assigned_ip)) {
    throw new ApiError(409, 'WireGuard peer is not authorized.', 'peer_blocked')
  }
}

export async function activate(
  gateway: LockedGateway, repo: DeviceRepository, peer: WireGuardDevicePeer,
) {
  const { device_id: id, public_key: key, assigned_ip: ip } = peer
  const before = await gateway.inventory()
  if (before.serverPublicKey === key || before.stored.some(p =>
    p.deviceId === id ? p.revoked || p.publicKey !== key || p.assignedIp !== ip
      : p.publicKey === key || p.assignedIp === ip)
    || before.live.some(p => (p.publicKey === key) !== (p.assignedIp === ip))) throw review()
  await requirePermission(repo, peer, before.serverPublicKey)
  try {
    await gateway.enroll(id, key, ip)
    const after = await gateway.inventory()
    if (after.serverPublicKey !== before.serverPublicKey
      || !after.live.some(p => p.publicKey === key && p.assignedIp === ip)) {
      throw new ApiError(503, 'Peer installation was not verified.', 'gateway_peer_unconfirmed')
    }
    await requirePermission(repo, peer, after.serverPublicKey)
  } catch (error) {
    // A lost response must not turn a possibly successful install into unverified access.
    await gateway.detach(key)
    throw error
  }
}

function validateTargets(op: Revocation, rows: Target[]) {
  if (!rows.length || !op.lease_token || !op.lease_owner || op.status !== 'processing'
    || !Number.isSafeInteger(op.fencing_epoch) || !Number.isSafeInteger(op.scope_revision)
    || !(Date.parse(op.lease_expires_at ?? '') > Date.now())) throw pending()
  const keys = new Map<string, Target>()
  for (const row of rows) {
    if (row.operation_id !== op.id || row.device_id !== op.device_id || row.scope !== op.scope
      || row.lease_owner !== op.lease_owner || row.lease_token !== op.lease_token
      || row.lease_expires_at !== op.lease_expires_at
      || row.scope_revision !== op.scope_revision || row.fencing_epoch !== op.fencing_epoch) throw pending()
    if (row.target_is_ambiguous !== false) throw review()
    if (row.target_source === 'empty_inventory') {
      if (rows.length !== 1 || op.scope !== 'device' || row.target_id !== null || row.peer_id !== null
        || row.public_key_snapshot !== null || row.assigned_ip_snapshot !== null
        || row.captured_scope_revision !== null) throw review()
      continue
    }
    const key = row.public_key_snapshot
    const ip = row.assigned_ip_snapshot?.replace(/\/32$/, '')
    if (!['peer', 'request', 'ip_reservation'].includes(row.target_source)
      || !key || !validKey(key) || keys.has(key) || !row.target_id
      || !row.captured_scope_revision || row.captured_scope_revision > op.scope_revision
      || (ip ? !validAddress(ip) : row.target_source !== 'request' || row.peer_id !== null)) throw review()
    keys.set(key, row)
  }
  return keys
}

// Correlate every live key, including peers without a local directory, with SQL.
// Local tombstones are never proof of removal.
function verifyInventory(
  state: GatewayInventory, op: Revocation, targets: Map<string, Target>, rows: Authorization[],
  expectedServer?: string,
) {
  if (!validKey(state.serverPublicKey) || targets.has(state.serverPublicKey)
    || (expectedServer && state.serverPublicKey !== expectedServer)) throw pending()
  if (expectedServer && state.live.some(peer => targets.has(peer.publicKey))) throw pending()
  for (const peer of [...state.live, ...state.stored]) {
    const target = targets.get(peer.publicKey)
    const deviceId = 'deviceId' in peer ? peer.deviceId : undefined
    if (target) {
      if ((deviceId && deviceId !== op.device_id)
        || (target.assigned_ip_snapshot && target.assigned_ip_snapshot.replace(/\/32$/, '') !== peer.assignedIp)) {
        throw review()
      }
    } else if (!rows.some(row => row.public_key === peer.publicKey && row.assigned_ip === peer.assignedIp
      && (!deviceId || deviceId === row.device_id)
      && !(op.scope === 'device' && row.device_id === op.device_id))) {
      throw review()
    }
  }
}

export class RevocationWorker {
  private readonly worker = randomUUID()

  constructor(
    private readonly gateway: DeviceWireGuardGateway,
    private readonly repo: DeviceRepository,
    private readonly shared?: LabSessionManager,
  ) {}

  async request(userId: string, deviceId: string, peer?: WireGuardDevicePeer) {
    const begin = async () => {
      // An empty-inventory operation cannot finalize with an open shared lab session.
      if (!peer && this.shared && !await this.repo.getPeer(userId, deviceId)) {
        await this.shared.revokeDevice(userId, deviceId)
      }
      return this.repo.beginRevocation(userId, deviceId, peer)
    }
    let entered = false
    try {
      await this.gateway.exclusive(async locked => {
        entered = true
        const op = await begin()
        if (op.user_id !== userId || op.device_id !== deviceId || (!peer && op.scope !== 'device')) throw pending()
        if (op.status === 'manual_review') throw review()
        if (op.status === 'completed') {
          await this.reconcile(locked, false)
          return
        }
        if (!(await this.drain(locked, op.id))) throw pending()
      })
    } catch (error) {
      // WSL may be completely offline. Persist the intent even if no lock was acquired.
      if (!entered) {
        await begin()
        throw pending()
      }
      throw error
    }
  }

  async recover() {
    await this.gateway.exclusive(async locked => {
      await locked.resume()
      await this.drain(locked)
      await this.reconcile(locked, true)
    })
  }

  private async drain(gateway: LockedGateway, requested?: string) {
    // The queue is global. A claim is not necessarily for the current HTTP request.
    for (let count = 0; count < 8; count++) {
      const op = await this.repo.claim(this.worker)
      if (!op) break
      if (op.lease_owner !== this.worker) throw pending()
      try {
        await this.process(gateway, op)
        if (op.id === requested) return true
      } catch (error) {
        const manual = error instanceof ApiError && error.code === 'revocation_manual_review'
        // If the report itself fails, SQL will reclaim the expired lease.
        await this.repo.fail(op, manual ? 'inventory_conflict' : 'verification_incomplete', manual)
        if (op.id === requested) throw manual ? review() : pending()
      }
    }
    return false
  }

  private async process(gateway: LockedGateway, op: Revocation) {
    const targets = validateTargets(op, await this.repo.targets(op))
    const rows = await this.repo.authorizations()
    const initial = await gateway.inventory()
    verifyInventory(initial, op, targets, rows)
    const server = initial.serverPublicKey
    const identity = gatewayIdentity(server)
    for (const [key, target] of targets) {
      if (!target.peer_id) continue
      const row = rows.find(r => r.peer_id === target.peer_id && r.user_id === op.user_id
        && r.device_id === op.device_id && r.public_key === key)
      if (!row) throw review()
      if (row.gateway_identity === null) {
        // Legacy rows have no pin. Require corresponding local evidence as well as a live read.
        if (![...initial.stored, ...initial.live].some(p => p.publicKey === key && p.assignedIp === row.assigned_ip)) {
          throw review()
        }
      } else if (row.gateway_identity !== identity) throw pending()
    }
    if (op.scope === 'device') {
      const shared = (await this.repo.getOpenLabSessions('shared_lab')).filter(s => s.device_id === op.device_id)
      if (shared.length > 1 || (shared.length && (!this.shared || !targets.size))) throw pending()
      await this.shared?.stopForRevocation(op.user_id, op.device_id, shared[0])
    }
    for (const key of targets.keys()) await gateway.remove(op.device_id, key)
    verifyInventory(await gateway.inventory(), op, targets, rows, server)
    for (const target of targets.values()) await this.repo.attest(op, target, identity)
    // Re-read the complete kernel state after the network round trips, still under flock.
    verifyInventory(await gateway.inventory(), op, targets, rows, server)
    const result = await this.repo.finalize(op)
    if (result.id !== op.id || result.status !== 'completed') throw pending()
  }

  private async reconcile(gateway: LockedGateway, restore: boolean) {
    const rows = await this.repo.authorizations()
    const state = await gateway.inventory()
    const identity = gatewayIdentity(state.serverPublicKey)
    const matching = (key: string, ip: string) =>
      rows.find(row => authorized(row) && row.public_key === key && row.assigned_ip === ip
        && (row.gateway_identity === null || row.gateway_identity === identity))
    for (const live of state.live) {
      const row = matching(live.publicKey, live.assignedIp)
      if (!row || state.stored.some(p => p.publicKey === live.publicKey
        && (p.revoked || p.deviceId !== row.device_id || p.assignedIp !== row.assigned_ip))) {
        await gateway.detach(live.publicKey)
        const after = await gateway.inventory()
        if (after.serverPublicKey !== state.serverPublicKey
          || after.live.some(p => p.publicKey === live.publicKey)) throw pending()
      }
    }
    if (!restore) return
    for (const saved of state.stored) {
      if (saved.revoked || state.live.some(p => p.publicKey === saved.publicKey)) continue
      const row = matching(saved.publicKey, saved.assignedIp)
      if (!row || row.gateway_identity !== identity || row.device_id !== saved.deviceId) continue
      const peer = await this.repo.getPeer(row.user_id, row.device_id)
      if (peer?.id === row.peer_id) await activate(gateway, this.repo, peer)
    }
  }
}
