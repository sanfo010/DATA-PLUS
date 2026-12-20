import { randomUUID } from 'node:crypto'
import type {
  DeviceRepository, NewWireGuardDevicePeer, PersistentLabSession, Revocation, Target, WireGuardDevicePeer,
} from '../../src/lab-contracts.js'

export class MemoryDevices implements DeviceRepository {
  readonly identities = new Map<string, string>()
  readonly peers = new Map<string, WireGuardDevicePeer>()
  readonly sessions = new Map<string, PersistentLabSession>()
  operation?: Revocation
  attested = false
  async createPeer(input: NewWireGuardDevicePeer) {
    const peer = { ...input, created_at: new Date().toISOString(), revoked_at: null }
    this.identities.set(peer.id, input.gateway_identity)
    this.peers.set(peer.device_id, peer)
    return peer
  }
  async getPeer(userId: string, id: string) {
    const peer = this.peers.get(id)
    return peer?.user_id === userId ? peer : null
  }
  async listPeers(userId: string) {
    return [...this.peers.values()].filter(peer => peer.user_id === userId)
  }
  async authorizations(id?: string) {
    return [...this.peers.values()].filter(p => !id || p.device_id === id).map(p => ({
      ...p, gateway_identity: this.identities.get(p.id) ?? null, peer_id: p.id, peer_status: p.status, peer_allowed: p.status === 'active',
      device_allowed: p.status !== 'revoking',
    }))
  }
  async reserve() { return '10.78.0.' + (10 + this.peers.size) }
  async beginRevocation(userId: string, id: string, peer?: WireGuardDevicePeer) {
    if (this.operation) return this.operation
    this.peers.get(id)!.status = 'revoking'
    this.operation = {
      id: randomUUID(), user_id: userId, device_id: id, scope: peer ? 'peer' : 'device',
      status: 'pending', scope_revision: 1, fencing_epoch: 0, lease_token: null,
      lease_owner: null, lease_expires_at: null,
    }
    return this.operation
  }
  async claim(worker: string) {
    const op = this.operation
    if (!op || !['pending', 'retryable'].includes(op.status)) return null
    this.attested = false
    this.operation = {
      ...op, status: 'processing', fencing_epoch: op.fencing_epoch + 1,
      lease_owner: worker, lease_token: randomUUID(), lease_expires_at: new Date(Date.now() + 90000).toISOString(),
    }
    return this.operation
  }
  async targets(op: Revocation): Promise<Target[]> {
    const p = this.peers.get(op.device_id)!
    return [{
      ...op, operation_id: op.id, target_id: randomUUID(), peer_id: p.id, public_key_snapshot: p.public_key,
      assigned_ip_snapshot: p.assigned_ip, target_source: 'peer', captured_scope_revision: 1,
      target_is_ambiguous: false,
    }]
  }
  async attest() { this.attested = true }
  async finalize(op: Revocation) {
    if (!this.attested) throw new Error('Missing proof')
    const peer = this.peers.get(op.device_id)!
    peer.status = 'revoked'
    peer.revoked_at = new Date().toISOString()
    for (const row of this.sessions.values()) if (row.peer_id === peer.id) row.status = 'stopped'
    this.operation = { ...op, status: 'completed' }
    return this.operation
  }
  async fail(op: Revocation, _code: string, manual: boolean) {
    this.operation = { ...op, status: manual ? 'manual_review' : 'retryable' }
  }
  async beginDeviceSession(peer: WireGuardDevicePeer, key: string) {
    const now = new Date().toISOString()
    const row: PersistentLabSession = {
      id: randomUUID(), user_id: peer.user_id, device_id: peer.device_id, peer_id: peer.id,
      gateway_mode: 'device_peer', idempotency_key: key, status: 'connecting',
      baseline_rx_bytes: '0', baseline_tx_bytes: '0', rx_bytes: '0', tx_bytes: '0',
      last_handshake_at: null, last_observed_at: null, created_at: now, updated_at: now,
      started_at: null, stopped_at: null,
    }
    await this.createLabSession(row)
    return row
  }
  async findLabSessionByIdempotency(userId: string, key: string) {
    return [...this.sessions.values()].find(item => item.user_id === userId && item.idempotency_key === key) ?? null
  }
  async getLabSession(userId: string, id: string) {
    const row = this.sessions.get(id)
    return row?.user_id === userId ? row : null
  }
  async createLabSession(row: PersistentLabSession) { this.sessions.set(row.id, { ...row }) }
  async updateLabSession(row: PersistentLabSession) { this.sessions.set(row.id, { ...row }) }
  async getOpenLabSessions(mode: PersistentLabSession['gateway_mode']) {
    return [...this.sessions.values()].filter(s => s.gateway_mode === mode && !['stopped', 'failed'].includes(s.status))
  }
}
