export type LabSessionStatus =
  | 'requested'
  | 'authorized'
  | 'connecting'
  | 'connected'
  | 'interrupted'
  | 'stopping'
  | 'stopped'
  | 'failed'

export type WireGuardDevicePeer = {
  id: string
  user_id: string
  device_id: string
  key_version: number
  public_key: string
  assigned_ip: string
  status: 'active' | 'revoking' | 'revoked'
  created_at: string
  revoked_at: string | null
}

export type PersistentLabSession = {
  id: string
  user_id: string
  device_id: string
  peer_id: string | null
  gateway_mode: 'shared_lab' | 'device_peer'
  idempotency_key: string
  status: LabSessionStatus
  baseline_rx_bytes: string
  baseline_tx_bytes: string
  rx_bytes: string
  tx_bytes: string
  last_handshake_at: string | null
  last_observed_at: string | null
  created_at: string
  updated_at: string
  started_at: string | null
  stopped_at: string | null
}

export type NewWireGuardDevicePeer = Omit<WireGuardDevicePeer, 'created_at' | 'revoked_at'> & {
  gateway_identity: string
}

export interface LabRepository {
  createPeer(peer: NewWireGuardDevicePeer): Promise<WireGuardDevicePeer>
  getPeer(userId: string, deviceId: string): Promise<WireGuardDevicePeer | null>
  listPeers(userId: string): Promise<WireGuardDevicePeer[]>
  findLabSessionByIdempotency(userId: string, key: string): Promise<PersistentLabSession | null>
  getLabSession(userId: string, sessionId: string): Promise<PersistentLabSession | null>
  createLabSession(session: PersistentLabSession): Promise<void>
  updateLabSession(session: PersistentLabSession): Promise<void>
  getOpenLabSessions(gatewayMode: PersistentLabSession['gateway_mode']): Promise<PersistentLabSession[]>
}

export type Authorization = {
  device_id: string
  user_id: string
  peer_id: string | null
  public_key: string | null
  assigned_ip: string | null
  gateway_identity: string | null
  peer_status: WireGuardDevicePeer['status'] | null
  device_allowed: boolean
  peer_allowed: boolean
}

export type Revocation = {
  id: string
  user_id: string
  device_id: string
  scope: 'peer' | 'device'
  status: 'pending' | 'processing' | 'retryable' | 'manual_review' | 'completed'
  scope_revision: number
  fencing_epoch: number
  lease_owner: string | null
  lease_token: string | null
  lease_expires_at: string | null
}

export type Target = Omit<Revocation, 'id' | 'status' | 'user_id'> & {
  operation_id: string
  target_id: string | null
  peer_id: string | null
  public_key_snapshot: string | null
  assigned_ip_snapshot: string | null
  target_source: 'request' | 'ip_reservation' | 'peer' | 'empty_inventory'
  captured_scope_revision: number | null
  target_is_ambiguous: boolean
}

export interface DeviceRepository extends LabRepository {
  authorizations(deviceId?: string): Promise<Authorization[]>
  reserve(deviceId: string, publicKey: string): Promise<string>
  beginDeviceSession(peer: WireGuardDevicePeer, key: string): Promise<PersistentLabSession>
  beginRevocation(userId: string, deviceId: string, peer?: WireGuardDevicePeer): Promise<Revocation>
  claim(worker: string): Promise<Revocation | null>
  targets(operation: Revocation): Promise<Target[]>
  attest(operation: Revocation, target: Target, gateway: string): Promise<void>
  finalize(operation: Revocation): Promise<Revocation>
  fail(operation: Revocation, code: string, manual: boolean): Promise<void>
}
