import { randomUUID } from 'node:crypto'
import { createClient, type SupabaseClient } from '@supabase/supabase-js'
import type { ServerConfig } from './config.js'
import type {
  Authorization,
  DeviceRepository,
  Revocation,
  Target,
  NewWireGuardDevicePeer,
  PersistentLabSession,
  WireGuardDevicePeer,
} from './lab-contracts.js'
import { ApiError, DatabaseOperationError } from './errors.js'

const serviceAuth = {
  autoRefreshToken: false,
  detectSessionInUrl: false,
  persistSession: false,
}

const PEER_COLUMNS = 'id,user_id,device_id,key_version,public_key,assigned_ip,status,created_at,revoked_at'
const SESSION_COLUMNS = 'id,user_id,device_id,peer_id,gateway_mode,idempotency_key,status,baseline_rx_bytes,baseline_tx_bytes,rx_bytes,tx_bytes,last_handshake_at,last_observed_at,created_at,updated_at,started_at,stopped_at'
const OPEN_STATUSES = ['requested', 'authorized', 'connecting', 'connected', 'interrupted', 'stopping']

function raiseDatabaseError(error: { code?: string; message: string }): never {
  throw new DatabaseOperationError(error.code, error.message)
}

function parseRow<T>(value: unknown): T {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new ApiError(502, 'The lab data service returned an invalid response.', 'upstream_invalid_response')
  }
  return value as T
}

function parsePeer(row: unknown) {
  const peer = parseRow<WireGuardDevicePeer>(row)
  return { ...peer, assigned_ip: peer.assigned_ip.replace(/\/32$/, '') }
}

export class SupabaseLabRepository implements DeviceRepository {
  private readonly client: SupabaseClient

  constructor(config: ServerConfig) {
    if (!config.supabaseServiceRoleKey) {
      throw new Error('SUPABASE_SERVICE_ROLE_KEY is required for persistent WireGuard lab data.')
    }
    this.client = createClient(config.supabaseUrl, config.supabaseServiceRoleKey, {
      auth: serviceAuth,
      global: { fetch: (url, init) => fetch(url, { ...init, signal: AbortSignal.timeout(12_000) }) },
    })
  }

  async createPeer(peer: NewWireGuardDevicePeer): Promise<WireGuardDevicePeer> {
    const { data, error } = await this.client
      .from('wireguard_device_peers')
      .insert(peer)
      .select(PEER_COLUMNS)
      .single()
    if (error) raiseDatabaseError(error)
    return parsePeer(data)
  }

  async getPeer(userId: string, deviceId: string): Promise<WireGuardDevicePeer | null> {
    const { data, error } = await this.client
      .from('wireguard_device_peers')
      .select(PEER_COLUMNS)
      .eq('user_id', userId)
      .eq('device_id', deviceId)
      .order('key_version', { ascending: false })
      .limit(1)
      .maybeSingle()
    if (error) raiseDatabaseError(error)
    return data ? parsePeer(data) : null
  }

  async listPeers(userId: string): Promise<WireGuardDevicePeer[]> {
    const { data, error } = await this.client
      .from('wireguard_device_peers')
      .select(PEER_COLUMNS)
      .eq('user_id', userId)
      .order('created_at', { ascending: false })
    if (error) raiseDatabaseError(error)
    return data.map(parsePeer)
  }

  private async rpc(name: string, args: Record<string, unknown>) {
    const { data, error } = await this.client.rpc(name, args)
    if (error) raiseDatabaseError(error)
    return data
  }

  private async row<T>(name: string, args: Record<string, unknown>): Promise<T> {
    const data = await this.rpc(name, args)
    return parseRow<T>(Array.isArray(data) && data.length === 1 ? data[0] : data)
  }

  async authorizations(deviceId?: string): Promise<Authorization[]> {
    const data = await this.rpc('get_wireguard_gateway_inventory', { p_device_id: deviceId ?? null })
    if (!Array.isArray(data)) throw new Error('Missing WireGuard inventory.')
    return data.map(parseRow<Authorization>)
  }

  async reserve(deviceId: string, publicKey: string): Promise<string> {
    const address = await this.rpc('reserve_wireguard_device_peer', {
      p_device_id: deviceId, p_public_key: publicKey,
    })
    if (typeof address !== 'string') throw new Error('Missing reserved address.')
    return address.replace(/\/32$/, '')
  }

  async beginDeviceSession(peer: WireGuardDevicePeer, key: string) {
    return this.row<PersistentLabSession>('begin_device_peer_session', {
      p_user_id: peer.user_id, p_device_id: peer.device_id, p_peer_id: peer.id, p_idempotency_key: key,
    })
  }

  async beginRevocation(userId: string, deviceId: string, peer?: WireGuardDevicePeer) {
    // A key version and a device each have a permanent UUID and can only be revoked once.
    return this.row<Revocation>('begin_wireguard_peer_revocation', {
      p_user_id: userId, p_device_id: deviceId, p_scope: peer ? 'peer' : 'device',
      p_idempotency_key: peer?.id ?? deviceId,
      p_peer_id: peer?.id ?? null, p_public_key_snapshot: peer?.public_key ?? null,
    })
  }

  async claim(worker: string) {
    const rows = await this.rpc('claim_wireguard_peer_revocations', {
      p_worker_id: worker, p_lease_seconds: 90, p_batch_size: 1,
    })
    if (!Array.isArray(rows) || rows.length > 1) throw new Error('Invalid claim response.')
    return rows.length ? parseRow<Revocation>(rows[0]) : null
  }

  private lease(op: Revocation) {
    return {
      p_operation_id: op.id, p_lease_token: op.lease_token,
      p_fencing_epoch: op.fencing_epoch, p_scope_revision: op.scope_revision,
    }
  }

  async targets(op: Revocation): Promise<Target[]> {
    const rows = await this.rpc('get_wireguard_peer_revocation_targets_v2', this.lease(op))
    if (!Array.isArray(rows)) throw new Error('Missing revocation targets.')
    return rows.map(parseRow<Target>)
  }

  async attest(op: Revocation, target: Target, gateway: string) {
    await this.row('record_wireguard_peer_revocation_target_attestation', {
      ...this.lease(op), p_verification_id: randomUUID(), p_target_id: target.target_id,
      p_public_key_snapshot: target.public_key_snapshot, p_verification_result: 'peer_absent',
      p_gateway_identity: gateway,
    })
  }

  async finalize(op: Revocation) {
    return this.row<Revocation>('finalize_wireguard_peer_revocation', this.lease(op))
  }

  async fail(op: Revocation, code: string, manual: boolean) {
    await this.row('record_wireguard_peer_revocation_failure', {
      ...this.lease(op), p_error_code: code, p_retry_after_seconds: 2, p_manual_review: manual,
    })
  }

  async findLabSessionByIdempotency(
    userId: string,
    key: string,
  ): Promise<PersistentLabSession | null> {
    const { data, error } = await this.client
      .from('vpn_lab_sessions')
      .select(SESSION_COLUMNS)
      .eq('user_id', userId)
      .eq('idempotency_key', key)
      .maybeSingle()
    if (error) raiseDatabaseError(error)
    return data
  }

  async createLabSession(session: PersistentLabSession): Promise<void> {
    const { error } = await this.client.from('vpn_lab_sessions').insert(session)
    if (error) raiseDatabaseError(error)
  }

  async getLabSession(userId: string, sessionId: string): Promise<PersistentLabSession | null> {
    const { data, error } = await this.client
      .from('vpn_lab_sessions')
      .select(SESSION_COLUMNS)
      .eq('id', sessionId)
      .eq('user_id', userId)
      .maybeSingle()
    if (error) raiseDatabaseError(error)
    return data
  }

  async updateLabSession(session: PersistentLabSession): Promise<void> {
    const { error } = await this.client
      .from('vpn_lab_sessions')
      .update({
        status: session.status,
        baseline_rx_bytes: session.baseline_rx_bytes,
        baseline_tx_bytes: session.baseline_tx_bytes,
        rx_bytes: session.rx_bytes,
        tx_bytes: session.tx_bytes,
        last_handshake_at: session.last_handshake_at,
        last_observed_at: session.last_observed_at,
        updated_at: session.updated_at,
        started_at: session.started_at,
        stopped_at: session.stopped_at,
      })
      .eq('id', session.id)
      .eq('user_id', session.user_id)
      .in('status', OPEN_STATUSES)
      .select('id')
      .single()
    if (error) raiseDatabaseError(error)
  }

  async getOpenLabSessions(
    gatewayMode: PersistentLabSession['gateway_mode'],
  ): Promise<PersistentLabSession[]> {
    const { data, error } = await this.client
      .from('vpn_lab_sessions')
      .select(SESSION_COLUMNS)
      .eq('gateway_mode', gatewayMode)
      .in('status', OPEN_STATUSES)
      .order('created_at', { ascending: true })
    if (error) raiseDatabaseError(error)
    return data
  }
}
