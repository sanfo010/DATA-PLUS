import { createInterface } from 'node:readline'
import { execFile, spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import { promisify } from 'node:util'
import { resolve } from 'node:path'
import { ApiError } from './errors.js'
import { validAddress, validKey } from './wireguard-revocations.js'

const execFileAsync = promisify(execFile)
const wireGuardCounterMax = 18_446_744_073_709_551_615n

export type LocalWireGuardPeer = {
  deviceId: string
  publicKey: string
  assignedIp: string
  status: 'active' | 'revoked'
  interfaceLoaded: boolean
  createdAt: string
  handshakeAt: string | null
  rxBytes: string | null
  txBytes: string | null
  serverPublicKey: string | null
  listenPort: number | null
}

export type GatewayInventory = {
  serverPublicKey: string
  live: Array<{ publicKey: string; assignedIp: string }>
  stored: Array<{ deviceId: string; publicKey: string; assignedIp: string; revoked: boolean }>
}

export interface LockedGateway {
  resume(): Promise<void>
  setup(): Promise<void>
  inventory(): Promise<GatewayInventory>
  enroll(deviceId: string, key: string, address: string): Promise<void>
  remove(deviceId: string, key: string): Promise<void>
  detach(key: string): Promise<void>
}

export interface DeviceWireGuardGateway {
  exclusive<T>(work: (gateway: LockedGateway) => Promise<T>): Promise<T>
  getDeviceStatus(deviceId: string): Promise<LocalWireGuardPeer | null>
}

function unavailable() {
  return new ApiError(503, 'The local device gateway could not be verified.', 'gateway_unavailable')
}

function parseInventory(lines: string[]): GatewayInventory {
  const [kind, serverPublicKey, ...rest] = (lines.shift() ?? '').split(' ')
  if (kind !== 'server' || !validKey(serverPublicKey) || rest.length) throw unavailable()
  const state: GatewayInventory = { serverPublicKey, live: [], stored: [] }
  for (const line of lines) {
    const fields = line.split(' ')
    if (fields[0] === 'live' && fields.length === 3) {
      const [, publicKey, assignedIp] = fields
      if (!validKey(publicKey) || !validAddress(assignedIp)
        || state.live.some(p => p.publicKey === publicKey || p.assignedIp === assignedIp)) throw unavailable()
      state.live.push({ publicKey, assignedIp })
    } else if (fields[0] === 'stored' && fields.length === 5) {
      const [, deviceId, publicKey, assignedIp, flag] = fields
      if (!uuid.test(deviceId) || !validKey(publicKey) || !validAddress(assignedIp)
        || !['0', '1'].includes(flag) || state.stored.some(p => p.deviceId === deviceId)) throw unavailable()
      state.stored.push({ deviceId, publicKey, assignedIp, revoked: flag === '1' })
    } else throw unavailable()
  }
  return state
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i

// The subprocess holds flock across the final live read and the SQL transaction.
// stdin closing also releases the lock if the API process crashes.
export async function withGatewayControl<T>(
  child: ChildProcessWithoutNullStreams, work: (gateway: LockedGateway) => Promise<T>,
): Promise<T> {
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity })
  const reader = lines[Symbol.asyncIterator]()
  child.on('error', () => lines.close())
  child.stdin.on('error', () => lines.close())
  child.stderr.resume()
  async function read() {
    let timer: NodeJS.Timeout | undefined
    try {
      const result = await Promise.race([
        reader.next(),
        new Promise<never>((_, reject) => { timer = setTimeout(() => reject(unavailable()), 35_000) }),
      ])
      if (result.done || result.value.length > 512) throw unavailable()
      return result.value
    } finally {
      clearTimeout(timer)
    }
  }
  async function command(message: string) {
    if (!child.stdin.writable || child.exitCode !== null) throw unavailable()
    child.stdin.write(message + '\n')
    const output: string[] = []
    for (;;) {
      const line = await read()
      if (line === 'OK') return output
      if (output.length >= 1024) throw unavailable()
      output.push(line)
    }
  }
  try {
    if (await read() !== 'READY') throw unavailable()
    return await work({
      async resume() { await command('resume') },
      async setup() { await command('setup') },
      async inventory() { return parseInventory(await command('inventory')) },
      async enroll(id, key, address) {
        if (!uuid.test(id) || !validKey(key) || !validAddress(address)) throw unavailable()
        await command(['enroll', id, key, address].join(' '))
      },
      async remove(id, key) {
        if (!uuid.test(id) || !validKey(key)) throw unavailable()
        await command(['remove', id, key].join(' '))
      },
      async detach(key) {
        if (!validKey(key)) throw unavailable()
        await command('detach ' + key)
      },
    })
  } finally {
    child.stdin.end()
    lines.close()
  }
}

export class LocalWslDeviceGateway implements DeviceWireGuardGateway {
  private readonly scriptDirectory: string

  constructor(scriptDirectory = resolve(process.cwd(), 'scripts')) {
    const resolved = resolve(scriptDirectory)
    const match = resolved.match(/^([A-Za-z]):\\(.*)$/)
    if (!match) throw new Error('The local laboratory script directory must be on a Windows drive.')
    this.scriptDirectory = `/mnt/${match[1].toLowerCase()}/${match[2].replaceAll('\\', '/')}`
  }

  async exclusive<T>(work: (gateway: LockedGateway) => Promise<T>) {
    return withGatewayControl(spawn('wsl.exe', [
      '--distribution', 'Ubuntu', '--user', 'root', '--exec', 'bash',
      this.scriptDirectory + '/wg-device-control.sh',
    ], { windowsHide: true }), work)
  }

  async getDeviceStatus(deviceId: string): Promise<LocalWireGuardPeer | null> {
    this.requireUuid(deviceId)
    const fields = this.parseFields(await this.runStatus(deviceId))
    if (fields.get('found') === '0') return null
    const status = fields.get('status')
    const interfaceLoadedField = fields.get('interface_loaded')
    if (
      fields.get('device_id') !== deviceId
      || (status !== 'active' && status !== 'revoked')
      || (interfaceLoadedField !== '0' && interfaceLoadedField !== '1')
      || !this.isPublicKey(fields.get('public_key'))
      || !this.isAssignedIp(fields.get('assigned_ip'))
      || !fields.get('created_at')
    ) {
      throw new ApiError(502, 'The device gateway returned invalid peer status.', 'gateway_invalid_response')
    }
    const handshakeSeconds = this.integer(fields.get('handshake_seconds'))
    const interfaceLoaded = interfaceLoadedField === '1'
    const rxBytes = interfaceLoaded ? this.integer(fields.get('rx_bytes')) : null
    const txBytes = interfaceLoaded ? this.integer(fields.get('tx_bytes')) : null
    return {
      deviceId,
      publicKey: fields.get('public_key')!,
      assignedIp: fields.get('assigned_ip')!,
      status,
      interfaceLoaded,
      createdAt: fields.get('created_at')!,
      handshakeAt: handshakeSeconds === '0'
        ? null
        : new Date(Number(handshakeSeconds) * 1000).toISOString(),
      rxBytes,
      txBytes,
      serverPublicKey: this.isPublicKey(fields.get('server_public_key'))
        ? fields.get('server_public_key')!
        : null,
      listenPort: this.port(fields.get('listen_port')),
    }
  }

  private async runStatus(deviceId: string): Promise<string> {
    const scriptPath = this.scriptDirectory + '/status-wg-device.sh'
    try {
      const { stdout } = await execFileAsync(
        'wsl.exe',
        ['--distribution', 'Ubuntu', '--user', 'root', '--exec', 'bash', scriptPath, deviceId],
        { windowsHide: true, timeout: 30_000, maxBuffer: 64 * 1024 },
      )
      return stdout.trim()
    } catch {
      throw new ApiError(503, 'The local WSL device gateway could not be controlled.', 'gateway_unavailable')
    }
  }

  private parseFields(output: string): Map<string, string> {
    return new Map(output.split(/\r?\n/).map((line) => {
      const separator = line.indexOf('=')
      return separator < 0
        ? [line, '']
        : [line.slice(0, separator), line.slice(separator + 1)]
    }))
  }

  private integer(value: string | undefined): string {
    if (!value || !/^(0|[1-9]\d{0,39})$/.test(value)) {
      throw new ApiError(502, 'The device gateway returned invalid counters.', 'gateway_invalid_response')
    }
    if (BigInt(value) > wireGuardCounterMax) {
      throw new ApiError(502, 'The device gateway returned an out-of-range counter.', 'gateway_invalid_response')
    }
    return value
  }

  private isPublicKey(value: string | undefined): value is string {
    return Boolean(value && validKey(value))
  }

  private isAssignedIp(value: string | undefined): value is string {
    return Boolean(value && validAddress(value))
  }

  private port(value: string | undefined): number | null {
    if (!value || !/^[1-9]\d{0,4}$/.test(value)) return null
    const port = Number(value)
    return port <= 65535 ? port : null
  }

  private requireUuid(value: string): void {
    if (!uuid.test(value)) throw new ApiError(400, 'deviceId must be a UUID.', 'invalid_request')
  }
}
