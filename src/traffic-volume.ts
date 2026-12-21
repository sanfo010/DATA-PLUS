// Measurements are octets. Never convert an already rounded JSON number to a precise count.
function count(value: unknown): bigint | null {
  if (typeof value === 'number') return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : null
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(value)) return null
  const n = BigInt(value)
  return n <= 2n * ((1n << 64n) - 1n) ? n : null
}

export function formatExactBytes(value: unknown) {
  const n = count(value)
  if (n === null) return 'Indisponible'
  return n.toLocaleString('fr-FR') + (n > 1n ? ' octets' : ' octet')
}

export function formatBytes(value: unknown) {
  const n = count(value)
  if (n === null || n < 1024n) return formatExactBytes(value)
  const units = ['Kio', 'Mio', 'Gio', 'Tio', 'Pio', 'Eio']
  let unit = 0
  let divisor = 1024n
  while (unit < units.length - 1 && n >= divisor * 1024n) {
    divisor *= 1024n
    unit++
  }
  // Truncate for the compact view so a remainder never rounds up to a full unit.
  const scaled = (n * 100n) / divisor
  const fractional = String(scaled % 100n)
    .padStart(2, '0')
    .replace(/0+$/, '')
  return String(scaled / 100n) + (fractional ? ',' + fractional : '') + ' ' + units[unit]
}

export function sessionHasProof(row: {
  reserved_bytes: unknown
  started_at: string | null
  gateway_verified_at: string | null
}) {
  return (
    (count(row.reserved_bytes) ?? 0n) > 0n &&
    typeof row.started_at === 'string' &&
    typeof row.gateway_verified_at === 'string' &&
    Date.parse(row.gateway_verified_at) >= Date.parse(row.started_at)
  )
}

// Mirror the lab controller's 180 s freshness window and 30 s clock skew.
// This is presentation only. No client-side observation grants VPN access.
const fresh = (age: number) => age >= -30000 && age <= 180000

export function labHasRecentHandshake(
  row: { last_handshake_at: string | null; observed_at: string },
  now = Date.now(),
) {
  if (typeof row.last_handshake_at !== 'string' || typeof row.observed_at !== 'string') return false
  const observed = Date.parse(row.observed_at)
  const handshake = Date.parse(row.last_handshake_at)
  return fresh(now - observed) && fresh(observed - handshake) && fresh(now - handshake)
}

type LabGateway = {
  available: boolean
  status: string
  observedAt: string
  handshakeAt: string | null
}

export function gatewayReady(gateway: LabGateway | null, now = Date.now()) {
  return (
    gateway?.available === true &&
    ['stopped', 'connected', 'interrupted'].includes(gateway.status) &&
    typeof gateway.observedAt === 'string' &&
    fresh(now - Date.parse(gateway.observedAt))
  )
}

export function labConnected(
  session: { status: string; last_handshake_at: string | null; observed_at: string },
  gateway: LabGateway | null,
  now = Date.now(),
) {
  return (
    session.status === 'connected' &&
    gateway?.available === true &&
    gateway.status === 'connected' &&
    labHasRecentHandshake(session, now) &&
    labHasRecentHandshake({ last_handshake_at: gateway.handshakeAt, observed_at: gateway.observedAt }, now)
  )
}

export function labStopConfirmed(
  session: { id: string; status: string; stopped_at: string | null; observed_at: string },
  gateway: LabGateway | null,
  expectedId: string,
  now = Date.now(),
) {
  if (
    session.id !== expectedId ||
    session.status !== 'stopped' ||
    gateway?.available !== true ||
    gateway.status !== 'stopped' ||
    typeof session.stopped_at !== 'string' ||
    typeof session.observed_at !== 'string' ||
    typeof gateway.observedAt !== 'string'
  )
    return false
  const stopped = Date.parse(session.stopped_at)
  const observed = Date.parse(session.observed_at)
  const checked = Date.parse(gateway.observedAt)
  // The second gateway request is made after the stop operation.
  return stopped <= observed && observed <= checked && fresh(now - stopped) && fresh(now - checked)
}
