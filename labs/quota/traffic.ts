import { acceptedBytes, type AcceptedSource, type Slot } from './accepted.js'
import { limits } from './packet-limit.js'
import { load, persist } from './journal.js'
import { createHash } from 'node:crypto'
import { sql } from './postgres.js'

type Show = (field: 'transfer' | 'public-key' | 'peers') => string
type Target = { gateway: string; key: string }
type Binding = Target & { session: string; generation: string; slot?: Slot }
const fingerprint = (k: string) => createHash('sha256').update(k).digest('hex')
const ids = (b: Binding) => ({
  s: b.session,
  e: b.generation,
  // Keep the unit and address bound across reservation, recovery and closure.
  gw: fingerprint(b.slot === undefined ? b.gateway : 'ip-v1/' + limits[b.slot].ip + '/' + b.gateway),
  p: fingerprint(b.key),
})

function publicKey(value: string) {
  const bytes = Buffer.from(value, 'base64')
  if (bytes.length !== 32 || bytes.toString('base64') !== value || !bytes.some(Boolean)) {
    throw new Error('Invalid WireGuard public key')
  }
}

function read(show: Show, target: Target, field: 'transfer' | 'peers') {
  publicKey(target.key)
  publicKey(target.gateway)
  if (show('public-key') !== target.gateway) throw new Error('Unexpected gateway')
  const data = show(field)
  if (show('public-key') !== target.gateway) throw new Error('Gateway changed')
  return data === '' ? [] : data.split('\n')
}

export function readCounters(show: Show, target: Target) {
  const rows = new Map<string, { rx: string; tx: string }>()
  for (const line of read(show, target, 'transfer')) {
    const parts = line.split('\t')
    const [key, rx, tx] = parts
    publicKey(key)
    if (
      rows.has(key) ||
      parts.length !== 3 ||
      [rx, tx].some((v) => !/^(0|[1-9][0-9]{0,19})$/.test(v) || BigInt(v) > 18446744073709551615n)
    ) {
      throw new Error('Invalid counter snapshot')
    }
    rows.set(key, { rx, tx })
  }
  const pair = rows.get(target.key)
  if (!pair) throw new Error('Missing peer counters')
  return pair
}

function sample(b: Binding, source: Show | AcceptedSource) {
  if (b.slot === undefined && typeof source === 'function') return readCounters(source, b)
  if (b.slot !== undefined && typeof source !== 'function') return acceptedBytes(source, b, b.slot)
  throw Error('Meter source mismatch')
}

export async function reserve(b: Binding, owner: string, bytes: bigint, source: Show | AcceptedSource) {
  const base = sample(b, source)
  if (b.slot !== undefined && (BigInt(limits[b.slot].bytes) !== bytes || base.rx !== '0' || base.tx !== '0')) {
    throw Error('Expected a fresh IP quota matching the reservation')
  }
  return sql(
    `set role quota_control;
    select meter.reserve(:'u',:'s',:'gw',:'p',:'e',:'amount',:'rx',:'tx');`,
    { ...ids(b), ...base, u: owner, amount: bytes.toString() },
  )
}

export function measure(b: Binding, seq: bigint, source: Show | AcceptedSource, end = false) {
  const current = sample(b, source)
  const id = { ...ids(b), seq: seq.toString() }
  const stored = persist(id, { ...current, end: String(end) })
  return sender(id, stored.event)
}

// Retry the stored event without sampling newer counters or generating a new UUID.
export function resumeMeasurement(b: Binding, seq: bigint) {
  const id = { ...ids(b), seq: seq.toString() }
  return sender(id, load(id).event)
}

function sender(id: ReturnType<typeof ids> & { seq: string }, event: string) {
  return async () => {
    const params = load(id)
    if (params.event !== event) throw Error('Measurement changed')
    return sql(
      `set role quota_reader;
    select meter.observe(:'s',:'gw',:'p',:'e',:'event',:'seq',:'rx',:'tx',:'end');`,
      params,
    )
  }
}

// The disposable lab has one gateway writer. A shared gateway also needs a fenced lock.
export async function stopIfNeeded(b: Binding, show: Show, remove: (key: string) => void) {
  const binding = ids(b)
  const state = await sql(
    `set role quota_reader;
    select * from meter.pending(:'s',:'gw',:'p',:'e');`,
    binding,
  )
  const [status, seq] = state.split('|')
  if (status === 'active' || status === 'closed') return status
  if (status !== 'stop_required' || !/^[1-9][0-9]*$/.test(seq)) throw new Error('Unknown stop state')
  const present = () => {
    const keys = read(show, b, 'peers')
    keys.forEach(publicKey)
    if (new Set(keys).size !== keys.length) throw new Error('Duplicate peer')
    return keys.includes(b.key)
  }
  if (present()) remove(b.key)
  if (present()) throw new Error('Peer still live')
  return sql(
    `set role quota_reader;
    select meter.confirm_absent(:'s',:'gw',:'p',:'e',:'seq');`,
    { ...binding, seq },
  )
}
