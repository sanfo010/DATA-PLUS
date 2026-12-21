import test from 'node:test'
import assert from 'node:assert/strict'
import {
  formatBytes,
  formatExactBytes,
  labHasRecentHandshake,
  labConnected,
  gatewayReady,
  labStopConfirmed,
  sessionHasProof,
} from '../src/traffic-volume.js'

test('small positive samples never look like a zero volume', () => {
  assert.equal(formatBytes(0), '0 octet')
  assert.equal(formatBytes(1), '1 octet')
  assert.equal(formatBytes(64), '64 octets')
  assert.equal(formatBytes(1024), '1 Kio')
  assert.equal(formatBytes(1536), '1,5 Kio')
  assert.equal(formatBytes(1048576), '1 Mio')
  assert.equal(formatBytes(1073741824), '1 Gio')
})

test('exact count survives the JSON number boundary and rejects invalid counters', () => {
  assert.equal(formatExactBytes('9223372036854775807').replace(/\s/g, ''), '9223372036854775807octets')
  for (const x of [-1, '01', 0.7, Number.NaN, 2 ** 53, '10000000000000000000000', '1e4', undefined, null]) {
    assert.equal(formatBytes(x), 'Indisponible')
    assert.equal(formatExactBytes(x), 'Indisponible')
  }
})

test('a verified session needs a start, a nonzero reservation and a valid date', () => {
  const row = {
    reserved_bytes: 64,
    started_at: '2026-01-04T01:00:00Z',
    gateway_verified_at: '2026-01-04T01:00:01Z',
  }
  assert.equal(sessionHasProof(row), true)
  for (const fields of [
    { reserved_bytes: 0 },
    { reserved_bytes: NaN },
    { started_at: null },
    { gateway_verified_at: null },
    { gateway_verified_at: 'nonsense' },
    { gateway_verified_at: '2025-12-31T22:00:00Z' },
  ]) {
    assert.equal(sessionHasProof({ ...row, ...fields }), false)
  }
})

test('a connected lab response with a missing, old or future handshake is unverified', () => {
  const observed_at = '2026-01-02T00:03:01Z'
  const now = Date.parse(observed_at)
  for (const last_handshake_at of [null, 'bad', '2026-01-02T00:00:00Z', '2026-01-02T00:03:32Z']) {
    assert.equal(labHasRecentHandshake({ last_handshake_at, observed_at }, now), false)
  }
  assert.equal(labHasRecentHandshake({ last_handshake_at: observed_at, observed_at }, now + 180001), false)
  assert.equal(labHasRecentHandshake({ last_handshake_at: '2026-01-02T00:02:30Z', observed_at }, now), true)
})

test('both live observations must confirm the tunnel, then expire without an API call', () => {
  const stamp = '2026-01-02T00:03:01Z'
  const now = Date.parse(stamp)
  const peer = { status: 'connected', last_handshake_at: stamp, observed_at: stamp }
  const gateway = { available: true, status: 'connected', observedAt: stamp, handshakeAt: stamp }
  assert.equal(labConnected(peer, gateway, now + 180000), true)
  assert.equal(labConnected(peer, gateway, now + 180001), false)
  assert.equal(labConnected(peer, null, now), false)
  assert.equal(labConnected({ ...peer, status: 'interrupted' }, gateway, now), false)
  for (const patch of [
    { available: false },
    { status: 'interrupted' },
    { handshakeAt: null },
    { handshakeAt: '2026-01-02T00:00:00Z' },
    { observedAt: 'invalid' },
  ]) {
    assert.equal(labConnected(peer, { ...gateway, ...patch }, now), false)
  }
})

test('an old or contradictory stop result cannot confirm the current session stopped', () => {
  const stamp = '2026-01-02T00:03:01Z'
  const now = Date.parse(stamp)
  const peer = { id: 'one', status: 'stopped', stopped_at: stamp, observed_at: stamp }
  const gateway = { available: true, status: 'stopped', observedAt: stamp, handshakeAt: null }
  assert.equal(labStopConfirmed(peer, gateway, 'one', now), true)
  assert.equal(labStopConfirmed(peer, gateway, 'two', now), false)
  assert.equal(labStopConfirmed(peer, gateway, 'one', now + 180001), false)
  assert.equal(labStopConfirmed({ ...peer, stopped_at: null }, gateway, 'one', now), false)
  assert.equal(labStopConfirmed({ ...peer, status: 'stopping' }, gateway, 'one', now), false)
  assert.equal(labStopConfirmed(peer, { ...gateway, status: 'connected' }, 'one', now), false)
  assert.equal(labStopConfirmed(peer, { ...gateway, available: false }, 'one', now), false)
  assert.equal(labStopConfirmed(peer, { ...gateway, observedAt: '2026-01-02T00:02:49Z' }, 'one', now), false)
})

test('a stale availability check cannot keep the gateway available for a new session', () => {
  const observedAt = '2026-01-02T00:03:01Z'
  const now = Date.parse(observedAt)
  const stopped = { available: true, status: 'stopped', observedAt, handshakeAt: null }
  assert.equal(gatewayReady(stopped, now), true)
  assert.equal(gatewayReady(stopped, now + 180001), false)
  assert.equal(gatewayReady(stopped, now - 30001), false)
  assert.equal(gatewayReady({ ...stopped, available: false }, now), false)
  assert.equal(gatewayReady({ ...stopped, status: 'unknown' }, now), false)
  assert.equal(gatewayReady(null, now), false)
})
