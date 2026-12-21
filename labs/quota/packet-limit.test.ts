import assert from 'node:assert/strict'
import test from 'node:test'
import { readCounters } from './packet-limit.js'

const snapshot = () =>
  ['a_rx', 'a_tx', 'a_blocked', 'b_rx', 'b_tx', 'b_blocked'].map((name) => ({
    counter: { family: 'inet', table: 'dpquota', name, packets: 2, bytes: 168 },
  }))
const encode = (items: unknown[]) => JSON.stringify({ nftables: [{ metainfo: {} }, ...items] })

test('counts accepted IP bytes in both directions separately from denied attempts', () => {
  const rows = snapshot()
  rows[2].counter.bytes = 1680
  rows[2].counter.packets = 20
  assert.deepEqual(readCounters(encode(rows)).a, { rx: 168, tx: 168, blocked: 1680, drops: 20 })
})

test('rejects missing, ambiguous, unrelated and invalid counters', () => {
  const rows = snapshot()
  assert.throws(() => readCounters(encode(rows.slice(0, -1))))
  assert.throws(() => readCounters(encode([...rows, rows[0]])))
  for (const patch of [
    { family: 'ip' },
    { table: 'other' },
    { name: 'unexpected' },
    { bytes: -1 },
    { bytes: '1' },
    { bytes: 2 ** 53 },
    { packets: 1.5 },
  ]) {
    assert.throws(() =>
      readCounters(encode([{ counter: { ...rows[0].counter, ...patch } }, ...rows.slice(1)])),
    )
  }
})

test('fails when inbound and outbound combined exceed one device allowance', () => {
  const rows = snapshot()
  rows[1].counter.bytes = 183
  assert.throws(() => readCounters(encode(rows)), /limit exceeded/)
})
