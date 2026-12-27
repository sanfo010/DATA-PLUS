import assert from 'node:assert/strict'
import { limits, readCounters } from './packet-limit.js'

export type Slot = keyof typeof limits
export type AcceptedSource = {
  publicKey: () => string
  allowedIps: () => string
  counters: () => string
}

// The gateway is a dedicated two-client fixture. Never infer ownership from row order.
export function acceptedBytes(source: AcceptedSource, target: { key: string; gateway: string }, slot: Slot) {
  const expected = limits[slot].ip + '/32'
  function binding() {
    assert.equal(source.publicKey(), target.gateway, 'unexpected gateway')
    const peers = new Map<string, string>()
    const seen = new Set<string>()
    for (const row of source.allowedIps().split('\n')) {
      const fields = row.split('\t')
      assert.equal(fields.length, 2)
      const [key, cidr] = fields
      const bytes = Buffer.from(key, 'base64')
      assert.ok(bytes.length === 32 && bytes.some(Boolean) && bytes.toString('base64') === key)
      assert.ok(!peers.has(key) && !seen.has(cidr), 'ambiguous peer')
      assert.ok(Object.values(limits).some(item => cidr === item.ip + '/32'), 'unknown address')
      peers.set(key, cidr)
      seen.add(cidr)
    }
    assert.equal(peers.get(target.key), expected, 'peer address mismatch')
    assert.equal(source.publicKey(), target.gateway, 'gateway changed')
  }
  binding()
  const {rx, tx} = readCounters(source.counters())[slot]
  binding()
  return {rx: String(rx), tx: String(tx)}
}
