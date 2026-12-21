import assert from 'node:assert/strict'

// Fixed fixtures only. One named quota per peer is shared by both hooks.
export const limits = {
  a: { ip: '10.78.0.10', bytes: 350 },
  b: { ip: '10.78.0.11', bytes: 16384 },
} as const

export function packetRules() {
  const rules = [
    'create table inet dpquota',
    'add chain inet dpquota tunnel_in { type filter hook input priority 0; policy accept; }',
    'add chain inet dpquota tunnel_out { type filter hook output priority 0; policy accept; }',
    'add chain inet dpquota no_forward { type filter hook forward priority 0; policy drop; }',
  ]
  for (const [id, { ip, bytes }] of Object.entries(limits)) {
    rules.push(
      `add quota inet dpquota cap_${id} { until ${bytes} bytes; }`,
      `add counter inet dpquota ${id}_blocked`,
    )
    for (const [direction, hook] of [
      ['rx', 'tunnel_in iifname "wgdpdev0" ip saddr'],
      ['tx', 'tunnel_out oifname "wgdpdev0" ip daddr'],
    ]) {
      const match = `add rule inet dpquota ${hook} ${ip}`
      rules.push(
        `add counter inet dpquota ${id}_${direction}`,
        `${match} quota name "cap_${id}" counter name "${id}_${direction}" accept`,
        `${match} counter name "${id}_blocked" drop`,
      )
    }
  }
  rules.push(
    'add rule inet dpquota tunnel_in iifname "wgdpdev0" drop',
    'add rule inet dpquota tunnel_out oifname "wgdpdev0" drop',
  )
  return rules.join('\n') + '\n'
}

// Only the counters after the quota expression describe accepted IP bytes.
// A quota's own consumption can also include rejected packets.
export function readCounters(json: string) {
  const counters = new Map<string, { packets: number; bytes: number }>()
  for (const { counter } of JSON.parse(json).nftables) {
    if (counter === undefined) continue
    const { family, table, name, bytes, packets } = counter
    assert.equal(family, 'inet')
    assert.equal(table, 'dpquota')
    assert.match(name, /^[ab]_(rx|tx|blocked)$/)
    assert.ok(!counters.has(name), 'duplicate counter')
    assert.ok(Number.isSafeInteger(bytes) && bytes >= 0)
    assert.ok(Number.isSafeInteger(packets) && packets >= 0)
    counters.set(name, { packets, bytes })
  }
  const get = (name: string) => {
    const counter = counters.get(name)
    assert.ok(counter, 'missing counter ' + name)
    return counter
  }
  function read(id: keyof typeof limits) {
    const rx = get(id + '_rx').bytes
    const tx = get(id + '_tx').bytes
    const denied = get(id + '_blocked')
    assert.ok(rx + tx <= limits[id].bytes, 'IP limit exceeded')
    return { rx, tx, blocked: denied.bytes, drops: denied.packets }
  }
  return { a: read('a'), b: read('b') }
}
