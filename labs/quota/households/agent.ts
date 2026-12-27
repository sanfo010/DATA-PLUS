// Simulated forwarding only. No network, router or WireGuard configuration.
import { randomUUID } from 'node:crypto'
import type { Control, Event, Permit, Scope } from './control.js'

type Target = { home: string; scope: Scope; resource?: string; address?: string }
type Local = {
  permit: Permit; expires: number; seq: bigint; rx: bigint; tx: bigint
  stopping: boolean; removed: boolean; pending?: Event
}
export const validity = 60_000 // milliseconds, experimental
export class Agent {
  readonly #peers = new Map<string,Local>()
  readonly #busy = new Set<string>()
  readonly #processId = randomUUID()
  #online = true
  #contact = true
  #epoch = 0
  constructor(private api: Control, private clock = () => performance.now()) {}

  // A brief loss of control does not refresh any existing lease.
  control(up: boolean) { this.#contact = up; this.#epoch++ }
  power(up: boolean) {
    this.#online = up
    this.#epoch++
    for (const p of this.#peers.values()) p.expires = 0
  }
  #available() {
    if (!this.#online) throw Error('Maison hors ligne')
    if (!this.#contact) throw Error('Contrôle hors ligne')
  }
  async #exclusive(s: string, operation: (epoch: number) => Promise<void>) {
    this.#available()
    if (this.#busy.has(s)) throw Error('busy')
    this.#busy.add(s)
    try { await operation(this.#epoch) }
    finally { this.#busy.delete(s) }
  }
  async start(s: string) {
    await this.#exclusive(s, async epoch => {
      if (this.#peers.has(s)) throw Error('already attached')
      const expires = this.clock() + validity
      const grant = await this.api.claim(s,this.#processId)
      if (grant.home !== this.api.home || grant.seq !== '0' || grant.rx !== '0' || grant.tx !== '0'
        || this.#epoch !== epoch || this.clock() >= expires) throw Error('reconciliation required')
      this.#peers.set(s,{permit:grant,expires,seq:0n,rx:0n,tx:0n,stopping:false,removed:false})
    })
  }
  status(s: string) {
    if (!this.#online) return 'Maison hors ligne'
    const p = this.#peers.get(s)
    if (!p || p.removed) return 'closed'
    if (p.stopping) return 'stopping'
    if (this.clock() >= p.expires) return 'paused'
    return 'active'
  }
  // The verified peer identity and route would come from the local gateway.
  // This fixture deliberately gives both homes identical local addresses.
  forward(s: string, peer: string, target: Target, rx: bigint, tx: bigint) {
    const p = this.#peers.get(s)
    if (!p || this.status(s) !== 'active' || p.permit.peer !== peer
        || target.home !== p.permit.home || target.scope !== p.permit.scope
        || (target.scope === 'camera' ? (target.resource !== p.permit.camera || target.address !== '192.168.1.20') : target.resource !== undefined || target.address !== undefined)
        || typeof rx !== 'bigint' || typeof tx !== 'bigint' || rx<0n || tx<0n || rx+tx===0n) return false
    const total = p.rx + p.tx + rx + tx
    if (total > BigInt(p.permit.budget)) return false
    p.rx += rx
    p.tx += tx
    if (total === BigInt(p.permit.budget)) p.stopping = true
    return true
  }
  async sync(s: string, finish = false) {
    await this.#exclusive(s, async epoch => {
      const p = this.#peers.get(s)
      if (!p) throw Error('unknown session')
      if (finish) p.stopping = true
      // Freeze before a final sample. A failed call leaves the path paused.
      p.expires = 0
      const deadline = this.clock() + validity
      const send = async () => {
        const event = p.pending!
        const state = await this.api.record(s,this.#processId,event)
        p.seq = event.seq
        p.pending = undefined
        if (state !== 'active') p.stopping = true
      }
      if (p.pending) await send()
      const current = await this.api.permit(s)
      if (!current) p.stopping = true
      else if (current.home !== p.permit.home || current.peer !== p.permit.peer
          || current.scope !== p.permit.scope || current.generation !== p.permit.generation
          || current.budget !== p.permit.budget || BigInt(current.seq) !== p.seq
          || BigInt(current.rx) > p.rx || BigInt(current.tx) > p.tx) throw Error('reconciliation required')
      if (!p.removed) {
        const sentStop = p.stopping
        p.pending = {generation:p.permit.generation, id:randomUUID(), seq:p.seq+1n,
          rx:p.rx, tx:p.tx, end:sentStop}
        await send()
        if (p.stopping) {
          // A concurrent owner revocation can arrive during a normal observation.
          // Ensure SQL has received an explicit stop before releasing the hold.
          if (!sentStop) {
            p.pending = {generation:p.permit.generation, id:randomUUID(), seq:p.seq+1n,
              rx:p.rx, tx:p.tx, end:true}
            await send()
          }
          p.removed = true
        }
      }
      if (p.removed) {
        if (await this.api.absent(s,this.#processId,p.permit.generation,p.seq) !== 'closed') throw Error('closure pending')
        this.#peers.delete(s)
      } else if (this.#epoch === epoch && this.#online && this.#contact && this.clock() < deadline) {
        p.expires = deadline
      }
    })
  }
}
