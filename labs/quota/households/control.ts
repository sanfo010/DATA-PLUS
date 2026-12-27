// Private, single-broker lab. Actor credentials are created by the fixture, not mobile input.
import { createHmac, randomBytes, randomInt, randomUUID } from 'node:crypto'
import { sql } from '../postgres.js'

export type Scope = 'camera' | 'files' | 'internet'
export type Device = {
  id: string; member: string; status: 'pending'|'approved'|'revoked'; scope: Scope|null
  spent: string|null; held: string|null; available: string|null; session: string|null; state: string|null
}
export type Permit = {
  home: string; gateway: string; peer: string; generation: string; scope: Scope; camera: string
  budget: string; seq: string; rx: string; tx: string
}
export type Event = {
  generation: string; id: string; seq: bigint; rx: bigint; tx: bigint; end: boolean
}
const pepper = randomBytes(32)
const proof = (home: string, code: string) =>
  createHmac('sha256', pepper).update(home + '/' + code).digest('hex')
const fingerprint = () => randomBytes(32).toString('hex')
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/

export class Control {
  readonly #credential: string
  constructor(readonly home: string, credential: string) { this.#credential = credential }

  // Only static SQL from this adapter. Credentials and actor roles are not payload fields.
  #call(expression: string, args: Record<string,string> = {}) {
    return sql("begin; set local role home_api; set local dp.actor=:'actor'; select house." +
      expression + "; commit;", {...args, actor: this.#credential})
  }
  async issue() {
    const code = randomInt(100_000_000).toString().padStart(8,'0')
    await this.#call("issue(:'proof')", { proof: proof(this.home, code) })
    return code
  }
  async request(home: string, code: string, peer: string) {
    if (!uuid.test(home) || !/^[0-9]{8}$/.test(code) || !/^[0-9a-f]{64}$/.test(peer)) throw Error('denied')
    const result = await this.#call("request(:'h',:'proof',:'p')", {h:home, proof:proof(home,code), p:peer})
    if (!uuid.test(result)) throw Error('denied')
    return result
  }
  async devices(): Promise<Device[]> {
    return JSON.parse(await this.#call('devices()'))
  }
  approve(id: string, scope: Scope, bytes: bigint) {
    return this.#call("approve(:'d',:'scope',:'credit')", {d:id, scope, credit:String(bytes)})
  }
  revoke(id: string) { return this.#call("revoke_device(:'d')", {d:id}) }
  async open(id: string, session: string = randomUUID()) {
    const status = await this.#call("start_session(:'d',:'s')", { d:id, s:session })
    if (status !== 'active') throw Error('inactive')
    return session
  }
  async permit(session: string): Promise<Permit | null> {
    const raw = await this.#call("permit(:'s')", {s:session})
    return raw === 'stop' ? null : JSON.parse(raw)
  }
  async claim(session: string, processId: string): Promise<Permit> {
    return JSON.parse(await this.#call("claim(:'s',:'pid')", {s:session, pid:processId}))
  }
  cancelUnclaimed(session: string, gateway: string, absentPeer: string) {
    return this.#call("cancel_unclaimed(:'s',:'g',:'p')", {s:session, g:gateway, p:absentPeer})
  }
  record(session: string, processId: string, e: Event) {
    return this.#call("record(:'s',:'pid',:'g',:'id',:'n',:'rx',:'tx',:'end')", {
      s:session, pid:processId, g:e.generation, id:e.id, n:String(e.seq), rx:String(e.rx), tx:String(e.tx), end:String(e.end),
    })
  }
  absent(session: string, processId: string, generation: string, seq: bigint) {
    return this.#call("absent(:'s',:'pid',:'g',:'n')", {s:session, pid:processId, g:generation, n:String(seq)})
  }
}

// Test-only provisioner. Real accounts/agent registration are outside this prototype.
export async function fixture(gateway = fingerprint()) {
  const home = randomUUID(), camera = randomUUID()
  const args = {home, camera, gw:gateway, owner:fingerprint(), agent:fingerprint(),
    member:fingerprint(), sibling:fingerprint()}
  await sql(`begin;
    insert into house.home(id,gateway,camera) values (:'home',:'gw',:'camera');
    insert into house.actor(home_id,capability,kind) values
      (:'home',:'owner','owner'),(:'home',:'agent','agent'),
      (:'home',:'member','member'),(:'home',:'sibling','member');
    commit;`, args)
  return {home, camera, owner:new Control(home,args.owner), agent:new Control(home,args.agent),
    member:new Control(home,args.member), sibling:new Control(home,args.sibling)}
}
