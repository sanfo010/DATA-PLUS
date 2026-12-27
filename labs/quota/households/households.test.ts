import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { Control, fixture, type Scope } from './control.js'
import { Agent, validity } from './agent.js'
import { sql } from '../postgres.js'

type Home = Awaited<ReturnType<typeof fixture>>
const key = () => randomBytes(32).toString('hex')
const camera = (h: Home) => ({home:h.home,scope:'camera' as const,resource:h.camera,address:'192.168.1.20'})
async function paired(h: Home, who = h.member, scope: Scope = 'camera', quota = 500n) {
  const peer = key()
  const id = await who.request(h.home,await h.agent.issue(),peer)
  await h.owner.approve(id,scope,quota)
  const s = await who.open(id)
  return {id,s,peer}
}
async function live() {
  const h = await fixture(), p = await paired(h)
  let now = 100
  const agent = new Agent(h.agent,()=>now)
  await agent.start(p.s)
  return {h, ...p, agent, move:(ms:number) => { now += ms },
    send:(n:bigint) => agent.forward(p.s,p.peer,camera(h),n,0n)}
}

test('broker role cannot read hidden tables, call the ledger directly or forge an identity',async () => {
  for (const table of ['house.actor','house.invite','house.device','house.session','meter.wallet','meter.event']) {
    await assert.rejects(sql('set role home_api; select * from '+table), /permission denied/)
  }
  await assert.rejects(sql('set role home_api; select meter.pending(null,null,null,null)'), /permission denied/)
  await assert.rejects(new Control(randomUUID(),key()).devices(),/denied/)
})
test('an invitation is one-use, bound to its home and requires owner approval',async () => {
  const a = await fixture(), b = await fixture()
  const code = await a.agent.issue(), peer = key()
  await assert.rejects(b.member.request(a.home,code,peer),/denied/)
  await assert.rejects(a.member.request(b.home,code,peer),/denied/)
  const id = await a.member.request(a.home,code,peer)
  await assert.rejects(a.sibling.request(a.home,code,key()),/denied/)
  await assert.rejects(a.member.open(id),/denied/)
  await assert.rejects(a.member.approve(id,'camera',5n),/denied/)
  await assert.rejects(b.owner.approve(id,'camera',5n),/denied/)
  await assert.rejects(a.owner.approve(id,'camera',0n),/invalid quota/)
  assert.equal((await a.owner.devices())[0].status,'pending')
  await a.owner.revoke(id)
  await assert.rejects(a.owner.approve(id,'camera',10n),/denied/)
  assert.deepEqual(await b.owner.devices(),[])
})
test('expiry and five wrong attempts block even the correct code', async () => {
  const a = await fixture(), code = await a.agent.issue()
  await sql("update house.invite set expires=clock_timestamp()-interval '1 second' where home_id=:'h'",{h:a.home})
  await assert.rejects(a.member.request(a.home,code,key()),/denied/)
  const fresh = await a.agent.issue(), wrong = fresh === '00000000' ? '11111111':'00000000'
  for(let i=0;i<5;i++) await assert.rejects(a.member.request(a.home,wrong,key()),/denied/)
  await assert.rejects(a.member.request(a.home,fresh,key()),/denied/)
  assert.deepEqual(await a.owner.devices(),[])
})
test('two requests using the same invitation create one pending device', async () => {
  const h=await fixture(), code=await h.agent.issue()
  const result=await Promise.allSettled([h.member.request(h.home,code,key()),h.sibling.request(h.home,code,key())])
  assert.equal(result.filter(r=>r.status==='fulfilled').length,1)
  assert.equal((await h.owner.devices()).length,1)
})
test('owners, members and agents cannot control a different home or another member', async () => {
  const a=await live(), b=await live()
  const old=await b.h.owner.devices()
  assert.deepEqual(await b.h.sibling.devices(),[])
  await assert.rejects(b.h.sibling.open(b.id),/denied/)
  await assert.rejects(a.h.owner.revoke(b.id),/denied/)
  await assert.rejects(a.h.agent.permit(b.s),/denied/)
  await assert.rejects(a.agent.start(b.s),/denied/)
  await assert.rejects(a.h.agent.record(b.s,randomUUID(),{generation:randomUUID(),id:randomUUID(),
    seq:1n,rx:1n,tx:0n,end:true}),/denied/)
  await assert.rejects(a.h.agent.absent(b.s,randomUUID(),randomUUID(),1n),/denied/)
  await assert.rejects(b.h.member.permit(b.s),/denied/)
  await assert.rejects(a.h.owner.issue(),/denied/)
  assert.deepEqual(await b.h.owner.devices(),old)
  assert.equal((await a.h.owner.devices()).length,1)
})
test('identical private IPs stay isolated and camera access grants neither files nor Internet',async () => {
  const a=await live(), b=await live()
  assert.equal(camera(a.h).address,camera(b.h).address)
  for (const target of [camera(b.h),{...camera(a.h),resource:b.h.camera},
    {...camera(a.h),address:'192.168.1.21'},{home:a.h.home,scope:'files' as const},
    {home:a.h.home,scope:'internet' as const}]) {
    assert.equal(a.agent.forward(a.s,a.peer,target,60n,40n),false)
  }
  assert.equal(a.agent.forward(a.s,b.peer,camera(a.h),1n,0n),false)
  assert.equal(a.send(100n),true)
  assert.equal(b.send(50n),true)
  await a.agent.sync(a.s)
  await b.agent.sync(b.s)
  assert.equal((await a.h.owner.devices())[0].spent,'100')
  assert.equal((await b.h.owner.devices())[0].spent,'50')
})
test('exhaustion stops exactly one device without charging a rejected packet',async () => {
  const a=await live(), other=await paired(a.h,a.h.sibling,'files')
  await a.agent.start(other.s)
  assert.equal(a.send(501n),false)
  assert.equal(a.send(-1n),false)
  assert.equal(a.agent.forward(a.s,a.peer,camera(a.h),300n,200n),true)
  assert.equal(a.send(1n),false)
  assert.equal(a.agent.forward(other.s,other.peer,{home:a.h.home,scope:'files'},5n,7n),true)
  await a.agent.sync(a.s)
  assert.equal(a.agent.status(a.s),'closed')
  assert.equal(a.agent.status(other.s),'active')
  const [d]=await a.h.member.devices()
  assert.deepEqual([d.spent,d.available,d.held,d.session],['500','0','0',null])
  await assert.rejects(a.h.member.open(a.id),/no quota/)
})
test('revocation keeps the hold until removal, refuses reconnect and leaves home B active',async () => {
  const a=await live(), b=await live()
  assert.equal(a.send(90n),true)
  await a.h.owner.revoke(a.id)
  assert.equal((await a.h.owner.devices())[0].held,'500')
  await a.agent.sync(a.s)
  assert.equal(a.send(1n),false)
  await assert.rejects(a.h.member.open(a.id),/denied/)
  const [d]=await a.h.owner.devices()
  assert.deepEqual([d.spent,d.available,d.held,d.session],['90','410','0',null])
  assert.equal(b.send(70n),true)
  await b.agent.sync(b.s)
  assert.equal((await b.h.owner.devices())[0].spent,'70')
})
test('control outage prevents new grants and pauses existing traffic at 60 seconds',async () => {
  const a=await live()
  a.agent.control(false)
  await assert.rejects(a.agent.start(randomUUID()),/Contrôle hors ligne/)
  a.move(validity-1)
  assert.equal(a.send(42n),true)
  a.move(1)
  assert.equal(a.send(1n),false)
  a.agent.control(true)
  assert.equal(a.send(1n),false)
  await a.agent.sync(a.s)
  assert.equal(a.send(1n),true)
  assert.equal((await a.h.owner.devices())[0].spent,'42')
})
test('power loss blocks access and an intervening revocation survives restart',async () => {
  const a=await live()
  a.agent.power(false)
  assert.equal(a.agent.status(a.s),'Maison hors ligne')
  assert.equal(a.send(1n),false)
  await a.h.owner.revoke(a.id)
  a.agent.power(true)
  assert.equal(a.agent.status(a.s),'paused')
  await a.agent.sync(a.s)
  assert.equal(a.agent.status(a.s),'closed')
})
test('an unknown controller cannot reset a running quota or confirm absence',async () => {
  const a=await live()
  assert.equal(a.send(350n),true)
  await assert.rejects(new Agent(a.h.agent).start(a.s),/reconciliation required/)
  const permit = (await a.h.agent.permit(a.s))!
  await assert.rejects(a.h.agent.absent(a.s,randomUUID(),permit.generation,1n),/denied/)
  assert.equal(a.send(151n),false)
})
test('lost observation response is replayed once and does not lose remaining credit',async () => {
  const a=await live()
  const record=a.h.agent.record.bind(a.h.agent)
  let lost=true
  a.h.agent.record=async (...args) => {
    const state=await record(...args)
    if (lost) { lost=false; throw Error('response lost') }
    return state
  }
  assert.equal(a.send(120n),true)
  await assert.rejects(a.agent.sync(a.s),/response lost/)
  assert.equal(a.agent.status(a.s),'paused')
  await a.agent.sync(a.s,true)
  const [d]=await a.h.owner.devices()
  assert.deepEqual([d.spent,d.available,d.held],['120','380','0'])
  assert.equal(await sql("select count(*) from meter.event where session_id=:'s' and charged>0",{s:a.s}),'1')
  const next=await a.h.member.open(a.id)
  await a.agent.start(next)
  assert.equal(a.agent.forward(next,a.peer,camera(a.h),381n,0n),false)
})

test('the same phone fingerprint in two homes has independent authorizations and balances',async () => {
  const a=await live(), b=await fixture()
  const id=await b.member.request(b.home,await b.agent.issue(),a.peer)
  await b.owner.approve(id,'internet',100n)
  const session=await b.member.open(id)
  const agent=new Agent(b.agent)
  await agent.start(session)
  assert.equal(agent.forward(session,a.peer,camera(b),20n,0n),false)
  assert.equal(agent.forward(session,a.peer,{home:b.home,scope:'internet'},20n,5n),true)
  assert.equal(a.send(70n),true)
  await a.h.owner.revoke(a.id)
  await a.agent.sync(a.s)
  assert.equal(agent.status(session),'active')
  await agent.sync(session,true)
  const [d]=await b.owner.devices()
  assert.deepEqual([d.spent,d.available],['25','75'])
  assert.equal((await a.h.owner.devices())[0].spent,'70')
})

test('revocation during a normal observation cannot renew permission',async () => {
  const a=await live(),record=a.h.agent.record.bind(a.h.agent)
  let first=true
  a.h.agent.record=async (...args) => {
    if(first) { first=false; await a.h.owner.revoke(a.id) }
    return record(...args)
  }
  assert.equal(a.send(50n),true)
  await a.agent.sync(a.s)
  assert.equal(a.agent.status(a.s),'closed')
  assert.equal((await a.h.owner.devices())[0].available,'450')
})

test('lost removal response cannot reopen a session or return the same credit twice',async () => {
  const a=await live(),close=a.h.agent.absent.bind(a.h.agent)
  let first=true
  a.h.agent.absent=async (...args) => {
    const value=await close(...args)
    if (first) { first=false; throw Error('reply lost') }
    return value
  }
  assert.equal(a.send(80n),true)
  await assert.rejects(a.agent.sync(a.s,true),/reply lost/)
  assert.equal(a.send(1n),false)
  await a.agent.sync(a.s)
  const [d]=await a.h.owner.devices()
  assert.deepEqual([d.spent,d.available,d.held],['80','420','0'])
})

test('unclaimed cancellation requires matching home, gateway, revoked device and no controller', async () => {
  const gateway = key(), h = await fixture(gateway), other = await fixture()
  const d = await paired(h)
  const cancel = () => h.agent.cancelUnclaimed(d.s, gateway, d.peer)
  await assert.rejects(cancel(), /denied/)
  await h.owner.revoke(d.id)
  await assert.rejects(other.agent.cancelUnclaimed(d.s, gateway, d.peer), /denied/)
  await assert.rejects(h.agent.cancelUnclaimed(d.s, key(), d.peer), /denied/)
  await assert.rejects(h.agent.cancelUnclaimed(d.s, gateway, key()), /denied/)
  assert.equal((await h.owner.devices())[0].held, '500')
  assert.equal(await cancel(), 'closed')
  assert.equal(await cancel(), 'closed')
  const [final] = await h.owner.devices()
  assert.deepEqual([final.held, final.spent, final.available], ['0','0','500'])
  const liveDevice = await paired(h)
  await h.agent.claim(liveDevice.s, randomUUID())
  await h.owner.revoke(liveDevice.id)
  await assert.rejects(h.agent.cancelUnclaimed(liveDevice.s, gateway, liveDevice.peer), /denied/)
})
