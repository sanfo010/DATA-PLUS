import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { overlap } from '../barrier.js'
import { fixture } from './control.js'

const peer = () => randomBytes(32).toString('hex')
function winner(results: PromiseSettledResult<string>[], reason: RegExp) {
  const fulfilled = results.filter(r => r.status === 'fulfilled')
  const rejected = results.filter(r => r.status === 'rejected')
  assert.equal(fulfilled.length, 1)
  assert.equal(rejected.length, 1)
  assert.match(String(rejected[0].reason), reason)
  return fulfilled[0].value
}

test('two PostgreSQL connections cannot consume a household invitation twice', async () => {
  const h = await fixture()
  const code = await h.agent.issue()
  const requests = await overlap('invitation', h.home,
    () => h.member.request(h.home, code, peer()),
    () => h.sibling.request(h.home, code, peer()))
  const id = winner(requests, /denied/)
  const devices = await h.owner.devices()
  assert.equal(devices.length, 1)
  assert.equal(devices[0].id, id)
  assert.equal(devices[0].status, 'pending')
})

test('competing sessions and controllers, duplicate debit and duplicate closure', async () => {
  const h = await fixture()
  const d = await h.member.request(h.home, await h.agent.issue(), peer())
  await h.owner.approve(d, 'camera', 500n)
  const open = () => h.member.open(d)
  const s = winner(await overlap('device', d, open, open), /no quota/)
  const claim = async () => {
    const id = randomUUID()
    await h.agent.claim(s, id)
    return id
  }
  const controller = winner(await overlap('device', d, claim, claim), /reconciliation required/)
  const grant = await h.agent.permit(s)
  assert.ok(grant)
  const event = { generation: grant.generation, id: randomUUID(), seq: 1n, rx: 65n, tx: 35n, end: true }
  const send = () => h.agent.record(s, controller, event)
  const close = () => h.agent.absent(s, controller, grant.generation, 1n)
  const twice = (value: string) => Array(2).fill({ status: 'fulfilled', value })
  assert.deepEqual(await overlap('device', d, send, send), twice('stop_required'))
  const [held] = await h.owner.devices()
  assert.deepEqual([held.available, held.held, held.spent], ['0','400','100'])
  assert.deepEqual(await overlap('device', d, close, close), twice('closed'))
  const [final] = await h.owner.devices()
  assert.deepEqual([final.available, final.held, final.spent, final.session], ['400','0','100',null])
})

test('opening and revoking a device simultaneously never leaves a valid grant', async () => {
  const gateway = peer(), phone = peer()
  const h = await fixture(gateway)
  const d = await h.member.request(h.home, await h.agent.issue(), phone)
  await h.owner.approve(d, 'camera', 500n)
  const [opened, revoked] = await overlap('device', d, () => h.member.open(d), () => h.owner.revoke(d))
  assert.deepEqual(revoked, { status: 'fulfilled', value: 'revoked' })
  const [device] = await h.owner.devices()
  assert.equal(device.status, 'revoked')
  if (opened.status === 'fulfilled') {
    assert.equal(await h.agent.permit(opened.value), null)
    await assert.rejects(h.agent.claim(opened.value, randomUUID()), /inactive/)
    assert.equal(device.held, '500')
    assert.equal(await h.agent.cancelUnclaimed(opened.value, gateway, phone), 'closed')
  } else {
    assert.match(String(opened.reason), /denied/)
    assert.equal(device.held, '0')
  }
  await assert.rejects(h.member.open(d), /denied/)
  const [final] = await h.owner.devices()
  assert.deepEqual([final.available, final.held, final.spent], ['500','0','0'])
  console.log('PASS 6 household barriers required simultaneous database clients')
})
