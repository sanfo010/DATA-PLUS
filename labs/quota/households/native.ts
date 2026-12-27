import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID, createHash } from 'node:crypto'
import { writeFileSync, lstatSync } from 'node:fs'
import { userInfo } from 'node:os'
import { acceptedBytes } from '../accepted.js'
import { packetRules, limits, readCounters } from '../packet-limit.js'
import { fixture } from './control.js'

const root = process.argv[2]
const match = /^\/tmp\/dataplus-homes\.([A-Za-z0-9]{8})$/.exec(root)
assert.ok(match)
const st = lstatSync(root)
assert.ok(st.isDirectory() && st.uid === userInfo().uid && !(st.mode & 0o077))
const prefix = 'dph-' + match[1] + '-'
const fp = (key: string) => createHash('sha256').update(key).digest('hex')
const camera = '192.168.1.20'
const forbidden = '192.168.1.21'
const ip = limits.a.ip
const budget = BigInt(limits.a.bytes)
type Side = 'a' | 'b'

function namespace(ns: string) {
  const args = ['-n','ip','netns','exec',ns,'env','LC_ALL=C']
  function run(...command: string[]) {
    return spawnSync('sudo', [...args,...command], {encoding:'utf8',timeout:10000})
  }
  function exec(...command: string[]) {
    const r = run(...command)
    if (r.status !== 0 || r.stderr) throw Error('Isolated command failed: ' + command[0] + ' ' + command[1])
    return r.stdout.trimEnd()
  }
  assert.equal(exec('ip','netns','identify'), ns)
  for (const family of ['-4','-6']) assert.equal(exec('ip',family,'route','show','default'), '')
  return {run, exec}
}

function network(side: Side) {
  const gw = namespace(prefix + 'g' + side)
  const client = namespace(prefix + 'c' + side)
  const show = (field: string) => gw.exec('wg','show','wgdpdev0',field)
  const gateway = show('public-key')
  const key = client.exec('wg','show','wgclient','public-key')
  for (const value of [key,gateway]) assert.ok(/^[A-Za-z0-9+/]{43}=$/.test(value))
  assert.equal(show('peers'), '')
  const source = {
    publicKey: () => show('public-key'),
    allowedIps: () => show('allowed-ips'),
    counters: () => gw.exec('nft','-j','list','table','inet','dpquota'),
  }
  function rules(file: string, body: string) {
    const path = root + '/' + side + '-' + file + '.nft'
    writeFileSync(path, body, {flag:'wx',mode:0o600})
    gw.exec('nft','-f',path)
  }
  // Filter before the quota hooks. Only echo traffic to one local test IP
  // is permitted. No forwarded traffic, application service or external route.
  rules('camera', packetRules() + [
    'create table inet resources',
    'add counter inet resources denied',
    'add chain inet resources requests { type filter hook input priority -10; policy accept; }',
    'add chain inet resources replies { type filter hook output priority -10; policy accept; }',
    'add rule inet resources requests iifname "wgdpdev0" ip saddr 10.78.0.10 ip daddr 192.168.1.20 icmp type echo-request accept',
    'add rule inet resources requests iifname "wgdpdev0" counter name denied drop',
    'add rule inet resources replies oifname "wgdpdev0" ip saddr 192.168.1.20 ip daddr 10.78.0.10 icmp type echo-reply accept',
    'add rule inet resources replies oifname "wgdpdev0" drop',
  ].join('\n') + '\n')
  gw.exec('ip','link','set','wgdpdev0','up')
  const counters = () => readCounters(source.counters()).a
  const sample = () => acceptedBytes(source, {gateway,key}, 'a')
  function enable() {
    assert.equal(show('public-key') === gateway && show('peers') === '', true)
    assert.deepEqual(counters(), {rx:0,tx:0,blocked:0,drops:0})
    gw.exec('wg','set','wgdpdev0','peer',key,'allowed-ips',ip+'/32')
    client.exec('wg','set','wgclient','peer',gateway,'allowed-ips',camera+'/32,'+forbidden+'/32',
      'endpoint','192.0.2.1:51821')
    client.exec('ip','link','set','wgclient','up')
    for (const target of [camera,forbidden]) {
      client.exec('ip','route','add',target+'/32','dev','wgclient','src',ip)
    }
  }
  function ping(target: string, ok: boolean) {
    assert.equal(client.exec('wg','show','wgclient','peers') === gateway, true)
    assert.match(client.exec('ip','route','get',target), /dev wgclient\b/)
    const r = client.run('ping','-I','wgclient','-n','-s','56','-c','1','-W','2',target)
    assert.equal(r.status, ok ? 0 : 1)
    assert.equal(r.stderr,'')
    assert.ok(r.stdout.includes('1 packets transmitted, ' + (ok ? '1 received, 0%' : '0 received, 100%')))
  }
  function deniedPackets() {
    const raw = JSON.parse(gw.exec('nft','-j','list','table','inet','resources'))
    const values = raw.nftables.filter((r: {counter?: {name:string}}) => r.counter?.name === 'denied')
    assert.equal(values.length,1)
    return values[0].counter.packets
  }
  function freeze() {
    rules('freeze', 'insert rule inet resources requests iifname "wgdpdev0" drop\n' +
      'insert rule inet resources replies oifname "wgdpdev0" drop\n')
  }
  function remove() {
    assert.ok(show('public-key') === gateway && show('peers') === key)
    gw.exec('wg','set','wgdpdev0','peer',key,'remove')
    assert.ok(show('public-key') === gateway && show('peers') === '')
  }
  function bounce() {
    client.exec('ip','link','set','wgclient','down')
    gw.exec('ip','link','set','wgdpdev0','down')
    gw.exec('ip','link','set','wgdpdev0','up')
    client.exec('ip','link','set','wgclient','up')
    for (const target of [camera,forbidden]) {
      client.exec('ip','route','replace',target+'/32','dev','wgclient','src',ip)
    }
    assert.ok(show('public-key') === gateway && show('peers') === key)
  }
  return {key, gateway, enable, show, ping, deniedPackets, sample, counters, freeze, remove, bounce}
}

async function attach(net: ReturnType<typeof network>) {
  const home = await fixture(fp(net.gateway))
  const device = await home.member.request(home.home, await home.agent.issue(), fp(net.key))
  await assert.rejects(home.member.open(device), /denied/)
  assert.ok(net.show('peers') === '')
  await home.owner.approve(device, 'camera', budget)
  const session = await home.member.open(device)
  const controller = randomUUID()
  const grant = await home.agent.claim(session,controller)
  assert.ok(grant.home === home.home && grant.camera === home.camera && grant.scope === 'camera')
  assert.ok(grant.peer === fp(net.key) && grant.gateway === fp(net.gateway))
  assert.equal(BigInt(grant.budget),budget)
  assert.equal(grant.seq,'0')
  net.enable()
  let seq = 0n
  async function observe(end: boolean) {
    const {rx,tx} = net.sample()
    const event = {generation:grant.generation,id:randomUUID(),seq:++seq,rx:BigInt(rx),tx:BigInt(tx),end}
    const send = () => home.agent.record(session,controller,event)
    const expected = end ? 'stop_required' : 'active'
    assert.equal(await send(),expected)
    assert.equal(await send(),expected)
  }
  async function balance(spent: string, held: string, available: string) {
    const [d] = await home.owner.devices()
    assert.deepEqual([d.spent,d.held,d.available],[spent,held,available])
  }
  async function close(spent: string, remainder: string) {
    net.freeze()
    await observe(true)
    await balance(spent,remainder,'0')
    net.remove()
    const confirm = () => home.agent.absent(session,controller,grant.generation,seq)
    assert.equal(await confirm(),'closed')
    assert.equal(await confirm(),'closed')
    await balance(spent,'0',remainder)
  }
  return {net, home, device, session, observe, balance, close}
}

const netA = network('a'), netB = network('b')
assert.ok(netA.gateway !== netB.gateway && netA.key === netB.key)
const a = await attach(netA), b = await attach(netB)
await assert.rejects(a.home.owner.revoke(b.device), /denied/)
await assert.rejects(b.home.agent.permit(a.session), /denied/)
for (const h of [a,b]) {
  h.net.ping(camera,true)
  h.net.ping(forbidden,false)
  assert.equal(h.net.deniedPackets(),1)
  await h.observe(false)
  await h.balance('168','182','0')
}
console.log('PASS two native gateways, identical client identity and IPs, unauthorized echo target blocked in both')
await a.home.owner.revoke(a.device)
assert.equal(await a.home.agent.permit(a.session),null)
await a.close('168','182')
a.net.ping(camera,false)
assert.ok(await b.home.agent.permit(b.session))
b.net.ping(camera,true)
await b.observe(false)
await b.balance('336','14','0')
console.log('PASS A revoked and 182 bytes returned, B still reachable with independent usage')
b.net.bounce()
b.net.ping(camera,false)
assert.deepEqual(b.net.counters(), {rx:168,tx:168,blocked:84,drops:1})
await b.close('336','14')
await a.balance('168','0','182')
console.log('PASS B interface restart, quota held, 84 rejected bytes uncharged, 14 returned, both peers absent')
