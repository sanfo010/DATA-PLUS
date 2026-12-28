'use strict'
// Keep the quota store and the session credentials in the unprivileged process.
const {transfer}=require('./continuite.cjs')
const {selector}=require('./selection.cjs')
const {open}=require('./foyer.cjs')
const {interruptedWithdrawal}=require('./pannes.cjs')
const {spawn}=require('node:child_process')
const {createInterface}=require('node:readline')
const fs=require('node:fs'),os=require('node:os'),path=require('node:path')
const {randomBytes}=require('node:crypto')
const id=()=>randomBytes(16).toString('hex')
function check(ok){if(!ok)throw Error('Unexpected result')}
function refused(f){
  try{f()}catch(e){if(e.message==='REFUS')return;throw e}
  throw Error('Expected refusal')
}
let step='START'
function label(route){
  if(route==='continuous')return 'DP121'
  if(route==='auto')return 'DP120'
  if(route==='relay')return 'DP119'
  if(route==='nat')return 'DP118'
  return route?'DP117':'DP116'
}
async function exercise(file,send,read,routed=false){
  const mode=label(routed)
  const pass=message=>console.log('PASS '+mode+' '+message)
  const H=id(),A=id(),B=id()
  let db
  async function expect(command,answer){
    send(command)
    check((await read())===answer)
  }
  try{
    step='NAMESPACES'
    const keys=/^KEYS ([A-Za-z0-9+/]{43}=) ([A-Za-z0-9+/]{43}=) ([A-Za-z0-9+/]{43}=)$/.exec(await read())
    check(keys&&keys[1]!==keys[2])
    const [,ka,kb,gateway]=keys
    check(gateway!==ka&&gateway!==kb)
    const dbOpen=create=>open(file,H,{create,gateway})
    db=dbOpen(true)
    step='APPROVAL'
    const a=db.connect(A,ka,db.approve(A,ka,1200000).ticket)
    const b=db.connect(B,kb,db.approve(B,kb,800000).ticket)
    const startA=id(),startB=id()
    db.reserve(A,a.session,startA,600000)
    db.reserve(B,b.session,startB,100000)
    step='FIRST_TRANSFERS'
    if(routed==='auto'||routed==='continuous'){
      const continuous=routed==='continuous'
      async function health(command){
        if(continuous)send('HEALTH')
        send(command)
        const result=await read()
        if(continuous)await expect('DONE','CHECKED')
        return result
      }
      step='AUTO'
      await expect('START','PATHS')
      const pathFor=(name,device,session,request)=>selector({
        authorize:()=>db.requireBooking(device,session,request),
        async probe(){
          const result=await health('CHECK '+name)
          if(result==='LIVE '+name)return true
          if(result==='TIMEOUT '+name)return false
          throw Error('Invalid probe response')
        },
        async activateRelay(){
          return (await health('SWITCH '+name))==='CHANGED '+name
        },
        async preferDirect(){
          send('DIRECT '+name)
          const result=await read()
          if(result==='DIRECT '+name)return true
          if(result==='RELAY '+name)return false
          throw Error('Unknown path')
        }
      })
      const pathA=pathFor('A',A,a.session,startA)
      const pathB=pathFor('B',B,b.session,startB)
      const initial=[await pathA(),await pathB()]
      check(initial[0]==='direct'&&initial[1]==='relay')
      if(continuous){
        step='TRANSFER'
        const result=await transfer({
          count:600,
          authorize:()=>db.requireBooking(A,a.session,startA),
          choose:pathA,tryDirect:pathA.tryDirect,
          async deliver(n){
            send('BLOCK '+n)
            const response=await read()
            if(response==='ACK '+n)return n
            if(response==='TIMEOUT '+n)return null
            throw Error('Invalid sequence')
          }
        })
        step='RETURN'
        check(result.path==='direct'&&result.changes===1&&result.returns===1)
        check(result.retries===2&&result.trials===2)
        check(await pathB()==='relay')
        for(const [device,session,request,held] of [[A,a.session,startA,600000],[B,b.session,startB,100000]]){
          db.requireBooking(device,session,request)
          check(db.current(device).held===held&&db.current(device).used===0)
        }
        await expect('END','BOTH 600000 100000')
        pass('lost data 101, lost ack 180, two retries, 600 unique verified blocks, duplicate ignored')
        pass('A direct to relay to direct, first return refused then verified, B remained relayed')
      }else{
        await expect('FIRST','PARTIAL 100000 50000')
        pass('A direct 100000, B automatic relay 50000, distinct endpoints verified')
        step='FAILOVER'
        const next=[await pathA(),await pathB()]
        check(next.every(x=>x==='relay'))
        for(const [device,session,request,held] of [[A,a.session,startA,600000],[B,b.session,startB,100000]]){
          db.requireBooking(device,session,request)
          const row=db.current(device)
          check(row.used===0&&row.held===held&&row.available===row.quota-held)
          refused(()=>db.reserve(device,session,id(),1))
        }
        await expect('FINISH','BOTH 600000 100000')
        pass('A switched after three misses, same handshake, B retained relay, original reservations intact')
      }
    }else if(routed){
      step='TRANSIT'
      if(routed==='nat'||routed==='relay'){
        step='CLOSED'
        await expect('START','CLOSED 0 0')
        check(db.current(A).used===0&&db.current(B).used===0)
        pass(routed==='relay'?'no private route, both direct handshakes blocked, no charge':'no private route, box blocked both handshakes before mapping, no charge')
        if(routed==='relay'){
          step='RELAY'
          await expect('RELAY','OUTAGE 100000 50000')
          pass('two outbound home flows, no inbound mapping, fixed relay pairs, crossed probes refused')
        }else{
          step='NAT'
          await expect('MAP','OUTAGE 100000 50000')
          pass('UDP destination translated, adjacent port blocked for both, return path verified')
        }
      }else await expect('START','OUTAGE 100000 50000')
      // Acknowledgement is deliberately withheld until the whole transfer.
      for(const [device,session,held] of [[A,a.session,600000],[B,b.session,100000]]){
        const row=db.current(device)
        check(row.used===0&&row.held===held&&row.available===row.quota-held)
        refused(()=>db.reserve(device,session,id(),1))
      }
      pass((routed==='relay'?'relay':'router')+' interrupted A 0/3 B 0/3, payload A=100000 B=50000, two holds unchanged')
      step='RESUME'
      await expect('RESUME','BOTH 600000 100000')
      pass('separate networks, router counters and both endpoints verified, no default route')
    }else await expect('START','BOTH 600000 100000')
    check(db.confirm(A,a.session,startA,600000).available===600000)
    check(db.confirm(B,b.session,startB,100000).available===700000)
    refused(()=>db.confirm(B,b.session,startB,100000))
    refused(()=>db.confirm(A,a.session,startA,600000))
    refused(()=>db.reserve(B,a.session,id(),1000))
    pass('both tunnels active, verified payload A=600000 B=100000, duplicate and crossed session refused')
    step='HALF'
    const ongoing=id()
    db.reserve(B,b.session,ongoing,200000)
    await expect('CONTINUE','HALF 200000')
    check(db.current(B).held===200000)
    step='REVOKE_A'
    const driver={
      async read(target){
        check(target===ka)
        send('READ')
        const m=/^VIEW ([A-Za-z0-9+/]{43}=) ([A-Za-z0-9+/]{43}=) (active|blocked|absent)$/.exec(await read())
        check(m)
        return {gateway:m[1],target:m[2],status:m[3]}
      },
      async block(target){check(target===ka);await expect('BLOCK','BLOCKED')},
      async remove(target){check(target===ka);await expect('REMOVE','REMOVED')}
    }
    const points=['COMMIT','LOST_REPLY','BEFORE_VERIFY','RECOVERED']
    await interruptedWithdrawal({file,home:H,gateway,device:A,target:ka},driver,db,async i=>{
      step=points[i]
      const cut=db.current(A)
      check(cut.revoked===1&&cut.available===600000&&cut.held===0)
      refused(()=>db.reserve(A,a.session,id(),1000))
      refused(()=>db.connect(A,ka,a.ticket))
      const other=db.current(B)
      check(other.held===200000&&other.used===100000&&other.available===500000)
      const bytes=225000+i*25000
      await expect('PROBE','PROBE '+(i+1)+' '+bytes)
      pass(step+' A 0/3 B received='+bytes+' pending='+db.pending().length)
    })
    const ongoingResult=db.confirm(B,b.session,ongoing,200000)
    check(ongoingResult.held===0&&ongoingResult.available===500000&&ongoingResult.used===300000)
    pass('A removed with 600000 left, A 0/12, B completed the same reservation, B remaining=500000')
    step='REOPEN'
    db.close()
    db=null
    db=dbOpen(false)
    check(db.pending().length===0&&db.removal(A).state==='verified')
    check(db.current(A).revoked===1&&db.current(A).used===600000)
    refused(()=>db.connect(A,ka,a.ticket))
    refused(()=>db.reserve(A,a.session,id(),1000))
    check(db.current(B).available===500000&&db.current(B).revoked===0)
    await expect('RESTART','READY_B')
    step='QUOTA_B'
    const last=id()
    refused(()=>db.reserve(B,b.session,id(),500001))
    db.reserve(B,b.session,last,500000)
    await expect('FINISH_B','FULL 800000')
    check(db.confirm(B,b.session,last,500000).available===0)
    await expect('CUT_B','EMPTY')
    refused(()=>db.reserve(B,b.session,id(),1))
    refused(()=>db.connect(B,kb,b.ticket))
    check(db.current(B).used===800000&&db.current(B).revoked===0&&db.current(A).used===600000)
    pass('after reopening SQLite and cycling the interfaces A 0/3, B reached 800000, B 0/3 at zero')
  }finally{db?.close()}
}
async function run(routed){
  const mode=label(routed)
  step='START'
  check(process.platform==='linux'&&process.getuid()!==0)
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'dp116-'))
  let child,exit
  try{
    child=spawn('sudo',['-n','--','/usr/bin/python3','-I','-B','-S','-u',path.join(__dirname,'wire.py'),...(routed==='continuous'?['--continuous']:routed==='auto'?['--auto']:routed==='relay'?['--relay']:routed==='nat'?['--nat']:routed?['--routed']:[])],{
      stdio:['pipe','pipe','ignore'],timeout:110000,shell:false})
    exit=new Promise(resolve=>{
      child.once('error',()=>resolve(false))
      child.once('close',(code,signal)=>resolve(code===0&&!signal))
    })
    child.stdin.on('error',()=>{})
    const stream=createInterface({input:child.stdout})[Symbol.asyncIterator]()
    const read=async()=>{
      const item=await stream.next()
      check(!item.done)
      if(/^FAIL [A-Z0-9 -]{1,40}$/.test(item.value)){
        step+=' '+item.value
        throw Error('Gateway failure')
      }
      return item.value
    }
    await exercise(path.join(dir,'quota.sqlite'),cmd=>child.stdin.write(cmd+'\n'),read,routed)
    step='CLEANUP'
    check(await read()==='CLEAN')
    check(await exit)
  }finally{
    child?.stdin.end()
    if(exit)await exit
    fs.rmSync(dir,{recursive:true,force:true})
    check(!fs.existsSync(dir))
  }
  if(routed==='continuous')console.log('PASS DP121 relay stopped, temporary rules removed and forwarding disabled')
  if(routed==='auto')console.log('PASS DP120 relay stopped, temporary rules removed and forwarding disabled')
  if(routed==='relay')console.log('PASS DP119 relay stopped, isolated NAT table removed and forwarding disabled')
  if(routed==='nat')console.log('PASS DP118 mapping removed and router forwarding disabled')
  console.log('PASS '+mode+' two peers removed, interfaces closed and temporary ledger removed')
}
async function main(){
  for(const route of [false,true,'nat','relay','auto','continuous']){
    try{await run(route)}catch{
      console.error('FAIL '+label(route)+' '+step)
      process.exitCode=1
      return
    }
  }
}
module.exports={exercise}
if(require.main===module)main().catch(()=>{process.exitCode=1})
