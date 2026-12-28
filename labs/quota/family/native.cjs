'use strict'
// Keep the quota store and the session credentials in the unprivileged process.
const {open}=require('./foyer.cjs')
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
async function exercise(file,send,read){
  const H=id(),A=id(),B=id()
  const dbOpen=create=>open(file,H,{create})
  let db=dbOpen(true)
  async function expect(command,answer){
    send(command)
    check((await read())===answer)
  }
  try{
    step='NAMESPACES'
    const keys=/^KEYS ([A-Za-z0-9+/]{43}=) ([A-Za-z0-9+/]{43}=)$/.exec(await read())
    check(keys&&keys[1]!==keys[2])
    const [,ka,kb]=keys
    step='APPROVAL'
    const a=db.connect(A,ka,db.approve(A,ka,1200000).ticket)
    const b=db.connect(B,kb,db.approve(B,kb,800000).ticket)
    const startA=id(),startB=id()
    db.reserve(A,a.session,startA,600000)
    db.reserve(B,b.session,startB,100000)
    step='FIRST_TRANSFERS'
    await expect('START','BOTH 600000 100000')
    check(db.confirm(A,a.session,startA,600000).available===600000)
    check(db.confirm(B,b.session,startB,100000).available===700000)
    refused(()=>db.confirm(B,b.session,startB,100000))
    refused(()=>db.reserve(B,a.session,id(),1000))
    console.log('PASS DP115B both tunnels active, verified payload A=600000 B=100000, duplicate and crossed session refused')
    step='HALF'
    const ongoing=id()
    db.reserve(B,b.session,ongoing,200000)
    await expect('CONTINUE','HALF 200000')
    check(db.current(B).held===200000)
    step='REVOKE_A'
    // The lab has one dispatcher. It issues no further payload command until
    // the driver has removed A, verified the peer set and checked three probes.
    const cut=db.revoke(A)
    check(cut.revoked===1&&cut.available===600000)
    await expect('CUT_A','ONLY_B 300000')
    refused(()=>db.reserve(A,a.session,id(),1000))
    refused(()=>db.connect(A,ka,a.ticket))
    const ongoingResult=db.confirm(B,b.session,ongoing,200000)
    check(ongoingResult.held===0&&ongoingResult.available===500000&&ongoingResult.used===300000)
    console.log('PASS DP115B removed A with 600000 left, A 0/3, B completed the same reservation, B remaining=500000')
    step='REOPEN'
    db.close()
    db=null
    db=dbOpen(false)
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
    console.log('PASS DP115B after reopening SQLite and cycling the interfaces A 0/3, B reached 800000, B 0/3 at zero')
  }finally{db?.close()}
}
async function main(){
  check(process.platform==='linux'&&process.getuid()!==0)
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'dp115b-'))
  let child,exit
  try{
    child=spawn('sudo',['-n','--','/usr/bin/python3','-I','-B','-S','-u',path.join(__dirname,'wire.py')],{
      stdio:['pipe','pipe','ignore'],timeout:110000,shell:false})
    exit=new Promise(resolve=>{
      child.once('error',()=>resolve(false))
      child.once('close',(code,signal)=>resolve(code===0&&!signal))
    })
    child.stdin.on('error',()=>{})
    const stream=createInterface({input:child.stdout})[Symbol.asyncIterator]()
    const read=async()=>{const item=await stream.next();check(!item.done);return item.value}
    await exercise(path.join(dir,'quota.sqlite'),cmd=>child.stdin.write(cmd+'\n'),read)
    step='CLEANUP'
    check(await read()==='CLEAN')
    check(await exit)
  }finally{
    child?.stdin.end()
    if(exit)await exit
    fs.rmSync(dir,{recursive:true,force:true})
    check(!fs.existsSync(dir))
  }
  console.log('PASS DP115B two peers removed, interfaces closed and temporary ledger removed')
}
module.exports={exercise}
if(require.main===module)main().catch(()=>{console.error('FAIL DP115B '+step);process.exitCode=1})
