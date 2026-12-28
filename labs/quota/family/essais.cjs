'use strict'
const {open}=require('./foyer.cjs')
const fs=require('node:fs'),path=require('node:path'),os=require('node:os')
const {fork}=require('node:child_process'),{once}=require('node:events')
const assert=require('node:assert/strict')
const H='d'.repeat(32),A='a'.repeat(32),B='b'.repeat(32)
const ka=Buffer.alloc(32,4).toString('base64'),kb=Buffer.alloc(32,7).toString('base64')
const req=n=>n.toString(16).padStart(32,'0')
if(process.argv[2]==='worker'){
  process.once('message',m=>{
    let db
    try{
      db=open(m.file,H)
      let out
      if(m.operation==='consume'){
        db.reserve(A,m.session,req(m.n),600000)
        out=true
      }else if(m.operation==='restart'){
        const a=db.connect(A,ka,m.a)
        const b=db.connect(B,kb,m.b)
        out={a,b}
      }else if(m.operation==='revoke'){
        out=db.revoke(A)
      }else throw Error()
      db.close();db=null
      process.send({ok:true,out},()=>process.disconnect())
    }catch{
      db?.close()
      process.send({ok:false},()=>process.disconnect())
    }
  })
}else{
  const test=require('node:test')
  async function worker(m){
    const p=fork(__filename,['worker'],{stdio:['ignore','ignore','ignore','ipc'],execArgv:['--no-warnings']})
    const exit=once(p,'close')
    let data
    p.on('message',v=>data=v)
    p.send(m)
    const [status]=await exit
    assert.equal(status,0)
    assert.ok(data)
    return data
  }
  function setup(t){
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'dp115-'))
    const file=path.join(dir,'foyer.db')
    let db=open(file,H,{create:true})
    const a=db.connect(A,ka,db.approve(A,ka,1200000).ticket)
    const b=db.connect(B,kb,db.approve(B,kb,800000).ticket)
    t.after(()=>{db?.close();fs.rmSync(dir,{recursive:true,force:true})})
    return {file,a,b,get db(){return db},close(){db.close();db=null},reopen(){db=open(file,H)}}
  }
  test('Deux appareils, reprise et révocation sélective avec solde positif',async t=>{
    const x=setup(t)
    x.db.reserve(A,x.a.session,req(1),600000)
    x.db.confirm(A,x.a.session,req(1),600000)
    x.db.reserve(B,x.b.session,req(2),100000)
    x.db.confirm(B,x.b.session,req(2),100000)
    x.close()
    const restored=await worker({operation:'restart',file:x.file,a:x.a.ticket,b:x.b.ticket})
    assert.equal(restored.ok,true)
    const {a,b}=restored.out
    assert.equal(a.available,600000)
    assert.equal(b.available,700000)
    x.reopen()
    assert.throws(()=>x.db.reserve(A,x.a.session,req(3),1000))
    assert.throws(()=>x.db.connect(A,ka,x.a.ticket))
    x.db.reserve(B,b.session,req(4),200000)
    const before=x.db.current(B)
    const r=await worker({operation:'revoke',file:x.file})
    assert.equal(r.ok,true)
    assert.equal(r.out.revoked,1)
    assert.equal(r.out.available,600000)
    assert.deepEqual(x.db.current(B),before)
    assert.throws(()=>x.db.connect(A,ka,a.ticket))
    assert.throws(()=>x.db.reserve(A,a.session,req(5),1000))
    assert.equal(x.db.confirm(B,b.session,req(4),200000).available,500000)
    x.close();x.reopen()
    assert.throws(()=>x.db.connect(A,ka,a.ticket))
    assert.throws(()=>x.db.approve(A,ka,1200000))
    assert.throws(()=>x.db.approve(req(6),ka,1200000))
    assert.equal(x.db.connect(B,kb,b.ticket).available,500000)
  })
  test('Deux processus concurrents et une seule réservation',async t=>{
    const x=setup(t)
    const results=await Promise.all([10,11].map(n=>worker({operation:'consume',file:x.file,session:x.a.session,n})))
    assert.equal(results.filter(r=>r.ok).length,1)
    assert.equal(x.db.current(A).held,600000)
    assert.equal(x.db.current(A).used,0)
    assert.equal(x.db.current(B).available,800000)
  })
  test('Double débit, mauvaise taille et confirmation croisée refusés',t=>{
    const x=setup(t)
    x.db.reserve(A,x.a.session,req(1),200000)
    assert.throws(()=>x.db.confirm(B,x.b.session,req(1),200000))
    assert.throws(()=>x.db.confirm(A,x.b.session,req(1),200000))
    assert.throws(()=>x.db.confirm(A,x.a.session,req(1),1))
    assert.equal(x.db.confirm(A,x.a.session,req(1),200000).used,200000)
    assert.throws(()=>x.db.confirm(A,x.a.session,req(1),200000))
    assert.throws(()=>x.db.reserve(A,x.a.session,req(1),200000))
    assert.equal(x.db.current(A).available,1000000)
  })
  test('Révocation pendant une réservation non confirmée',t=>{
    const x=setup(t)
    x.db.reserve(A,x.a.session,req(1),100000)
    x.db.revoke(A)
    x.close();x.reopen()
    assert.throws(()=>x.db.confirm(A,x.a.session,req(1),100000))
    assert.throws(()=>x.db.connect(A,ka,x.a.ticket))
    assert.equal(x.db.current(A).held,100000)
    assert.equal(x.db.current(A).used,0)
    assert.equal(x.db.current(A).available,1100000)
    assert.equal(x.db.current(B).held,0)
  })
  test('Quota atteint sur B et A toujours autorisé',t=>{
    const x=setup(t)
    assert.throws(()=>x.db.reserve(B,x.b.session,req(2),800001))
    x.db.reserve(B,x.b.session,req(2),800000)
    assert.equal(x.db.confirm(B,x.b.session,req(2),800000).available,0)
    assert.throws(()=>x.db.connect(B,kb,x.b.ticket))
    assert.throws(()=>x.db.reserve(B,x.b.session,req(3),1))
    assert.equal(x.db.reserve(A,x.a.session,req(3),1).held,1)
  })
  test('Mauvais foyer, clé échangée et jeton échangé refusés',t=>{
    const x=setup(t)
    assert.throws(()=>open(x.file,req(9)))
    assert.throws(()=>x.db.connect(A,kb,x.a.ticket))
    assert.throws(()=>x.db.connect(A,ka,x.b.ticket))
    assert.throws(()=>x.db.connect(B,ka,x.a.ticket))
    assert.throws(()=>x.db.reserve(A,x.b.session,req(1),1))
    const bytes=fs.readFileSync(x.file)
    for(const v of [ka,kb,x.a.session,x.a.ticket,x.b.session,x.b.ticket])assert.ok(!bytes.includes(v))
  })
  const gateway=Buffer.alloc(32,11).toString('base64')
  function linked(t){
    const dir=fs.mkdtempSync(path.join(os.tmpdir(),'dp116-'))
    const file=path.join(dir,'lab.db')
    const db=open(file,H,{create:true,gateway})
    t.after(()=>{db.close();fs.rmSync(dir,{recursive:true,force:true})})
    const a=db.connect(A,ka,db.approve(A,ka,1200000).ticket)
    const b=db.connect(B,kb,db.approve(B,kb,800000).ticket)
    let status='active'
    const driver={
      async read(target){return {target,gateway,status}},
      async block(target){assert.equal(target,ka);status='blocked'},
      async remove(target){assert.equal(target,ka);status='absent'}
    }
    return {db,file,a,b,driver}
  }
  test('La passerelle, la cible et la mise en quarantaine doivent être vérifiées',async t=>{
    const {db,file,driver}=linked(t)
    assert.throws(()=>open(file,H,{gateway:kb}),/REFUS/)
    assert.throws(()=>open(file,H),/REFUS/)
    assert.throws(()=>db.revoke(A),/REFUS/)
    await assert.rejects(db.withdraw(A,kb,driver),/REFUS/)
    for(const wrong of [{gateway:kb},{target:kb},{status:'unknown'}]){
      const read=async()=>({target:ka,gateway,status:'absent',...wrong})
      await assert.rejects(db.withdraw(A,ka,{...driver,read}),/REFUS/)
    }
    await assert.rejects(db.withdraw(A,ka,{...driver,block:async()=>{}}),/REFUS/)
    assert.equal(db.removal(A),null)
    assert.equal(db.current(A).revoked,0)
    assert.equal((await driver.read(ka)).status,'active')
  })
  test('Un retrait annoncé sans preuve reste à terminer après réouverture',async t=>{
    const {db,file,a,b,driver}=linked(t)
    db.reserve(A,a.session,req(1),100000)
    db.reserve(B,b.session,req(2),200000)
    const before=db.current(B)
    await assert.rejects(db.withdraw(A,ka,{...driver,remove:async()=>{}}),/REFUS/)
    const job=db.removal(A)
    assert.equal(job.state,'pending')
    const recovery=open(file,H,{gateway})
    try{
      assert.deepEqual(recovery.pending(),[A])
      assert.throws(()=>recovery.connect(A,ka,a.ticket),/REFUS/)
      assert.throws(()=>recovery.confirm(A,a.session,req(1),100000),/REFUS/)
      assert.equal(recovery.current(A).held,100000)
      const result=await recovery.withdraw(A,ka,driver)
      assert.deepEqual(result,{...job,epoch:2,state:'verified'})
      assert.deepEqual(recovery.pending(),[])
      assert.deepEqual(recovery.current(B),before)
      assert.equal(recovery.confirm(B,b.session,req(2),200000).used,200000)
    }finally{recovery.close()}
  })
  test('Un ancien processus ne peut pas valider à la place de son successeur',async t=>{
    const {db,file,driver}=linked(t)
    const next=open(file,H,{gateway})
    try{
      let latest
      async function remove(target){
        await driver.remove(target)
        latest=await next.withdraw(A,ka,driver)
      }
      await assert.rejects(db.withdraw(A,ka,{...driver,remove}),/REFUS/)
      assert.equal(latest.state,'verified')
      assert.equal(latest.epoch,2)
      assert.deepEqual(db.removal(A),latest)
      assert.deepEqual(db.pending(),[])
    }finally{next.close()}
  })
  const {selector}=require('./selection.cjs')
  test('La voie directe reste prioritaire après deux sondes perdues',async()=>{
    let calls=0
    const ensure=selector({authorize(){},probe:()=>++calls===3,activateRelay:()=>assert.fail()})
    assert.equal(await ensure(),'direct')
    assert.equal(calls,3)
  })
  test('Deux vérifications concurrentes, une bascule, puis nouvelle sonde du relais',async()=>{
    let probes=0,switches=0
    const ensure=selector({authorize(){},probe:()=>++probes>3,activateRelay:()=>++switches===1})
    assert.deepEqual(await Promise.all([ensure(),ensure()]),['relay','relay'])
    assert.equal(await ensure(),'relay')
    assert.equal(probes,5)
    assert.equal(switches,1)
  })
  test('Relais muet, réponse ambiguë et bascule non confirmée',async()=>{
    let probes=0
    const down=selector({authorize(){},probe(){probes++;return false},activateRelay:()=>true})
    await assert.rejects(down(),/UNREACHABLE/)
    assert.equal(probes,6)
    const ambiguous=selector({authorize(){},probe:()=>null,activateRelay:()=>assert.fail()})
    await assert.rejects(ambiguous(),/INVALID PROBE/)
    const lost=selector({authorize(){},probe:()=>false,activateRelay:()=>false})
    await assert.rejects(lost(),/SWITCH UNVERIFIED/)
    await assert.rejects(lost(),/PATH UNKNOWN/)
  })
  test('Une réservation terminée, croisée ou révoquée ne permet pas de changer de voie',async t=>{
    const {db,a,b}=setup(t)
    db.reserve(A,a.session,req(1),1000)
    db.reserve(B,b.session,req(2),1000)
    assert.throws(()=>db.requireBooking(A,b.session,req(1)),/REFUS/)
    assert.throws(()=>db.requireBooking(A,a.session,req(2)),/REFUS/)
    db.confirm(B,b.session,req(2),1000)
    assert.throws(()=>db.requireBooking(B,b.session,req(2)),/REFUS/)
    let attempts=0
    const ensure=selector({
      authorize:()=>db.requireBooking(A,a.session,req(1)),
      probe(){if(++attempts===3)db.revoke(A);return false},
      activateRelay:()=>assert.fail()
    })
    await assert.rejects(ensure(),/REFUS/)
    assert.equal(attempts,3)
    assert.equal(db.current(A).held,1000)
    assert.equal(db.current(A).used,0)
  })
  const {transfer}=require('./continuite.cjs')
  test('Un délai rejoue le même numéro sans sauter de bloc',async()=>{
    const seen=[]
    const result=await transfer({count:3,authorize(){},choose:()=> 'direct',
      deliver(n){seen.push(n);return seen.length===2?null:n}})
    assert.deepEqual(seen,[1,2,2,3])
    assert.equal(result.retries,1)
  })
  test('Arrêt en cas de mauvais accusé, de perte persistante ou de révocation',async()=>{
    const opts={count:10,authorize(){},choose:()=> 'direct'}
    await assert.rejects(transfer({...opts,deliver:n=>n+1}),/INVALID ACK/)
    let tries=0
    await assert.rejects(transfer({...opts,deliver(){tries++;return null}}),/RETRY LIMIT/)
    assert.equal(tries,3)
    let allowed=true
    await assert.rejects(transfer({...opts,authorize(){if(!allowed)throw Error('REFUS')},
      deliver(n){allowed=false;return n}}),/REFUS/)
  })
  test('Un essai de retour infructueux garde le relais, puis le direct est vérifié',async()=>{
    let n=0,attempts=0
    const choose=selector({authorize(){},probe:()=>++n>3,activateRelay:()=>true,preferDirect:()=>++attempts===2})
    assert.equal(await choose(),'relay')
    assert.equal(await choose.tryDirect(),false)
    assert.equal(await choose(),'relay')
    assert.equal(await choose.tryDirect(),true)
    assert.equal(await choose(),'direct')
  })
  test('Bascule ambiguë vers le direct sans reprise aveugle',async()=>{
    let n=0
    const choose=selector({authorize(){},probe:()=>++n>3,activateRelay:()=>true,preferDirect:()=>null})
    await choose()
    await assert.rejects(choose.tryDirect(),/PATH UNKNOWN/)
    await assert.rejects(choose(),/PATH UNKNOWN/)
  })
}
