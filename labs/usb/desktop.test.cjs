'use strict'
const {test}=require('node:test')
const assert=require('node:assert/strict')
const {EventEmitter}=require('node:events')
const path=require('node:path')
const net=require('node:net')
const {verify,checkFile,reason,startGateway}=require('./desktop.cjs')
const example='a'.repeat(64)
const sample={models:['DEMO'],apkHash:example}
function mock(options={}){
  const calls=[],lines=[]
  let stopped=0
  const run=args=>{
    calls.push(args)
    if(args[0]==='-d')return options.serial??'test-serial'
    assert.deepEqual(args.slice(0,2),['-s','test-serial'])
    if(args[2]==='reverse'){
      if(args[3]==='--list')return 'UsbFfs tcp:38719 tcp:'+(options.foreign?41001:41000)
      if(args[3]==='--no-rebind'){
        if(options.busy)throw Error('busy')
        assert.deepEqual(args.slice(4),['tcp:38719','tcp:41000'])
      } else assert.deepEqual(args.slice(3),['--remove','tcp:38719'])
      return ''
    }
    assert.equal(args[2],'shell')
    if(args[3]==='getprop')return ({'ro.product.model':options.model??'Demo','ro.kernel.qemu':options.emu??'','ro.build.version.sdk':options.sdk??'34'})[args[4]]
    if(args[4]==='get-current-user')return options.user??'0'
    if(args[4]==='path')return options.where??'package:/data/app/~~d-e_/abc_0==/base.apk'
    if(args[3]==='sha256sum')return (options.hash??example)+'  /data/app/~~d-e_/abc_0==/base.apk'
    if(args[4]==='start'){
      assert.equal(args.at(-2),'usb_ticket')
      assert.match(args.at(-1),/^[0-9a-f]{32}$/)
      assert.ok(args.includes('com.dataplus.dataplus_mobile.usblab/com.dataplus.dataplus_mobile.MainActivity'))
      return options.failed?'Failure':'Starting: Activity\r\nStatus: ok\r\nComplete'
    }
    throw Error('Unexpected action')
  }
  const start=options.start||(()=>({ready:Promise.resolve(options.ready??{port:41000}),done:Promise.resolve(options.proof??{status:'VERIFIED 324 520 4'}),stop(){stopped++}}))
  return {calls,lines,stopCount:()=>stopped,go:()=>verify({...sample,run,log:l=>lines.push(l),start})}
}
for (const [label,opts] of Object.entries({offline:{serial:'offline'},wrongModel:{model:'Other'},wrongApi:{sdk:'35'},emu:{emu:'1'},guest:{user:'10'},missing:{where:''},untrusted:{where:'package:/data/app/test;cmd/base.apk'},hash:{hash:'other'},port:{ready:{port:80}},spawn:{ready:{error:'EPERM'}},busy:{busy:true},launch:{failed:true}})) {
  test('no green light - '+label,async()=>{
    const a=mock(opts)
    await assert.rejects(a.go())
    assert.ok(!a.lines.some(l=>l.includes('06 - PRET')))
    assert.ok(!a.calls.some(c=>['install','uninstall','clear'].some(v=>c.includes(v))))
    assert.equal(a.calls.some(c=>c.includes('--remove')),!!opts.failed)
  })
}
for(const status of ['','VERIFIED 1 2 1','VERIFIED 0 72 3','VERIFIED 3 0 4','VERIFIED 1 2 4\nextra'])test('reject insufficient response '+JSON.stringify(status),async()=>{
  const a=mock({proof:{status}})
  await assert.rejects(a.go())
  assert.equal(a.stopCount(),1)
  assert.ok(!a.lines.some(l=>l.startsWith('OK -')))
})
test('positive report has no personal data or ticket',async()=>{
  const a=mock()
  await a.go()
  const t=a.lines.join('\n')
  assert.ok(t.includes('OK -'))
  assert.ok(!t.includes(a.calls.find(c=>c.includes('usb_ticket')).at(-1)))
  assert.ok(!t.includes('test-serial'))
  assert.equal(a.stopCount(),1)
})
test('never remove another mapping',async()=>{
  const a=mock({foreign:true})
  await a.go()
  assert.ok(!a.calls.some(c=>c.includes('--remove')))
})
test('file integrity',async()=>await assert.rejects(checkFile(__filename,example),/incorrecte/))
test('asynchronous Windows error without pipes',async()=>{
  const a=mock({start:t=>startGateway('dummy',t,()=>{
    const c=new EventEmitter()
    process.nextTick(()=>c.emit('error',Object.assign(Error('private path'),{code:'EPERM',errno:-4048})))
    return c
  })})
  await assert.rejects(a.go(),e=>reason(e).includes('EPERM (-4048)')&&!reason(e).includes('private'))
  assert.ok(!a.calls.some(c=>c.includes('start')))
})
test('synchronous Windows error preserves only system code',async()=>{
  const a=mock({start:()=>{throw Object.assign(Error('private path'),{code:'UNKNOWN',errno:-4094})}})
  await assert.rejects(a.go(),e=>reason(e).includes('UNKNOWN (-4094)')&&!reason(e).includes('private'))
})
test('missing executable reported, no unhandled error',async()=>{
  const g=startGateway(path.resolve('no-binary-here-'+process.pid), '0'.repeat(32))
  assert.match((await g.ready).error,/ENOENT/)
  assert.equal((await g.done).status,'')
})
if(process.argv.includes('--gateway')) test('real process, readiness and rejection of invalid client',async()=>{
  const g=startGateway(path.resolve('gateway.exe'),'0'.repeat(32))
  try{
    const {port}=await g.ready
    assert.ok(port>1023)
    await new Promise((resolve,reject)=>{
      const s=net.createConnection(port,'127.0.0.1',()=>s.end('HELLO invalid invalid\n'))
      s.on('error',reject)
      s.on('close',resolve)
    })
    const result=await g.done
    assert.equal(result.status,'')
    assert.match(result.error,/code 1/)
  }finally{g.stop()}
})
