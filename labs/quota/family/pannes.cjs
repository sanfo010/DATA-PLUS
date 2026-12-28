'use strict'
const {fork}=require('node:child_process')
const {once,on}=require('node:events')
const path=require('node:path')
function check(ok){if(!ok)throw Error('Removal invariant failed')}

// Each interruption targets a separate process. No secret, public key or
// control message is included in the job log.
async function attempt(request,driver,db,point){
  const child=fork(path.join(__dirname,'removal.cjs'),[],{
    stdio:['ignore','ignore','ignore','ipc'],execArgv:['--no-warnings'],timeout:15000
  })
  const stopped=once(child,'close')
  const queue=on(child,'message',{close:['close']})
  const epoch=(db.removal(request.device)?.epoch||0)+1
  let killed=false,done=false,reads=0
  try{
    child.send(request)
    for await(const [m] of queue){
      const job=db.removal(request.device)
      if(m.action==='complete'){
        check(job?.state==='verified'&&epoch===job.epoch&&reads>0)
        done=true
        break
      }
      let view
      if(m.action==='read'){
        if(job?.epoch===epoch&&point==='commit'){
          check(job.state==='pending')
          killed=child.kill('SIGKILL')
          break
        }
        view=await driver.read(request.target)
        if(job?.epoch===epoch){
          reads++
          if(point==='proof'&&reads===2){
            check(view.status==='absent'&&job.state==='pending')
            killed=child.kill('SIGKILL')
            break
          }
        }
      }else if(m.action==='block'){
        check(!job&&point==='commit')
        await driver.block(request.target)
      }else if(m.action==='remove'){
        check(job?.epoch===epoch&&job.state==='pending')
        await driver.remove(request.target)
        if(point==='reply'){
          killed=child.kill('SIGKILL')
          break
        }
      }else throw Error('Driver protocol')
      child.send({ok:true,view})
    }
    const [status,signal]=await stopped
    if(point)check(killed&&!done&&signal==='SIGKILL'&&status===null)
    else check(!killed&&done&&status===0&&!signal)
  }finally{
    if(child.exitCode===null&&!child.signalCode)child.kill('SIGKILL')
    await stopped
  }
}

async function interruptedWithdrawal(request,driver,db,probe){
  let operation
  for(const [i,point] of ['commit','reply','proof',null].entries()){
    await attempt({...request,recover:i>0},driver,db,point)
    const current=db.removal(request.device)
    if(!operation)operation=current.operation
    check(current.operation===operation&&current.epoch===i+1)
    check(current.state===(point?'pending':'verified'))
    check(db.pending().length===(point?1:0))
    const view=await driver.read(request.target)
    check(view.gateway===request.gateway&&view.target===request.target)
    check(view.status===(i===0?'blocked':'absent'))
    await probe(i)
  }
}
module.exports={interruptedWithdrawal}
