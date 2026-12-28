'use strict'
// Dedicated unprivileged worker. The trusted supervisor owns the gateway pipe.
const {open}=require('./foyer.cjs')
const {once}=require('node:events')
async function perform({file,home,gateway,device,target,recover}){
  const db=open(file,home,{gateway})
  try{
    if(recover){
      const pending=db.pending()
      if(pending.length!==1||pending[0]!==device)throw Error('No unique job')
    }
    async function command(action,key){
      if(key!==target)throw Error('Wrong key')
      const reply=once(process,'message')
      process.send({action})
      const [result]=await reply
      if(!result.ok)throw Error('Driver failure')
      return result.view
    }
    const driver={
      read:k=>command('read',k),
      block:k=>command('block',k),
      remove:k=>command('remove',k)
    }
    const result=await db.withdraw(device,target,driver)
    if(result.state!=='verified')throw Error('Not verified')
  }finally{db.close()}
}
if(require.main===module){
  process.once('disconnect',()=>process.exit(1))
  process.once('message',request=>{
    perform(request).then(()=>{
      process.removeAllListeners('disconnect')
      process.send({action:'complete'},error=>process.exit(error?1:0))
    },()=>process.exit(1))
  })
}
