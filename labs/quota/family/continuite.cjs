'use strict'

// The receiver acknowledges a numbered block, never an attempt. Health checks
// are triggered by delivery failures, independent of the test's fault schedule.
async function transfer({count,authorize,deliver,choose,tryDirect}){
  if(!Number.isSafeInteger(count)||count<1||count>10000)throw Error('SIZE')
  let path=await choose(),nextCheck=0,retries=0,returns=0,changes=0,trials=0
  for(let n=1;n<=count;n++){
    if(path==='relay'&&n>nextCheck){
      authorize()
      const direct=await tryDirect()
      authorize()
      if(typeof direct!=='boolean')throw Error('PATH UNKNOWN')
      trials++
      if(direct){path='direct';returns++}
      else nextCheck=n+99
    }
    for(let attempt=1;;attempt++){
      authorize()
      const result=await deliver(n)
      authorize()
      if(result===n)break
      if(result!==null)throw Error('INVALID ACK')
      if(attempt===3)throw Error('RETRY LIMIT')
      retries++
      const selected=await choose()
      if(path!==selected){
        changes++
        path=selected
        if(path==='relay')nextCheck=n+99
      }
    }
  }
  return {path,retries,returns,changes,trials}
}
module.exports={transfer}
