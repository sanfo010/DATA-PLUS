'use strict'

// One selector per reservation. Only explicit probe timeouts trigger fallback.
// An invalid control message, a failed driver or a lost right stops the transfer.
function selector({authorize,probe,activateRelay}){
  let path='direct',running
  async function healthy(){
    for(let i=0;i<3;i++){
      authorize()
      const response=await probe()
      authorize()
      if(response===true)return true
      if(response!==false)throw Error('INVALID PROBE')
    }
    return false
  }
  async function choose(){
    authorize()
    if(path==='unknown')throw Error('PATH UNKNOWN')
    if(await healthy())return path
    if(path==='relay')throw Error('UNREACHABLE')
    authorize()
    // Do not retry a route mutation after a lost acknowledgement.
    path='unknown'
    if(await activateRelay()!==true)throw Error('SWITCH UNVERIFIED')
    authorize()
    path='relay'
    if(!await healthy())throw Error('UNREACHABLE')
    return path
  }
  return function ensure(){
    if(!running)running=choose().finally(()=>{running=undefined})
    return running
  }
}
module.exports={selector}
