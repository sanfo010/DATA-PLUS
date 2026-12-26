'use strict'
const fs = require('node:fs')
const path = require('node:path')
const { createHash, randomBytes } = require('node:crypto')
const { spawnSync, spawn } = require('node:child_process')
const readline = require('node:readline')
const pkg = 'com.dataplus.dataplus_mobile.usblab'
const component = pkg + '/com.dataplus.dataplus_mobile.MainActivity'
const usbPort = 'tcp:38719'

class LabError extends Error {}
function reason(err) {
  if (err instanceof LabError) return err.message
  const code = /^[A-Z][A-Z0-9_]{1,45}$/.test(err?.code || '') ? err.code : 'INCONNU'
  const number = Number.isSafeInteger(err?.errno) ? ' (' + err.errno + ')' : ''
  const note = {
    ENOENT: 'Fichier introuvable a cette etape.',
    EPERM: 'Execution non autorisee. Conserve les protections Windows.',
    EACCES: 'Acces refuse. Conserve les protections Windows.',
    EBUSY: 'Fichier occupe. Ferme le precedent essai.',
    EPIPE: 'La passerelle a ferme le canal de commande.',
    ENOMEM: 'Memoire insuffisante. Ferme les applications non utilisees.',
    ETIMEDOUT: 'Delai depasse. Verifie la connexion USB.',
    UNKNOWN: 'Echec Windows. Note toute alerte affichee sans modifier les protections.'
  }[code] || 'Echec local. Note toute alerte affichee.'
  return code + number + ' - ' + note
}
function fail(message) { throw new LabError(message) }
function locateAdb() {
  const roots = [process.env.ANDROID_SDK_ROOT, process.env.ANDROID_HOME]
  if (process.env.LOCALAPPDATA) roots.push(path.join(process.env.LOCALAPPDATA, 'Android', 'Sdk'))
  const dirs = roots.filter(Boolean).map(s => path.join(s,'platform-tools'))
  for (const p of (process.env.PATH || '').split(path.delimiter)) dirs.push(p.replace(/^"|"$/g,''))
  for (const dir of dirs) {
    if (!path.isAbsolute(dir) || path.resolve(dir).toLowerCase() === __dirname.toLowerCase()) continue
    const file = path.join(dir, 'adb.exe')
    if (fs.existsSync(file)) return file
  }
  fail('ADB introuvable. Utilise le PC de developpement DataPlus.')
}
function adbCommand(exe,args) {
  const r=spawnSync(exe,args,{windowsHide:true,encoding:'utf8',timeout:30000,shell:false})
  if (r.error) throw r.error
  if (r.status !== 0) {
    if (/unauthorized/i.test(r.stderr)) fail('USB non autorise. Verifie la demande sur le telephone.')
    if (/offline/i.test(r.stderr)) fail('Telephone hors ligne. Rebranche le cable.')
    if (/cannot rebind|already in use|cannot bind/i.test(r.stderr)) fail('Port USB occupe. Ferme les essais precedents et rebranche le cable.')
    if (/more than one/i.test(r.stderr)) fail('Plusieurs appareils USB. Laisse uniquement le telephone de test.')
    fail('ADB a retourne le code ' + (r.status ?? 'indisponible') + '. Verifie le cable et le telephone.')
  }
  return r.stdout.trim()
}
async function checkFile(file,hash) {
  const digest=createHash('sha256')
  for await (const chunk of fs.createReadStream(file)) digest.update(chunk)
  if (digest.digest('hex')!==hash) fail('Passerelle incorrecte. Aucun programme de test lance.')
}

// Resolve "ready" only after Windows has created the process AND the process
// has bound its loopback listener. A spawn failure does not always expose pipes.
function startGateway(file,ticket,spawnProcess=spawn) {
  const child=spawnProcess(file,[],{cwd:path.dirname(file),shell:false,windowsHide:true,stdio:['pipe','pipe','ignore']})
  let status='',issue='',settled=false,readySent=false
  let reportReady,reportDone
  const ready=new Promise((resolve)=>{reportReady=resolve})
  const done=new Promise((resolve)=>{reportDone=resolve})
  function stop(){
    if (child.pid && child.exitCode===null && !child.killed) {
      try{child.kill()}catch{issue ||= 'Arret de la passerelle a verifier.'}
    }
  }
  function finish(ok,message) {
    if (settled) return
    settled=true
    clearTimeout(boot)
    clearTimeout(limit)
    if (!readySent) reportReady({error:message || 'Passerelle sans port local.'})
    reportDone({status:ok ? status : '',error:message})
  }
  function problem(e) {
    issue ||= reason(e)
    finish(false,issue)
    stop()
  }
  const boot=setTimeout(()=>problem(new LabError('La passerelle ne demarre pas dans les 20 secondes.')),20000)
  const limit=setTimeout(()=>problem(new LabError('Delai de test depasse. Verifie que DataPlus USB est deconnecte.')),300000)
  child.on('error',problem)
  child.once('close',code=>{
    const ok=code===0 && readySent && !!status
    const note=readySent ? 'Echange non confirme. Recopie aussi le message du telephone.' : 'Pas de port local disponible.'
    finish(ok,ok ? '' : issue || 'Passerelle arretee (code '+(code??'indisponible')+'). '+note)
  })
  child.once('spawn',()=>{
    if (settled) return
    if (!child.stdout || !child.stdin) {problem(new LabError('Canal local indisponible.'));return}
    child.stdin.on('error',problem)
    child.stdout.on('error',problem)
    const lines=readline.createInterface({input:child.stdout,crlfDelay:Infinity})
    lines.on('error',problem)
    lines.on('line',line=>{
      const match=/^READY ([0-9]{1,5})$/.exec(line)
      if (match && !readySent) {
        clearTimeout(boot)
        readySent=true
        reportReady({port:Number(match[1])})
      }
      if (/^VERIFIED [0-9]+ [0-9]+ [0-9]+$/.test(line)) status=line
    })
    child.stdin.end(ticket+'\n')
  })
  return {ready,done,stop}
}

async function verify({run,log,start,models,apkHash}) {
  const serial=run(['-d','get-serialno'])
  if (!/^[a-zA-Z0-9._-]{3,100}$/.test(serial) || /^(unknown|offline|unauthorized)$/i.test(serial))
    fail('Branche uniquement le telephone de test et deverrouille-le.')
  const device=(...args)=>run(['-s',serial,...args])
  const shell=(...args)=>device('shell',...args)
  const model=shell('getprop','ro.product.model').replace(/[\s_-]/g,'').toUpperCase()
  if (shell('getprop','ro.kernel.qemu')==='1' || !models.includes(model) ||
      shell('getprop','ro.build.version.sdk')!=='34' || shell('am','get-current-user')!=='0')
    fail('Modele, version Android ou profil inattendu. Test suspendu.')
  log('02 - Verification de DataPlus USB deja installe.')
  const where=shell('pm','path','--user','0',pkg)
  if (!/^package:\/data\/app\/[A-Za-z0-9_=.~+/-]+\/base\.apk$/.test(where) || where.includes('..')) fail('APK de test absent ou non identifiable. Aucun remplacement.')
  if (shell('sha256sum',where.slice(8)).split(/\s/)[0]!==apkHash) fail('Autre version installee. Elle est conservee.')
  log('03 - Demarrage de la passerelle locale Windows.')
  const ticket=randomBytes(16).toString('hex')
  const server=start(ticket)
  let mapped=false,port,cleaned=false
  function cleanup(){
    if (cleaned) return
    cleaned=true
    server.stop()
    if (!mapped) return
    try {
      if (device('reverse','--list').split(/\r?\n/).some(row=>row.trim().endsWith(' '+usbPort+' tcp:'+port))) {
        device('reverse','--remove',usbPort)
        log('Redirection de ce test retiree.')
      } else log('Redirection non retrouvee. Debranche le cable apres le test.')
    } catch {log('Redirection a verifier. Debranche le cable apres le test.')}
  }
  function interrupt(){
    cleanup()
    console.log('Interruption. Verifie que DataPlus USB est deconnecte dans les reglages VPN.')
    process.exit(1)
  }
  process.once('SIGINT',interrupt)
  try {
    const result=await server.ready
    if (result.error) fail(result.error)
    port=result.port
    if (!Number.isInteger(port)||port<1024||port>65535) fail('Port local invalide.')
    log('04 - Passerelle prete. Connexion par le cable USB.')
    device('reverse','--no-rebind',usbPort,'tcp:'+port)
    mapped=true
    log('05 - Ouverture automatique de DataPlus USB. Attends le feu vert.')
    const response=shell('am','start','-S','-W','--user','0','-n',component,'--es','usb_ticket',ticket)
    if (!/^Status: ok\s*$/m.test(response)) fail('Ouverture non confirmee. Ne lance pas le test a la main.')
    log('06 - PRET. Appuie maintenant sur "Tester le VPN par USB" sur le telephone.')
    log('Avec accord du proprietaire et sans autre VPN actif, confirme la demande Android.')
    log('Garde cette fenetre, le cable et l\'application ouverts.')
    const proof=await server.done
    if (proof.error) fail(proof.error)
    const verified=/^VERIFIED ([1-9]\d*) ([1-9]\d*) ([3-9]|\d{2,})$/.exec(proof.status)
    if (!verified) fail('Preuve du test incomplete.')
    log('OK - Echange WireGuard et coupure verifies.')
    log('Passerelle RX '+verified[1]+' octets, TX '+verified[2]+' octets avant retrait.')
    log(verified[3]+' trames apres retrait sans reponse. Arret et suppression de la cle confirmes par le telephone.')
  } finally {
    process.off('SIGINT',interrupt)
    cleanup()
  }
}
module.exports={verify,reason,checkFile,startGateway,locateAdb,adbCommand,fail}
