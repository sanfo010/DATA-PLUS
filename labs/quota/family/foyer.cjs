'use strict'
// 10.15a. Local accounting only. Trusted host calls approve/revoke.
// The adapter must authenticate the caller and validate WireGuard delivery.
// No peer is installed by this module. No network listeners.
const fs=require('node:fs')
const {DatabaseSync}=require('node:sqlite')
const {randomBytes,createHash}=require('node:crypto')
const digest=v=>createHash('sha256').update(v).digest('hex')
const random=()=>randomBytes(32).toString('hex')
function check(ok){if(!ok)throw Error('REFUS')}
function id(v){check(typeof v==='string'&&/^[a-f0-9]{32}$/.test(v));return v}
function secret(v){check(typeof v==='string'&&/^[a-f0-9]{64}$/.test(v));return digest(v)}
function key(v){
  check(typeof v==='string'&&/^[A-Za-z0-9+/]{43}=$/.test(v))
  const b=Buffer.from(v,'base64')
  check(b.toString('base64')===v&&b.some(x=>x))
  return digest(b)
}
const amount=x=>check(Number.isSafeInteger(x)&&x>0&&x<=1000000000000)
const schema=`
CREATE TABLE home(sole INTEGER PRIMARY KEY CHECK(sole=1),id TEXT NOT NULL,version INTEGER NOT NULL) STRICT;
CREATE TABLE device(
  device TEXT PRIMARY KEY,fingerprint TEXT NOT NULL UNIQUE,quota INTEGER NOT NULL CHECK(quota>0),
  ticket TEXT UNIQUE,session TEXT UNIQUE,revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN(0,1)),
  CHECK(revoked=0 OR (ticket IS NULL AND session IS NULL))
) STRICT;
CREATE TABLE booking(
  request TEXT PRIMARY KEY,device TEXT NOT NULL REFERENCES device(device),session TEXT NOT NULL,
  size INTEGER NOT NULL CHECK(size>0),confirmed INTEGER NOT NULL DEFAULT 0 CHECK(confirmed IN (0,1))
) STRICT;
CREATE INDEX by_device ON booking(device);
CREATE UNIQUE INDEX one_pending ON booking(device) WHERE confirmed=0;
CREATE VIEW balance AS
 SELECT d.device,d.quota,d.revoked,
        COALESCE(SUM(b.size*b.confirmed),0) AS used,
        COALESCE(SUM(b.size*(1-b.confirmed)),0) AS held,
        d.quota-COALESCE(SUM(b.size),0) AS available
 FROM device d LEFT JOIN booking b ON d.device=b.device GROUP BY d.device;
`
function open(file,home,{create=false}={}){
  id(home)
  if(create)fs.closeSync(fs.openSync(file,'wx',0o600))
  else check(fs.lstatSync(file).isFile()&&fs.statSync(file).size>0)
  const db=new DatabaseSync(file)
  const run=(sql,...args)=>db.prepare(sql).run(...args)
  const one=(sql,...args)=>db.prepare(sql).get(...args)
  function transaction(f){
    db.exec('BEGIN IMMEDIATE')
    try{const x=f();db.exec('COMMIT');return x}
    catch(e){db.exec('ROLLBACK');throw e}
  }
  try{
    db.exec('PRAGMA foreign_keys=ON;PRAGMA busy_timeout=3000;PRAGMA synchronous=FULL;PRAGMA trusted_schema=OFF;')
    if(create)transaction(()=>{
      db.exec(schema)
      run('INSERT INTO home VALUES(1,?,1)',home)
    })
    const h=one('SELECT * FROM home WHERE sole=1')
    check(h?.id===home&&h.version===1)
    check(one('PRAGMA integrity_check').integrity_check==='ok'&&!one('PRAGMA foreign_key_check'))
    check(!one('SELECT 1 FROM balance WHERE available<0'))
  }catch(e){db.close();throw e}
  function current(d){
    const r=one('SELECT * FROM balance WHERE device=?',id(d))
    check(r&&r.available>=0)
    return {...r}
  }
  function authorize(d,session){
    check(one('SELECT 1 FROM device WHERE device=? AND session=? AND revoked=0',id(d),secret(session)))
  }
  function approve(d,pub,quota){
    amount(quota)
    return transaction(()=>{
      const ticket=random()
      run('INSERT INTO device(device,fingerprint,quota,ticket) VALUES(?,?,?,?)',id(d),key(pub),quota,secret(ticket))
      return {ticket,...current(d)}
    })
  }
  function connect(d,pub,ticket){
    return transaction(()=>{
      const before=current(d)
      check(!before.revoked&&before.available>0&&before.held===0)
      const session=random(),next=random()
      check(run('UPDATE device SET ticket=?,session=? WHERE device=? AND fingerprint=? AND ticket=? AND revoked=0',
        secret(next),secret(session),id(d),key(pub),secret(ticket)).changes===1)
      return {session,ticket:next,...current(d)}
    })
  }
  function reserve(d,session,request,size){
    amount(size)
    return transaction(()=>{
      authorize(d,session)
      const b=current(d)
      check(!b.held&&b.available>=size)
      run('INSERT INTO booking(request,device,session,size) VALUES(?,?,?,?)',id(request),d,secret(session),size)
      return current(d)
    })
  }
  function confirm(d,session,request,size){
    amount(size)
    return transaction(()=>{
      authorize(d,session)
      check(run('UPDATE booking SET confirmed=1 WHERE request=? AND device=? AND session=? AND size=? AND confirmed=0',
        id(request),d,secret(session),size).changes===1)
      if(current(d).available===0)run('UPDATE device SET session=NULL,ticket=NULL WHERE device=?',d)
      return current(d)
    })
  }
  function revoke(d){
    return transaction(()=>{
      check(run('UPDATE device SET revoked=1,ticket=NULL,session=NULL WHERE device=?',id(d)).changes===1)
      return current(d)
    })
  }
  return {approve,connect,reserve,confirm,revoke,current,close:()=>db.close()}
}
module.exports={open}
