const fs=require('fs'),vm=require('vm'),crypto=require('crypto'),assert=require('assert');
const m=new Map(),props={getProperty:k=>m.get(k),setProperty:(k,v)=>m.set(k,v),deleteProperty:k=>m.delete(k)},cache={get:k=>m.get(k),put:(k,v)=>m.set(k,v),remove:k=>m.delete(k)};
const arr=b=>Array.from(new Int8Array(b)),mac=(a,k,p)=>arr(crypto.createHmac(a,Buffer.from(k)).update(Buffer.from(p)).digest());
const Utilities={getUuid:crypto.randomUUID,MacAlgorithm:{HMAC_SHA_1:'sha1'},computeHmacSignature:(a,p,k)=>mac(a,k,p),computeHmacSha256Signature:(p,k)=>mac('sha256',k,p),base64EncodeWebSafe:x=>Buffer.from(x).toString('base64url'),base64DecodeWebSafe:x=>Buffer.from(x,'base64url'),newBlob:x=>({getDataAsString:()=>x.toString()}),DigestAlgorithm:{SHA_256:'sha256'},computeDigest:(a,x)=>arr(crypto.createHash(a).update(x).digest()),sleep:()=>{}};
const ctx={Utilities,CacheService:{getScriptCache:()=>cache},PropertiesService:{getScriptProperties:()=>props},LockService:{getScriptLock:()=>({waitLock(){},releaseLock(){}})},SpreadsheetApp:{flush(){}}};
vm.runInNewContext(fs.readFileSync('Code.gs','utf8'),ctx);
const a=ctx,u={username:'test',active:true,role:'admin',ver:1,salt:'test'},pw='example-password-7';
a.audit7_=()=>{};a.users_=()=>[u];u.hash=a.hash_(u.salt,pw);assert(a.match7_(u,pw));assert(!a.match7_(u,pw+'1'));assert(a.match7_({...u,hash:a.legacyHash_(u.salt,pw)},pw));
assert.equal(a.otp7_(Array.from(Buffer.from('12345678901234567890')),1),'287082');
for(let i=0;i<5;i++)assert.throws(()=>a.auth_login('test','other',false));
const r=a.auth_login('test',pw,true);assert(!r.token&&r.codes.length===8);const key=JSON.parse(m.get('challenge:'+r.challenge)).key,otp=a.otp7_(key,Math.floor(Date.now()/30000));
const t=a.auth_finish7(r.challenge,otp,'').token;assert.equal(a.verify_(t).role,'admin');assert.throws(()=>a.auth_finish7(r.challenge,otp,''));const b=a.auth_login('test',pw,false);assert(!b.secret);assert.throws(()=>a.auth_finish7(b.challenge,otp,''));a.auth_finish7(b.challenge,r.codes[0],'');assert.throws(()=>a.auth_finish7(a.begin7_(u,false).challenge,r.codes[0],''));
m.set('idle:'+a.sign_(t),Date.now()-1800001);assert.throws(()=>a.verify_(t));assert.throws(()=>a.strong7_('short'));
console.log('MFA, recovery, hashing, admin lockout and session tests passed');
let old,deleted=false;
const sheet={getLastRow:()=>2,getRange:()=>({getValue:()=>old,setValues:x=>old=x[0][3]}),deleteRow:()=>deleted=true};
a.verify_=role=>({role});a.tab_=()=>sheet;a.keyMap_=()=>Object.fromEntries(['invoices','payments','customers','items'].map(c=>[c+'|id',2]));a.orderChanged_=()=>{};a.storeRows_=()=>[JSON.parse(old)];
for(const [c,prev,next] of [['invoices',{status:'Sent'},{status:'Draft'}],['invoices',{status:'Draft'},{status:'Paid'}],['payments',{},{}],['customers',{},{storeEnabled:true}]]){
old=JSON.stringify(prev);assert.throws(()=>a.api_set('staff',c,'id',JSON.stringify(next),null,null,old),/admin/);
if(c!=='invoices'||prev.status==='Sent')assert.throws(()=>a.api_delete('staff',c,'id',old),/admin/)}
old='{}';a.api_set('staff','items','id','{"id":"id"}',null,null,old);assert.throws(()=>a.api_set('staff','items','id','{}',null,null,'{}'),/changed/);a.api_delete('admin','items','id',old);assert(deleted);console.log('role and stale save checks passed');
const device={version:0,key:'SHOP:test',salt:'s',expires:Date.now()+86400000,lastActive:Date.now()-1799000};
m.set(device.key,JSON.stringify({salt:'s',active:true,cid:'client'}));
assert.equal(a.deviceUser_(device).cid,'client');
device.lastActive=Date.now()-1800001;
assert.throws(()=>a.deviceUser_(device),/Session ended/);
assert.equal(a.deviceUser_(device,true).cid,'client');
console.log('Store idle tests passed')


