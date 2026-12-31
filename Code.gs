/**
 * Invoice desk web app (server) with login.
 * - Serves the app (Index.html) at the web app URL.
 * - Stores all data in your Google Sheet, tab "Data": collection | id | updated | json
 * - Logins live in the tab "Users" (passwords are salted and hashed, never stored as text).
 *   The login ID is an email address.
 * - Every data call needs a signed session token that is only issued after a valid login.
 *
 * SHEET_ID is the id of your spreadsheet (the long text in its URL).
 */
const SHEET_ID = 'TEST_DATABASE_ID';
const DAILY_TEST_ID = 'TEST_DAILY_ORDER_ID';
const TAB = 'Data';
const USERS_TAB = 'Users';
const COLLECTIONS = ['invoices', 'quotes', 'customers', 'items', 'recurring', 'payments', 'leads', 'settings'];
const SESSION_HOURS = 12;   // normal sign-in
const REMEMBER_DAYS = 30;   // "Keep me signed in"
const MAX_FAILS = 5;        // wrong passwords allowed per email
const LOCK_SECONDS = 900;   // then locked for 15 minutes

// Browser tab icon. Upload favicon.png (in this folder) to a public place and paste its
// direct web address here; it must start with https:// and end with .png
const ICON_URL = '';

function doGet(e) {
  if(e&&e.parameter&&e.parameter.store==='1')return HtmlService.createHtmlOutputFromFile('Store').setTitle('Store').addMetaTag('viewport','width=device-width, initial-scale=1');
  const out = HtmlService.createHtmlOutputFromFile('Index')
    .setTitle('Invoice desk')
    .addMetaTag('viewport', 'width=device-width, initial-scale=1')
    .setXFrameOptionsMode(HtmlService.XFrameOptionsMode.DEFAULT);
  if (ICON_URL) out.setFaviconUrl(ICON_URL);
  return out;
}

/**
 * Run once from the editor. Creates the tabs and, if no login exists yet,
 * prints a one-time SETUP CODE in the execution log. Enter that code on the
 * app's first screen to create your admin login.
 */
// Run manually in the script editor. Do not process existing orders during installation.
function installMissingJobs_(){
 const existing=ScriptApp.getProjectTriggers().map(t=>t.getHandlerFunction());
 for(const [name,min] of [['generateStandingOrders_',15],['sendReturnReminders_',5],['archiveDailyProduction_',60]]){
 if(existing.includes(name))continue;
 const timer=ScriptApp.newTrigger(name).timeBased();
 (min===60?timer.everyHours(1):timer.everyMinutes(min)).create();
 }
}
function setup() {
  if(SHEET_ID.startsWith("TEST_")||DAILY_TEST_ID.startsWith("TEST_"))throw Error("Set both test sheet IDs first.");
  tab_();
  usersTab_();
  secret_();
  if(props_().getProperty('INSTALL_TEST_JOBS')==='yes')installMissingJobs_();
  if (!users_().length) {
    const code = newCode_();
    props_().setProperty('SETUP_CODE', code);
    Logger.log('SETUP CODE: ' + code + '   (open the web app and use it on the first screen)');
  } else {
    Logger.log('A login is already set up.');
  }
}

// ---------- sheets ----------
function tab_() {
  const ss = SpreadsheetApp.openById(SHEET_ID);
  let s = ss.getSheetByName(TAB);
  if (!s) {
    s = ss.insertSheet(TAB);
    s.appendRow(['collection', 'id', 'updated', 'json']);
    s.setFrozenRows(1);
    s.getRange('A:B').setNumberFormat('@');
  }
  return s;
}

function usersTab_() {
  const ss = SpreadsheetApp.openById(SHEET_ID);
  let s = ss.getSheetByName(USERS_TAB);
  if (!s) {
    s = ss.insertSheet(USERS_TAB);
    s.appendRow(['username', 'salt', 'hash', 'role', 'active', 'ver', 'name', 'created']);
    s.setFrozenRows(1);
    s.getRange('A:C').setNumberFormat('@');
  }
  return s;
}

function check_(c) {
  if (COLLECTIONS.indexOf(c) < 0) throw new Error('Unknown collection: ' + c);
}

function keyMap_(s) {
  const n = s.getLastRow(), map = {};
  if (n > 1) {
    const k = s.getRange(2, 1, n - 1, 2).getValues();
    for (let i = 0; i < k.length; i++) map[k[i][0] + '|' + k[i][1]] = i + 2;
  }
  return map;
}

// ---------- security helpers ----------
const props_ = () => PropertiesService.getScriptProperties();

function secret_() {
  let s = props_().getProperty('SECRET');
  if (!s) { s = Utilities.getUuid() + Utilities.getUuid(); props_().setProperty('SECRET', s); }
  return s;
}

function hex_(b) { return b.map(function (x) { return ('0' + (x & 255).toString(16)).slice(-2); }).join(''); }

function legacyHash_(salt, pw) {
  let h = salt + pw;
  for (let i = 0; i < 1500; i++) h = hex_(Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, h + salt));
  return h;
}

function newCode_(){return hex_(bytes7_()).slice(0,16).toUpperCase()}

function users_() {
  const cache = CacheService.getScriptCache(), hit = cache.get('users');
  if (hit) return JSON.parse(hit);
  const v = usersTab_().getDataRange().getValues(), out = [];
  for (let i = 1; i < v.length; i++) {
    const r = v[i];
    if (!r[0]) continue;
    out.push({
      row: i + 1, username: String(r[0]), salt: String(r[1]), hash: String(r[2]), role: String(r[3]),
      active: r[4] === true || String(r[4]).toLowerCase() === 'true',
      ver: Number(r[5]) || 1, name: String(r[6] || ''), created: Number(r[7]) || 0
    });
  }
  cache.put('users', JSON.stringify(out), 60);
  return out;
}

const dropUsers_ = () => CacheService.getScriptCache().remove('users');
const pub_ = u => ({ username: u.username, name: u.name, role: u.role });

function sign_(p) {
  return Utilities.base64EncodeWebSafe(Utilities.computeHmacSha256Signature(p, secret_()));
}

function token_(u, days) {
  if(u.role==='admin')days=0;const exp = Date.now() + (days ? days * 864e5 : SESSION_HOURS * 36e5);
  const p = Utilities.base64EncodeWebSafe(JSON.stringify({ u: u.username, v: u.ver, e: exp, nonce:Utilities.getUuid() }));
  const t=p+'.'+sign_(p);if(u.role==='admin')CacheService.getScriptCache().put('idle:'+sign_(t),String(Date.now()),1800);return t;
}

function verify_(t,production=false) {
  const parts = String(t || '').split('.');
  if (parts.length !== 2 || sign_(parts[0]) !== parts[1]) throw new Error('unauthorized');
  let c;
  try { c = JSON.parse(Utilities.newBlob(Utilities.base64DecodeWebSafe(parts[0])).getDataAsString()); }
  catch (e) { throw new Error('unauthorized'); }
  if (!c || c.e < Date.now()) throw new Error('unauthorized');
  const u = users_().find(function (x) { return x.username === c.u; });
  if (!u || !u.active || u.ver !== c.v || (u.role==='kitchen'&&!production)) throw new Error('unauthorized');
  if(u.role==='admin'&&!(Number(CacheService.getScriptCache().get('idle:'+sign_(t)))>Date.now()-1800000))throw Error('unauthorized');
  return u;
}

function admin_(t) {
  const u = verify_(t);
  if (u.role !== 'admin') throw new Error('Only an admin can do this.');
  return u;
}

function failKey_(u) { return 'f:' + String(u).toLowerCase(); }

function checkLock_(u) {
  const c = CacheService.getScriptCache();
  if (Number(c.get(failKey_(u)) || 0) >= MAX_FAILS)
    throw new Error('Too many attempts. Try again in 15 minutes.');
}

function bump_(u) {
  const c = CacheService.getScriptCache();
  [failKey_(u)].forEach(function (k) { c.put(k, String((Number(c.get(k)) || 0) + 1), LOCK_SECONDS); });
}

function validUser_(un) {
  if (un.length > 100 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(un)) throw new Error('Enter a valid email address.');
}

function validPass_(pw) {
  if (String(pw || '').length < 8) throw new Error('Password must be at least 8 characters.');
  if (String(pw).length > 200) throw new Error('Password is too long.');
}

function addUser_(un, pw, role, name) {
  const salt = Utilities.getUuid();
  usersTab_().appendRow([un, salt, hash_(salt, pw), role, true, 1, name || '', Date.now()]);
  dropUsers_();
}

// ---------- login ----------
function auth_status() {
  return { needsSetup: users_().length === 0 };
}

function auth_setup(code, username, password, name) {
  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    if (users_().length) throw new Error('A login is already set up.');
    checkLock_('setup');
    const real = props_().getProperty('SETUP_CODE');
    if (!real || String(code || '').trim().toUpperCase() !== real) { bump_('setup'); throw new Error('The setup code is not correct.'); }
    const un = String(username || '').trim().toLowerCase();
    validUser_(un); strong7_(password);
    addUser_(un, String(password), 'admin', String(name || '').trim());
    props_().deleteProperty('SETUP_CODE');
    const u = users_().find(function (x) { return x.username === un; });
    return begin7_(u,false);
  } finally {
    lock.releaseLock();
  }
}

function auth_login(username, password, remember) {
  const un = String(username || '').trim().toLowerCase();

  const u = users_().find(function (x) { return x.username === un; });
  if(!u||u.role!=='admin')checkLock_(un);else if(Number(CacheService.getScriptCache().get(failKey_(un)))>=MAX_FAILS)Utilities.sleep(1500);
  const ok = u && u.active && match7_(u,String(password||''));
  if (!ok && un.length<=80 && props_().getProperty('SHOP:'+un)) return {storeToken:shopLogin(un,password)};
  if (!ok) { bump_(un);audit7_(un,'Login failed'); throw new Error('Wrong email or password.'); }
  CacheService.getScriptCache().remove(failKey_(un));
  if(u.role==='admin'&&password.length<14)return begin7_(u,true);
  if(!u.hash.startsWith('$2'))storeLock_(()=>{
    const row=usersTab_().getRange(u.row,1,1,6).getValues()[0];
    if(row[0]!==un||row[2]!==u.hash||+row[5]!==u.ver)throw Error('Account changed. Sign in again.');
    usersTab_().getRange(u.row,3).setValue(hash_(u.salt,password));dropUsers_()
  });
  if(u.role==='admin')return begin7_(u,false);
  audit7_(un,'Login');
  return { token: token_(u, remember ? REMEMBER_DAYS : 0), user: pub_(u) };
}

function api_ping(token) {
  return pub_(verify_(token));
}

/** Change your own password (admin only; admins reset staff passwords from the Users list). */
function auth_change(token, oldPw, newPw) {
  const u = admin_(token);
  if (!match7_(u,String(oldPw||''))) throw new Error('Current password is not correct.');
  strong7_(newPw);
  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const salt = Utilities.getUuid(), ver = u.ver + 1;
    usersTab_().getRange(u.row, 2, 1, 5).setValues([[salt, hash_(salt, String(newPw)), u.role, true, ver]]);
    dropUsers_();
  } finally {
    lock.releaseLock();
  }
  const nu = users_().find(function (x) { return x.username === u.username; });
  return { token: token_(nu, 0), ok: true };
}

// ---------- user management (admin) ----------
function adm_users(token) {
  admin_(token);
  return users_().map(function (u) { return { username: u.username, name: u.name, role: u.role, active: u.active }; });
}

function adm_save(token, o) {
  admin_(token);
  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const un = String(o.username || '').trim().toLowerCase();
    const role = o.role === 'admin' ? 'admin' : o.role === 'kitchen' ? 'kitchen' : 'staff', active = o.active !== false;
    const all = users_(), ex = all.find(function (x) { return x.username === un; });
    if (!ex) validUser_(un);if(role==='admin'&&(!ex||ex.role!=='admin'||o.password))strong7_(o.password);
    const adminsLeft = all.filter(function (x) { return x.active && x.role === 'admin' && x.username !== un; }).length + (active && role === 'admin' ? 1 : 0);
    if (adminsLeft < 1) throw new Error('At least one active admin is needed.');
    if (!ex) {
      validPass_(o.password);
      addUser_(un, String(o.password), role, String(o.name || '').trim());
    } else {
      const s = usersTab_();
      let salt = ex.salt, hash = ex.hash, ver = ex.ver;
      if (o.password) { validPass_(o.password); salt = Utilities.getUuid(); hash = hash_(salt, String(o.password)); ver = ex.ver + 1; }
      if(ex.role!==role)ver++;if (!active && ex.active) ver = ver + 1; // ends the user's current sessions
      s.getRange(ex.row, 2, 1, 6).setValues([[salt, hash, role, active, ver, String(o.name || '').trim()]]);
      dropUsers_();
    }
  } finally {
    lock.releaseLock();
  }
  return adm_users(token);
}

function adm_delete(token, username) {
  const me = admin_(token), un = String(username || '').trim().toLowerCase();
  if (un === me.username) throw new Error('You cannot delete your own login.');
  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const all = users_(), ex = all.find(function (x) { return x.username === un; });
    if (!ex) throw new Error('User not found.');
    if (ex.role === 'admin' && all.filter(function (x) { return x.active && x.role === 'admin' && x.username !== un; }).length < 1)
      throw new Error('At least one active admin is needed.');
    usersTab_().deleteRow(ex.row);props_().deleteProperty('MFA:'+un);audit7_(me.username,'Delete user',un);
    dropUsers_();
  } finally {
    lock.releaseLock();
  }
  return adm_users(token);
}

// ---------- data (needs a valid session token) ----------
/** Everything, grouped by collection: { invoices: [{id, updated, json}], ... } */
function visitRow_(v){
  if(!v||!v.id||!v.ref||!v.name||!String(v.rep||'').trim()||!String(v.points||'').trim()||!v.when)throw Error('Incomplete visit.');
  if(v.type!=='No follow-up'&&(!v.next||v.next<=v.when))throw Error('Check the follow-up time.');
  const proof=v.photo;
  if(typeof proof!=='string'||proof.length>48000||!/^data:image\/jpeg;base64,\/9j\/[A-Za-z0-9+/]+=*$/.test(proof))throw Error('A visit photo is required.');
  const bytes=Utilities.base64Decode(proof.split(',')[1]);
  if(bytes.length<100||bytes[bytes.length-2]!==-1||bytes[bytes.length-1]!==-39)throw Error('Invalid JPEG.');
  delete v.photo;
  return ['visits',String(v.id),Date.now(),JSON.stringify(v),proof];
}
function checkVisitCapture_(v){
  const p=v.proof;
  if(!p||![p.at,p.offset,p.lat,p.lng,p.accuracy].every(Number.isFinite)||Math.abs(p.lat)>90||Math.abs(p.lng)>180||p.accuracy<0||Math.abs(p.offset)>840||p.at<=0||p.at>Date.now()+300000||
     new Date(p.at+p.offset*60000).toISOString().slice(0,16)!==v.when)
    throw Error('Capture a new visit photo with time and location enabled.');
}
function api_visitSave(token,json,complete){
  const user=verify_(token),v=JSON.parse(json),lock=LockService.getScriptLock();
  lock.waitLock(20000);
  try{
    const sheet=tab_(),row=keyMap_(sheet)['visits|'+v.id];
    if(row){
      const saved=JSON.parse(sheet.getRange(row,4).getValue());
      if(!complete){
        if(saved.account===user.username&&saved.created===v.created)return saved;
        throw Error('Visit already exists.');
      }
      if(!saved.next)throw Error('No follow-up scheduled.');
      if(!saved.done){
        saved.done=Date.now();saved.doneBy=user.username;
        sheet.getRange(row,3,1,2).setValues([[saved.done,JSON.stringify(saved)]]);
      }
      return saved;
    }
    if(complete)throw Error('Visit not found.');
    checkVisitCapture_(v);
    v.rep=user.name||user.username;v.account=user.username;delete v.done;delete v.doneBy;
    sheet.getRange(sheet.getLastRow()+1,1,1,5).setValues([visitRow_(v)]);
    return v;
  }finally{lock.releaseLock()}
}
function api_visitPhotos(token,ids){
  verify_(token);
  const sheet=tab_(),map=keyMap_(sheet);
  return ids.map(function(id){
    const row=map['visits|'+id];
    if(!row)throw Error('Visit not found.');
    return sheet.getRange(row,5).getValue();
  });
}
function api_all(token) {
  verify_(token);
  const sheet=tab_(),v=sheet.getRange(1,1,sheet.getLastRow(),4).getValues(), out = {};
  for (let i = 1; i < v.length; i++) {
    const c = String(v[i][0]);
    if (!c || c==='payClaims') continue;
    (out[c] = out[c] || []).push({ id: String(v[i][1]), updated: Number(v[i][2]) || 0, json: String(v[i][3]) });
  }
  return out;
}

function invoiceEditGuard_(prev,next,actor,reason,base){
 const history=prev.editHistory||[];
 if(JSON.stringify(history)!==JSON.stringify(next.editHistory||[]))throw Error('Invoice history changed. Reopen the invoice.');
 const keys=['no','cid','client','caddr','from','to','date','terms','tax','disc','items','notes'];
 const changed=keys.some(k=>JSON.stringify(prev[k])!==JSON.stringify(next[k]))||next.status==='Draft';
 if(['Sent','Paid'].includes(prev.status)&&changed){
 if(typeof reason!=='string'||!reason.trim()||reason.length>500)throw Error('A reason is required to edit a sent invoice.');
 if(base!==JSON.stringify(prev))throw Error('Invoice changed. Reopen it before editing.');
 next.editHistory=history.concat({by:actor.username,at:Date.now(),reason:reason.trim()});
 }else if(base)throw Error('Invoice status changed. Reopen it before editing.');
 return JSON.stringify(next)
}
function validDay_(v){
 if(typeof v!=='string'||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(v))return false;
 const date=new Date(v+'T00:00:00Z');
 return Number.isFinite(+date)&&date.toISOString().slice(0,10)===v;
}
function invoiceKey_(o){return String(o.no||'').trim().toLowerCase()}
function validateInvoice_(next,prev,all,id){
 const key=invoiceKey_(next);
 if(key&&(!prev||invoiceKey_(prev)!==key)&&all.some(v=>v.id!==id&&invoiceKey_(v)===key))throw Error('Invoice number '+next.no+' already exists. Choose another number.');
 const credits=v=>(v.items||[]).filter(x=>x.creditId);
 if(JSON.stringify(credits(next))!==JSON.stringify(credits(prev||{})))throw Error('Only approved returns can change credits.');
 for(const line of next.items||[]){
 if(line.creditId)continue;
 if([line.q,line.r].some(n=>!Number.isFinite(Number(n??0))||Number(n)<0))throw Error('Quantity and rate must be zero or positive.');
 }
}
function api_set(token, c, id, json, reason, base, expected) {
  const actor=verify_(token);
  check_(c);
  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const s = tab_(), row = keyMap_(s)[c + '|' + id] || s.getLastRow() + 1;
    version7_(s,row,base||expected);
    if(c==='customers'&&actor.role!=='admin'){
      const old=row>s.getLastRow()?{}:JSON.parse(s.getRange(row,4).getValue()),next=JSON.parse(json);
      if(!!old.storeEnabled!==!!next.storeEnabled||old.storeEnabled&&old.storeName!==next.storeName)throw Error('Only admins can change Store access.')
    }
    if(base&&row>s.getLastRow())throw Error('Invoice no longer exists.');
    if(c==='settings'&&actor.role!=='admin'){
      if(id!=='biz')throw Error('Only admins can create settings.');
      const biz=row>s.getLastRow()?{}:JSON.parse(s.getRange(row,4).getValue()),input=JSON.parse(json);
      for(const key of ['favs','rfavs','views'])if(Array.isArray(input[key]))biz[key]=input[key];
      json=JSON.stringify(biz);
    }
    if(actor.role!=='admin'){
      if(c==='payments')throw Error('Only admins can change payments.');
      if(c==='invoices'){
        const was=row>s.getLastRow()?'':JSON.parse(s.getRange(row,4).getValue()).status,now=JSON.parse(json).status;
        if(now!==was&&(now==='Paid'||['Sent','Paid'].includes(was)))throw Error('Only admins can change this invoice status.');
      }
    }
    guardSchedule_(s,c,id,json);
    if(c==='invoices'&&row<=s.getLastRow()){
      const prev=JSON.parse(s.getRange(row,4).getValue()),next=JSON.parse(json);
      json=invoiceEditGuard_(prev,next,actor,reason,base);
      if(prev.items.some(x=>x.creditId)&&(prev.cid!==next.cid||prev.date!==next.date||JSON.stringify(prev.items.filter(x=>x.creditId))!==JSON.stringify(next.items.filter(x=>x.creditId))))throw Error('Refresh the invoice before editing approved returns.');
    }
    s.getRange(row, 1, 1, 4).setValues([[c, String(id), Date.now(), String(json)]]);
    if(['customers','invoices','recurring','items'].includes(c))orderChanged_();
    if(c==='payments')audit7_(actor.username,'Save payment',id);
    if(c==='invoices'&&JSON.parse(json).status==='Paid')audit7_(actor.username,'Invoice paid',id);
    SpreadsheetApp.flush();return json;
  } finally {
    lock.releaseLock();
  }
}

function api_delete(token, c, id, expected) {
  const actor=verify_(token);
  check_(c);
  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const s = tab_(), row = keyMap_(s)[c + '|' + id];
    if(actor.role!=='admin'&&c==='payments')throw Error('Only admins can change payments.');
    if(actor.role!=='admin'&&(c==='settings'||(c==='invoices'&&row&&['Sent','Paid'].includes(JSON.parse(s.getRange(row,4).getValue()).status))))throw Error('Only admins can delete this record.');
    if(actor.role!=='admin'&&c==='customers')throw Error('Only admins can delete customers.');
    version7_(s,row,expected);
    if (row){s.deleteRow(row);SpreadsheetApp.flush();audit7_(actor.username,'Delete '+c,id);orderChanged_()}
    return !!row;
  } finally {
    lock.releaseLock();
  }
}

/** payload JSON: { collection: [{id, data}] } (used by "Restore from file"; admin only) */
function api_bulk(token, payloadJson) {
  admin_(token);
  const p = JSON.parse(payloadJson);
  const lock = LockService.getScriptLock();
  lock.waitLock(30000);
  try {
    const s = tab_(), map = keyMap_(s), now = Date.now(), add = [];
    if(p.invoices?.length){
      const incoming=new Set(p.invoices.map(d=>d.id)),all=storeRows_(s,'invoices').filter(v=>!incoming.has(v.id));
      for(const d of p.invoices){
        const v=d.data;
        validateInvoice_(v,{items:(v.items||[]).filter(x=>x.creditId)},all,d.id);
        all.push({...v,id:d.id});
      }
    }
    Object.keys(p).forEach(function (c) {
      if(c==='visits'){
        (p[c]||[]).forEach(function(d){
          const rec=visitRow_(d.data),row=map['visits|'+rec[1]]||s.getLastRow()+1;
          s.getRange(row,1,1,5).setValues([rec]);
          map['visits|'+rec[1]]=row;
        });
        return;
      }
      check_(c);
      (p[c] || []).forEach(function (d) {
        const rec = [c, String(d.id), now, JSON.stringify(d.data)], row = map[c + '|' + d.id];
        if (row) s.getRange(row, 1, 1, 4).setValues([rec]); else add.push(rec);
      });
    });
    if (add.length) s.getRange(s.getLastRow() + 1, 1, add.length, 4).setValues(add);
    audit7_(admin_(token).username,'Restore records',Object.keys(p).join(','));return add.length;
  } finally {
    lock.releaseLock();
  }
}

function storeLock_(fn){
 const lock=LockService.getScriptLock();lock.waitLock(25000);
 try{return fn()}finally{SpreadsheetApp.flush();lock.releaseLock()}
}
function storeRows_(s,c){
 return s.getRange(1,1,s.getLastRow(),4).getValues().filter(r=>r[0]===c).map(r=>JSON.parse(r[3]));
}
function shopCustomer_(s,id){
 const c=storeRows_(s,'customers').find(x=>x.id===id&&x.storeEnabled);
 if(!c)throw Error('Store unavailable');return c;
}

function adm_shop(token,cid,user,password,previous){
 admin_(token);
 user=String(user).trim().toLowerCase();
 if(!/^[a-z0-9_.@-]{3,80}$/.test(user))throw Error('Invalid ID');
 return storeLock_(()=>{
  shopCustomer_(tab_(),cid);
  const p=props_(),key='SHOP:'+user,prior='SHOP:'+(previous||''),all=p.getProperties();
  if(users_().some(u=>u.username===user)||Object.keys(all).some(k=>k.startsWith('SHOP:')&&k!==prior&&(k===key||JSON.parse(all[k]).cid===cid)))throw Error('ID already used or login changed. Refresh.');
  const old=JSON.parse(all[prior]||'null');
  if(old&&old.cid!==cid)throw Error('Invalid store');
  if((!old||password)&&(typeof password!=='string'||password.length<8||password.length>128))throw Error('Use 8 to 128 characters.');
  const salt=password?Utilities.getUuid():old.salt;
  p.setProperty(key,JSON.stringify({cid,salt,hash:password?hash_(salt,password):old.hash,active:!old||old.active!==false,version:Utilities.getUuid()}));
  if(old&&key!==prior)p.deleteProperty(prior);
  return true
 })
}
function adm_storeActive(token,cid,user,active){
 admin_(token);return storeLock_(()=>{
 const key='SHOP:'+user,p=props_(),u=JSON.parse(p.getProperty(key)||'null');
 if(!u||u.cid!==cid)throw Error('Refresh Store');
 u.active=active===true;u.version=Utilities.getUuid();p.setProperty(key,JSON.stringify(u));return true
 })
}
function shopLogin(user,pw){
 user=String(user).trim().toLowerCase();if(user.length>80||String(pw).length>128)throw Error('Invalid login');
 checkLock_('shop:'+user);
 const key='SHOP:'+user,u=JSON.parse(props_().getProperty(key)||'null');
 if(!u||u.active===false||!match7_(u,String(pw))){audit7_(user,'Store login failed');bump_('shop:'+user);throw Error('Invalid login')}
 shopCustomer_(tab_(),u.cid);
 if(!u.hash.startsWith('$2'))storeLock_(()=>{
 const current=JSON.parse(props_().getProperty(key)||'null');
 if(!current||current.hash!==u.hash||current.active===false)throw Error('Sign in again.');
 current.hash=hash_(current.salt,pw);props_().setProperty(key,JSON.stringify(current))
 });
 audit7_(user,'Store login');
 const t=Utilities.getUuid()+Utilities.getUuid();

 props_().setProperty('DEV:'+sign_(t),JSON.stringify({key,salt:u.salt,version:u.version||0,lastActive:Date.now(),expires:Date.now()+90*86400000}));return t
}
function shopOut(t){return storeLock_(()=>{props_().deleteProperty('DEV:'+sign_(t));return true})}
function shopActivity(t){
 return storeLock_(()=>{
 const p=props_(),k='DEV:'+sign_(t),a=JSON.parse(p.getProperty(k)||'null');
 deviceUser_(a);
 a.lastActive=Date.now();p.setProperty(k,JSON.stringify(a));return true
 })
}
function deviceUser_(auth,reminder=false){
 if(!reminder&&!(auth&&auth.lastActive>Date.now()-1800000))throw Error('Session ended. Sign in again.');
 const u=auth&&JSON.parse(props_().getProperty(auth.key)||'null');
 if(!u||auth.expires<=Date.now()||u.active===false||u.salt!==auth.salt||(u.version||0)!==auth.version)throw Error('Session ended. Sign in again.');
 return u
}
function shopIdentity_(t){
 return shopCustomer_(tab_(),deviceUser_(JSON.parse(props_().getProperty('DEV:'+sign_(t))||'null')).cid)
}
function shopLines_(v,orders){
 return v.items.map((x,i)=>({id:String(i),name:x.d,price:+x.r,max:Math.floor(x.q-v.items.reduce((n,y)=>n+(y.returnIndex===i?+y.q:0),0)-orders.filter(o=>o.invoice===v.id&&o.status==='Pending'&&!v.items.some(y=>y.creditId===o.id)).reduce((n,o)=>n+o.lines.reduce((z,l)=>z+(l.id===String(i)?l.qty:0),0),0))})).filter(x=>x.price>0&&x.max>0)
}
function newOrderInvoice_(o,c,all,biz){
 const seq=all.reduce((m,v)=>Math.max(m,Number((String(v.no).match(/\d+$/)||[0])[0])),0)+1;
 const terms={'Due on Receipt':0,'Net 7':7,'Net 15':15,'Net 30':30,'Net 60':60};
 return {id:'store-'+o.id,storeOrderId:o.id,created:Date.now(),no:'INV-'+String(seq).padStart(4,'0'),cid:c.id,client:c.name,caddr:c.addr||'',date:o.date,from:o.date,to:o.date,terms:terms[c.terms]??7,items:o.lines.map(l=>({d:l.name,q:l.qty,r:l.price})),tax:0,disc:0,status:'Sent',notes:biz.invoiceTerms||''};
}
function invoiceForOrder_(s,o){
 const all=storeRows_(s,'invoices');
 let v=all.find(i=>i.id==='store-'+o.id);
 if(!v){
 const customer=storeRows_(s,'customers').find(x=>x.id===o.cid);
 if(!customer)throw Error('Customer not found');
 if(all.some(i=>sameDay_(i,customer,o.date)))throw Error('Invoice already exists for this customer and date. Review Invoices.');
 v=newOrderInvoice_(o,customer,all,storeRows_(s,'settings')[0]||{});
 if(o.profile){v.rid=o.profile;v.tax=+o.tax||0;v.disc=+o.disc||0;v.notes=o.notes||v.notes;v.terms=({'Due on Receipt':0,'Net 7':7,'Net 15':15,'Net 30':30,'Net 60':60})[o.terms]??v.terms}
 s.getRange(s.getLastRow()+1,1,1,4).setValues([['invoices',v.id,v.created,JSON.stringify(v)]]);
 }else if(v.cid!==o.cid||v.date!==o.date)throw Error('Existing invoice changed');
 o.invoiceId=v.id;o.no=v.no;
}
function storeToday_(){return Utilities.formatDate(new Date(),'Asia/Kolkata','yyyy-MM-dd')}
function miniBill_(invoice){
 const value=lines=>lines.reduce((n,l)=>n+Number(l.q)*Number(l.r),0);
 return {original:value(invoice.items.filter(l=>!l.creditId)),current:value(invoice.items),disc:+invoice.disc||0,tax:+invoice.tax||0}
}
function historyRows_(orders,invoices,customerId){
 const net=(v,lines)=>Math.round(lines.reduce((a,l)=>a+l.q*l.r,0)*(1-(v.disc||0)/100)*(1+(v.tax||0)/100)*100);
 const gross=v=>net(v,v.items.filter(l=>!l.creditId));
 const scoped=invoices.filter(v=>v.cid&&(!customerId||v.cid===customerId));
 const seen=new Set(),result=[];
 for(const o of orders){
  if(customerId&&o.cid!==customerId)continue;
  const linked=o.invoice||o.invoiceId;
  const v=scoped.find(i=>i.cid===o.cid&&(linked?i.id===linked:i.storeOrderId===o.id||i.id==='store-'+o.id));
  if(v&&!o.invoice)seen.add(v.id);
  const entry={...o};
  if(v){
   if(customerId&&!o.invoice){
    entry.amountPaise=gross(v);
    entry.lines=v.items.filter(l=>!l.creditId).map(l=>({name:l.d,qty:l.q,price:l.r}))
   }
   entry.invoiceDate=v.date;
   if(o.invoice){
    const i=v.items.findIndex(x=>x.creditId===o.id);
    entry.bill=miniBill_(v);
    if(customerId&&i>=0){
     const prior=v.items.slice(0,i);
     entry.amountPaise=net(v,prior)-net(v,prior.concat(v.items.filter(l=>l.creditId===o.id)))
    }
    if(i>=0)entry.bill.current=v.items.slice(0,i).reduce((a,x)=>a+x.q*x.r,0);
   }
   entry.no=v.no;
   entry.invoiceStatus=v.status;
   if(!o.invoice)entry.profile=v.rid||o.profile||'';
  }
  if(customerId){delete entry.by;delete entry.photo}
  result.push(entry);
 }
 for(const v of scoped){
  if((!v.rid&&!(customerId&&orders.some(o=>o.invoice===v.id)))||seen.has(v.id)||!['Sent','Paid','Draft'].includes(v.status))continue;
  if(customerId&&v.status==='Draft')continue;
  result.push({amountPaise:gross(v),id:'history-'+v.id,cid:v.cid,name:v.client,invoiceId:v.id,recurringOnly:true,profile:v.rid,
    no:v.no,date:v.date,invoiceDate:v.date,invoiceStatus:v.status,status:v.status,
    lines:v.items.filter(x=>!x.creditId).map(x=>({name:x.d,price:+x.r,qty:+x.q}))});
 }
 return result.sort((a,b)=>String(b.date).localeCompare(String(a.date)));
}
function orderVersion_(){
 return (props_().getProperty('ORDER_REV')||'initial')+'|'+storeToday_()
}
function orderChanged_(confirmedDate){
 SpreadsheetApp.flush();
 const stamp=Utilities.getUuid();
 const values={ORDER_REV:stamp};
 if(confirmedDate)values.ORDER_CONFIRM=stamp+'|'+confirmedDate;
 props_().setProperties(values)
}
function orderFeed_(){
 const s=tab_();
 const rows=s.getRange(1,1,s.getLastRow(),4).getValues();
 const groups={storeOrders:[],invoices:[],customers:[],items:[],recurring:[],storePause:[]};
 let latest=0,confirmation='';
 for(const [kind,id,updated,json] of rows){
 if(!Object.prototype.hasOwnProperty.call(groups,kind))continue;
 const obj=JSON.parse(json);
 groups[kind].push(obj);
 if(kind==='storeOrders'&&!obj.invoice&&obj.status==='Confirmed'&&Number(updated)>=latest){
 latest=Number(updated);confirmation=latest+'|'+obj.date
 }
 }
 return {groups,confirmation}
}
function syncSite_(){return 'S7-'+sign_('site:'+SHEET_ID).slice(0,6)}
function shopData(t,requestedDate,known){
 const auth=deviceUser_(JSON.parse(props_().getProperty('DEV:'+sign_(t))||'null'));
 const {groups}=orderFeed_(),c=groups.customers.find(x=>x.id===auth.cid&&x.storeEnabled);
 if(!c)throw Error('Store unavailable');
 const orders=groups.storeOrders.filter(x=>x.cid===c.id);
 const today=storeToday_(),profile=groups.recurring.find(p=>p.cid===c.id&&p.standing&&p.status==='Active');
 orders.forEach(o=>{o.editable=!!changeable_(o)});
 const invoices=groups.invoices.filter(i=>i.cid===c.id);
 const returnDate=requestedDate||today;
 const pause=groups.storePause.find(a=>a.cid===c.id)||null;
 const revision=sign_(JSON.stringify([today,returnDate,orders,invoices,profile,pause,c.name,c.storeName,groups.items]));
 if(known&&known===revision)return {unchanged:true,site:syncSite_()};
 if(typeof returnDate!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(returnDate)||returnDate>today||!Number.isFinite(Date.parse(returnDate))||new Date(returnDate).toISOString().slice(0,10)!==returnDate)throw Error('Select today or a past date.');
 return {site:syncSite_(),syncVersion:revision,returnDate,history:historyRows_(orders,invoices,c.id),today,standing:profile?{name:profile.name,cutoff:profile.cutoff}:null,pause,name:c.storeName||c.name,orders:orders.reverse(),items:groups.items.map(x=>({id:x.id,name:x.name,price:+x.price,max:9999})),invoices:invoices.filter(v=>v.status==='Sent'&&v.date===returnDate).reverse().map(v=>({id:v.id,no:v.no,date:v.date,bill:miniBill_(v),items:shopLines_(v,orders)})).filter(v=>v.items.length)}
}
function shopSubmit(t,d){
 return storeLock_(()=>{
 const c=shopIdentity_(t),s=tab_(),data=shopData(t,d.invoice?d.returnDate:null),v=d.invoice&&data.invoices.find(x=>x.id===d.invoice);
 if(d.invoice&&!v)throw Error('Invoice unavailable. Refresh.');
 if(!v&&d.date<data.today)throw Error('Choose today or a later date');
 if(!v&&!validDay_(d.date))throw Error('Choose delivery date');
 if(!v){
 if(data.orders.some(o=>!o.invoice&&o.date===d.date&&o.status!=='Skipped')||storeRows_(s,'invoices').some(i=>sameDay_(i,c,d.date)))throw Error('An order or invoice already exists. Check Orders & history.');
 if(storeRows_(s,'recurring').some(p=>p.cid===c.id&&dueStanding_(p,d.date))&&!data.orders.some(o=>o.auto&&o.date===d.date&&o.status==='Skipped'))throw Error('Scheduled delivery. Make changes in Daily order after generation.');
 }
 const list=v?v.items:data.items;
 const lines=list.filter(x=>d.qty[x.id]>0).map(x=>{
 const qty=d.qty[x.id];if(!Number.isInteger(qty)||qty>x.max)throw Error('Check quantities');
 return {id:x.id,name:x.name,price:x.price,qty}
 });
 if(!lines.length||lines.length!==Object.keys(d.qty).length)throw Error('Refresh and check quantities');
 if(v&&(!/^data:image\/jpeg;base64,\/9j\/[A-Za-z0-9+/]+=*$/.test(d.photo)||d.photo.length>48000||Utilities.base64Decode(d.photo.split(',')[1]).length<150))throw Error('A return photo is required');
 const id=Utilities.getUuid(),o={id,cid:c.id,name:data.name,invoice:v?v.id:'',no:v?v.no:'',date:v?v.date:d.date,lines,status:'Pending',reason:String(d.reason||'').slice(0,200)};
 s.getRange(s.getLastRow()+1,1,1,5).setValues([['storeOrders',id,Date.now(),JSON.stringify(o),v?d.photo:'']]);orderChanged_();if(v)props_().setProperty('DONE:'+c.id,data.today);return true
 })
}
function api_shopList(token,orders){
 const u=verify_(token),admin=u.role==='admin',s=tab_();
 if(orders){generateStandingOrders_();return {admin,site:syncSite_(),orders:historyRows_(storeRows_(s,'storeOrders').reverse(),storeRows_(s,'invoices'))}};
 const ids=new Map();
 Object.entries(props_().getProperties()).forEach(([k,v])=>{if(k.startsWith('SHOP:')){const a=JSON.parse(v);ids.set(a.cid,{user:k.slice(5),active:a.active!==false})}});
 const stores=storeRows_(s,'customers').filter(c=>c.storeEnabled||ids.has(c.id)).map(c=>{
 const login=ids.get(c.id),enabled=!!c.storeEnabled,active=!!(enabled&&login&&login.active);
 return {id:c.id,customer:c.name,name:c.storeName||c.name,user:admin&&login?login.user:'',active,enabled,status:!enabled?'Store disabled':!login?'No login':active?'Active':'Inactive'}
 });
 return {admin,stores,url:ScriptApp.getService().getUrl()||''}
}
function adm_proof(token,id){
 admin_(token);const s=tab_();return s.getRange(keyMap_(s)['storeOrders|'+id],5).getValue()
}
function checkOrderLines_(lines,expected){
 const shown=typeof expected==='string'?JSON.parse(expected):expected;
 if(!Array.isArray(shown)||shown.length!==lines.length||!lines.every((l,i)=>{
 const x=shown[i];
 return x&&x.id===l.id&&x.name===l.name&&x.price===l.price&&x.qty===l.qty
 }))throw Error('Customer changed order. Refresh first.')
}
function confirmationReceipt_(s,o){
 const invoiceId=o.invoice||o.invoiceId;
 const row=keyMap_(s)['invoices|'+invoiceId];
 if(!row)throw Error('Missing linked invoice. Check the invoice list before retrying.');
 const v=JSON.parse(s.getRange(row,4).getValue());
 if(v.id!==invoiceId||v.cid!==o.cid||v.date!==o.date||(o.invoice?!v.items.some(x=>x.creditId===o.id):v.storeOrderId!==o.id))throw Error('Invoice link could not be verified. Review the order.');
 return {id:o.id,date:o.date,status:o.status,no:v.no}
}
function adm_confirmShop(token,id,expected){
 const u=admin_(token);
 return storeLock_(()=>{
 const s=tab_(),map=keyMap_(s),row=map['storeOrders|'+id],o=JSON.parse(s.getRange(row,4).getValue());
 if(o.id!==id)throw Error('Order changed. Refresh and retry.');if(o.status!=='Pending'){if(o.status===(o.invoice?'Approved':'Confirmed'))return confirmationReceipt_(s,o);throw Error('This order is '+o.status+'. Refresh before continuing.')}
 checkOrderLines_(o.lines,expected);
 if(o.invoice){
 const r=map['invoices|'+o.invoice];if(!r)throw Error('Invoice missing');
 const v=JSON.parse(s.getRange(r,4).getValue());
 if(v.cid!==o.cid||v.date!==o.date||v.status!=='Sent'||!s.getRange(row,5).getValue())throw Error('Check original invoice and proof');
 if(!v.items.some(x=>x.creditId===id)){
 const available=shopLines_(v,[]);
 o.lines.forEach(l=>{
 const x=available.find(a=>a.id===l.id);
 if(!x||x.name!==l.name||x.price!==l.price||l.qty>x.max)throw Error('Invoice changed. Review the original items.');
 v.items.push({d:'Return '+x.name,r:-x.price,q:l.qty,creditId:id,returnIndex:+l.id})
 });
 s.getRange(r,3,1,2).setValues([[Date.now(),JSON.stringify(v)]])
 }
 }
 if(!o.invoice)invoiceForOrder_(s,o);
 o.status=o.invoice?'Approved':'Confirmed';o.by=u.username;
 s.getRange(row,3,1,2).setValues([[Date.now(),JSON.stringify(o)]]);orderChanged_(o.invoice?'':o.date);
 const saved=JSON.parse(s.getRange(row,4).getValue());
 if(saved.id!==id||saved.status!==o.status)throw Error('Order status could not be verified. Refresh Orders before retrying.');
 return confirmationReceipt_(s,saved)
 })
}

function plusDay_(date){return new Date(Date.parse(date+'T00:00:00Z')+86400000).toISOString().slice(0,10)}
function clockIST_(){return Utilities.formatDate(new Date(),'Asia/Kolkata','HH:mm')}
function dueStanding_(p,date){
 return p.standing&&p.status==='Active'&&date>=p.start&&(p.never||!p.end||date<=p.end)&&p.days.includes(new Date(date+'T00:00:00Z').getUTCDay())&&!(p.exceptions||[]).includes(date)
}
function sameDay_(i,c,date){
 return i.date===date&&(i.cid?i.cid===c.id:String(i.client||'').trim().toLowerCase()===String(c.name).trim().toLowerCase())
}
function installStandingOrders_(){
 const fn='generateStandingOrders_';
 if(!ScriptApp.getProjectTriggers().some(t=>t.getHandlerFunction()===fn))ScriptApp.newTrigger(fn).timeBased().everyMinutes(15).create();
 generateStandingOrders_()
}
function generateStandingOrders_(){
 return storeLock_(()=>{
 const s=tab_(),profiles=storeRows_(s,'recurring').filter(p=>p.standing&&p.status==='Active');
 if(!profiles.length)return;
 const customers=storeRows_(s,'customers'),items=storeRows_(s,'items'),invoices=storeRows_(s,'invoices'),orders=storeRows_(s,'storeOrders'),pauses=storeRows_(s,'storePause'),today=storeToday_(),time=clockIST_(),add=[];
 for(const p of profiles){
 const c=customers.find(x=>x.id===p.cid&&x.storeEnabled);if(!c)continue;
 for(const date of [today,plusDay_(today)]){
 if(!dueStanding_(p,date)||(date!==today&&time<p.generateAt))continue;
 if(pauses.some(a=>a.cid===c.id&&date>=a.start&&date<=a.end))continue;
 if(invoices.some(i=>sameDay_(i,c,date))||orders.some(o=>!o.invoice&&o.cid===c.id&&o.date===date))continue;
 const id='auto-'+c.id+'-'+date;
 const lines=p.items.map(x=>{const item=items.find(i=>i.name===x.d);return {id:item?item.id:x.itemId,name:x.d,price:+x.r,qty:+x.q}});
 if(!lines.length||lines.some(l=>!l.id||!Number.isInteger(l.qty)||l.qty<1||!(l.price>0)))continue;
 const o={id,cid:c.id,name:c.storeName||c.name,invoice:'',no:'',date,lines,status:'Pending',auto:true,profile:p.id,cutoff:p.cutoff,reason:'Standing order',terms:p.terms,disc:p.disc,tax:p.tax,notes:p.notes};
 orders.push(o);add.push(['storeOrders',id,Date.now(),JSON.stringify(o)])
 }
 }
 if(add.length){s.getRange(s.getLastRow()+1,1,add.length,4).setValues(add);orderChanged_()}
 })
}
function changeable_(o){return o.auto&&o.status==='Pending'&&(o.date>storeToday_()||o.date===storeToday_()&&clockIST_()<o.cutoff)}
function shopPause(t,start,end){
 return storeLock_(()=>{
 const c=shopIdentity_(t),s=tab_(),key='pause-'+c.id,map=keyMap_(s);
 if(start||end){
 if(!validDay_(start)||!validDay_(end)||start<storeToday_()||end<start)throw Error('Check pause dates.');
 }
 const affected=storeRows_(s,'storeOrders').filter(o=>o.auto&&o.cid===c.id&&o.status==='Pending'&&start&&o.date>=start&&o.date<=end);
 if(affected.some(o=>!changeable_(o)))throw Error('Cutoff passed. Contact the store.');
 affected.forEach(o=>{o.status='Skipped';s.getRange(map['storeOrders|'+o.id],3,1,2).setValues([[Date.now(),JSON.stringify(o)]])});
 s.getRange(map['storePause|'+key]||s.getLastRow()+1,1,1,4).setValues([['storePause',key,Date.now(),JSON.stringify({cid:c.id,start,end})]]);orderChanged_();
 return true
 })
}
function shopAdjust(t,id,qty,skip){
 return storeLock_(()=>{
 const c=shopIdentity_(t),s=tab_(),row=keyMap_(s)['storeOrders|'+id];
 if(!row)throw Error('Unknown order');
 const o=JSON.parse(s.getRange(row,4).getValue());
 if(o.cid!==c.id||!changeable_(o))throw Error('Order locked. Refresh your history.');
 if(skip)o.status='Skipped';
 else{
 const items=storeRows_(s,'items');
 const lines=Object.keys(qty).map(k=>{
 const old=o.lines.find(l=>l.id===k),x=old||items.find(i=>i.id===k);
 if(!x||!Number.isInteger(qty[k])||qty[k]<1||qty[k]>9999)throw Error('Check quantities');
 return {id:k,name:x.name,price:+x.price,qty:qty[k]}
 });
 if(!lines.length)throw Error('Select items or use Skip.');
 o.lines=lines;o.reason='Standing order · changed by customer'
 }
 s.getRange(row,3,1,2).setValues([[Date.now(),JSON.stringify(o)]]);orderChanged_();return true
 })
}
function guardSchedule_(s,c,id,json){
 if(c!=='invoices'&&c!=='recurring')return;
 const x=JSON.parse(json);
 if(c==='recurring'){
 if(x.standing&&(!x.cid||!x.days?.length||x.every!=='1d'||!x.generateAt||!x.cutoff))throw Error('Incomplete standing schedule.');
 if(x.cid&&x.status==='Active'&&storeRows_(s,c).some(p=>p.id!==id&&p.cid===x.cid&&p.status==='Active'&&(p.standing||x.standing)))throw Error('A standing order must be the only active recurring profile for this customer.');
 return
 }
 const all=storeRows_(s,c),prev=all.find(i=>i.id===id);
 validateInvoice_(x,prev,all,id);
 if(prev&&prev.storeOrderId&&(prev.date!==x.date||prev.cid!==x.cid||prev.storeOrderId!==x.storeOrderId))throw Error('Linked invoice date and customer cannot change.');
 if(prev&&prev.cid===x.cid&&prev.date===x.date)return;
 const customer=storeRows_(s,'customers').find(a=>x.cid?a.id===x.cid:a.name===x.client);
 if(!customer)return;
 const standing=storeRows_(s,'recurring').some(p=>p.cid===customer.id&&p.standing&&p.status==='Active');
 if(x.rid&&standing)throw Error('Standing order controls billing. Refresh recurring profiles.');
 const clash=all.some(v=>v.id!==id&&sameDay_(v,customer,x.date)&&(standing||x.rid||v.rid||v.storeOrderId));
 if(clash||storeRows_(s,'storeOrders').some(o=>o.cid===customer.id&&!o.invoice&&o.date===x.date&&o.status!=='Skipped'))throw Error('Invoice or Store order already exists for this date.');
}


function kitchenAuth_(token){
 const u=verify_(token,true);
 if(!['admin','kitchen'].includes(u.role))throw Error('Kitchen or admin access required.');
}
function kitchenSheet_(){
 const ss=SpreadsheetApp.openById(DAILY_TEST_ID),tab=ss.getSheetByName('Daily Order');
 if(!tab)throw Error('Daily Order tab missing.');
 const rows=tab.getRange('A1:H31').getValues();
 function day(v){
 if(v instanceof Date)return Utilities.formatDate(v,ss.getSpreadsheetTimeZone(),'yyyy-MM-dd');
 const d=new Date(String(v).trim()+' 12:00:00 GMT+0530');
 if(!isFinite(d))throw Error('Check the order date in F1 and F27.');
 return Utilities.formatDate(d,'Asia/Kolkata','yyyy-MM-dd')
 }
 const date=day(rows[0][5]);
 if(day(rows[26][5])!==date)throw Error('The two sandwich sizes have different delivery dates.');
 const lines=[];
 for(const [start,end,size,count] of [[2,23,'4x4',4],[28,30,'5x5',5]]){
 for(let j=2;j<2+count;j++){
 const name=String(rows[start-1][j]).trim().replace(/\s+/g,' ')+' '+size;
 let n=0;
 for(let i=start;i<end;i++){
 const qty=Number(rows[i][j]);
 if(!Number.isFinite(qty)||qty<0)throw Error('Check quantities in Daily Order row '+(i+1));
 if(qty||String(rows[i][1]).trim())lines.push({name,qty,location:String(rows[i][1]).replace(/\s+/g,' ')});n+=qty
 }
 if(n!==Number(rows[end][j]))throw Error('Check the total for '+name);
 }
 }
 return {date,lines}
}
function dailyMerge_(date,sheet,orders,invoices,customers,edits,profiles=[]){
 const norm=v=>String(v||'').trim().toLowerCase().replace(/\s+/g,' ');
 const item=v=>norm(v).replace(/(\d)\s*[x×]\s*(\d)/g,'$1x$2').replace(/\s*\(?(?:size\s*)?([45]x[45])\)?$/,' $1');
 const names=new Map(),ids=new Map();
 for(const c of customers){
 const name=c.storeName||c.name;
 ids.set(c.id,name);
 for(const n of [c.name,c.storeName].filter(Boolean))names.set(norm(n),name)
 }
 const cells=new Map(),pending=[],labels=new Map(),warnings=[];
 function cell(l){
 const location=ids.get(l.cid)||names.get(norm(l.location))||String(l.location||'').trim();
 const k=item(l.name);
 if(!labels.has(k))labels.set(k,l.name);
 return {location,name:labels.get(k),qty:+l.qty}
 }
 function id(c){return JSON.stringify([norm(c.location),item(c.name)])}
 function layer(lines,check){
 const group=new Map();
 for(const l of lines){
 const c=cell(l),k=id(c);
 if(group.has(k))group.get(k).qty+=c.qty;else group.set(k,c)
 }
 for(const [k,c] of group){
 const prev=cells.get(k);
 if(check&&prev?.qty&&prev.qty!==c.qty)warnings.push(c.location+' · '+c.name+' ('+prev.qty+' → '+c.qty+')');
 cells.set(k,c)
 }
 }
 layer(sheet,false);
 const confirmed=orders.filter(o=>!o.invoice&&o.date===date&&o.status==='Confirmed');
 const linked=new Set(confirmed.map(o=>o.invoiceId).filter(Boolean)),orderIds=new Set(confirmed.map(o=>o.id));
 const manual=[],recurring=[];
 for(const v of invoices){
 if(v.date!==date||!['Sent','Paid'].includes(v.status)&&!(v.rid&&v.status==='Draft')||linked.has(v.id)||orderIds.has(v.storeOrderId))continue;
 for(const l of v.items)if(!l.creditId&&l.r>=0&&l.q>0)(v.rid?recurring:manual).push({cid:v.cid,location:v.client,name:l.d,qty:+l.q})
 }
 // Project due recurring deliveries before the desk generates the draft.
 for(const p of profiles){
 if(p.standing||p.status!=='Active'||!p.start||date<p.start||(!p.never&&p.end&&date>p.end))continue;
 const same=x=>x.date===date&&(p.cid?x.cid===p.cid:norm(x.client||x.name)===norm(p.client));
 if(invoices.some(x=>same(x)||(x.rid===p.id&&x.date===date))||orders.some(x=>!x.invoice&&same(x)))continue;
 const start=new Date(p.start+'T00:00:00Z'),end=new Date(date+'T00:00:00Z');
 const days={'1d':1,'1w':7,'2w':14}[p.every],months={'1m':1,'2m':2,'3m':3,'6m':6,'1y':12}[p.every];
 const m=end.getUTCMonth(),y=end.getUTCFullYear();
 const n=days?(end-start)/86400000/days:((y-start.getUTCFullYear())*12+m-start.getUTCMonth())/months;
 if(!Number.isInteger(n)||n<(p.done||0)||(!days&&end.getUTCDate()!==Math.min(start.getUTCDate(),new Date(Date.UTC(y,m+1,0)).getUTCDate())))continue;
 for(const l of p.items||[])if(l.d&&l.q>0&&l.r>=0&&!l.creditId)recurring.push({cid:p.cid,location:p.client,name:l.d,qty:+l.q});
 }
 layer(recurring,true);layer(manual,true);
 const placed=[];
 for(const o of orders){
 if(o.invoice||o.date!==date||!['Confirmed','Pending'].includes(o.status))continue;
 for(const l of o.lines)if(l.qty>0){
 const c=cell({cid:o.cid,location:o.name,name:l.name,qty:l.qty});
 if(o.status==='Pending'&&!o.auto)pending.push({...c,pending:true});else placed.push(c)
 }
 }
 layer(placed,true);
 for(const l of edits){const c=cell(l);cells.set(id(c),c)}
 const list=[...cells.values()];
 return {date,cells:list,lines:pending.concat(list.filter(c=>c.qty>0)),warnings}
}
function productionPlan_(date,source,live){
 const s=tab_(),file=SpreadsheetApp.openById(SHEET_ID),sheet=file.getSheetByName('KitchenRecipes');
 let warning='';
 if(live===undefined)try{live=kitchenSheet_()}catch(e){warning='Daily Order sheet unavailable. Showing saved manual entries and Invoice Desk orders. '+e.message}
 let manual=[];
 if(live?.date===date){
 manual=live.lines;
 productionArchive_({date,cells:manual},'sheet')
 }else manual=historyBatches_(date,date).get('sheet|'+date)?.cells||[];
 const plan=file.getSheetByName('ProductionChanges');
 const edits=plan&&plan.getLastRow()>1?plan.getRange(2,1,plan.getLastRow()-1,2).getValues().filter(r=>['daily','app','sheet'].some(k=>r[0]===k+'|'+date)).flatMap(r=>JSON.parse(r[1])):[];
 const customers=storeRows_(s,'customers');
 const out=dailyMerge_(date,manual,storeRows_(s,'storeOrders'),storeRows_(s,'invoices'),customers,edits,storeRows_(s,'recurring'));
 out.clients=customers.map(c=>c.storeName||c.name).filter(Boolean);
 out.catalog=storeRows_(s,'items').map(i=>i.name).filter(Boolean);
 out.recipes=sheet&&sheet.getLastRow()>1?sheet.getRange(2,2,sheet.getLastRow()-1,1).getValues().map(r=>JSON.parse(r[0])):[];
 out.revision=sign_(JSON.stringify([out.cells,edits.length]));
 out.warning=warning;return out
}
function api_production(token,date,source,known){
 const user=verify_(token,true);
 if(!['admin','kitchen'].includes(user.role))throw Error('Access denied');
 if(source!=='daily'||!/^\d{4}-\d\d-\d\d$/.test(date))throw Error('Invalid production date');
 const version=orderVersion_()+'|'+date;
 const feed=orderFeed_();
 const fingerprint=sign_(JSON.stringify(["daily-v5",version,feed.confirmation,feed.groups.storeOrders.filter(o=>o.date===date),feed.groups.invoices.filter(v=>v.date===date)]));
 if(known===fingerprint)return {unchanged:true,site:syncSite_()};
 const out=storeLock_(()=>{
 const plan=productionPlan_(date,source);
 plan.syncVersion=fingerprint;plan.confirmation=feed.confirmation;plan.site=syncSite_();
 productionArchive_(plan,source);return plan
 });
 out.canEdit=user.role==='admin';if(!out.canEdit){delete out.clients;delete out.catalog}return out
}
function adm_productionChanges(token,date,source,revision,changes){
 const user=admin_(token);
 if(source!=='daily'||!/^\d{4}-\d\d-\d\d$/.test(date))throw Error('Invalid plan');
 return storeLock_(()=>{
 const out=productionPlan_(date,source);
 if(out.date!==date||out.revision!==revision)throw Error('Orders changed. Refresh and try again.');
 if(!Array.isArray(changes)||!changes.length)throw Error('No changes');
 const clean=changes.map(({location,name,qty})=>{
 if(typeof location!=='string'||!location.trim()||location.length>150||typeof name!=='string'||!name.trim()||name.length>150||!Number.isSafeInteger(qty)||qty<0||qty>9999)throw Error('Check client, item and quantity');
 return {location,name,qty}
 });
 const json=JSON.stringify(clean);if(json.length>48000)throw Error('Save fewer edits at once.');
 const file=SpreadsheetApp.openById(SHEET_ID);
 let sheet=file.getSheetByName('ProductionChanges');
 if(!sheet){sheet=file.insertSheet('ProductionChanges');sheet.appendRow(['Plan','Changes','Admin','Updated'])}
 sheet.appendRow([source+'|'+date,json,user.username,new Date()]);
 SpreadsheetApp.flush();
 productionArchive_(productionPlan_(date,source),source);orderChanged_();return true
 })
}
function api_saveRecipe(token,data){
 kitchenAuth_(token);
 if(!data||typeof data.name!=='string'||!data.name.trim()||data.name.length>160||!Array.isArray(data.lines)||!data.lines.length||data.lines.length>80||data.lines.some(r=>!Array.isArray(r)||r.length!==4||!['Veggies','Sauces','Base','Other'].includes(r[0])||typeof r[1]!=='string'||!r[1].trim()||r[1].length>120||!Number.isFinite(r[2])||r[2]<0||!['g','ml','slices','pcs'].includes(r[3]))||!data.lines.some(r=>r[2]>0))throw Error('Check ingredients and quantities.');
 const lock=LockService.getScriptLock();lock.waitLock(20000);
 try{
 const file=SpreadsheetApp.openById(SHEET_ID),s=file.getSheetByName('KitchenRecipes')||file.insertSheet('KitchenRecipes');
 if(!s.getLastRow())s.appendRow(['Key','Recipe']);
 const id='recipe:'+data.name.trim().toLowerCase(),keys=s.getRange(1,1,s.getLastRow(),1).getValues().flat(),row=keys.indexOf(id)+1;
 const old=row?JSON.parse(s.getRange(row,2).getValue()):null;
 if((old?.rev||0)!==(data.rev||0))throw Error('Another user edited this recipe. Refresh before editing.');
 const rec={name:data.name.trim(),lines:data.lines,notes:String(data.notes||'').slice(0,2500),rev:Date.now()};
 s.getRange(row||keys.length+1,1,1,2).setValues([[id,JSON.stringify(rec)]]);orderChanged_();
 return rec
 }finally{lock.releaseLock()}
}
function shopNotify(t,subscription){
 shopIdentity_(t);
 if(!subscription||JSON.stringify(subscription).length>2300||!subscription.keys||!/^https:\/\//.test(subscription.endpoint))throw Error('Invalid subscription');
 const p=props_(),k='DEV:'+sign_(t),a=JSON.parse(p.getProperty(k));
 a.sub=subscription;p.setProperty(k,JSON.stringify(a));return true
}
function shopNoReturns(t){props_().setProperty('DONE:'+shopIdentity_(t).id,storeToday_());return true}
function doPost(e){
 let result;
 try{
 const d=JSON.parse(e.postData.contents),secret=props_().getProperty('BRIDGE_SECRET');
 const methods={shopLogin,shopOut,shopData,shopSubmit,shopPause,shopAdjust,shopNotify,shopNoReturns,shopActivity};
 if(!secret||secret.length<32||secret!==d.secret||!Object.prototype.hasOwnProperty.call(methods,d.fn))throw Error('Denied');
 result={value:methods[d.fn](...d.args)}
 }catch(err){result={error:err.message}}
 return ContentService.createTextOutput(JSON.stringify(result)).setMimeType(ContentService.MimeType.JSON)
}
function installReturnReminders_(){
 const fn='sendReturnReminders_';
 if(!ScriptApp.getProjectTriggers().some(t=>t.getHandlerFunction()===fn))ScriptApp.newTrigger(fn).timeBased().everyMinutes(5).create()
}
function sendReturnReminders_(){
 const hour=clockIST_().slice(0,2);
 if(!['09','10'].includes(hour))return;
 const lock=LockService.getUserLock();if(!lock.tryLock(1000))return;
 try{
 const p=props_(),all=p.getProperties(),day=storeToday_(),slot=day+hour;
 const enabled=new Set(storeRows_(tab_(),'customers').filter(c=>c.storeEnabled).map(c=>c.id));
 for(const k of Object.keys(all).filter(x=>x.startsWith('DEV:'))){
 const d=JSON.parse(all[k]);let u;
 try{u=deviceUser_(d,true)}catch(e){p.deleteProperty(k);continue}
 if(!d.sub||!enabled.has(u.cid)||p.getProperty('DONE:'+u.cid)===day)continue;
 const marker='SENT:'+sign_(d.sub.endpoint);
 if(p.getProperty(marker)===slot)continue;
 const r=UrlFetchApp.fetch(all.STORE_ORIGIN+'/send',{method:'post',contentType:'application/json',followRedirects:false,muteHttpExceptions:true,headers:{Authorization:'Bearer '+all.BRIDGE_SECRET},payload:JSON.stringify(d.sub)});
 if(r.getResponseCode()===200)p.setProperty(marker,slot);
 if([404,410].includes(r.getResponseCode())){delete d.sub;if(p.getProperty(k)===all[k])p.setProperty(k,JSON.stringify(d))}
 }
 }finally{lock.releaseLock()}
}

function api_cameraOrigin(token){verify_(token);return props_().getProperty('STORE_ORIGIN')||''}

// ProductionHistory is append-only. Each changed plan gets a complete batch.
// Only the latest batch for each source and delivery date counts in totals.
function productionArchive_(out,source){
 const file=SpreadsheetApp.openById(SHEET_ID);
 let sh=file.getSheetByName('ProductionHistory');
 if(!sh){sh=file.insertSheet('ProductionHistory');sh.appendRow(['Source / delivery date','Batch','Saved at','Client','Item','Size','Quantity','Content key']);sh.setFrozenRows(1)}
 const key=source+'|'+out.date,n=sh.getLastRow();
 const cells=out.cells.filter(c=>c.qty>0).map(c=>[String(c.location),String(c.name),+c.qty]);
 const hash=sign_(JSON.stringify(cells));
 const keys=n>1?sh.getRange(2,1,n-1,1).getValues().flat():[],last=keys.lastIndexOf(key);
 if(last<0&&!cells.length)return;
 if(last>=0&&sh.getRange(last+2,8).getValue()===hash)return;
 const batch=Utilities.getUuid(),stamp=new Date();
 const safe=s=>/^[=+@'-]/.test(s)?"'"+s:s;
 const rows=(cells.length?cells:[['','',0]]).map(([client,name,q])=>[
 key,batch,stamp,safe(client),safe(name),/4\s*[x×]\s*4/i.test(name)?'4x4':/5\s*[x×]\s*5/i.test(name)?'5x5':'Other',q,hash]);
 if(n+rows.length>sh.getMaxRows())sh.insertRowsAfter(sh.getMaxRows(),n+rows.length-sh.getMaxRows());
 sh.getRange(n+1,4,rows.length,2).setNumberFormat('@');
 sh.getRange(n+1,1,rows.length,8).setValues(rows)
}
function api_productionHistory(token,source,from,to){
 kitchenAuth_(token);
 if(source!=='daily'||![from,to].every(v=>/^\d{4}-\d\d-\d\d$/.test(v)&&Number.isFinite(Date.parse(v)))||from>to||Date.parse(to)-Date.parse(from)>92*86400000)throw Error('Choose a valid period of up to 93 days.');
 const batches=historyBatches_(from,to),dates=new Set([...batches.values()].map(v=>v.date)),customers=storeRows_(tab_(),'customers');
 return [...dates].sort().reverse().map(date=>{
 const stored=batches.get('daily|'+date);
 if(stored)return stored;
 const sheet=batches.get('sheet|'+date),app=batches.get('app|'+date);
 const orders=(app?.cells||[]).map(c=>({date,name:c.location,status:'Confirmed',lines:[c]}));
 const cells=dailyMerge_(date,sheet?.cells||[],orders,[],customers,[]).cells;
 return {date,at:Math.max(sheet?.at||0,app?.at||0),cells}
 })
}
function historyBatches_(from,to){
 const sh=SpreadsheetApp.openById(SHEET_ID).getSheetByName('ProductionHistory'),dates=new Map();
 if(!sh||sh.getLastRow()<2)return dates;
 for(const [k,batch,stamp,location,name,size,qty] of sh.getRange(2,1,sh.getLastRow()-1,7).getValues()){
 const [src,date]=String(k).split('|');
 if(!['sheet','app','daily'].includes(src)||date<from||date>to)continue;
 if(dates.get(k)?.batch!==batch)dates.set(k,{date,batch,at:+stamp,cells:[]});
 if(qty>0)dates.get(k).cells.push({location:String(location),name:String(name),size,qty:+qty})
 }
 return dates
}
function archiveDailyProduction_(){
 const today=storeToday_(),errors=[];
 let live=null;
 try{live=kitchenSheet_()}catch(e){errors.push(e.message)}
 for(const date of new Set([today,plusDay_(today),live?.date].filter(Boolean))){
 try{storeLock_(()=>productionArchive_(productionPlan_(date,'daily',live),'daily'))}
 catch(e){errors.push(date+' '+e.message)}
 }
 if(errors.length)throw Error(errors.join(' / '))
}
function installProductionHistory_(){
 const fn='archiveDailyProduction_';
 if(!ScriptApp.getProjectTriggers().some(t=>t.getHandlerFunction()===fn))ScriptApp.newTrigger(fn).timeBased().everyHours(1).create();
 archiveDailyProduction_()
}

function portalLedger_(s,cid){
 const payments=storeRows_(s,'payments'),claims=storeRows_(s,'payClaims').filter(x=>x.cid===cid),docs=[];
 for(const i of storeRows_(s,'invoices')){
 if(i.cid!==cid||i.status!=='Sent')continue;
 const sub=i.items.reduce((a,x)=>a+x.q*x.r,0),net=sub-sub*(+i.disc||0)/100;
 let due=Math.round((net+net*(+i.tax||0)/100+Number.EPSILON)*100);
 for(const p of payments)for(const a of p.apps||[])if(a.inv===i.id)due-=Math.round(a.amt*100);
 if(due>0)docs.push({id:i.id,no:i.no,date:i.date,due})
 }
 docs.sort((a,b)=>a.date.localeCompare(b.date));
 const history=payments.filter(p=>p.cid===cid).map(p=>({date:p.date,amount:p.amount,ref:p.ref||p.no,mode:p.mode,status:'Received'}));
 for(const q of claims)if(q.status!=='Received'&&!payments.some(p=>p.id==='upi-'+q.id))history.push({date:q.date,amount:q.amount,ref:q.ref,mode:'UPI',status:q.status});
 return {docs,total:docs.reduce((a,x)=>a+x.due,0),history:history.sort((a,b)=>b.date.localeCompare(a.date))}
}
function shopPayments(t){return storeLock_(()=>portalLedger_(tab_(),shopIdentity_(t).id))}
function writePortal_(s,key,o){
 const row=keyMap_(s)[key+'|'+o.id]||s.getLastRow()+1;
 s.getRange(row,1,1,4).setValues([[key,o.id,Date.now(),JSON.stringify(o)]])
}
function shopReportPayment(t,amount,ref){
 return storeLock_(()=>{
 const s=tab_(),c=shopIdentity_(t),ledger=portalLedger_(s,c.id);
 ref=String(ref).trim();
 if(!/^[0-9]{12}$/.test(ref))throw Error('Enter the 12-digit UPI reference.');
 if(!Number.isSafeInteger(amount)||amount<=0||amount>ledger.total)throw Error('Check your outstanding amount and refresh.');
 if(storeRows_(s,'payClaims').some(x=>x.status!=='Rejected'&&(x.ref===ref||(x.cid===c.id&&x.status==='Pending')))||storeRows_(s,'payments').some(x=>String(x.ref)===ref))throw Error('A payment is pending or this reference was already submitted.');
 audit7_(c.id,'Submit payment');writePortal_(s,'payClaims',{id:Utilities.getUuid(),cid:c.id,name:c.storeName||c.name,date:storeToday_(),amount:amount/100,ref,status:'Pending'});
 return true
 })
}
function adm_portalQueue(t){admin_(t);return storeRows_(tab_(),'payClaims').filter(x=>x.status==='Pending')}
function adm_reviewPayment(t,id,accept){
 const actor=admin_(t);
 return storeLock_(()=>{
 const s=tab_(),q=storeRows_(s,'payClaims').find(x=>x.id===id);
 if(!q||q.status!=='Pending')throw Error('Already reviewed. Refresh.');
 const list=storeRows_(s,'payments'),pid='upi-'+q.id;
 let p=list.find(x=>x.id===pid);
 if(p&&accept!==true)throw Error('Receipt already recorded. Complete verification.');
 if(accept===true){
 if(!p){
 if(list.some(x=>String(x.ref)===q.ref))throw Error('Reference already recorded. Check Payments Received.');
 const ledger=portalLedger_(s,q.cid);let rest=Math.round(q.amount*100);
 if(rest>ledger.total)throw Error('Balance changed. Reconcile this payment manually.');
 const apps=[];
 for(const d of ledger.docs){if(!rest)break;const n=Math.min(rest,d.due);apps.push({inv:d.id,amt:n/100,date:q.date});rest-=n}
 p={id:pid,no:'UPI-'+q.ref,created:Date.now(),cid:q.cid,client:q.name,amount:q.amount,bank:0,date:q.date,mode:'UPI',ref:q.ref,tds:'No',notes:'Verified by '+actor.username,apps};
 writePortal_(s,'payments',p)
 }
 const open=portalLedger_(s,q.cid).docs;
 for(const i of storeRows_(s,'invoices'))if(i.cid===q.cid&&i.status==='Sent'&&p.apps.some(a=>a.inv===i.id)&&!open.some(d=>d.id===i.id)){
 i.status='Paid';i.byPay=true;i.paid=q.date;writePortal_(s,'invoices',i)
 }
 orderChanged_()
 }
 audit7_(actor.username,accept?'Verify payment':'Reject payment',id);q.status=accept===true?'Received':'Rejected';q.by=actor.username;q.reviewed=Date.now();writePortal_(s,'payClaims',q);return true
 })
}

function audit7_(who,action,id){
 const file=SpreadsheetApp.openById(SHEET_ID);
 let sh=file.getSheetByName('SecurityLog');
 if(!sh){try{sh=file.insertSheet('SecurityLog');sh.appendRow(['UTC','Actor','Action','Record'])}catch(e){sh=file.getSheetByName('SecurityLog');if(!sh)throw e}}
 sh.appendRow([new Date().toISOString(),who,action,id||''].map(v=>String(v).slice(0,180).replace(/^[=+@-]/,"'$&")))
}
function hash_(salt,pw){
 const bytes=Utilities.computeHmacSha256Signature('password:'+salt+':'+pw,secret_());
 const random=Utilities.computeHmacSha256Signature('salt:'+salt,secret_()).map(x=>x&255);
 return bcrypt7_.hashSync(Utilities.base64EncodeWebSafe(bytes),'$2b$11$'+bcrypt7_.encodeBase64(random,16))
}
function match7_(u,pw){
 return u.hash.startsWith('$2')?bcrypt7_.compareSync(sign_('password:'+u.salt+':'+pw),u.hash):legacyHash_(u.salt,pw)===u.hash
}
function strong7_(pw){validPass_(pw);if(String(pw).length<14)throw Error('Admin password needs at least 14 characters.')}
function bytes7_(){return Utilities.computeHmacSha256Signature('random:'+Utilities.getUuid()+Utilities.getUuid(),secret_()).slice(0,20)}
function base327_(bytes){
 let bits='',out='';
 for(const b of bytes)bits+=(b&255).toString(2).padStart(8,'0');
 for(let i=0;i<bits.length;i+=5)out+='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(bits.slice(i,i+5),2)];
 return out
}
function otp7_(key,n){
 const msg=Array(8).fill(0);
 for(let i=7;i>=0;i--){msg[i]=(n&255)>127?(n&255)-256:n&255;n=Math.floor(n/256)}
 const a=Utilities.computeHmacSignature(Utilities.MacAlgorithm.HMAC_SHA_1,msg,key),i=a[19]&15;
 return String((((a[i]&127)<<24)|((a[i+1]&255)<<16)|((a[i+2]&255)<<8)|(a[i+3]&255))%1000000).padStart(6,'0')
}
function begin7_(u,short){
 const id=Utilities.getUuid(),enroll=!props_().getProperty('MFA:'+u.username),key=enroll?bytes7_():null;
 const codes=enroll?Array.from({length:8},()=>hex_(bytes7_()).slice(0,20)):[];
 CacheService.getScriptCache().put('challenge:'+id,JSON.stringify({user:u.username,v:u.ver,key,short,recovery:codes.map(x=>sign_('recover:'+x))}),300);
 return {challenge:id,short,secret:key?base327_(key):'',codes}
}
function auth_finish7(id,code,pw){
 return storeLock_(()=>{
 const cache=CacheService.getScriptCache(),k='challenge:'+id,c=JSON.parse(cache.get(k)||'null');
 if(!c)throw Error('Verification expired. Sign in again.');
 const u=users_().find(x=>x.username===c.user&&x.active&&x.ver===c.v&&x.role==='admin');
 if(!u)throw Error('Sign in again.');
 const key='MFA:'+u.username,prop=props_(),old=JSON.parse(prop.getProperty(key)||'null');
 if(!!old===!!c.key)throw Error('Authenticator changed. Sign in again.');
 if(c.short)strong7_(pw);
 const m=old||{key:c.key,recovery:c.recovery,last:0},now=Math.floor(Date.now()/30000);
 checkLock_('otp:'+u.username);
 const step=[now,now-1,now+1].find(n=>n>m.last&&otp7_(m.key,n)===code);
 const recovery=old?m.recovery.indexOf(sign_('recover:'+String(code).toLowerCase())):-1;
 if(!step&&recovery<0){bump_('otp:'+u.username);audit7_(u.username,'Second factor failed');throw Error('Invalid or used code. Try the next code.')}
 if(step)m.last=step;else m.recovery.splice(recovery,1);
 cache.remove(k);prop.setProperty(key,JSON.stringify(m));
 if(c.short){const salt=Utilities.getUuid();u.ver++;usersTab_().getRange(u.row,2,1,5).setValues([[salt,hash_(salt,pw),'admin',true,u.ver]]);dropUsers_()}
 audit7_(u.username,!old?'Authenticator enrolled':step?'Admin login':'Recovery login');
 return {token:token_(u,0),user:pub_(u)}
 })
}
function api_activity(t){const u=admin_(t);CacheService.getScriptCache().put('idle:'+sign_(t),String(Date.now()),1800);return true}
function api_logout7(t){CacheService.getScriptCache().remove('idle:'+sign_(String(t)));return true}
function version7_(s,row,expected){
 const current=row&&row<=s.getLastRow()?String(s.getRange(row,4).getValue()):'';
 if(expected!==current)throw Error('This record changed on another device. Copy your edits and reload before saving.')
}

const bcrypt7_=(function(){const module={exports:{}},exports=module.exports,require=()=>({}),setTimeout=()=>{throw Error("Use synchronous bcrypt")};
// GENERATED FILE. DO NOT EDIT.
(function (global, factory) {
  function preferDefault(exports) {
    return exports.default || exports;
  }
  if (typeof define === "function" && define.amd) {
    define(["crypto"], function (_crypto) {
      var exports = {};
      factory(exports, _crypto);
      return preferDefault(exports);
    });
  } else if (typeof exports === "object") {
    factory(exports, require("crypto"));
    if (typeof module === "object") module.exports = preferDefault(exports);
  } else {
    (function () {
      var exports = {};
      factory(exports, global.crypto);
      global.bcrypt = preferDefault(exports);
    })();
  }
})(
  typeof globalThis !== "undefined"
    ? globalThis
    : typeof self !== "undefined"
      ? self
      : this,
  function (_exports, _crypto) {
    "use strict";

    Object.defineProperty(_exports, "__esModule", {
      value: true,
    });
    _exports.compare = compare;
    _exports.compareSync = compareSync;
    _exports.decodeBase64 = decodeBase64;
    _exports.default = void 0;
    _exports.encodeBase64 = encodeBase64;
    _exports.genSalt = genSalt;
    _exports.genSaltSync = genSaltSync;
    _exports.getRounds = getRounds;
    _exports.getSalt = getSalt;
    _exports.hash = hash;
    _exports.hashSync = hashSync;
    _exports.setRandomFallback = setRandomFallback;
    _exports.truncates = truncates;
    _crypto = _interopRequireDefault(_crypto);
    function _interopRequireDefault(e) {
      return e && e.__esModule ? e : { default: e };
    }
    /*
   Copyright (c) 2012 Nevins Bartolomeo <nevins.bartolomeo@gmail.com>
   Copyright (c) 2012 Shane Girish <shaneGirish@gmail.com>
   Copyright (c) 2025 Daniel Wirtz <dcode@dcode.io>
  
   Redistribution and use in source and binary forms, with or without
   modification, are permitted provided that the following conditions
   are met:
   1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer.
   2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.
   3. The name of the author may not be used to endorse or promote products
   derived from this software without specific prior written permission.
  
   THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
   IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
   OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
   IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
   INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
   NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
   DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
   THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
   (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
   THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
   */

    // The Node.js crypto module is used as a fallback for the Web Crypto API. When
    // building for the browser, inclusion of the crypto module should be disabled,
    // which the package hints at in its package.json for bundlers that support it.

    /**
     * The random implementation to use as a fallback.
     * @type {?function(number):!Array.<number>}
     * @inner
     */
    var randomFallback = null;

    /**
     * Generates cryptographically secure random bytes.
     * @function
     * @param {number} len Bytes length
     * @returns {!Array.<number>} Random bytes
     * @throws {Error} If no random implementation is available
     * @inner
     */
    function randomBytes(len) {
      // Web Crypto API. Globally available in the browser and in Node.js >=23.
      try {
        return crypto.getRandomValues(new Uint8Array(len));
      } catch {}
      // Node.js crypto module for non-browser environments.
      try {
        return _crypto.default.randomBytes(len);
      } catch {}
      // Custom fallback specified with `setRandomFallback`.
      if (!randomFallback) {
        throw Error(
          "Neither WebCryptoAPI nor a crypto module is available. Use bcrypt.setRandomFallback to set an alternative",
        );
      }
      return randomFallback(len);
    }

    /**
     * Sets the pseudo random number generator to use as a fallback if neither node's `crypto` module nor the Web Crypto
     *  API is available. Please note: It is highly important that the PRNG used is cryptographically secure and that it
     *  is seeded properly!
     * @param {?function(number):!Array.<number>} random Function taking the number of bytes to generate as its
     *  sole argument, returning the corresponding array of cryptographically secure random byte values.
     * @see http://nodejs.org/api/crypto.html
     * @see http://www.w3.org/TR/WebCryptoAPI/
     */
    function setRandomFallback(random) {
      randomFallback = random;
    }

    /**
     * Synchronously generates a salt.
     * @param {number=} rounds Number of rounds to use, defaults to 10 if omitted
     * @param {number=} seed_length Not supported.
     * @returns {string} Resulting salt
     * @throws {Error} If a random fallback is required but not set
     */
    function genSaltSync(rounds, seed_length) {
      rounds = rounds || GENSALT_DEFAULT_LOG2_ROUNDS;
      if (typeof rounds !== "number")
        throw Error(
          "Illegal arguments: " + typeof rounds + ", " + typeof seed_length,
        );
      if (rounds < 4) rounds = 4;
      else if (rounds > 31) rounds = 31;
      var salt = [];
      salt.push("$2b$");
      if (rounds < 10) salt.push("0");
      salt.push(rounds.toString());
      salt.push("$");
      salt.push(base64_encode(randomBytes(BCRYPT_SALT_LEN), BCRYPT_SALT_LEN)); // May throw
      return salt.join("");
    }

    /**
     * Asynchronously generates a salt.
     * @param {(number|function(Error, string=))=} rounds Number of rounds to use, defaults to 10 if omitted
     * @param {(number|function(Error, string=))=} seed_length Not supported.
     * @param {function(Error, string=)=} callback Callback receiving the error, if any, and the resulting salt
     * @returns {!Promise} If `callback` has been omitted
     * @throws {Error} If `callback` is present but not a function
     */
    function genSalt(rounds, seed_length, callback) {
      if (typeof seed_length === "function")
        (callback = seed_length), (seed_length = undefined); // Not supported.
      if (typeof rounds === "function")
        (callback = rounds), (rounds = undefined);
      if (typeof rounds === "undefined") rounds = GENSALT_DEFAULT_LOG2_ROUNDS;
      else if (typeof rounds !== "number")
        throw Error("illegal arguments: " + typeof rounds);
      function _async(callback) {
        nextTick(function () {
          // Pretty thin, but salting is fast enough
          try {
            callback(null, genSaltSync(rounds));
          } catch (err) {
            callback(err);
          }
        });
      }
      if (callback) {
        if (typeof callback !== "function")
          throw Error("Illegal callback: " + typeof callback);
        _async(callback);
      } else
        return new Promise(function (resolve, reject) {
          _async(function (err, res) {
            if (err) {
              reject(err);
              return;
            }
            resolve(res);
          });
        });
    }

    /**
     * Synchronously generates a hash for the given password.
     * @param {string} password Password to hash
     * @param {(number|string)=} salt Salt length to generate or salt to use, default to 10
     * @returns {string} Resulting hash
     */
    function hashSync(password, salt) {
      if (typeof salt === "undefined") salt = GENSALT_DEFAULT_LOG2_ROUNDS;
      if (typeof salt === "number") salt = genSaltSync(salt);
      if (typeof password !== "string" || typeof salt !== "string")
        throw Error(
          "Illegal arguments: " + typeof password + ", " + typeof salt,
        );
      return _hash(password, salt);
    }

    /**
     * Asynchronously generates a hash for the given password.
     * @param {string} password Password to hash
     * @param {number|string} salt Salt length to generate or salt to use
     * @param {function(Error, string=)=} callback Callback receiving the error, if any, and the resulting hash
     * @param {function(number)=} progressCallback Callback successively called with the percentage of rounds completed
     *  (0.0 - 1.0), maximally once per `MAX_EXECUTION_TIME = 100` ms.
     * @returns {!Promise} If `callback` has been omitted
     * @throws {Error} If `callback` is present but not a function
     */
    function hash(password, salt, callback, progressCallback) {
      function _async(callback) {
        if (typeof password === "string" && typeof salt === "number")
          genSalt(salt, function (err, salt) {
            _hash(password, salt, callback, progressCallback);
          });
        else if (typeof password === "string" && typeof salt === "string")
          _hash(password, salt, callback, progressCallback);
        else
          nextTick(
            callback.bind(
              this,
              Error(
                "Illegal arguments: " + typeof password + ", " + typeof salt,
              ),
            ),
          );
      }
      if (callback) {
        if (typeof callback !== "function")
          throw Error("Illegal callback: " + typeof callback);
        _async(callback);
      } else
        return new Promise(function (resolve, reject) {
          _async(function (err, res) {
            if (err) {
              reject(err);
              return;
            }
            resolve(res);
          });
        });
    }

    /**
     * Compares two strings of the same length in constant time.
     * @param {string} known Must be of the correct length
     * @param {string} unknown Must be the same length as `known`
     * @returns {boolean}
     * @inner
     */
    function safeStringCompare(known, unknown) {
      var diff = known.length ^ unknown.length;
      for (var i = 0; i < known.length; ++i) {
        diff |= known.charCodeAt(i) ^ unknown.charCodeAt(i);
      }
      return diff === 0;
    }

    /**
     * Synchronously tests a password against a hash.
     * @param {string} password Password to compare
     * @param {string} hash Hash to test against
     * @returns {boolean} true if matching, otherwise false
     * @throws {Error} If an argument is illegal
     */
    function compareSync(password, hash) {
      if (typeof password !== "string" || typeof hash !== "string")
        throw Error(
          "Illegal arguments: " + typeof password + ", " + typeof hash,
        );
      if (hash.length !== 60) return false;
      return safeStringCompare(
        hashSync(password, hash.substring(0, hash.length - 31)),
        hash,
      );
    }

    /**
     * Asynchronously tests a password against a hash.
     * @param {string} password Password to compare
     * @param {string} hashValue Hash to test against
     * @param {function(Error, boolean)=} callback Callback receiving the error, if any, otherwise the result
     * @param {function(number)=} progressCallback Callback successively called with the percentage of rounds completed
     *  (0.0 - 1.0), maximally once per `MAX_EXECUTION_TIME = 100` ms.
     * @returns {!Promise} If `callback` has been omitted
     * @throws {Error} If `callback` is present but not a function
     */
    function compare(password, hashValue, callback, progressCallback) {
      function _async(callback) {
        if (typeof password !== "string" || typeof hashValue !== "string") {
          nextTick(
            callback.bind(
              this,
              Error(
                "Illegal arguments: " +
                  typeof password +
                  ", " +
                  typeof hashValue,
              ),
            ),
          );
          return;
        }
        if (hashValue.length !== 60) {
          nextTick(callback.bind(this, null, false));
          return;
        }
        hash(
          password,
          hashValue.substring(0, 29),
          function (err, comp) {
            if (err) callback(err);
            else callback(null, safeStringCompare(comp, hashValue));
          },
          progressCallback,
        );
      }
      if (callback) {
        if (typeof callback !== "function")
          throw Error("Illegal callback: " + typeof callback);
        _async(callback);
      } else
        return new Promise(function (resolve, reject) {
          _async(function (err, res) {
            if (err) {
              reject(err);
              return;
            }
            resolve(res);
          });
        });
    }

    /**
     * Gets the number of rounds used to encrypt the specified hash.
     * @param {string} hash Hash to extract the used number of rounds from
     * @returns {number} Number of rounds used
     * @throws {Error} If `hash` is not a string
     */
    function getRounds(hash) {
      if (typeof hash !== "string")
        throw Error("Illegal arguments: " + typeof hash);
      return parseInt(hash.split("$")[2], 10);
    }

    /**
     * Gets the salt portion from a hash. Does not validate the hash.
     * @param {string} hash Hash to extract the salt from
     * @returns {string} Extracted salt part
     * @throws {Error} If `hash` is not a string or otherwise invalid
     */
    function getSalt(hash) {
      if (typeof hash !== "string")
        throw Error("Illegal arguments: " + typeof hash);
      if (hash.length !== 60)
        throw Error("Illegal hash length: " + hash.length + " != 60");
      return hash.substring(0, 29);
    }

    /**
     * Tests if a password will be truncated when hashed, that is its length is
     * greater than 72 bytes when converted to UTF-8.
     * @param {string} password The password to test
     * @returns {boolean} `true` if truncated, otherwise `false`
     */
    function truncates(password) {
      if (typeof password !== "string")
        throw Error("Illegal arguments: " + typeof password);
      return utf8Length(password) > 72;
    }

    /**
     * Continues with the callback after yielding to the event loop.
     * @function
     * @param {function(...[*])} callback Callback to execute
     * @inner
     */
    var nextTick =
      typeof setImmediate === "function"
        ? setImmediate
        : typeof scheduler === "object" &&
            typeof scheduler.postTask === "function"
          ? scheduler.postTask.bind(scheduler)
          : setTimeout;

    /** Calculates the byte length of a string encoded as UTF8. */
    function utf8Length(string) {
      var len = 0,
        c = 0;
      for (var i = 0; i < string.length; ++i) {
        c = string.charCodeAt(i);
        if (c < 128) len += 1;
        else if (c < 2048) len += 2;
        else if (
          (c & 0xfc00) === 0xd800 &&
          (string.charCodeAt(i + 1) & 0xfc00) === 0xdc00
        ) {
          ++i;
          len += 4;
        } else len += 3;
      }
      return len;
    }

    /** Converts a string to an array of UTF8 bytes. */
    function utf8Array(string) {
      var offset = 0,
        c1,
        c2;
      var buffer = new Array(utf8Length(string));
      for (var i = 0, k = string.length; i < k; ++i) {
        c1 = string.charCodeAt(i);
        if (c1 < 128) {
          buffer[offset++] = c1;
        } else if (c1 < 2048) {
          buffer[offset++] = (c1 >> 6) | 192;
          buffer[offset++] = (c1 & 63) | 128;
        } else if (
          (c1 & 0xfc00) === 0xd800 &&
          ((c2 = string.charCodeAt(i + 1)) & 0xfc00) === 0xdc00
        ) {
          c1 = 0x10000 + ((c1 & 0x03ff) << 10) + (c2 & 0x03ff);
          ++i;
          buffer[offset++] = (c1 >> 18) | 240;
          buffer[offset++] = ((c1 >> 12) & 63) | 128;
          buffer[offset++] = ((c1 >> 6) & 63) | 128;
          buffer[offset++] = (c1 & 63) | 128;
        } else {
          buffer[offset++] = (c1 >> 12) | 224;
          buffer[offset++] = ((c1 >> 6) & 63) | 128;
          buffer[offset++] = (c1 & 63) | 128;
        }
      }
      return buffer;
    }

    // A base64 implementation for the bcrypt algorithm. This is partly non-standard.

    /**
     * bcrypt's own non-standard base64 dictionary.
     * @type {!Array.<string>}
     * @const
     * @inner
     **/
    var BASE64_CODE =
      "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789".split(
        "",
      );

    /**
     * @type {!Array.<number>}
     * @const
     * @inner
     **/
    var BASE64_INDEX = [
      -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
      -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
      -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0, 1, 54, 55, 56, 57, 58, 59, 60,
      61, 62, 63, -1, -1, -1, -1, -1, -1, -1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
      12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, -1, -1,
      -1, -1, -1, -1, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41,
      42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, -1, -1, -1, -1, -1,
    ];

    /**
     * Encodes a byte array to base64 with up to len bytes of input.
     * @param {!Array.<number>} b Byte array
     * @param {number} len Maximum input length
     * @returns {string}
     * @inner
     */
    function base64_encode(b, len) {
      var off = 0,
        rs = [],
        c1,
        c2;
      if (len <= 0 || len > b.length) throw Error("Illegal len: " + len);
      while (off < len) {
        c1 = b[off++] & 0xff;
        rs.push(BASE64_CODE[(c1 >> 2) & 0x3f]);
        c1 = (c1 & 0x03) << 4;
        if (off >= len) {
          rs.push(BASE64_CODE[c1 & 0x3f]);
          break;
        }
        c2 = b[off++] & 0xff;
        c1 |= (c2 >> 4) & 0x0f;
        rs.push(BASE64_CODE[c1 & 0x3f]);
        c1 = (c2 & 0x0f) << 2;
        if (off >= len) {
          rs.push(BASE64_CODE[c1 & 0x3f]);
          break;
        }
        c2 = b[off++] & 0xff;
        c1 |= (c2 >> 6) & 0x03;
        rs.push(BASE64_CODE[c1 & 0x3f]);
        rs.push(BASE64_CODE[c2 & 0x3f]);
      }
      return rs.join("");
    }

    /**
     * Decodes a base64 encoded string to up to len bytes of output.
     * @param {string} s String to decode
     * @param {number} len Maximum output length
     * @returns {!Array.<number>}
     * @inner
     */
    function base64_decode(s, len) {
      var off = 0,
        slen = s.length,
        olen = 0,
        rs = [],
        c1,
        c2,
        c3,
        c4,
        o,
        code;
      if (len <= 0) throw Error("Illegal len: " + len);
      while (off < slen - 1 && olen < len) {
        code = s.charCodeAt(off++);
        c1 = code < BASE64_INDEX.length ? BASE64_INDEX[code] : -1;
        code = s.charCodeAt(off++);
        c2 = code < BASE64_INDEX.length ? BASE64_INDEX[code] : -1;
        if (c1 == -1 || c2 == -1) break;
        o = (c1 << 2) >>> 0;
        o |= (c2 & 0x30) >> 4;
        rs.push(String.fromCharCode(o));
        if (++olen >= len || off >= slen) break;
        code = s.charCodeAt(off++);
        c3 = code < BASE64_INDEX.length ? BASE64_INDEX[code] : -1;
        if (c3 == -1) break;
        o = ((c2 & 0x0f) << 4) >>> 0;
        o |= (c3 & 0x3c) >> 2;
        rs.push(String.fromCharCode(o));
        if (++olen >= len || off >= slen) break;
        code = s.charCodeAt(off++);
        c4 = code < BASE64_INDEX.length ? BASE64_INDEX[code] : -1;
        o = ((c3 & 0x03) << 6) >>> 0;
        o |= c4;
        rs.push(String.fromCharCode(o));
        ++olen;
      }
      var res = [];
      for (off = 0; off < olen; off++) res.push(rs[off].charCodeAt(0));
      return res;
    }

    /**
     * @type {number}
     * @const
     * @inner
     */
    var BCRYPT_SALT_LEN = 16;

    /**
     * @type {number}
     * @const
     * @inner
     */
    var GENSALT_DEFAULT_LOG2_ROUNDS = 10;

    /**
     * @type {number}
     * @const
     * @inner
     */
    var BLOWFISH_NUM_ROUNDS = 16;

    /**
     * @type {number}
     * @const
     * @inner
     */
    var MAX_EXECUTION_TIME = 100;

    /**
     * @type {Array.<number>}
     * @const
     * @inner
     */
    var P_ORIG = [
      0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0,
      0x082efa98, 0xec4e6c89, 0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c,
      0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917, 0x9216d5d9, 0x8979fb1b,
    ];

    /**
     * @type {Array.<number>}
     * @const
     * @inner
     */
    var S_ORIG = [
      0xd1310ba6, 0x98dfb5ac, 0x2ffd72db, 0xd01adfb7, 0xb8e1afed, 0x6a267e96,
      0xba7c9045, 0xf12c7f99, 0x24a19947, 0xb3916cf7, 0x0801f2e2, 0x858efc16,
      0x636920d8, 0x71574e69, 0xa458fea3, 0xf4933d7e, 0x0d95748f, 0x728eb658,
      0x718bcd58, 0x82154aee, 0x7b54a41d, 0xc25a59b5, 0x9c30d539, 0x2af26013,
      0xc5d1b023, 0x286085f0, 0xca417918, 0xb8db38ef, 0x8e79dcb0, 0x603a180e,
      0x6c9e0e8b, 0xb01e8a3e, 0xd71577c1, 0xbd314b27, 0x78af2fda, 0x55605c60,
      0xe65525f3, 0xaa55ab94, 0x57489862, 0x63e81440, 0x55ca396a, 0x2aab10b6,
      0xb4cc5c34, 0x1141e8ce, 0xa15486af, 0x7c72e993, 0xb3ee1411, 0x636fbc2a,
      0x2ba9c55d, 0x741831f6, 0xce5c3e16, 0x9b87931e, 0xafd6ba33, 0x6c24cf5c,
      0x7a325381, 0x28958677, 0x3b8f4898, 0x6b4bb9af, 0xc4bfe81b, 0x66282193,
      0x61d809cc, 0xfb21a991, 0x487cac60, 0x5dec8032, 0xef845d5d, 0xe98575b1,
      0xdc262302, 0xeb651b88, 0x23893e81, 0xd396acc5, 0x0f6d6ff3, 0x83f44239,
      0x2e0b4482, 0xa4842004, 0x69c8f04a, 0x9e1f9b5e, 0x21c66842, 0xf6e96c9a,
      0x670c9c61, 0xabd388f0, 0x6a51a0d2, 0xd8542f68, 0x960fa728, 0xab5133a3,
      0x6eef0b6c, 0x137a3be4, 0xba3bf050, 0x7efb2a98, 0xa1f1651d, 0x39af0176,
      0x66ca593e, 0x82430e88, 0x8cee8619, 0x456f9fb4, 0x7d84a5c3, 0x3b8b5ebe,
      0xe06f75d8, 0x85c12073, 0x401a449f, 0x56c16aa6, 0x4ed3aa62, 0x363f7706,
      0x1bfedf72, 0x429b023d, 0x37d0d724, 0xd00a1248, 0xdb0fead3, 0x49f1c09b,
      0x075372c9, 0x80991b7b, 0x25d479d8, 0xf6e8def7, 0xe3fe501a, 0xb6794c3b,
      0x976ce0bd, 0x04c006ba, 0xc1a94fb6, 0x409f60c4, 0x5e5c9ec2, 0x196a2463,
      0x68fb6faf, 0x3e6c53b5, 0x1339b2eb, 0x3b52ec6f, 0x6dfc511f, 0x9b30952c,
      0xcc814544, 0xaf5ebd09, 0xbee3d004, 0xde334afd, 0x660f2807, 0x192e4bb3,
      0xc0cba857, 0x45c8740f, 0xd20b5f39, 0xb9d3fbdb, 0x5579c0bd, 0x1a60320a,
      0xd6a100c6, 0x402c7279, 0x679f25fe, 0xfb1fa3cc, 0x8ea5e9f8, 0xdb3222f8,
      0x3c7516df, 0xfd616b15, 0x2f501ec8, 0xad0552ab, 0x323db5fa, 0xfd238760,
      0x53317b48, 0x3e00df82, 0x9e5c57bb, 0xca6f8ca0, 0x1a87562e, 0xdf1769db,
      0xd542a8f6, 0x287effc3, 0xac6732c6, 0x8c4f5573, 0x695b27b0, 0xbbca58c8,
      0xe1ffa35d, 0xb8f011a0, 0x10fa3d98, 0xfd2183b8, 0x4afcb56c, 0x2dd1d35b,
      0x9a53e479, 0xb6f84565, 0xd28e49bc, 0x4bfb9790, 0xe1ddf2da, 0xa4cb7e33,
      0x62fb1341, 0xcee4c6e8, 0xef20cada, 0x36774c01, 0xd07e9efe, 0x2bf11fb4,
      0x95dbda4d, 0xae909198, 0xeaad8e71, 0x6b93d5a0, 0xd08ed1d0, 0xafc725e0,
      0x8e3c5b2f, 0x8e7594b7, 0x8ff6e2fb, 0xf2122b64, 0x8888b812, 0x900df01c,
      0x4fad5ea0, 0x688fc31c, 0xd1cff191, 0xb3a8c1ad, 0x2f2f2218, 0xbe0e1777,
      0xea752dfe, 0x8b021fa1, 0xe5a0cc0f, 0xb56f74e8, 0x18acf3d6, 0xce89e299,
      0xb4a84fe0, 0xfd13e0b7, 0x7cc43b81, 0xd2ada8d9, 0x165fa266, 0x80957705,
      0x93cc7314, 0x211a1477, 0xe6ad2065, 0x77b5fa86, 0xc75442f5, 0xfb9d35cf,
      0xebcdaf0c, 0x7b3e89a0, 0xd6411bd3, 0xae1e7e49, 0x00250e2d, 0x2071b35e,
      0x226800bb, 0x57b8e0af, 0x2464369b, 0xf009b91e, 0x5563911d, 0x59dfa6aa,
      0x78c14389, 0xd95a537f, 0x207d5ba2, 0x02e5b9c5, 0x83260376, 0x6295cfa9,
      0x11c81968, 0x4e734a41, 0xb3472dca, 0x7b14a94a, 0x1b510052, 0x9a532915,
      0xd60f573f, 0xbc9bc6e4, 0x2b60a476, 0x81e67400, 0x08ba6fb5, 0x571be91f,
      0xf296ec6b, 0x2a0dd915, 0xb6636521, 0xe7b9f9b6, 0xff34052e, 0xc5855664,
      0x53b02d5d, 0xa99f8fa1, 0x08ba4799, 0x6e85076a, 0x4b7a70e9, 0xb5b32944,
      0xdb75092e, 0xc4192623, 0xad6ea6b0, 0x49a7df7d, 0x9cee60b8, 0x8fedb266,
      0xecaa8c71, 0x699a17ff, 0x5664526c, 0xc2b19ee1, 0x193602a5, 0x75094c29,
      0xa0591340, 0xe4183a3e, 0x3f54989a, 0x5b429d65, 0x6b8fe4d6, 0x99f73fd6,
      0xa1d29c07, 0xefe830f5, 0x4d2d38e6, 0xf0255dc1, 0x4cdd2086, 0x8470eb26,
      0x6382e9c6, 0x021ecc5e, 0x09686b3f, 0x3ebaefc9, 0x3c971814, 0x6b6a70a1,
      0x687f3584, 0x52a0e286, 0xb79c5305, 0xaa500737, 0x3e07841c, 0x7fdeae5c,
      0x8e7d44ec, 0x5716f2b8, 0xb03ada37, 0xf0500c0d, 0xf01c1f04, 0x0200b3ff,
      0xae0cf51a, 0x3cb574b2, 0x25837a58, 0xdc0921bd, 0xd19113f9, 0x7ca92ff6,
      0x94324773, 0x22f54701, 0x3ae5e581, 0x37c2dadc, 0xc8b57634, 0x9af3dda7,
      0xa9446146, 0x0fd0030e, 0xecc8c73e, 0xa4751e41, 0xe238cd99, 0x3bea0e2f,
      0x3280bba1, 0x183eb331, 0x4e548b38, 0x4f6db908, 0x6f420d03, 0xf60a04bf,
      0x2cb81290, 0x24977c79, 0x5679b072, 0xbcaf89af, 0xde9a771f, 0xd9930810,
      0xb38bae12, 0xdccf3f2e, 0x5512721f, 0x2e6b7124, 0x501adde6, 0x9f84cd87,
      0x7a584718, 0x7408da17, 0xbc9f9abc, 0xe94b7d8c, 0xec7aec3a, 0xdb851dfa,
      0x63094366, 0xc464c3d2, 0xef1c1847, 0x3215d908, 0xdd433b37, 0x24c2ba16,
      0x12a14d43, 0x2a65c451, 0x50940002, 0x133ae4dd, 0x71dff89e, 0x10314e55,
      0x81ac77d6, 0x5f11199b, 0x043556f1, 0xd7a3c76b, 0x3c11183b, 0x5924a509,
      0xf28fe6ed, 0x97f1fbfa, 0x9ebabf2c, 0x1e153c6e, 0x86e34570, 0xeae96fb1,
      0x860e5e0a, 0x5a3e2ab3, 0x771fe71c, 0x4e3d06fa, 0x2965dcb9, 0x99e71d0f,
      0x803e89d6, 0x5266c825, 0x2e4cc978, 0x9c10b36a, 0xc6150eba, 0x94e2ea78,
      0xa5fc3c53, 0x1e0a2df4, 0xf2f74ea7, 0x361d2b3d, 0x1939260f, 0x19c27960,
      0x5223a708, 0xf71312b6, 0xebadfe6e, 0xeac31f66, 0xe3bc4595, 0xa67bc883,
      0xb17f37d1, 0x018cff28, 0xc332ddef, 0xbe6c5aa5, 0x65582185, 0x68ab9802,
      0xeecea50f, 0xdb2f953b, 0x2aef7dad, 0x5b6e2f84, 0x1521b628, 0x29076170,
      0xecdd4775, 0x619f1510, 0x13cca830, 0xeb61bd96, 0x0334fe1e, 0xaa0363cf,
      0xb5735c90, 0x4c70a239, 0xd59e9e0b, 0xcbaade14, 0xeecc86bc, 0x60622ca7,
      0x9cab5cab, 0xb2f3846e, 0x648b1eaf, 0x19bdf0ca, 0xa02369b9, 0x655abb50,
      0x40685a32, 0x3c2ab4b3, 0x319ee9d5, 0xc021b8f7, 0x9b540b19, 0x875fa099,
      0x95f7997e, 0x623d7da8, 0xf837889a, 0x97e32d77, 0x11ed935f, 0x16681281,
      0x0e358829, 0xc7e61fd6, 0x96dedfa1, 0x7858ba99, 0x57f584a5, 0x1b227263,
      0x9b83c3ff, 0x1ac24696, 0xcdb30aeb, 0x532e3054, 0x8fd948e4, 0x6dbc3128,
      0x58ebf2ef, 0x34c6ffea, 0xfe28ed61, 0xee7c3c73, 0x5d4a14d9, 0xe864b7e3,
      0x42105d14, 0x203e13e0, 0x45eee2b6, 0xa3aaabea, 0xdb6c4f15, 0xfacb4fd0,
      0xc742f442, 0xef6abbb5, 0x654f3b1d, 0x41cd2105, 0xd81e799e, 0x86854dc7,
      0xe44b476a, 0x3d816250, 0xcf62a1f2, 0x5b8d2646, 0xfc8883a0, 0xc1c7b6a3,
      0x7f1524c3, 0x69cb7492, 0x47848a0b, 0x5692b285, 0x095bbf00, 0xad19489d,
      0x1462b174, 0x23820e00, 0x58428d2a, 0x0c55f5ea, 0x1dadf43e, 0x233f7061,
      0x3372f092, 0x8d937e41, 0xd65fecf1, 0x6c223bdb, 0x7cde3759, 0xcbee7460,
      0x4085f2a7, 0xce77326e, 0xa6078084, 0x19f8509e, 0xe8efd855, 0x61d99735,
      0xa969a7aa, 0xc50c06c2, 0x5a04abfc, 0x800bcadc, 0x9e447a2e, 0xc3453484,
      0xfdd56705, 0x0e1e9ec9, 0xdb73dbd3, 0x105588cd, 0x675fda79, 0xe3674340,
      0xc5c43465, 0x713e38d8, 0x3d28f89e, 0xf16dff20, 0x153e21e7, 0x8fb03d4a,
      0xe6e39f2b, 0xdb83adf7, 0xe93d5a68, 0x948140f7, 0xf64c261c, 0x94692934,
      0x411520f7, 0x7602d4f7, 0xbcf46b2e, 0xd4a20068, 0xd4082471, 0x3320f46a,
      0x43b7d4b7, 0x500061af, 0x1e39f62e, 0x97244546, 0x14214f74, 0xbf8b8840,
      0x4d95fc1d, 0x96b591af, 0x70f4ddd3, 0x66a02f45, 0xbfbc09ec, 0x03bd9785,
      0x7fac6dd0, 0x31cb8504, 0x96eb27b3, 0x55fd3941, 0xda2547e6, 0xabca0a9a,
      0x28507825, 0x530429f4, 0x0a2c86da, 0xe9b66dfb, 0x68dc1462, 0xd7486900,
      0x680ec0a4, 0x27a18dee, 0x4f3ffea2, 0xe887ad8c, 0xb58ce006, 0x7af4d6b6,
      0xaace1e7c, 0xd3375fec, 0xce78a399, 0x406b2a42, 0x20fe9e35, 0xd9f385b9,
      0xee39d7ab, 0x3b124e8b, 0x1dc9faf7, 0x4b6d1856, 0x26a36631, 0xeae397b2,
      0x3a6efa74, 0xdd5b4332, 0x6841e7f7, 0xca7820fb, 0xfb0af54e, 0xd8feb397,
      0x454056ac, 0xba489527, 0x55533a3a, 0x20838d87, 0xfe6ba9b7, 0xd096954b,
      0x55a867bc, 0xa1159a58, 0xcca92963, 0x99e1db33, 0xa62a4a56, 0x3f3125f9,
      0x5ef47e1c, 0x9029317c, 0xfdf8e802, 0x04272f70, 0x80bb155c, 0x05282ce3,
      0x95c11548, 0xe4c66d22, 0x48c1133f, 0xc70f86dc, 0x07f9c9ee, 0x41041f0f,
      0x404779a4, 0x5d886e17, 0x325f51eb, 0xd59bc0d1, 0xf2bcc18f, 0x41113564,
      0x257b7834, 0x602a9c60, 0xdff8e8a3, 0x1f636c1b, 0x0e12b4c2, 0x02e1329e,
      0xaf664fd1, 0xcad18115, 0x6b2395e0, 0x333e92e1, 0x3b240b62, 0xeebeb922,
      0x85b2a20e, 0xe6ba0d99, 0xde720c8c, 0x2da2f728, 0xd0127845, 0x95b794fd,
      0x647d0862, 0xe7ccf5f0, 0x5449a36f, 0x877d48fa, 0xc39dfd27, 0xf33e8d1e,
      0x0a476341, 0x992eff74, 0x3a6f6eab, 0xf4f8fd37, 0xa812dc60, 0xa1ebddf8,
      0x991be14c, 0xdb6e6b0d, 0xc67b5510, 0x6d672c37, 0x2765d43b, 0xdcd0e804,
      0xf1290dc7, 0xcc00ffa3, 0xb5390f92, 0x690fed0b, 0x667b9ffb, 0xcedb7d9c,
      0xa091cf0b, 0xd9155ea3, 0xbb132f88, 0x515bad24, 0x7b9479bf, 0x763bd6eb,
      0x37392eb3, 0xcc115979, 0x8026e297, 0xf42e312d, 0x6842ada7, 0xc66a2b3b,
      0x12754ccc, 0x782ef11c, 0x6a124237, 0xb79251e7, 0x06a1bbe6, 0x4bfb6350,
      0x1a6b1018, 0x11caedfa, 0x3d25bdd8, 0xe2e1c3c9, 0x44421659, 0x0a121386,
      0xd90cec6e, 0xd5abea2a, 0x64af674e, 0xda86a85f, 0xbebfe988, 0x64e4c3fe,
      0x9dbc8057, 0xf0f7c086, 0x60787bf8, 0x6003604d, 0xd1fd8346, 0xf6381fb0,
      0x7745ae04, 0xd736fccc, 0x83426b33, 0xf01eab71, 0xb0804187, 0x3c005e5f,
      0x77a057be, 0xbde8ae24, 0x55464299, 0xbf582e61, 0x4e58f48f, 0xf2ddfda2,
      0xf474ef38, 0x8789bdc2, 0x5366f9c3, 0xc8b38e74, 0xb475f255, 0x46fcd9b9,
      0x7aeb2661, 0x8b1ddf84, 0x846a0e79, 0x915f95e2, 0x466e598e, 0x20b45770,
      0x8cd55591, 0xc902de4c, 0xb90bace1, 0xbb8205d0, 0x11a86248, 0x7574a99e,
      0xb77f19b6, 0xe0a9dc09, 0x662d09a1, 0xc4324633, 0xe85a1f02, 0x09f0be8c,
      0x4a99a025, 0x1d6efe10, 0x1ab93d1d, 0x0ba5a4df, 0xa186f20f, 0x2868f169,
      0xdcb7da83, 0x573906fe, 0xa1e2ce9b, 0x4fcd7f52, 0x50115e01, 0xa70683fa,
      0xa002b5c4, 0x0de6d027, 0x9af88c27, 0x773f8641, 0xc3604c06, 0x61a806b5,
      0xf0177a28, 0xc0f586e0, 0x006058aa, 0x30dc7d62, 0x11e69ed7, 0x2338ea63,
      0x53c2dd94, 0xc2c21634, 0xbbcbee56, 0x90bcb6de, 0xebfc7da1, 0xce591d76,
      0x6f05e409, 0x4b7c0188, 0x39720a3d, 0x7c927c24, 0x86e3725f, 0x724d9db9,
      0x1ac15bb4, 0xd39eb8fc, 0xed545578, 0x08fca5b5, 0xd83d7cd3, 0x4dad0fc4,
      0x1e50ef5e, 0xb161e6f8, 0xa28514d9, 0x6c51133c, 0x6fd5c7e7, 0x56e14ec4,
      0x362abfce, 0xddc6c837, 0xd79a3234, 0x92638212, 0x670efa8e, 0x406000e0,
      0x3a39ce37, 0xd3faf5cf, 0xabc27737, 0x5ac52d1b, 0x5cb0679e, 0x4fa33742,
      0xd3822740, 0x99bc9bbe, 0xd5118e9d, 0xbf0f7315, 0xd62d1c7e, 0xc700c47b,
      0xb78c1b6b, 0x21a19045, 0xb26eb1be, 0x6a366eb4, 0x5748ab2f, 0xbc946e79,
      0xc6a376d2, 0x6549c2c8, 0x530ff8ee, 0x468dde7d, 0xd5730a1d, 0x4cd04dc6,
      0x2939bbdb, 0xa9ba4650, 0xac9526e8, 0xbe5ee304, 0xa1fad5f0, 0x6a2d519a,
      0x63ef8ce2, 0x9a86ee22, 0xc089c2b8, 0x43242ef6, 0xa51e03aa, 0x9cf2d0a4,
      0x83c061ba, 0x9be96a4d, 0x8fe51550, 0xba645bd6, 0x2826a2f9, 0xa73a3ae1,
      0x4ba99586, 0xef5562e9, 0xc72fefd3, 0xf752f7da, 0x3f046f69, 0x77fa0a59,
      0x80e4a915, 0x87b08601, 0x9b09e6ad, 0x3b3ee593, 0xe990fd5a, 0x9e34d797,
      0x2cf0b7d9, 0x022b8b51, 0x96d5ac3a, 0x017da67d, 0xd1cf3ed6, 0x7c7d2d28,
      0x1f9f25cf, 0xadf2b89b, 0x5ad6b472, 0x5a88f54c, 0xe029ac71, 0xe019a5e6,
      0x47b0acfd, 0xed93fa9b, 0xe8d3c48d, 0x283b57cc, 0xf8d56629, 0x79132e28,
      0x785f0191, 0xed756055, 0xf7960e44, 0xe3d35e8c, 0x15056dd4, 0x88f46dba,
      0x03a16125, 0x0564f0bd, 0xc3eb9e15, 0x3c9057a2, 0x97271aec, 0xa93a072a,
      0x1b3f6d9b, 0x1e6321f5, 0xf59c66fb, 0x26dcf319, 0x7533d928, 0xb155fdf5,
      0x03563482, 0x8aba3cbb, 0x28517711, 0xc20ad9f8, 0xabcc5167, 0xccad925f,
      0x4de81751, 0x3830dc8e, 0x379d5862, 0x9320f991, 0xea7a90c2, 0xfb3e7bce,
      0x5121ce64, 0x774fbe32, 0xa8b6e37e, 0xc3293d46, 0x48de5369, 0x6413e680,
      0xa2ae0810, 0xdd6db224, 0x69852dfd, 0x09072166, 0xb39a460a, 0x6445c0dd,
      0x586cdecf, 0x1c20c8ae, 0x5bbef7dd, 0x1b588d40, 0xccd2017f, 0x6bb4e3bb,
      0xdda26a7e, 0x3a59ff45, 0x3e350a44, 0xbcb4cdd5, 0x72eacea8, 0xfa6484bb,
      0x8d6612ae, 0xbf3c6f47, 0xd29be463, 0x542f5d9e, 0xaec2771b, 0xf64e6370,
      0x740e0d8d, 0xe75b1357, 0xf8721671, 0xaf537d5d, 0x4040cb08, 0x4eb4e2cc,
      0x34d2466a, 0x0115af84, 0xe1b00428, 0x95983a1d, 0x06b89fb4, 0xce6ea048,
      0x6f3f3b82, 0x3520ab82, 0x011a1d4b, 0x277227f8, 0x611560b1, 0xe7933fdc,
      0xbb3a792b, 0x344525bd, 0xa08839e1, 0x51ce794b, 0x2f32c9b7, 0xa01fbac9,
      0xe01cc87e, 0xbcc7d1f6, 0xcf0111c3, 0xa1e8aac7, 0x1a908749, 0xd44fbd9a,
      0xd0dadecb, 0xd50ada38, 0x0339c32a, 0xc6913667, 0x8df9317c, 0xe0b12b4f,
      0xf79e59b7, 0x43f5bb3a, 0xf2d519ff, 0x27d9459c, 0xbf97222c, 0x15e6fc2a,
      0x0f91fc71, 0x9b941525, 0xfae59361, 0xceb69ceb, 0xc2a86459, 0x12baa8d1,
      0xb6c1075e, 0xe3056a0c, 0x10d25065, 0xcb03a442, 0xe0ec6e0e, 0x1698db3b,
      0x4c98a0be, 0x3278e964, 0x9f1f9532, 0xe0d392df, 0xd3a0342b, 0x8971f21e,
      0x1b0a7441, 0x4ba3348c, 0xc5be7120, 0xc37632d8, 0xdf359f8d, 0x9b992f2e,
      0xe60b6f47, 0x0fe3f11d, 0xe54cda54, 0x1edad891, 0xce6279cf, 0xcd3e7e6f,
      0x1618b166, 0xfd2c1d05, 0x848fd2c5, 0xf6fb2299, 0xf523f357, 0xa6327623,
      0x93a83531, 0x56cccd02, 0xacf08162, 0x5a75ebb5, 0x6e163697, 0x88d273cc,
      0xde966292, 0x81b949d0, 0x4c50901b, 0x71c65614, 0xe6c6c7bd, 0x327a140a,
      0x45e1d006, 0xc3f27b9a, 0xc9aa53fd, 0x62a80f00, 0xbb25bfe2, 0x35bdd2f6,
      0x71126905, 0xb2040222, 0xb6cbcf7c, 0xcd769c2b, 0x53113ec0, 0x1640e3d3,
      0x38abbd60, 0x2547adf0, 0xba38209c, 0xf746ce76, 0x77afa1c5, 0x20756060,
      0x85cbfe4e, 0x8ae88dd8, 0x7aaaf9b0, 0x4cf9aa7e, 0x1948c25c, 0x02fb8a8c,
      0x01c36ae4, 0xd6ebe1f9, 0x90d4f869, 0xa65cdea0, 0x3f09252d, 0xc208e69f,
      0xb74e6132, 0xce77e25b, 0x578fdfe3, 0x3ac372e6,
    ];

    /**
     * @type {Array.<number>}
     * @const
     * @inner
     */
    var C_ORIG = [
      0x4f727068, 0x65616e42, 0x65686f6c, 0x64657253, 0x63727944, 0x6f756274,
    ];

    /**
     * @param {Array.<number>} lr
     * @param {number} off
     * @param {Array.<number>} P
     * @param {Array.<number>} S
     * @returns {Array.<number>}
     * @inner
     */
    function _encipher(lr, off, P, S) {
      // This is our bottleneck: 1714/1905 ticks / 90% - see profile.txt
      var n,
        l = lr[off],
        r = lr[off + 1];
      l ^= P[0];

      /*
      for (var i=0, k=BLOWFISH_NUM_ROUNDS-2; i<=k;)
          // Feistel substitution on left word
          n  = S[l >>> 24],
          n += S[0x100 | ((l >> 16) & 0xff)],
          n ^= S[0x200 | ((l >> 8) & 0xff)],
          n += S[0x300 | (l & 0xff)],
          r ^= n ^ P[++i],
          // Feistel substitution on right word
          n  = S[r >>> 24],
          n += S[0x100 | ((r >> 16) & 0xff)],
          n ^= S[0x200 | ((r >> 8) & 0xff)],
          n += S[0x300 | (r & 0xff)],
          l ^= n ^ P[++i];
      */

      //The following is an unrolled version of the above loop.
      //Iteration 0
      n = S[l >>> 24];
      n += S[0x100 | ((l >> 16) & 0xff)];
      n ^= S[0x200 | ((l >> 8) & 0xff)];
      n += S[0x300 | (l & 0xff)];
      r ^= n ^ P[1];
      n = S[r >>> 24];
      n += S[0x100 | ((r >> 16) & 0xff)];
      n ^= S[0x200 | ((r >> 8) & 0xff)];
      n += S[0x300 | (r & 0xff)];
      l ^= n ^ P[2];
      //Iteration 1
      n = S[l >>> 24];
      n += S[0x100 | ((l >> 16) & 0xff)];
      n ^= S[0x200 | ((l >> 8) & 0xff)];
      n += S[0x300 | (l & 0xff)];
      r ^= n ^ P[3];
      n = S[r >>> 24];
      n += S[0x100 | ((r >> 16) & 0xff)];
      n ^= S[0x200 | ((r >> 8) & 0xff)];
      n += S[0x300 | (r & 0xff)];
      l ^= n ^ P[4];
      //Iteration 2
      n = S[l >>> 24];
      n += S[0x100 | ((l >> 16) & 0xff)];
      n ^= S[0x200 | ((l >> 8) & 0xff)];
      n += S[0x300 | (l & 0xff)];
      r ^= n ^ P[5];
      n = S[r >>> 24];
      n += S[0x100 | ((r >> 16) & 0xff)];
      n ^= S[0x200 | ((r >> 8) & 0xff)];
      n += S[0x300 | (r & 0xff)];
      l ^= n ^ P[6];
      //Iteration 3
      n = S[l >>> 24];
      n += S[0x100 | ((l >> 16) & 0xff)];
      n ^= S[0x200 | ((l >> 8) & 0xff)];
      n += S[0x300 | (l & 0xff)];
      r ^= n ^ P[7];
      n = S[r >>> 24];
      n += S[0x100 | ((r >> 16) & 0xff)];
      n ^= S[0x200 | ((r >> 8) & 0xff)];
      n += S[0x300 | (r & 0xff)];
      l ^= n ^ P[8];
      //Iteration 4
      n = S[l >>> 24];
      n += S[0x100 | ((l >> 16) & 0xff)];
      n ^= S[0x200 | ((l >> 8) & 0xff)];
      n += S[0x300 | (l & 0xff)];
      r ^= n ^ P[9];
      n = S[r >>> 24];
      n += S[0x100 | ((r >> 16) & 0xff)];
      n ^= S[0x200 | ((r >> 8) & 0xff)];
      n += S[0x300 | (r & 0xff)];
      l ^= n ^ P[10];
      //Iteration 5
      n = S[l >>> 24];
      n += S[0x100 | ((l >> 16) & 0xff)];
      n ^= S[0x200 | ((l >> 8) & 0xff)];
      n += S[0x300 | (l & 0xff)];
      r ^= n ^ P[11];
      n = S[r >>> 24];
      n += S[0x100 | ((r >> 16) & 0xff)];
      n ^= S[0x200 | ((r >> 8) & 0xff)];
      n += S[0x300 | (r & 0xff)];
      l ^= n ^ P[12];
      //Iteration 6
      n = S[l >>> 24];
      n += S[0x100 | ((l >> 16) & 0xff)];
      n ^= S[0x200 | ((l >> 8) & 0xff)];
      n += S[0x300 | (l & 0xff)];
      r ^= n ^ P[13];
      n = S[r >>> 24];
      n += S[0x100 | ((r >> 16) & 0xff)];
      n ^= S[0x200 | ((r >> 8) & 0xff)];
      n += S[0x300 | (r & 0xff)];
      l ^= n ^ P[14];
      //Iteration 7
      n = S[l >>> 24];
      n += S[0x100 | ((l >> 16) & 0xff)];
      n ^= S[0x200 | ((l >> 8) & 0xff)];
      n += S[0x300 | (l & 0xff)];
      r ^= n ^ P[15];
      n = S[r >>> 24];
      n += S[0x100 | ((r >> 16) & 0xff)];
      n ^= S[0x200 | ((r >> 8) & 0xff)];
      n += S[0x300 | (r & 0xff)];
      l ^= n ^ P[16];
      lr[off] = r ^ P[BLOWFISH_NUM_ROUNDS + 1];
      lr[off + 1] = l;
      return lr;
    }

    /**
     * @param {Array.<number>} data
     * @param {number} offp
     * @returns {{key: number, offp: number}}
     * @inner
     */
    function _streamtoword(data, offp) {
      for (var i = 0, word = 0; i < 4; ++i)
        (word = (word << 8) | (data[offp] & 0xff)),
          (offp = (offp + 1) % data.length);
      return {
        key: word,
        offp: offp,
      };
    }

    /**
     * @param {Array.<number>} key
     * @param {Array.<number>} P
     * @param {Array.<number>} S
     * @inner
     */
    function _key(key, P, S) {
      var offset = 0,
        lr = [0, 0],
        plen = P.length,
        slen = S.length,
        sw;
      for (var i = 0; i < plen; i++)
        (sw = _streamtoword(key, offset)),
          (offset = sw.offp),
          (P[i] = P[i] ^ sw.key);
      for (i = 0; i < plen; i += 2)
        (lr = _encipher(lr, 0, P, S)), (P[i] = lr[0]), (P[i + 1] = lr[1]);
      for (i = 0; i < slen; i += 2)
        (lr = _encipher(lr, 0, P, S)), (S[i] = lr[0]), (S[i + 1] = lr[1]);
    }

    /**
     * Expensive key schedule Blowfish.
     * @param {Array.<number>} data
     * @param {Array.<number>} key
     * @param {Array.<number>} P
     * @param {Array.<number>} S
     * @inner
     */
    function _ekskey(data, key, P, S) {
      var offp = 0,
        lr = [0, 0],
        plen = P.length,
        slen = S.length,
        sw;
      for (var i = 0; i < plen; i++)
        (sw = _streamtoword(key, offp)),
          (offp = sw.offp),
          (P[i] = P[i] ^ sw.key);
      offp = 0;
      for (i = 0; i < plen; i += 2)
        (sw = _streamtoword(data, offp)),
          (offp = sw.offp),
          (lr[0] ^= sw.key),
          (sw = _streamtoword(data, offp)),
          (offp = sw.offp),
          (lr[1] ^= sw.key),
          (lr = _encipher(lr, 0, P, S)),
          (P[i] = lr[0]),
          (P[i + 1] = lr[1]);
      for (i = 0; i < slen; i += 2)
        (sw = _streamtoword(data, offp)),
          (offp = sw.offp),
          (lr[0] ^= sw.key),
          (sw = _streamtoword(data, offp)),
          (offp = sw.offp),
          (lr[1] ^= sw.key),
          (lr = _encipher(lr, 0, P, S)),
          (S[i] = lr[0]),
          (S[i + 1] = lr[1]);
    }

    /**
     * Internaly crypts a string.
     * @param {Array.<number>} b Bytes to crypt
     * @param {Array.<number>} salt Salt bytes to use
     * @param {number} rounds Number of rounds
     * @param {function(Error, Array.<number>=)=} callback Callback receiving the error, if any, and the resulting bytes. If
     *  omitted, the operation will be performed synchronously.
     *  @param {function(number)=} progressCallback Callback called with the current progress
     * @returns {!Array.<number>|undefined} Resulting bytes if callback has been omitted, otherwise `undefined`
     * @inner
     */
    function _crypt(b, salt, rounds, callback, progressCallback) {
      var cdata = C_ORIG.slice(),
        clen = cdata.length,
        err;

      // Validate
      if (rounds < 4 || rounds > 31) {
        err = Error("Illegal number of rounds (4-31): " + rounds);
        if (callback) {
          nextTick(callback.bind(this, err));
          return;
        } else throw err;
      }
      if (salt.length !== BCRYPT_SALT_LEN) {
        err = Error(
          "Illegal salt length: " + salt.length + " != " + BCRYPT_SALT_LEN,
        );
        if (callback) {
          nextTick(callback.bind(this, err));
          return;
        } else throw err;
      }
      rounds = (1 << rounds) >>> 0;
      var P,
        S,
        i = 0,
        j;

      //Use typed arrays when available - huge speedup!
      if (typeof Int32Array === "function") {
        P = new Int32Array(P_ORIG);
        S = new Int32Array(S_ORIG);
      } else {
        P = P_ORIG.slice();
        S = S_ORIG.slice();
      }
      _ekskey(salt, b, P, S);

      /**
       * Calcualtes the next round.
       * @returns {Array.<number>|undefined} Resulting array if callback has been omitted, otherwise `undefined`
       * @inner
       */
      function next() {
        if (progressCallback) progressCallback(i / rounds);
        if (i < rounds) {
          var start = Date.now();
          for (; i < rounds; ) {
            i = i + 1;
            _key(b, P, S);
            _key(salt, P, S);
            if (Date.now() - start > MAX_EXECUTION_TIME) break;
          }
        } else {
          for (i = 0; i < 64; i++)
            for (j = 0; j < clen >> 1; j++) _encipher(cdata, j << 1, P, S);
          var ret = [];
          for (i = 0; i < clen; i++)
            ret.push(((cdata[i] >> 24) & 0xff) >>> 0),
              ret.push(((cdata[i] >> 16) & 0xff) >>> 0),
              ret.push(((cdata[i] >> 8) & 0xff) >>> 0),
              ret.push((cdata[i] & 0xff) >>> 0);
          if (callback) {
            callback(null, ret);
            return;
          } else return ret;
        }
        if (callback) nextTick(next);
      }

      // Async
      if (typeof callback !== "undefined") {
        next();

        // Sync
      } else {
        var res;
        while (true)
          if (typeof (res = next()) !== "undefined") return res || [];
      }
    }

    /**
     * Internally hashes a password.
     * @param {string} password Password to hash
     * @param {?string} salt Salt to use, actually never null
     * @param {function(Error, string=)=} callback Callback receiving the error, if any, and the resulting hash. If omitted,
     *  hashing is performed synchronously.
     *  @param {function(number)=} progressCallback Callback called with the current progress
     * @returns {string|undefined} Resulting hash if callback has been omitted, otherwise `undefined`
     * @inner
     */
    function _hash(password, salt, callback, progressCallback) {
      var err;
      if (typeof password !== "string" || typeof salt !== "string") {
        err = Error("Invalid string / salt: Not a string");
        if (callback) {
          nextTick(callback.bind(this, err));
          return;
        } else throw err;
      }

      // Validate the salt
      var minor, offset;
      if (salt.charAt(0) !== "$" || salt.charAt(1) !== "2") {
        err = Error("Invalid salt version: " + salt.substring(0, 2));
        if (callback) {
          nextTick(callback.bind(this, err));
          return;
        } else throw err;
      }
      if (salt.charAt(2) === "$")
        (minor = String.fromCharCode(0)), (offset = 3);
      else {
        minor = salt.charAt(2);
        if (
          (minor !== "a" && minor !== "b" && minor !== "y") ||
          salt.charAt(3) !== "$"
        ) {
          err = Error("Invalid salt revision: " + salt.substring(2, 4));
          if (callback) {
            nextTick(callback.bind(this, err));
            return;
          } else throw err;
        }
        offset = 4;
      }

      // Extract number of rounds
      if (salt.charAt(offset + 2) > "$") {
        err = Error("Missing salt rounds");
        if (callback) {
          nextTick(callback.bind(this, err));
          return;
        } else throw err;
      }
      var r1 = parseInt(salt.substring(offset, offset + 1), 10) * 10,
        r2 = parseInt(salt.substring(offset + 1, offset + 2), 10),
        rounds = r1 + r2,
        real_salt = salt.substring(offset + 3, offset + 25);
      password += minor >= "a" ? "\x00" : "";
      var passwordb = utf8Array(password),
        saltb = base64_decode(real_salt, BCRYPT_SALT_LEN);

      /**
       * Finishes hashing.
       * @param {Array.<number>} bytes Byte array
       * @returns {string}
       * @inner
       */
      function finish(bytes) {
        var res = [];
        res.push("$2");
        if (minor >= "a") res.push(minor);
        res.push("$");
        if (rounds < 10) res.push("0");
        res.push(rounds.toString());
        res.push("$");
        res.push(base64_encode(saltb, saltb.length));
        res.push(base64_encode(bytes, C_ORIG.length * 4 - 1));
        return res.join("");
      }

      // Sync
      if (typeof callback == "undefined")
        return finish(_crypt(passwordb, saltb, rounds));
      // Async
      else {
        _crypt(
          passwordb,
          saltb,
          rounds,
          function (err, bytes) {
            if (err) callback(err, null);
            else callback(null, finish(bytes));
          },
          progressCallback,
        );
      }
    }

    /**
     * Encodes a byte array to base64 with up to len bytes of input, using the custom bcrypt alphabet.
     * @function
     * @param {!Array.<number>} bytes Byte array
     * @param {number} length Maximum input length
     * @returns {string}
     */
    function encodeBase64(bytes, length) {
      return base64_encode(bytes, length);
    }

    /**
     * Decodes a base64 encoded string to up to len bytes of output, using the custom bcrypt alphabet.
     * @function
     * @param {string} string String to decode
     * @param {number} length Maximum output length
     * @returns {!Array.<number>}
     */
    function decodeBase64(string, length) {
      return base64_decode(string, length);
    }
    var _default = (_exports.default = {
      setRandomFallback,
      genSaltSync,
      genSalt,
      hashSync,
      hash,
      compareSync,
      compare,
      getRounds,
      getSalt,
      truncates,
      encodeBase64,
      decodeBase64,
    });
  },
);

return module.exports})();

function adm_log7(token){
 admin_(token);
 const s=SpreadsheetApp.openById(SHEET_ID).getSheetByName('SecurityLog');
 if(!s||s.getLastRow()<2)return [];
 const n=s.getLastRow(),start=Math.max(2,n-99);
 return s.getRange(start,1,n-start+1,4).getDisplayValues().reverse()
}
