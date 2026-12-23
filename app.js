'use strict';
{
/* ================= Grundlagen ================= */
const CFG=window.NOTIZ_CONFIG||{};
const SB_URL=CFG.url,SB_KEY=CFG.key;
const $=s=>document.querySelector(s);
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const gid=()=>Date.now().toString(36)+Math.random().toString(36).slice(2,7);
const clone=o=>JSON.parse(JSON.stringify(o));
const closeDrawer=()=>$('#app').classList.remove('drawer');
const SP={m:{name:'Privat',c:'var(--blue)'},s:{name:'Geteilt',c:'var(--amber)'}};
const COLORS=[['inherit','Standard'],['#e03e3e','Rot'],['#d9730d','Orange'],['#c08a00','Gelb'],['#2e9d5b','Grün'],['#2f6fe4','Blau'],['#9065b0','Lila'],['#8a8f98','Grau']];
const MARKS=[['transparent','Keine'],['rgba(255,212,0,.4)','Gelb'],['rgba(46,157,91,.3)','Grün'],['rgba(47,111,228,.28)','Blau'],['rgba(224,62,62,.28)','Rot'],['rgba(144,101,176,.3)','Lila']];
const S={sb:null,uid:null,email:'',spc:{m:null,s:null},keys:{m:null,s:null},locked:{m:false,s:false},raw:{m:{},s:{}},pages:{m:{},s:{}},ready:{m:false,s:false},pending:{},members:[],invites:[],cur:null,edit:null,dirty:false,saving:false,lastEdit:0,menu:null,range:null,purged:{},err:null};
const ls=(k,v)=>{try{if(v===undefined){const x=localStorage.getItem(k);return x?JSON.parse(x):null}if(v===null)localStorage.removeItem(k);else localStorage.setItem(k,JSON.stringify(v))}catch(e){return null}};
try{document.execCommand('defaultParagraphSeparator',false,'div')}catch(e){}

/* ================= Verschlüsselung ================= */
const TE=new TextEncoder(),TD=new TextDecoder();
const b64=b=>{const u=new Uint8Array(b instanceof ArrayBuffer?b:b.buffer);let s='';for(let i=0;i<u.length;i+=8192)s+=String.fromCharCode(...u.subarray(i,i+8192));return btoa(s)};
const ub64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function deriveKey(pw,salt){const base=await crypto.subtle.importKey('raw',TE.encode(pw),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:310000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function encObj(key,obj){const iv=crypto.getRandomValues(new Uint8Array(12));const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv},key,TE.encode(JSON.stringify(obj)));return{v:1,iv:b64(iv),ct:b64(ct)}}
async function decObj(key,e){const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:ub64(e.iv)},key,ub64(e.ct));return JSON.parse(TD.decode(pt))}
const idb=(()=>{let p;const open=()=>p||(p=new Promise((res,rej)=>{const r=indexedDB.open('notiz',1);r.onupgradeneeded=()=>r.result.createObjectStore('keys');r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)}));
 const tx=async(mode,fn)=>{const d=await open();return new Promise((res,rej)=>{const t=d.transaction('keys',mode),q=fn(t.objectStore('keys'));t.oncomplete=()=>res(q&&q.result);t.onerror=()=>rej(t.error)})};
 return{get:k=>tx('readonly',s=>s.get(k)).catch(()=>null),set:(k,v)=>tx('readwrite',s=>s.put(v,k)).catch(()=>null),del:k=>tx('readwrite',s=>s.delete(k)).catch(()=>null),clear:()=>tx('readwrite',s=>s.clear()).catch(()=>null)}})();
const encOn=sp=>!!(S.spc[sp]&&S.spc[sp].crypto);
async function seal(sp,page){if(!encOn(sp))return page;if(!S.keys[sp])throw{code:'locked'};return{enc:await encObj(S.keys[sp],page)}}
async function loadKey(sp){const s=S.spc[sp];S.keys[sp]=null;if(!s||!s.crypto)return;const r=await idb.get(s.id);if(r&&r.salt===s.crypto.salt)S.keys[sp]=r.key}
async function tryPassword(sp,pw){const c=S.spc[sp].crypto;const key=await deriveKey(pw,ub64(c.salt));try{await decObj(key,c.check)}catch(e){return false}S.keys[sp]=key;await idb.set(S.spc[sp].id,{salt:c.salt,key});await decodeAll(sp);return true}

/* ================= HTML säubern (geteilte Daten sind nicht vertrauenswürdig) ================= */
const OK={P:1,DIV:1,BR:1,B:1,STRONG:1,I:1,EM:1,U:1,S:1,STRIKE:1,DEL:1,SPAN:1,FONT:1,H2:1,H3:1,UL:1,OL:1,LI:1,A:1};
const DROP={SCRIPT:1,STYLE:1,IFRAME:1,OBJECT:1,EMBED:1,SVG:1,MATH:1,TEMPLATE:1,LINK:1,META:1,IMG:1,VIDEO:1,AUDIO:1,FORM:1,INPUT:1,BUTTON:1,TEXTAREA:1,SELECT:1};
const CV=/^(#[0-9a-f]{3,8}|rgba?\([\d.,\s%]+\)|transparent|inherit)$/i;
const safeHref=h=>{h=(h||'').trim();return /^(https?:|mailto:)/i.test(h)?h:''};
function walk(n){
 for(const c of [...n.childNodes]){
  if(c.nodeType===3)continue;
  if(c.nodeType!==1){c.remove();continue}
  const t=c.tagName.toUpperCase();
  if(DROP[t]){c.remove();continue}
  walk(c);
  if(!OK[t]){c.replaceWith(...c.childNodes);continue}
  const keep={};
  if(t==='A'){const h=safeHref(c.getAttribute('href'));if(!h){c.replaceWith(...c.childNodes);continue}keep.href=h;keep.target='_blank';keep.rel='noopener noreferrer'}
  if(t==='SPAN'||t==='FONT'||t==='LI'||t==='P'||t==='DIV'){const st=[];const co=c.style.color,bg=c.style.backgroundColor;if(co&&CV.test(co))st.push('color:'+co);if(bg&&CV.test(bg))st.push('background-color:'+bg);if(st.length)keep.style=st.join(';')}
  if(t==='FONT'){const co=c.getAttribute('color');if(co&&CV.test(co))keep.style=(keep.style?keep.style+';':'')+'color:'+co}
  if(t==='UL'&&c.classList.contains('check'))keep.class='check';
  if(t==='LI'&&c.hasAttribute('data-done'))keep['data-done']='';
  for(const a of [...c.attributes])c.removeAttribute(a.name);
  for(const k in keep)c.setAttribute(k,keep[k]);
 }
}
function clean(html){const t=document.createElement('template');t.innerHTML=html||'';walk(t.content);return t.innerHTML}
const textOf=html=>{const t=document.createElement('template');t.innerHTML=(html||'').replace(/<(br|\/p|\/div|\/li|\/h[23])>/gi,' $&');return t.content.textContent.replace(/\s+/g,' ').trim()};
function fromBlocks(bs){let h='',list=null;const close=()=>{if(list){h+='</ul>';list=null}};
 for(const b of bs||[]){const x=esc(b.x).replace(/\n/g,'<br>');
  if(b.t==='ul'||b.t==='todo'){const k=b.t==='todo'?'check':'';if(list!==k){close();h+=k?'<ul class="check">':'<ul>';list=k}h+=`<li${b.c?' data-done':''}>${x||'<br>'}</li>`;continue}
  close();h+=b.t==='h1'?`<h2>${x}</h2>`:b.t==='h2'?`<h3>${x}</h3>`:`<p>${x||'<br>'}</p>`}
 close();return h}
const pageHtml=p=>p.html!=null?p.html:fromBlocks(p.blocks);

/* ================= Speicher: lokal zuerst, dann Supabase ================= */
const spOf=id=>S.spc.m&&S.spc.m.id===id?'m':S.spc.s&&S.spc.s.id===id?'s':null;
const isOffline=e=>!navigator.onLine||(e&&/fetch|network|load failed/i.test(e.message||''));
function cacheRaw(sp){ls('nz:raw:'+sp,S.raw[sp])}
function queue(id,op,sp,page){S.pending[id]={op,sp,page:page?clone(page):null,t:Date.now()};ls('nz:pending',S.pending)}
async function decodeAll(sp){
 const out={},key=S.keys[sp];let bad=false;
 for(const [id,r] of Object.entries(S.raw[sp])){
  const d=r.data||{};
  if(d.enc){if(!key){bad=true;continue}try{out[id]=await decObj(key,d.enc)}catch(e){bad=true}}
  else out[id]=d;
 }
 for(const [id,j] of Object.entries(S.pending)){if(j.sp!==sp){if(j.op==='put')delete out[id];continue}if(j.op==='put')out[id]=j.page;else delete out[id]}
 S.locked[sp]=bad||(encOn(sp)&&!key);
 S.pages[sp]=out;onData(sp);
}
function setLocal(sp,id,page){
 for(const o of ['m','s'])if(o!==sp&&S.pages[o][id]){const x={...S.pages[o]};delete x[id];S.pages[o]=x}
 S.pages[sp]={...S.pages[sp],[id]:page};
}
async function put(sp,id,data){setLocal(sp,id,data);queue(id,'put',sp,data);await flush()}
async function del(sp,id){const o={...S.pages[sp]};delete o[id];S.pages[sp]=o;queue(id,'del',sp);onData(sp);await flush()}
async function ensureShared(){
 if(S.spc.s)return S.spc.s;
 const {data,error}=await S.sb.from('spaces').insert({name:'Geteilt',kind:'shared'}).select().single();if(error)throw error;
 S.spc.s=data;ls('nz:spc',S.spc);await loadMembers();return data;
}
async function flush(){
 if(S.flushing){S.flushAgain=true;return}
 if(!S.sb||!S.uid||!S.spc.m||!navigator.onLine){syncState();return}
 S.flushing=true;
 try{
  for(const [id,j] of Object.entries(S.pending)){
   const sp=j.sp;
   if(j.op==='put'){
    const space=sp==='s'?await ensureShared():S.spc.m;
    const data=await seal(sp,j.page);
    const {error}=await S.sb.from('pages').upsert({id,space_id:space.id,data});if(error)throw error;
    for(const o of ['m','s'])if(S.raw[o][id]&&o!==sp){const x={...S.raw[o]};delete x[id];S.raw[o]=x;cacheRaw(o)}
    S.raw[sp]={...S.raw[sp],[id]:{id,space_id:space.id,data}};cacheRaw(sp);
   }else{
    const {error}=await S.sb.from('pages').delete().eq('id',id);if(error)throw error;
    if(S.raw[sp][id]){const x={...S.raw[sp]};delete x[id];S.raw[sp]=x;cacheRaw(sp)}
   }
   if(S.pending[id]===j){delete S.pending[id];ls('nz:pending',S.pending)}
  }
  S.err=null;
 }catch(e){S.err=e}
 S.flushing=false;
 if(S.flushAgain){S.flushAgain=false;return flush()}
 syncState();
}
function syncState(){
 const n=Object.keys(S.pending).length,e=S.err;
 if(!n&&!e){status('Gespeichert & synchronisiert');return}
 if(e&&e.code==='locked'){status('Gesperrt – Passwort eingeben','var(--amber)');return}
 if(!navigator.onLine||isOffline(e)){status(`Offline – ${n} Änderung${n===1?'':'en'} warten`,'var(--amber)');return}
 if(e){status('Nicht gespeichert: '+(e.message||'Fehler'),'var(--red)');return}
 status('Speichert…','var(--amber)');
}
function status(t,c){const el=$('#st');el.textContent=t;el.style.setProperty('--sc',c||'var(--green)');const b=$('#st2');b.style.setProperty('--sc',c||'var(--green)');b.title=t;b.setAttribute('aria-label','Status: '+t)}

/* ---------- Server laden ---------- */
async function loadMembers(){
 if(!S.spc.s){S.members=[];S.invites=[];return}
 const {data}=await S.sb.from('members').select('space_id,user_id,email').eq('space_id',S.spc.s.id);S.members=data||[];
 if(S.spc.s.owner===S.uid){const r=await S.sb.from('invites').select('email,created_at').eq('space_id',S.spc.s.id);S.invites=r.data||[]}else S.invites=[];
 ls('nz:members',S.members);
}
async function loadRemote(){
 if(!navigator.onLine||!S.sb||S.loading)return;S.loading=true;S.lastLoad=Date.now();
 try{
  await S.sb.rpc('accept_invites');
  const {data:spaces,error}=await S.sb.from('spaces').select('id,name,kind,owner,crypto,created_at').order('created_at');if(error)throw error;
  let m=spaces.find(x=>x.kind==='private'&&x.owner===S.uid);
  if(!m){const r=await S.sb.from('spaces').insert({name:'Privat',kind:'private'}).select().single();if(r.error)throw r.error;m=r.data}
  const sh=spaces.filter(x=>x.kind==='shared').sort((a,b)=>(a.owner===S.uid)-(b.owner===S.uid)||a.created_at.localeCompare(b.created_at))[0]||null;
  S.spc={m,s:sh};ls('nz:spc',S.spc);await loadKey('m');await loadKey('s');
  const ids=[m.id,sh&&sh.id].filter(Boolean);
  const {data:rows,error:e2}=await S.sb.from('pages').select('id,space_id,data').in('space_id',ids);if(e2)throw e2;
  const by={m:{},s:{}};for(const r of rows){const k=spOf(r.space_id);if(k)by[k][r.id]=r}
  S.raw=by;cacheRaw('m');cacheRaw('s');
  await loadMembers();
  await decodeAll('m');await decodeAll('s');
  subscribe();await flush();handleShare();
 }catch(e){S.err=e;syncState()}
 S.loading=false;
}
function subscribe(){
 if(S.chan)return;
 S.chan=S.sb.channel('pages-live').on('postgres_changes',{event:'*',schema:'public',table:'pages'},async p=>{
  if(p.eventType==='DELETE'){const id=p.old&&p.old.id;for(const sp of ['m','s'])if(S.raw[sp][id]){const x={...S.raw[sp]};delete x[id];S.raw[sp]=x;cacheRaw(sp);await decodeAll(sp)}return}
  const r=p.new;if(!r)return;const sp=spOf(r.space_id);
  for(const o of ['m','s'])if(o!==sp&&S.raw[o][r.id]){const x={...S.raw[o]};delete x[r.id];S.raw[o]=x;cacheRaw(o);await decodeAll(o)}
  if(sp){S.raw[sp]={...S.raw[sp],[r.id]:{id:r.id,space_id:r.space_id,data:r.data}};cacheRaw(sp);await decodeAll(sp)}
 }).subscribe();
}

/* ---------- Rückgängig / Wiederholen ---------- */
const H={st:[],i:-1,t:0,quiet:false};
function snap(){const ed=$('#ed'),t=$('h1.title');return ed?{h:ed.innerHTML,t:t?t.textContent:'',o:caretOff(ed)}:null}
function histReset(){H.st=[];H.i=-1;clearTimeout(H.t);const s=snap();if(s){H.st.push(s);H.i=0}histBtns()}
function histRecord(){clearTimeout(H.t);const s=snap();if(!s)return;const c=H.st[H.i];if(c&&c.h===s.h&&c.t===s.t){c.o=s.o;return}H.st=H.st.slice(0,H.i+1);H.st.push(s);if(H.st.length>200)H.st.shift();H.i=H.st.length-1;histBtns()}
function histLater(){if(H.quiet)return;clearTimeout(H.t);H.t=setTimeout(histRecord,450);histBtns(true)}
function histBtns(pending){const tb=$('.tb');if(!tb)return;const u=tb.querySelector('[data-c="undo"]'),r=tb.querySelector('[data-c="redo"]');if(u)u.disabled=!(H.i>0||pending);if(r)r.disabled=pending||H.i>=H.st.length-1}
function histGo(d){
 if(H.t){clearTimeout(H.t);H.t=0;histRecord()}
 const j=H.i+d;if(j<0||j>=H.st.length)return;H.i=j;const s=H.st[j],ed=$('#ed'),t=$('h1.title');if(!ed)return;
 H.quiet=true;closeMenu();clearFind();ed.innerHTML=s.h;if(t)t.textContent=s.t;S.edit.title=s.t;
 const l=document.querySelector(`.row[data-k="${S.cur.sp}:${S.cur.id}"] span:last-child`);if(l)l.textContent=s.t||'Ohne Titel';
 blankCheck();setCaret(ed,s.o);touch();H.quiet=false;histBtns();
}

/* ---------- Speichern der offenen Seite ---------- */
function touch(){histLater();S.dirty=true;S.lastEdit=Date.now();status('Ungespeichert…','var(--amber)');clearTimeout(S.t);S.t=setTimeout(save,700)}
async function save(){
 if(!S.cur||!S.dirty)return;
 if(S.saving){S.again=true;return}
 const ed=$('#ed');if(ed)S.edit.html=clean(ed.innerHTML);
 S.saving=true;S.dirty=false;clearTimeout(S.t);
 const {sp,id}=S.cur,data=clone(S.edit);delete data.blocks;data.upd=Date.now();data.by=S.uid;S.edit.upd=data.upd;
 await put(sp,id,data);
 S.saving=false;
 if(S.again){S.again=false;if(S.dirty)save()}
}

/* ---------- Daten kommen an ---------- */
function onData(sp){
 S.ready[sp]=true;purgeOld(sp);renderTree();
 if(location.hash==='#einstellungen'&&!S.cur){if(!document.activeElement||!document.activeElement.closest||!document.activeElement.closest('.set'))renderSettings();return}
 if(S.cur&&S.cur.sp===sp){
  const d=S.pages[sp][S.cur.id];
  if(!d||d.trash){if(!S.dirty&&!S.saving)route();return}
  const idle=!S.dirty&&!S.saving&&Date.now()-S.lastEdit>4000;
  if(idle&&d.upd!==S.edit.upd)applyRemote(d);
 }else if(!S.cur)route();
}
function applyRemote(d){
 S.edit=clone(d);const ed=$('#ed'),t=$('h1.title');if(!ed){renderPage();return}
 const focused=ed.contains(document.activeElement),off=focused?caretOff(ed):0;
 clearFind();ed.innerHTML=clean(pageHtml(d))||'<div><br></div>';blankCheck();
 if(t!==document.activeElement)t.textContent=d.title||'';
 showBy();if(focused)setCaret(ed,off);histReset();
}

/* ================= Seitenleiste ================= */
const list=sp=>{const P=S.pages[sp];return Object.keys(P).filter(k=>!P[k].trash).sort((a,b)=>(P[a].order||0)-(P[b].order||0))};
const lockIco='<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><rect x="4" y="10" width="16" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>';
function renderTree(){
 const sec=sp=>{
  const ids=list(sp),lk=S.locked[sp];
  const hint=lk?'':sp==='s'?(ids.length?'':(S.spc.s?'Noch keine geteilten Seiten.':'Lade jemanden in den Einstellungen ein.')):(ids.length||!S.ready.m?'':'Noch keine Seiten.');
  return `<div class="sec" style="--c:${SP[sp].c}"><b></b>${SP[sp].name}${encOn(sp)&&!lk?' <span class="lk" title="Verschlüsselt">🔒</span>':''}${lk?'':`<button data-new="${sp}" title="Neue Seite" aria-label="Neue Seite in ${SP[sp].name}">+</button>`}</div>`+
   (lk?`<button class="unl" data-unlock="${sp}">${lockIco}Entsperren</button>`:'')+
   ids.map(id=>{const p=S.pages[sp][id],on=S.cur&&S.cur.sp===sp&&S.cur.id===id;return `<a class="row${on?' on':''}${p.title?'':' empty'}" data-k="${sp}:${id}" href="#p-${sp}-${id}"><span>${esc(p.title||'Ohne Titel')}</span></a>`}).join('')+
   (hint?`<div class="hint">${hint}</div>`:'');
 };
 $('#tree').innerHTML=sec('m')+sec('s');
 const h=location.hash,tn=trashed().length;
 $('#homeLink').classList.toggle('on',!S.cur&&h!=='#papierkorb'&&h!=='#einstellungen');$('#trashLink').classList.toggle('on',h==='#papierkorb');$('#setLink').classList.toggle('on',h==='#einstellungen');$('#trashN').textContent=tn?String(tn):'';
}
document.addEventListener('click',e=>{
 const n=e.target.closest('[data-new]');if(n){newPage(n.dataset.new);return}
 const u=e.target.closest('[data-unlock]');if(u){closeDrawer();unlockDialog(u.dataset.unlock);return}
 if(e.target.closest('.row,#homeLink,#trashLink,#setLink'))closeDrawer();
});

/* ================= Navigation ================= */
function go(sp,id){const h='#p-'+sp+'-'+id;if(location.hash!==h)location.hash=h;else route()}
function dropBlank(){
 const n=S.fresh;if(!n||location.hash==='#p-'+n.sp+'-'+n.id)return;S.fresh=null;
 const p=S.cur&&S.cur.id===n.id?S.edit:S.pages[n.sp][n.id];if(!p||p.title||textOf(pageHtml(p)))return;
 const ed=S.cur&&S.cur.id===n.id&&$('#ed');if(ed&&ed.textContent.trim())return;
 S.dirty=false;clearTimeout(S.t);del(n.sp,n.id);
}
function route(){
 const h=location.hash,m=h.match(/^#p-([ms])-([a-z0-9]+)$/);
 if(m&&S.cur&&S.cur.sp===m[1]&&S.cur.id===m[2]&&$('#ed')&&S.pages[m[1]][m[2]]&&!S.pages[m[1]][m[2]].trash)return;
 dropBlank();closeMenu();clearFind();
 if(S.dirty)save();
 if(h==='#papierkorb'){renderTrash();return}
 if(h==='#einstellungen'){renderSettings();return}
 if(m&&S.pages[m[1]][m[2]]&&!S.pages[m[1]][m[2]].trash){open(m[1],m[2]);return}
 if(m&&!S.ready[m[1]])return;
 renderHome();
}
addEventListener('hashchange',route);
function open(sp,id){
 S.cur={sp,id};S.edit=clone(S.pages[sp][id]);S.lastEdit=0;
 renderTree();renderPage();$('#main').scrollTop=0;
 if(S.fresh&&S.fresh.id===id&&!S.edit.title){const t=$('h1.title');t&&t.focus()}
 if(S.pendingFind){const q=S.pendingFind;S.pendingFind='';setTimeout(()=>findInEd(q),40)}
}
async function newPage(sp){
 if(S.locked[sp]){unlockDialog(sp);return}
 if(S.dirty)await save();
 const id=gid(),data={title:'',html:'<div><br></div>',order:Date.now(),upd:Date.now(),by:S.uid};
 closeDrawer();setLocal(sp,id,data);S.fresh={sp,id};
 go(sp,id);route();
 queue(id,'put',sp,data);flush();
}

/* ================= Übersicht ================= */
function preview(html){
 const t=document.createElement('template');t.innerHTML=html||'';
 const c=[...t.content.querySelectorAll('ul.check>li')],n=c.filter(l=>l.textContent.trim()).length,d=c.filter(l=>l.textContent.trim()&&l.hasAttribute('data-done')).length;
 c.filter(l=>l.hasAttribute('data-done')).forEach(l=>l.remove());
 t.content.querySelectorAll('li').forEach(l=>{if(l.nextElementSibling)l.append(', ')});
 return{tx:textOf(t.innerHTML).replace(/ ,/g,','),n,d};
}
const ago=t=>{if(!t)return'';const s=(t-Date.now())/1000,rt=new Intl.RelativeTimeFormat('de',{numeric:'auto'}),a=Math.abs(s);return a<60?'gerade eben':a<3600?rt.format(Math.round(s/60),'minute'):a<86400?rt.format(Math.round(s/3600),'hour'):rt.format(Math.round(s/86400),'day')};
const setTop=(t,c,sub)=>{const e=$('#topTitle');e.textContent=t;e.style.setProperty('--c',c||'transparent');e.classList.toggle('dot',!!c);$('#app').classList.toggle('sub-view',!!sub)};
function renderHome(){
 S.cur=null;S.edit=null;$('#tbar').innerHTML='';renderTree();setTop('Übersicht');
 if(!S.ready.m&&!S.ready.s){$('#view').innerHTML='<div class="ovw"><p class="sub">Lade Notizen…</p></div>';return}
 const tiles=sp=>{
  if(S.locked[sp])return `<button class="btn ghost" data-unlock="${sp}">${lockIco} ${SP[sp].name} entsperren</button>`;
  const P=S.pages[sp],ids=list(sp).sort((a,b)=>(P[b].upd||0)-(P[a].upd||0));
  if(!ids.length)return '<p class="none">'+(sp==='m'?'Noch keine Seiten.':S.spc.s?'Noch keine geteilten Seiten. Was du hier anlegst, sehen alle Mitglieder.':'Noch niemand eingeladen. Das geht unter Einstellungen & Teilen.')+'</p>';
  return `<div class="grid">${ids.map(id=>{const p=P[id],{tx,n,d}=preview(pageHtml(p));return `<a class="tile" style="--c:${SP[sp].c}" href="#p-${sp}-${id}"><b>${esc(p.title||'Ohne Titel')}</b><p>${esc(tx.slice(0,180))||(n?'Alles erledigt':'Leer')}</p>${n?`<div class="ck" style="--p:${Math.round(d/n*100)}%"><i></i>${d} von ${n}</div>`:''}<small>${ago(p.upd)}</small></a>`}).join('')}</div>`;
 };
 const n=list('m').length+list('s').length,add=sp=>S.locked[sp]?'':`<button class="add" data-new="${sp}" aria-label="Neue Seite in ${SP[sp].name}"><span>+</span>Neue Seite</button>`;
 $('#view').innerHTML=`<div class="ovw"><h1>Übersicht</h1><p class="sub${n?' count':''}">${n?`${n} Seite${n===1?'':'n'}`:'Leg deine erste Seite an. Privat siehst nur du, Geteilt auch die Personen, die du einlädst.'}</p>
 <h2 style="--c:${SP.m.c}"><b></b>Privat <small>nur für dich</small>${add('m')}</h2>${tiles('m')}
 <h2 style="--c:${SP.s.c}"><b></b>Geteilt <small>${S.members.length>1?'mit '+esc(S.members.filter(x=>x.user_id!==S.uid).map(x=>(x.email||'').split('@')[0]).join(', ')):'für eingeladene Personen'}</small>${add('s')}</h2>${tiles('s')}</div>`;
}

/* ================= Seite ================= */
const editable=()=>S.cur&&!S.locked[S.cur.sp];
const TB=`<div class="tb" role="toolbar" aria-label="Formatierung">
<button data-c="undo" title="Rückgängig (⌘Z)" aria-label="Rückgängig" disabled><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/></svg></button><button data-c="redo" title="Wiederholen (⌘⇧Z)" aria-label="Wiederholen" disabled><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 14 5-5-5-5"/><path d="M20 9H9.5a5.5 5.5 0 0 0 0 11H13"/></svg></button><span class="sep"></span>
<button data-c="h2" class="h" title="Überschrift">H1</button><button data-c="h3" class="h" title="Zwischentitel">H2</button><span class="sep"></span>
<button data-c="bold" title="Fett (⌘B)"><b>B</b></button><button data-c="underline" title="Unterstreichen (⌘U)"><u>U</u></button><button data-c="strikeThrough" title="Durchstreichen"><s>S</s></button><span class="sep"></span>
<button data-c="color" title="Farbe"><span class="colA">A<i></i></span></button>
<button data-c="link" class="lk" title="Link (⌘K)"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><path d="M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 0 0-6.4-6.4l-1 1"/><path d="M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 0 0 6.4 6.4l1-1"/></svg></button><span class="sep"></span>
<button data-c="ul" title="Aufzählung"><svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="7" r="1.7"/><circle cx="5" cy="12" r="1.7"/><circle cx="5" cy="17" r="1.7"/><rect x="9" y="6" width="11" height="2" rx="1"/><rect x="9" y="11" width="11" height="2" rx="1"/><rect x="9" y="16" width="11" height="2" rx="1"/></svg></button>
<button data-c="check" title="Checkliste"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3.5" y="3.5" width="17" height="17" rx="4"/><path d="m8 12 3 3 5-6"/></svg></button></div>`;
function renderPage(){
 const {sp}=S.cur,pg=S.edit,can=editable();
 setTop(SP[sp].name,SP[sp].c,true);
 $('#tbar').innerHTML=can?TB:'';
 const ce=can?' contenteditable="true"':'';
 $('#view').innerHTML=`<div class="page${can?'':' ro'}">
 <div class="crumbs"><a href="#start">Übersicht</a> / <span style="color:${SP[sp].c}">●</span> ${SP[sp].name}</div>
 <div class="head"><h1 class="title"${ce} spellcheck="true"></h1><button class="more" id="more" aria-label="Seitenoptionen"><svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="19" cy="12" r="2"/></svg></button></div>
 <div id="ed"${ce} spellcheck="true"></div></div>`;
 $('h1.title').textContent=pg.title||'';
 $('#ed').innerHTML=clean(pageHtml(pg))||(can?'<div><br></div>':'');
 blankCheck();showBy();histReset();
}
function blankCheck(){const ed=$('#ed');if(ed)ed.classList.toggle('blank',!ed.textContent.trim()&&!ed.querySelector('li'))}
function showBy(){
 const el=$('#by'),pg=S.edit;if(!el||!pg)return;let who='';
 if(S.cur.sp==='s'&&pg.by){if(pg.by===S.uid)who='dir';else{const m=S.members.find(x=>x.user_id===pg.by);who=m&&m.email?m.email.split('@')[0]:'jemand anderem'}}
 el.textContent=pg.upd?('Bearbeitet '+ago(pg.upd)+(who?' von '+who:'')):'';
}

/* ---------- Cursor & Auswahl ---------- */
function caretOff(el){const s=getSelection();if(!s.rangeCount||!el.contains(s.anchorNode))return 0;const r=s.getRangeAt(0),pre=r.cloneRange();pre.selectNodeContents(el);pre.setEnd(r.startContainer,r.startOffset);return pre.toString().length}
function setCaret(el,pos){
 el.focus();const r=document.createRange(),w=document.createTreeWalker(el,NodeFilter.SHOW_TEXT);let n=0,t,ok=false;
 while(t=w.nextNode()){if(n+t.length>=pos){r.setStart(t,pos-n);ok=true;break}n+=t.length}
 if(!ok){r.selectNodeContents(el);r.collapse(false)}else r.collapse(true);
 const s=getSelection();s.removeAllRanges();s.addRange(r);
}
const inEd=n=>{const ed=$('#ed');return ed&&n&&ed.contains(n)};
const up=(n,sel)=>{while(n&&n.id!=='ed'){if(n.nodeType===1&&n.matches(sel))return n;n=n.parentNode}return null};
function restore(){const ed=$('#ed');if(!ed)return;const cs=getSelection();if(document.activeElement===ed&&cs.rangeCount&&inEd(cs.anchorNode))return;ed.focus();if(S.range&&inEd(S.range.startContainer)){const s=getSelection();s.removeAllRanges();s.addRange(S.range)}}
document.addEventListener('selectionchange',()=>{
 const s=getSelection();if(!s.rangeCount||!inEd(s.anchorNode))return;
 S.range=s.getRangeAt(0).cloneRange();
 const tb=$('.tb');if(tb){
  for(const c of ['bold','underline','strikeThrough']){let v=false;try{v=document.queryCommandState(c)}catch(e){}tb.querySelector(`[data-c="${c}"]`).classList.toggle('on',v)}
  const n=s.anchorNode;
  tb.querySelector('[data-c="h2"]').classList.toggle('on',!!up(n,'h2'));
  tb.querySelector('[data-c="h3"]').classList.toggle('on',!!up(n,'h3'));
  const ul=up(n,'ul');
  tb.querySelector('[data-c="ul"]').classList.toggle('on',!!ul&&!ul.classList.contains('check'));
  tb.querySelector('[data-c="check"]').classList.toggle('on',!!ul&&ul.classList.contains('check'));
 }
 const a=s.isCollapsed?up(s.anchorNode,'a'):null;
 if(a&&!(S.menu&&S.menu.kind==='link'))linkBubble(a);
 else if(!a&&S.menu&&S.menu.kind==='bubble')closeMenu();
});

/* ---------- Formatieren ---------- */
const cmd=(c,v=null)=>{try{document.execCommand('styleWithCSS',false,c==='foreColor'||c==='hiliteColor')}catch(e){}document.execCommand(c,false,v)};
function doCmd(c,btn){
 if(c==='undo'||c==='redo'){histGo(c==='undo'?-1:1);return}
 if(c==='color'){colorMenu(btn);return}
 if(c==='link'){linkForm();return}
 restore();const s=getSelection(),n=s.anchorNode;
 if(c==='h2'||c==='h3')cmd('formatBlock',up(n,c)?'<div>':'<'+c+'>');
 else if(c==='ul'||c==='check'){
  const ul=up(n,'ul');
  if(ul){const isC=ul.classList.contains('check');if((c==='check')===isC)cmd('insertUnorderedList');else ul.classList.toggle('check',c==='check')}
  else{if(up(n,'ol'))cmd('insertOrderedList');cmd('insertUnorderedList');const nu=up(getSelection().anchorNode,'ul');if(nu&&c==='check')nu.classList.add('check')}
 }else cmd(c);
 touch();document.dispatchEvent(new Event('selectionchange'));
}
$('#tbar').addEventListener('mousedown',e=>{if(e.target.closest('button'))e.preventDefault()});
$('#tbar').addEventListener('click',e=>{const b=e.target.closest('button[data-c]');if(b)doCmd(b.dataset.c,b)});

/* ---------- Links ---------- */
function norm(u){u=(u||'').trim();if(!u)return'';if(/^[\w.+-]+@[\w-]+\.[\w.-]+$/.test(u))return'mailto:'+u;if(!/^(https?:|mailto:)/i.test(u))u='https://'+u;try{const x=new URL(u);return /^(https?:|mailto:)$/.test(x.protocol)?x.href:''}catch(e){return''}}
const URLRE=/(https?:\/\/[^\s<]+|www\.[^\s<]+\.[^\s<]+)/g;
const isUrl=t=>/^(https?:\/\/|www\.)\S+$/i.test(t.trim())||/^[\w-]+(\.[\w-]+)+(\/\S*)?$/.test(t.trim())&&/\.[a-z]{2,}(\/|$)/i.test(t.trim());
const fixLinks=()=>{const ed=$('#ed');ed&&ed.querySelectorAll('a').forEach(a=>{a.target='_blank';a.rel='noopener noreferrer'})};
function linkForm(){
 restore();const s=getSelection(),a=up(s.anchorNode,'a'),txt=a?a.textContent:s.toString();
 closeMenu();const m=document.createElement('div');m.className='menu';
 const needText=!a&&s.isCollapsed;
 m.innerHTML=`<form class="lkf">${needText?'<label>Text<input name="t" placeholder="z. B. Speisekarte"></label>':''}<label>Link<input name="u" inputmode="url" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="z. B. wien.gv.at"></label><div>${a?'<button type="button" class="btn ghost" data-x>Entfernen</button>':''}<button class="btn">${a?'Speichern':'Verlinken'}</button></div></form>`;
 const f=m.querySelector('form');f.u.value=a?a.getAttribute('href'):(isUrl(txt)?txt.trim():'');
 const range=s.rangeCount&&inEd(s.anchorNode)?s.getRangeAt(0).cloneRange():S.range&&S.range.cloneRange();
 f.onsubmit=ev=>{ev.preventDefault();const url=norm(f.u.value);if(!url){f.u.focus();return}
  closeMenu();S.range=range;restore();
  if(a)a.href=url;
  else if(needText){const t=(f.t&&f.t.value.trim())||f.u.value.trim();cmd('insertHTML',`<a href="${esc(url)}">${esc(t)}</a>&nbsp;`)}
  else{cmd('createLink',url);try{getSelection().collapseToEnd()}catch(e){}}
  fixLinks();touch();
 };
 const x=m.querySelector('[data-x]');if(x)x.onclick=()=>{closeMenu();unlink(a)};
 S.menu={el:m,kind:'link'};place(m,a||selRect());(needText?f.t:f.u).focus();
}
function unlink(a){a.replaceWith(...a.childNodes);touch()}
function linkBubble(a){
 closeMenu();const m=document.createElement('div');m.className='menu bub';
 const h=a.getAttribute('href')||'';let label=h;try{const u=new URL(h);label=u.protocol==='mailto:'?h.slice(7):u.host+(u.pathname.length>1?u.pathname:'')}catch(e){}
 m.innerHTML=`<a href="${esc(h)}" target="_blank" rel="noopener noreferrer">↗ ${esc(label)}</a>${editable()?'<button data-e>Bearbeiten</button><button data-r>Entfernen</button>':''}`;
 m.onmousedown=ev=>{if(ev.target.closest('button'))ev.preventDefault()};
 m.onclick=ev=>{if(ev.target.closest('[data-e]'))linkForm();if(ev.target.closest('[data-r]')){closeMenu();unlink(a)}};
 S.menu={el:m,kind:'bubble'};place(m,a);
}
function selRect(){const s=getSelection();if(s.rangeCount){const r=s.getRangeAt(0).getBoundingClientRect();if(r.width||r.height)return{getBoundingClientRect:()=>r}}return $('.tb [data-c="link"]')||$('#ed')}
function autolink(){
 const s=getSelection();if(!s.isCollapsed)return false;const n=s.anchorNode;
 if(!n||n.nodeType!==3||up(n,'a'))return false;
 const t=n.data.slice(0,s.anchorOffset),m=t.match(/(https?:\/\/\S+|www\.\S+\.\S+)$/);if(!m)return false;
 const raw=m[1].replace(/[.,;:!?)]+$/,'');if(!raw)return false;
 const st=t.length-m[1].length,r=document.createRange();r.setStart(n,st);r.setEnd(n,st+raw.length);
 const a=document.createElement('a');a.href=norm(raw);a.target='_blank';a.rel='noopener noreferrer';r.surroundContents(a);
 const r2=document.createRange();r2.setStartAfter(a);r2.collapse(true);s.removeAllRanges();s.addRange(r2);return true;
}
function autolinkTyped(){
 const s=getSelection();if(!s.isCollapsed)return;const n=s.anchorNode;
 if(!n||n.nodeType!==3||up(n,'a'))return;
 const t=n.data.slice(0,s.anchorOffset),m=t.match(/(https?:\/\/\S+|www\.\S+\.\S+)[ \u00a0]$/);if(!m)return;
 const raw=m[1].replace(/[.,;:!?)]+$/,'');if(!raw)return;
 const st=t.length-m[0].length,r=document.createRange();r.setStart(n,st);r.setEnd(n,st+raw.length);
 const a=document.createElement('a');a.href=norm(raw);a.target='_blank';a.rel='noopener noreferrer';r.surroundContents(a);
 const after=a.nextSibling;if(after&&after.nodeType===3){const r2=document.createRange();r2.setStart(after,Math.min(m[1].length-raw.length+1,after.length));r2.collapse(true);s.removeAllRanges();s.addRange(r2)}
}
function mdList(){
 const s=getSelection();if(!s.isCollapsed||!s.rangeCount)return false;const n=s.anchorNode;
 if(!inEd(n)||up(n,'li'))return false;
 const blk=up(n.nodeType===3?n.parentNode:n,'div,p,h2,h3')||$('#ed'),r=document.createRange();
 r.setStart(blk,0);r.setEnd(n,s.anchorOffset);
 if(!/^[-*•][ \u00a0]$/.test(r.toString()))return false;
 s.removeAllRanges();s.addRange(r);cmd('delete');cmd('insertUnorderedList');return true;
}
const linkify=txt=>txt.split(URLRE).map((p,i)=>i%2?`<a href="${esc(norm(p))}" target="_blank" rel="noopener noreferrer">${esc(p)}</a>`:esc(p).replace(/\n/g,'<br>')).join('');

/* ---------- Editor-Ereignisse ---------- */
$('#view').addEventListener('input',e=>{
 const t=e.target;
 if(t.matches&&t.matches('h1.title')){
  S.edit.title=t.textContent.replace(/\n/g,' ');
  const l=document.querySelector(`.row[data-k="${S.cur.sp}:${S.cur.id}"] span:last-child`);if(l)l.textContent=S.edit.title||'Ohne Titel';
  touch();return;
 }
 if(t.id==='ed'){clearFind();if(!t.innerHTML||t.innerHTML==='<br>'){t.innerHTML='<div><br></div>';setCaret(t,0)}else if(!e.isComposing){if(!mdList())autolinkTyped()}blankCheck();touch();requestAnimationFrame(keepCaret)}
});
$('#view').addEventListener('keydown',e=>{
 const t=e.target;
 if(t.matches&&t.matches('h1.title')){if(e.key==='Enter'){e.preventDefault();setCaret($('#ed'),0)}else if((e.metaKey||e.ctrlKey)&&(e.key.toLowerCase()==='z'||e.key.toLowerCase()==='y')){e.preventDefault();histGo(e.key.toLowerCase()==='y'||e.shiftKey?1:-1)}return}
 if(t.id!=='ed'||e.isComposing)return;
 const mod=e.metaKey||e.ctrlKey;
 if(mod&&(e.key.toLowerCase()==='z'||e.key.toLowerCase()==='y')){e.preventDefault();histGo(e.key.toLowerCase()==='y'||e.shiftKey?1:-1);return}
 if(mod&&e.key.toLowerCase()==='k'){e.preventDefault();e.stopPropagation();linkForm();return}
 if(mod&&e.shiftKey&&e.key.toLowerCase()==='s'){e.preventDefault();doCmd('strikeThrough');return}
 if(mod&&e.key.toLowerCase()==='i'){e.preventDefault();return}
 if(e.key==='Enter'){if(autolink())touch();
  setTimeout(()=>{const li=up(getSelection().anchorNode,'li');if(li&&li.hasAttribute('data-done')&&!li.textContent.trim())li.removeAttribute('data-done')},0)}
});
$('#view').addEventListener('beforeinput',e=>{if(e.inputType==='historyUndo'||e.inputType==='historyRedo'){if(e.target.id==='ed'||(e.target.matches&&e.target.matches('h1.title'))){e.preventDefault();histGo(e.inputType==='historyUndo'?-1:1)}}});
$('#view').addEventListener('paste',e=>{
 const t=e.target.closest&&(e.target.closest('#ed')||e.target.closest('h1.title'));if(!t)return;
 e.preventDefault();const txt=(e.clipboardData.getData('text/plain')||'').replace(/\r/g,'');if(!txt)return;
 if(t.matches('h1.title')){cmd('insertText',txt.replace(/\n/g,' '));return}
 const s=getSelection();
 if(!s.isCollapsed&&isUrl(txt)){const url=norm(txt);if(url){cmd('createLink',url);try{s.collapseToEnd()}catch(e){}fixLinks();touch();return}}
 cmd('insertHTML',linkify(txt));fixLinks();touch();
});
$('#view').addEventListener('click',e=>{
 if(e.target.closest('#more')){pageMenu(e.target.closest('#more'));return}
 const li=e.target.closest('#ed ul.check>li');
 if(li&&editable()&&e.clientX-li.getBoundingClientRect().left<30){e.preventDefault();li.toggleAttribute('data-done');touch()}
});
/* ---------- Kacheln: lange drücken (Handy) oder Rechtsklick (Computer) ---------- */
$('#view').addEventListener('contextmenu',e=>{const t=e.target.closest('.tile');if(!t)return;e.preventDefault();tileMenu(t)});
$('#view').addEventListener('click',e=>{if(S.noClick&&e.target.closest('.tile')){e.preventDefault();e.stopPropagation()}},true);
function tileMenu(t){
 const mm=(t.getAttribute('href')||'').match(/^#p-([ms])-([a-z0-9]+)$/);if(!mm)return;const sp=mm[1],id=mm[2],p=S.pages[sp][id];if(!p||S.locked[sp])return;
 S.noClick=true;setTimeout(()=>{S.noClick=false},700);try{navigator.vibrate&&navigator.vibrate(12)}catch(e){}
 closeMenu();const other=sp==='m'?'s':'m',items=[['open','Öffnen']];
 if(!S.locked[other]&&(other==='m'||S.spc.s))items.push(['move',sp==='m'?'In „Geteilt“ verschieben':'Nach „Privat“ verschieben']);
 items.push(['del','In den Papierkorb']);
 const m=document.createElement('div');m.className='menu';
 m.innerHTML=`<h4>${esc(p.title||'Ohne Titel')}</h4>`+items.map(i=>`<button data-a="${i[0]}"${i[0]==='del'?' style="color:var(--red)"':''}>${i[1]}</button>`).join('');
 m.onclick=async ev=>{const b=ev.target.closest('button');if(!b)return;const a=b.dataset.a;closeMenu();
  if(a==='open')go(sp,id);
  if(a==='move'&&await ask(`„${p.title||'Ohne Titel'}“ nach ${SP[other].name} verschieben?${other==='s'?' Dann sehen alle Mitglieder diese Seite.':' Dann siehst nur noch du sie.'}`,'Verschieben')){const d=clone(S.pages[sp][id]);d.upd=Date.now();d.by=S.uid;await put(other,id,d);onData(sp);onData(other);toast('Verschoben nach '+SP[other].name)}
  if(a==='del')remove(sp,id);
 };
 S.menu={el:m,kind:'tile'};place(m,t);
}
$('#view').addEventListener('focusin',e=>{if(e.target.id==='ed')setTimeout(keepCaret,350)});
function keepCaret(){
 if(!matchMedia('(max-width:760px)').matches)return;const bar=$('#tbar'),s=getSelection();if(!bar||!bar.firstChild||!s.rangeCount||!inEd(s.anchorNode))return;
 let r=s.getRangeAt(0).getBoundingClientRect();if(!r.height){const el=s.anchorNode.nodeType===1?s.anchorNode:s.anchorNode.parentElement;r=el.getBoundingClientRect()}
 const lim=bar.getBoundingClientRect().top-12;if(r.bottom>lim)$('#main').scrollTop+=r.bottom-lim+12;
}
if(window.visualViewport)visualViewport.addEventListener('resize',()=>setTimeout(keepCaret,60));

/* ================= Popups ================= */
function closeMenu(){if(S.menu){S.menu.el.remove();S.menu=null}}
function place(m,anchor){const r=anchor.getBoundingClientRect();document.body.appendChild(m);const h=m.offsetHeight,w=m.offsetWidth;let top=r.bottom+6;if(top+h>innerHeight-8)top=Math.max(8,r.top-h-6);m.style.top=top+'px';m.style.left=Math.max(8,Math.min(r.left,innerWidth-w-8))+'px'}
function colorMenu(btn){
 closeMenu();const m=document.createElement('div');m.className='menu';
 m.innerHTML=`<h4>Schriftfarbe</h4><div class="sw">${COLORS.map(c=>`<button data-f="${c[0]}" title="${c[1]}" style="color:${c[0]==='inherit'?'var(--ink)':c[0]}">A</button>`).join('')}</div><h4>Markierung</h4><div class="sw">${MARKS.map(c=>`<button data-h="${c[0]}" title="${c[1]}"><span class="hl" style="background:${c[0]}"></span></button>`).join('')}</div>`;
 m.onmousedown=ev=>ev.preventDefault();
 m.onclick=ev=>{const b=ev.target.closest('button');if(!b)return;restore();if(b.dataset.f)cmd('foreColor',b.dataset.f);else cmd('hiliteColor',b.dataset.h);closeMenu();touch()};
 S.menu={el:m,kind:'color'};place(m,btn);
}
function pageMenu(btn){
 closeMenu();const {sp,id}=S.cur,can=editable(),other=sp==='m'?'s':'m';
 const m=document.createElement('div');m.className='menu';const items=[];
 if(can&&!S.locked[other]&&(other==='m'||S.spc.s))items.push(['move',sp==='m'?'In „Geteilt“ verschieben':'Nach „Privat“ verschieben']);
 if(can)items.push(['del','In den Papierkorb']);
 if(!items.length)items.push(['x','Gesperrt']);
 m.innerHTML=items.map(i=>`<button data-a="${i[0]}"${i[0]==='del'?' style="color:var(--red)"':''}>${i[1]}</button>`).join('');
 m.onclick=async ev=>{const a=ev.target.closest('button')?.dataset.a;closeMenu();const name=S.edit.title||'Ohne Titel';
  if(a==='move'&&await ask(`„${name}“ nach ${SP[other].name} verschieben?${other==='s'?' Dann sehen alle Mitglieder diese Seite.':' Dann siehst nur noch du sie.'}`,'Verschieben'))move(sp,id,other);
  if(a==='del')remove(sp,id);
 };
 S.menu={el:m,kind:'page'};place(m,btn);
}
document.addEventListener('mousedown',e=>{if(S.menu&&!S.menu.el.contains(e.target)&&!e.target.closest('#more,#tbar')&&!(S.menu.kind==='bubble'&&inEd(e.target)))closeMenu()});
document.addEventListener('touchstart',e=>{if(S.menu&&!S.menu.el.contains(e.target)&&!e.target.closest('#more,#tbar,#ed'))closeMenu()},{passive:true});
$('#main').addEventListener('scroll',()=>{if(S.menu&&S.menu.kind!=='link')closeMenu()},{passive:true});
async function move(sp,id,to){
 if(S.dirty)await save();
 const d=clone(S.pages[sp][id]);d.upd=Date.now();d.by=S.uid;
 S.cur=null;await put(to,id,d);onData(sp);go(to,id);toast('Verschoben nach '+SP[to].name);
}
async function remove(sp,id){
 if(S.dirty)await save();
 const p=S.pages[sp][id];if(!p)return;
 const d=clone(p);d.trash=Date.now();d.trashBy=S.uid;
 S.cur=null;location.hash='start';
 await put(sp,id,d);toast(`„${p.title||'Ohne Titel'}“ ist im Papierkorb`,'Rückgängig',()=>restorePage(sp,id,true));
}
async function restorePage(sp,id,openIt){
 const p=S.pages[sp][id];if(!p)return;const d=clone(p);delete d.trash;delete d.trashBy;d.upd=Date.now();
 await put(sp,id,d);if(openIt)go(sp,id);else{toast(`„${p.title||'Ohne Titel'}“ wiederhergestellt`);route()}
}
function dialog(html,onReady){return new Promise(res=>{
 const o=document.createElement('div');o.className='ov';o.innerHTML=`<div class="dlg cf" role="dialog" aria-modal="true">${html}</div>`;
 document.body.appendChild(o);const done=v=>{o.remove();res(v)};
 o.addEventListener('click',e=>{if(e.target===o)done(false);const r=e.target.closest('[data-r]');if(r)done(r.dataset.r==='1')});
 o.addEventListener('keydown',e=>{if(e.key==='Escape')done(false)});
 onReady&&onReady(o,done);
})}
function ask(msg,ok,danger){return dialog(`<p>${esc(msg)}</p><div class="row2"><button class="btn ghost" data-r="0">Abbrechen</button><button class="btn${danger?' red':''}" data-r="1">${esc(ok)}</button></div>`,o=>o.querySelector('[data-r="1"]').focus())}
function toast(msg,act,fn){
 const o=$('#toast');if(o)o.remove();clearTimeout(S.tt);
 const t=document.createElement('div');t.className='toast';t.id='toast';t.setAttribute('role','status');
 t.innerHTML='<span></span>'+(act?'<button></button>':'');t.querySelector('span').textContent=msg;
 if(act){const b=t.querySelector('button');b.textContent=act;b.onclick=()=>{t.remove();fn()}}
 document.body.appendChild(t);S.tt=setTimeout(()=>t.remove(),act?8000:3500);
}
$('#st2').onclick=()=>toast($('#st').textContent);

/* ================= Passwort-Dialoge ================= */
function unlockDialog(sp){
 return dialog(`<form class="fm"><p style="margin:0"><b>${SP[sp].name} ist verschlüsselt.</b><br><span style="color:var(--mute)">Gib das Passwort ein. Auf diesem Gerät musst du das nur einmal tun.</span></p><label>Passwort<input class="in" type="password" name="pw" autocomplete="current-password" required></label><p class="err" hidden></p><div class="row2"><button type="button" class="btn ghost" data-r="0">Abbrechen</button><button class="btn" type="submit">Entsperren</button></div></form>`,(o,done)=>{
  const f=o.querySelector('form'),er=o.querySelector('.err');f.pw.focus();
  f.onsubmit=async ev=>{ev.preventDefault();const b=f.querySelector('[type=submit]');b.disabled=true;b.textContent='Prüfe…';
   const ok=await tryPassword(sp,f.pw.value);
   if(ok){done(true);toast(SP[sp].name+' entsperrt');flush()}else{er.hidden=false;er.textContent='Falsches Passwort.';b.disabled=false;b.textContent='Entsperren';f.pw.select()}};
 });
}
function newPwDialog(title,hint){
 return dialog(`<form class="fm"><p style="margin:0"><b>${esc(title)}</b><br><span style="color:var(--mute)">${hint}</span></p><label>Neues Passwort<input class="in" type="password" name="a" autocomplete="new-password" minlength="8" required></label><label>Wiederholen<input class="in" type="password" name="b" autocomplete="new-password" required></label><p class="err" hidden></p><div class="row2"><button type="button" class="btn ghost" data-r="0">Abbrechen</button><button class="btn" type="submit">Weiter</button></div></form>`,(o,done)=>{
  const f=o.querySelector('form'),er=o.querySelector('.err');f.a.focus();
  f.onsubmit=ev=>{ev.preventDefault();if(f.a.value.length<8){er.hidden=false;er.textContent='Mindestens 8 Zeichen.';return}if(f.a.value!==f.b.value){er.hidden=false;er.textContent='Die Passwörter stimmen nicht überein.';return}done(f.a.value)};
 });
}
async function enableCrypto(sp){
 if(!navigator.onLine){toast('Dafür brauchst du Internet');return}
 const pw=await newPwDialog(`${SP[sp].name} verschlüsseln`,'Ohne dieses Passwort kann niemand die Seiten lesen, auch du nicht. Bitte im Passwortmanager speichern.'+(sp==='s'?' Gib es den Mitgliedern persönlich weiter.':''));if(!pw)return;
 status('Verschlüssele…','var(--amber)');
 try{
  if(S.dirty)await save();
  const space=sp==='s'?await ensureShared():S.spc.m;
  const salt=crypto.getRandomValues(new Uint8Array(16)),key=await deriveKey(pw,salt);
  const c={salt:b64(salt),check:await encObj(key,{ok:'notiz'})};
  const {error}=await S.sb.from('spaces').update({crypto:c}).eq('id',space.id);if(error)throw error;
  S.spc[sp]={...space,crypto:c};ls('nz:spc',S.spc);S.keys[sp]=key;await idb.set(space.id,{salt:c.salt,key});
  for(const [id,p] of Object.entries(S.pages[sp]))queue(id,'put',sp,p);
  await flush();toast(SP[sp].name+' ist jetzt verschlüsselt');
 }catch(e){status('Fehler: '+(e.message||e),'var(--red)')}
 renderSettings();renderTree();
}
async function disableCrypto(sp){
 if(!navigator.onLine){toast('Dafür brauchst du Internet');return}
 if(!S.keys[sp]){const ok=await unlockDialog(sp);if(!ok)return}
 if(!await ask(`Verschlüsselung für ${SP[sp].name} ausschalten? Die Seiten werden danach unverschlüsselt bei Supabase gespeichert.`,'Ausschalten',true))return;
 status('Entschlüssele…','var(--amber)');
 try{
  if(S.dirty)await save();
  const space=S.spc[sp];
  const {error}=await S.sb.from('spaces').update({crypto:null}).eq('id',space.id);if(error)throw error;
  S.spc[sp]={...space,crypto:null};ls('nz:spc',S.spc);
  for(const [id,p] of Object.entries(S.pages[sp]))queue(id,'put',sp,p);
  await flush();S.keys[sp]=null;await idb.del(space.id);await decodeAll(sp);
  toast('Verschlüsselung ausgeschaltet');
 }catch(e){status('Fehler: '+(e.message||e),'var(--red)')}
 renderSettings();renderTree();
}

/* ================= Papierkorb ================= */
const KEEP=30*864e5;
function trashed(){const a=[];for(const sp of ['m','s'])for(const [id,p] of Object.entries(S.pages[sp]))if(p.trash)a.push({sp,id,p});return a.sort((x,y)=>y.p.trash-x.p.trash)}
function purgeOld(sp){if(S.purged[sp]||S.locked[sp])return;S.purged[sp]=1;for(const [id,p] of Object.entries(S.pages[sp]))if(p.trash&&Date.now()-p.trash>KEEP)del(sp,id)}
function renderTrash(){
 S.cur=null;S.edit=null;$('#tbar').innerHTML='';renderTree();setTop('Papierkorb','',true);
 const a=trashed();
 $('#view').innerHTML=`<div class="ovw trash"><h1>Papierkorb</h1><p class="sub">Gelöschte Seiten bleiben 30 Tage hier, danach werden sie endgültig entfernt.</p>${a.length?a.map((x,k)=>{const left=Math.max(1,Math.ceil((x.p.trash+KEEP-Date.now())/864e5));return `<div class="titem"><div class="tt"><b>${esc(x.p.title||'Ohne Titel')}</b><small><span class="tag" style="--c:${SP[x.sp].c}">${SP[x.sp].name}</span>gelöscht ${ago(x.p.trash)} · noch ${left} Tag${left===1?'':'e'}</small></div><button class="btn ghost" data-rs="${k}">Wiederherstellen</button><button class="btn ghost" data-pg="${k}" style="color:var(--red)">Endgültig löschen</button></div>`}).join('')+'<p style="margin-top:28px"><button class="btn red" id="emptyTrash">Papierkorb leeren</button></p>':'<p class="sub">Der Papierkorb ist leer.</p>'}</div>`;
 $('#view').querySelector('.trash').onclick=async e=>{
  const r=e.target.closest('[data-rs]'),g=e.target.closest('[data-pg]');
  if(r){const x=a[+r.dataset.rs];restorePage(x.sp,x.id,false);return}
  if(g){const x=a[+g.dataset.pg];if(await ask(`„${x.p.title||'Ohne Titel'}“ endgültig löschen? Das lässt sich nicht rückgängig machen.`,'Endgültig löschen',true)){await del(x.sp,x.id);route()}return}
  if(e.target.closest('#emptyTrash')&&await ask(`${a.length} Seite${a.length===1?'':'n'} endgültig löschen? Das lässt sich nicht rückgängig machen.`,'Alle löschen',true)){for(const x of a)await del(x.sp,x.id);route()}
 };
}

/* ================= Einstellungen & Teilen ================= */
function renderSettings(){
 S.cur=null;S.edit=null;$('#tbar').innerHTML='';renderTree();setTop('Einstellungen','',true);
 const sh=S.spc.s,own=!sh||sh.owner===S.uid,others=S.members.filter(x=>x.user_id!==S.uid),ownerM=sh&&S.members.find(x=>x.user_id===sh.owner);
 const cr=sp=>{const on=encOn(sp),lk=S.locked[sp];
  if(sp==='s'&&sh&&!own)return `<p>${on?'🔒 Verschlüsselt. Das Passwort bekommst du von '+esc((ownerM&&ownerM.email)||'der Besitzerin')+'.':'Nicht verschlüsselt.'}</p>${on&&lk?'<div class="acts"><button class="btn" data-unlock="s">Entsperren</button></div>':''}`;
  return `<p>${on?'🔒 Verschlüsselt. Supabase sieht nur unlesbare Daten.':'Nicht verschlüsselt. Supabase könnte die Seiten technisch lesen.'}</p><div class="acts">${on?(lk?`<button class="btn" data-unlock="${sp}">Entsperren</button>`:`<button class="btn ghost" data-cpw="${sp}">Passwort ändern</button><button class="btn ghost" data-coff="${sp}">Verschlüsselung ausschalten</button>`):`<button class="btn" data-con="${sp}">Verschlüsselung einschalten</button>`}</div>`};
 $('#view').innerHTML=`<div class="ovw set"><h1>Einstellungen</h1><p class="sub">Angemeldet als ${esc(S.email)}</p>
 <div class="box"><h2 style="--c:${SP.s.c}"><b></b>Geteilt</h2>
  ${own?`<p>Lade eine Person mit ihrer E-Mail-Adresse ein. Sie registriert sich mit genau dieser Adresse unter <b>${esc((location.host+location.pathname).replace(/\/$/,'')||'dieser Adresse')}</b> und sieht dann alles unter Geteilt. Deinen privaten Bereich sieht sie nie.</p>
  <form class="inv" id="invF"><input class="in" type="email" name="e" placeholder="name@beispiel.at" autocomplete="off" required><button class="btn">Einladen</button></form>`:`<p>Du bist Mitglied im geteilten Bereich von ${esc((ownerM&&ownerM.email)||'jemandem')}.</p>`}
  <ul class="ppl">${S.members.map(x=>`<li><span>${esc(x.email||'Unbekannt')}${x.user_id===S.uid?' <small>(du)</small>':''}${sh&&x.user_id===sh.owner?' <small>· Besitzer</small>':''}</span>${own&&x.user_id!==S.uid?`<button data-kick="${x.user_id}">Entfernen</button>`:''}</li>`).join('')}${S.invites.map(i=>`<li><span>${esc(i.email)} <small>· eingeladen, noch nicht angemeldet</small></span><button data-uninv="${esc(i.email)}">Zurückziehen</button></li>`).join('')}</ul>
  ${sh&&!own?'<div class="acts"><button class="btn ghost" id="leave" style="color:var(--red)">Geteilten Bereich verlassen</button></div>':''}
  ${others.length||S.invites.length||!own?'':'<p style="font-size:14px">Noch niemand eingeladen.</p>'}
 </div>
 <div class="box"><h2 style="--c:${SP.m.c}"><b></b>Verschlüsselung Privat</h2>${cr('m')}</div>
 <div class="box"><h2 style="--c:${SP.s.c}"><b></b>Verschlüsselung Geteilt</h2>${cr('s')}</div>
 <div class="box"><h2>Daten</h2><p>Das Backup ist eine Datei mit allen Seiten, die du lesen kannst. Sie ist <b>nicht</b> verschlüsselt. Import nimmt auch das Backup aus der alten Claude-Version.</p>
  <div class="acts"><button class="btn ghost" id="exp">Backup herunterladen</button><label class="btn ghost" style="cursor:pointer">Backup importieren<input type="file" id="imp" accept=".json,application/json" hidden></label></div></div>
 <div class="box"><h2>Konto</h2><div class="acts"><button class="btn ghost" id="logout">Abmelden</button></div></div>
 </div>`;
 const v=$('#view');
 const f=v.querySelector('#invF');if(f)f.onsubmit=async e=>{e.preventDefault();const em=f.e.value.trim().toLowerCase();if(!em)return;
  try{const space=await ensureShared();const {error}=await S.sb.from('invites').insert({space_id:space.id,email:em});if(error&&error.code!=='23505')throw error;await loadMembers();toast('Eingeladen: '+em);renderSettings()}catch(err){toast('Einladen fehlgeschlagen: '+(err.message||err))}};
 v.onclick=async e=>{
  const t=e.target.closest('button,[data-unlock]');if(!t)return;
  if(t.dataset.con)enableCrypto(t.dataset.con);
  else if(t.dataset.cpw){if(!S.keys[t.dataset.cpw])return;enableCrypto(t.dataset.cpw)}
  else if(t.dataset.coff)disableCrypto(t.dataset.coff);
  else if(t.dataset.kick){if(await ask('Diese Person aus dem geteilten Bereich entfernen?','Entfernen',true)){await S.sb.from('members').delete().eq('space_id',S.spc.s.id).eq('user_id',t.dataset.kick);await loadMembers();renderSettings()}}
  else if(t.dataset.uninv){await S.sb.from('invites').delete().eq('space_id',S.spc.s.id).eq('email',t.dataset.uninv);await loadMembers();renderSettings()}
  else if(t.id==='leave'){if(await ask('Den geteilten Bereich verlassen? Du siehst die Seiten dann nicht mehr.','Verlassen',true)){await S.sb.from('members').delete().eq('space_id',S.spc.s.id).eq('user_id',S.uid);S.spc.s=null;S.raw.s={};S.pages.s={};S.members=[];ls('nz:spc',S.spc);cacheRaw('s');await loadRemote();renderSettings()}}
  else if(t.id==='exp')exportAll();
  else if(t.id==='logout'){if(await ask('Abmelden? Ungespeicherte Änderungen auf diesem Gerät gehen verloren, und gespeicherte Passwörter werden entfernt.','Abmelden'))logout()}
 };
 v.querySelector('#imp').onchange=e=>{const file=e.target.files[0];if(file)importFile(file);e.target.value=''};
}
document.addEventListener('click',e=>{const t=e.target.closest('[data-cpw]');if(t&&!S.keys[t.dataset.cpw])unlockDialog(t.dataset.cpw)});

/* ---------- Backup ---------- */
function exportAll(){
 const d=new Date(),ds=d.toISOString().slice(0,10);
 const data=JSON.stringify({app:'notiz',format:3,exported:d.toISOString(),privat:S.pages.m,geteilt:S.pages.s},null,1);
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([data],{type:'application/json'}));a.download=`notiz-backup-${ds}.json`;document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),4000);
 toast(`Backup mit ${list('m').length+list('s').length} Seiten gespeichert`);
}
async function importFile(file){
 let j;try{j=JSON.parse(await file.text())}catch(e){toast('Das ist keine Backup-Datei');return}
 if(!j||j.app!=='notiz'){toast('Das ist keine Notiz-Backup-Datei');return}
 let n=0,sk=0;
 for(const [sp,key] of [['m','privat'],['s','geteilt']]){
  const src=j[key]||{};if(!Object.keys(src).length)continue;
  if(S.locked[sp]){toast(SP[sp].name+' erst entsperren');continue}
  for(const [id,p] of Object.entries(src)){
   if(!p||typeof p!=='object'||!/^[a-z0-9]{6,40}$/.test(id)){sk++;continue}
   const cur=S.pages.m[id]||S.pages.s[id];if(cur&&(cur.upd||0)>=(p.upd||0)){sk++;continue}
   const page={title:String(p.title||''),html:clean(pageHtml(p)),order:p.order||Date.now(),upd:p.upd||Date.now(),by:S.uid};if(p.trash)page.trash=p.trash;
   setLocal(sp,id,page);queue(id,'put',sp,page);n++;
  }
  onData(sp);
 }
 await flush();toast(`${n} Seite${n===1?'':'n'} importiert${sk?`, ${sk} übersprungen (schon vorhanden)`:''}`);
}

/* ================= Fundstellen ================= */
const HL=!!(window.CSS&&CSS.highlights&&window.Highlight);
function findInEd(q){
 clearFind();const ed=$('#ed');if(!ed||!q)return;
 const w=document.createTreeWalker(ed,NodeFilter.SHOW_TEXT),nodes=[];let full='',t;
 while(t=w.nextNode()){nodes.push([t,full.length]);full+=t.data}
 const lo=full.toLowerCase(),ql=q.toLowerCase(),rs=[];
 const pos=(x,end)=>{for(const [n,st] of nodes)if(x<st+n.length||(end&&x===st+n.length))return[n,x-st];const [n]=nodes[nodes.length-1];return[n,n.length]};
 let i=lo.indexOf(ql);while(i>-1&&rs.length<300){const r=document.createRange();r.setStart(...pos(i));r.setEnd(...pos(i+ql.length,true));rs.push(r);i=lo.indexOf(ql,i+ql.length)}
 if(!rs.length)return;
 S.find={rs,i:0};
 const bar=document.createElement('div');bar.className='fbar';bar.id='fbar';
 bar.innerHTML=`<span id="fcount"></span><button data-d="-1" aria-label="Vorheriger Treffer">‹</button><button data-d="1" aria-label="Nächster Treffer">›</button><button data-x aria-label="Markierung schließen">✕</button>`;
 bar.onmousedown=e=>e.preventDefault();
 bar.onclick=e=>{const b=e.target.closest('button');if(!b)return;if(b.dataset.x!=null)clearFind();else showFind(+b.dataset.d)};
 document.body.appendChild(bar);showFind(0);
}
function showFind(d){
 const F=S.find;if(!F)return;F.i=(F.i+d+F.rs.length)%F.rs.length;const r=F.rs[F.i];
 if(HL){CSS.highlights.set('find',new Highlight(...F.rs));CSS.highlights.set('findcur',new Highlight(r))}else{const s=getSelection();s.removeAllRanges();s.addRange(r)}
 const m=$('#main'),rc=r.getBoundingClientRect(),mc=m.getBoundingClientRect();
 m.scrollTo({top:m.scrollTop+rc.top-mc.top-m.clientHeight*.38,behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth'});
 $('#fcount').textContent=F.rs.length>1?`Treffer ${F.i+1} von ${F.rs.length}`:'1 Treffer';
}
function clearFind(){if(!S.find&&!$('#fbar'))return;S.find=null;if(HL){CSS.highlights.delete('find');CSS.highlights.delete('findcur')}const b=$('#fbar');if(b)b.remove()}
addEventListener('keydown',e=>{if(!S.find)return;if(e.key==='Escape')clearFind();else if(e.key==='Enter'&&!inEd(e.target)&&e.target.id!=='ed'&&!document.querySelector('.ov')){e.preventDefault();showFind(e.shiftKey?-1:1)}});

/* ================= Suche ================= */
function search(){
 closeMenu();const o=document.createElement('div');o.className='ov';
 o.innerHTML='<div class="dlg" role="dialog" aria-modal="true"><input placeholder="Seiten durchsuchen…" aria-label="Suche"><div class="res"></div></div>';
 document.body.appendChild(o);const inp=o.querySelector('input'),res=o.querySelector('.res');let hits=[],sel=0;
 const all=[];for(const sp of ['m','s'])for(const [id,p] of Object.entries(S.pages[sp]))if(!p.trash)all.push({sp,id,t:p.title||'Ohne Titel',body:textOf(pageHtml(p)),u:p.upd||0});
 const run=()=>{
  const q=inp.value.trim().toLowerCase();
  hits=all.map(a=>{const lo=a.body.toLowerCase(),inT=a.t.toLowerCase().includes(q),bi=lo.indexOf(q);if(q&&!inT&&bi<0)return null;
   let s,n=0;if(q&&bi>-1){const st=Math.max(0,bi-40);s=(st?'… ':'')+esc(a.body.slice(st,bi))+'<mark>'+esc(a.body.slice(bi,bi+q.length))+'</mark>'+esc(a.body.slice(bi+q.length,bi+q.length+80));let i=bi;while(i>-1){n++;i=lo.indexOf(q,i+q.length)}}else s=esc(a.body.slice(0,90));
   const tt=q&&inT?esc(a.t).replace(new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g,'\\$&'),'i'),'<mark>$&</mark>'):esc(a.t);
   return{...a,s,tt,n,score:inT?0:1}}).filter(Boolean);
  hits.sort((a,b)=>a.score-b.score||b.u-a.u);hits=hits.slice(0,30);sel=0;
  res.innerHTML=hits.length?hits.map((h,k)=>`<button data-k="${k}" class="${k?'':'sel'}"><b style="--c:${SP[h.sp].c}">${h.tt}${h.n>1?` <small style="color:var(--mute);font-weight:500">· ${h.n} Treffer</small>`:''}</b><span>${h.s||'&nbsp;'}</span></button>`).join(''):'<p>Nichts gefunden.</p>';
 };
 const pick=k=>{const h=hits[k];if(!h)return;o.remove();closeDrawer();S.pendingFind=inp.value.trim();go(h.sp,h.id)};
 inp.oninput=run;run();inp.focus();
 o.onclick=e=>{if(e.target===o)o.remove();const b=e.target.closest('[data-k]');if(b)pick(+b.dataset.k)};
 o.onkeydown=e=>{
  if(e.key==='Escape')o.remove();
  else if(e.key==='Enter'){e.preventDefault();pick(sel)}
  else if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();const bs=res.querySelectorAll('button');if(!bs.length)return;sel=(sel+(e.key==='ArrowDown'?1:-1)+bs.length)%bs.length;bs.forEach((b,j)=>b.classList.toggle('sel',j===sel));bs[sel].scrollIntoView({block:'nearest'})}
 };
}
if(!/Mac|iP(hone|ad)/.test(navigator.platform||''))$('#kbd').textContent='Strg K';
$('#findBtn').onclick=search;$('#findBtn2').onclick=search;
addEventListener('keydown',e=>{if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==='k'&&!inEd(e.target)&&e.target.id!=='ed'&&document.body.classList.contains('authed')){e.preventDefault();if(!document.querySelector('.ov'))search()}if(e.key==='Escape')closeMenu()});
$('#menuBtn').onclick=()=>$('#app').classList.add('drawer');
$('#scrim').onclick=closeDrawer;
addEventListener('pagehide',()=>{if(S.dirty)save()});
document.addEventListener('visibilitychange',()=>{if(document.hidden){if(S.dirty)save()}else if(S.uid&&Date.now()-(S.lastLoad||0)>15000)loadRemote()});
addEventListener('online',()=>{flush();loadRemote()});
addEventListener('offline',syncState);

/* ================= Teilen-Menü von Android → Eingang ================= */
(()=>{const q=new URLSearchParams(location.search),parts=[q.get('title'),q.get('text'),q.get('url')].filter(Boolean);
 if(parts.length){const uniq=[...new Set(parts)];ls('nz:share',[...(ls('nz:share')||[]),{t:Date.now(),x:uniq.join('\n')}]);history.replaceState(null,'',location.pathname+location.hash)}})();
async function handleShare(){
 const items=ls('nz:share');if(!items||!items.length||!S.spc.m||S.locked.m)return;
 ls('nz:share',null);
 let id=Object.keys(S.pages.m).find(k=>S.pages.m[k].inbox&&!S.pages.m[k].trash);
 const page=id?clone(S.pages.m[id]):{title:'📥 Eingang',inbox:true,html:'',order:0};
 if(!id)id=gid();
 const fmt=t=>new Date(t).toLocaleString('de-AT',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});
 const add=items.map(i=>`<div><b>${fmt(i.t)}</b></div><div>${linkify(i.x)}</div><div><br></div>`).join('');
 page.html=clean(add+(page.html||''));page.upd=Date.now();page.by=S.uid;
 await put('m',id,page);go('m',id);toast(items.length>1?`${items.length} Einträge im Eingang`:'Im Eingang abgelegt');
}

/* ================= Anmeldung ================= */
function authView(mode,msg){
 document.body.className='noauth';
 const c=$('#acard'),reg=mode==='reg',fg=mode==='forgot',np=mode==='newpw';
 c.innerHTML=`<div class="brand" style="padding:0"><i></i>Notiz</div><h1>${np?'Neues Passwort':fg?'Passwort vergessen':reg?'Konto erstellen':'Anmelden'}</h1><p>${np?'Wähle ein neues Passwort für dein Konto.':fg?'Wir schicken dir einen Link zum Zurücksetzen.':reg?'Mit E-Mail und Passwort. Eingeladene Personen verwenden die Adresse, an die die Einladung ging.':'Deine Notizen, auf allen Geräten.'}</p>
 <form class="fm">${msg?`<p class="msg">${msg}</p>`:''}${np?'':'<label>E-Mail<input class="in" type="email" name="e" autocomplete="email" required></label>'}${fg?'':`<label>${np?'Neues ':''}Passwort<input class="in" type="password" name="p" autocomplete="${reg||np?'new-password':'current-password'}" minlength="${reg||np?8:1}" required></label>`}<p class="err" hidden></p><button class="btn">${np?'Speichern':fg?'Link senden':reg?'Konto erstellen':'Anmelden'}</button></form>
 <div class="alt">${mode==='login'?'<button data-m="reg">Konto erstellen</button><button data-m="forgot">Passwort vergessen?</button>':np?'':'<button data-m="login">Zur Anmeldung</button>'}</div>`;
 const f=c.querySelector('form'),er=c.querySelector('.err'),b=f.querySelector('.btn');
 c.querySelectorAll('[data-m]').forEach(x=>x.onclick=()=>authView(x.dataset.m));
 (f.e||f.p).focus();
 f.onsubmit=async ev=>{ev.preventDefault();er.hidden=true;b.disabled=true;const old=b.textContent;b.textContent='Einen Moment…';
  const fail=m=>{er.hidden=false;er.textContent=m;b.disabled=false;b.textContent=old};
  if(!navigator.onLine)return fail('Keine Internetverbindung.');
  const redirect=location.origin+location.pathname;
  try{
   if(np){const {error}=await S.sb.auth.updateUser({password:f.p.value});if(error)throw error;toast('Passwort geändert');start();return}
   if(fg){const {error}=await S.sb.auth.resetPasswordForEmail(f.e.value.trim(),{redirectTo:redirect});if(error)throw error;authView('login','Wenn es ein Konto gibt, ist die E-Mail unterwegs. Schau auch im Spam-Ordner.');return}
   if(reg){const {data,error}=await S.sb.auth.signUp({email:f.e.value.trim(),password:f.p.value,options:{emailRedirectTo:redirect}});if(error)throw error;
    if(data.session){start();return}authView('login','Fast fertig: Bestätige deine E-Mail-Adresse über den Link in der Mail, dann melde dich hier an.');return}
   const {error}=await S.sb.auth.signInWithPassword({email:f.e.value.trim(),password:f.p.value});if(error)throw error;start();
  }catch(e){const m=e.message||String(e);fail(/invalid login/i.test(m)?'E-Mail oder Passwort stimmt nicht.':/not confirmed/i.test(m)?'Bitte bestätige zuerst deine E-Mail-Adresse.':/rate limit|security purposes/i.test(m)?'Zu viele Versuche. Bitte in ein paar Minuten nochmal.':/already registered/i.test(m)?'Für diese Adresse gibt es schon ein Konto. Melde dich an.':m)}
 };
}
async function logout(){
 try{await S.sb.auth.signOut()}catch(e){}
 try{for(const k of Object.keys(localStorage))if(k.startsWith('nz:'))localStorage.removeItem(k)}catch(e){}
 await idb.clear();location.hash='';location.reload();
}

/* ================= Start ================= */
async function start(){
 if(!window.supabase||!window.supabase.createClient){document.body.className='noauth';$('#acard').innerHTML='<div class="brand" style="padding:0"><i></i>Notiz</div><h1>Keine Verbindung</h1><p>Beim ersten Start braucht die App einmal Internet. Danach geht sie auch offline.</p><button class="btn" id="retry">Nochmal versuchen</button>';$('#retry').onclick=()=>location.reload();return}
 if(!S.sb){S.sb=window.supabase.createClient(SB_URL,SB_KEY,{auth:{persistSession:true,autoRefreshToken:true,detectSessionInUrl:true}});
  S.sb.auth.onAuthStateChange((ev,sess)=>{if(ev==='PASSWORD_RECOVERY')authView('newpw');else if(ev==='SIGNED_OUT'&&S.uid)location.reload()})}
 const {data}=await S.sb.auth.getSession();const sess=data&&data.session;
 if(!sess){authView('login');return}
 if(/type=recovery/.test(location.hash)){return}
 if(S.uid===sess.user.id)return;
 S.uid=sess.user.id;S.email=sess.user.email||'';
 if(ls('nz:uid')!==S.uid){for(const k of ['nz:raw:m','nz:raw:s','nz:spc','nz:pending','nz:members'])ls(k,null);ls('nz:uid',S.uid)}
 document.body.className='authed';
 /* sofort aus dem Gerätespeicher anzeigen */
 S.spc=ls('nz:spc')||{m:null,s:null};S.raw.m=ls('nz:raw:m')||{};S.raw.s=ls('nz:raw:s')||{};S.pending=ls('nz:pending')||{};S.members=ls('nz:members')||[];
 if(/^#access_token|^#error/.test(location.hash))history.replaceState(null,'',location.pathname);
 if(S.spc.m){await loadKey('m');await loadKey('s');await decodeAll('m');await decodeAll('s')}else renderHome();
 syncState();
 loadRemote();
}
start();
if('serviceWorker' in navigator&&location.protocol==='https:'){
 const had=!!navigator.serviceWorker.controller;let reloaded=false;
 navigator.serviceWorker.addEventListener('controllerchange',()=>{if(!had||reloaded)return;reloaded=true;const go=()=>{if(S.dirty){save().then(()=>location.reload())}else location.reload()};if(document.hidden)go();else toast('Neue Version verfügbar','Neu laden',go)});
 navigator.serviceWorker.register('sw.js',{updateViaCache:'none'}).then(r=>{document.addEventListener('visibilitychange',()=>{if(!document.hidden)r.update().catch(()=>{})})}).catch(()=>{});
}
}
