/* ===== Application ===== */
const THEMES=[["osi","Modèle OSI","#6366f1"],["proto","Protocoles & ports","#0ea5e9"],["trame","Analyse de trames","#14b8a6"],["ip","Adressage IP","#f59e0b"],["vlsm","Sous-réseaux & VLSM","#f97316"],["route","Routage statique","#ef4444"],["vlan","VLAN & inter-VLAN","#8b5cf6"],["dmz","DMZ & iptables","#10b981"],["ids","IDS & Snort","#ec4899"]];
const TH=Object.fromEntries(THEMES.map(t=>[t[0],{name:t[1],color:t[2]}]));
const TYPES={qcm:{label:"QCM",long:"QCM",icon:"✓"},cmd:{label:"Commande",long:"Commandes",icon:"&gt;_"},tab:{label:"Tableau",long:"Tableaux à remplir",icon:"▦"}};
const MODE_LABEL={cisco:"Cisco IOS",linux:"Terminal Linux",snort:"Règle Snort"};
const HINT={cisco:"Tab complète le mot en cours, comme sur un vrai switch (conf → configure, int g → interface GigabitEthernet). Abréviations IOS acceptées (sh, int, conf t, g0/1, no shut…). Entrée pour passer à la ligne suivante.",linux:"Tab complète la commande, les options et les valeurs (-j ACC → ACCEPT). sudo facultatif · l'ordre des options n'a pas d'importance.",snort:"Tab complète les mots-clés (al → alert, (m → msg:). Une règle complète : en-tête + options entre parenthèses, chaque option terminée par « ; »."};

const ALL=[...QCM.map(q=>Object.assign({t:"qcm"},q)),...CMD.map(q=>Object.assign({t:"cmd"},q)),...TAB.map(q=>Object.assign({t:"tab"},q))];
ALL.forEach(q=>{q.id=q.t+"_"+hashStr(JSON.stringify([q.q,q.ctx||"",q.o?q.o[0]:"",q.lines?q.lines[0]:"",q.r?q.r[0]:""]));});
const BYID=Object.fromEntries(ALL.map(q=>[q.id,q]));
const THCOUNT=Object.fromEntries(THEMES.map(([k])=>[k,ALL.filter(q=>q.th===k).length]));

const LS={stats:"rrc_stats_v1",prefs:"rrc_prefs_v1",dark:"rrc_dark_v1",me:"rrc_user_v2",user:"rrc_u_"};
function load(k,d){try{const v=JSON.parse(localStorage.getItem(k));return v==null?d:v;}catch(e){return d;}}
function save(k,v){try{localStorage.setItem(k,JSON.stringify(v));}catch(e){}}
function drop(k){try{localStorage.removeItem(k);}catch(e){}}
let ME=load(LS.me,null);            // joueur connecté {k: clé, n: prénom affiché}
let STATS={},DAYS={},HIST=[];       // progression du joueur connecté
let PREFS=Object.assign({types:["qcm","cmd","tab"],themes:THEMES.map(t=>t[0]),n:20,review:false},load(LS.prefs,{}));
let SES=null,VIEW="";
const app=document.getElementById("app");
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const stripTags=s=>String(s).replace(/<br\s*\/?>/g," ").replace(/<[^>]+>/g,"");
const fmtPts=p=>Number.isInteger(p)?String(p):(Math.round(p*10)/10).toString().replace(".",",");
const plural=(n,w)=>n+" "+w+(n>1?"s":"");
const num=v=>{v=Number(v);return isFinite(v)&&v>0?v:0;};
function savePrefs(){save(LS.prefs,PREFS);}
function toggle(arr,k){const i=arr.indexOf(k);i<0?arr.push(k):arr.splice(i,1);}
function flash(msg){const t=document.createElement("div");t.className="toast";t.textContent=msg;document.body.appendChild(t);setTimeout(()=>t.remove(),2700);}
const dayKey=(d=new Date())=>d.getFullYear()+"-"+String(d.getMonth()+1).padStart(2,"0")+"-"+String(d.getDate()).padStart(2,"0");
function lastDays(n){const out=[],d=new Date();for(let i=0;i<n;i++){out.unshift(dayKey(d));d.setDate(d.getDate()-1);}return out;}
function ago(t){
  if(!t)return "jamais";
  const m=(Date.now()-t)/60000;
  if(m<1)return "à l'instant";if(m<60)return "il y a "+Math.floor(m)+" min";
  const h=m/60;if(h<24)return "il y a "+Math.floor(h)+" h";
  const d=Math.floor(h/24);if(d===1)return "hier";if(d<30)return "il y a "+d+" j";
  return "le "+new Date(t).toLocaleDateString("fr-FR");
}

/* ---------- Joueurs (prénom, sans mot de passe) ---------- */
const keyOf=n=>stripAccents(String(n)).toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"").slice(0,24);
const niceName=n=>{n=squish(n).slice(0,24);return n.charAt(0).toUpperCase()+n.slice(1);};
function loadLocal(k){const o=load(LS.user+k,{});STATS=o.s||{};DAYS=o.d||{};HIST=o.h||[];}
function saveLocal(){if(ME)save(LS.user+ME.k,{s:STATS,d:DAYS,h:HIST.slice(-40)});}
const better=(a,b)=>!a?b:!b?a:b.n!==a.n?(b.n>a.n?b:a):((b.t||0)>(a.t||0)?b:a);
function mergeProgress(r){
  const s=r.s||{};for(const id in s){if(BYID[id])STATS[id]=better(STATS[id],dec(s[id]));}
  const d=r.d||{};for(const k in d)DAYS[k]=Math.max(DAYS[k]||0,num(d[k]));
  const seen=new Set(HIST.map(x=>x.t));
  Object.entries(r.h||{}).forEach(([t,v])=>{t=+t;if(t&&!seen.has(t)&&v)HIST.push({t,q:num(v[0]),p:num(v[1])/10,l:String(v[2]||"")});});
  HIST.sort((a,b)=>a.t-b.t);HIST=HIST.slice(-40);
}
function login(name){
  const n=niceName(name),k=keyOf(n);
  if(!k){flash("Tape un prénom avec au moins une lettre.");return;}
  ME={k,n};save(LS.me,ME);loadLocal(k);
  const old=load(LS.stats,null);   // progression d'avant la connexion : rattachée au premier prénom utilisé ici
  if(old){for(const id in old)if(BYID[id])STATS[id]=better(STATS[id],Object.assign({t:0},old[id]));drop(LS.stats);}
  saveLocal();updHeader();renderHome();syncAll();
}
function logout(){
  pushNow();ME=null;drop(LS.me);STATS={};DAYS={};HIST=[];LB=null;updHeader();renderLogin();
}

/* ---------- Synchro en ligne (Firebase Realtime Database, API REST) ---------- */
const DB=String((window.RRC_CONFIG&&window.RRC_CONFIG.db)||"").trim().replace(/\/+$/,"");
const enc=s=>[s.n||0,s.ok||0,s.last||0,s.t||0];
const dec=a=>({n:num(a&&a[0]),ok:num(a&&a[1]),last:a&&a[2]==1?1:0,t:num(a&&a[3])});
async function dbReq(path,opt){
  if(!DB)throw new Error("nodb");
  const r=await fetch(DB+"/"+path+".json",Object.assign({cache:"no-store"},opt||{}));
  if(!r.ok)throw new Error("HTTP "+r.status);
  return r.json();
}
const dbSend=(path,method,val,keep)=>dbReq(path,{method,body:JSON.stringify(val),keepalive:!!keep});
const histRow=x=>[x.q,Math.round(x.p*10),x.l];
function fullPayload(){
  const s={};for(const id in STATS)if(BYID[id])s[id]=enc(STATS[id]);
  const d={};lastDays(60).forEach(k=>{if(DAYS[k])d[k]=DAYS[k];});
  const h={};HIST.slice(-40).forEach(x=>h[x.t]=histRow(x));
  return {n:ME.n,u:Date.now(),s,d,h};
}
function summary(){
  let m=0,seen=0,att=0,ok=0;const th={};THEMES.forEach(([k])=>th[k]=[0,0]);
  ALL.forEach(q=>{const s=STATS[q.id];if(!s||!s.n)return;seen++;att+=s.n;ok+=s.ok;th[q.th][1]++;if(s.last===1){m++;th[q.th][0]++;}});
  const d={};lastDays(30).forEach(k=>{if(DAYS[k])d[k]=DAYS[k];});
  return {n:ME.n,u:Date.now(),m,seen,att,ok,th,d,h:HIST.slice(-12).map(x=>[x.t,...histRow(x)])};
}
const dbGet=p=>dbReq(p);
const DIRTY=new Set();let pend=false,needFull=false,pushT=null,SYNC="off";
let chain=Promise.resolve();
const queue=fn=>(chain=chain.then(fn).catch(()=>{}));   // les envois partent un par un, dans l'ordre
function setSync(s){
  SYNC=s;const el=$("#syncDot");if(!el)return;
  el.className="sync "+s;
  el.title={ok:"Progression enregistrée en ligne",pend:"Enregistrement…",err:"Hors ligne : ta progression sera envoyée plus tard",off:"Progression enregistrée sur cet appareil seulement (classement en ligne pas encore activé)"}[s];
}
function retryLater(k){if(!ME||ME.k!==k)return;setSync("err");clearTimeout(pushT);pushT=setTimeout(()=>{pushT=null;needFull?syncAll():pushNow();},30000);}
function schedulePush(ms){if(!ME)return;pend=true;if(!DB){setSync("off");return;}setSync("pend");clearTimeout(pushT);pushT=setTimeout(()=>{pushT=null;pushNow();},ms==null?2500:ms);}
function pushNow(keep){
  if(!DB||!ME||(!pend&&!DIRTY.size))return;
  if(needFull&&!keep){syncAll();return;}
  clearTimeout(pushT);pushT=null;
  const k=ME.k,ids=[...DIRTY];
  const up={n:ME.n,u:Date.now()};
  ids.forEach(id=>{if(STATS[id])up["s/"+id]=enc(STATS[id]);});
  const dk=dayKey();if(DAYS[dk])up["d/"+dk]=DAYS[dk];
  HIST.slice(-3).forEach(x=>up["h/"+x.t]=histRow(x));
  const sum=summary();
  if(keep){dbSend("p/"+k,"PATCH",up,true).catch(()=>{});dbSend("s/"+k,"PUT",sum,true).catch(()=>{});return;}  // page qui se ferme
  DIRTY.clear();pend=false;
  queue(async()=>{
    try{await dbSend("p/"+k,"PATCH",up);await dbSend("s/"+k,"PUT",sum);}
    catch(e){if(ME&&ME.k===k){ids.forEach(id=>DIRTY.add(id));pend=true;retryLater(k);}return;}
    if(ME&&ME.k===k){LB=null;if(!pend&&!DIRTY.size)setSync("ok");}
  });
}
function syncAll(){                      // à la connexion : récupère, fusionne, renvoie tout
  if(!ME)return;
  if(!DB){setSync("off");return;}
  const k=ME.k;setSync("pend");clearTimeout(pushT);pushT=null;
  queue(async()=>{
    if(!ME||ME.k!==k)return;
    try{
      const r=await dbGet("p/"+k);
      if(!ME||ME.k!==k)return;
      if(r){mergeProgress(r);if(r.n&&niceName(r.n)!==ME.n){ME.n=niceName(r.n);save(LS.me,ME);updHeader();}saveLocal();}
      const full=fullPayload(),sum=summary();DIRTY.clear();pend=false;needFull=false;
      await dbSend("p/"+k,"PUT",full);await dbSend("s/"+k,"PUT",sum);
    }catch(e){if(ME&&ME.k===k){needFull=true;pend=true;retryLater(k);}return;}
    if(!ME||ME.k!==k)return;
    LB=null;
    if(pend||DIRTY.size)schedulePush(1500);else setSync("ok");
    if(VIEW==="home")renderHome(true);
  });
}
document.addEventListener("visibilitychange",()=>{if(document.visibilityState==="hidden"&&(pend||DIRTY.size))pushNow(true);});
window.addEventListener("online",()=>{if(ME&&(pend||DIRTY.size))pushNow();});

/* ---------- Classement ---------- */
let LB=null,LB_T=0;
function normSum(k,v){
  if(!v||typeof v!=="object")return null;
  const h=(Array.isArray(v.h)?v.h:Object.values(v.h||{})).filter(Array.isArray).map(x=>({t:num(x[0]),q:num(x[1]),p:num(x[2])/10,l:String(x[3]||"")})).filter(x=>x.t);
  const th={};THEMES.forEach(([t])=>{const a=(v.th&&v.th[t])||[];th[t]=[num(a[0]),num(a[1])];});
  const o={k:String(k),n:String(v.n||k).slice(0,24),u:num(v.u),m:num(v.m),seen:num(v.seen),att:num(v.att),ok:num(v.ok),th,d:(v.d&&typeof v.d==="object")?v.d:{},h};
  o.rate=o.att?o.ok/o.att:0;
  o.w7=lastDays(7).reduce((a,d)=>a+num(o.d[d]),0);
  let st=0;const day=new Date();if(!num(o.d[dayKey(day)]))day.setDate(day.getDate()-1);
  while(num(o.d[dayKey(day)])>0){st++;day.setDate(day.getDate()-1);}
  o.streak=st;o.sessions=o.h.length;
  return o;
}
const meSum=()=>ME?normSum(ME.k,summary()):null;
async function fetchLB(force){
  if(!force&&LB&&Date.now()-LB_T<20000)return LB;
  const r=(await dbGet("s"))||{};
  LB=Object.entries(r).map(([k,v])=>normSum(k,v)).filter(Boolean);LB_T=Date.now();
  return LB;
}
function withMe(list){const me=meSum();const l=list.filter(p=>!me||p.k!==me.k);if(me)l.push(me);return l;}
const SORTS={
  m:{label:"Maîtrisées",f:(a,b)=>b.m-a.m||b.rate-a.rate},
  rate:{label:"Réussite",f:(a,b)=>(b.att>=20)-(a.att>=20)||b.rate-a.rate||b.att-a.att},
  w7:{label:"7 jours",f:(a,b)=>b.w7-a.w7||b.m-a.m},
  streak:{label:"Série",f:(a,b)=>b.streak-a.streak||b.w7-a.w7}
};
let LBSORT="m";
const pct=x=>Math.round(x*100)+" %";
function lbRow(p,i,sort){
  const me=ME&&p.k===ME.k;const w=Math.round(p.m/ALL.length*100);
  const side=sort==="m"?"rate":sort;
  const cell=(k,v,l)=>`<span class="st c-${k} ${sort===k?"hl":""} ${side===k?"side":""}"><b>${v}</b><small>${l}</small></span>`;
  return `<button class="lbr ${me?"me":""}" data-act="player" data-k="${esc(p.k)}">
    <span class="rk r${i+1}">${i+1}</span>
    <span class="nm"><b>${esc(p.n)}</b>${me?'<small class="you">toi</small>':""}<em>${p.u?"actif "+ago(p.u):"pas encore joué"}</em></span>
    <span class="mm ${sort==="m"?"hl":""}"><span class="bar"><i style="width:${w}%"></i></span><span class="mt"><b>${p.m}</b> / ${ALL.length} maîtrisées</span></span>
    ${cell("rate",p.att>=20?pct(p.rate):"—","réussite")}${cell("w7",p.w7,"7 jours")}${cell("streak",p.streak+" j","série")}
  </button>`;
}
function feedHtml(list,n){
  const items=[];list.forEach(p=>p.h.forEach(x=>items.push({p,x})));
  items.sort((a,b)=>b.x.t-a.x.t);
  if(!items.length)return `<p class="empty">Aucune session terminée pour l'instant.</p>`;
  return `<ul class="feed">${items.slice(0,n).map(({p,x})=>{const pc=x.q?Math.round(x.p/x.q*100):0;return `<li><button data-act="player" data-k="${esc(p.k)}"><b>${esc(p.n)}</b> · ${plural(x.q,"question")} <span class="pc ${pc>=80?"g":pc>=50?"m":"l"}">${pc} %</span><span class="fl">${esc(x.l)}</span><time>${ago(x.t)}</time></button></li>`;}).join("")}</ul>`;
}
function noDbHtml(){return `<p class="empty">Le classement en ligne n'est pas encore activé : il manque l'adresse de la base de données dans <code>config.js</code>. En attendant, ta progression reste enregistrée sur cet appareil.</p>`;}
function renderLB(force){
  VIEW="lb";SES=null;window.scrollTo(0,0);
  app.innerHTML=`<section class="pagehead"><div><h1>Classement</h1><p id="lbSub">Chargement…</p></div><button class="btn ghost" data-act="home">← Accueil</button></section>
  <div class="seg sortseg">${Object.entries(SORTS).map(([k,s])=>`<button class="${LBSORT===k?"on":""}" data-act="lbsort" data-k="${k}">${s.label}</button>`).join("")}</div>
  <section class="panel"><div class="lb" id="lbList"><p class="empty">Chargement du classement…</p></div></section>
  <section class="panel"><h2>Activité récente</h2><div id="feed"><p class="empty">Chargement…</p></div></section>
  <p class="note">« Maîtrisées » = questions réussies à la dernière tentative. « Réussite » = part des réponses justes du premier coup (affichée à partir de 20 réponses). « Série » = jours d'affilée avec au moins une réponse. Clique sur un joueur pour voir son suivi.</p>`;
  if(!DB){$("#lbSub").textContent="Hors ligne";$("#lbList").innerHTML=noDbHtml();$("#feed").innerHTML="";return;}
  fetchLB(force).then(list=>{
    if(VIEW!=="lb")return;
    const l=withMe(list).sort(SORTS[LBSORT].f);
    $("#lbSub").textContent=plural(l.length,"joueur")+" · mis à jour "+ago(LB_T);
    $("#lbList").innerHTML=l.length?l.map((p,i)=>lbRow(p,i,LBSORT)).join(""):`<p class="empty">Personne n'a encore joué.</p>`;
    $("#feed").innerHTML=feedHtml(l,15);
  }).catch(()=>{if(VIEW!=="lb")return;$("#lbSub").textContent="Hors ligne";$("#lbList").innerHTML=`<p class="empty">Impossible de charger le classement (pas de connexion ?). <button class="mini" data-act="lb">Réessayer</button></p>`;$("#feed").innerHTML="";});
}
function homeLB(){
  const box=$("#homeLB");if(!box)return;
  if(!DB){box.innerHTML=noDbHtml();return;}
  fetchLB().then(list=>{
    if(VIEW!=="home"||!$("#homeLB"))return;
    const l=withMe(list).sort(SORTS.m.f);const i=l.findIndex(p=>ME&&p.k===ME.k);
    let rows=l.slice(0,5).map((p,j)=>lbRow(p,j,"m")).join("");
    if(i>=5)rows+=`<div class="gap">…</div>`+lbRow(l[i],i,"m");
    box.innerHTML=`<div class="lb compact">${rows}</div>`;
  }).catch(()=>{const b=$("#homeLB");if(b)b.innerHTML=`<p class="empty">Classement indisponible hors connexion.</p>`;});
}

/* ---------- Suivi d'un joueur ---------- */
function renderPlayer(k){
  VIEW="player";SES=null;window.scrollTo(0,0);
  const self=ME&&k===ME.k;
  app.innerHTML=`<p class="empty">Chargement…</p>`;
  const show=p=>{
    if(VIEW!=="player")return;
    if(!p){app.innerHTML=`<p class="empty">Joueur introuvable. <button class="mini" data-act="lb">Classement</button></p>`;return;}
    const me=self?null:meSum();
    const days=lastDays(14),max=Math.max(1,...days.map(d=>num(p.d[d])));
    const W=["D","L","M","M","J","V","S"];
    app.innerHTML=`<section class="pagehead"><div><h1>${esc(p.n)}${self?' <small class="you">toi</small>':""}</h1><p>${p.u?"Dernière activité "+ago(p.u):"Pas encore joué"}</p></div>
      <div class="row">${self?`<button class="btn ghost" data-act="switch">Changer de joueur</button>`:""}<button class="btn ghost" data-act="lb">← Classement</button></div></section>
    <section class="tiles">
      <div class="tile"><b>${p.m}<small> / ${ALL.length}</small></b><span>questions maîtrisées</span><span class="bar"><i style="width:${Math.round(p.m/ALL.length*100)}%"></i></span></div>
      <div class="tile"><b>${p.att?pct(p.rate):"—"}</b><span>de réussite du premier coup</span></div>
      <div class="tile"><b>${p.att}</b><span>réponses · ${plural(p.seen,"question")} vue${p.seen>1?"s":""}</span></div>
      <div class="tile"><b>${p.streak} j</b><span>de série · ${p.w7} réponses en 7 jours</span></div>
    </section>
    <section class="panel"><h2>Par thème</h2><div class="prog">${THEMES.map(([t,n,c])=>{const a=p.th[t],tot=THCOUNT[t];const w=Math.round(a[0]/tot*100);return `<div class="pr"><span class="dot" style="background:${c}"></span><span class="pn">${n}</span><div class="bar">${me?`<s style="left:${Math.round(me.th[t][0]/tot*100)}%" title="Toi : ${me.th[t][0]}"></s>`:""}<i style="width:${w}%;background:${c}"></i></div><span class="pv">${a[0]}/${tot}</span></div>`;}).join("")}</div>
      ${me?`<p class="note">Le petit trait sur chaque barre, c'est toi (${me.m} maîtrisées au total).</p>`:""}</section>
    <section class="panel"><h2>Activité sur 14 jours</h2><div class="days">${days.map(d=>{const v=num(p.d[d]);const dt=new Date(d+"T12:00");return `<div class="dc" title="${dt.toLocaleDateString("fr-FR")} : ${plural(v,"réponse")}"><em>${v||""}</em><i style="height:${Math.round(v/max*100)}%"></i><span>${W[dt.getDay()]}</span></div>`;}).join("")}</div></section>
    <section class="panel"><h2>Dernières sessions</h2>${p.h.length?`<ul class="feed">${p.h.slice().sort((a,b)=>b.t-a.t).slice(0,12).map(x=>{const pc=x.q?Math.round(x.p/x.q*100):0;return `<li><div>${plural(x.q,"question")} <span class="pc ${pc>=80?"g":pc>=50?"m":"l"}">${pc} %</span><span class="fl">${esc(x.l)}</span><time>${ago(x.t)}</time></div></li>`;}).join("")}</ul>`:`<p class="empty">Aucune session terminée.</p>`}</section>`;
  };
  if(self){show(meSum());return;}
  if(!DB){app.innerHTML=noDbHtml();return;}
  fetchLB().then(l=>show(l.find(p=>p.k===k))).catch(()=>{if(VIEW==="player")app.innerHTML=`<p class="empty">Impossible de charger ce joueur (pas de connexion ?). <button class="mini" data-act="lb">Classement</button></p>`;});
}

/* ---------- Connexion ---------- */
function renderLogin(){
  VIEW="login";SES=null;window.scrollTo(0,0);
  app.innerHTML=`<section class="login card">
    <span class="logo big">SIO</span>
    <h1>Qui révise ?</h1>
    <p>Entre ton prénom : ta progression est enregistrée en ligne et tu la retrouves sur n'importe quel appareil. Pas de mot de passe.</p>
    <form id="loginForm"><input id="loginName" maxlength="24" placeholder="Ton prénom" autocomplete="given-name" autocapitalize="words" spellcheck="false" aria-label="Ton prénom"><button class="btn pri">C'est parti →</button></form>
    <div id="known"></div>
    <p class="note">Le même prénom = la même progression : si deux personnes ont le même prénom, ajoutez une initiale (« Lucas B »).</p>
  </section>`;
  const f=$("#loginForm");
  f.addEventListener("submit",e=>{e.preventDefault();login($("#loginName").value);});
  if(matchMedia("(pointer:fine)").matches)$("#loginName").focus();
  if(!DB)return;
  fetchLB().then(l=>{
    const box=$("#known");if(VIEW!=="login"||!box||!l.length)return;
    box.innerHTML=`<span>Déjà inscrits :</span><div class="chips">${l.slice().sort((a,b)=>b.u-a.u).slice(0,30).map(p=>`<button class="chip" data-act="pick" data-k="${esc(p.n)}">${esc(p.n)}</button>`).join("")}</div>`;
  }).catch(()=>{});
}
function updHeader(){
  const box=$("#hact");if(!box)return;
  box.hidden=!ME;
  if(ME){$("#meName").textContent=ME.n;setSync(DB?(SYNC==="off"?"pend":SYNC):"off");}
}

/* ---------- Accueil ---------- */
function themeStats(th){const qs=ALL.filter(q=>q.th===th);let ok=0;qs.forEach(q=>{const s=STATS[q.id];if(s&&s.last===1)ok++;});return {total:qs.length,ok};}
function reviewList(){return ALL.filter(q=>STATS[q.id]&&STATS[q.id].last===0);}
function poolFor(types,themes,review){return ALL.filter(q=>types.includes(q.t)&&themes.includes(q.th)&&(!review||(STATS[q.id]&&STATS[q.id].last===0)));}
function quick(k,t,d,n){return `<button class="qcard" data-act="quick" data-k="${k}"><span class="qi qi-${k}">${TYPES[k].icon}</span><b>${t}</b><span>${d}</span><em>${n} exercices · 20 au hasard →</em></button>`;}
function customLabel(){
  const t=PREFS.types.length===1?TYPES[PREFS.types[0]].long:"Mixte";
  const th=PREFS.themes.length===1?" · "+TH[PREFS.themes[0]].name:"";
  return t+th+(PREFS.review?" · à revoir":"");
}
function renderHome(keepScroll){
  if(!ME){renderLogin();return;}
  VIEW="home";SES=null;if(!keepScroll)window.scrollTo(0,0);
  const cnt={qcm:0,cmd:0,tab:0};ALL.forEach(q=>cnt[q.t]++);
  const rev=reviewList().length;
  const mastered=ALL.filter(q=>STATS[q.id]&&STATS[q.id].last===1).length;
  app.innerHTML=`
  <section class="hero">
    <div><h1>Salut ${esc(ME.n)} !</h1>
    <p>${ALL.length} exercices tirés de tes cours : modèle OSI, protocoles, analyse de trames, adressage IP, VLSM, routage statique, VLAN, DMZ / iptables et Snort.</p>
    <p class="who">Pas ${esc(ME.n)} ? <button class="linkbtn" data-act="switch">Changer de joueur</button></p></div>
    <div class="ring" style="--p:${Math.round(mastered/ALL.length*100)}"><b>${mastered}</b><span>/ ${ALL.length}<br>maîtrisés</span></div>
  </section>
  <section class="quick">
    ${quick("qcm","QCM","Une ou plusieurs bonnes réponses, mélangées à chaque passage.",cnt.qcm)}
    ${quick("cmd","Commandes","Cisco IOS, iptables et Snort à taper dans un terminal.",cnt.cmd)}
    ${quick("tab","Tableaux à remplir","Ports, calculs d'adresses, VLSM, matrices de flux…",cnt.tab)}
  </section>
  ${rev?`<section class="review-banner"><div><b>${plural(rev,"question")} à revoir</b><span>Celles que tu as ratées la dernière fois.</span></div><button class="btn warn" data-act="review">Revoir mes erreurs</button></section>`:""}
  <section class="panel">
    <div class="ph"><h2>Classement</h2><button class="mini" data-act="lb">Voir tout →</button></div>
    <div id="homeLB"><p class="empty">Chargement…</p></div>
  </section>
  <section class="panel">
    <h2>Session personnalisée</h2>
    <div class="field"><span class="lab">Types</span><div class="chips">${Object.entries(TYPES).map(([k,t])=>`<button class="chip ${PREFS.types.includes(k)?"on":""}" data-act="type" data-k="${k}">${t.long} <small>${cnt[k]}</small></button>`).join("")}</div></div>
    <div class="field"><span class="lab">Thèmes<button class="mini" data-act="allth">tout / rien</button></span><div class="chips">${THEMES.map(([k,n,c])=>`<button class="chip th ${PREFS.themes.includes(k)?"on":""}" style="--c:${c}" data-act="theme" data-k="${k}">${n} <small>${THCOUNT[k]}</small></button>`).join("")}</div></div>
    <div class="field"><span class="lab">Nombre</span><div class="seg">${[10,20,40,"all"].map(n=>`<button class="${PREFS.n===n?"on":""}" data-act="n" data-k="${n}">${n==="all"?"Toutes":n}</button>`).join("")}</div></div>
    <div class="field"><label class="check"><input type="checkbox" id="revOnly" ${PREFS.review?"checked":""}> Seulement les questions à revoir</label></div>
    <div class="go"><span id="avail"></span><button class="btn pri" data-act="start">Commencer →</button></div>
  </section>
  <section class="panel">
    <div class="ph"><h2>Ma progression</h2>${Object.keys(STATS).length?`<button class="mini" data-act="reset">Réinitialiser</button>`:""}</div>
    <div class="prog">${THEMES.map(([k,n,c])=>{const s=themeStats(k);const p=Math.round(s.ok/s.total*100);return `<div class="pr"><span class="dot" style="background:${c}"></span><span class="pn">${n}</span><div class="bar"><i style="width:${p}%;background:${c}"></i></div><span class="pv">${s.ok}/${s.total}</span></div>`;}).join("")}</div>
    <p class="note">« Maîtrisé » = réussi à la dernière tentative. Les questions ratées reviennent en priorité dans les sessions suivantes.</p>
  </section>`;
  updAvail();homeLB();
}
function updAvail(){
  const el=$("#avail");if(!el)return;
  const n=poolFor(PREFS.types,PREFS.themes,PREFS.review).length;
  const want=PREFS.n==="all"?n:Math.min(n,PREFS.n);
  el.textContent=n?`${plural(want,"question")} sur ${n} disponible${n>1?"s":""}`:"Aucun exercice avec ces filtres";
  const b=app.querySelector('[data-act="start"]');if(b)b.disabled=!n;
}

/* ---------- Session ---------- */
function startSession(list,n,label){
  if(!list.length){flash("Aucun exercice à proposer.");return;}
  const pri=q=>{const s=STATS[q.id];return !s?1:(s.last===0?0:2);};
  let l=shuffle(list).sort((a,b)=>pri(a)-pri(b));
  if(n!=="all")l=l.slice(0,n);
  VIEW="session";
  SES={list:shuffle(l),i:0,res:[],pts:0,src:list,n,label:label||"Session"};
  renderQ();
}
function renderQ(){
  const q=SES.list[SES.i];SES.cur={done:false};
  const th=TH[q.th];const multi=q.t==="qcm"&&Array.isArray(q.a);
  app.innerHTML=`
  <div class="qtop"><button class="mini" data-act="quit">✕ Quitter</button><div class="qprog"><div class="bar"><i style="width:${Math.round(SES.i/SES.list.length*100)}%"></i></div><span>${SES.i+1} / ${SES.list.length}</span></div><span class="qscore" id="qscore">${fmtPts(SES.pts)} pt</span></div>
  <article class="card">
    <div class="badges"><span class="b t-${q.t}">${TYPES[q.t].label}${q.t==="cmd"?" · "+MODE_LABEL[q.m]:""}</span><span class="b" style="--c:${th.color}">${th.name}</span>${multi?'<span class="b multi">Plusieurs réponses</span>':""}</div>
    <h2 class="qtext">${q.q}</h2>
    ${q.ctx?`<pre class="ctx">${esc(q.ctx)}</pre>`:""}
    <div id="qb"></div><div id="fb"></div><div class="acts" id="acts"></div>
  </article>`;
  ({qcm:bodyQcm,cmd:bodyCmd,tab:bodyTab})[q.t](q);
  window.scrollTo(0,0);
}
/* QCM */
function bodyQcm(q){
  const multi=Array.isArray(q.a);const good=multi?q.a:[q.a||0];
  const opts=shuffle(q.o.map((t,i)=>({t,ok:good.includes(i)})));
  Object.assign(SES.cur,{opts,multi,sel:new Set()});
  $("#qb").innerHTML=`<div class="opts">${opts.map((o,k)=>`<button class="opt" data-act="opt" data-k="${k}"><span class="key">${"ABCDEF"[k]}</span><span class="ot">${esc(o.t)}</span></button>`).join("")}</div>`;
  $("#acts").innerHTML=multi?`<span class="hint">Coche toutes les bonnes réponses puis valide.</span><button class="btn pri" data-act="validate">Valider</button>`:`<span class="hint">Astuce : touches 1 à ${opts.length} au clavier.</span>`;
}
function pickOpt(k){
  const c=SES.cur;if(c.done||k<0||k>=c.opts.length)return;
  if(c.multi){c.sel.has(k)?c.sel.delete(k):c.sel.add(k);app.querySelectorAll(".opt").forEach((el,i)=>el.classList.toggle("sel",c.sel.has(i)));return;}
  c.sel=new Set([k]);gradeQcm();
}
function gradeQcm(){
  const {opts,sel,multi}=SES.cur;
  if(multi&&!sel.size){flash("Coche au moins une réponse.");return;}
  const ok=opts.every((o,i)=>o.ok===sel.has(i));
  app.querySelectorAll(".opt").forEach((el,i)=>{el.disabled=true;el.classList.toggle("sel",sel.has(i)&&!opts[i].ok);if(opts[i].ok)el.classList.add("good");else if(sel.has(i))el.classList.add("bad");});
  finish(ok?1:0,ok?"Bonne réponse !":(multi?"Pas tout à fait : les bonnes réponses sont en vert.":"Raté : la bonne réponse est en vert."));
}
/* Commandes */
function bodyCmd(q){
  $("#qb").innerHTML=`<div class="term ${q.m}"><div class="tbar"><i></i><i></i><i></i><span>${MODE_LABEL[q.m]}</span><button class="tabk" type="button" data-act="tabk" aria-label="Compléter le mot (Tab)">⇥ Tab</button></div><div class="tbody">${q.lines.map((l,k)=>`${l.l?`<div class="tcom">${q.m==="cisco"?"!":"#"} ${esc(l.l)}</div>`:""}<label class="tline"><span class="tp">${esc(l.p||"")}</span>${q.m==="snort"?`<textarea class="tin" data-k="${k}" rows="3" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off" aria-label="Règle Snort"></textarea>`:`<input class="tin" data-k="${k}" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off" aria-label="Commande ${k+1}">`}</label><div class="tcomp" id="tc${k}" aria-live="polite"></div><div class="tsol" id="ts${k}"></div>`).join("")}</div></div>
  <p class="hint">${HINT[q.m]}</p>`;
  $("#acts").innerHTML=`<button class="btn ghost" data-act="reveal">Voir la réponse</button><button class="btn pri" data-act="validate">Valider ↵</button>`;
  setTimeout(()=>{const i=app.querySelector(".tin");if(i&&matchMedia("(pointer:fine)").matches)i.focus({preventScroll:true});},30);
}
/* Tab : complète le mot en cours et affiche les possibilités s'il y en a plusieurs */
let LASTTIN=null;
function doTab(inp){
  const q=SES&&SES.list[SES.i];if(!q||q.t!=="cmd"||inp.readOnly)return;
  const k=+inp.dataset.k,pos=inp.selectionStart==null?inp.value.length:inp.selectionStart;
  const before=inp.value.slice(0,pos),after=inp.value.slice(pos);
  const r=tabComplete(q.m,q.lines[k].p,before);
  if(r.text!==null){
    let t=r.text;if(t.endsWith(" ")&&after.startsWith(" "))t=t.slice(0,-1);
    inp.value=before.slice(0,r.start)+t+after;const c=r.start+t.length;inp.setSelectionRange(c,c);
  }
  const box=$("#tc"+k);if(!box)return;
  if(r.list.length>1)box.textContent="Possibilités : "+r.list.slice(0,14).join("  ·  ")+(r.list.length>14?"  …":"");
  else if(!r.list.length&&r.word&&!/\d/.test(r.word))box.textContent="Aucune suite connue pour « "+r.word+" ».";
  else box.textContent="";
}
function gradeCmd(reveal){
  const q=SES.list[SES.i];const ins=[...app.querySelectorAll(".tin")];
  app.querySelectorAll(".tcomp").forEach(b=>b.textContent="");
  if(!reveal&&ins.every(i=>!i.value.trim())){flash("Tape ta commande (ou « Voir la réponse »).");return;}
  let okc=0;
  q.lines.forEach((l,k)=>{
    const inp=ins[k],v=inp.value;
    const r=reveal?{ok:false}:cmdMatch(q.m,v,l.a);
    inp.readOnly=true;inp.classList.add(r.ok?"ok":"ko");if(r.ok)okc++;
    const w=r.warn?`<span class="warnm">⚠ ${esc(r.warn)}</span><br>`:"";
    $("#ts"+k).innerHTML=r.ok?`${w}<span class="okm">✔ correct</span>${squish(v).length<l.a[0].length?` — forme complète : <code>${esc(l.a[0])}</code>`:""}`:`${w}<span class="kom">${reveal?"réponse":"✘ attendu"} :</span> <code>${esc(l.a[0])}</code>`;
  });
  const n=q.lines.length,frac=reveal?0:okc/n;
  finish(frac,reveal?"Réponse affichée : retape-la de tête la prochaine fois.":okc===n?(n>1?"Parfait, toutes les commandes sont justes !":"Commande correcte !"):okc?`${okc} commande${okc>1?"s":""} juste${okc>1?"s":""} sur ${n}.`:"Pas encore : compare avec la réponse attendue.");
}
/* Tableaux */
function bodyTab(q){
  let n=0;
  const opts=ci=>Array.isArray(q.so)?q.so:((q.so&&q.so[ci])||[]);
  $("#qb").innerHTML=`<div class="twrap"><table class="fill"><thead><tr>${q.h.map(h=>`<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${q.r.map((row,ri)=>`<tr>${row.map((c,ci)=>{
    const dh=`data-h="${esc(q.h[ci])}"`;
    if(typeof c==="string")return `<td class="fx" ${dh}>${esc(c)}</td>`;
    n++;
    if(c.v!==undefined)return `<td class="in" ${dh}><div class="cell"><select data-ri="${ri}" data-ci="${ci}" aria-label="${esc(q.h[ci])}"><option value="">— choisir —</option>${opts(ci).map(o=>`<option>${esc(o)}</option>`).join("")}</select><div class="sol"></div></div></td>`;
    return `<td class="in" ${dh}><div class="cell"><input data-ri="${ri}" data-ci="${ci}" aria-label="${esc(q.h[ci])}" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off" placeholder="…"><div class="sol"></div></div></td>`;
  }).join("")}</tr>`).join("")}</tbody></table></div><p class="hint">${plural(n,"case")} à compléter · accents, majuscules et espaces sans importance.</p>`;
  $("#acts").innerHTML=`<button class="btn ghost" data-act="reveal">Voir la correction</button><button class="btn pri" data-act="validate">Vérifier</button>`;
}
function gradeTab(reveal){
  const q=SES.list[SES.i];const els=[...app.querySelectorAll("[data-ri]")];
  if(!reveal&&els.every(e=>!e.value.trim())){flash("Remplis au moins une case (ou « Voir la correction »).");return;}
  let ok=0;
  els.forEach(el=>{
    const c=q.r[+el.dataset.ri][+el.dataset.ci],v=el.value;
    const good=!reveal&&(c.v!==undefined?v===c.v:cellOk(v,c.a));
    if(good)ok++;
    el.disabled=true;const td=el.closest("td");td.classList.add(good?"ok":"ko");
    if(!good)td.querySelector(".sol").textContent="→ "+(c.v!==undefined?c.v:c.a[0]);
  });
  const n=els.length,frac=reveal?0:ok/n;
  finish(frac,reveal?"Correction affichée.":ok===n?"Tableau parfait !":`${ok} case${ok>1?"s":""} juste${ok>1?"s":""} sur ${n}.`);
}
function validate(reveal){const t=SES.list[SES.i].t;if(t==="qcm")gradeQcm();else if(t==="cmd")gradeCmd(reveal);else gradeTab(reveal);}
function finish(frac,msg){
  const q=SES.list[SES.i];SES.cur.done=true;SES.pts+=frac;SES.res.push({id:q.id,frac});
  const s=STATS[q.id]||{n:0,ok:0};s.n++;if(frac>=1)s.ok++;s.last=frac>=1?1:0;s.t=Date.now();STATS[q.id]=s;
  const dk=dayKey();DAYS[dk]=(DAYS[dk]||0)+1;
  DIRTY.add(q.id);saveLocal();schedulePush();
  const cls=frac>=1?"ok":frac>0?"part":"ko";
  $("#fb").innerHTML=`<div class="fb ${cls}"><b>${msg}</b>${q.x?`<p>💡 ${q.x}</p>`:""}</div>`;
  const last=SES.i===SES.list.length-1;
  $("#acts").innerHTML=`<span class="hint">Entrée ↵ pour continuer</span><button class="btn pri" data-act="next" id="nextBtn">${last?"Voir le bilan":"Question suivante →"}</button>`;
  $("#qscore").textContent=fmtPts(SES.pts)+" pt";
  const fb=$("#acts");if(fb.getBoundingClientRect().bottom>innerHeight)fb.scrollIntoView({block:"end",behavior:"smooth"});
}
function next(){if(SES.i<SES.list.length-1){SES.i++;renderQ();}else renderEnd();}

/* ---------- Bilan ---------- */
function answerHtml(q){
  const x=q.x?`<p>💡 ${q.x}</p>`:"";
  if(q.t==="qcm"){const good=Array.isArray(q.a)?q.a:[q.a||0];return `<ul>${good.map(i=>`<li>${esc(q.o[i])}</li>`).join("")}</ul>${x}`;}
  if(q.t==="cmd")return `<pre class="ans">${q.lines.map(l=>esc((l.l?(q.m==="cisco"?"! ":"# ")+l.l+"\n":"")+(l.p?l.p+" ":"")+l.a[0])).join("\n")}</pre>${x}`;
  return `<div class="twrap"><table class="fill small"><thead><tr>${q.h.map(h=>`<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${q.r.map(row=>`<tr>${row.map((c,ci)=>typeof c==="string"?`<td class="fx" data-h="${esc(q.h[ci])}">${esc(c)}</td>`:`<td class="sv" data-h="${esc(q.h[ci])}">${esc(c.v!==undefined?c.v:c.a[0])}</td>`).join("")}</tr>`).join("")}</tbody></table></div>${x}`;
}
function renderEnd(){
  VIEW="end";SES.cur=null;window.scrollTo(0,0);
  const r=SES.res,tot=r.length,pts=r.reduce((a,b)=>a+b.frac,0),pc=tot?Math.round(pts/tot*100):0;
  if(tot&&!SES.logged){SES.logged=true;HIST.push({t:Date.now(),q:tot,p:Math.round(pts*10)/10,l:SES.label});HIST=HIST.slice(-40);saveLocal();schedulePush(300);}
  const errs=r.filter(x=>x.frac<1).map(x=>BYID[x.id]);SES.errs=errs;
  const msg=pc>=90?"Excellent, c'est maîtrisé !":pc>=70?"Bien joué, encore un petit effort.":pc>=50?"En bonne voie : revois les erreurs ci-dessous.":"Courage : refais les erreurs tout de suite, ça rentre vite.";
  app.innerHTML=`<section class="end"><div class="ring big" style="--p:${pc}"><b>${pc} %</b><span>${fmtPts(pts)} / ${tot} pt</span></div><h1>${msg}</h1>
  <div class="end-acts">${errs.length?`<button class="btn warn" data-act="redo">Refaire ${errs.length>1?"les "+errs.length+" erreurs":"l'erreur"}</button>`:""}<button class="btn pri" data-act="again">Nouvelle session</button><button class="btn ghost" data-act="lb">Classement</button><button class="btn ghost" data-act="home">Accueil</button></div></section>
  ${errs.length?`<section class="panel"><h2>À revoir</h2><div class="errs">${errs.map(q=>`<details class="err"><summary><span class="b t-${q.t}">${TYPES[q.t].label}</span><span class="b" style="--c:${TH[q.th].color}">${TH[q.th].name}</span><span class="eq">${esc(stripTags(q.q))}</span></summary><div class="ea">${answerHtml(q)}</div></details>`).join("")}</div></section>`:""}`;
}

/* ---------- Évènements ---------- */
function resetAll(){
  STATS={};DAYS={};HIST=[];DIRTY.clear();pend=false;saveLocal();renderHome();
  if(!DB||!ME)return;
  const k=ME.k,full=fullPayload(),sum=summary();setSync("pend");
  queue(async()=>{
    try{await dbSend("p/"+k,"PUT",full);await dbSend("s/"+k,"PUT",sum);}
    catch(e){if(ME&&ME.k===k){needFull=true;pend=true;retryLater(k);}return;}
    if(ME&&ME.k===k){LB=null;setSync("ok");}
  });
}
function leaveSession(go){if(VIEW==="session"&&SES&&SES.res.length)ask("Quitter la session en cours ?","Quitter",go);else go();}
document.addEventListener("click",e=>{
  const b=e.target.closest("[data-act]");if(!b||b.disabled||!document.body.contains(b))return;
  const a=b.dataset.act,k=b.dataset.k;
  switch(a){
    case "tabk":{const i=LASTTIN&&app.contains(LASTTIN)?LASTTIN:app.querySelector(".tin");if(i&&!i.readOnly){i.focus({preventScroll:true});doTab(i);}break;}
    case "type":toggle(PREFS.types,k);b.classList.toggle("on");savePrefs();updAvail();break;
    case "theme":toggle(PREFS.themes,k);b.classList.toggle("on");savePrefs();updAvail();break;
    case "allth":PREFS.themes=PREFS.themes.length===THEMES.length?[]:THEMES.map(t=>t[0]);savePrefs();renderHome(true);break;
    case "n":PREFS.n=k==="all"?"all":+k;savePrefs();app.querySelectorAll('[data-act="n"]').forEach(x=>x.classList.toggle("on",x===b));updAvail();break;
    case "start":startSession(poolFor(PREFS.types,PREFS.themes,PREFS.review),PREFS.n,customLabel());break;
    case "quick":startSession(poolFor([k],THEMES.map(t=>t[0]),false),20,TYPES[k].long);break;
    case "review":startSession(reviewList(),"all","Erreurs à revoir");break;
    case "reset":ask("Effacer toute ta progression (ici et dans le classement) ?","Effacer",resetAll);break;
    case "opt":pickOpt(+k);break;
    case "validate":validate(false);break;
    case "reveal":validate(true);break;
    case "next":next();break;
    case "quit":if(SES&&SES.res.length)renderEnd();else renderHome();break;
    case "redo":startSession(SES.errs,"all","Erreurs de la session");break;
    case "again":startSession(SES.src,SES.n,SES.label);break;
    case "home":renderHome();break;
    case "lb":leaveSession(()=>renderLB(true));break;
    case "lbsort":LBSORT=k;renderLB();break;
    case "player":leaveSession(()=>renderPlayer(k));break;
    case "me":if(ME)leaveSession(()=>renderPlayer(ME.k));break;
    case "switch":leaveSession(()=>ask("Changer de joueur ? Ta progression reste enregistrée sous « "+ME.n+" ».","Changer",logout));break;
    case "pick":login(k);break;
  }
});
app.addEventListener("focusin",e=>{if(e.target.classList.contains("tin"))LASTTIN=e.target;});
app.addEventListener("input",e=>{if(e.target.classList.contains("tin")){const b=$("#tc"+e.target.dataset.k);if(b)b.textContent="";}});
document.addEventListener("mousedown",e=>{if(e.target.closest(".tabk"))e.preventDefault();});
app.addEventListener("change",e=>{if(e.target.id==="revOnly"){PREFS.review=e.target.checked;savePrefs();updAvail();}});
document.addEventListener("keydown",e=>{
  if(document.querySelector(".ask")||!SES||!SES.cur||e.altKey||e.ctrlKey||e.metaKey)return;
  const t=e.target,tag=t.tagName,enter=e.key==="Enter"||e.keyCode===13;
  const q=SES.list[SES.i];
  if(SES.cur.done){if(enter&&tag!=="BUTTON"){e.preventDefault();next();}return;}
  if(e.key==="Tab"&&!e.shiftKey&&t.classList&&t.classList.contains("tin")){if(t.value.trim()){e.preventDefault();doTab(t);}return;}
  if(enter){
    if(tag==="BUTTON")return;
    e.preventDefault();
    if(t.classList&&(t.classList.contains("tin")||t.dataset.ri!==undefined)){
      const all=[...app.querySelectorAll(q.t==="cmd"?".tin":"[data-ri]")];const i=all.indexOf(t);
      if(i>=0&&i<all.length-1){all[i+1].focus();return;}
    }
    if(q.t!=="qcm"||SES.cur.multi)validate(false);
    return;
  }
  if(q.t==="qcm"&&tag!=="INPUT"&&/^[1-6]$/.test(e.key))pickOpt(+e.key-1);
});
function ask(msg,yes,cb){const d=document.createElement("div");d.className="ask";d.innerHTML='<div role="dialog" aria-modal="true"><p>'+esc(msg)+'</p><div class="row"><button class="btn ghost" data-a="no">Annuler</button><button class="btn warn" data-a="yes">'+esc(yes)+'</button></div></div>';document.body.appendChild(d);const kd=e=>{if(e.key==="Escape"){e.stopPropagation();close();}};const close=()=>{d.remove();document.removeEventListener("keydown",kd,true);};document.addEventListener("keydown",kd,true);d.addEventListener("click",e=>{const a=e.target.closest("[data-a]");if(e.target===d||(a&&a.dataset.a==="no"))close();else if(a){close();cb();}});d.querySelector('[data-a="yes"]').focus();}
$("#brand").addEventListener("click",()=>leaveSession(renderHome));
const darkBtn=$("#darkBtn");
function setDark(d,keep){document.body.classList.toggle("dark",d);darkBtn.textContent=d?"☀️":"🌙";if(keep!==false)save(LS.dark,d);}
const sysDark=()=>{const t=document.documentElement.dataset.theme;return t==="dark"?true:t==="light"?false:matchMedia("(prefers-color-scheme: dark)").matches;};
darkBtn.addEventListener("click",()=>setDark(!document.body.classList.contains("dark")));
setDark(load(LS.dark,null)??sysDark(),false);
const themeObs=new MutationObserver(()=>{if(load(LS.dark,null)===null)setDark(sysDark(),false);});themeObs.observe(document.documentElement,{attributes:true,attributeFilter:["data-theme"]});

if(ME&&keyOf(ME.n)){loadLocal(ME.k);updHeader();renderHome();syncAll();}
else{ME=null;updHeader();renderLogin();}
