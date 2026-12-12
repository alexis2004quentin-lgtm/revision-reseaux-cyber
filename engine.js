/* ===== Moteur de correction ===== */
function stripAccents(s){return String(s).normalize('NFD').replace(/[̀-ͯ]/g,'');}
function fixQuotes(s){return String(s).replace(/[‘’‚′´`]/g,"'").replace(/[“”„«»″]/g,'"');}
function hasSmartQuotes(s){return /[‘’“”«»]/.test(s);}
function squish(s){return String(s).replace(/[\s ]+/g,' ').trim();}
function hashStr(s){let h=5381;for(let i=0;i<s.length;i++){h=((h<<5)+h+s.charCodeAt(i))|0;}return (h>>>0).toString(36);}
function shuffle(a){a=a.slice();for(let i=a.length-1;i>0;i--){const j=Math.floor(Math.random()*(i+1));[a[i],a[j]]=[a[j],a[i]];}return a;}

/* --- Cases de tableau --- */
function normCell(s){
  s=stripAccents(fixQuotes(s)).toLowerCase();
  s=s.replace(/(\d)\s*(?:–|—|->|→|-)\s*(\d)/g,'$1-$2').replace(/(\d)\s+a\s+(\d)/g,'$1-$2');
  s=s.replace(/([a-z])-([a-z])/g,'$1$2');
  s=s.replace(/[\s ]+/g,'').replace(/[.;,]+$/,'').replace(/^\//,'');
  return s;
}
function cellOk(val,answers){const v=normCell(val);if(!v)return false;return answers.some(a=>normCell(a)===v);}

/* --- Cisco IOS --- */
function ciscoNorm(s){
  s=squish(fixQuotes(s)).toLowerCase();
  s=s.replace(/^[a-z0-9_-]+(\([a-z0-9-]+\))?#\s*/,'');
  s=s.replace(/\s*-\s*/g,'-').replace(/\s*,\s*/g,',');
  s=s.replace(/\bvlan(\d+)/g,'vlan $1');
  s=s.replace(/\b(?:gigabitethernet|gigabit|gig|gi|g)\s*(\d+\/\d+(?:\/\d+)?(?:\.\d+)?)/g,'gi$1');
  s=s.replace(/\b(?:fastethernet|fast|fa|f)\s*(\d+\/\d+(?:\/\d+)?(?:\.\d+)?)/g,'fa$1');
  s=s.replace(/\b(?:serial|ser|se|s)\s*(\d+\/\d+(?:\/\d+)?(?:\.\d+)?)/g,'se$1');
  return s.split(' ').filter(Boolean);
}
function ciscoMatch(u,e){
  const a=ciscoNorm(u),b=ciscoNorm(e);
  if(!a.length||a.length!==b.length)return {ok:false};
  for(let i=0;i<b.length;i++){
    const x=a[i],y=b[i];
    if(x===y)continue;
    if(/^[a-z][a-z-]*$/.test(y)&&/^[a-z][a-z-]*$/.test(x)&&x.length>=2&&y.startsWith(x))continue;
    return {ok:false};
  }
  return {ok:true};
}

/* --- Commandes Linux (iptables, snort, wget, grep, nmap) --- */
const LX_SYN={'--append':'-A','--insert':'-I','--delete':'-D','--policy':'-P','--table':'-t','--in-interface':'-i','--out-interface':'-o','--source':'-s','--src':'-s','--destination':'-d','--dst':'-d','--protocol':'-p','--match':'-m','--jump':'-j','--list':'-L','--numeric':'-n','--verbose':'-v','--flush':'-F','--zero':'-Z','--destination-port':'--dport','--source-port':'--sport','--destination-ports':'--dports','--source-ports':'--sports','--state':'--ctstate'};
const LX_ARITY={
  iptables:{'-A':1,'-I':1,'-D':1,'-P':2,'-t':1,'-i':1,'-o':1,'-s':1,'-d':1,'-p':1,'-m':1,'-j':1,'--dport':1,'--sport':1,'--dports':1,'--sports':1,'--ctstate':1,'--gateway':1,'--to-destination':1,'--to-source':1,'-L':0,'-n':0,'-v':0,'-F':0,'-Z':0,'--line-numbers':0},
  snort:{'-A':1,'-c':1,'-i':1,'-l':1,'-q':0,'-v':0,'-T':0,'-d':0,'-e':0},
  wget:{'-T':1,'-t':1,'-O':1},
  grep:{'-r':0,'-n':0,'-i':0,'-R':0,'-E':0},
  nmap:{'-p':1}
};
function lxParse(s,ci){
  s=squish(fixQuotes(s));
  if(ci)s=s.toLowerCase();
  s=s.replace(/^\S*[$#]\s+/,'');
  let t=s.split(' ').filter(Boolean);
  while(t[0]==='sudo')t.shift();
  if((t[0]==='sh'||t[0]==='bash')&&t.length===2)t.shift();
  t=t.map(x=>x.replace(/["']/g,'')).filter(Boolean);
  if(!t.length)return null;
  const prog=t[0];let ar=LX_ARITY[prog]||{};
  if(ci){const l={};for(const k in ar){const lk=k.toLowerCase();l[lk]=Math.max(l[lk]||0,ar[k]);}ar=l;}
  const toks=[];
  for(const x0 of t.slice(1)){
    const x=LX_SYN[x0]||x0;
    if(/^-[a-zA-Z]{2,}$/.test(x)&&!(x in ar)&&[...x.slice(1)].every(c=>ar['-'+c]===0))toks.push(...[...x.slice(1)].map(c=>'-'+c));
    else toks.push(x);
  }
  const groups=[],pos=[];
  for(let i=0;i<toks.length;i++){
    const x=toks[i];
    if(/^--?[a-zA-Z]/.test(x)){const k=ar[x]!==undefined?ar[x]:0;groups.push([x,...toks.slice(i+1,i+1+k)]);i+=k;}
    else pos.push(x);
  }
  groups.forEach(g=>{
    if(['--ctstate','--dports','--sports'].includes(g[0])&&g[1])g[1]=g[1].split(',').filter(Boolean).map(v=>g[0]==='--ctstate'?v.toUpperCase():v).sort().join(',');
    if(g[0]==='-m'&&g[1]==='state')g[1]='conntrack';
    for(let j=1;j<g.length;j++)g[j]=g[j].replace(/(.)\/$/,'$1');
  });
  const gs=groups.filter(g=>!(g[0]==='-t'&&g[1]==='filter')).map(g=>g.join(' ')).sort();
  return {prog,gs,pos:pos.map(v=>v.replace(/(.)\/$/,'$1'))};
}
function lxMatch(u,e){
  const a=lxParse(u),b=lxParse(e);
  if(!a||!b)return {ok:false};
  const eq=(A,B)=>A.prog===B.prog&&A.gs.join('|')===B.gs.join('|')&&A.pos.join('|')===B.pos.join('|');
  if(eq(a,b))return {ok:true};
  const la=lxParse(u,true),lb=lxParse(e,true);
  if(la&&lb&&eq(la,lb))return {ok:true,warn:'Attention à la casse : iptables distingue majuscules et minuscules (FORWARD, ACCEPT, -A, -P…).'};
  return {ok:false};
}

/* --- Règles Snort --- */
function snParse(s){
  s=squish(fixQuotes(s));
  const m=s.match(/^(\w+)\s+(\w+)\s+(\S+)\s+(\S+)\s*(->|<>)\s*(\S+)\s+(\S+)\s*\((.*)\)\s*$/);
  if(!m)return null;
  const head=[m[1],m[2],m[3],m[4],m[5],m[6],m[7]].map(x=>x.toLowerCase()).join(' ');
  const body=m[8].trim();
  const opts=body.split(';').map(x=>x.trim()).filter(Boolean).map(o=>{
    const i=o.indexOf(':');
    const k=(i<0?o:o.slice(0,i)).trim().toLowerCase();
    let v=i<0?'':o.slice(i+1).trim().replace(/^"(.*)"$/,'$1').toLowerCase();
    if(k==='sid'||k==='rev')v=String(parseInt(v,10));
    return k+':'+v;
  }).sort();
  return {head,opts,semi:/;$/.test(body)};
}
function snMatch(u,e){
  const a=snParse(u),b=snParse(e);
  if(!a||!b)return {ok:false};
  if(a.head!==b.head||a.opts.join('|')!==b.opts.join('|'))return {ok:false};
  if(!a.semi)return {ok:false,warn:'Presque : il manque le « ; » juste avant la parenthèse fermante.'};
  if(hasSmartQuotes(u))return {ok:true,warn:'Dans le vrai fichier local.rules, utilise des guillemets droits (") et non typographiques.'};
  return {ok:true};
}

function cmdMatch(mode,user,answers){
  const f=mode==='linux'?lxMatch:mode==='snort'?snMatch:ciscoMatch;
  let best={ok:false};
  for(const a of answers){const r=f(user,a);if(r.ok)return r;if(r.warn&&!best.warn)best=r;}
  return best;
}

if(typeof module!=='undefined')module.exports={normCell,cellOk,ciscoNorm,ciscoMatch,lxParse,lxMatch,snParse,snMatch,cmdMatch,hashStr,shuffle};

