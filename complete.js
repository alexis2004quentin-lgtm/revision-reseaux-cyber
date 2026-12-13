/* ===== Complétion par Tab, façon Cisco IOS : on complète le mot en cours, jamais les valeurs (IP, VLAN, noms) ===== */
const IOS_EXTRA={
  ">":["enable","ping <v>","traceroute <v>","show version","exit"],
  "#":["configure terminal","show running-config","show startup-config","show ip route","show ip interface brief","show interfaces","show vlan brief","show interfaces trunk","show mac address-table","show arp","show ip arp","show cdp neighbors","show version","show spanning-tree","copy running-config startup-config","write memory","ping <v>","traceroute <v>","clear mac address-table dynamic","reload","disable","exit"],
  "(config)#":["hostname <v>","interface <if>","interface range <if>","interface vlan <v>","vlan <v>","ip route <v> <v> <v>","ip routing","no ip domain-lookup","ip domain-name <v>","ip dhcp pool <v>","ip dhcp excluded-address <v> <v>","enable secret <v>","username <v> secret <v>","line console <v>","line vty <v> <v>","service password-encryption","banner motd <v>","router ospf <v>","router rip","spanning-tree mode rapid-pvst","monitor session <v> source interface <if> both","monitor session <v> destination interface <if>","end","exit"],
  "(config-if)#":["ip address <v> <v>","ip helper-address <v>","no shutdown","shutdown","description <v>","switchport mode access","switchport mode trunk","switchport access vlan <v>","switchport voice vlan <v>","switchport trunk native vlan <v>","switchport trunk allowed vlan <v>","switchport trunk encapsulation dot1q","switchport nonegotiate","switchport port-security","no switchport","spanning-tree portfast","speed auto","duplex auto","duplex full","clock rate <v>","end","exit"],
  "(config-subif)#":["encapsulation dot1Q <v>","ip address <v> <v>","description <v>","no shutdown","shutdown","end","exit"],
  "(config-vlan)#":["name <v>","end","exit"],
  "(config-line)#":["password <v>","login","login local","transport input ssh","exec-timeout <v> <v>","logging synchronous","end","exit"],
  "(config-router)#":["network <v>","network <v> <v> area <v>","version 2","no auto-summary","passive-interface <if>","end","exit"],
  "(dhcp-config)#":["network <v> <v>","default-router <v>","dns-server <v>","end","exit"]
};
const IOS_IF=["GigabitEthernet","FastEthernet","Serial","Loopback"];
const IOS_VALUE_AFTER=new Set(["name","hostname","description","secret","password","motd","domain-name","pool","username"]);

function iosMode(p){
  const m=String(p||"").match(/(\([a-z0-9-]+\))?[#>]\s*$/i);
  if(!m)return null;
  const k=((m[1]||"")+m[0].trim().slice(-1)).toLowerCase();
  return k==="(config-if-range)#"?"(config-if)#":k;
}
/* Classe un mot d'une commande de référence : mot-clé, interface ou valeur */
function iosKind(tok,prev){
  if(prev&&IOS_VALUE_AFTER.has(prev))return "<v>";
  if(tok==="<v>"||tok==="<if>")return tok;
  if(/^[a-z]+\d+\/\d/i.test(tok)||/^(gi|fa|se|g|f|s)\d/i.test(tok))return "<if>";
  if(/^[a-z][a-z0-9-]*$/i.test(tok)&&!(tok===tok.toUpperCase()&&/[A-Z]/.test(tok)))return tok.toLowerCase();
  return "<v>";
}
let IOS_TRIES=null;
function iosTries(){
  if(IOS_TRIES)return IOS_TRIES;
  const T={};
  const add=(mode,cmd)=>{
    let n=T[mode]||(T[mode]={k:new Map()});let prev=null;
    for(const tok of cmd.split(" ").filter(Boolean)){
      const key=iosKind(tok,prev);
      if(!n.k.has(key))n.k.set(key,{k:new Map(),d:key.startsWith("<")?key:tok});
      n=n.k.get(key);prev=key;
    }
  };
  for(const m in IOS_EXTRA)IOS_EXTRA[m].forEach(c=>add(m,c));
  (typeof CMD!=="undefined"?CMD:[]).filter(q=>q.m==="cisco").forEach(q=>q.lines.forEach(l=>{const m=iosMode(l.p);if(m)add(m,l.a[0]);}));
  return IOS_TRIES=T;
}
function iosStep(n,tok){
  const t=tok.toLowerCase();
  if(n.k.has(t))return n.k.get(t);
  if(/^[a-z][a-z0-9-]*$/.test(t)){
    const c=[...n.k.keys()].filter(k=>!k.startsWith("<")&&k.startsWith(t));
    if(c.length===1)return n.k.get(c[0]);
    if(c.length>1)return null;
  }
  if(n.k.has("<if>")&&(/^[a-z]+\d/.test(t)||/^\d+\/\d/.test(t)))return n.k.get("<if>");
  if(n.k.has("<v>"))return n.k.get("<v>");
  if(n.k.has("<if>"))return n.k.get("<if>");
  return null;
}
function iosCandidates(prompt,before){
  const T=iosTries();let mode=iosMode(prompt);
  const m=before.match(/(\S*)$/),word=m[1];
  let prevToks=before.slice(0,before.length-word.length)
    .replace(/\b(gigabitethernet|fastethernet|serial|loopback|gig|gi|g|fa|f|se|s|lo)\s+(\d)/gi,"$1$2")
    .split(" ").filter(Boolean);
  if(prevToks[0]&&prevToks[0].toLowerCase()==="do"&&mode!=="#"&&mode!==">"){prevToks=prevToks.slice(1);mode="#";}
  const walk=(root,toks)=>{let n=root;for(const t of toks){n=n&&iosStep(n,t);if(!n)return null;}return n;};
  const root=T[mode];
  let node=root&&walk(root,prevToks);
  if(!node&&root&&prevToks[0]&&"no".startsWith(prevToks[0].toLowerCase())&&prevToks[0].length>=2)node=walk(root,prevToks.slice(1));
  let cands=[];
  if(node){
    for(const [k,v] of node.k)if(!k.startsWith("<"))cands.push(v.d);
    if(node.k.has("<if>"))cands.push(...IOS_IF);
    if(!prevToks.length&&mode!=="#"&&mode!==">")cands.push("no","do");
  }else{
    const all=new Set();const rec=n=>{for(const [k,v] of n.k){if(!k.startsWith("<"))all.add(v.d);rec(v);}};
    (root?[root]:Object.values(T)).forEach(rec);cands=[...all];
  }
  return {word,cands,sep:" "};
}

/* --- Terminal Linux : programmes, options et valeurs connues --- */
const LX_CHAINS=["INPUT","OUTPUT","FORWARD","PREROUTING","POSTROUTING"];
const LX_COMP={
  progs:["iptables","snort","nmap","wget","nslookup","grep","sudo","ping","traceroute","tcpdump","cat","nano","systemctl","ip","ss"],
  paths:["/etc/rc.local","/etc/snort/snort.conf","/etc/snort/rules/","/etc/snort/rules/local.rules","/var/log/snort","/var/log/snort/alert"],
  opts:{
    iptables:["-A","-I","-D","-R","-P","-F","-L","-Z","-N","-X","-t","-i","-o","-s","-d","-p","-m","-j","-n","-v","--dport","--sport","--dports","--sports","--ctstate","--state","--line-numbers","--to-destination","--to-source","--gateway","--icmp-type","--reject-with","--log-prefix"],
    snort:["-A","-c","-i","-l","-q","-v","-T","-d","-e"],
    nmap:["-sS","-sT","-sU","-sV","-sn","-p","-O","-Pn","-A","-v"],
    wget:["-T","-t","-O","-q"],
    grep:["-r","-R","-n","-i","-v","-l","-E"],
    nslookup:["-type="],
    tcpdump:["-i","-n","-v","-w","-r"],
    ping:["-c","-t"]
  },
  vals:{
    iptables:{"-A":LX_CHAINS,"-I":LX_CHAINS,"-D":LX_CHAINS,"-R":LX_CHAINS,"-P":LX_CHAINS,"-F":LX_CHAINS,"-L":LX_CHAINS,"-Z":LX_CHAINS,"-t":["filter","nat","mangle","raw"],"-p":["tcp","udp","icmp","all"],"-m":["conntrack","state","multiport","tcp","udp","icmp","limit","comment"],"-j":["ACCEPT","DROP","REJECT","LOG","NFLOG","DNAT","SNAT","MASQUERADE","TEE","RETURN"],"--ctstate":["NEW","ESTABLISHED","RELATED","INVALID"],"--state":["NEW","ESTABLISHED","RELATED","INVALID"],"-i":["eth0","eth1","eth2","lo"],"-o":["eth0","eth1","eth2","lo"]},
    snort:{"-A":["console","fast","full","none"],"-i":["eth0","eth1","eth2"],"-c":["/etc/snort/snort.conf"],"-l":["/var/log/snort"]},
    nslookup:{"-type":["A","AAAA","MX","NS","PTR","CNAME","TXT","SOA"]},
    tcpdump:{"-i":["eth0","eth1","eth2","any"]}
  }
};
function lxCandidates(before){
  const m=before.match(/(\S*)$/),tok=m[1];
  const toks=before.slice(0,before.length-tok.length).split(" ").filter(Boolean);
  while(toks[0]==="sudo")toks.shift();
  const prog=toks[0];
  /* mot courant : après la dernière virgule ou le dernier « = » (ESTABLISHED,REL / -type=M) */
  const cut=Math.max(tok.lastIndexOf(","),tok.lastIndexOf("="));
  const word=tok.slice(cut+1),head=tok.slice(0,cut+1);
  if(!prog)return {word:tok,cands:LX_COMP.progs.concat(LX_COMP.paths),sep:" "};
  if(word.startsWith("/"))return {word,cands:LX_COMP.paths,sep:" "};
  const V=LX_COMP.vals[prog]||{};
  if(head.endsWith("=")&&V[head.slice(0,-1)])return {word,cands:V[head.slice(0,-1)],sep:" "};
  if(head.endsWith(",")){const p=toks[toks.length-1];if(V[p])return {word,cands:V[p],sep:" "};}
  if(word.startsWith("-"))return {word,cands:LX_COMP.opts[prog]||[],sep:/=$/.test(word)?"":" "};
  const p=toks[toks.length-1],pp=toks[toks.length-2];
  if(prog==="iptables"&&pp==="-P"&&LX_CHAINS.includes(p))return {word,cands:["ACCEPT","DROP"],sep:" "};
  if(V[p])return {word,cands:V[p],sep:" "};
  return {word,cands:[],sep:" "};
}

/* --- Règle Snort --- */
const SN_HEAD=[["alert","log","pass","drop","reject"],["tcp","udp","icmp","ip"],["any","$HOME_NET","$EXTERNAL_NET","$HTTP_SERVERS","$DNS_SERVERS"],["any","$HTTP_PORTS"],["->","<>"],["any","$HOME_NET","$EXTERNAL_NET","$HTTP_SERVERS","$DNS_SERVERS"],["any","$HTTP_PORTS"]];
const SN_OPTS=["msg:","content:","nocase;","sid:","rev:","flags:","flow:","classtype:","priority:","dsize:","itype:","icode:","offset:","depth:","pcre:","reference:","threshold:"];
const SN_VALS={"flow":["to_server","to_client","from_server","from_client","established","stateless"],"classtype":["attempted-recon","attempted-admin","policy-violation","trojan-activity","web-application-attack","misc-activity","bad-unknown"]};
function snCandidates(before){
  const opened=(before.match(/\(/g)||[]).length>(before.match(/\)/g)||[]).length;
  if(!opened){
    const m=before.match(/(\S*)$/),word=m[1];
    const pos=before.slice(0,before.length-word.length).split(/\s+/).filter(Boolean).length;
    return {word,cands:SN_HEAD[pos]||[],sep:" "};
  }
  const m=before.match(/([^\s(;:,]*)$/),word=m[1];
  const rest=before.slice(0,before.length-word.length);
  const o=rest.match(/([a-z_]+):[^;]*$/i);
  if(o&&/[:,]\s*$/.test(rest))return {word,cands:SN_VALS[o[1].toLowerCase()]||[],sep:""};
  if(o)return {word,cands:[],sep:""};
  return {word,cands:SN_OPTS,sep:""};
}

/* Point d'entrée : renvoie le mot à remplacer, son remplacement et la liste des possibilités */
function tabComplete(mode,prompt,before){
  const r=mode==="cisco"?iosCandidates(prompt,before):mode==="linux"?lxCandidates(before):snCandidates(before);
  const w=r.word,lw=w.toLowerCase();
  const seen=new Set(),list=[];
  for(const c of r.cands){const lc=c.toLowerCase();if(lc.startsWith(lw)&&!seen.has(lc)){seen.add(lc);list.push(c);}}
  const out={start:before.length-w.length,word:w,list,text:null,unique:false};
  if(!w)return out;
  if(list.length===1){out.unique=true;const c=list[0];out.text=c+(/[:;=\/]$/.test(c)||r.sep===""?"":r.sep);return out;}
  if(list.length>1){
    let lcp=list[0];for(const c of list)while(!c.toLowerCase().startsWith(lcp.toLowerCase()))lcp=lcp.slice(0,-1);
    if(lcp.length>w.length)out.text=lcp;
  }
  return out;
}
if(typeof module!=="undefined")module.exports={tabComplete,iosMode};
