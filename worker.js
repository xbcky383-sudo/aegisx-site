const BOTS=["kawaii","atlantis","mochi"];
const SESSION_COOKIE="aegisx_session";
const STATE_COOKIE="aegisx_oauth_state";
const SESSION_TTL=7*24*60*60;
const ADMIN_PERMISSION=8n;
const DEFAULT_ADMIN_ID="1390651141024649237";
const TICKET_CATEGORIES=["general","kawaii","atlantis","mochi","account","other"];
const TICKET_INDEX_KEY="ticket:index";
const TICKET_INDEX_MAX=500;
const TICKET_MESSAGES_MAX=100;

function authConfigured(env){
 return Boolean(env.DISCORD_CLIENT_ID&&env.DISCORD_CLIENT_SECRET&&env.SESSION_SECRET&&String(env.SESSION_SECRET).length>=16);
}
function b64url(bytes){
 let s="";const b=new Uint8Array(bytes);
 for(let i=0;i<b.length;i+=0x8000)s+=String.fromCharCode.apply(null,b.subarray(i,i+0x8000));
 return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
function b64urlDecode(str){
 const s=str.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-str.length%4)%4);
 const bin=atob(s);const out=new Uint8Array(bin.length);
 for(let i=0;i<bin.length;i++)out[i]=bin.charCodeAt(i);
 return out;
}
async function hmac(secret,data){
 const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 return b64url(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(data)));
}
function timingSafeEqual(a,b){
 if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;
 let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);
 return diff===0;
}
function cookieValue(req,name){
 const raw=req.headers.get("cookie")||"";
 for(const part of raw.split(";")){
  const i=part.indexOf("=");if(i<0)continue;
  if(part.slice(0,i).trim()===name)return part.slice(i+1).trim();
 }
 return null;
}
function cookie(name,value,maxAge,path){
 return name+"="+value+"; Path="+path+"; Max-Age="+maxAge+"; HttpOnly; Secure; SameSite=Lax";
}
function redirect(location,cookies){
 const h=new Headers({location,"cache-control":"no-store"});
 (cookies||[]).forEach(c=>h.append("set-cookie",c));
 return new Response(null,{status:302,headers:h});
}
function jsonNoStore(data,status){
 return Response.json(data,{status:status||200,headers:{"cache-control":"no-store"}});
}
async function makeSession(env,payload){
 const body=b64url(new TextEncoder().encode(JSON.stringify(payload)));
 return body+"."+await hmac(env.SESSION_SECRET,body);
}
async function readSession(req,env){
 if(!authConfigured(env))return null;
 const raw=cookieValue(req,SESSION_COOKIE);
 if(!raw)return null;
 const dot=raw.lastIndexOf(".");if(dot<=0)return null;
 const body=raw.slice(0,dot),sig=raw.slice(dot+1);
 if(!timingSafeEqual(sig,await hmac(env.SESSION_SECRET,body)))return null;
 try{
  const payload=JSON.parse(new TextDecoder().decode(b64urlDecode(body)));
  if(!payload||!payload.user||!payload.exp||payload.exp<Date.now())return null;
  return payload;
 }catch{return null;}
}
function cleanId(v){return typeof v==="string"&&/^\d{5,25}$/.test(v)?v:null;}
function cleanHash(v){return typeof v==="string"&&/^[A-Za-z0-9_]{5,64}$/.test(v)?v:null;}
function cleanText(v,max){return typeof v==="string"?v.slice(0,max):"";}

async function handleAuth(req,env,u){
 const origin=u.origin;
 if(u.pathname==="/auth/me"&&req.method==="GET"){
  if(!authConfigured(env))return jsonNoStore({configured:false,authenticated:false});
  const s=await readSession(req,env);
  if(!s)return jsonNoStore({configured:true,authenticated:false},401);
  return jsonNoStore({configured:true,authenticated:true,user:s.user,guilds:s.guilds||[],expires_at:s.exp});
 }
 if(u.pathname==="/auth/login"&&req.method==="GET"){
  if(!(await ipRateLimit(env,req,"auth-login",30,60*60*1000)))
   return jsonNoStore({ok:false,error:"rate_limited"},429);
  if(!authConfigured(env))return redirect(origin+"/dashboard?auth=not_configured");
  const state=b64url(crypto.getRandomValues(new Uint8Array(32)));
  const next=u.searchParams.get("next")==="/support"?"/support":"/dashboard";
  const q=new URLSearchParams({
   client_id:String(env.DISCORD_CLIENT_ID),
   redirect_uri:origin+"/auth/callback",
   response_type:"code",
   scope:"identify guilds",
   state
  });
  return redirect("https://discord.com/oauth2/authorize?"+q.toString(),
   [cookie(STATE_COOKIE,state,600,"/auth"),cookie("aegisx_auth_next",next,600,"/auth")]);
 }
 if(u.pathname==="/auth/callback"&&req.method==="GET"){
  if(!(await ipRateLimit(env,req,"auth-callback",30,60*60*1000)))
   return jsonNoStore({ok:false,error:"rate_limited"},429);
  const clearState=cookie(STATE_COOKIE,"",0,"/auth");
  const next=cookieValue(req,"aegisx_auth_next")==="/support"?"/support":"/dashboard";
  const clearNext=cookie("aegisx_auth_next","",0,"/auth");
  if(!authConfigured(env))return redirect(origin+next+"?auth=not_configured",[clearState,clearNext]);
  const code=u.searchParams.get("code");
  const state=u.searchParams.get("state");
  const saved=cookieValue(req,STATE_COOKIE);
  if(!code||!state||!saved||!timingSafeEqual(state,saved))
   return redirect(origin+next+"?auth=error",[clearState,clearNext]);
  try{
   const tokenRes=await fetch("https://discord.com/api/v10/oauth2/token",{
    method:"POST",
    headers:{"content-type":"application/x-www-form-urlencoded"},
    body:new URLSearchParams({
     client_id:String(env.DISCORD_CLIENT_ID),
     client_secret:String(env.DISCORD_CLIENT_SECRET),
     grant_type:"authorization_code",
     code,
     redirect_uri:origin+"/auth/callback"
    })
   });
   if(!tokenRes.ok)throw new Error("token");
   const token=await tokenRes.json();
   if(!token||!token.access_token)throw new Error("token");
   const auth={authorization:"Bearer "+token.access_token};
   const [userRes,guildsRes]=await Promise.all([
    fetch("https://discord.com/api/v10/users/@me",{headers:auth}),
    fetch("https://discord.com/api/v10/users/@me/guilds",{headers:auth})
   ]);
   if(!userRes.ok||!guildsRes.ok)throw new Error("discord");
   const me=await userRes.json();
   const allGuilds=await guildsRes.json();
   const userId=cleanId(me&&me.id);
   if(!userId)throw new Error("user");
   const guilds=(Array.isArray(allGuilds)?allGuilds:[])
    .filter(g=>{
     if(!g||!cleanId(g.id))return false;
     if(g.owner)return true;
     try{return (BigInt(g.permissions||"0")&ADMIN_PERMISSION)===ADMIN_PERMISSION;}
     catch{return false;}
    })
    .slice(0,15)
    .map(g=>({id:g.id,name:cleanText(g.name,40)||"未命名伺服器",icon:cleanHash(g.icon),owner:Boolean(g.owner)}));
   const payload={
    user:{id:userId,username:cleanText(me.username,64),global_name:cleanText(me.global_name,64),avatar:cleanHash(me.avatar)},
    guilds,
    exp:Date.now()+SESSION_TTL*1000
   };
   const session=await makeSession(env,payload);
   return redirect(origin+next,
    [cookie(SESSION_COOKIE,session,SESSION_TTL,"/"),clearState,clearNext]);
  }catch{
   return redirect(origin+next+"?auth=error",[clearState,clearNext]);
  }
 }
 if(u.pathname==="/auth/logout"){
  if(req.method!=="POST")return jsonNoStore({ok:false},405);
  if(!sameOrigin(req,u))return jsonNoStore({ok:false,error:"bad_origin"},403);
  const h=new Headers({"cache-control":"no-store","content-type":"application/json"});
  h.append("set-cookie",cookie(SESSION_COOKIE,"",0,"/"));
  return new Response(JSON.stringify({ok:true}),{headers:h});
 }
 return jsonNoStore({ok:false},404);
}


function adminIds(env){
 const raw=typeof env.ADMIN_IDS==="string"?env.ADMIN_IDS.split(",").map(s=>s.trim()).filter(s=>cleanId(s)):[];
 return raw.length?raw:[DEFAULT_ADMIN_ID];
}
function isAdmin(env,userId){return adminIds(env).includes(userId);}
function sameOrigin(req,u){
 const origin=req.headers.get("origin");
 if(origin)return origin===u.origin;
 const referer=req.headers.get("referer");
 if(referer){try{return new URL(referer).origin===u.origin;}catch{return false;}}
 const site=req.headers.get("sec-fetch-site");
 return site==="same-origin"||site==="none";
}
async function readBodyText(req,max){
 const len=Number(req.headers.get("content-length")||0);
 if(len>max)return null;
 if(!req.body)return "";
 const reader=req.body.getReader();
 const chunks=[];let total=0;
 try{
  for(;;){
   const {done,value}=await reader.read();
   if(done)break;
   total+=value.byteLength;
   if(total>max){await reader.cancel().catch(()=>{});return null;}
   chunks.push(value);
  }
 }catch{return null;}
 const buf=new Uint8Array(total);let off=0;
 for(const c of chunks){buf.set(c,off);off+=c.byteLength;}
 return new TextDecoder().decode(buf);
}
async function readJson(req){
 const text=await readBodyText(req,16384);
 if(text==null)return null;
 try{return JSON.parse(text);}catch{return null;}
}
function cleanTicketText(v,max){
 if(typeof v!=="string")return "";
 return v.replace(/\r\n?/g,"\n").trim().slice(0,max);
}
async function ticketIndex(env){
 const idx=await env.STATS.get(TICKET_INDEX_KEY,"json").catch(()=>null);
 return Array.isArray(idx)?idx.filter(id=>typeof id==="string"&&/^[A-Za-z0-9_-]{8,64}$/.test(id)).slice(0,TICKET_INDEX_MAX):[];
}
async function saveTicket(env,ticket){
 await env.STATS.put("ticket:"+ticket.id,JSON.stringify(ticket));
}
async function loadTicket(env,id){
 if(!/^[A-Za-z0-9_-]{8,64}$/.test(id||""))return null;
 const ticket=await env.STATS.get("ticket:"+id,"json").catch(()=>null);
 if(!ticket||ticket.id!==id||!cleanId(ticket.owner_id)||!Array.isArray(ticket.messages))return null;
 return ticket;
}
function ticketSummary(ticket){
 const last=ticket.messages[ticket.messages.length-1]||{};
 return {id:ticket.id,category:ticket.category,title:ticket.title,status:ticket.status,
  owner_id:ticket.owner_id,owner_name:ticket.owner_name,owner_username:ticket.owner_username||null,
  owner_avatar:ticket.owner_avatar||null,created_at:ticket.created_at,
  updated_at:ticket.updated_at,message_count:ticket.messages.length,
  last_author_name:last.author_name||null,last_admin:!!last.admin,
  waiting_reply:ticket.status==="open"&&!last.admin};
}
function ticketDetail(ticket){return {...ticketSummary(ticket),messages:ticket.messages};}
async function rateLimit(env,userId,action,limit,windowMs){
 const key="ticket:rate:"+userId+":"+action;
 const now=Date.now();
 const old=await env.STATS.get(key,"json").catch(()=>null);
 const hits=(Array.isArray(old)?old:[]).filter(ts=>Number.isFinite(ts)&&now-ts<windowMs);
 if(hits.length>=limit)return false;
 hits.push(now);
 try{await env.STATS.put(key,JSON.stringify(hits),{expirationTtl:Math.ceil(windowMs/1000)+60});}catch{return true;}
 return true;
}

async function ipRateLimit(env,req,action,limit,windowMs){
 const ip=req.headers.get("cf-connecting-ip")||req.headers.get("x-forwarded-for")||"unknown";
 return rateLimit(env,"ip:"+String(ip).slice(0,64),action,limit,windowMs);
}
const memRate=new Map();
function memRateLimit(req,action,limit,windowMs){
 const ip=req.headers.get("cf-connecting-ip")||req.headers.get("x-forwarded-for")||"unknown";
 const key=action+":"+String(ip).slice(0,64);
 const now=Date.now();
 let hits=memRate.get(key);
 if(!hits){hits=[];memRate.set(key,hits);
  if(memRate.size>5000){for(const [k,v] of memRate){if(!v.length||now-v[v.length-1]>=windowMs)memRate.delete(k);}}}
 while(hits.length&&now-hits[0]>=windowMs)hits.shift();
 if(hits.length>=limit)return false;
 hits.push(now);
 return true;
}
async function handleTickets(req,env,u){
 if(!authConfigured(env))return jsonNoStore({ok:false,error:"not_configured"},503);
 const session=await readSession(req,env);
 const userId=session&&session.user&&cleanId(session.user.id);
 if(!userId)return jsonNoStore({ok:false,error:"unauthorized"},401);
 const admin=isAdmin(env,userId);
 if(req.method!=="GET"&&!sameOrigin(req,u))return jsonNoStore({ok:false,error:"bad_origin"},403);
 if(!memRateLimit(req,"tickets",300,60*60*1000))return jsonNoStore({ok:false,error:"rate_limited"},429);
 if(req.method==="POST"&&!(req.headers.get("content-type")||"").includes("application/json"))
  return jsonNoStore({ok:false,error:"invalid"},400);
 const parts=u.pathname.split("/").filter(Boolean); // api,tickets[,id[,reply|close|delete]]
 if(parts.length===2&&req.method==="GET"){
  const ids=await ticketIndex(env);
  const found=[];
  for(let i=0;i<ids.length&&found.length<100;i+=50){
   const loaded=await Promise.all(ids.slice(i,i+50).map(id=>loadTicket(env,id)));
   for(const t of loaded)if(t&&(admin||t.owner_id===userId))found.push(t);
  }
  const tickets=found.map(ticketSummary)
   .sort((a,b)=>(b.updated_at||0)-(a.updated_at||0)).slice(0,100);
  return jsonNoStore({ok:true,admin,tickets});
 }
 if(parts.length===2&&req.method==="POST"){
  const d=await readJson(req);
  const category=d&&TICKET_CATEGORIES.includes(d.category)?d.category:null;
  const title=cleanTicketText(d&&d.title,80);
  const body=cleanTicketText(d&&d.body,2000);
  if(!category||!title||!body)return jsonNoStore({ok:false,error:"invalid"},400);
  if(!(await rateLimit(env,userId,"create",5,60*60*1000)))
   return jsonNoStore({ok:false,error:"rate_limited"},429);
  const ids=await ticketIndex(env);
  let openMine=0;
  for(let i=0;i<ids.length&&openMine<5;i+=50){
   const loaded=await Promise.all(ids.slice(i,i+50).map(id=>loadTicket(env,id)));
   for(const old of loaded)
    if(old&&old.owner_id===userId&&old.status==="open")openMine++;
  }
  if(openMine>=5)return jsonNoStore({ok:false,error:"too_many_open"},429);
  const now=Date.now();
  const id=b64url(crypto.getRandomValues(new Uint8Array(12)));
  const name=cleanText(session.user.global_name||session.user.username,64)||"Discord 使用者";
  const ticket={id,category,title,status:"open",owner_id:userId,owner_name:name,owner_username:cleanText(session.user.username,64)||null,owner_avatar:cleanHash(session.user.avatar),
   created_at:now,updated_at:now,
   messages:[{author_id:userId,author_name:name,admin:false,body,created_at:now}]};
  await saveTicket(env,ticket);
  await env.STATS.put(TICKET_INDEX_KEY,JSON.stringify([id,...ids.filter(x=>x!==id)].slice(0,TICKET_INDEX_MAX)));
  return jsonNoStore({ok:true,ticket:ticketDetail(ticket)},201);
 }
 if(parts.length>=3){
  const ticket=await loadTicket(env,parts[2]);
  if(!ticket||(!admin&&ticket.owner_id!==userId))
   return jsonNoStore({ok:false,error:"not_found"},404);
  if(parts.length===3&&req.method==="GET")
   return jsonNoStore({ok:true,admin,ticket:ticketDetail(ticket)});
  if(parts.length===4&&parts[3]==="reply"&&req.method==="POST"){
   if(ticket.status!=="open")return jsonNoStore({ok:false,error:"closed"},409);
   if(ticket.messages.length>=TICKET_MESSAGES_MAX)
    return jsonNoStore({ok:false,error:"message_limit"},409);
   const d=await readJson(req);
   const body=cleanTicketText(d&&d.body,2000);
   if(!body)return jsonNoStore({ok:false,error:"invalid"},400);
   if(!(await rateLimit(env,userId,"reply",30,60*60*1000)))
    return jsonNoStore({ok:false,error:"rate_limited"},429);
   const now=Date.now();
   const name=cleanText(session.user.global_name||session.user.username,64)||"Discord 使用者";
   ticket.messages.push({author_id:userId,author_name:name,admin,body,created_at:now});
   ticket.updated_at=now;
   await saveTicket(env,ticket);
   return jsonNoStore({ok:true,ticket:ticketDetail(ticket)});
  }
  if((parts.length===4&&parts[3]==="delete"&&req.method==="POST")||(parts.length===3&&req.method==="DELETE")){
   const ids=await ticketIndex(env);
   await env.STATS.delete("ticket:"+ticket.id);
   await env.STATS.put(TICKET_INDEX_KEY,JSON.stringify(ids.filter(x=>x!==ticket.id)));
   return jsonNoStore({ok:true,deleted:ticket.id});
  }
  if(parts.length===4&&parts[3]==="close"&&req.method==="POST"){
   if(ticket.status!=="open")return jsonNoStore({ok:true,ticket:ticketDetail(ticket)});
   ticket.status="closed";
   ticket.updated_at=Date.now();
   await saveTicket(env,ticket);
   return jsonNoStore({ok:true,ticket:ticketDetail(ticket)});
  }
 }
 return jsonNoStore({ok:false,error:"not_found"},404);
}

const SITE_ORIGIN="https://aegisx.aegisx-tw.workers.dev";
const OG_JPG_B64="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08qNgbcOSeB1H1plFACkY6HNJRS5oASinO245wBx2oOMDA5780ANooooAKKKUt8oXA4oASrUf3F+lVatR/cX6UAOooopiCiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooAKKKKACiiigApsn3G+lOpsn3G+lAFWnBSUL8YBx1ptFIYUvakqwEU2Jkx8wkC59sGgCKNdzAVPMDs/wBmoovv1NdEiNR2oArq201escTOFb04qgR8oNTWjssoKkg4oAkvmR5ifYcjnNJAxVd4x8pGMjNRSHkn3qW2A2UAI4O3OMCkjQsVJBCk4FWJh27YFMgUYJxyDQA25+VuP0qMBhkHuOlOm5kOfWnJ95fpQA22wrncBx6ilY7CGHSpbxFinZYxgcfyFUmJLYJ4oAf5hyT7VDS9jRQAlFFFABRRRQAUUU5RmgBtFFFABRRRQAqjJAzjNDDDEAg47ikooAKKU0lABRUtsA06BhkZ6VGetAD/ADn8gwZHllt+MDrjHWo6KKAFpKKKACrUf3F+lVatR/cX6UAOooopiCiiigAooooAKKKKACiiigAooooAKKKKACiiigAooooA/9k=";
const FAVICON_SVG='<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#0c0d0f"/><path d="M32 10 L50 50 H41 L32 28 L23 50 H14 Z" fill="#a8c3a0"/></svg>';
const PAGE_META={
 "/":{title:"AEGISX — 三台 Discord 機器人，一起守住伺服器",desc:"AEGISX — kawaii、Atlantis、Mochi，三台 Discord 機器人一起守住你的伺服器。"},
 "/dashboard":{title:"登入後台 — AEGISX",desc:"用 Discord 登入 AEGISX 後台，查看你的伺服器與三台機器人狀態。"},
 "/settings":{title:"設定 — AEGISX",desc:"AEGISX 設定：帳號、語言、動畫與數據自動更新。"},
 "/commands":{title:"指令 — AEGISX",desc:"kawaii、Atlantis、Mochi 全部指令說明與演示。"},
 "/support":{title:"客服單 — AEGISX",desc:"用 Discord 登入開客服單，我們會在單裡回覆。"},
 "/privacy":{title:"隱私權政策 — AEGISX",desc:"AEGISX 隱私權政策：Discord 登入、客服單與數據中心如何處理資料。"},
 "/terms":{title:"使用條款 — AEGISX",desc:"AEGISX 使用條款。"}
};
function withSecurityHeaders(res){
 const h=new Headers(res.headers);
 h.set("content-security-policy","default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://cdn.discordapp.com; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://discord.com; object-src 'none'");
 h.set("x-content-type-options","nosniff");
 h.set("referrer-policy","strict-origin-when-cross-origin");
 h.set("x-frame-options","DENY");
 h.set("permissions-policy","camera=(), microphone=(), geolocation=(), payment=(), usb=()");
 h.set("cross-origin-opener-policy","same-origin");
 h.set("cross-origin-resource-policy","same-origin");
 h.set("x-permitted-cross-domain-policies","none");
 h.set("strict-transport-security","max-age=31536000; includeSubDomains");
 return new Response(res.body,{status:res.status,statusText:res.statusText,headers:h});
}
const pageCache=new Map();
async function servePage(req,env,u){
 const meta=PAGE_META[u.pathname]||PAGE_META["/"];
 const cached=pageCache.get(u.pathname);
 if(cached){
  if(req.headers.get("if-none-match")===cached.etag)
   return new Response(null,{status:304,headers:{etag:cached.etag,"cache-control":"public, max-age=60, must-revalidate"}});
  return new Response(req.method==="HEAD"?null:cached.html,
   {status:200,headers:{"content-type":"text/html; charset=utf-8",etag:cached.etag,"cache-control":"public, max-age=60, must-revalidate"}});
 }
 const res=await env.ASSETS.fetch(new Request(new URL("/",u.origin),req));
 const type=res.headers.get("content-type")||"";
 if(!res.ok||!type.includes("text/html"))return res;
 let html=await res.text();
 const url=SITE_ORIGIN+(u.pathname==="/"?"":u.pathname);
 html=html.replace(/<title>[^<]*<\/title>/,"<title>"+meta.title+"</title>")
  .replace(/(<meta name="description" content=")[^"]*(")/,"$1"+meta.desc+"$2")
  .replace(/(<meta property="og:title" content=")[^"]*(")/,"$1"+meta.title+"$2")
  .replace(/(<meta property="og:description" content=")[^"]*(")/,"$1"+meta.desc+"$2")
  .replace(/(<meta property="og:url" content=")[^"]*(")/,"$1"+url+"$2")
  .replace(/(<link rel="canonical" href=")[^"]*(")/,"$1"+url+"$2")
  .replace(/(<meta name="twitter:title" content=")[^"]*(")/,"$1"+meta.title+"$2")
  .replace(/(<meta name="twitter:description" content=")[^"]*(")/,"$1"+meta.desc+"$2");
 const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(html));
 const etag='"'+b64url(digest).slice(0,32)+'"';
 pageCache.set(u.pathname,{html,etag});
 if(req.headers.get("if-none-match")===etag)
  return new Response(null,{status:304,headers:{etag,"cache-control":"public, max-age=60, must-revalidate"}});
 const h=new Headers(res.headers);
 h.set("cache-control","public, max-age=60, must-revalidate");h.set("etag",etag);
 return new Response(req.method==="HEAD"?null:html,{status:200,headers:h});
}

export default{
 async fetch(req,env,ctx){
  const u=new URL(req.url);
  const res=await route(req,env,u,ctx);
  return withSecurityHeaders(res);
 }
};
async function route(req,env,u,ctx){
  // Layer: method + path whitelist, size cap. Normal browsing unaffected.
  if(!["GET","HEAD","POST","DELETE"].includes(req.method))return jsonNoStore({ok:false,error:"method_not_allowed"},405);
  if(u.pathname.length>256||u.search.length>1024)return jsonNoStore({ok:false,error:"invalid"},400);
  if(["POST","DELETE"].includes(req.method)&&Number(req.headers.get("content-length")||0)>16384)return jsonNoStore({ok:false,error:"too_large"},413);
  if(u.pathname==="/og.jpg"||u.pathname==="/og.png"){
   const bin=atob(OG_JPG_B64);const bytes=new Uint8Array(bin.length);
   for(let i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);
   return new Response(bytes,{headers:{"content-type":"image/jpeg","cache-control":"public, max-age=86400"}});
  }
  if(u.pathname==="/favicon.ico"||u.pathname==="/favicon.svg")
   return new Response(FAVICON_SVG,{headers:{"content-type":"image/svg+xml","cache-control":"public, max-age=86400"}});
  if(u.pathname.startsWith("/auth/"))return handleAuth(req,env,u);
  if(PAGE_META[u.pathname]&&(req.method==="GET"||req.method==="HEAD"))return servePage(req,env,u);
  if(u.pathname==="/sitemap.xml"&&req.method==="GET"){
   const urls=Object.keys(PAGE_META).map(p=>"  <url><loc>"+SITE_ORIGIN+(p==="/"?"":p)+"</loc></url>").join("\n");
   return new Response('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'+urls+"\n</urlset>\n",{headers:{"content-type":"application/xml; charset=utf-8","cache-control":"public, max-age=3600"}});
  }
  if(u.pathname==="/robots.txt"&&req.method==="GET")
   return new Response("User-agent: *\nAllow: /\nSitemap: "+SITE_ORIGIN+"/sitemap.xml\n",{headers:{"content-type":"text/plain; charset=utf-8","cache-control":"public, max-age=3600"}});
  if(u.pathname==="/api/tickets"||u.pathname.startsWith("/api/tickets/"))return handleTickets(req,env,u);
  if(u.pathname==="/api/stats"&&req.method==="GET"){
   const cache=(typeof caches!=="undefined"&&caches.default)?caches.default:null;
   const cacheKey=new Request(u.origin+"/api/stats");
   if(cache){
    const hit=await cache.match(cacheKey).catch(()=>null);
    if(hit)return hit;
   }
   const vals=await Promise.all(BOTS.map(b=>env.STATS.get(b,"json")));
   const num=v=>v==null||typeof v==="boolean"||(typeof v==="string"&&!v.trim())||!Number.isFinite(Number(v))?null:Math.max(0,Math.floor(Number(v)));
   const pick=(a,b)=>{const x=num(a),y=num(b);if(x==null)return y;if(y==null)return x;return x===0&&y>0?y:x;};
   const out={};
   BOTS.forEach((b,i)=>{
    const d=vals[i];
    out[b]=d?{online:!!d.online,uptime_secs:pick(d.uptime_secs,d.uptime_s),guilds:pick(d.guilds,d.guild_count),
     warnings:pick(d.warnings,d.warning_count),updated_at:num(d.updated_at)??0}:null;
   });
   const res=Response.json(out,{headers:{"cache-control":"public, max-age=30, s-maxage=30, stale-while-revalidate=60"}});
   if(cache&&ctx&&ctx.waitUntil)ctx.waitUntil(cache.put(cacheKey,res.clone()).catch(()=>{}));
   return res;
  }
  if(u.pathname==="/api/stats"&&req.method==="POST"){
   const raw=await readBodyText(req,4096);
   if(raw==null)return new Response("too large",{status:413});
   let d=null;try{d=JSON.parse(raw);}catch{}
   if(!d||!BOTS.includes(d.bot))return new Response("bad bot",{status:400});
   const key=env["STATS_KEY_"+d.bot.toUpperCase()]||env.STATS_KEY;
   if(!key||key.length<16)return new Response("not configured",{status:503});
   if(!timingSafeEqual(req.headers.get("authorization")||"","Bearer "+key)){
    if(!memRateLimit(req,"stats-fail",20,60*60*1000))return new Response("rate limited",{status:429});
    return new Response("unauthorized",{status:401});
   }
   const old=await env.STATS.get(d.bot,"json");
   if(old&&Date.now()-old.updated_at<240000)return Response.json({ok:true,throttled:true});
   const num=(v,max)=>v==null||typeof v==="boolean"||(typeof v==="string"&&!v.trim())||!Number.isFinite(Number(v))?null:Math.min(max,Math.max(0,Math.floor(Number(v))));
   // Canonical + legacy alias are the same metric: a 0/empty placeholder in
   // one must not overwrite a real positive value in the other.
   const pick=(a,b,max)=>{const x=num(a,max),y=num(b,max);if(x==null)return y;if(y==null)return x;return x===0&&y>0?y:x;};
   const clean={online:!!d.online,uptime_secs:pick(d.uptime_secs,d.uptime_s,315360000),guilds:pick(d.guilds,d.guild_count,10000000),warnings:pick(d.warnings,d.warning_count,100000000),updated_at:Date.now()};
   await env.STATS.put(d.bot,JSON.stringify(clean));
   return Response.json({ok:true});
  }
  return jsonNoStore({ok:false,error:"not_found"},404);
}
