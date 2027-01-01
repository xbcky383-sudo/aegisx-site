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
    .slice(0,30)
    .map(g=>({id:g.id,name:cleanText(g.name,64)||"未命名伺服器",icon:cleanHash(g.icon),owner:Boolean(g.owner)}));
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
 return site==="same-origin"||site==="same-site"||site==="none";
}
async function readJson(req){
 const len=Number(req.headers.get("content-length")||0);
 if(len>16384)return null;
 const text=await req.text().catch(()=>"");
 if(text.length>16384)return null;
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
 await env.STATS.put(key,JSON.stringify(hits),{expirationTtl:Math.ceil(windowMs/1000)+60});
 return true;
}
async function handleTickets(req,env,u){
 if(!authConfigured(env))return jsonNoStore({ok:false,error:"not_configured"},503);
 const session=await readSession(req,env);
 const userId=session&&session.user&&cleanId(session.user.id);
 if(!userId)return jsonNoStore({ok:false,error:"unauthorized"},401);
 const admin=isAdmin(env,userId);
 if(req.method!=="GET"&&!sameOrigin(req,u))return jsonNoStore({ok:false,error:"bad_origin"},403);
 const parts=u.pathname.split("/").filter(Boolean); // api,tickets[,id[,reply|close|delete]]
 if(parts.length===2&&req.method==="GET"){
  const ids=await ticketIndex(env);
  const tickets=[];
  for(const id of ids){
   const ticket=await loadTicket(env,id);
   if(ticket&&(admin||ticket.owner_id===userId))tickets.push(ticketSummary(ticket));
   if(tickets.length>=100)break;
  }
  tickets.sort((a,b)=>(b.updated_at||0)-(a.updated_at||0));return jsonNoStore({ok:true,admin,tickets});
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
  for(const id of ids){
   const old=await loadTicket(env,id);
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

export default{
 async fetch(req,env){
  const u=new URL(req.url);
  if(u.pathname.startsWith("/auth/"))return handleAuth(req,env,u);
  if((u.pathname==="/dashboard"||u.pathname==="/settings"||u.pathname==="/commands"||u.pathname==="/support")&&req.method==="GET"){
   return env.ASSETS.fetch(new Request(new URL("/",u.origin),req));
  }
  if(u.pathname==="/api/tickets"||u.pathname.startsWith("/api/tickets/"))return handleTickets(req,env,u);
  if(u.pathname==="/api/stats"&&req.method==="GET"){
   const vals=await Promise.all(BOTS.map(b=>env.STATS.get(b,"json")));
   const out={};BOTS.forEach((b,i)=>out[b]=vals[i]||null);
   return Response.json(out,{headers:{"cache-control":"public, max-age=30"}});
  }
  if(u.pathname==="/api/stats"&&req.method==="POST"){
   const d=await req.json().catch(()=>null);
   if(!d||!BOTS.includes(d.bot))return new Response("bad bot",{status:400});
   const key=env["STATS_KEY_"+d.bot.toUpperCase()]||env.STATS_KEY;
   if(!key||key.length<16)return new Response("not configured",{status:503});
   if(req.headers.get("authorization")!=="Bearer "+key)return new Response("unauthorized",{status:401});
   const old=await env.STATS.get(d.bot,"json");
   if(old&&Date.now()-old.updated_at<240000)return Response.json({ok:true,throttled:true});
   const num=v=>Number.isFinite(Number(v))?Math.max(0,Math.floor(Number(v))):0;
   const clean={online:!!d.online,uptime_secs:num(d.uptime_secs),guilds:num(d.guilds),warnings:d.warnings==null?null:num(d.warnings),updated_at:Date.now()};
   await env.STATS.put(d.bot,JSON.stringify(clean));
   return Response.json({ok:true});
  }
  return env.ASSETS.fetch(req);
 }
};
