const BOTS=["kawaii","atlantis","mochi"];
const SESSION_COOKIE="aegisx_session";
const STATE_COOKIE="aegisx_oauth_state";
const SESSION_TTL=7*24*60*60;
const ADMIN_PERMISSION=8n;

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
  const q=new URLSearchParams({
   client_id:String(env.DISCORD_CLIENT_ID),
   redirect_uri:origin+"/auth/callback",
   response_type:"code",
   scope:"identify guilds",
   state
  });
  return redirect("https://discord.com/oauth2/authorize?"+q.toString(),
   [cookie(STATE_COOKIE,state,600,"/auth")]);
 }
 if(u.pathname==="/auth/callback"&&req.method==="GET"){
  const clearState=cookie(STATE_COOKIE,"",0,"/auth");
  if(!authConfigured(env))return redirect(origin+"/dashboard?auth=not_configured",[clearState]);
  const code=u.searchParams.get("code");
  const state=u.searchParams.get("state");
  const saved=cookieValue(req,STATE_COOKIE);
  if(!code||!state||!saved||!timingSafeEqual(state,saved))
   return redirect(origin+"/dashboard?auth=error",[clearState]);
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
   return redirect(origin+"/dashboard",
    [cookie(SESSION_COOKIE,session,SESSION_TTL,"/"),clearState]);
  }catch{
   return redirect(origin+"/dashboard?auth=error",[clearState]);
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

export default{
 async fetch(req,env){
  const u=new URL(req.url);
  if(u.pathname.startsWith("/auth/"))return handleAuth(req,env,u);
  if((u.pathname==="/dashboard"||u.pathname==="/settings"||u.pathname==="/commands")&&req.method==="GET"){
   return env.ASSETS.fetch(new Request(new URL("/",u.origin),req));
  }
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
