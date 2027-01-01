const BOTS=["kawaii","atlantis","mochi"];
export default{
 async fetch(req,env){
  const u=new URL(req.url);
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
