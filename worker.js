const BOTS=["kawaii","atlantis","mochi"];
export default{
 async fetch(req,env){
  const u=new URL(req.url);
  if(u.pathname==="/api/stats"&&req.method==="GET"){
   const out={};
   for(const b of BOTS){const v=await env.STATS.get(b,"json");out[b]=v||null;}
   return Response.json(out,{headers:{"cache-control":"no-store"}});
  }
  if(u.pathname==="/api/stats"&&req.method==="POST"){
   if(req.headers.get("authorization")!=="Bearer "+env.STATS_KEY)return new Response("unauthorized",{status:401});
   const d=await req.json().catch(()=>null);
   if(!d||!BOTS.includes(d.bot))return new Response("bad bot",{status:400});
   const clean={online:!!d.online,uptime_secs:Math.max(0,Number(d.uptime_secs)||0),guilds:Math.max(0,Number(d.guilds)||0),warnings:Math.max(0,Number(d.warnings)||0),updated_at:Date.now()};
   await env.STATS.put(d.bot,JSON.stringify(clean));
   return Response.json({ok:true});
  }
  return env.ASSETS.fetch(req);
 }
};
