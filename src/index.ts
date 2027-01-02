const enc = new TextEncoder();
const json = (v, s=200) => new Response(JSON.stringify(v), {status:s, headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
const norm = s => String(s || "").trim().toLowerCase();
const valid = s => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function passHash(p,s) {
  const k=await crypto.subtle.importKey("raw",enc.encode(p),"PBKDF2",false,["deriveBits"]);
  return b64(await crypto.subtle.deriveBits({name:"PBKDF2",salt:s,iterations:100000,hash:"SHA-256"},k,256));
}
async function tokenHash(t) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(t)))).map(x=>x.toString(16).padStart(2,"0")).join("");
}
async function auth(req,env) {
  const t=(req.headers.get("authorization")||"").replace(/^Bearer\s+/i,"");
  if(!t)return null;
  return env.DB.prepare("SELECT users.id,users.email FROM sessions JOIN users ON users.id=sessions.user_id WHERE sessions.token_hash=? AND sessions.expires_at>?").bind(await tokenHash(t),Date.now()).first();
}
export default {
 async fetch(req,env) {
  const u=new URL(req.url), origin=req.headers.get("Origin")||"";
  const allowed=(env.CORS_ORIGINS||"https://account.patriabd.top,https://mail.patriabd.top").split(",").map(x=>x.trim());
  const headers={"Vary":"Origin","Access-Control-Allow-Methods":"GET,POST,OPTIONS","Access-Control-Allow-Headers":"Authorization,Content-Type","Access-Control-Max-Age":"600"};
  if(origin&&allowed.includes(origin))headers["Access-Control-Allow-Origin"]=origin;
  const reply=(v,s=200)=>new Response(JSON.stringify(v),{status:s,headers:{...headers,"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
  if(req.method==="OPTIONS")return new Response(null,{status:origin&&!allowed.includes(origin)?403:204,headers});
  if(origin&&!allowed.includes(origin))return reply({error:"Origin not allowed"},403);
  try {
   if(u.pathname==="/health")return reply({service:"patria-mail",status:"ok",storage:"connected"});
   if(u.pathname==="/api/register"&&req.method==="POST") {
    const b=await req.json(),name=norm(b.username),password=String(b.password||"");
    if(!/^[a-z0-9][a-z0-9._-]{2,29}$/.test(name)||password.length<10||password.length>128)return reply({error:"Invalid username or password"},400);
    const email=name+"@"+(env.MAIL_DOMAIN||"patriabd.top"),salt=crypto.getRandomValues(new Uint8Array(16));
    try { await env.DB.prepare("INSERT INTO users(id,email,password_hash,password_salt,created_at) VALUES(?,?,?,?,?)").bind(crypto.randomUUID(),email,await passHash(password,salt),b64(salt),Date.now()).run(); }
    catch (err) {
     const detail = err instanceof Error ? err.message : String(err);
     if (/unique constraint failed:\s*users\.email/i.test(detail)) return reply({error:"Mailbox already exists"},409);
     console.error("Patria registration database error:", detail);
     return reply({error:"Account creation failed",detail},500);
    }
    return reply({email},201);
   }
   if(u.pathname==="/api/login"&&req.method==="POST") {
    const b=await req.json(),row=await env.DB.prepare("SELECT id,email,password_hash,password_salt FROM users WHERE email=?").bind(norm(b.email)).first();
    if(!row||await passHash(String(b.password||""),unb64(row.password_salt))!==row.password_hash)return reply({error:"Invalid email or password"},401);
    const token=b64(crypto.getRandomValues(new Uint8Array(32)));
    await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)").bind(crypto.randomUUID(),row.id,await tokenHash(token),Date.now()+2592000000,Date.now()).run();
    return reply({token,email:row.email});
   }
   const user=await auth(req,env);
   if(!user)return reply({error:"Authentication required"},401);
   if(u.pathname==="/api/logout"&&req.method==="POST") {
    const t=(req.headers.get("authorization")||"").replace(/^Bearer\s+/i,"");
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await tokenHash(t)).run();
    return reply({ok:true});
   }
   if(u.pathname==="/api/messages"&&req.method==="GET") {
    const folder=u.searchParams.get("folder");
    const sql=folder?"SELECT id,folder,sender,recipient,subject,preview,received_at,is_read FROM messages WHERE owner_id=? AND folder=? ORDER BY received_at DESC LIMIT 100":"SELECT id,folder,sender,recipient,subject,preview,received_at,is_read FROM messages WHERE owner_id=? ORDER BY received_at DESC LIMIT 100";
    const rows=folder?await env.DB.prepare(sql).bind(user.id,folder).all():await env.DB.prepare(sql).bind(user.id).all();
    return reply({messages:rows.results});
   }
   const rawMatch=u.pathname.match(/^\/api\/messages\/([0-9a-f-]+)\/raw$/i);
   const m=u.pathname.match(/^\/api\/messages\/([0-9a-f-]+)$/i);
   if((m||rawMatch)&&req.method==="GET") {
    const messageId=(m||rawMatch)[1];
    const row=await env.DB.prepare("SELECT id,folder,sender,recipient,subject,preview,received_at,is_read,object_key FROM messages WHERE id=? AND owner_id=?").bind(messageId,user.id).first();
    if(!row)return reply({error:"Message not found"},404);
    const obj=await env.MAIL.get(row.object_key);
    if(!obj)return reply({error:"Message content unavailable"},404);
    const raw=await obj.text();
    await env.DB.prepare("UPDATE messages SET is_read=1 WHERE id=? AND owner_id=?").bind(row.id,user.id).run();
    if(rawMatch)return new Response(raw,{headers:{...headers,"content-type":"message/rfc822; charset=utf-8","content-disposition":"attachment; filename=message.eml","cache-control":"no-store"}});
    const split=raw.search(/\r?\n\r?\n/);
    const headerText=split>=0?raw.slice(0,split):raw;
    const body=split>=0?raw.slice(split).replace(/^\r?\n\r?\n/,""):"";
    const parsedHeaders={};
    let current="";
    for(const line of headerText.split(/\r?\n/)){
     if(/^[ \t]/.test(line)&&current){parsedHeaders[current]+=" "+line.trim();continue;}
     const p=line.indexOf(":");
     if(p>0){current=line.slice(0,p).trim().toLowerCase();parsedHeaders[current]=line.slice(p+1).trim();}
    }
    return reply({message:{id:row.id,folder:row.folder,from:row.sender,to:row.recipient,subject:row.subject,preview:row.preview,receivedAt:row.received_at,isRead:1,headers:parsedHeaders,text:body,raw}});
   }
   if(u.pathname==="/api/send"&&req.method==="POST") {
    const b=await req.json(),to=norm(b.to),subject=String(b.subject||"").slice(0,998),text=String(b.text||"").slice(0,100000),html=String(b.html||"").slice(0,200000);
    if(!valid(to)||(!text&&!html))return reply({error:"Valid recipient and body required"},400);
    const domain=env.MAIL_DOMAIN||"patriabd.top";
    if(to.endsWith("@"+domain)) {
     const rec=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(to).first();
     if(!rec)return reply({error:"Patria mailbox not found"},404);
     const id=crypto.randomUUID(),now=Date.now(),key="mail/"+rec.id+"/"+id+".eml";
     const raw="From: "+user.email+"\r\nTo: "+to+"\r\nSubject: "+subject+"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"+(text||html);
     await env.MAIL.put(key,raw);
     await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read) VALUES(?,?,?,?,?,?,?,?,?,0)").bind(id,rec.id,"inbox",user.email,to,subject,text.slice(0,180),key,now).run();
     const sentId=crypto.randomUUID(),sentKey="mail/"+user.id+"/"+sentId+".eml";
     await env.MAIL.put(sentKey,raw);
     await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read) VALUES(?,?,?,?,?,?,?,?,?,1)").bind(sentId,user.id,"sent",user.email,to,subject,text.slice(0,180),sentKey,now).run();
     return reply({ok:true,delivery:"internal",messageId:id});
    }
    const sent=await env.EMAIL.send({from:user.email,to,subject,text:text||undefined,html:html||undefined});
    const sentId=crypto.randomUUID(),now=Date.now(),sentKey="mail/"+user.id+"/"+sentId+".eml";
    const raw="From: "+user.email+"\\r\\nTo: "+to+"\\r\\nSubject: "+subject+"\\r\\nContent-Type: text/plain; charset=utf-8\\r\\n\\r\\n"+(text||html);
    await env.MAIL.put(sentKey,raw);
    await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read) VALUES(?,?,?,?,?,?,?,?,?,1)").bind(sentId,user.id,"sent",user.email,to,subject,text.slice(0,180),sentKey,now).run();
    return reply({ok:true,delivery:"cloudflare-email-service",messageId:sent.messageId});
   }
   return reply({error:"Not found"},404);
  } catch(err) { return reply({error:"Request failed",detail:err instanceof Error?err.message:"Unknown error"},500); }
 },
 async email(message,env) {
  const to=norm(message.to),domain=env.MAIL_DOMAIN||"patriabd.top";
  if(!to.endsWith("@"+domain)){message.setReject("Recipient domain not hosted here");return;}
  const user=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(to).first();
  if(!user){message.setReject("Mailbox does not exist");return;}
  const raw=await new Response(message.raw).arrayBuffer(),rawText=new TextDecoder().decode(raw);
  const split=rawText.search(/\r?\n\r?\n/),head=split>=0?rawText.slice(0,split):rawText,body=split>=0?rawText.slice(split).replace(/^\r?\n\r?\n/,""):"";
  const sm=head.match(/^subject:\s*(.*(?:\r?\n[ \t].*)*)/im);
  const subject=(sm?.[1]||message.headers.get("subject")||"(no subject)").replace(/\r?\n[ \t]+/g," ").trim();
  const id=crypto.randomUUID(),key="mail/"+user.id+"/"+id+".eml",now=Date.now();
  await env.MAIL.put(key,raw);
  await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read) VALUES(?,?,?,?,?,?,?,?,?,0)").bind(id,user.id,"inbox",norm(message.from),to,subject,body.replace(/\s+/g," ").slice(0,180),key,now).run();
 }
};