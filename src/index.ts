import PostalMime from "postal-mime";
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
function parseHeaderBlock(raw) {
 const out={}; let key="";
 for (const line of raw.split(/\r?\n/)) {
  if (/^[ \t]/.test(line) && key) { out[key]+=" "+line.trim(); continue; }
  const p=line.indexOf(":"); if(p>0){key=line.slice(0,p).trim().toLowerCase();out[key]=line.slice(p+1).trim();}
 }
 return out;
}
function decodeMimeHeader(value="") {
 return String(value).replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi,(_,cs,kind,data)=>{
  try {
   if(kind.toLowerCase()==="b") return new TextDecoder(cs).decode(Uint8Array.from(atob(data),c=>c.charCodeAt(0)));
   const v=data.replace(/_/g," ").replace(/=([0-9a-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16)));
   return new TextDecoder(cs).decode(Uint8Array.from(v,c=>c.charCodeAt(0)));
  } catch { return data; }
 });
}
function mimeParams(value="") {
 const p=String(value).split(";"),type=p.shift().trim().toLowerCase(),params={};
 for(const v of p){const i=v.indexOf("=");if(i>0)params[v.slice(0,i).trim().toLowerCase()]=v.slice(i+1).trim().replace(/^["']|["']$/g,"");}
 return {type,params};
}
function decodeMimeBody(body,transfer,charset) {
 try {
  if(transfer==="base64") return new TextDecoder(charset||"utf-8").decode(Uint8Array.from(atob(body.replace(/\s/g,"")),c=>c.charCodeAt(0)));
  if(transfer==="quoted-printable"){const v=body.replace(/=\r?\n/g,"").replace(/=([0-9a-f]{2})/gi,(_,h)=>String.fromCharCode(parseInt(h,16)));return new TextDecoder(charset||"utf-8").decode(Uint8Array.from(v,c=>c.charCodeAt(0)));}
  return body.replace(/\r\n/g,"\n");
 } catch {return body;}
}
function parseMime(raw) {
 const result={text:"",html:"",attachments:[]};
 function part(source) {
  const split=source.search(/\r?\n\r?\n/); if(split<0)return;
  const headers=parseHeaderBlock(source.slice(0,split)),body=source.slice(split).replace(/^\r?\n\r?\n/,"");
  const ct=mimeParams(headers["content-type"]||"text/plain; charset=utf-8"),disp=mimeParams(headers["content-disposition"]||"");
  const transfer=(headers["content-transfer-encoding"]||"").toLowerCase(),filename=decodeMimeHeader(disp.params.filename||ct.params.name||"");
  if(ct.type.startsWith("multipart/")&&ct.params.boundary){for(const chunk of body.split("--"+ct.params.boundary)){const v=chunk.replace(/^\r?\n/,"").replace(/\r?\n--?\s*$/,"").trim();if(v&&v!=="--")part(v);}return;}
  const cid=(headers["content-id"]||"").replace(/^<|>$/g,"");
  if(disp.type==="attachment"||filename||cid||(!ct.type.startsWith("text/")&&ct.type!=="message/rfc822")){
   const content=transfer==="base64"?body.replace(/\s/g,""):btoa(body);
   result.attachments.push({filename:filename||("attachment-"+(result.attachments.length+1)),type:ct.type||"application/octet-stream",content,contentId:cid,inline:disp.type==="inline"||!!cid});return;
  }
  const decoded=decodeMimeBody(body,transfer,ct.params.charset);
  if(ct.type==="text/html")result.html=decoded;else if(ct.type==="text/plain"&&!result.text)result.text=decoded;
 }
 part(raw);
 for(const a of result.attachments){if(a.inline&&a.contentId&&a.type.startsWith("image/"))result.html=result.html.replace(new RegExp("cid:"+a.contentId,"gi"),"data:"+a.type+";base64,"+a.content);}
 return result;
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
    try {
     const stored=JSON.parse(raw);
     if(stored&&stored.format==="patria-message")return reply({message:{id:row.id,folder:row.folder,from:stored.from||row.sender,to:stored.to||row.recipient,subject:stored.subject||row.subject,preview:row.preview,receivedAt:stored.receivedAt||row.received_at,isRead:1,cc:stored.cc||[],bcc:stored.bcc||[],replyTo:stored.replyTo||"",text:stored.text||"",html:stored.html||"",attachments:stored.attachments||[],isStarred:row.is_starred,category:row.category}});
    } catch {}
    const split=raw.search(/\\r?\\n\\r?\\n/),parsedHeaders=parseHeaderBlock(split>=0?raw.slice(0,split):raw),parsed=parseMime(raw);
    if(rawMatch){try{const stored=JSON.parse(raw);if(stored.raw)return new Response(stored.raw,{headers:{...headers,"content-type":"message/rfc822; charset=utf-8","content-disposition":"attachment; filename=message.eml","cache-control":"no-store"}});}catch{}return new Response(raw,{headers:{...headers,"content-type":"message/rfc822; charset=utf-8","content-disposition":"attachment; filename=message.eml","cache-control":"no-store"}});}
    return reply({message:{id:row.id,folder:row.folder,from:row.sender,to:row.recipient,subject:decodeMimeHeader(parsedHeaders.subject||row.subject),preview:row.preview,receivedAt:row.received_at,isRead:1,headers:parsedHeaders,replyTo:parsedHeaders["reply-to"]||"",text:parsed.text,html:parsed.html,attachments:parsed.attachments}});
   }
   if(u.pathname==="/api/send"&&req.method==="POST") {
    const b=await req.json(),domain=env.MAIL_DOMAIN||"patriabd.top";
    const list=v=>(Array.isArray(v)?v:String(v||"").split(",")).map(norm).filter(Boolean);
    const toList=list(b.to),ccList=list(b.cc),bccList=list(b.bcc);
    const subject=String(b.subject||"").slice(0,998),text=String(b.text||"").slice(0,100000),html=String(b.html||"").slice(0,200000);
    const attachments=Array.isArray(b.attachments)?b.attachments:[];
    const all=[...toList,...ccList,...bccList];
    if(!all.length||all.length>50||all.some(x=>!valid(x))||(!text&&!html))return reply({error:"Valid recipients and message body required"},400);
    if(attachments.length>20||attachments.some(a=>!a||typeof a.filename!=="string"||typeof a.content!=="string"||a.content.length>12000000))return reply({error:"Invalid or oversized attachments"},400);
    const totalBytes=attachments.reduce((n,a)=>n+Math.floor(a.content.length*0.75),0);
    if(totalBytes>20*1024*1024)return reply({error:"Attachments exceed the 20 MiB limit"},413);
    const emailPayload={from:user.email,to:toList.length===1?toList[0]:toList,cc:ccList.length?ccList:undefined,bcc:bccList.length?bccList:undefined,subject,text:text||undefined,html:html||undefined,replyTo:valid(norm(b.replyTo))?norm(b.replyTo):undefined,attachments:attachments.map(a=>({content:a.content,filename:a.filename.slice(0,180),type:String(a.type||"application/octet-stream").slice(0,120),disposition:"attachment"}))};
    const envelope={format:"patria-message",cc:ccList,bcc:bccList,replyTo:emailPayload.replyTo||"",text,html,attachments:emailPayload.attachments||[]};
    const internal=all.filter(x=>x.endsWith("@"+domain));
    const external=all.filter(x=>!x.endsWith("@"+domain));
    for(const addr of internal){
     const rec=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(addr).first();
     if(!rec)return reply({error:"Patria mailbox not found: "+addr},404);
    }
    if(external.length){
     await env.EMAIL.send({...emailPayload,to:toList.filter(x=>external.includes(x)),cc:ccList.filter(x=>external.includes(x)),bcc:bccList.filter(x=>external.includes(x))});
    }
    const now=Date.now(),sentId=crypto.randomUUID(),sentKey="mail/"+user.id+"/"+sentId+".eml";
    const sentRaw=JSON.stringify({...envelope,to:toList,from:user.email,subject,receivedAt:now});
    await env.MAIL.put(sentKey,sentRaw);
    await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read) VALUES(?,?,?,?,?,?,?,?,?,1)").bind(sentId,user.id,"sent",user.email,all.join(", "),subject,text.slice(0,180)||subject,sentKey,now).run();
    for(const addr of internal){
     const rec=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(addr).first();
     const id=crypto.randomUUID(),key="mail/"+rec.id+"/"+id+".eml";
     await env.MAIL.put(key,JSON.stringify({...envelope,to:addr,cc:ccList,bcc:[],from:user.email,subject,receivedAt:now}));
     await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read) VALUES(?,?,?,?,?,?,?,?,?,0)").bind(id,rec.id,"inbox",user.email,addr,subject,text.slice(0,180)||subject,key,now).run();
    }
    return reply({ok:true,delivery:external.length&&internal.length?"mixed":external.length?"cloudflare-email-service":"internal",messageId:sentId});
   }
   return reply({error:"Not found"},404);
  } catch(err) { return reply({error:"Request failed",detail:err instanceof Error?err.message:"Unknown error"},500); }
 },
 async email(message,env) {
  const to=norm(message.to),domain=env.MAIL_DOMAIN||"patriabd.top";
  if(!to.endsWith("@"+domain)){message.setReject("Recipient domain not hosted here");return;}
  const user=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(to).first();
  if(!user){message.setReject("Mailbox does not exist");return;}
  const raw=await new Response(message.raw).arrayBuffer(),parsed=await PostalMime.parse(raw);
  const subject=parsed.subject||message.headers.get("subject")||"(no subject)",id=crypto.randomUUID(),key="mail/"+user.id+"/"+id+".eml",now=Date.now();
  const attachments=(parsed.attachments||[]).map((a,i)=>{const bytes=a.content instanceof Uint8Array?a.content:new Uint8Array(a.content||[]);let binary="";for(let p=0;p<bytes.length;p+=8192)binary+=String.fromCharCode(...bytes.subarray(p,p+8192));return{filename:a.filename||("attachment-"+(i+1)),type:a.mimeType||"application/octet-stream",content:btoa(binary),contentId:a.contentId||"",inline:a.disposition==="inline"||!!a.contentId};});
  const envelope={format:"patria-message",from:norm(message.from),to,subject,text:parsed.text||"",html:parsed.html||"",attachments,replyTo:parsed.headers?.find(h=>h.key.toLowerCase()==="reply-to")?.value||"",messageId:parsed.messageId||"",inReplyTo:parsed.inReplyTo||"",references:parsed.references||[],receivedAt:now};
  await env.MAIL.put(key,JSON.stringify(envelope));
  const preview=(envelope.text||envelope.html.replace(/<[^>]*>/g," ")||subject).replace(/\\s+/g," ").slice(0,180);
  await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read) VALUES(?,?,?,?,?,?,?,?,?,0)").bind(id,user.id,"inbox",norm(message.from),to,subject,preview,key,now).run();
 }
};