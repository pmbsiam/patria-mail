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

async function makeThreadId(subject,from,to){const clean=String(subject||"").replace(/^(?:(?:re|fw|fwd):\\s*)+/i,"").trim().toLowerCase(),people=[String(from||"").toLowerCase(),String(to||"").toLowerCase()].sort().join("|"),bytes=await crypto.subtle.digest("SHA-256",enc.encode(clean+"|"+people));return Array.from(new Uint8Array(bytes).slice(0,16)).map(x=>x.toString(16).padStart(2,"0")).join("");}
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
  const headers={"Vary":"Origin","Access-Control-Allow-Methods":"GET,POST,PATCH,DELETE,OPTIONS","Access-Control-Allow-Headers":"Authorization,Content-Type","Access-Control-Max-Age":"600"};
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
    const folder=u.searchParams.get("folder")||"inbox",q=String(u.searchParams.get("q")||"").trim().slice(0,200),category=u.searchParams.get("category");
    let where="owner_id=? AND folder=? AND archived=0",params=[user.id,folder];
    if(folder==="archive"){where="owner_id=? AND archived=1";params=[user.id];}
    else if(folder==="starred"){where="owner_id=? AND is_starred=1 AND folder NOT IN ('trash','spam')";params=[user.id];}
    if(category&&category!=="all"){where+=" AND category=?";params.push(category);}
    if(q){
     let rest=q;const tokens=[...q.matchAll(/(from|to|subject|is|after|before):(?:"([^"]+)"|(\\S+))/gi)];
     for(const token of tokens){const key=token[1].toLowerCase(),value=(token[2]||token[3]||"").toLowerCase();rest=rest.replace(token[0],"");
      if(key==="from"){where+=" AND sender LIKE ?";params.push("%"+value+"%");}
      else if(key==="to"){where+=" AND recipient LIKE ?";params.push("%"+value+"%");}
      else if(key==="subject"){where+=" AND subject LIKE ?";params.push("%"+value+"%");}
      else if(key==="is"&&value==="starred")where+=" AND is_starred=1";
      else if(key==="is"&&value==="unread")where+=" AND is_read=0";
      else if(key==="after"&&!isNaN(Date.parse(value))) {where+=" AND received_at>?";params.push(Date.parse(value));}
      else if(key==="before"&&!isNaN(Date.parse(value))) {where+=" AND received_at<?";params.push(Date.parse(value));}
     }
     const term=rest.trim();if(term){where+=" AND (sender LIKE ? OR recipient LIKE ? OR subject LIKE ? OR preview LIKE ?)";params.push("%"+term+"%","%"+term+"%","%"+term+"%","%"+term+"%");}
    }
    const rows=await env.DB.prepare("SELECT id,folder,sender,recipient,subject,preview,received_at,is_read,is_starred,archived,category,thread_id FROM messages WHERE "+where+" ORDER BY received_at DESC LIMIT 200").bind(...params).all();
    return reply({messages:rows.results});
   }
   const actionMatch=u.pathname.match(/^\/api\/messages\/([0-9a-f-]+)\/actions$/i);
   if(actionMatch&&req.method==="PATCH"){
    const b=await req.json(),id=actionMatch[1],row=await env.DB.prepare("SELECT id FROM messages WHERE id=? AND owner_id=?").bind(id,user.id).first();if(!row)return reply({error:"Message not found"},404);
    const action=String(b.action||"");
    if(action==="star"||action==="unstar")await env.DB.prepare("UPDATE messages SET is_starred=? WHERE id=? AND owner_id=?").bind(action==="star"?1:0,id,user.id).run();
    else if(action==="archive"||action==="unarchive")await env.DB.prepare("UPDATE messages SET archived=? WHERE id=? AND owner_id=?").bind(action==="archive"?1:0,id,user.id).run();
    else if(action==="trash"||action==="spam"||action==="inbox")await env.DB.prepare("UPDATE messages SET folder=?,archived=0 WHERE id=? AND owner_id=?").bind(action==="inbox"?"inbox":action,id,user.id).run();
    else if(action==="read"||action==="unread")await env.DB.prepare("UPDATE messages SET is_read=? WHERE id=? AND owner_id=?").bind(action==="read"?1:0,id,user.id).run();
    else if(action==="category"){const cat=String(b.category||"primary");if(!["primary","social","promotions","updates","forums"].includes(cat))return reply({error:"Invalid category"},400);await env.DB.prepare("UPDATE messages SET category=? WHERE id=? AND owner_id=?").bind(cat,id,user.id).run();}
    else if(action==="label"){const label=await env.DB.prepare("SELECT id FROM labels WHERE id=? AND owner_id=?").bind(String(b.labelId||""),user.id).first();if(!label)return reply({error:"Label not found"},404);await env.DB.prepare("INSERT OR IGNORE INTO message_labels(message_id,label_id) VALUES(?,?)").bind(id,label.id).run();}
    else if(action==="unlabel")await env.DB.prepare("DELETE FROM message_labels WHERE message_id=? AND label_id IN (SELECT id FROM labels WHERE id=? AND owner_id=?)").bind(id,String(b.labelId||""),user.id).run();
    else return reply({error:"Unsupported action"},400);
    return reply({ok:true});
   }
   if(u.pathname==="/api/drafts"&&req.method==="POST"){
    const b=await req.json(),id=String(b.id||crypto.randomUUID()),now=Date.now(),old=await env.DB.prepare("SELECT id,object_key FROM messages WHERE id=? AND owner_id=? AND folder='drafts'").bind(id,user.id).first();
    const envelope={format:"patria-message",from:user.email,to:String(b.to||""),cc:String(b.cc||""),bcc:String(b.bcc||""),subject:String(b.subject||"").slice(0,998),text:String(b.text||"").slice(0,100000),html:String(b.html||"").slice(0,200000),attachments:Array.isArray(b.attachments)?b.attachments:[],replyTo:String(b.replyTo||"")};
    const key=old?.object_key||"mail/"+user.id+"/"+id+".eml";await env.MAIL.put(key,JSON.stringify(envelope));
    if(old)await env.DB.prepare("UPDATE messages SET recipient=?,subject=?,preview=?,received_at=? WHERE id=? AND owner_id=?").bind(envelope.to,envelope.subject,(envelope.text||envelope.subject).slice(0,180),now,id,user.id).run();
    else await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read) VALUES(?,?,?,?,?,?,?,?,?,1)").bind(id,user.id,"drafts",user.email,envelope.to,envelope.subject,(envelope.text||envelope.subject).slice(0,180),key,now).run();
    return reply({ok:true,id,savedAt:now});
   }
   const draftMatch=u.pathname.match(/^\/api\/drafts\/([0-9a-f-]+)$/i);
   if(draftMatch&&req.method==="DELETE"){await env.DB.prepare("DELETE FROM messages WHERE id=? AND owner_id=? AND folder='drafts'").bind(draftMatch[1],user.id).run();return reply({ok:true});}
   const labelMessages=u.pathname.match(/^\/api\/labels\/([0-9a-f-]+)\/messages$/i);
   if(labelMessages&&req.method==="GET"){
    const rows=await env.DB.prepare("SELECT messages.id,messages.folder,messages.sender,messages.recipient,messages.subject,messages.preview,messages.received_at,messages.is_read,messages.is_starred,messages.archived,messages.category,messages.thread_id FROM message_labels JOIN messages ON messages.id=message_labels.message_id JOIN labels ON labels.id=message_labels.label_id WHERE labels.id=? AND labels.owner_id=? AND messages.owner_id=? ORDER BY messages.received_at DESC LIMIT 200").bind(labelMessages[1],user.id,user.id).all();
    return reply({messages:rows.results});
   }
   if(u.pathname==="/api/labels"&&req.method==="GET"){const rows=await env.DB.prepare("SELECT id,name,color FROM labels WHERE owner_id=? ORDER BY name").bind(user.id).all();return reply({labels:rows.results});}
   if(u.pathname==="/api/labels"&&req.method==="POST"){const b=await req.json(),id=crypto.randomUUID(),name=String(b.name||"").trim().slice(0,60);if(!name)return reply({error:"Label name required"},400);await env.DB.prepare("INSERT INTO labels(id,owner_id,name,color) VALUES(?,?,?,?)").bind(id,user.id,name,String(b.color||"#5f6368").slice(0,20)).run();return reply({ok:true,id,name});}
   const labelMatch=u.pathname.match(/^\/api\/labels\/([0-9a-f-]+)$/i);
   if(labelMatch&&req.method==="DELETE"){await env.DB.prepare("DELETE FROM labels WHERE id=? AND owner_id=?").bind(labelMatch[1],user.id).run();return reply({ok:true});}
   if(u.pathname==="/api/contacts"&&req.method==="GET"){const rows=await env.DB.prepare("SELECT id,name,email,phone,notes FROM contacts WHERE owner_id=? ORDER BY name LIMIT 500").bind(user.id).all();return reply({contacts:rows.results});}
   if(u.pathname==="/api/contacts"&&req.method==="POST"){const b=await req.json(),id=crypto.randomUUID(),name=String(b.name||"").trim().slice(0,120),addr=norm(b.email);if(!name||!valid(addr))return reply({error:"Contact name and valid email required"},400);await env.DB.prepare("INSERT INTO contacts(id,owner_id,name,email,phone,notes,created_at) VALUES(?,?,?,?,?,?,?)").bind(id,user.id,name,addr,String(b.phone||"").slice(0,40),String(b.notes||"").slice(0,500),Date.now()).run();return reply({ok:true,id});}
   if(u.pathname==="/api/signatures"&&req.method==="GET"){const rows=await env.DB.prepare("SELECT id,name,content_html,is_default FROM signatures WHERE owner_id=? ORDER BY is_default DESC,name").bind(user.id).all();return reply({signatures:rows.results});}
   if(u.pathname==="/api/signatures"&&req.method==="POST"){const b=await req.json(),id=crypto.randomUUID(),name=String(b.name||"").trim().slice(0,80),html=String(b.html||"").slice(0,10000);if(!name)return reply({error:"Signature name required"},400);if(b.isDefault)await env.DB.prepare("UPDATE signatures SET is_default=0 WHERE owner_id=?").bind(user.id).run();await env.DB.prepare("INSERT INTO signatures(id,owner_id,name,content_html,is_default,created_at) VALUES(?,?,?,?,?,?)").bind(id,user.id,name,html,b.isDefault?1:0,Date.now()).run();return reply({ok:true,id});}
   if(u.pathname==="/api/filters"&&req.method==="GET"){const rows=await env.DB.prepare("SELECT id,from_match,subject_match,action,label_id FROM filters WHERE owner_id=? ORDER BY created_at DESC").bind(user.id).all();return reply({filters:rows.results});}
   if(u.pathname==="/api/filters"&&req.method==="POST"){const b=await req.json(),id=crypto.randomUUID(),action=String(b.action||"");if(!["archive","star","spam","label"].includes(action))return reply({error:"Invalid filter action"},400);await env.DB.prepare("INSERT INTO filters(id,owner_id,from_match,subject_match,action,label_id,created_at) VALUES(?,?,?,?,?,?,?)").bind(id,user.id,String(b.from||"").slice(0,160),String(b.subject||"").slice(0,160),action,b.labelId||null,Date.now()).run();return reply({ok:true,id});}
   const threadMatch=u.pathname.match(/^\/api\/threads\/([a-f0-9]+)$/i);
   if(threadMatch&&req.method==="GET"){
    const rows=await env.DB.prepare("SELECT id,folder,sender,recipient,subject,preview,received_at,is_read,object_key,is_starred,category FROM messages WHERE owner_id=? AND thread_id=? ORDER BY received_at ASC LIMIT 100").bind(user.id,threadMatch[1]).all();
    const thread=[];
    for(const row of rows.results){const obj=await env.MAIL.get(row.object_key);if(!obj)continue;let stored={};try{stored=JSON.parse(await obj.text());}catch{}thread.push({id:row.id,folder:row.folder,from:stored.from||row.sender,to:stored.to||row.recipient,subject:stored.subject||row.subject,receivedAt:stored.receivedAt||row.received_at,text:stored.text||"",html:stored.html||"",attachments:stored.attachments||[],cc:stored.cc||[],isRead:row.is_read,isStarred:row.is_starred});}
    return reply({messages:thread});
   }
   const rawMatch=u.pathname.match(/^\/api\/messages\/([0-9a-f-]+)\/raw$/i);
   const m=u.pathname.match(/^\/api\/messages\/([0-9a-f-]+)$/i);
   if((m||rawMatch)&&req.method==="GET") {
    const messageId=(m||rawMatch)[1];
    const row=await env.DB.prepare("SELECT id,folder,sender,recipient,subject,preview,received_at,is_read,object_key,is_starred,archived,category,thread_id FROM messages WHERE id=? AND owner_id=?").bind(messageId,user.id).first();
    if(!row)return reply({error:"Message not found"},404);
    const obj=await env.MAIL.get(row.object_key);
    if(!obj)return reply({error:"Message content unavailable"},404);
    const raw=await obj.text();
    await env.DB.prepare("UPDATE messages SET is_read=1 WHERE id=? AND owner_id=?").bind(row.id,user.id).run();
    try {
     const stored=JSON.parse(raw);
     if(stored&&stored.format==="patria-message")return reply({message:{id:row.id,folder:row.folder,from:stored.from||row.sender,to:stored.to||row.recipient,subject:stored.subject||row.subject,preview:row.preview,receivedAt:stored.receivedAt||row.received_at,isRead:1,cc:stored.cc||[],bcc:stored.bcc||[],replyTo:stored.replyTo||"",text:stored.text||"",html:stored.html||"",attachments:stored.attachments||[],isStarred:row.is_starred,category:row.category,threadId:row.thread_id}});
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
    const now=Date.now(),sentId=crypto.randomUUID(),sentKey="mail/"+user.id+"/"+sentId+".eml",threadId=await makeThreadId(subject,user.email,all.join(", "));
    const sentRaw=JSON.stringify({...envelope,to:toList,from:user.email,subject,receivedAt:now});
    await env.MAIL.put(sentKey,sentRaw);
    await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read,thread_id) VALUES(?,?,?,?,?,?,?,?,?,1,?)").bind(sentId,user.id,"sent",user.email,all.join(", "),subject,text.slice(0,180)||subject,sentKey,now,threadId).run();
    for(const addr of internal){
     const rec=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(addr).first();
     const id=crypto.randomUUID(),key="mail/"+rec.id+"/"+id+".eml";
     await env.MAIL.put(key,JSON.stringify({...envelope,to:addr,cc:ccList,bcc:[],from:user.email,subject,receivedAt:now,threadId}));
     await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read,thread_id) VALUES(?,?,?,?,?,?,?,?,?,0,?)").bind(id,rec.id,"inbox",user.email,addr,subject,text.slice(0,180)||subject,key,now,threadId).run();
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
  const raw=await new Response(message.raw).arrayBuffer(),rawText=new TextDecoder().decode(raw),split=rawText.search(/\\r?\\n\\r?\\n/),headers=parseHeaderBlock(split>=0?rawText.slice(0,split):rawText),parsed=parseMime(rawText);
  const subject=decodeMimeHeader(headers.subject||message.headers.get("subject")||"(no subject)"),sender=norm(message.from),threadId=await makeThreadId(subject,sender,to),id=crypto.randomUUID(),key="mail/"+user.id+"/"+id+".eml",now=Date.now();
  await env.MAIL.put(key,JSON.stringify({format:"patria-message",from:sender,to,subject,text:parsed.text,html:parsed.html,attachments:parsed.attachments,replyTo:headers["reply-to"]||"",headers,receivedAt:now,raw:rawText}));
  const preview=(parsed.text||parsed.html.replace(/<[^>]*>/g," ")||subject).replace(/\\s+/g," ").slice(0,180);
  await env.DB.prepare("INSERT INTO messages(id,owner_id,folder,sender,recipient,subject,preview,object_key,received_at,is_read,thread_id) VALUES(?,?,?,?,?,?,?,?,?,0,?)").bind(id,user.id,"inbox",sender,to,subject,preview,key,now,threadId).run();
  const rules=await env.DB.prepare("SELECT from_match,subject_match,action,label_id FROM filters WHERE owner_id=?").bind(user.id).all();
  for(const rule of rules.results){
   const fromOk=!rule.from_match||sender.includes(rule.from_match.toLowerCase()),subjectOk=!rule.subject_match||subject.toLowerCase().includes(rule.subject_match.toLowerCase());
   if(!fromOk||!subjectOk)continue;
   if(rule.action==="archive")await env.DB.prepare("UPDATE messages SET archived=1 WHERE id=?").bind(id).run();
   else if(rule.action==="star")await env.DB.prepare("UPDATE messages SET is_starred=1 WHERE id=?").bind(id).run();
   else if(rule.action==="spam")await env.DB.prepare("UPDATE messages SET folder='spam' WHERE id=?").bind(id).run();
   else if(rule.action==="label"&&rule.label_id)await env.DB.prepare("INSERT OR IGNORE INTO message_labels(message_id,label_id) VALUES(?,?)").bind(id,rule.label_id).run();
  }
  const rules=await env.DB.prepare("SELECT from_match,subject_match,action,label_id FROM filters WHERE owner_id=?").bind(user.id).all();
  for(const rule of rules.results){if((!rule.from_match||sender.includes(rule.from_match.toLowerCase()))&&(!rule.subject_match||subject.toLowerCase().includes(rule.subject_match.toLowerCase()))){if(rule.action==="archive")await env.DB.prepare("UPDATE messages SET archived=1 WHERE id=?").bind(id).run();else if(rule.action==="star")await env.DB.prepare("UPDATE messages SET is_starred=1 WHERE id=?").bind(id).run();else if(rule.action==="spam")await env.DB.prepare("UPDATE messages SET folder='spam' WHERE id=?").bind(id).run();else if(rule.action==="label"&&rule.label_id)await env.DB.prepare("INSERT OR IGNORE INTO message_labels(message_id,label_id) VALUES(?,?)").bind(id,rule.label_id).run();}}
 }
};