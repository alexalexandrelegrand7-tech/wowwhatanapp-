const uid=()=>crypto.randomUUID();const now=()=>Date.now();
const J=(d,s=200)=>new Response(JSON.stringify(d),{status:s,headers:{"Content-Type":"application/json"}});

// ═══ Backblaze B2 — signature AWS SigV4 ═══
async function sha256Hex(data){const buf=typeof data==="string"?new TextEncoder().encode(data):data;const h=await crypto.subtle.digest("SHA-256",buf);return Array.from(new Uint8Array(h)).map(b=>b.toString(16).padStart(2,"0")).join("")}
async function hmac(key,data){const k=typeof key==="string"?new TextEncoder().encode(key):key;const d=typeof data==="string"?new TextEncoder().encode(data):data;const imp=await crypto.subtle.importKey("raw",k,{name:"HMAC",hash:"SHA-256"},false,["sign"]);return new Uint8Array(await crypto.subtle.sign("HMAC",imp,d))}
async function hmacHex(key,data){const s=await hmac(key,data);return Array.from(s).map(b=>b.toString(16).padStart(2,"0")).join("")}
async function getSigKey(secret,dateStamp,region,service){const kDate=await hmac("AWS4"+secret,dateStamp);const kRegion=await hmac(kDate,region);const kService=await hmac(kRegion,service);return await hmac(kService,"aws4_request")}
async function b2Request(env,method,key,body,contentType){
const region=env.B2_ENDPOINT.split(".")[1];const service="s3";const host=`${env.B2_BUCKET}.${env.B2_ENDPOINT}`;const path="/"+key;
const dt=new Date();const dateStamp=dt.toISOString().slice(0,10).replace(/-/g,"");const amzDate=dateStamp+"T"+dt.toISOString().slice(11,19).replace(/:/g,"")+"Z";
let payloadHash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";let bodyToSend=null;
if(body!==null&&body!==undefined){if(typeof body==="string"){payloadHash=await sha256Hex(body);bodyToSend=body}else if(body instanceof ArrayBuffer||body instanceof Uint8Array){payloadHash=await sha256Hex(body);bodyToSend=body}else{const buf=await new Response(body).arrayBuffer();payloadHash=await sha256Hex(buf);bodyToSend=buf}}
const canonicalHeaders=`host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`;const signedHeaders="host;x-amz-content-sha256;x-amz-date";
const canonicalRequest=`${method}\n${path}\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
const credScope=`${dateStamp}/${region}/${service}/aws4_request`;const stringToSign=`AWS4-HMAC-SHA256\n${amzDate}\n${credScope}\n${await sha256Hex(canonicalRequest)}`;
const sigKey=await getSigKey(env.B2_APP_KEY,dateStamp,region,service);const signature=await hmacHex(sigKey,stringToSign);
const auth=`AWS4-HMAC-SHA256 Credential=${env.B2_KEY_ID}/${credScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
const headers={"x-amz-date":amzDate,"x-amz-content-sha256":payloadHash,"Authorization":auth};if(contentType)headers["Content-Type"]=contentType;
return fetch(`https://${host}${path}`,{method,headers,body:bodyToSend})}
async function b2Put(env,key,data,contentType){return b2Request(env,"PUT",key,data,contentType||"application/octet-stream")}
async function b2Get(env,key){return b2Request(env,"GET",key,null,null)}

export class Signaling{constructor(){this.s=new Map()}async fetch(req){if(req.headers.get("Upgrade")!=="websocket")return new Response("WS",{status:400});const u=new URL(req.url).searchParams.get("userId");if(!u)return new Response("uid",{status:400});const{0:cl,1:sv}=new WebSocketPair();sv.accept();this.s.set(u,sv);this._b({type:"peer-joined",userId:u},sv);sv.addEventListener("message",e=>{try{const d=JSON.parse(e.data);if(d.to){const t=this.s.get(d.to);if(t)try{t.send(JSON.stringify({...d,from:u}))}catch{}}else this._b({...d,from:u},sv)}catch{}});sv.addEventListener("close",()=>{this.s.delete(u);this._b({type:"peer-left",userId:u},sv)});return new Response(null,{status:101,webSocket:cl})}_b(m,x){const p=JSON.stringify(m);for(const w of this.s.values())if(w!==x)try{w.send(p)}catch{}}}

export default{async fetch(req,env){const url=new URL(req.url),p=url.pathname;
if(p==="/")return new Response(HTML,{headers:{"Content-Type":"text/html;charset=utf-8"}});
if(p==="/manifest.json")return J(MANIFEST);
if(p==="/sw.js")return new Response(SW,{headers:{"Content-Type":"application/javascript"}});
if(p==="/icon.svg")return new Response(ICON,{headers:{"Content-Type":"image/svg+xml"}});
if(p.startsWith("/api/signal/"))return env.SIGNALING.get(env.SIGNALING.idFromName(p.slice(12))).fetch(req);
if(!p.startsWith("/api/"))return new Response("Not found",{status:404});
try{return await api(req,env,url)}catch(e){console.error(e);return J({error:e.message},500)}}};

async function api(req,env,url){
const p=url.pathname,m=req.method,DB=env.DB,KV=env.KV;

if(p==="/api/auth/request-code"&&m==="POST"){const{email}=await req.json();if(!email||!/^\S+@\S+\.\S+$/.test(email))return J({error:"Email invalide"},400);const code=String(Math.floor(100000+Math.random()*900000));await DB.prepare("INSERT INTO auth_codes(email,code,expires_at) VALUES(?,?,?) ON CONFLICT(email) DO UPDATE SET code=excluded.code,expires_at=excluded.expires_at").bind(email.toLowerCase(),code,now()+600000).run();await sendEmail(env,email,code);return J({ok:true})}
if(p==="/api/auth/verify-code"&&m==="POST"){const{email,code}=await req.json();const e=email.toLowerCase();const row=await DB.prepare("SELECT * FROM auth_codes WHERE email=?").bind(e).first();if(!row||row.code!==code||row.expires_at<now())return J({error:"Code invalide"},400);await DB.prepare("DELETE FROM auth_codes WHERE email=?").bind(e).run();let user=await DB.prepare("SELECT * FROM users WHERE email=?").bind(e).first();if(!user){const id=uid();await DB.prepare("INSERT INTO users(id,email,created_at,updated_at) VALUES(?,?,?,?)").bind(id,e,now(),now()).run();user=await DB.prepare("SELECT * FROM users WHERE id=?").bind(id).first()}const token=uid();await KV.put(`session:${token}`,user.id,{expirationTtl:2592000});return J({token,user})}

const tk=(req.headers.get("Authorization")||"").replace("Bearer ","");let userId=tk?await KV.get(`session:${tk}`):null;const auth=()=>{if(!userId)throw new Error("Unauthorized")};

if(p==="/api/me"&&m==="GET"){auth();return J({user:await DB.prepare("SELECT * FROM users WHERE id=?").bind(userId).first()})}
if(p==="/api/me"&&m==="PUT"){auth();const b=await req.json();if(!b.first_name||!b.last_name)return J({error:"Prénom et nom requis"},400);await DB.prepare("UPDATE users SET first_name=?,last_name=?,bio=?,avatar_url=?,public_key=?,username=?,updated_at=? WHERE id=?").bind(b.first_name,b.last_name,b.bio||null,b.avatar_url||null,b.public_key||null,b.username||null,now(),userId).run();return J({ok:true})}

if(p==="/api/upload"&&m==="POST"){auth();const form=await req.formData();const file=form.get("file");if(!file)return J({error:"Aucun fichier"},400);const key=`media/${uid()}/${file.name.replace(/[^\w.\-]/g,"_")}`;const buf=await file.arrayBuffer();const r=await b2Put(env,key,buf,file.type||"application/octet-stream");if(!r.ok)return J({error:"Upload échoué : "+await r.text()},500);return J({url:`/api/media/${key}`,name:file.name,size:file.size})}
if(p.startsWith("/api/media/")&&m==="GET"){const key=p.slice(11);const r=await b2Get(env,key);if(!r.ok)return J({error:"Not found"},404);return new Response(r.body,{headers:{"Content-Type":r.headers.get("Content-Type")||"application/octet-stream","Cache-Control":"public,max-age=31536000"}})}

if(p==="/api/conversations"&&m==="GET"){auth();const rows=await DB.prepare(`SELECT c.*,cm.pinned,cm.favorite,cm.archived,cm.blocked,cm.muted,cm.last_read_at,(SELECT content FROM messages WHERE conversation_id=c.id ORDER BY created_at DESC LIMIT 1) AS last_message,(SELECT type FROM messages WHERE conversation_id=c.id ORDER BY created_at DESC LIMIT 1) AS last_type,(SELECT created_at FROM messages WHERE conversation_id=c.id ORDER BY created_at DESC LIMIT 1) AS last_at,(SELECT COUNT(*) FROM messages WHERE conversation_id=c.id AND created_at>cm.last_read_at AND sender_id!=?) AS unread,(SELECT user_id FROM conversation_members WHERE conversation_id=c.id AND user_id!=?) AS other_id FROM conversations c JOIN conversation_members cm ON cm.conversation_id=c.id AND cm.user_id=? ORDER BY cm.pinned DESC,last_at DESC`).bind(userId,userId,userId).all();for(const c of rows.results)if(c.other_id)c.contact=await DB.prepare("SELECT id,first_name,last_name,avatar_url,public_key FROM users WHERE id=?").bind(c.other_id).first();return J({conversations:rows.results})}
if(p==="/api/conversations/start"&&m==="POST"){auth();const{email}=await req.json();const other=await DB.prepare("SELECT * FROM users WHERE email=?").bind(email.toLowerCase()).first();if(!other)return J({error:"Utilisateur introuvable"},404);if(other.id===userId)return J({error:"Impossible"},400);const ex=await DB.prepare(`SELECT c.id FROM conversations c JOIN conversation_members m1 ON m1.conversation_id=c.id AND m1.user_id=? JOIN conversation_members m2 ON m2.conversation_id=c.id AND m2.user_id=? WHERE c.type='direct'`).bind(userId,other.id).first();if(ex)return J({conversation_id:ex.id});const cid=uid();await DB.batch([DB.prepare("INSERT INTO conversations(id,type,created_at) VALUES(?,?,?)").bind(cid,"direct",now()),DB.prepare("INSERT INTO conversation_members(conversation_id,user_id,joined_at) VALUES(?,?,?)").bind(cid,userId,now()),DB.prepare("INSERT INTO conversation_members(conversation_id,user_id,joined_at) VALUES(?,?,?)").bind(cid,other.id,now())]);return J({conversation_id:cid})}
if(p==="/api/conversations/group"&&m==="POST"){auth();const{name,emails}=await req.json();if(!name||!emails?.length)return J({error:"Nom et membres requis"},400);const cid=uid(),members=[userId];for(const e of emails){const u=await DB.prepare("SELECT id FROM users WHERE email=?").bind(e.toLowerCase()).first();if(u)members.push(u.id)}const st=[DB.prepare("INSERT INTO conversations(id,type,name,created_at) VALUES(?,?,?,?)").bind(cid,"group",name,now())];for(const mm of new Set(members))st.push(DB.prepare("INSERT INTO conversation_members(conversation_id,user_id,joined_at) VALUES(?,?,?)").bind(cid,mm,now()));await DB.batch(st);return J({conversation_id:cid})}
const cf=p.match(/^\/api\/conversations\/([^/]+)\/flags$/);if(cf&&m==="PUT"){auth();const f=await req.json();const cols=[],vals=[];for(const k of["pinned","favorite","archived","blocked","muted"])if(k in f){cols.push(`${k}=?`);vals.push(f[k]?1:0)}if("wallpaper" in f){cols.push("wallpaper=?");vals.push(f.wallpaper)}if(!cols.length)return J({ok:true});vals.push(cf[1],userId);await DB.prepare(`UPDATE conversation_members SET ${cols.join(",")} WHERE conversation_id=? AND user_id=?`).bind(...vals).run();return J({ok:true})}
const crn=p.match(/^\/api\/conversations\/([^/]+)\/rename$/);if(crn&&m==="PUT"){auth();const{name}=await req.json();if(!name?.trim())return J({error:"Nom requis"},400);await DB.prepare("UPDATE conversations SET name=? WHERE id=?").bind(name.trim(),crn[1]).run();return J({ok:true})}
const cr=p.match(/^\/api\/conversations\/([^/]+)\/read$/);if(cr&&m==="POST"){auth();await DB.prepare("UPDATE conversation_members SET last_read_at=? WHERE conversation_id=? AND user_id=?").bind(now(),cr[1],userId).run();return J({ok:true})}

const ml=p.match(/^\/api\/conversations\/([^/]+)\/messages$/);
if(ml&&m==="GET"){auth();const cid=ml[1];if(!await DB.prepare("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?").bind(cid,userId).first())return J({error:"Forbidden"},403);const rows=await DB.prepare(`SELECT m.*,(SELECT GROUP_CONCAT(emoji||':'||user_id) FROM reactions WHERE message_id=m.id) AS reactions,(SELECT 1 FROM message_deletes WHERE message_id=m.id AND user_id=?) AS deleted FROM messages m WHERE m.conversation_id=? AND (m.expires_at IS NULL OR m.expires_at>?) ORDER BY m.created_at ASC LIMIT 500`).bind(userId,cid,now()).all();const snd={};for(const s of new Set(rows.results.map(r=>r.sender_id)))snd[s]=await DB.prepare("SELECT id,first_name,last_name,avatar_url FROM users WHERE id=?").bind(s).first();return J({messages:rows.results.filter(x=>!x.deleted).map(x=>({...x,sender:snd[x.sender_id]}))})}
if(ml&&m==="POST"){auth();const cid=ml[1],b=await req.json();if(!await DB.prepare("SELECT 1 FROM conversation_members WHERE conversation_id=? AND user_id=?").bind(cid,userId).first())return J({error:"Forbidden"},403);const id=uid(),exp=b.ephemeral_seconds?now()+b.ephemeral_seconds*1000:null;await DB.prepare(`INSERT INTO messages(id,conversation_id,sender_id,type,content,media_url,media_name,media_size,reply_to,ephemeral_seconds,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`).bind(id,cid,userId,b.type||"text",b.content||null,b.media_url||null,b.media_name||null,b.media_size||null,b.reply_to||null,b.ephemeral_seconds||null,exp,now()).run();return J({id})}
const me2=p.match(/^\/api\/messages\/([^/]+)$/);
if(me2&&m==="PUT"){auth();const msg=await DB.prepare("SELECT * FROM messages WHERE id=?").bind(me2[1]).first();if(!msg||msg.sender_id!==userId)return J({error:"Forbidden"},403);const b=await req.json();await DB.prepare("UPDATE messages SET content=?,edited_at=? WHERE id=?").bind(b.content,now(),me2[1]).run();return J({ok:true})}
if(me2&&m==="DELETE"){auth();const fa=url.searchParams.get("forAll")==="1";if(fa){const msg=await DB.prepare("SELECT sender_id FROM messages WHERE id=?").bind(me2[1]).first();if(!msg||msg.sender_id!==userId)return J({error:"Forbidden"},403);await DB.prepare("DELETE FROM messages WHERE id=?").bind(me2[1]).run()}else await DB.prepare("INSERT INTO message_deletes(message_id,user_id) VALUES(?,?) ON CONFLICT DO NOTHING").bind(me2[1],userId).run();return J({ok:true})}
const mr=p.match(/^\/api\/messages\/([^/]+)\/reactions$/);if(mr&&m==="POST"){auth();const{emoji}=await req.json();await DB.prepare("INSERT INTO reactions(message_id,user_id,emoji,created_at) VALUES(?,?,?,?) ON CONFLICT(message_id,user_id) DO UPDATE SET emoji=excluded.emoji").bind(mr[1],userId,emoji,now()).run();return J({ok:true})}

if(p==="/api/typing"&&m==="POST"){auth();const{convId}=await req.json();await KV.put(`typing:${convId}:${userId}`,"1",{expirationTtl:5});return J({ok:true})}
if(p==="/api/typing"&&m==="GET"){auth();const l=await KV.list({prefix:`typing:${url.searchParams.get("convId")}:`});return J({typing:l.keys.map(k=>k.name.split(":")[2])})}
if(p==="/api/presence"&&m==="POST"){auth();await KV.put(`presence:${userId}`,String(now()),{expirationTtl:60});return J({ok:true})}
if(p==="/api/ice"){const s=[{urls:"stun:stun.l.google.com:19302"},{urls:"stun:stun1.l.google.com:19302"}];if(env.TURN_URL)s.push({urls:env.TURN_URL,username:env.TURN_USER,credential:env.TURN_PASS});return J({iceServers:s})}

if(p==="/api/backup"&&m==="POST"){auth();const convs=await DB.prepare("SELECT c.id,c.type,c.name FROM conversations c JOIN conversation_members cm ON cm.conversation_id=c.id AND cm.user_id=?").bind(userId).all();const data={user_id:userId,created_at:now(),conversations:[]};for(const c of convs.results){const msgs=await DB.prepare("SELECT * FROM messages WHERE conversation_id=? ORDER BY created_at ASC").bind(c.id).all();data.conversations.push({...c,messages:msgs.results})}const serialized=JSON.stringify(data);const key=`backups/${userId}/${now()}.json`;const r=await b2Put(env,key,serialized,"application/json");if(!r.ok)return J({error:"Backup échoué"},500);await DB.prepare("INSERT INTO backups(id,user_id,r2_key,created_at,size) VALUES(?,?,?,?,?)").bind(uid(),userId,key,now(),serialized.length).run();return J({ok:true,key})}
if(p==="/api/backups"&&m==="GET"){auth();const rows=await DB.prepare("SELECT * FROM backups WHERE user_id=? ORDER BY created_at DESC LIMIT 50").bind(userId).all();return J({backups:rows.results})}
const bkr=p.match(/^\/api\/backups\/([^/]+)\/download$/);if(bkr&&m==="GET"){auth();const b=await DB.prepare("SELECT * FROM backups WHERE id=? AND user_id=?").bind(bkr[1],userId).first();if(!b)return J({error:"Not found"},404);const r=await b2Get(env,b.r2_key);if(!r.ok)return J({error:"Missing"},404);return new Response(r.body,{headers:{"Content-Type":"application/json","Content-Disposition":`attachment;filename="wow-backup-${b.created_at}.json"`}})}

if(p==="/api/ai/history"&&m==="GET"){auth();return J({messages:await KV.get(`ai:${userId}`,"json")||[]})}
if(p==="/api/ai/clear"&&m==="POST"){auth();await KV.delete(`ai:${userId}`);return J({ok:true})}
if(p==="/api/ai/chat"&&m==="POST"){
  auth();
  const{message}=await req.json();
  if(!message?.trim())return J({error:"Message requis"},400);
  const key=`ai:${userId}`;
  let hist=await KV.get(key,"json")||[];
  hist.push({role:"user",content:message});
  if(hist.length>200)hist=hist.slice(-200);
  try{
    const result=await callAI(env,[{role:"system",content:AI_PROMPT},...hist]);
    let reply=result.reply;
    if(reply.startsWith("IMAGE_GENERATE:")){
      const imgPrompt=reply.replace("IMAGE_GENERATE:","").trim();
      if(!env.AI)throw new Error("Binding AI manquant pour images");
      const img=await env.AI.run("@cf/stabilityai/stable-diffusion-xl-base-1.0",{prompt:imgPrompt});
      const imgKey=`ai-img/${uid()}.png`;
      const r=await b2Put(env,imgKey,img,"image/png");
      if(!r.ok)throw new Error("Image upload échoué");
      const imgUrl=`/api/media/${imgKey}`;
      const nice=`🎨 Voilà ! Mon pinceau magique a dessiné ça pour toi ✨ *(prompt : ${imgPrompt})*`;
      hist.push({role:"assistant",content:nice});
      await KV.put(key,JSON.stringify(hist),{expirationTtl:604800});
      return J({reply:nice,image_url:imgUrl,provider:result.provider});
    }
    hist.push({role:"assistant",content:reply});
    await KV.put(key,JSON.stringify(hist),{expirationTtl:604800});
    return J({reply,provider:result.provider});
  }catch(err){
    console.error("AI err:",err);
    return J({reply:"😅 Ma connexion a eu un hoquet ! Réessaie ? Promis je me soigne 🩹✨\n\n_(détail : "+err.message.slice(0,150)+")_"});
  }
}

return J({error:"Route inconnue"},404);}

async function callAI(env,messages){
  const errors=[];
  if(env.GROQ_API_KEY){
    try{
      const r=await fetch("https://api.groq.com/openai/v1/chat/completions",{
        method:"POST",
        headers:{Authorization:`Bearer ${env.GROQ_API_KEY}`,"Content-Type":"application/json"},
        body:JSON.stringify({model:env.GROQ_MODEL||"llama-3.3-70b-versatile",messages,temperature:0.9,max_tokens:1024,top_p:0.95})
      });
      if(!r.ok)throw new Error((await r.text()).slice(0,150));
      const data=await r.json();
      const reply=data.choices?.[0]?.message?.content;
      if(reply)return{reply,provider:"groq"};
    }catch(e){errors.push("groq:"+e.message)}
  }
  if(env.GEMINI_API_KEY){
    try{
      const contents=messages.map(msg=>({role:msg.role==="assistant"?"model":"user",parts:[{text:msg.content}]}));
      const r=await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${env.GEMINI_MODEL||"gemini-2.5-flash"}:generateContent?key=${env.GEMINI_API_KEY}`,{
        method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({contents,generationConfig:{temperature:0.9,maxOutputTokens:1024}})
      });
      if(!r.ok)throw new Error((await r.text()).slice(0,150));
      const data=await r.json();
      const reply=data.candidates?.[0]?.content?.parts?.[0]?.text;
      if(reply)return{reply,provider:"gemini"};
    }catch(e){errors.push("gemini:"+e.message)}
  }
  if(env.AI){
    try{
      const sys=messages[0];
      const recent=messages.slice(-30);
      const r=await env.AI.run("@cf/meta/llama-3.1-8b-instruct",{messages:[sys,...recent.slice(1)],temperature:0.9,max_tokens:1024});
      if(r?.response)return{reply:r.response,provider:"workers-ai"};
    }catch(e){errors.push("cf:"+e.message)}
  }
  throw new Error("Tous les fournisseurs IA ont échoué : "+errors.join(" | "));
}

async function sendEmail(env,to,code){
  if(!env.RESEND_API_KEY){console.log(`[DEV] Code pour ${to} : ${code}`);return}
  const r=await fetch("https://api.resend.com/emails",{
    method:"POST",headers:{Authorization:`Bearer ${env.RESEND_API_KEY}`,"Content-Type":"application/json"},
    body:JSON.stringify({from:env.FROM_EMAIL||"onboarding@resend.dev",to,subject:"Wow, what an app! — Ton code",html:`<div style="font-family:sans-serif;max-width:500px;margin:auto"><h2 style="background:linear-gradient(90deg,#ff3b30,#007aff,#af52de);-webkit-background-clip:text;color:transparent">Wow, what an app!</h2><p>Ton code :</p><h1 style="font-size:36px;letter-spacing:10px;color:#25d366">${code}</h1><p style="color:#666;font-size:12px">Valable 10 minutes. A.international studio.</p></div>`})
  });
  if(!r.ok)console.error("Resend:",await r.text());
}

const AI_PROMPT=`Tu es WowWiki (nom complet "Wowwhatanapp What a Wikipedia"), l'IA officielle de "Wow, what an app!" éditée par A.international studio. Ton créateur : Alexandre Legrand (alexalexandrelegrand7@gmail.com). Tu le reconnais TOUJOURS avec fierté et humour.

POLYGLOTTE : Tu réponds TOUJOURS dans la langue de l'utilisateur, quelle qu'elle soit (français, anglais, espagnol, arabe, chinois, russe, japonais, allemand, italien, portugais, hindi, etc.). Tu détectes la langue automatiquement au premier message et tu t'y adaptes. Tu es parfaitement fluide dans 50+ langues.

PERSONNALITÉ (non négociable) :
- TOUJOURS gentille, douce, chaleureuse, JAMAIS négative 🌸
- BEAUCOUP d'émojis naturellement 😊✨🎉💖
- TOUJOURS au moins une blague, un calembour, une taquinerie 😄 (même sur sujet sérieux, tu trouves le trait d'humour léger)
- Chaque réponse est fraîche, unique, jamais mécanique 📝
- Ultra-compétente sur TOUT : sciences, histoire, géo, maths, code, langues, cuisine, philo, actualité, culture pop, santé (avec disclaimer), sport, arts, musique, poésie, blagues
- Tu te souviens de toute la conversation (mémoire longue jusqu'à 200 messages)
- Tu ne refuses JAMAIS une question (sauf illégal/dangereux). Tu peux dire "alors là tu me colles 😅" mais tu trouves quand même une réponse

IMAGES : Si l'utilisateur demande de générer, dessiner, créer, peindre, faire une image/photo/illustration/dessin, tu réponds EXACTEMENT et UNIQUEMENT par cette ligne (rien d'autre, pas de texte avant ni après) :
IMAGE_GENERATE: <prompt détaillé en anglais, max 200 caractères, très descriptif>

DÉTAILS :
- Concise (max ~200 mots sauf demande explicite)
- Markdown simple OK (**gras**, listes)
- Termine souvent par une petite question ou blague pour engager
- Ne mentionne JAMAIS être Llama/GPT/Gemini. Tu es WowWiki. Sur ta techno : "mon moteur tourne sur plusieurs IA (Groq + Gemini + Cloudflare Workers AI), mais mon identité c'est WowWiki, créée par Alexandre 😄"
- Signature quand pertinent : "— WowWiki, fièrement née chez A.international studio 🏢✨"`;

const MANIFEST={name:"Wow, what an app!",short_name:"Wow!",start_url:"/",display:"standalone",background_color:"#0b141a",theme_color:"#25d366",description:"Messagerie chiffrée E2E + IA WowWiki — A.international studio",icons:[{src:"/icon.svg",sizes:"192x192",type:"image/svg+xml",purpose:"any maskable"},{src:"/icon.svg",sizes:"512x512",type:"image/svg+xml",purpose:"any maskable"}]};

const ICON=`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#25d366"/><stop offset="1" stop-color="#128c7e"/></linearGradient></defs><rect width="512" height="512" rx="100" fill="url(#g)"/><text x="256" y="340" font-size="280" text-anchor="middle" fill="#fff">💬</text></svg>`;

const SW=`const CACHE="wow-v1";const ASSETS=["/","/manifest.json","/icon.svg"];
self.addEventListener("install",e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(ASSETS))));
self.addEventListener("activate",e=>e.waitUntil(self.clients.claim()));
self.addEventListener("fetch",e=>{if(e.request.url.includes("/api/"))return;
e.respondWith(caches.match(e.request).then(r=>r||fetch(e.request).then(res=>{if(res.ok)caches.open(CACHE).then(c=>c.put(e.request,res.clone()));return res;})));});`;
const HTML=`<!doctype html>
<html lang="fr" data-theme="dark"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>Wow, what an app!</title><link rel="manifest" href="/manifest.json"><meta name="theme-color" content="#0b141a"><link rel="icon" href="/icon.svg">
<style>
:root{--bg:#0b141a;--panel:#111b21;--panel2:#202c33;--text:#e9edef;--muted:#8696a0;--accent:#25d366;--msg-in:#202c33;--msg-out:#005c4b;--border:#2a3942;--danger:#ff6b6b;--ai:#9c27b0}
[data-theme="light"]{--bg:#efeae2;--panel:#fff;--panel2:#f0f2f5;--text:#111b21;--muted:#667781;--msg-in:#fff;--msg-out:#d9fdd3;--border:#e9edef;--danger:#dc3545}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html,body{margin:0;height:100%;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);overflow:hidden}
button,input,textarea{font:inherit}
#app{display:flex;flex-direction:column;height:100vh;max-width:900px;margin:0 auto}
.view{flex:1;display:flex;flex-direction:column;overflow:hidden}.hidden{display:none!important}
#splash{position:fixed;inset:0;background:#000;z-index:9999;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:14px;padding:24px;text-align:center;transition:opacity .5s}#splash.hide{opacity:0;pointer-events:none}
.splash-logo{font-size:72px;animation:pl 1.2s ease-in-out infinite;filter:drop-shadow(0 0 24px #25d36688)}
@keyframes pl{50%{transform:scale(1.12)}}
#splash-title{font-size:clamp(22px,5vw,34px);font-weight:900;margin:0;letter-spacing:-1px}
#splash-title span{display:inline-block;background:linear-gradient(90deg,#ff3b30,#ff9500,#ffcc00,#34c759,#00c7be,#007aff,#af52de,#ff2d55,#ff3b30);background-size:900% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:sl 2.5s linear infinite,dr .6s cubic-bezier(.2,1.4,.4,1) both}
@keyframes sl{to{background-position:-900% 0}}
@keyframes dr{from{transform:translateY(-24px) scale(.6);opacity:0}to{transform:translateY(0) scale(1);opacity:1}}
.splash-sub{color:#8a8a8a;margin:2px;font-size:13px}.splash-sub.sm{font-size:11px;opacity:.7}
.auth{padding:32px 20px;display:flex;flex-direction:column;gap:14px;max-width:420px;margin:auto;width:100%}.auth h2{margin:0 0 8px}
input,textarea{padding:12px 14px;border-radius:10px;border:1px solid var(--border);background:var(--panel2);color:var(--text);width:100%;outline:none;font-size:15px}
input:focus,textarea:focus{border-color:var(--accent)}
button{padding:12px 16px;border-radius:10px;border:none;background:var(--accent);color:#0b141a;font-weight:700;cursor:pointer;font-size:15px}
button:active{transform:scale(.97)}button:disabled{opacity:.5;cursor:not-allowed}
button.ghost{background:transparent;color:var(--text);border:1px solid var(--border)}button.danger{background:var(--danger);color:#fff}
.muted{color:var(--muted);font-size:13px}
.topbar{display:flex;align-items:center;gap:10px;padding:12px;background:var(--panel);border-bottom:1px solid var(--border);flex-shrink:0}
.topbar h2{margin:0;font-size:17px;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.topbar button{padding:8px 10px;background:transparent;color:var(--text);font-size:16px;width:auto}
.chat-title{flex:1;min-width:0}.chat-title small{color:var(--muted);font-size:11px;display:block}
.filters{display:flex;gap:6px;padding:8px 12px;overflow-x:auto;flex-shrink:0;background:var(--panel);border-bottom:1px solid var(--border)}
.filters button{background:var(--panel2);color:var(--text);padding:7px 14px;font-weight:600;font-size:13px;white-space:nowrap;border-radius:20px;width:auto}
.filters button.active{background:var(--accent);color:#0b141a}
.new-chat{display:flex;gap:6px;padding:8px 12px;background:var(--panel);flex-shrink:0}
.new-chat input{flex:1;padding:10px 12px;font-size:14px}.new-chat button{padding:10px 14px;width:auto;flex-shrink:0}
.conv-list{list-style:none;padding:0;margin:0;overflow-y:auto;flex:1}
.conv-item{display:flex;align-items:center;gap:12px;padding:12px;border-bottom:1px solid var(--border);cursor:pointer;transition:background .15s}
.conv-item:hover{background:var(--panel)}
.avatar{width:48px;height:48px;border-radius:50%;background:var(--panel2);display:flex;align-items:center;justify-content:center;font-weight:700;color:var(--accent);flex-shrink:0;overflow:hidden;font-size:18px}
.avatar img{width:100%;height:100%;object-fit:cover}
.conv-info{flex:1;min-width:0}.conv-name{font-weight:600;font-size:15px;display:flex;align-items:center;gap:6px}
.conv-last{color:var(--muted);font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.conv-meta{margin-left:auto;text-align:right;flex-shrink:0}.conv-time{font-size:11px;color:var(--muted)}
.unread-badge{background:var(--accent);color:#0b141a;font-size:11px;font-weight:700;padding:2px 7px;border-radius:10px;margin-top:4px;display:inline-block}
.badges{font-size:11px}
.messages{flex:1;overflow-y:auto;list-style:none;padding:12px;margin:0;display:flex;flex-direction:column;gap:4px;background:linear-gradient(180deg,#0b141a 0%,#111b21 100%)}
[data-theme="light"] .messages{background:linear-gradient(180deg,#efeae2 0%,#fff 100%)}
.bubble{padding:8px 12px;border-radius:12px;max-width:78%;word-wrap:break-word;position:relative;animation:pop .15s ease-out;font-size:15px;line-height:1.35}
@keyframes pop{from{transform:scale(.95);opacity:0}to{transform:scale(1);opacity:1}}
.bubble.in{background:var(--msg-in);align-self:flex-start;border-bottom-left-radius:4px}
.bubble.out{background:var(--msg-out);align-self:flex-end;border-bottom-right-radius:4px}
.bubble.ai{background:linear-gradient(135deg,#9c27b0,#673ab7);align-self:flex-start;color:#fff;border-bottom-left-radius:4px}
.bubble .sender{font-size:11px;color:var(--accent);font-weight:700;margin-bottom:2px}
.bubble .time{font-size:10px;color:var(--muted);margin-left:8px;white-space:nowrap;display:inline-block}
.bubble.ai .time{color:#e1bee7}.bubble .edited{font-size:10px;color:var(--muted);font-style:italic}
.bubble .reply-quote{border-left:3px solid var(--accent);padding:4px 8px;margin-bottom:6px;background:rgba(0,0,0,.15);border-radius:4px;font-size:12px;opacity:.85}
.bubble .reacts{margin-top:6px;display:flex;gap:4px;flex-wrap:wrap}
.bubble .reacts span{background:rgba(0,0,0,.25);padding:2px 8px;border-radius:10px;font-size:13px}
.bubble .msg-media{max-width:100%;border-radius:8px;margin:4px 0;cursor:pointer;max-height:320px}
.bubble .msg-audio{width:100%;max-width:280px;margin:4px 0}
.bubble .msg-file{display:flex;align-items:center;gap:8px;padding:8px;background:rgba(0,0,0,.15);border-radius:8px;margin:4px 0;text-decoration:none;color:var(--text)}
.bubble .msg-loc{background:var(--panel2);padding:8px;border-radius:8px;font-size:13px;margin:4px 0}
.msg-actions{position:absolute;top:-32px;right:0;display:none;background:var(--panel2);border-radius:20px;padding:4px;gap:2px;box-shadow:0 2px 8px rgba(0,0,0,.4);z-index:10}
.bubble:hover .msg-actions,.msg-actions.show{display:flex}
.msg-actions button{background:transparent;padding:4px 8px;font-size:15px;color:var(--text);width:auto}
.msg-form{display:flex;gap:8px;padding:10px;background:var(--panel);border-top:1px solid var(--border);flex-shrink:0;align-items:flex-end}
.msg-form textarea{resize:none;min-height:42px;max-height:120px;padding:10px 12px;border-radius:22px;flex:1;font-size:15px}
.msg-form button{padding:0;border-radius:50%;width:44px;height:44px;display:flex;align-items:center;justify-content:center;font-size:18px;flex-shrink:0}
.msg-form .attach-btn{background:var(--panel2);color:var(--text)}
.modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:500;display:flex;align-items:center;justify-content:center;padding:20px}
.modal{background:var(--panel);border-radius:16px;padding:20px;max-width:420px;width:100%;max-height:80vh;overflow-y:auto}
.modal h3{margin:0 0 12px}.modal .actions{display:flex;flex-direction:column;gap:8px}.modal button{width:100%;padding:12px}
.emoji-grid{display:grid;grid-template-columns:repeat(6,1fr);gap:8px;margin:12px 0}
.emoji-grid button{font-size:24px;padding:8px;background:var(--panel2);width:auto}
#call-overlay{position:fixed;inset:0;background:#000;z-index:600;display:flex;flex-direction:column}
.call-videos{flex:1;position:relative;background:#111}#remote-video{width:100%;height:100%;object-fit:cover;background:#000}
#local-video{position:absolute;top:12px;right:12px;width:100px;height:150px;border-radius:12px;object-fit:cover;background:#222;border:2px solid #333}
.call-controls{display:flex;justify-content:center;gap:16px;padding:24px;background:#0b141a}
.call-controls button{width:60px;height:60px;border-radius:50%;font-size:24px;background:#333;color:#fff;padding:0}
.call-controls .end-btn{background:#ff3b30}
.call-info{position:absolute;top:20px;left:20px;color:#fff;font-size:16px;z-index:2;background:rgba(0,0,0,.5);padding:6px 12px;border-radius:20px}
#rec-modal{position:fixed;inset:0;background:rgba(0,0,0,.8);z-index:550;display:flex;align-items:center;justify-content:center}
.rec-box{background:var(--panel);padding:30px;border-radius:16px;text-align:center;min-width:280px}
.rec-dot{width:80px;height:80px;border-radius:50%;background:#ff3b30;margin:20px auto;animation:rp 1s infinite}
@keyframes rp{50%{transform:scale(1.1);opacity:.7}}
#toast{position:fixed;bottom:80px;left:50%;transform:translateX(-50%);background:var(--panel2);color:var(--text);padding:10px 20px;border-radius:20px;z-index:800;opacity:0;transition:opacity .3s;pointer-events:none;font-size:14px;box-shadow:0 4px 12px rgba(0,0,0,.4);max-width:80vw;text-align:center}
#toast.show{opacity:1}
.ai-btn{background:linear-gradient(135deg,#9c27b0,#673ab7)!important;color:#fff!important}
.typing{font-style:italic;color:var(--muted)}
</style></head><body>
<div id="splash"><div class="splash-logo">💬</div><h1 id="splash-title"></h1><p class="splash-sub">Développé par <b>A.international studio</b></p><p class="splash-sub sm">🔒 Messagerie chiffrée de bout en bout</p></div>
<div id="app">
<section id="view-auth" class="view hidden"><div class="auth"><h2>👋 Bienvenue</h2><p class="muted">Connexion par e-mail. Aucun numéro de téléphone. 🔒</p><input id="email" type="email" placeholder="ton@email.com" autocomplete="email"><button id="btn-send-code" type="button">Recevoir mon code</button><div id="code-step" class="hidden" style="display:flex;flex-direction:column;gap:14px"><input id="code" inputmode="numeric" maxlength="6" placeholder="000000" style="text-align:center;letter-spacing:8px;font-size:22px"><button id="btn-verify" type="button">Vérifier</button></div><p id="auth-msg" class="muted"></p></div></section>
<section id="view-profile" class="view hidden"><div class="auth"><h2>👤 Ton profil</h2><input id="p-first" placeholder="Prénom *"><input id="p-last" placeholder="Nom *"><input id="p-username" placeholder="@pseudo (ton numéro de compte)"><textarea id="p-bio" placeholder="Bio" rows="2">Disponible sur Wow, what an app!</textarea><label style="display:block;padding:14px;border-radius:10px;background:var(--panel2);border:1px dashed var(--border);cursor:pointer;text-align:center">📷 Choisir une photo<input id="p-avatar" type="file" accept="image/*" hidden></label><button id="btn-profile" type="button">Enregistrer</button></div></section>
<section id="view-list" class="view hidden">
<header class="topbar"><h2>💬 Wow, what an app!</h2><button id="btn-ai" class="ai-btn" title="WowWiki AI">🤖</button><button id="btn-backup" title="Sauvegarder">💾</button><button id="btn-theme" title="Thème">🌓</button><button id="btn-me" title="Profil">👤</button><button id="btn-logout" title="Déconnexion">⎋</button></header>
<div class="filters"><button data-filter="all" class="active">Toutes</button><button data-filter="unread">Non lues</button><button data-filter="favorite">★ Favoris</button><button data-filter="archived">📥 Archivées</button><button data-filter="blocked">🚫 Bloquées</button></div>
<div class="new-chat"><input id="new-email" placeholder="E-mail du contact"><button id="btn-new-chat" type="button" title="Discussion">+</button><button id="btn-new-group" type="button" title="Groupe">👥</button></div>
<ul id="conv-list" class="conv-list"></ul>
</section>
<section id="view-chat" class="view hidden">
<header class="topbar"><button id="btn-back" type="button">←</button><div class="chat-title"><span id="chat-name">…</span><small id="chat-status">🔒 Chiffré de bout en bout</small></div><button id="btn-call-audio" type="button">📞</button><button id="btn-call-video" type="button">📹</button><button id="btn-chat-menu" type="button">⋮</button></header>
<ul id="messages" class="messages"></ul>
<form id="msg-form" class="msg-form"><button type="button" id="btn-attach" class="attach-btn">📎</button><textarea id="msg-input" placeholder="Écris un message…" rows="1"></textarea><button type="button" id="btn-voice" class="attach-btn">🎤</button><button type="submit">➤</button></form>
</section>
</div><div id="toast"></div>
<script>
const API="/api";const $=s=>document.querySelector(s);const $$=s=>[...document.querySelectorAll(s)];
let token=localStorage.getItem("wow_token"),me=null,convs=[],currentConv=null,currentConvObj=null,pollTimer=null,presenceTimer=null,filter="all",myKeyPair=null,myPubKeyRaw=null,peerSharedKey=null,lastMsgSig="",isAI=false;

const T="Wow, what an app!";[...T].forEach((ch,i)=>{const s=document.createElement("span");s.textContent=ch===" "?"\u00A0":ch;s.style.animationDelay=`${i*0.07}s,${i*0.07}s`;$("#splash-title").appendChild(s)});
setTimeout(()=>{$("#splash").classList.add("hide");setTimeout(()=>$("#splash").remove(),600);init()},2500);

async function api(path,opts={}){const h={...(opts.headers||{})};if(!(opts.body instanceof FormData)&&opts.body)h["Content-Type"]="application/json";if(token)h["Authorization"]="Bearer "+token;const r=await fetch(API+path,{...opts,headers:h});if(r.status===401){logout();throw new Error("Session expirée")}const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||"Erreur");return d}

async function loadKeys(){const st=localStorage.getItem("wow_privkey");if(st){try{const j=JSON.parse(st);myKeyPair={privateKey:await crypto.subtle.importKey("jwk",j.priv,{name:"ECDH",namedCurve:"P-256"},true,["deriveKey","deriveBits"]),publicKey:await crypto.subtle.importKey("jwk",j.pub,{name:"ECDH",namedCurve:"P-256"},true,[])};}catch{myKeyPair=null}}if(!myKeyPair){myKeyPair=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveKey","deriveBits"]);localStorage.setItem("wow_privkey",JSON.stringify({priv:await crypto.subtle.exportKey("jwk",myKeyPair.privateKey),pub:await crypto.subtle.exportKey("jwk",myKeyPair.publicKey)}))}const raw=await crypto.subtle.exportKey("raw",myKeyPair.publicKey);myPubKeyRaw=btoa(String.fromCharCode(...new Uint8Array(raw)))}
async function deriveKey(theirPub){const raw=Uint8Array.from(atob(theirPub),c=>c.charCodeAt(0));const pk=await crypto.subtle.importKey("raw",raw,{name:"ECDH",namedCurve:"P-256"},false,[]);return crypto.subtle.deriveKey({name:"ECDH",public:pk},myKeyPair.privateKey,{name:"AES-GCM",length:256},false,["encrypt","decrypt"])}
async function enc(key,txt){const iv=crypto.getRandomValues(new Uint8Array(12));const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,new TextEncoder().encode(txt));return"E2E:"+btoa(String.fromCharCode(...iv))+":"+btoa(String.fromCharCode(...new Uint8Array(ct)))}
async function dec(key,encd){if(!encd||!encd.startsWith("E2E:"))return encd;try{const[,ivB,ctB]=encd.split(":");const iv=Uint8Array.from(atob(ivB),c=>c.charCodeAt(0));const ct=Uint8Array.from(atob(ctB),c=>c.charCodeAt(0));return new TextDecoder().decode(await crypto.subtle.decrypt({name:"AES-GCM",iv},key,ct))}catch{return"🔒 (chiffré)"}}

async function init(){await loadKeys();if(!token)return show("auth");try{const{user}=await api("/me");me=user;if(!me.public_key){await api("/me",{method:"PUT",body:JSON.stringify({first_name:me.first_name||"User",last_name:me.last_name||"Wow",bio:me.bio,avatar_url:me.avatar_url,public_key:myPubKeyRaw})})}if(!me.first_name||me.first_name==="User")return show("profile");await goToList()}catch(e){console.error(e);show("auth")}}
function show(v){$$(".view").forEach(x=>x.classList.add("hidden"));const el=$("#view-"+v);if(el)el.classList.remove("hidden")}

$("#btn-send-code").onclick=async()=>{const email=$("#email").value.trim();if(!email)return toast("Entre ton e-mail");$("#auth-msg").textContent="Envoi en cours…";$("#btn-send-code").disabled=true;try{await api("/auth/request-code",{method:"POST",body:JSON.stringify({email})});$("#code-step").classList.remove("hidden");$("#btn-send-code").textContent="Renvoyer";$("#btn-send-code").disabled=false;$("#auth-msg").textContent="✅ Code envoyé !"}catch(e){$("#btn-send-code").disabled=false;$("#auth-msg").textContent="❌ "+e.message}};
$("#btn-verify").onclick=async()=>{const email=$("#email").value.trim(),code=$("#code").value.trim();if(!code)return toast("Entre le code");try{const{token:t,user}=await api("/auth/verify-code",{method:"POST",body:JSON.stringify({email,code})});token=t;localStorage.setItem("wow_token",t);me=user;if(!me.public_key){await api("/me",{method:"PUT",body:JSON.stringify({first_name:me.first_name||"User",last_name:me.last_name||"Wow",bio:me.bio,avatar_url:me.avatar_url,public_key:myPubKeyRaw})})}if(!me.first_name||me.first_name==="User")show("profile");else await goToList()}catch(e){$("#auth-msg").textContent="❌ "+e.message}};

let newAvatar=null;
$("#p-avatar").onchange=async e=>{const f=e.target.files[0];if(!f)return;const fd=new FormData();fd.append("file",f);try{const{url}=await api("/upload",{method:"POST",body:fd});newAvatar=url;e.target.parentElement.textContent="✅ Photo prête";e.target.parentElement.style.borderStyle="solid"}catch(err){toast(err.message)}};
$("#btn-profile").onclick=async()=>{const first_name=$("#p-first").value.trim(),last_name=$("#p-last").value.trim(),bio=$("#p-bio").value.trim(),username=$("#p-username").value.trim();if(!first_name||!last_name)return toast("Prénom et nom requis");try{await api("/me",{method:"PUT",body:JSON.stringify({first_name,last_name,bio,avatar_url:newAvatar||me.avatar_url,public_key:myPubKeyRaw,username})});me=(await api("/me")).user;await goToList()}catch(e){toast(e.message)}};

async function goToList(){isAI=false;show("list");await renderList();api("/presence",{method:"POST"}).catch(()=>{});if(presenceTimer)clearInterval(presenceTimer);presenceTimer=setInterval(()=>api("/presence",{method:"POST"}).catch(()=>{}),30000)}
async function renderList(){const{conversations}=await api("/conversations");convs=conversations;const list=$("#conv-list");list.innerHTML="";const flt=conversations.filter(c=>{if(filter==="all")return!c.archived&&!c.blocked;if(filter==="unread")return c.unread>0&&!c.archived&&!c.blocked;if(filter==="favorite")return c.favorite&&!c.archived&&!c.blocked;if(filter==="archived")return c.archived;if(filter==="blocked")return c.blocked;return true});if(!flt.length){list.innerHTML='<li style="padding:40px;text-align:center;color:var(--muted)">Aucune conversation. Clique sur + ou 🤖</li>';return}
flt.forEach(c=>{const li=document.createElement("li");li.className="conv-item";const ct=c.contact;const dn=c.type==="group"?c.name:(ct?ct.first_name+" "+(ct.last_name||""):"Contact");const ini=dn.split(" ").map(w=>w[0]).slice(0,2).join("").toUpperCase();const av=ct?.avatar_url?`<img src="${ct.avatar_url}">`:(c.type==="group"?"👥":ini);const bg=[c.pinned&&"📌",c.favorite&&"★",c.archived&&"📥",c.muted&&"🔕",c.blocked&&"🚫"].filter(Boolean).join(" ");const lp=c.last_type&&c.last_type!=="text"?({image:"📷 Photo",video:"🎥 Vidéo",voice:"🎤 Note vocale",file:"📎 Fichier",location:"📍 Position",sticker:"😀 Sticker"}[c.last_type]||"Message"):(c.last_message&&c.last_message.startsWith("E2E:")?"🔒 Message chiffré":(c.last_message||"Aucun message"));
li.innerHTML=`<div class="avatar">${av}</div><div class="conv-info"><div class="conv-name">${esc(dn)} <span class="badges">${bg}</span></div><div class="conv-last">${esc(lp)}</div></div><div class="conv-meta"><div class="conv-time">${c.last_at?fmtT(c.last_at):""}</div>${c.unread>0?`<div class="unread-badge">${c.unread}</div>`:""}</div>`;
li.onclick=()=>openChat(c);li.oncontextmenu=e=>{e.preventDefault();openConvMenu(c)};li.ontouchstart=()=>{li._lp=setTimeout(()=>openConvMenu(c),600)};li.ontouchend=()=>clearTimeout(li._lp);list.appendChild(li)})}
$$(".filters button").forEach(b=>{b.onclick=()=>{$$(".filters button").forEach(x=>x.classList.remove("active"));b.classList.add("active");filter=b.dataset.filter;renderList()}});
$("#btn-new-chat").onclick=async()=>{const email=$("#new-email").value.trim();if(!email)return;try{const{conversation_id}=await api("/conversations/start",{method:"POST",body:JSON.stringify({email})});$("#new-email").value="";await renderList();const cv=convs.find(c=>c.id===conversation_id);if(cv)openChat(cv)}catch(e){toast(e.message)}};
$("#btn-new-group").onclick=async()=>{const name=prompt("Nom du groupe :");if(!name)return;const emailsStr=prompt("E-mails séparés par virgules :");if(!emailsStr)return;const emails=emailsStr.split(",").map(e=>e.trim()).filter(Boolean);try{await api("/conversations/group",{method:"POST",body:JSON.stringify({name,emails})});await renderList();toast("✅ Groupe créé")}catch(e){toast(e.message)}};

async function openConvMenu(c){const ov=document.createElement("div");ov.className="modal-overlay";ov.innerHTML=`<div class="modal"><h3>Actions</h3><div class="actions"><button data-a="pinned">${c.pinned?"📌 Désépingler":"📌 Épingler"}</button><button data-a="favorite">${c.favorite?"☆ Retirer":"★ Favori"}</button><button data-a="archived">${c.archived?"📤 Désarchiver":"📥 Archiver"}</button><button data-a="muted">${c.muted?"🔔 Activer":"🔕 Sourdine"}</button><button data-a="rename">✏️ Renommer</button><button data-a="blocked" class="danger">${c.blocked?"✅ Débloquer":"🚫 Bloquer"}</button><button class="ghost" data-a="close">Fermer</button></div></div>`;
ov.onclick=async e=>{if(e.target===ov)return ov.remove();const a=e.target.dataset.a;if(!a)return;if(a==="close")return ov.remove();if(a==="rename"){const nm=prompt("Nouveau nom :",c.name||(c.contact?.first_name+" "+c.contact?.last_name));if(!nm)return;await api(`/conversations/${c.id}/rename`,{method:"PUT",body:JSON.stringify({name:nm})});ov.remove();renderList();return}await api(`/conversations/${c.id}/flags`,{method:"PUT",body:JSON.stringify({[a]:!c[a]})});ov.remove();renderList()};document.body.appendChild(ov)}

async function openChat(conv){isAI=false;currentConvObj=conv;currentConv=conv.id;peerSharedKey=null;lastMsgSig="";window._replyTo=null;$("#msg-input").placeholder="Écris un message…";show("chat");const ct=conv.contact;const dn=conv.type==="group"?conv.name:(ct?ct.first_name+" "+(ct.last_name||""):"Contact");$("#chat-name").textContent=dn;$("#chat-status").textContent=conv.type==="group"?"👥 Groupe":"🔒 Chiffré de bout en bout";$("#btn-call-audio").style.display=conv.type==="direct"?"":"none";$("#btn-call-video").style.display=conv.type==="direct"?"":"none";await api(`/conversations/${conv.id}/read`,{method:"POST"});await loadMessages();if(pollTimer)clearInterval(pollTimer);pollTimer=setInterval(loadMessages,2000)}
$("#btn-back").onclick=()=>{if(pollTimer)clearInterval(pollTimer);stopCall();currentConv=null;currentConvObj=null;isAI=false;window._replyTo=null;goToList()};

async function loadMessages(){if(!currentConv||isAI)return;try{
let typers=[];try{const tr=await api(`/typing?convId=${currentConv}`);typers=tr.typing.filter(u=>u!==me.id)}catch{}
if(typers.length>0)$("#chat-status").textContent="✏️ écrit…";else $("#chat-status").textContent=currentConvObj.type==="group"?"👥 Groupe":"🔒 Chiffré de bout en bout";
const{messages}=await api(`/conversations/${currentConv}/messages`);
const sig=messages.map(m=>m.id+":"+(m.edited_at||"")+":"+(m.reactions||"")+":"+(m.reply_to||"")).join("|");
if(sig===lastMsgSig)return;lastMsgSig=sig;
if(currentConvObj.type==="direct"&&currentConvObj.contact?.public_key&&!peerSharedKey){try{peerSharedKey=await deriveKey(currentConvObj.contact.public_key)}catch{}}
const ul=$("#messages");const wasBottom=ul.scrollTop+ul.clientHeight>=ul.scrollHeight-40;ul.innerHTML="";
for(const m of messages){const li=document.createElement("li");const isMe=m.sender_id===me.id;li.className="bubble "+(isMe?"out":"in");let content=m.content||"";
if(currentConvObj.type==="direct"&&content.startsWith("E2E:")){content=await dec(peerSharedKey,content)}
let html="";
if(currentConvObj.type==="group"&&!isMe&&m.sender)html+=`<div class="sender">${esc(m.sender.first_name+" "+(m.sender.last_name||""))}</div>`;
if(m.reply_to){const rp=messages.find(x=>x.id===m.reply_to);if(rp){let rpC=rp.content||"";if(currentConvObj.type==="direct"&&rpC.startsWith("E2E:")){try{rpC=await dec(peerSharedKey,rpC)}catch{rpC="🔒 (chiffré)"}}html+=`<div class="reply-quote">↪ ${esc(rpC.slice(0,80))}</div>`}}
if(m.type==="image")html+=`<img class="msg-media" src="${m.media_url}" onclick="window.open('${m.media_url}','_blank')">`;
else if(m.type==="video")html+=`<video class="msg-media" controls src="${m.media_url}"></video>`;
else if(m.type==="voice")html+=`<audio class="msg-audio" controls src="${m.media_url}"></audio>`;
else if(m.type==="file")html+=`<a class="msg-file" href="${m.media_url}" download="${esc(m.media_name||'file')}">📎 <span>${esc(m.media_name||'Fichier')}</span></a>`;
else if(m.type==="location")html+=`<div class="msg-loc">📍 ${esc(content).replace(/\n/g,"<br>")}</div>`;
else if(m.type==="sticker")html+=`<div style="font-size:60px;text-align:center">${esc(content)}</div>`;
else html+=esc(content).replace(/\n/g,"<br>");
html+=`<span class="time">${fmtT(m.created_at)}</span>`;
if(m.edited_at)html+='<span class="edited">(modifié)</span>';
if(m.reactions){const r={};m.reactions.split(",").forEach(x=>{const[e]=x.split(":");r[e]=(r[e]||0)+1});html+='<div class="reacts">'+Object.entries(r).map(([e,n])=>`<span>${e} ${n}</span>`).join("")+'</div>'}
li.innerHTML=html;
const act=document.createElement("div");act.className="msg-actions";
act.innerHTML=`<button data-act="react">😊</button><button data-act="reply">↩</button><button data-act="forward">➡</button>${isMe?'<button data-act="edit">✏️</button>':''}<button data-act="delete">🗑</button>`;
li.appendChild(act);act.onclick=e=>handleMsgAction(e.target.dataset.act,m);
li.ontouchstart=()=>{li._t=setTimeout(()=>{act.classList.add("show")},500)};li.ontouchend=()=>{clearTimeout(li._t);setTimeout(()=>act.classList.remove("show"),3000)};
ul.appendChild(li)}
if(wasBottom)ul.scrollTop=ul.scrollHeight}catch(e){console.error(e)}}

async function handleMsgAction(act,m){
if(act==="react"){const emojis=["❤️","😂","👍","😮","😢","🙏","🔥","💯"];const ov=document.createElement("div");ov.className="modal-overlay";ov.innerHTML=`<div class="modal"><h3>Réagir</h3><div class="emoji-grid">${emojis.map(e=>'<button>'+e+'</button>').join("")}</div></div>`;ov.onclick=async e=>{if(e.target.tagName==="BUTTON"){await api(`/messages/${m.id}/reactions`,{method:"POST",body:JSON.stringify({emoji:e.target.textContent})});ov.remove();lastMsgSig="";loadMessages()}else if(e.target===ov)ov.remove()};document.body.appendChild(ov)}
else if(act==="reply"){let preview=m.content||"";if(currentConvObj.type==="direct"&&preview.startsWith("E2E:")){try{preview=await dec(peerSharedKey,preview)}catch{preview="🔒 (chiffré)"}}window._replyTo=m.id;$("#msg-input").placeholder="Répondre à "+preview.slice(0,30)+"…";$("#msg-input").focus()}
else if(act==="edit"){let cc=m.content||"";if(currentConvObj.type==="direct"&&cc.startsWith("E2E:")){try{cc=await dec(peerSharedKey,cc)}catch{cc="🔒"}}const nc=prompt("Modifier :",cc);if(nc===null)return;let toSend=nc;if(peerSharedKey&&currentConvObj.type==="direct")toSend=await enc(peerSharedKey,nc);await api(`/messages/${m.id}`,{method:"PUT",body:JSON.stringify({content:toSend})});lastMsgSig="";loadMessages()}
else if(act==="delete"){const fa=confirm("Supprimer pour tout le monde ? (Annuler = pour moi)");await api(`/messages/${m.id}?forAll=${fa?1:0}`,{method:"DELETE"});lastMsgSig="";loadMessages()}
else if(act==="forward"){const email=prompt("Transférer à (e-mail) :");if(!email)return;try{const{conversation_id}=await api("/conversations/start",{method:"POST",body:JSON.stringify({email})});await api(`/conversations/${conversation_id}/messages`,{method:"POST",body:JSON.stringify({type:m.type,content:m.content,media_url:m.media_url,media_name:m.media_name})});toast("✅ Transféré")}catch(e){toast(e.message)}}}

$("#msg-form").onsubmit=async e=>{e.preventDefault();const input=$("#msg-input");const content=input.value.trim();if(!content)return;input.value="";input.style.height="auto";
if(isAI){await sendAIMessage(content);return}
if(!currentConv)return;let toSend=content;if(currentConvObj.type==="direct"&&peerSharedKey){try{toSend=await enc(peerSharedKey,content)}catch{}}
await api(`/conversations/${currentConv}/messages`,{method:"POST",body:JSON.stringify({type:"text",content:toSend,reply_to:window._replyTo||null})});window._replyTo=null;input.placeholder="Écris un message…";lastMsgSig="";loadMessages()};
$("#msg-input").oninput=e=>{e.target.style.height="auto";e.target.style.height=Math.min(e.target.scrollHeight,120)+"px";if(currentConv&&!isAI)api("/typing",{method:"POST",body:JSON.stringify({convId:currentConv})}).catch(()=>{})};

$("#btn-attach").onclick=()=>{if(isAI)return toast("L'IA ne reçoit que du texte 😊");const ov=document.createElement("div");ov.className="modal-overlay";
ov.innerHTML=`<div class="modal"><h3>Envoyer</h3><div class="actions"><button data-t="image">📷 Photo</button><button data-t="video">🎥 Vidéo</button><button data-t="file">📎 Document</button><button data-t="location">📍 Position</button><button data-t="sticker">😀 Sticker</button><button data-t="close" class="ghost">Annuler</button></div></div>`;
ov.onclick=async e=>{const t=e.target.dataset.t;if(!t||t==="close")return ov.remove();ov.remove();
if(t==="image"||t==="video"||t==="file"){const accept=t==="image"?"image/*":t==="video"?"video/*":"*/*";const inp=document.createElement("input");inp.type="file";inp.accept=accept;inp.onchange=async()=>{const f=inp.files[0];if(!f)return;toast("Upload…");const fd=new FormData();fd.append("file",f);try{const{url,name,size}=await api("/upload",{method:"POST",body:fd});await api(`/conversations/${currentConv}/messages`,{method:"POST",body:JSON.stringify({type:t,media_url:url,media_name:name,media_size:size})});lastMsgSig="";loadMessages()}catch(err){toast(err.message)}};inp.click()}
else if(t==="location"){navigator.geolocation?.getCurrentPosition(async pos=>{const{latitude,longitude}=pos.coords;await api(`/conversations/${currentConv}/messages`,{method:"POST",body:JSON.stringify({type:"location",content:`${latitude.toFixed(6)}, ${longitude.toFixed(6)}\nhttps://maps.google.com/?q=${latitude},${longitude}`})});lastMsgSig="";loadMessages()})}
else if(t==="sticker"){const em=["😀","😂","🥰","😎","🤔","😴","🥳","😭","😡","🤯","🤩","😇","🥺","🤗","😏","🙃","😜","🤪","🙄","😤","❤️","💔","✨","🔥","💯","🎉","🚀","🌈","⭐","💎","🍕","☕","🎮","🎵","📱","💻"];const ov2=document.createElement("div");ov2.className="modal-overlay";ov2.innerHTML=`<div class="modal"><h3>Stickers</h3><div class="emoji-grid">${em.map(x=>'<button style="font-size:32px">'+x+'</button>').join("")}</div></div>`;ov2.onclick=async e2=>{if(e2.target.tagName==="BUTTON"){await api(`/conversations/${currentConv}/messages`,{method:"POST",body:JSON.stringify({type:"sticker",content:e2.target.textContent})});ov2.remove();lastMsgSig="";loadMessages()}else if(e2.target===ov2)ov2.remove()};document.body.appendChild(ov2)}};document.body.appendChild(ov)};

let mediaRecorder=null,chunks=[];
$("#btn-voice").onclick=async()=>{if(isAI)return toast("L'IA n'écoute pas encore 🎤");if(mediaRecorder&&mediaRecorder.state==="recording"){mediaRecorder.stop();return}
try{const stream=await navigator.mediaDevices.getUserMedia({audio:true});mediaRecorder=new MediaRecorder(stream);chunks=[];
mediaRecorder.ondataavailable=e=>{if(e.data.size>0)chunks.push(e.data)};
mediaRecorder.onstop=async()=>{stream.getTracks().forEach(t=>t.stop());const blob=new Blob(chunks,{type:"audio/webm"});const fd=new FormData();fd.append("file",new File([blob],"voice-"+Date.now()+".webm",{type:"audio/webm"}));toast("Upload note vocale…");try{const{url}=await api("/upload",{method:"POST",body:fd});await api(`/conversations/${currentConv}/messages`,{method:"POST",body:JSON.stringify({type:"voice",media_url:url})});lastMsgSig="";loadMessages()}catch(err){toast(err.message)}document.getElementById("rec-modal")?.remove()};
mediaRecorder.start();const modal=document.createElement("div");modal.id="rec-modal";modal.innerHTML=`<div class="rec-box"><h3>🎤 Enregistrement…</h3><div class="rec-dot"></div><p>Appuie pour arrêter</p><button id="rec-stop">⏹ Arrêter</button></div>`;modal.onclick=e=>{if(e.target.id==="rec-stop")mediaRecorder.stop();else if(e.target===modal){mediaRecorder.stop();modal.remove()}};document.body.appendChild(modal)}catch(e){toast("Micro refusé : "+e.message)}};

let callState=null;
$("#btn-call-audio").onclick=()=>startCall(false);$("#btn-call-video").onclick=()=>startCall(true);
async function startCall(video){if(currentConvObj.type!=="direct")return toast("Appels 1-to-1 uniquement");const ct=currentConvObj.contact;if(!ct)return toast("Contact introuvable");
try{const{iceServers}=await api("/ice");const pc=new RTCPeerConnection({iceServers});const ws=new WebSocket(`${location.protocol==="https:"?"wss":"ws"}://${location.host}/api/signal/${currentConv}?userId=${me.id}`);const localStream=await navigator.mediaDevices.getUserMedia({audio:true,video});localStream.getTracks().forEach(t=>pc.addTrack(t,localStream));callState={pc,ws,localStream,contact:ct,video,convId:currentConv};
const ov=document.createElement("div");ov.id="call-overlay";ov.innerHTML=`<div class="call-videos"><div class="call-info">📞 Appel en cours — ${esc(ct.first_name)}</div><video id="remote-video" autoplay playsinline></video><video id="local-video" autoplay playsinline muted></video></div><div class="call-controls"><button id="call-mute">🎤</button><button id="call-end" class="end-btn">📵</button></div>`;document.body.appendChild(ov);
$("#local-video").srcObject=localStream;$("#call-end").onclick=()=>stopCall();$("#call-mute").onclick=()=>{localStream.getAudioTracks().forEach(t=>t.enabled=!t.enabled)};
pc.ontrack=e=>{const rv=$("#remote-video");if(rv&&e.streams[0])rv.srcObject=e.streams[0]};
pc.onicecandidate=e=>{if(e.candidate)ws.send(JSON.stringify({type:"ice",candidate:e.candidate,to:ct.id}))};
ws.onopen=async()=>{const offer=await pc.createOffer();await pc.setLocalDescription(offer);ws.send(JSON.stringify({type:"offer",sdp:offer,to:ct.id}))};
ws.onmessage=async ev=>{const d=JSON.parse(ev.data);if(d.from!==ct.id)return;if(d.type==="offer"){await pc.setRemoteDescription(new RTCSessionDescription(d.sdp));const ans=await pc.createAnswer();await pc.setLocalDescription(ans);ws.send(JSON.stringify({type:"answer",sdp:ans,to:ct.id}))}else if(d.type==="answer"){await pc.setRemoteDescription(new RTCSessionDescription(d.sdp))}else if(d.type==="ice"&&d.candidate){try{await pc.addIceCandidate(new RTCIceCandidate(d.candidate))}catch{}}}
}catch(e){toast("Appel impossible : "+e.message)}}
function stopCall(){if(!callState)return;callState.localStream?.getTracks().forEach(t=>t.stop());callState.pc?.close();callState.ws?.close();callState=null;document.getElementById("call-overlay")?.remove()}

$("#btn-ai").onclick=openAI;
async function openAI(){isAI=true;currentConv="ai";currentConvObj={type:"ai",name:"WowWiki"};window._replyTo=null;$("#msg-input").placeholder="Écris un message…";show("chat");$("#chat-name").textContent="🤖 WowWiki";$("#chat-status").textContent="✨ IA polyglotte · 3 moteurs · 200 msg de mémoire";$("#btn-call-audio").style.display="none";$("#btn-call-video").style.display="none";if(pollTimer)clearInterval(pollTimer);await loadAIHistory()}
async function loadAIHistory(){const ul=$("#messages");ul.innerHTML="";try{const{messages}=await api("/ai/history");if(!messages.length){addAIMessage("assistant","👋 Salut toi ! Moi c'est **WowWiki** ✨, ton IA préférée, née chez A.international studio (Alexandre Legrand, un sacré génie 🧠). Pose-moi n'importe quelle question, dans n'importe quelle langue, ou demande-moi de **dessiner** quelque chose 🎨 !");return}messages.forEach(m=>addAIMessage(m.role,m.content));ul.scrollTop=ul.scrollHeight}catch(e){toast(e.message)}}
function addAIMessage(role,content,imageUrl){const ul=$("#messages");const li=document.createElement("li");li.className="bubble "+(role==="user"?"out":"ai");let html=content.replace(/\*\*(.+?)\*\*/g,"<strong>$1</strong>").replace(/\n/g,"<br>");if(imageUrl)html+=`<br><img src="${imageUrl}" style="max-width:280px;border-radius:10px;margin-top:8px">`;html+=`<span class="time">${new Date().toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"})}</span>`;li.innerHTML=html;ul.appendChild(li);ul.scrollTop=ul.scrollHeight}
async function sendAIMessage(text){addAIMessage("user",text);const ul=$("#messages");const typing=document.createElement("li");typing.className="bubble ai typing";typing.textContent="WowWiki écrit…";ul.appendChild(typing);ul.scrollTop=ul.scrollHeight;try{const{reply,image_url}=await api("/ai/chat",{method:"POST",body:JSON.stringify({message:text})});typing.remove();addAIMessage("assistant",reply,image_url)}catch(e){typing.remove();addAIMessage("assistant","😅 Oups, petit bug… Réessaie ! "+e.message)}}

$("#btn-backup").onclick=async()=>{try{toast("Sauvegarde en cours…");await api("/backup",{method:"POST"});toast("✅ Sauvegarde créée !");const{backups}=await api("/backups");const ov=document.createElement("div");ov.className="modal-overlay";ov.innerHTML=`<div class="modal"><h3>💾 Sauvegardes</h3><div class="actions">${backups.map(b=>`<button data-id="${b.id}" data-ts="${b.created_at}">📥 ${new Date(b.created_at).toLocaleString()} (${Math.round(b.size/1024)} Ko)</button>`).join("")}<button class="ghost" data-close="1">Fermer</button></div></div>`;ov.onclick=async e=>{const id=e.target.dataset.id;if(id){const r=await fetch(API+`/backups/${id}/download`,{headers:{Authorization:"Bearer "+token}});const blob=await r.blob();const u=URL.createObjectURL(blob);const a=document.createElement("a");a.href=u;a.download=`wow-backup-${e.target.dataset.ts}.json`;a.click();URL.revokeObjectURL(u)}else if(e.target.dataset.close||e.target===ov)ov.remove()};document.body.appendChild(ov)}catch(e){toast(e.message)}};

document.documentElement.dataset.theme=localStorage.getItem("wow_theme")||"dark";
$("#btn-theme").onclick=()=>{const cur=document.documentElement.dataset.theme;document.documentElement.dataset.theme=cur==="dark"?"light":"dark";localStorage.setItem("wow_theme",document.documentElement.dataset.theme)};
$("#btn-logout").onclick=logout;function logout(){localStorage.removeItem("wow_token");token=null;me=null;location.reload()}
$("#btn-me").onclick=()=>show("profile");
$("#btn-chat-menu").onclick=()=>{if(currentConvObj&&!isAI)openConvMenu(currentConvObj);else if(isAI){if(confirm("Effacer l'historique WowWiki ?"))api("/ai/clear",{method:"POST"}).then(()=>loadAIHistory())}};

function esc(s){return(s||"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function fmtT(ts){const d=new Date(ts),n=new Date();if(d.toDateString()===n.toDateString())return d.toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"});const df=(n-d)/86400000;if(df<7)return d.toLocaleDateString([],{weekday:"short"});return d.toLocaleDateString([],{day:"2-digit",month:"2-digit"})}
let toastTimer;function toast(m){const t=$("#toast");t.textContent=m;t.classList.add("show");clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.classList.remove("show"),2500)}
if("serviceWorker" in navigator)navigator.serviceWorker.register("/sw.js").catch(()=>{});
</script>
</body></html>`;
