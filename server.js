const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const URL_=process.env.UPSTASH_REDIS_REST_URL,KEY=process.env.UPSTASH_REDIS_REST_TOKEN;
if(!URL_||!KEY){console.error('حط UPSTASH_REDIS_REST_URL و UPSTASH_REDIS_REST_TOKEN');process.exit(1)}
async function redis(...cmd){
 const r=await fetch(URL_,{method:'POST',headers:{Authorization:'Bearer '+KEY},body:JSON.stringify(cmd)});
 if(!r.ok)throw new Error('مشكلة بقاعدة البيانات');return(await r.json()).result}
let db,queue=Promise.resolve();
const save=()=>queue=queue.catch(()=>{}).then(()=>redis('SET','khulafa',JSON.stringify(db)));
const envClean=x=>String(x??'').replace(/[\u200e\u200f\u061c]/g,'').replace(/[٠-٩]/g,d=>d.charCodeAt()-1632).trim();
const envAdmin=()=>{const name=envClean(process.env.ADMIN_NAME),password=envClean(process.env.ADMIN_PASSWORD);return name&&password?[{name,password}]:[]};
const getAdmins=async()=>[...envAdmin(),...JSON.parse(await redis('GET','admins')||'[]')];
const sessions=new Map(),fails=new Map();
const hash=(p,s)=>crypto.scryptSync(p,s,32).toString('hex');
const id=()=>crypto.randomBytes(8).toString('hex');
const fail=m=>{throw new Error(m)};
function state(t,u){const m=db.marks[t.id+':'+u.id]||{};
 if(m.paid)return'paid';if(m.confirmed)return'confirmed';if(m.done)return'pending';
 return Date.now()>t.due?'owed':'open'}
const tasksFor=u=>db.tasks.filter(t=>t.due>u.created).map(t=>({...t,state:state(t,u)})).sort((a,b)=>a.due-b.due);
function view(s){
 if(s.admin)return{admin:true,name:s.name,tasks:db.tasks,members:db.users.map(u=>({id:u.id,name:u.name,tasks:tasksFor(u)}))};
 const u=db.users.find(u=>u.id===s.id);return u&&{admin:false,name:u.name,tasks:tasksFor(u)}}
const actions={
 async addMember(b){const name=String(b.name||'').trim(),pw=String(b.password||'');
  if(!name||pw.length<6)fail('اكتب الاسم، وكلمة مرور 6 أحرف على الأقل');
  if([...await getAdmins(),...db.users].some(u=>u.name===name))fail('هذا الاسم مستخدم مسبقاً');
  const salt=id();db.users.push({id:id(),name,salt,hash:hash(pw,salt),created:Date.now()})},
 delMember(b){db.users=db.users.filter(u=>u.id!==b.id);for(const[k,s]of sessions)if(s.id===b.id)sessions.delete(k)},
 addTask(b){const title=String(b.title||'').trim(),value=Number(b.value),due=Number(b.due);
  if(!title||!(value>=0)||!(due>Date.now()))fail('اكتب الوظيفة والقيمة وموعد بالمستقبل');
  db.tasks.push({id:id(),title,value,due})},
 delTask(b){db.tasks=db.tasks.filter(t=>t.id!==b.id)},
 mark(b){const t=db.tasks.find(t=>t.id===b.task),u=db.users.find(u=>u.id===b.user);if(!t||!u)fail('غير موجود');
  const k=t.id+':'+u.id;
  if(b.what==='reject')delete db.marks[k];
  else if(b.what==='confirm')db.marks[k]={...db.marks[k],confirmed:true};
  else if(b.what==='paid')db.marks[k]={...db.marks[k],paid:true}}
};
const server=http.createServer((req,res)=>{
 const send=(c,o,h={})=>{res.writeHead(c,{'Content-Type':'application/json',...h});res.end(JSON.stringify(o))};
 if(!req.url.startsWith('/api/')){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});return res.end(fs.readFileSync(path.join(__dirname,'index.html')))}
 let raw='';req.on('data',c=>{raw+=c;if(raw.length>1e4)req.destroy()});
 req.on('end',async()=>{try{
  const b=raw?JSON.parse(raw):{},route=req.url.slice(5);
  const sid=(req.headers.cookie||'').match(/sid=(\w+)/)?.[1],s=sessions.get(sid);
  if(route==='login'){
   const clean=x=>String(x??'').replace(/[\u200e\u200f\u061c]/g,'').replace(/[٠-٩]/g,d=>d.charCodeAt()-1632).trim();
   b.name=clean(b.name);b.password=clean(b.password);
   const list=await getAdmins();
   if(!list.length)fail('الموقع مربوط بقاعدة ما فيها آدمن، تأكد من رابط وتوكن Upstash');
   const ip=req.socket.remoteAddress+b.name,f=fails.get(ip)||{n:0,t:0};
   if(f.n>=5&&Date.now()-f.t<60000)fail('محاولات كثيرة، انتظر دقيقة');
   let ses=list.find(a=>a.name.toLowerCase()===b.name.toLowerCase()&&a.password===b.password)&&{admin:true,name:b.name};
   const u=db.users.find(u=>u.name===b.name);
   if(!ses&&u&&hash(String(b.password),u.salt)===u.hash)ses={id:u.id};
   if(!ses){fails.set(ip,{n:f.n+1,t:Date.now()});fail('الاسم أو كلمة المرور غلط')}
   fails.delete(ip);const n=id()+id();sessions.set(n,ses);
   return send(200,view(ses),{'Set-Cookie':`sid=${n}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000`})}
  if(!s)return send(401,{error:'سجّل الدخول'});
  if(route==='logout'){sessions.delete(sid);return send(200,{})}
  if(route==='done'&&!s.admin){
   const t=db.tasks.find(t=>t.id===b.task),u=db.users.find(u=>u.id===s.id);
   if(!t||state(t,u)!=='open')fail('خلص وقت هذه الوظيفة');
   db.marks[t.id+':'+u.id]={done:Date.now()};await save()}
  else if(route!=='data'){if(!s.admin||!Object.hasOwn(actions,route))fail('ليس لديك صلاحية');await actions[route](b);await save()}
  send(200,view(s));
 }catch(e){send(400,{error:e.message})}});
});
(async()=>{db=JSON.parse(await redis('GET','khulafa')||'{"users":[],"tasks":[],"marks":{}}');
 server.listen(process.env.PORT||3000,()=>console.log('http://localhost:'+(process.env.PORT||3000)))})().catch(e=>{console.error(e.message);process.exit(1)});
