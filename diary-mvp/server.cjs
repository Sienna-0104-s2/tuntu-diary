'use strict';
const http=require('http'),fs=require('fs/promises'),path=require('path'),crypto=require('crypto');
const {promisify}=require('util');
const scrypt=promisify(crypto.scrypt),root=__dirname,dataDir=path.join(root,'.tuntu-data');
const port=Number(process.env.TUNTU_PORT||process.argv.find(x=>x.startsWith('--port='))?.slice(7)||4174);
if(!Number.isInteger(port)||port<1||port>65535)throw Error('TUNTU_PORT 无效');
const sessions=new Map(),attempts=new Map(),locks=new Map(),SESSION_MS=12*60*60*1000,MAX_BODY=80*1024*1024;
const defaultState=()=>({entries:[],stickers:[],theme:0});
function reply(res,status,data,extra={}){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff',...extra});res.end(JSON.stringify(data))}
function validHost(req){return ['localhost:'+port,'127.0.0.1:'+port].includes((req.headers.host||'').toLowerCase())}
function sameOrigin(req){const origin=req.headers.origin;return origin==='http://127.0.0.1:'+port||origin==='http://localhost:'+port}
function userId(name){return crypto.createHash('sha256').update(name).digest('hex')}
function nameOK(name){return typeof name==='string'&&/^[a-z0-9_]{3,32}$/.test(name)}
function passwordOK(password){return typeof password==='string'&&password.length>=10&&Buffer.byteLength(password)<=256}
async function body(req){let chunks=[],length=0;for await(const chunk of req){length+=chunk.length;if(length>MAX_BODY){let e=Error('内容过大');e.status=413;throw e}chunks.push(chunk)}try{return JSON.parse(Buffer.concat(chunks).toString('utf8'))}catch{let e=Error('请求格式有误');e.status=400;throw e}}
function cookie(req){let m=(req.headers.cookie||'').match(/(?:^|;\s*)tuntu_session=([a-f0-9]{64})(?:;|$)/);return m&&m[1]}
function session(req){let key=cookie(req),s=key&&sessions.get(key);if(!s)return null;if(s.expires<Date.now()){sessions.delete(key);return null}s.expires=Date.now()+SESSION_MS;return s}
function grant(res,name){const token=crypto.randomBytes(32).toString('hex');sessions.set(token,{name,expires:Date.now()+SESSION_MS});reply(res,200,{username:name},{'Set-Cookie':'tuntu_session='+token+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+SESSION_MS/1000})}
async function lock(id,fn){let previous=locks.get(id)||Promise.resolve(),release;let barrier=new Promise(r=>release=r);let tail=previous.then(()=>barrier);locks.set(id,tail);await previous;try{return await fn()}finally{release();if(locks.get(id)===tail)locks.delete(id)}}
function accountPath(name){return path.join(dataDir,userId(name)+'.json')}
async function readAccount(name){try{return JSON.parse(await fs.readFile(accountPath(name),'utf8'))}catch(e){if(e.code==='ENOENT')return null;throw e}}
async function writeAccount(name,record){const dest=accountPath(name),tmp=dest+'.'+crypto.randomBytes(8).toString('hex')+'.tmp';try{await fs.writeFile(tmp,JSON.stringify(record),{mode:0o600,flag:'wx'});await fs.rename(tmp,dest)}finally{await fs.unlink(tmp).catch(()=>{})}}
function tooMany(req,name){const key=req.socket.remoteAddress+':'+name,now=Date.now();let a=attempts.get(key);if(!a||a.until<=now){a={count:0,until:now+15*60*1000};attempts.set(key,a)}return {key,entry:a}}
async function api(req,res,url){if(req.method!=='GET'&&!sameOrigin(req))return reply(res,403,{error:'请求来源不被允许'});if(req.headers['sec-fetch-site']==='cross-site')return reply(res,403,{error:'请求来源不被允许'});
 if(url.pathname==='/api/session'&&req.method==='GET'){let s=session(req);return s?reply(res,200,{username:s.name}):reply(res,401,{error:'请先登录'})}
 if(url.pathname==='/api/logout'&&req.method==='POST'){let key=cookie(req);if(key)sessions.delete(key);return reply(res,200,{ok:true},{'Set-Cookie':'tuntu_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'})}
 if((url.pathname==='/api/login'||url.pathname==='/api/register')&&req.method==='POST'){
  let input=await body(req),name=typeof input.username==='string'?input.username.toLowerCase().trim():'',password=input.password;
  if(!nameOK(name)||!passwordOK(password))return reply(res,400,{error:'账号需为 3–32 位英文字母、数字或下划线；密码需至少 10 位'});
  let rate=tooMany(req,name);if(rate.entry.count>=10)return reply(res,429,{error:'尝试次数过多，请 15 分钟后再试'});rate.entry.count++;
  return await lock(userId(name),async()=>{let account=await readAccount(name);
   if(url.pathname==='/api/register'){if(account)return reply(res,409,{error:'账号已存在'});let salt=crypto.randomBytes(16).toString('hex'),hash=(await scrypt(password,salt,64)).toString('hex');await writeAccount(name,{version:1,salt,hash,state:defaultState()});attempts.delete(rate.key);return grant(res,name)}
   let salt=account?.salt||'00000000000000000000000000000000',expected=Buffer.from(account?.hash||'0'.repeat(128),'hex'),actual=await scrypt(password,salt,64);if(!account||expected.length!==actual.length||!crypto.timingSafeEqual(expected,actual))return reply(res,401,{error:'账号或密码不正确'});attempts.delete(rate.key);return grant(res,name)
  })
 }
 if(url.pathname==='/api/state'){let s=session(req);if(!s)return reply(res,401,{error:'登录已失效，请重新登录'});if(req.headers['x-tuntu-user']!==s.name)return reply(res,409,{error:'当前浏览器账号已切换，请刷新页面'});if(req.method==='GET'){let account=await readAccount(s.name);return account?reply(res,200,{data:account.state}):reply(res,401,{error:'账号不存在'})}if(req.method==='PUT'){let input=await body(req),data=input.data;if(!data||!Array.isArray(data.entries)||!Array.isArray(data.stickers))return reply(res,400,{error:'数据格式无效'});return lock(userId(s.name),async()=>{let a=await readAccount(s.name);if(!a)return reply(res,401,{error:'账号不存在'});a.state=data;await writeAccount(s.name,a);return reply(res,200,{ok:true})})}}
 return reply(res,404,{error:'接口不存在'})
}
const types={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.png':'image/png','.svg':'image/svg+xml','.webmanifest':'application/manifest+json'};
async function serve(req,res,url){if(req.method!=='GET'&&req.method!=='HEAD')return reply(res,405,{error:'不支持此请求'});let pathname;try{pathname=decodeURIComponent(url.pathname)}catch{return reply(res,400,{error:'路径无效'})}if(pathname==='/')pathname='/index.html';if(pathname==='/mobile/'||pathname==='/mobile')pathname='/mobile/index.html';const parts=pathname.split('/').filter(Boolean);if(parts.some(p=>p.startsWith('.')||p==='..')||!(parts.length===1&&['index.html','style.css','app.js','quotes.js','sw.js','manifest.webmanifest','mobile-local.js'].includes(parts[0])||parts[0]==='assets'||parts[0]==='vendor'||parts[0]==='mobile'))return reply(res,404,{error:'文件不存在'});let file=path.resolve(root,'.'+pathname);if(!file.startsWith(root+path.sep))return reply(res,404,{error:'文件不存在'});try{let content=await fs.readFile(file);res.writeHead(200,{'Content-Type':types[path.extname(file)]||'application/octet-stream','X-Content-Type-Options':'nosniff','Cache-Control':'no-cache'});res.end(req.method==='HEAD'?undefined:content)}catch(e){if(e.code==='ENOENT'||e.code==='EISDIR')return reply(res,404,{error:'文件不存在'});throw e}}
async function main(){await fs.mkdir(dataDir,{recursive:true,mode:0o700});http.createServer((req,res)=>{if(!validHost(req))return reply(res,403,{error:'仅允许本机访问'});let url;try{url=new URL(req.url,'http://127.0.0.1:'+port)}catch{return reply(res,400,{error:'请求无效'})}Promise.resolve(url.pathname.startsWith('/api/')?api(req,res,url):serve(req,res,url)).catch(e=>{if(!res.headersSent)reply(res,e.status||500,{error:e.status?e.message:'本地服务出现错误'});else res.destroy()})}).listen(port,'127.0.0.1',()=>console.log('豚兔日记：http://127.0.0.1:'+port+'/'))}
main().catch(e=>{console.error('启动失败：'+e.message);process.exitCode=1});
