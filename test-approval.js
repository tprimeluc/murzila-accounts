const crypto = require('crypto');
const B32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32d(s){let bits=0,v=0,o=[];for(const c of s.toUpperCase().replace(/[^A-Z2-7]/g,'')){const i=B32.indexOf(c);if(i<0)continue;v=(v<<5)|i;bits+=5;if(bits>=8){o.push((v>>>(bits-8))&255);bits-=8;}}return Buffer.from(o)}
function totp(secret){const key=b32d(secret);const counter=Math.floor(Date.now()/1000/30);const b=Buffer.alloc(8);b.writeUInt32BE(Math.floor(counter/2**32),0);b.writeUInt32BE(counter>>>0,4);const m=crypto.createHmac('sha1',key).update(b).digest();const off=m[m.length-1]&15;return String(((m[off]&127)<<24|m[off+1]<<16|m[off+2]<<8|m[off+3])%1e6).padStart(6,'0')}
const API='http://127.0.0.1:7300';
async function call(path,body,token){const r=await fetch(API+path,{method:body===undefined?'GET':'POST',headers:Object.assign({'Content-Type':'application/json'},token?{Authorization:'Bearer '+token}:{}),body:body===undefined?undefined:JSON.stringify(body)});const d=await r.json().catch(()=>({}));return {status:r.status,data:d}}
(async()=>{
  const out=[];const ok=(n,c,x)=>out.push((c?'PASS ':'FAIL ')+n+(x?' :: '+JSON.stringify(x):''));
  const email='ap' + Date.now() + '@example.com', pass='SuperPass123!';
  let r=await call('/api/register',{firstName:'Тест',email,password:pass});
  const t1=r.data.token;
  r=await call('/api/2fa/setup',{},t1); const secret=r.data.secret;
  r=await call('/api/2fa/enable',{code:totp(secret)},t1); ok('2fa on',r.status===200,r);
  r=await call('/api/login',{email,password:pass}); ok('challenge+code',!!r.data.challenge&&/^\d{6}$/.test(r.data.approvalCode||''),r.data.approvalCode);
  const ch=r.data.challenge;
  r=await call('/api/login/2fa/status?challenge='+ch); ok('pending',r.data.status==='pending',r);
  r=await call('/api/approvals',undefined,t1); ok('list has request',r.data.approvals.some(a=>a.challenge===ch),r.data);
  r=await call('/api/approvals/'+ch+'/approve',{},t1); ok('approve',r.status===200,r);
  r=await call('/api/login/2fa/status?challenge='+ch); ok('approved with token',r.data.status==='approved'&&r.data.token,r.data.user&&r.data.user.email);
  r=await call('/api/login/2fa/status?challenge='+ch); ok('single use',r.data.status==='expired',r);
  console.log(out.join('\n'));
  process.exit(out.some(x=>x.startsWith('FAIL'))?1:0);
})();
