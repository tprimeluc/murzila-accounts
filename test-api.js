const crypto = require('crypto');
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32d(s){let bits=0,v=0,o=[];for(const c of s.toUpperCase().replace(/[^A-Z2-7]/g,'')){const i=B32.indexOf(c);if(i<0)continue;v=(v<<5)|i;bits+=5;if(bits>=8){o.push((v>>>(bits-8))&255);bits-=8;}}return Buffer.from(o)}
function totp(secret, step){const key=b32d(secret);const counter=Math.floor((step??Date.now()/1000)/30);const b=Buffer.alloc(8);b.writeUInt32BE(Math.floor(counter/2**32),0);b.writeUInt32BE(counter>>>0,4);const m=crypto.createHmac('sha1',key).update(b).digest();const off=m[m.length-1]&15;return String(((m[off]&127)<<24|m[off+1]<<16|m[off+2]<<8|m[off+3])%1e6).padStart(6,'0')}

const API = 'http://127.0.0.1:7300';
async function call(path, body, token) {
  const r = await fetch(API + path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: Object.assign({ 'Content-Type': 'application/json' }, token ? { Authorization: 'Bearer ' + token } : {}),
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data };
}
(async () => {
  const email = 'test' + Date.now() + '@example.com';
  const pass = 'SuperPass123!';
  const results = [];
  const ok = (name, cond, extra) => results.push((cond ? 'PASS ' : 'FAIL ') + name + (extra ? ' :: ' + JSON.stringify(extra) : ''));

  let r = await call('/api/check-email', { email });
  ok('email free', r.status === 200 && r.data.available === true, r);

  r = await call('/api/register', { firstName: 'Иван', lastName: '', email, password: pass });
  ok('register', r.status === 201 && r.data.token, { status: r.status, err: r.data.error });
  const token = r.data.token;

  r = await call('/api/check-email', { email });
  ok('email busy', r.data.available === false, r);

  r = await call('/api/register', { firstName: 'Пётр', email, password: pass });
  ok('duplicate rejected', r.status === 409, r);

  r = await call('/api/login', { email, password: 'wrong' });
  ok('wrong password rejected', r.status === 401, r);

  r = await call('/api/me', undefined, token);
  ok('me', r.status === 200 && r.data.user.email === email, r);

  r = await call('/api/2fa/setup', {}, token);
  ok('2fa setup', r.status === 200 && r.data.secret && r.data.backupCodes.length === 10, { status: r.status, err: r.data.error });
  const secret = r.data.secret;
  const backup = r.data.backupCodes;

  r = await call('/api/2fa/enable', { code: '000000' }, token);
  ok('bad 2fa code rejected', r.status === 400, r);

  r = await call('/api/2fa/enable', { code: totp(secret) }, token);
  ok('2fa enabled', r.status === 200 && r.data.user.twoFactor === true, r);

  r = await call('/api/login', { email, password: pass });
  ok('login asks 2fa', r.status === 200 && r.data.twoFactor === true && r.data.challenge, r);
  const challenge = r.data.challenge;

  r = await call('/api/login/2fa', { challenge, code: '000000' });
  ok('bad login code rejected', r.status === 401, r);

  r = await call('/api/login/2fa', { challenge, code: totp(secret) });
  ok('login with totp', r.status === 200 && r.data.token, r);
  const token2 = r.data.token;

  r = await call('/api/me', undefined, token2);
  ok('me after 2fa', r.status === 200 && r.data.user.backupCodesLeft === 10, r);

  r = await call('/api/login', { email, password: pass });
  const ch2 = r.data.challenge;
  r = await call('/api/login/2fa', { challenge: ch2, code: backup[0] });
  ok('login with backup code', r.status === 200 && r.data.user.backupCodesLeft === 9, r);

  r = await call('/api/login', { email, password: pass });
  const ch3 = r.data.challenge;
  r = await call('/api/login/2fa', { challenge: ch3, code: backup[0] });
  ok('backup code single-use', r.status === 401, r);

  r = await call('/api/2fa/disable', { password: pass, code: totp(secret) }, token2);
  ok('2fa disable', r.status === 200 && r.data.user.twoFactor === false, r);

  r = await call('/api/login', { email, password: pass });
  ok('login without 2fa', r.status === 200 && r.data.token, r);

  r = await call('/api/password', { current: pass, next: 'NewPass456!' }, token2);
  ok('password change', r.status === 200, r);

  r = await call('/api/login', { email, password: 'NewPass456!' });
  ok('login with new password', r.status === 200 || r.data.twoFactor === true, r);

  console.log(results.join('\n'));
  process.exit(results.some(x => x.startsWith('FAIL')) ? 1 : 0);
})();
