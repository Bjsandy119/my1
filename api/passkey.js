import crypto from 'node:crypto';
import { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server';

const { SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, RP_ID, RP_ORIGIN } = process.env;
const COOKIE = '__Host-t08-session';
const CHALLENGE_TTL_MS = 120000;
const SESSION_TTL_S = 1800;
const b64 = (u8) => Buffer.from(u8).toString('base64url');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const enc = encodeURIComponent;

async function db(path, { method = 'GET', body } = {}) {
  const r = await fetch(SUPABASE_URL + '/rest/v1/' + path, {
    method,
    headers: { apikey: SUPABASE_SERVICE_ROLE_KEY, Authorization: 'Bearer ' + SUPABASE_SERVICE_ROLE_KEY, 'Content-Type': 'application/json', Prefer: 'return=representation' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const t = await r.text();
  if (!r.ok) throw new Error('DB_' + r.status);
  return t ? JSON.parse(t) : [];
}
const send = (res, code, obj, extra = {}) => { res.statusCode = code; res.setHeader('Content-Type', 'application/json'); res.setHeader('Cache-Control', 'no-store'); for (const [k, v] of Object.entries(extra)) res.setHeader(k, v); res.end(JSON.stringify(obj)); };
const readBody = async (req) => { let s = ''; for await (const c of req) s += c; return s ? JSON.parse(s) : {}; };
const cookieOf = (req) => (req.headers.cookie || '').split(';').map((x) => x.trim()).find((x) => x.startsWith(COOKIE + '='))?.slice(COOKIE.length + 1);
const sessionCookie = (v, age) => COOKIE + '=' + v + '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=' + age;

async function currentUser(req) {
  const tok = cookieOf(req); if (!tok) return null;
  const rows = await db('t08_sessions?token_hash=eq.' + sha(tok) + '&expires_at=gt.' + enc(new Date().toISOString()) + '&select=user_id');
  return rows[0]?.user_id || null;
}
async function newChallenge(kind, challenge, userId, pendingUsername) {
  await db('t08_challenges', { method: 'POST', body: { challenge, kind, user_id: userId || null, pending_username: pendingUsername || null, expires_at: new Date(Date.now() + CHALLENGE_TTL_MS).toISOString() } });
}
// 일회용: 조회와 동시에 삭제한다. 삭제된 행이 없으면 재사용으로 보고 거절한다.
async function consumeChallenge(challenge, kind) {
  const rows = await db('t08_challenges?challenge=eq.' + enc(challenge) + '&kind=eq.' + kind + '&expires_at=gt.' + enc(new Date().toISOString()), { method: 'DELETE' });
  return rows[0] || null;
}
const clientChallenge = (resp) => JSON.parse(Buffer.from(resp.response.clientDataJSON, 'base64url').toString()).challenge;
async function startSession(userId) {
  const tok = crypto.randomBytes(32).toString('base64url');
  await db('t08_sessions', { method: 'POST', body: { token_hash: sha(tok), user_id: userId, expires_at: new Date(Date.now() + SESSION_TTL_S * 1000).toISOString() } });
  return { 'Set-Cookie': sessionCookie(tok, SESSION_TTL_S) };
}

export default async function handler(req, res) {
  try {
    const action = new URL(req.url, 'http://x').searchParams.get('action');
    if (req.method !== 'GET' && req.headers.origin !== RP_ORIGIN) return send(res, 403, { error: 'BAD_ORIGIN' });
    const body = req.method === 'POST' ? await readBody(req) : {};

    if (action === 'private-notes') {
      const uid = await currentUser(req); if (!uid) return send(res, 401, { error: 'AUTH_REQUIRED' });
      return send(res, 200, { notes: await db('t08_notes?user_id=eq.' + uid + '&select=id,title,body&order=id') });
    }
    if (action === 'session') {
      const uid = await currentUser(req); if (!uid) return send(res, 401, { error: 'AUTH_REQUIRED' });
      const u = (await db('t08_users?id=eq.' + uid + '&select=username'))[0];
      const creds = await db('t08_credentials?user_id=eq.' + uid + '&select=id,name,created_at&order=created_at');
      return send(res, 200, { username: u.username, passkeys: creds });
    }
    if (action === 'logout' && req.method === 'POST') {
      const tok = cookieOf(req); if (tok) await db('t08_sessions?token_hash=eq.' + sha(tok), { method: 'DELETE' });
      return send(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', 0) });
    }
    if (action === 'register-start' && req.method === 'POST') {
      const uid = await currentUser(req); let user;
      if (uid) user = (await db('t08_users?id=eq.' + uid + '&select=id,username'))[0];
      else {
        const username = String(body.username || '').trim();
        if (!/^[a-z0-9_-]{3,20}$/.test(username)) return send(res, 400, { error: 'BAD_USERNAME' });
        if ((await db('t08_users?username=eq.' + username + '&select=id')).length) return send(res, 409, { error: 'USERNAME_TAKEN' });
        user = { id: crypto.randomUUID(), username, pending: true };
      }
      const existing = uid ? await db('t08_credentials?user_id=eq.' + uid + '&select=id') : [];
      const opts = await generateRegistrationOptions({ rpName: 'my1 T08', rpID: RP_ID, userName: user.username, userID: new TextEncoder().encode(user.id), attestationType: 'none', excludeCredentials: existing.map((c) => ({ id: c.id })), authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' } });
      await newChallenge('register', opts.challenge, user.id, user.pending ? user.username : null);
      return send(res, 200, opts);
    }
    if (action === 'register-finish' && req.method === 'POST') {
      const ch = await consumeChallenge(clientChallenge(body.credential), 'register');
      if (!ch) return send(res, 400, { error: 'CHALLENGE_INVALID_OR_USED' });
      const v = await verifyRegistrationResponse({ response: body.credential, expectedChallenge: ch.challenge, expectedOrigin: RP_ORIGIN, expectedRPID: RP_ID });
      if (!v.verified) return send(res, 400, { error: 'VERIFY_FAILED' });
      if (ch.pending_username) await db('t08_users', { method: 'POST', body: { id: ch.user_id, username: ch.pending_username } });
      else if ((await currentUser(req)) !== ch.user_id) return send(res, 403, { error: 'FORBIDDEN' });
      const c = v.registrationInfo.credential;
      await db('t08_credentials', { method: 'POST', body: { id: c.id, user_id: ch.user_id, public_key: b64(c.publicKey), counter: c.counter, transports: c.transports || [], name: String(body.name || '패스키').slice(0, 40) } });
      if (ch.pending_username) await db('t08_notes', { method: 'POST', body: [1, 2, 3].map((n) => ({ user_id: ch.user_id, title: '가상 메모 ' + n, body: '가상 비공개 내용 ' + n + ' (' + ch.pending_username + ')' })) });
      const hdr = ch.pending_username ? await startSession(ch.user_id) : {};
      return send(res, 200, { verified: true, credentialId: c.id, storedOnServer: 'public key + credential id only' }, hdr);
    }
    if (action === 'login-start' && req.method === 'POST') {
      const opts = await generateAuthenticationOptions({ rpID: RP_ID, userVerification: 'preferred' });
      await newChallenge('login', opts.challenge, null, null);
      return send(res, 200, opts);
    }
    if (action === 'login-finish' && req.method === 'POST') {
      const ch = await consumeChallenge(clientChallenge(body.credential), 'login');
      if (!ch) return send(res, 400, { error: 'CHALLENGE_INVALID_OR_USED' });
      const row = (await db('t08_credentials?id=eq.' + enc(body.credential.id) + '&select=*'))[0];
      if (!row) return send(res, 401, { error: 'UNKNOWN_CREDENTIAL' });
      const v = await verifyAuthenticationResponse({ response: body.credential, expectedChallenge: ch.challenge, expectedOrigin: RP_ORIGIN, expectedRPID: RP_ID, credential: { id: row.id, publicKey: unb64(row.public_key), counter: row.counter, transports: row.transports } });
      if (!v.verified) return send(res, 401, { error: 'VERIFY_FAILED' });
      await db('t08_credentials?id=eq.' + enc(row.id), { method: 'PATCH', body: { counter: v.authenticationInfo.newCounter } });
      return send(res, 200, { verified: true }, await startSession(row.user_id));
    }
    if (action === 'delete-passkey' && req.method === 'POST') {
      const uid = await currentUser(req); if (!uid) return send(res, 401, { error: 'AUTH_REQUIRED' });
      const rows = await db('t08_credentials?id=eq.' + enc(body.id) + '&user_id=eq.' + uid, { method: 'DELETE' });
      if (!rows.length) return send(res, 404, { error: 'NOT_FOUND' });
      return send(res, 200, { deleted: true, remaining: (await db('t08_credentials?user_id=eq.' + uid + '&select=id')).length });
    }
    return send(res, 404, { error: 'NOT_FOUND' });
  } catch (e) {
    return send(res, 500, { error: 'SERVER_ERROR' });
  }
}
