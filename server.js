'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs/promises');
const http = require('node:http');
const path = require('node:path');
const { promisify } = require('node:util');
const { Pool } = require('pg');

const scrypt = promisify(crypto.scrypt);
const root = __dirname;
const port = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === 'production';
const sessionCookie = 'lt_session';
const sessionLifetimeMs = 7 * 24 * 60 * 60 * 1000;
const maxBodyBytes = 2 * 1024 * 1024;
const configuredHost = process.env.APP_ORIGIN
  ? new URL(process.env.APP_ORIGIN).host
  : process.env.RENDER_EXTERNAL_HOSTNAME || null;
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

pool.on('error', error => console.error('Unexpected PostgreSQL pool error:', error));

function json(res, status, value, headers = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...headers,
  });
  res.end(JSON.stringify(value));
}

function cookieOptions(maxAge) {
  return [
    `${sessionCookie}=`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    ...(isProduction ? ['Secure'] : []),
    `Max-Age=${maxAge}`,
  ].join('; ');
}

function readCookie(req, name) {
  const cookies = (req.headers.cookie || '').split(';');
  for (const part of cookies) {
    const index = part.indexOf('=');
    if (index < 0 || part.slice(0, index).trim() !== name) continue;
    return part.slice(index + 1).trim();
  }
  return '';
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function sameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin || !req.headers.host) return false;
  try {
    const parsed = new URL(origin);
    return parsed.host === req.headers.host &&
      (!configuredHost || req.headers.host === configuredHost) &&
      parsed.protocol === (isProduction ? 'https:' : 'http:');
  } catch {
    return false;
  }
}

async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBodyBytes) throw Object.assign(new Error('Request body too large'), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw Object.assign(new Error('Invalid JSON body'), { status: 400 });
  }
}

function validateData(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
  return Object.entries(data).every(([key, value]) => {
    if (!/^lt_[A-Za-z0-9_]{1,120}$/.test(key) || key === 'lt_build') return false;
    const serialized = JSON.stringify(value);
    return typeof serialized === 'string' && Buffer.byteLength(serialized) <= maxBodyBytes;
  });
}

async function createSession(userId, res) {
  const token = crypto.randomBytes(32).toString('base64url');
  const expiresAt = new Date(Date.now() + sessionLifetimeMs);
  await pool.query(
    'INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)',
    [hashToken(token), userId, expiresAt]
  );
  res.setHeader('Set-Cookie', cookieOptions(Math.floor(sessionLifetimeMs / 1000)).replace(`${sessionCookie}=`, `${sessionCookie}=${encodeURIComponent(token)}`));
}

async function findUser(req) {
  const token = readCookie(req, sessionCookie);
  if (!token) return null;
  const result = await pool.query(
    `SELECT users.id, users.email, users.profile_name
       FROM sessions JOIN users ON users.id = sessions.user_id
      WHERE sessions.token_hash = $1 AND sessions.expires_at > now()`,
    [hashToken(token)]
  );
  return result.rows[0] || null;
}

function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function validEmail(value) {
  return value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

async function derivePassword(password, salt) {
  return scrypt(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}

async function saveInitialData(client, userId, data) {
  for (const [key, value] of Object.entries(data)) {
    await client.query(
      'INSERT INTO user_data (user_id, data_key, value) VALUES ($1, $2, $3::jsonb)',
      [userId, key, JSON.stringify(value)]
    );
  }
}

function bootstrapScript(user, values) {
  const settings = values.lt_settings && typeof values.lt_settings === 'object'
    ? values.lt_settings
    : {};
  values.lt_settings = { ...settings, profileName: settings.profileName || user.profile_name };
  const payload = JSON.stringify({ user: { email: user.email }, values })
    .replace(/</g, '\\u003c')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
  return `<script>
    (function(){
      'use strict';
      const state=${payload};
      const storage=window.localStorage;
      const proto=Storage.prototype;
      const nativeSet=proto.setItem;
      const nativeRemove=proto.removeItem;
      const nativeClear=proto.clear;
      window.LT_ACCOUNT=state.user;
      for(let i=storage.length-1;i>=0;i--){
        const key=storage.key(i);
        if(key&&key.startsWith('lt_')&&key!=='lt_build')nativeRemove.call(storage,key);
      }
      for(const [key,value] of Object.entries(state.values))nativeSet.call(storage,key,JSON.stringify(value));
      let active=true;
      let queueTail=Promise.resolve();
      const pending=new Set();
      window.LT_STOP_SYNC=()=>{active=false};
      window.LT_WAIT_SYNC=()=>Promise.all([...pending.values()]);
      function report(error){
        console.error('LifeTracker database sync failed:',error);
        window.dispatchEvent(new CustomEvent('lt:database-error',{
          detail:{message:'Your change was saved in this browser but could not be synced to your account.'}
        }));
      }
      function queue(key,method,value){
        if(!active||!key.startsWith('lt_')||key==='lt_build')return;
        const body=method==='DELETE'?undefined:JSON.stringify({key,value});
        const next=queueTail.then(async()=>{
          const response=await fetch(method==='DELETE'?'/api/data/key?key='+encodeURIComponent(key):'/api/data/key',{
            method,credentials:'same-origin',keepalive:!!body&&new TextEncoder().encode(body).length<48000,
            headers:method==='DELETE'?{}:{'Content-Type':'application/json'},body
          });
          if(!response.ok)throw new Error('HTTP '+response.status);
        }).catch(report);
        queueTail=next;
        pending.add(next);
        next.finally(()=>pending.delete(next));
      }
      proto.setItem=function(key,value){
        nativeSet.call(this,key,value);
        if(this===storage){
          let parsed;
          try{parsed=JSON.parse(String(value))}catch{parsed=String(value)}
          queue(String(key),'PUT',parsed);
        }
      };
      proto.removeItem=function(key){
        nativeRemove.call(this,key);
        if(this===storage)queue(String(key),'DELETE');
      };
      proto.clear=function(){
        const keys=[];
        if(this===storage)for(let i=0;i<storage.length;i++)keys.push(storage.key(i));
        nativeClear.call(this);
        for(const key of keys)if(key)queue(key,'DELETE');
      };
      document.addEventListener('click',event=>{
        if(event.defaultPrevented||event.button!==0||event.metaKey||event.ctrlKey||event.shiftKey||event.altKey)return;
        const target=event.target instanceof Element?event.target:event.target?.parentElement;
        const anchor=target?.closest('a[href]');
        if(!anchor||anchor.target||anchor.hasAttribute('download'))return;
        const destination=new URL(anchor.href,location.href);
        if(destination.origin!==location.origin||!destination.pathname.endsWith('.html'))return;
        event.preventDefault();
        window.LT_WAIT_SYNC().finally(()=>location.assign(destination.href));
      });
    })();
  </script>`;
}

async function serveFile(req, res, pathname, user) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    res.writeHead(400).end('Bad request');
    return;
  }
  const relative = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  const file = path.resolve(root, relative);
  if (!file.startsWith(root + path.sep)) {
    res.writeHead(404).end('Not found');
    return;
  }
  const isHtml = path.extname(file).toLowerCase() === '.html';
  if (isHtml && path.basename(file).toLowerCase() !== 'auth.html' && !user) {
    res.writeHead(302, { Location: '/auth.html', 'Cache-Control': 'no-store' }).end();
    return;
  }
  let contents;
  try {
    contents = await fs.readFile(file);
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'EISDIR') {
      res.writeHead(404).end('Not found');
      return;
    }
    throw error;
  }
  if (isHtml && path.basename(file).toLowerCase() !== 'auth.html' && user) {
    const dataResult = await pool.query(
      'SELECT data_key, value FROM user_data WHERE user_id = $1',
      [user.id]
    );
    const values = Object.fromEntries(dataResult.rows.map(row => [row.data_key, row.value]));
    contents = Buffer.from(contents.toString('utf8').replace(/<head>/i, `<head>${bootstrapScript(user, values)}`));
  }
  const types = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.webp': 'image/webp',
    '.ico': 'image/x-icon',
    '.json': 'application/json; charset=utf-8',
  };
  res.writeHead(200, {
    'Content-Type': types[path.extname(file).toLowerCase()] || 'application/octet-stream',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': isHtml ? 'no-store' : 'public, max-age=3600',
    ...(isHtml ? { 'Content-Security-Policy': "frame-ancestors 'none'" } : {}),
  });
  res.end(contents);
}

async function handle(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const needsUser = url.pathname === '/' || url.pathname.endsWith('.html') || url.pathname.startsWith('/api/');
  const user = needsUser ? await findUser(req) : null;

  if (req.method === 'GET' && url.pathname === '/api/health') {
    await pool.query('SELECT 1');
    json(res, 200, { ok: true });
    return;
  }

  if (req.method === 'POST' && ['/api/auth/register', '/api/auth/login', '/api/auth/logout'].includes(url.pathname)) {
    if (!sameOrigin(req)) {
      json(res, 403, { error: 'Request origin is not allowed.' });
      return;
    }
    if (!req.headers['content-type']?.startsWith('application/json')) {
      json(res, 415, { error: 'JSON requests are required.' });
      return;
    }
  }

  if (req.method === 'POST' && url.pathname === '/api/auth/register') {
    const body = await readJson(req);
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      json(res, 400, { error: 'Invalid account details.' });
      return;
    }
    const email = normalizeEmail(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    const profileName = typeof body.profileName === 'string' ? body.profileName.trim().slice(0, 40) : '';
    const data = body.data || {};
    if (!validEmail(email) || password.length < 12 || password.length > 200 ||
        !profileName || !validateData(data)) {
      json(res, 400, { error: 'Enter a valid email, a profile name, and a password of at least 12 characters.' });
      return;
    }
    const salt = crypto.randomBytes(16);
    const passwordHash = await derivePassword(password, salt);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const created = await client.query(
        'INSERT INTO users (email, password_salt, password_hash, profile_name) VALUES ($1, $2, $3, $4) RETURNING id',
        [email, salt.toString('hex'), passwordHash.toString('hex'), profileName]
      );
      const userId = created.rows[0].id;
      data.lt_settings = {
        ...(data.lt_settings && typeof data.lt_settings === 'object' ? data.lt_settings : {}),
        profileName,
      };
      await saveInitialData(client, userId, data);
      const token = crypto.randomBytes(32).toString('base64url');
      await client.query(
        'INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)',
        [hashToken(token), userId, new Date(Date.now() + sessionLifetimeMs)]
      );
      await client.query('COMMIT');
      res.setHeader('Set-Cookie', cookieOptions(Math.floor(sessionLifetimeMs / 1000)).replace(`${sessionCookie}=`, `${sessionCookie}=${encodeURIComponent(token)}`));
      json(res, 201, { ok: true });
    } catch (error) {
      await client.query('ROLLBACK');
      if (error.code === '23505') {
        json(res, 409, { error: 'An account with that email already exists.' });
      } else {
        throw error;
      }
    } finally {
      client.release();
    }
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/auth/login') {
    const body = await readJson(req);
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      json(res, 400, { error: 'Invalid sign-in details.' });
      return;
    }
    const email = normalizeEmail(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    const result = await pool.query(
      'SELECT id, email, password_salt, password_hash FROM users WHERE email = $1',
      [email]
    );
    const account = result.rows[0];
    if (!account || password.length > 200) {
      await derivePassword('not-a-real-password', '00112233445566778899aabbccddeeff');
      json(res, 401, { error: 'Email or password is incorrect.' });
      return;
    }
    const actual = await derivePassword(password, Buffer.from(account.password_salt, 'hex'));
    const expected = Buffer.from(account.password_hash, 'hex');
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
      json(res, 401, { error: 'Email or password is incorrect.' });
      return;
    }
    await createSession(account.id, res);
    json(res, 200, { ok: true });
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/auth/logout') {
    if (user) {
      const token = readCookie(req, sessionCookie);
      await pool.query('DELETE FROM sessions WHERE token_hash = $1', [hashToken(token)]);
    }
    res.setHeader('Set-Cookie', cookieOptions(0));
    json(res, 200, { ok: true });
    return;
  }

  if (req.method === 'GET' && url.pathname === '/api/auth/me') {
    if (!user) {
      json(res, 401, { error: 'Authentication required.' });
      return;
    }
    json(res, 200, { email: user.email, profileName: user.profile_name });
    return;
  }

  if (req.method === 'PUT' && url.pathname === '/api/data/key') {
    if (!user) {
      json(res, 401, { error: 'Authentication required.' });
      return;
    }
    if (!sameOrigin(req)) {
      json(res, 403, { error: 'Request origin is not allowed.' });
      return;
    }
    const body = await readJson(req);
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      json(res, 400, { error: 'Invalid data.' });
      return;
    }
    if (!validateData({ [body.key]: body.value })) {
      json(res, 400, { error: 'Invalid data key or value.' });
      return;
    }
    await pool.query(
      `INSERT INTO user_data (user_id, data_key, value) VALUES ($1, $2, $3::jsonb)
       ON CONFLICT (user_id, data_key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
      [user.id, body.key, JSON.stringify(body.value)]
    );
    json(res, 200, { ok: true });
    return;
  }

  if (req.method === 'DELETE' && url.pathname === '/api/data/key') {
    if (!user) {
      json(res, 401, { error: 'Authentication required.' });
      return;
    }
    if (!sameOrigin(req)) {
      json(res, 403, { error: 'Request origin is not allowed.' });
      return;
    }
    const key = url.searchParams.get('key') || '';
    if (!/^lt_[A-Za-z0-9_]{1,120}$/.test(key) || key === 'lt_build') {
      json(res, 400, { error: 'Invalid data key.' });
      return;
    }
    await pool.query('DELETE FROM user_data WHERE user_id = $1 AND data_key = $2', [user.id, key]);
    json(res, 200, { ok: true });
    return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    json(res, 404, { error: 'Not found.' });
    return;
  }

  if (url.pathname === '/auth.html' && user) {
    res.writeHead(302, { Location: '/index.html', 'Cache-Control': 'no-store' }).end();
    return;
  }
  await serveFile(req, res, url.pathname, user);
}

async function start() {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL must be set.');
  const schema = await fs.readFile(path.join(root, 'server', 'schema.sql'), 'utf8');
  await pool.query(schema);
  await pool.query('DELETE FROM sessions WHERE expires_at <= now()');
  const server = http.createServer((req, res) => {
    handle(req, res).catch(error => {
      console.error('Request failed:', error);
      if (!res.headersSent) json(res, error.status || 500, { error: error.status ? error.message : 'The request could not be completed.' });
      else res.destroy();
    });
  });
  server.listen(port, '0.0.0.0', () => console.log(`LifeTracker listening on port ${port}`));
  const close = async () => {
    server.close(async () => {
      await pool.end();
      process.exit(0);
    });
  };
  process.on('SIGINT', close);
  process.on('SIGTERM', close);
}

if (require.main === module) {
  start().catch(error => {
    console.error('LifeTracker failed to start:', error);
    process.exitCode = 1;
  });
}

module.exports = { bootstrapScript, normalizeEmail, validEmail, validateData };
