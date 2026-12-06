const crypto = require('node:crypto');
const { promisify } = require('node:util');
const path = require('node:path');
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { Pool } = require('pg');
require('dotenv').config();

const scrypt = promisify(crypto.scrypt);
const app = express();
const port = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';
const SESSION_COOKIE = 'nachtwache_session';
const SESSION_AGE = 7 * 24 * 60 * 60;
const TRIAL_DAYS = 7;

if (isProduction) app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '10kb' }));
app.use(express.static(path.join(__dirname), { index: 'index.html', dotfiles: 'ignore' }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ...(process.env.PGSSL === 'true' ? { ssl: { rejectUnauthorized: false } } : {})
});
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-8', legacyHeaders: false, message: { error: 'Zu viele Versuche. Bitte warte 15 Minuten.' } });

function cookieOptions(maxAge) {
  return `Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${isProduction ? '; Secure' : ''}`;
}
function setCookie(res, name, value, maxAge) {
  res.append('Set-Cookie', `${name}=${encodeURIComponent(value)}; ${cookieOptions(maxAge)}`);
}
function clearCookie(res, name) {
  res.append('Set-Cookie', `${name}=; ${cookieOptions(0)}`);
}
function readCookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const index = part.indexOf('=');
    if (index < 0 || part.slice(0, index).trim() !== name) continue;
    try { return decodeURIComponent(part.slice(index + 1).trim()); } catch { return ''; }
  }
  return '';
}
function signSession(userId) {
  const payload = Buffer.from(JSON.stringify({ id: String(userId), exp: Math.floor(Date.now() / 1000) + SESSION_AGE })).toString('base64url');
  const signature = crypto.createHmac('sha256', process.env.SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${signature}`;
}
function verifySession(value) {
  if (!value || !process.env.SESSION_SECRET) return null;
  const [payload, signature, extra] = value.split('.');
  if (!payload || !signature || extra) return null;
  const expected = crypto.createHmac('sha256', process.env.SESSION_SECRET).update(payload).digest();
  let received;
  try { received = Buffer.from(signature, 'base64url'); } catch { return null; }
  if (received.length !== expected.length || !crypto.timingSafeEqual(received, expected)) return null;
  try {
    const session = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!session.id || !session.exp || session.exp < Date.now() / 1000) return null;
    return { id: session.id };
  } catch { return null; }
}
function sameOrigin(req, res, next) {
  const origin = req.get('origin');
  if (!origin) return res.status(403).json({ error: 'Ungültige Anfrage.' });
  try {
    const url = new URL(origin);
    if (url.host !== req.get('host') || (isProduction && url.protocol !== 'https:')) throw new Error('origin mismatch');
  } catch {
    return res.status(403).json({ error: 'Ungültige Anfrage.' });
  }
  next();
}
function requireUser(req, res, next) {
  const session = verifySession(readCookie(req, SESSION_COOKIE));
  if (!session) return res.status(401).json({ authenticated: false });
  req.userId = session.id;
  next();
}
function validUsername(value) {
  return typeof value === 'string' && /^[A-Za-z0-9_]{3,24}$/.test(value);
}
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return `scrypt$16384$8$1$${salt.toString('base64')}$${derived.toString('base64')}`;
}
async function verifyPassword(password, encoded) {
  try {
    const [algorithm, n, r, p, salt64, hash64] = encoded.split('$');
    if (algorithm !== 'scrypt' || n !== '16384' || r !== '8' || p !== '1') return false;
    const expected = Buffer.from(hash64, 'base64');
    const actual = await scrypt(password, Buffer.from(salt64, 'base64'), expected.length, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch { return false; }
}
function issueSession(res, userId) {
  setCookie(res, SESSION_COOKIE, signSession(userId), SESSION_AGE);
}

async function initializeDatabase() {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required. Configure a persistent PostgreSQL database before starting.');
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) throw new Error('SESSION_SECRET must contain at least 32 characters.');
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      google_sub TEXT UNIQUE,
      email TEXT,
      display_name TEXT NOT NULL DEFAULT '',
      picture_url TEXT,
      username TEXT,
      password_hash TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      trial_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      trial_ends_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '7 days')
    )
  `);
  // Migrate databases created by the previous Google-login version.
  await pool.query(`ALTER TABLE users ALTER COLUMN google_sub DROP NOT NULL`);
  await pool.query(`ALTER TABLE users ALTER COLUMN email DROP NOT NULL`);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS username TEXT`);
  await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT`);
  await pool.query(`CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_unique ON users (LOWER(username)) WHERE username IS NOT NULL`);
}

app.post('/auth/register', authLimiter, sameOrigin, async (req, res) => {
  const { username, password } = req.body || {};
  if (!validUsername(username)) return res.status(400).json({ error: 'Benutzername: 3–24 Zeichen, nur Buchstaben, Zahlen und _.' });
  if (typeof password !== 'string' || password.length < 12 || Buffer.byteLength(password, 'utf8') > 128) {
    return res.status(400).json({ error: 'Passwort muss mindestens 12 Zeichen lang sein und darf höchstens 128 Bytes umfassen.' });
  }
  try {
    const passwordHash = await hashPassword(password);
    const result = await pool.query(`
      INSERT INTO users (username, password_hash, display_name, trial_started_at, trial_ends_at)
      VALUES ($1, $2, $1, NOW(), NOW() + ($3 * INTERVAL '1 day'))
      RETURNING id, username
    `, [username, passwordHash, TRIAL_DAYS]);
    issueSession(res, result.rows[0].id);
    res.status(201).json({ authenticated: true, user: { username: result.rows[0].username }, trial: { active: true, daysLeft: TRIAL_DAYS } });
  } catch (error) {
    if (error.code === '23505') return res.status(409).json({ error: 'Dieser Benutzername ist bereits vergeben.' });
    console.error('Registration failed:', error.message);
    res.status(500).json({ error: 'Konto konnte nicht erstellt werden.' });
  }
});

app.post('/auth/login', authLimiter, sameOrigin, async (req, res) => {
  const { username, password } = req.body || {};
  if (!validUsername(username) || typeof password !== 'string' || Buffer.byteLength(password, 'utf8') > 128) {
    return res.status(400).json({ error: 'Benutzername oder Passwort ist ungültig.' });
  }
  try {
    const result = await pool.query('SELECT id, username, password_hash FROM users WHERE LOWER(username) = LOWER($1) LIMIT 1', [username]);
    const user = result.rows[0];
    const ok = user?.password_hash ? await verifyPassword(password, user.password_hash) : false;
    if (!ok) return res.status(401).json({ error: 'Benutzername oder Passwort stimmt nicht.' });
    issueSession(res, user.id);
    res.json({ authenticated: true, user: { username: user.username } });
  } catch (error) {
    console.error('Login failed:', error.message);
    res.status(500).json({ error: 'Anmeldung gerade nicht möglich.' });
  }
});

app.get('/api/me', requireUser, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT username, created_at, trial_started_at, trial_ends_at,
        (trial_ends_at > NOW()) AS trial_active,
        GREATEST(0, CEIL(EXTRACT(EPOCH FROM (trial_ends_at - NOW())) / 86400))::int AS trial_days_left
      FROM users WHERE id = $1
    `, [req.userId]);
    if (!result.rowCount) return res.status(401).json({ authenticated: false });
    const user = result.rows[0];
    res.set('Cache-Control', 'no-store').json({ authenticated: true, user: { username: user.username }, trial: { active: user.trial_active, daysLeft: user.trial_days_left, startedAt: user.trial_started_at, endsAt: user.trial_ends_at } });
  } catch (error) {
    console.error('Could not load account:', error.message);
    res.status(500).json({ error: 'Konto konnte nicht geladen werden.' });
  }
});

app.post('/auth/logout', sameOrigin, (_req, res) => {
  clearCookie(res, SESSION_COOKIE);
  res.status(204).end();
});
app.get('/health', async (_req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true }); }
  catch { res.status(503).json({ ok: false }); }
});

initializeDatabase().then(() => app.listen(port, '0.0.0.0', () => console.log(`Nachtwache läuft auf Port ${port}`))).catch(error => {
  console.error('Startup failed:', error.message);
  process.exit(1);
});
