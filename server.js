const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const { Pool } = require('pg');
require('dotenv').config();

const app = express();
const port = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';
const SESSION_COOKIE = 'nachtwache_session';
const STATE_COOKIE = 'google_oauth_state';
const SESSION_AGE = 7 * 24 * 60 * 60;
const TRIAL_DAYS = 7;

if (isProduction) app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.static(path.join(__dirname), { index: 'index.html', dotfiles: 'ignore' }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ...(process.env.PGSSL === 'true' ? { ssl: { rejectUnauthorized: false } } : {})
});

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
function signSession(user) {
  const payload = Buffer.from(JSON.stringify({ ...user, exp: Math.floor(Date.now() / 1000) + SESSION_AGE })).toString('base64url');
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
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.id || !data.exp || data.exp < Date.now() / 1000) return null;
    return { id: data.id };
  } catch { return null; }
}
function hasOAuthConfig(res) {
  if (!process.env.GOOGLE_CLIENT_ID || !process.env.GOOGLE_CLIENT_SECRET || !process.env.GOOGLE_REDIRECT_URI || !process.env.SESSION_SECRET) {
    res.status(503).send('Google-Anmeldung ist noch nicht konfiguriert. Bitte den Betreiber informieren.');
    return false;
  }
  return true;
}
function safeEqual(a, b) {
  const left = Buffer.from(a || '');
  const right = Buffer.from(b || '');
  return left.length === right.length && left.length > 0 && crypto.timingSafeEqual(left, right);
}
function requireUser(req, res, next) {
  const session = verifySession(readCookie(req, SESSION_COOKIE));
  if (!session) return res.status(401).json({ authenticated: false });
  req.userId = session.id;
  next();
}

async function initializeDatabase() {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required. Configure a persistent PostgreSQL database before starting.');
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) throw new Error('SESSION_SECRET must contain at least 32 characters.');
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      google_sub TEXT UNIQUE NOT NULL,
      email TEXT NOT NULL,
      display_name TEXT NOT NULL,
      picture_url TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      trial_started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      trial_ends_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '7 days')
    )
  `);
}

app.get('/auth/google', (req, res) => {
  if (!hasOAuthConfig(res)) return;
  const state = crypto.randomBytes(32).toString('hex');
  setCookie(res, STATE_COOKIE, state, 600);
  const authorize = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  authorize.search = new URLSearchParams({
    client_id: process.env.GOOGLE_CLIENT_ID,
    response_type: 'code',
    redirect_uri: process.env.GOOGLE_REDIRECT_URI,
    scope: 'openid email profile',
    state,
    prompt: 'select_account'
  }).toString();
  res.redirect(authorize.toString());
});

app.get('/auth/google/callback', async (req, res) => {
  const stateCookie = readCookie(req, STATE_COOKIE);
  clearCookie(res, STATE_COOKIE);
  if (req.query.error) return res.redirect('/?login=cancelled');
  if (!safeEqual(String(req.query.state || ''), stateCookie)) return res.status(400).send('OAuth state ist ungültig oder abgelaufen. Bitte erneut anmelden.');
  if (!req.query.code || !hasOAuthConfig(res)) return;

  try {
    const tokenResponse = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: String(req.query.code),
        client_id: process.env.GOOGLE_CLIENT_ID,
        client_secret: process.env.GOOGLE_CLIENT_SECRET,
        redirect_uri: process.env.GOOGLE_REDIRECT_URI,
        grant_type: 'authorization_code'
      }),
      signal: AbortSignal.timeout(10000)
    });
    if (!tokenResponse.ok) throw new Error('Google hat den OAuth-Code abgelehnt.');
    const tokenData = await tokenResponse.json();
    const userResponse = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
      signal: AbortSignal.timeout(10000)
    });
    if (!userResponse.ok) throw new Error('Google-Profil konnte nicht geladen werden.');
    const googleUser = await userResponse.json();
    if (!googleUser.sub || !googleUser.email || googleUser.email_verified !== true) throw new Error('Google-Konto hat keine verifizierte E-Mail-Adresse.');

    const result = await pool.query(`
      INSERT INTO users (google_sub, email, display_name, picture_url)
      VALUES ($1, $2, $3, $4)
      ON CONFLICT (google_sub) DO UPDATE SET
        email = EXCLUDED.email,
        display_name = EXCLUDED.display_name,
        picture_url = EXCLUDED.picture_url
      RETURNING id
    `, [googleUser.sub, googleUser.email, googleUser.name || googleUser.email, googleUser.picture || null]);
    setCookie(res, SESSION_COOKIE, signSession({ id: String(result.rows[0].id) }), SESSION_AGE);
    res.redirect('/?login=success');
  } catch (error) {
    console.error('Google OAuth callback failed:', error.message);
    res.redirect('/?login=error');
  }
});

app.get('/api/me', requireUser, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT email, display_name, picture_url, created_at, trial_started_at, trial_ends_at,
        (trial_ends_at > NOW()) AS trial_active,
        GREATEST(0, CEIL(EXTRACT(EPOCH FROM (trial_ends_at - NOW())) / 86400))::int AS trial_days_left
      FROM users WHERE id = $1
    `, [req.userId]);
    if (!result.rowCount) return res.status(401).json({ authenticated: false });
    const user = result.rows[0];
    res.set('Cache-Control', 'no-store').json({
      authenticated: true,
      user: { email: user.email, name: user.display_name, picture: user.picture_url },
      trial: {
        active: user.trial_active,
        daysLeft: user.trial_days_left,
        startedAt: user.trial_started_at,
        endsAt: user.trial_ends_at
      }
    });
  } catch (error) {
    console.error('Could not load account:', error.message);
    res.status(500).json({ error: 'Konto konnte nicht geladen werden.' });
  }
});

app.post('/auth/logout', (req, res) => {
  clearCookie(res, SESSION_COOKIE);
  res.status(204).end();
});

app.get('/health', async (_req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true }); }
  catch { res.status(503).json({ ok: false }); }
});

initializeDatabase().then(() => {
  app.listen(port, '0.0.0.0', () => console.log(`Nachtwache läuft auf Port ${port}`));
}).catch(error => {
  console.error('Startup failed:', error.message);
  process.exit(1);
});
