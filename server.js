const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
require('dotenv').config();

const app = express();
const port = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';
const SESSION_COOKIE = 'nachtwache_session';
const STATE_COOKIE = 'discord_oauth_state';
const SESSION_AGE = 7 * 24 * 60 * 60;

if (isProduction) app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.static(path.join(__dirname), { index: 'index.html', dotfiles: 'ignore' }));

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
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    if (part.slice(0, index).trim() === name) {
      try { return decodeURIComponent(part.slice(index + 1).trim()); } catch { return ''; }
    }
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
    const user = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!user.id || !user.exp || user.exp < Date.now() / 1000) return null;
    return { id: user.id, username: user.username, global_name: user.global_name, avatar: user.avatar };
  } catch { return null; }
}
function requireOAuthConfig(res) {
  if (!process.env.DISCORD_CLIENT_ID || !process.env.DISCORD_CLIENT_SECRET || !process.env.DISCORD_REDIRECT_URI || !process.env.SESSION_SECRET) {
    res.status(503).send('Discord-Anmeldung ist noch nicht konfiguriert. Bitte den Betreiber informieren.');
    return false;
  }
  return true;
}
function safeEqual(a, b) {
  const left = Buffer.from(a || '');
  const right = Buffer.from(b || '');
  return left.length === right.length && left.length > 0 && crypto.timingSafeEqual(left, right);
}

app.get('/auth/discord', (req, res) => {
  if (!requireOAuthConfig(res)) return;
  const state = crypto.randomBytes(32).toString('hex');
  setCookie(res, STATE_COOKIE, state, 600);
  const authorize = new URL('https://discord.com/oauth2/authorize');
  authorize.search = new URLSearchParams({
    client_id: process.env.DISCORD_CLIENT_ID,
    response_type: 'code',
    redirect_uri: process.env.DISCORD_REDIRECT_URI,
    scope: 'identify',
    state
  }).toString();
  res.redirect(authorize.toString());
});

app.get('/auth/callback', async (req, res) => {
  const stateCookie = readCookie(req, STATE_COOKIE);
  clearCookie(res, STATE_COOKIE);
  if (req.query.error) return res.redirect('/?login=cancelled');
  if (!safeEqual(String(req.query.state || ''), stateCookie)) return res.status(400).send('OAuth state ist ungültig oder abgelaufen. Bitte erneut anmelden.');
  if (!req.query.code || !requireOAuthConfig(res)) return;

  try {
    const tokenResponse = await fetch('https://discord.com/api/v10/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: process.env.DISCORD_CLIENT_ID,
        client_secret: process.env.DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code: String(req.query.code),
        redirect_uri: process.env.DISCORD_REDIRECT_URI
      }),
      signal: AbortSignal.timeout(10000)
    });
    if (!tokenResponse.ok) throw new Error('Discord hat den OAuth-Code abgelehnt.');
    const tokenData = await tokenResponse.json();
    const userResponse = await fetch('https://discord.com/api/v10/users/@me', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
      signal: AbortSignal.timeout(10000)
    });
    if (!userResponse.ok) throw new Error('Discord-Profil konnte nicht geladen werden.');
    const discordUser = await userResponse.json();
    setCookie(res, SESSION_COOKIE, signSession({
      id: discordUser.id,
      username: discordUser.username,
      global_name: discordUser.global_name || discordUser.username,
      avatar: discordUser.avatar || null
    }), SESSION_AGE);
    res.redirect('/?login=success');
  } catch (error) {
    console.error('Discord OAuth callback failed:', error.message);
    res.redirect('/?login=error');
  }
});

app.get('/api/me', (req, res) => {
  const user = verifySession(readCookie(req, SESSION_COOKIE));
  if (!user) return res.status(401).json({ authenticated: false });
  const avatarUrl = user.avatar
    ? `https://cdn.discordapp.com/avatars/${encodeURIComponent(user.id)}/${encodeURIComponent(user.avatar)}.png?size=128`
    : null;
  res.set('Cache-Control', 'no-store').json({ authenticated: true, user: { ...user, avatarUrl } });
});

app.post('/auth/logout', (req, res) => {
  clearCookie(res, SESSION_COOKIE);
  res.status(204).end();
});

app.get('/health', (_req, res) => res.json({ ok: true }));
app.listen(port, '0.0.0.0', () => console.log(`Nachtwache läuft auf Port ${port}`));
