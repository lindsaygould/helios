// Helios sign-in, checked on Vercel before any page is sent.
//
// Everyone signs in with Google. The owner's Google account (HELIOS_OWNER_EMAIL, or Lindsay's Gmail by default)
// gets the owner version: her draft, the draft/fresh switch and the prototype controls. Every other account is a
// guest: a fresh Helios of their own, with none of the owner's words ever sent to their browser.
//
// Settings live in Vercel environment variables, never in this code:
//   GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET  from the Google Cloud OAuth client
//   HELIOS_OWNER_EMAIL                      optional, the owner's Google address
//   HELIOS_GUESTS                           optional, comma-separated addresses; if set, only these guests get in
//   HELIOS_PASSWORD                         old shared password, used only until the Google settings are added
export const config = { matcher: '/(.*)' };

const SESSION = 'helios_session', STATE = 'helios_state', DAYS = 30;
const enc = new TextEncoder();
const b64u = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const cookies = req => Object.fromEntries((req.headers.get('cookie') || '').split(/;\s*/).filter(Boolean).map(c => { const i = c.indexOf('='); return [c.slice(0, i), decodeURIComponent(c.slice(i + 1))]; }));
const setCookie = (name, value, maxAge, path = '/') => `${name}=${encodeURIComponent(value)}; Path=${path}; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
const ownerEmail = () => (process.env.HELIOS_OWNER_EMAIL || 'lindsayagould@gmail.com').trim().toLowerCase();
const guestList = () => (process.env.HELIOS_GUESTS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const noStore = { 'cache-control': 'private, no-store' };

async function key(){
  const secret = process.env.HELIOS_SESSION_SECRET || process.env.GOOGLE_CLIENT_SECRET;
  return crypto.subtle.importKey('raw', enc.encode('helios-session|' + secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}
async function sign(data){
  const body = b64u(enc.encode(JSON.stringify(data)));
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', await key(), enc.encode(body)));
  return body + '.' + b64u(sig);
}
async function readSession(req){
  const raw = cookies(req)[SESSION];
  if (!raw || !raw.includes('.')) return null;
  const [body, sig] = raw.split('.');
  try {
    if (!(await crypto.subtle.verify('HMAC', await key(), unb64u(sig), enc.encode(body)))) return null;
    const s = JSON.parse(new TextDecoder().decode(unb64u(body)));
    return s && s.e && s.x > Date.now() ? s : null;
  } catch (e) { return null; }
}
const roleOf = email => email === ownerEmail() ? 'owner' : 'guest';
const allowed = email => roleOf(email) === 'owner' || !guestList().length || guestList().includes(email);

// ---- the sign-in page, in the same paper-and-pencil look as Helios ----
function page(line, button, href, status = 200){
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Helios</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Newsreader:opsz,wght@6..72,300&family=IBM+Plex+Mono:wght@400&display=swap" rel="stylesheet">
<style>
:root{--paper:#fbf8f2;--ink:#2a2622;--muted:#8a8178;--rule:#cfc6ba;--pen:#2b3f9e}
html,body{height:100%;margin:0}
body{background:radial-gradient(ellipse at 50% 40%,#f4e7cf 0%,var(--paper) 62%);color:var(--ink);display:grid;place-items:center;font-family:'IBM Plex Mono',monospace;font-size:12px;letter-spacing:.04em}
main{display:grid;justify-items:center;gap:22px;text-align:center;padding:24px}
svg{width:120px;height:120px;overflow:visible}
h1{margin:0;font-family:'Newsreader',serif;font-weight:300;font-size:34px;letter-spacing:.01em;text-transform:uppercase}
p{margin:0;color:var(--muted);max-width:30ch;line-height:1.6}
a.btn{color:var(--paper);background:var(--ink);text-decoration:none;border-radius:999px;padding:11px 22px;transition:background .2s}
a.btn:hover,a.btn:focus-visible{background:var(--pen);outline:none}
</style></head><body><main>
<svg viewBox="-60 -60 120 120" aria-hidden="true"><g fill="none" stroke="#2a2622" stroke-width="1.1" stroke-linecap="round">
<circle r="15" fill="#2a2622"/>${[0, 45, 90, 135, 180, 225, 270, 315].map(a => `<line x1="${(Math.cos(a * Math.PI / 180) * 24).toFixed(1)}" y1="${(Math.sin(a * Math.PI / 180) * 24).toFixed(1)}" x2="${(Math.cos(a * Math.PI / 180) * (a % 90 ? 34 : 42)).toFixed(1)}" y2="${(Math.sin(a * Math.PI / 180) * (a % 90 ? 34 : 42)).toFixed(1)}"/>`).join('')}
</g></svg>
<h1>Helios</h1>${line ? `<p>${line}</p>` : ''}${button ? `<a class="btn" id="go" href="${href}">${button}</a>` : ''}
</main>
<script>
// keep an invite link's #part through the trip to Google and back
var g=document.getElementById('go'),h=location.hash.slice(1).replace(/[^A-Za-z0-9_-]/g,'');
if(g&&h&&g.getAttribute('href')==='/auth/google')g.href='/auth/google?h='+h;
</script></body></html>`;
  return new Response(html, { status, headers: { 'content-type': 'text/html; charset=utf-8', ...noStore } });
}
const signInPage = () => page('', 'Continue with Google', '/auth/google', 401);
const redirect = (to, cookieList = []) => { const h = new Headers({ location: to, ...noStore }); cookieList.forEach(c => h.append('set-cookie', c)); return new Response(null, { status: 302, headers: h }); };

// ---- the old shared password, only until Google sign-in is set up ----
function passwordGate(req){
  const expected = process.env.HELIOS_PASSWORD;
  if (!expected) return page('Helios is closed while sign-in is being set up.', '', '', 503);
  const header = req.headers.get('authorization') || '';
  if (header.startsWith('Basic ')) {
    try {
      const decoded = atob(header.slice(6)), given = decoded.slice(decoded.indexOf(':') + 1);
      if (given.length === expected.length) {
        let diff = 0;
        for (let i = 0; i < given.length; i++) diff |= given.charCodeAt(i) ^ expected.charCodeAt(i);
        if (diff === 0) {
          const p = new URL(req.url).pathname;
          if (p === '/me.js') return new Response('window.HELIOS_ME={"role":"owner"};', { headers: { 'content-type': 'text/javascript; charset=utf-8', ...noStore } });
          return;
        }
      }
    } catch (e) { /* fall through to the prompt */ }
  }
  return new Response('Helios is private. Enter the password to come in.', { status: 401, headers: { 'WWW-Authenticate': 'Basic realm="Helios", charset="UTF-8"', 'content-type': 'text/plain; charset=utf-8' } });
}

export default async function middleware(req){
  const url = new URL(req.url), path = url.pathname;
  const id = process.env.GOOGLE_CLIENT_ID, secret = process.env.GOOGLE_CLIENT_SECRET;
  if (!id || !secret) return passwordGate(req);
  const callback = url.origin + '/auth/callback';

  // 1. off to Google
  if (path === '/auth/google') {
    const state = b64u(crypto.getRandomValues(new Uint8Array(24)));
    const hash = (url.searchParams.get('h') || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 60);
    const to = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    Object.entries({ client_id: id, redirect_uri: callback, response_type: 'code', scope: 'openid email profile', state, prompt: 'select_account' }).forEach(([k, v]) => to.searchParams.set(k, v));
    return redirect(to.toString(), [setCookie(STATE, state + '.' + hash, 600, '/auth')]);
  }

  // 2. back from Google: check the state, swap the code for the account, then set a signed session
  if (path === '/auth/callback') {
    const [want, hash = ''] = (cookies(req)[STATE] || '').split('.');
    const clear = setCookie(STATE, '', 0, '/auth');
    const code = url.searchParams.get('code');
    if (!want || want !== url.searchParams.get('state') || !code) return page('That sign-in didn’t go through.', 'Try again', '/auth/google', 400);
    let claims = null;
    try {
      const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ code, client_id: id, client_secret: secret, redirect_uri: callback, grant_type: 'authorization_code' }) });
      const t = await r.json();
      // the token came straight from Google over TLS with our secret, so its claims can be read without a second signature check
      claims = JSON.parse(new TextDecoder().decode(unb64u(t.id_token.split('.')[1])));
    } catch (e) { claims = null; }
    const okIssuer = claims && ['https://accounts.google.com', 'accounts.google.com'].includes(claims.iss);
    if (!okIssuer || claims.aud !== id || !claims.email || claims.email_verified !== true || claims.exp * 1000 < Date.now())
      return page('That sign-in didn’t go through.', 'Try again', '/auth/google', 400);
    const email = String(claims.email).toLowerCase();
    if (!allowed(email)) return page('This Google account isn’t on the list for Helios yet.', 'Use another account', '/auth/google', 403);
    const session = await sign({ e: email, n: String(claims.name || claims.given_name || '').slice(0, 60), x: Date.now() + DAYS * 864e5 });
    return redirect('/' + (hash ? '#' + hash : ''), [clear, setCookie(SESSION, session, DAYS * 86400)]);
  }

  if (path === '/auth/logout') return redirect('/', [setCookie(SESSION, '', 0)]);

  // 3. everything else needs a session
  const s = await readSession(req);
  if (!s || !allowed(s.e)) return signInPage();
  const role = roleOf(s.e);

  // who you are, for the page to read
  if (path === '/me.js') {
    const me = JSON.stringify({ role, email: s.e, name: s.n }).replace(/</g, '\\u003c');
    return new Response(`window.HELIOS_ME=${me};`, { headers: { 'content-type': 'text/javascript; charset=utf-8', ...noStore } });
  }
  // the owner's draft is only ever sent to the owner
  if (path.startsWith('/owner/') && role !== 'owner') return new Response('', { status: 404, headers: noStore });
  // otherwise carry on to the page
}
