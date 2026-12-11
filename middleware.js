// Helios sign-in, checked on Vercel before any page is sent.
//
// Everyone signs in with Google. The owner's Google account (HELIOS_OWNER_EMAIL, or Lindsay's Gmail by default)
// gets the owner version: her draft, the draft/fresh switch and the prototype controls. Every other account is a
// guest: a fresh Helios of their own, with none of the owner's words ever sent to their browser.
//
// There is no shared secret anywhere. Google signs each sign-in (an ID token), and this file checks that signature
// against Google's published keys on every request. Tokens last an hour; after that the page quietly asks Google
// again, which doesn't show anything while the person is still signed in to Google.
//
// Vercel environment variables:
//   GOOGLE_CLIENT_ID     optional, overrides the client ID below
//   HELIOS_OWNER_EMAIL   optional, the owner's Google address
//   HELIOS_GUESTS        optional, comma-separated addresses; if set, only these guests get in
export const config = { matcher: '/(.*)' };

// Helios's Google OAuth client (project "Helios", innate-streamer-517219-d1). A client ID is public, not a secret.
const CLIENT_ID = '660248574177-2hbqdlagavvmo9ud8g783th81ohv3u39.apps.googleusercontent.com';
// For now Helios is open: no sign-in, and everyone who opens the link gets the owner's version, so it's
// one click to test. Set this to false (or HELIOS_OPEN=0 in Vercel) to turn Google sign-in back on.
const OPEN = process.env.HELIOS_OPEN !== '0';
const SESSION = 'helios_session', STATE = 'helios_state', DAYS = 30;
const b64u = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const json64 = s => JSON.parse(new TextDecoder().decode(unb64u(s)));
const cookies = req => Object.fromEntries((req.headers.get('cookie') || '').split(/;\s*/).filter(Boolean).map(c => { const i = c.indexOf('='); return [c.slice(0, i), decodeURIComponent(c.slice(i + 1))]; }));
const setCookie = (name, value, maxAge, path = '/') => `${name}=${encodeURIComponent(value)}; Path=${path}; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
const ownerEmail = () => (process.env.HELIOS_OWNER_EMAIL || 'lindsayagould@gmail.com').trim().toLowerCase();
const guestList = () => (process.env.HELIOS_GUESTS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
const roleOf = email => email === ownerEmail() ? 'owner' : 'guest';
const allowed = email => roleOf(email) === 'owner' || !guestList().length || guestList().includes(email);
const noStore = { 'cache-control': 'private, no-store' };
const clean = s => String(s || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 60);

// ---- Google's signing keys, fetched once and kept for a few hours ----
let keys = null, keysAt = 0;
async function googleKeys(force){
  if (!force && keys && Date.now() - keysAt < 6 * 3600e3) return keys;
  const r = await fetch('https://www.googleapis.com/oauth2/v3/certs');
  const set = await r.json();
  keys = {};
  for (const k of set.keys) keys[k.kid] = await crypto.subtle.importKey('jwk', k, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  keysAt = Date.now();
  return keys;
}
// check a Google ID token: signed by Google, meant for this app, a verified address. Returns its claims, or null.
// An expired token still returns its claims with expired: true, so the page knows to ask Google again quietly.
async function checkToken(token, clientId){
  try {
    const [h, p, s] = token.split('.');
    const head = json64(h), claims = json64(p);
    if (head.alg !== 'RS256') return null;
    let k = (await googleKeys())[head.kid];
    if (!k) k = (await googleKeys(true))[head.kid];
    if (!k) return null;
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', k, unb64u(s), new TextEncoder().encode(h + '.' + p));
    if (!ok) return null;
    if (!['https://accounts.google.com', 'accounts.google.com'].includes(claims.iss) || claims.aud !== clientId) return null;
    if (!claims.email || claims.email_verified !== true) return null;
    claims.email = String(claims.email).toLowerCase();
    claims.expired = claims.exp * 1000 < Date.now() - 30e3;
    return claims;
  } catch (e) { return null; }
}

// Google's "G", as its sign-in branding asks for on a Continue with Google button
const GLOGO = '<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>';
// ---- pages: a Kairos-style hero. Dawn sky, a sun rising behind the wordmark, Inter throughout ----
function page(line, button, href, status = 200, script = '', after = ''){
  const long = line && line.length > 70;
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Helios</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;800&display=swap" rel="stylesheet">
<style>
:root{--ink:#1b1b19;--ink6:#5f5e58;--ink4:#5f5e58;--line:#e0ded7;--paper:#f6f5f1;--pen:#2b3f9e;--ease:cubic-bezier(.16,1,.3,1)}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{font-family:Inter,ui-sans-serif,system-ui,-apple-system,sans-serif;font-feature-settings:"cv02","cv03","cv04","cv11";-webkit-font-smoothing:antialiased;color:var(--ink);background:var(--paper);display:grid;place-items:center;overflow:hidden}
/* the dawn scene, layered like Kairos: sky, a low sun glow, faint ridges, a soft white scrim, the horizon */
.scene{position:fixed;inset:0;z-index:-1;pointer-events:none;
  background:
    linear-gradient(to bottom,#f6f5f1 0%,rgba(246,245,241,.55) 50%,rgba(246,245,241,.25) 100%),
    radial-gradient(60% 70% at 50% 102%,rgba(245,158,11,.20) 0%,rgba(251,191,36,.09) 34%,rgba(245,158,11,0) 64%),
    radial-gradient(120% 60% at 18% 118%,rgba(148,163,184,.16) 0%,transparent 46%),
    radial-gradient(120% 56% at 84% 122%,rgba(148,163,184,.13) 0%,transparent 44%),
    linear-gradient(to top,#f6f5f1 0%,#f8f1e6 30%,#f6f5f1 70%,#f1f2f2 100%);
  box-shadow:inset 0 -60px 80px -60px rgba(24,24,27,.08)}
.horizon{position:fixed;left:0;right:0;bottom:0;height:1px;background:linear-gradient(to right,transparent,rgba(27,27,25,.35),transparent);transform-origin:center;opacity:0;animation:hz 1.4s .3s var(--ease) forwards}
main{display:flex;flex-direction:column;align-items:center;text-align:center;padding:24px;max-width:44rem}
.mark{width:64px;height:64px;overflow:visible}
.mark .rays{transform-origin:28px 28px;animation:turn 60s linear infinite}
h1{margin:14px 0 0;font-weight:800;font-size:clamp(48px,9vw,64px);line-height:1;letter-spacing:-.045em;color:var(--ink);padding-bottom:.08em}
.say{margin-top:6px;font-size:17px;letter-spacing:.02em;color:var(--ink6)}
.line{margin:34px 0 0;font-weight:500;font-size:clamp(22px,3.4vw,28px);line-height:1.3;letter-spacing:-.015em;color:var(--ink);text-wrap:balance}
.body{margin:30px 0 0;font-size:16px;line-height:1.65;color:var(--ink6);max-width:34rem;text-wrap:pretty}
.cta{margin-top:34px;display:flex;flex-direction:column;align-items:center;gap:14px}
a.gbtn,a.btn{display:inline-flex;align-items:center;justify-content:center;gap:10px;min-width:248px;padding:11px 20px;border-radius:10px;font:500 14px/20px Inter,sans-serif;text-decoration:none;transition:transform .3s var(--ease),box-shadow .3s var(--ease),background .2s,border-color .2s}
a.gbtn{color:var(--ink);background:rgba(255,255,255,.85);border:1px solid var(--line);box-shadow:0 1px 2px rgba(61,51,38,.05),0 4px 12px -4px rgba(61,51,38,.06);-webkit-backdrop-filter:blur(8px);backdrop-filter:blur(8px)}
a.gbtn:hover{background:#fff;border-color:#d6d1c8;transform:translateY(-1px);box-shadow:0 10px 28px -8px rgba(61,51,38,.14)}
a.gbtn svg{width:18px;height:18px;flex:none}
a.btn{color:#fff;background:var(--ink)}a.btn:hover{background:#2a2622;transform:translateY(-1px)}
a.gbtn:focus-visible,a.btn:focus-visible,a.fine:focus-visible{outline:2px solid var(--pen);outline-offset:2px}
a.fine{font-size:13px;color:var(--ink6);text-decoration:none;transition:color .2s}a.fine:hover{color:var(--ink)}
/* the page eases in, one piece after another */
main>*{opacity:0;animation:rise .9s var(--ease) forwards}
main>*:nth-child(1){animation-delay:.05s}main>*:nth-child(2){animation-delay:.15s}main>*:nth-child(3){animation-delay:.25s}main>*:nth-child(4){animation-delay:.35s}main>*:nth-child(5){animation-delay:.45s}
@keyframes rise{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:none}}
@keyframes hz{from{transform:scaleX(0);opacity:0}to{transform:scaleX(1);opacity:1}}
@keyframes turn{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){main>*,.horizon{animation:none!important;opacity:1!important;transform:none!important}.mark .rays{animation:none}}
</style></head><body>
<div class="scene" aria-hidden="true"></div><span class="horizon" aria-hidden="true"></span>
<main>
<svg class="mark" viewBox="0 0 56 56" aria-hidden="true"><defs></defs>
<g class="rays" stroke="#1b1b19" stroke-width="2" stroke-linecap="round">${[0, 45, 90, 135, 180, 225, 270, 315].map(a => { const c = Math.cos(a * Math.PI / 180), s = Math.sin(a * Math.PI / 180), r = a % 90 ? 23 : 27; return `<line x1="${(28 + c * 17).toFixed(1)}" y1="${(28 + s * 17).toFixed(1)}" x2="${(28 + c * r).toFixed(1)}" y2="${(28 + s * r).toFixed(1)}"/>`; }).join('')}</g>
<circle cx="28" cy="28" r="10" fill="#1b1b19"/></svg>
<div><h1>Helios</h1><div class="say">/ˈhē-lē-ōs/</div></div>
${line ? `<p class="${long ? 'body' : 'line'}">${line}</p>` : `<p class="line">Everyone is their own sun.</p>`}
<div class="cta">${button ? (href === '/auth/google' ? `<a class="gbtn" id="go" href="${href}">${GLOGO}<span>${button}</span></a>` : `<a class="btn" id="go" href="${href}">${button}</a>`) : ''}${after}</div>
</main>
<script>
// keep an invite link's #part through the trip to Google and back
var g=document.getElementById('go'),h=location.hash.slice(1).replace(/[^A-Za-z0-9_-]/g,'');
if(g&&h&&g.getAttribute('href')==='/auth/google')g.href='/auth/google?h='+h;
${script}
</script></body></html>`;
  return new Response(html, { status, headers: { 'content-type': 'text/html; charset=utf-8', ...noStore } });
}
const signInPage = () => page('', 'Continue with Google', '/auth/google', 401, '', '<a class="fine" href="/privacy">Privacy</a>');
// an hour on: go back to Google without asking anything, and come back to the same place
const refreshPage = () => page('', '', '', 401, "location.replace('/auth/google?silent=1'+(h?'&h='+h:''));");
const redirect = (to, cookieList = []) => { const h = new Headers({ location: to, ...noStore }); cookieList.forEach(c => h.append('set-cookie', c)); return new Response(null, { status: 302, headers: h }); };
const js = body => new Response(body, { headers: { 'content-type': 'text/javascript; charset=utf-8', ...noStore } });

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
        if (diff === 0) return new URL(req.url).pathname === '/me.js' ? js('window.HELIOS_ME={"role":"owner"};') : undefined;
      }
    } catch (e) { /* fall through to the prompt */ }
  }
  return new Response('Helios is private. Enter the password to come in.', { status: 401, headers: { 'WWW-Authenticate': 'Basic realm="Helios", charset="UTF-8"', 'content-type': 'text/plain; charset=utf-8' } });
}

export default async function middleware(req){
  const url = new URL(req.url), path = url.pathname;
  // Lindsay's interests page is public, on its own address and at /interests
  if (url.hostname.startsWith('lindsaygould-interests') && path === '/') return new Response(null, { headers: { 'x-middleware-rewrite': new URL('/interests', req.url).toString() } });
  const PUBLIC = /^\/(interests|projects|design)(\.html)?$|^\/previews\/|^\/(kona\.jpg|sig\.svg)$/;
  if (PUBLIC.test(path)) return;
  if (OPEN) {
    if (path === '/me.js') return js('window.HELIOS_ME={"role":"owner"};');
    return; // every page and file, the owner's draft included
  }
  const id = process.env.GOOGLE_CLIENT_ID || CLIENT_ID;
  if (!id) return passwordGate(req);

  // 1. off to Google, with a one-time state and nonce so the answer can't be replayed or forged by another site
  if (path === '/auth/google') {
    const state = b64u(crypto.getRandomValues(new Uint8Array(18))), nonce = b64u(crypto.getRandomValues(new Uint8Array(18)));
    const silent = url.searchParams.get('silent') === '1';
    const to = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    const params = { client_id: id, redirect_uri: url.origin + '/auth/callback', response_type: 'id_token', scope: 'openid email profile', state, nonce, prompt: silent ? 'none' : 'select_account' };
    const was = cookies(req)[SESSION]; if (silent && was) { try { params.login_hint = json64(was.split('.')[1]).email; } catch (e) {} }
    Object.entries(params).forEach(([k, v]) => to.searchParams.set(k, v));
    return redirect(to.toString(), [setCookie(STATE, [state, nonce, clean(url.searchParams.get('h')), silent ? 1 : 0].join('.'), 600, '/auth')]);
  }

  // 2. Google sends the token back in the #part of the address, which only the browser sees; this page hands it over
  if (path === '/auth/callback') {
    return page('', '', '', 200, `
var q=new URLSearchParams(location.hash.slice(1));history.replaceState(null,'','/auth/callback');
if(q.get('id_token')){fetch('/auth/session',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({id_token:q.get('id_token'),state:q.get('state')})})
 .then(function(r){return r.json()}).then(function(d){location.replace(d.to||'/')}).catch(function(){location.replace('/')});}
else location.replace(q.get('error')?'/auth/google':'/');`);
  }

  // 3. check the token, then keep it as the session
  if (path === '/auth/session' && req.method === 'POST') {
    const [want, nonce, hash, silent] = (cookies(req)[STATE] || '').split('.');
    const out = (to, list) => { const h = new Headers({ 'content-type': 'application/json', ...noStore }); list.forEach(c => h.append('set-cookie', c)); return new Response(JSON.stringify({ to }), { headers: h }); };
    const clear = setCookie(STATE, '', 0, '/auth');
    let body = {}; try { body = await req.json(); } catch (e) {}
    const claims = want && body.state === want && body.id_token ? await checkToken(String(body.id_token), id) : null;
    if (!claims || claims.expired || claims.nonce !== nonce) return out('/auth/failed', [clear]);
    if (!allowed(claims.email)) return out('/auth/notlisted', [clear]);
    return out('/' + (hash ? '#' + hash : ''), [clear, setCookie(SESSION, body.id_token, DAYS * 86400)]);
  }
  if (path === '/auth/failed') return page('That sign-in didn’t go through.', 'Try again', '/auth/google', 400);
  if (path === '/auth/notlisted') return page('This Google account isn’t on the list for Helios yet.', 'Use another account', '/auth/google', 403);
  // the handwriting font is public too: the sign-in page uses it
  if (path.startsWith('/fonts/')) return;
  // the privacy note is public, so Google and anyone signing in can read it first
  if (path === '/privacy') return page('Helios uses Google sign-in only to learn your name and email address, so it knows who you are. It asks for nothing else from your Google account. What you add to Helios is kept in your own browser. Nothing is sold or shared. Questions: lindsayagould@gmail.com', 'Back to Helios', '/', 200);
  if (path === '/auth/logout') return redirect('/', [setCookie(SESSION, '', 0)]);

  // 4. everything else needs a signed-in, allowed account
  const raw = cookies(req)[SESSION];
  const s = raw ? await checkToken(raw, id) : null;
  if (!s || !allowed(s.email)) return signInPage();
  if (s.expired) return (path === '/' || path === '/index' || path === '/index.html') ? refreshPage() : new Response('', { status: 401, headers: noStore });
  const role = roleOf(s.email);

  // who you are, for the page to read
  if (path === '/me.js') return js(`window.HELIOS_ME=${JSON.stringify({ role, email: s.email, name: String(s.name || s.given_name || '').slice(0, 60) }).replace(/</g, '\\u003c')};`);
  // the owner's draft is only ever sent to the owner
  if (path.startsWith('/owner/') && role !== 'owner') return new Response('', { status: 404, headers: noStore });
  // otherwise carry on to the page
}
