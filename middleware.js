// Sol is private: every request needs the password, checked here on Vercel before any page is sent.
// The password lives in the SOL_PASSWORD environment variable, never in this code.
export const config = { matcher: '/(.*)' };

export default function middleware(request) {
  const expected = process.env.SOL_PASSWORD;
  // no password set yet: stay locked rather than open
  if (!expected) {
    return new Response('Sol is locked while its password is being set.', { status: 503, headers: { 'content-type': 'text/plain; charset=utf-8' } });
  }
  const header = request.headers.get('authorization') || '';
  if (header.startsWith('Basic ')) {
    try {
      const decoded = atob(header.slice(6));
      const given = decoded.slice(decoded.indexOf(':') + 1);
      if (given.length === expected.length) {
        let diff = 0;
        for (let i = 0; i < given.length; i++) diff |= given.charCodeAt(i) ^ expected.charCodeAt(i);
        if (diff === 0) return; // right password: carry on to the page
      }
    } catch (e) { /* malformed header: fall through to the prompt */ }
  }
  return new Response('Sol is private. Enter the password to come in.', {
    status: 401,
    headers: { 'WWW-Authenticate': 'Basic realm="Sol", charset="UTF-8"', 'content-type': 'text/plain; charset=utf-8' }
  });
}
