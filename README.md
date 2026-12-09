# Helios

Everyone is their own sun. A prototype: sample people, with everything kept in each visitor's own browser.

Sign-in happens in `middleware.js`, on Vercel, before any page is sent:
- Everyone signs in with Google.
- The owner's account (`HELIOS_OWNER_EMAIL`, Lindsay's Gmail by default) gets the draft, the draft/fresh switch and the prototype controls.
- Every other account is a guest. They get a fresh Helios of their own and are never sent `owner/views.js`.

There's no shared secret: Google signs each sign-in, and the middleware checks that signature against Google's published keys. The Google client ID is in `middleware.js`; it's public, not a secret. `HELIOS_GUESTS` is optional: a comma-separated list, and if it's set, only those guests get in.
