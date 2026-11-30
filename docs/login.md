# Login and the oauth2 client

**Decided (2026-11-28)**, as proposed that day and settled with Andy
("Decided", at the end).  It is stage 2 of "The first goal" in
[ss-design.md](ss-design.md): routes of an npro server that only
someone logged in at a remote lws auth server may reach.  It is built
on [crypto.md](crypto.md)'s `npro-jose`, which is done.

**Extended (2026-11-30)** to someone else's OpenID Connect provider
("Someone else's provider"): built and tested here against a provider
the tests play, with design calls that are **proposed, and Andy's to
settle** ("Proposed").

The C it replaces was read at `4ceb3415f`; where this says what C
does, that is what its code does there.  **It is not a port of
`lws-login`**: that was written some months ago and grew by accretion,
and npro's is to be the cleaner one, aligned with the oauth flow
itself, which lws is later brought to, not the other way.  What is
fixed is the lws auth server: npro works with it, and where it lacks
what a clean client needs, it is the auth server that is fixed first.

## What it is in C

Three protocols on the vhost, and a mount option:

- **`interceptor-path`** on a mount names another mount, a callback
  protocol's, which is asked of every request
  (`LWS_CALLBACK_HTTP_INTERCEPTOR_CHECK`): pass, or the request is
  diverted to that protocol to answer.  (`lws-interceptor.h` itself is
  the captcha engine, and is not this.)
- **`lws-login`** is what is asked.  It runs no oauth flow: it checks
  a cookie, `auth_session`, holding a JWT the auth server signed, and
  passes the request with five headers saying who it is, or sends the
  browser to `auth-server-url` with a 303.  It also serves a few paths
  under any mount it guards (`.lws-login-status`, `-refresh`,
  `-logout`, `-sso`, and a widget's js and css), renews a session
  through the auth server, and may hold a ws link to it, the *auth
  feed*, for the key and for who has been revoked.
- **`lws_login_client`** is its outbound side: the h1 client its
  renewals go by.
- **`lws-oauth2-client`**, at `/oauth`, is the code flow, when
  `auth-server-url` is the site's own `/oauth/login`: PKCE, a `state`,
  a cookie binding the browser to it, the token fetched server to
  server, and the cookies planted.  It does not look inside the token:
  `lws-login` does, on the next request.

npro.rs has the three, with the JWK pinned in its conf, guarding
`/sai`, `/docrepo` and the deaddrop.

### The contract with the auth server

What a relying party depends on, and so what npro must do exactly:

| | |
|---|---|
| the session cookie | `auth_session` (not `__Host-`): `Path=/`, a `Domain` if configured, `Max-Age`, `HttpOnly; SameSite=Lax; Secure` |
| its token | a compact JWS, ES256 by a P-256 key by default: `{"iss":"<auth-domain>","pur":"sso","sub":"<username>","uid":N,"sec":<epoch>,"iat":N,"auth_time":N,"exp":N,"grants":{"<service>":<level>,…}}`.  No `aud`, no `nbf`, no `kid`; a device's also has `did` |
| a grant | the level by the service's name, else that of `*`, else none |
| the bounce | `303` to `<auth-server-url>/?service_name=<s>&redirect_uri=<the page, no query>` |
| authorize | `302` to `<remote-auth-url>/api/authorize?client_id=…&redirect_uri=<…/oauth/callback>&state=…&code_challenge=…&code_challenge_method=S256&response_type=code[&service_name=…]`, with `__Host-auth_oauth_state=<nonce>` set for 300 s |
| the callback | `/oauth/callback?code=…&state=…&iss=https://<auth host>` (RFC 9207) |
| the token | `POST <remote-auth-url>/api/token`, a form: `grant_type=authorization_code&client_id=…&redirect_uri=…&code=…&code_verifier=…`, no `Origin`; `redirect_uri` byte for byte the one authorized.  Back: `{"access_token":"<jwt>","token_type":"Bearer","expires_in":N[,"refresh_token":"<64 hex>","refresh_expires_in":N]}` |
| planted then | `auth_session=<access_token>`, `auth_csrf=<32 hex>`, and `auth_refresh_session=<refresh_token>` if there was one |
| renewal | `POST <auth-api-url>/api/sso_exchange`, `csrf_token=<csrf>`, with `Cookie: __Host-auth_csrf=<csrf>; …the browser's own`, and `X-Forwarded-For`.  Back: `{"token":"<jwt>"}` |
| logout | `303` to `<auth-api-url>/api/logout?redirect_uri=…`, the session cookie cleared |
| the key | pinned (`jwt-jwk`), or `GET /api/.well-known/jwks.json`, or from the feed |
| onward | `x-lws-login-state` (0 anonymous, 1 no grant, 2 user, 3 app admin, 4 global admin), `-admin`, `-grant-level`, `-sub`, `-service`; the client's own copies removed first |

There is no discovery document, no `id_token`, no `scope`, no
userinfo: it is oauth2 with PKCE and a JWT access token, not OIDC.
The client is registered by a row in the auth server's
`oauth_clients` (`client_id`, `redirect_uris`), which nothing but SQL
inserts.

## What it is here

```
npro-login       the guard, the code flow, the session   no_std, sans-IO
  ├─ npro-jose          the token verified; a JWK or a JWKS read
  ├─ npro-gencrypto     SHA-256, random, constant-time compare
  └─ npro-json, npro-core
npro-cli         `Service::Login`, a route's `guard`, the stream to
                 the auth server, the policy for both
```

One crate and one service where C has three protocols.  It knows no
sockets and no http server: it is given what a request said (its
path, query, cookies, the peer, whether tls carried it, the time) and
answers with what to do, as `npro-files` and `npro-proxy` do.

What C's interceptor is for is kept, because it is the good part: **a
route says it is guarded, and what it serves knows nothing of oauth**.
The guard runs first, on the route's own urls; it decides, and does
what login needs done there (a redirect, the callback, the status a
page's script asks for); and what passes reaches the service with
headers saying who it is.

### The guard

A route names a guard; the front asks it before the route's service
sees the request, of every method and of a ws upgrade alike (C's
G-489 was a gate plain requests met and an upgrade did not).

```rust
match login.check(&request, now) {
    Verdict::Pass(who)      => /* the service, with who.headers() onward */,
    Verdict::Answer(answer) => /* a redirect, a refusal, or login's own */,
    Verdict::Fetch(fetch)   => /* ask the auth server, and come back */,
}
```

- Every session cookie of the name is tried, and of those that verify
  and are live the one ending last is the session, as C.
- The token is verified by `npro-jose`: the algorithm is the key's,
  and a token naming another is refused.
- `pur` must be `sso`; `exp` is needed; `nbf` is held to if there;
  `iss` and `aud` are held to if the policy names them.  The claims
  are the payload's own members, read by structure.
- A session names someone a header can carry: a `sub` of printable
  ASCII, 127 bytes at most, as C's limit; another is no session.
  `grants` is a level by each service's name, every one of them a
  number; C passes over one that is not.
- `Who` is `sub`, `uid`, the grant level for the route's service, and
  the state the onward headers carry: **`x-lws-login-state`,
  `-admin`, `-grant-level`, `-sub`, `-service`, as C's**, since what
  is behind (sai) reads them.  They go to an origin, the proxy
  service's, after the request's own headers, which go onward by a
  list those names are not on: so what a client calls itself never
  reaches the origin, on a guarded route or any other, which is what
  makes them safe to believe.  A service must also be reachable only
  through the guard, which is the deployment's to see to, as with C.
  A script (cgi) is not told: C's is not either, its environment
  being a list too.
- What does not pass is answered before the route's service hears of
  it: 401 for no session, 403 for a session with too little granted.
  (With the flow, a navigation with no session is sent to log in
  instead.)  The 401 names no `www-authenticate` scheme, there being
  none for a cookie; C's has none either.
- A request for ws on a guarded route is not answered by npro-ss
  before anyone is asked, as one on an open route is: it waits for
  the guard, and is taken once passed (`Ss::upgrade`), or answered
  with the refusal.
- A route may let the anonymous through (`unauth-allow`), stamped as
  what they are.

### The flow is oauth's, begun by the guard

C bounces the browser to `/oauth/login`, another plugin, which then
begins the code flow.  Here the guard begins it: a navigation with no
session is answered with the 302 to the auth server's
`/api/authorize`, PKCE and all, and comes back to the one path the
auth server has registered, `/oauth/callback`, which is the guard's
too.

- `state` and a PKCE verifier from the library's random
  (`flow::begin`).  **The server holds nothing for a login begun**:
  the verifier, where the browser was going and when the login ends
  (300 s) are sealed, AES-256-GCM under a key made when the process
  starts (`flow::Sealing`), with `state` as the data authenticated
  beside them, and the browser keeps that in
  `__Host-auth_oauth_state`.  So there is no table for anyone to
  fill by beginning logins and never returning, and nothing to
  expire; a restart ends the logins under way, which begin again.
  Several processes serving one site share a key
  (`Sealing::from_key`).
- The callback (`flow::finish`): `iss` must be the auth server (RFC
  9207); the cookie must open under the key with the callback's
  `state`, which only the cookie of the browser that began this
  login does, and not have ended; then the token request, which the
  front carries over an SS client stream on tls (the runner already
  makes such connections, for certificate distribution).  Where the
  browser goes afterwards is what was sealed: a path on this site
  (not `//host`, not `/\host`), checked going in and coming out.
- A callback can be taken twice inside its 300 s, the server having
  nothing to cross it off: the code is the auth server's to refuse
  the second time (RFC 6749 4.1.2 has it used once), and without the
  browser's cookie a `state` and code seen in a log open nothing.
- **The token is verified before it is planted**: signature, `pur`,
  time.  C plants what `/api/token` returned unread.
- What is not a navigation cannot be sent anywhere: a script's
  request, a POST, a ws upgrade with no session is 401.

### A session's end

A token lasts a day by default.  **When it ends, a navigation goes
round the code flow again**, which the auth server answers at once,
with no form, while its own session lasts (30 days by default).  That
is the flow as oauth has it, and needs nothing C's `sso_exchange`,
`auth_csrf` and `auth_refresh_session` were for, so npro has none of
the three.

Renewal without a navigation, for a page that stays open past its
token, is oauth's refresh grant (`grant_type=refresh_token` at
`/api/token`), which **the lws auth server has not**: it issues a
refresh token and has no grant that takes one.  That is asked of the
auth server ("Asked of C") and built here when it is there.

### What a page asks

A guarded page shows who is logged in: sai's loads `lws-login.js`
beside itself, calls `renderLwsLoginStatus()`, and fetches
`.lws-login-status`.  Those names stay, as the last segment of any
guarded url, answered by the guard: the status as JSON, and a script
and stylesheet of npro's own for the small display, with the links to
log in and out.

**Logout is a POST**, and C's is a GET anyone's page can cause: it is
taken only from the site's own pages (`Origin`, or `Sec-Fetch-Site`,
must say so; the session cookie is `SameSite=Lax`, which a cross-site
POST does not carry), and clears the session.  Ending the auth
server's own session as well is its `/api/logout`: how a relying
party asks for that properly is under "Asked of C".

**As built (stage 3)**, `npro_login::page`:

- `Asks::of` says which of the guard's names a path's last segment
  is, exactly: `.lws-login-status`, `.lws-login-start`,
  `.lws-login-logout`, `lws-login.js`, `lws-login.css`.  The front
  looks before it asks the guard whether the request passes, so
  anyone may ask, on a route that refuses them too: a page that has
  just told someone they are logged out still has its script.
- **The status** (`page::status`) is written from `Guard::who`, which
  is `Guard::check` without the verdict: who it is, though the route
  refuses them.  Its members are C's where they mean the same:
  `logged_in`, `login_state`, `server_now`, `unauth_allow`,
  `login_url`, and of somebody `exp`, `identity`, `grant_level`,
  `has_grant`, `is_admin`.  C's `auth_server_url` is not there: its
  script used it for the auth server's admin console and a picture,
  neither a relying party's.  `identity` is the `sub`, which is kept
  only if it is printable ASCII, and has its `"` and `\` escaped.
- **The script** is written for a page with a strict
  `content-security-policy`: it builds elements and sets their text,
  and never makes markup of a string (C's composes `innerHTML`, with
  an escaping function between it and each value).  It shows the name
  and a Logout button, or "Not logged in" and a Login link if the
  guard can begin one, and looks again when the session ends.  It has
  no silent renewal: there is no grant to renew by ("A session's
  end").
- **`.lws-login-start`** is the Login link: a route that lets nobody
  look sends them nowhere by itself, so the page needs a url that
  does.  It begins the flow as a navigation with no session does, and
  comes back to its `back` argument, held to what `flow::begin` holds
  any return to (a path on this site), or to where it was asked from.
- **Logout** (`page::own`): the POST is the site's own if its
  `Sec-Fetch-Site` is `same-origin`; from a browser that sends none,
  if its `Origin` is the `Host` asked, whatever the scheme, which a
  front behind a proxy cannot know; and with neither, not.  Then 204
  and `Guard::forget`'s cookie, for the login's `domain` if it has
  one.  It needs no session, and so no cookie: the check is all that
  keeps another site's page from logging someone out.
- **It ends the session here only.**  The auth server's lasts, so on
  a route that refuses nobody's requests, Login after Logout is
  answered by the auth server at once, with no form: logged out here
  is not logged out there until the auth server has a way to be asked
  ("Asked of C", 2).  The script does not reload the page after
  logging out, which on such a route would go straight round and
  back in: it shows "Not logged in" over the page as it was.

### Where it differs from C, on purpose

- one service, and the guard begins the flow;
- a token verified before it is planted;
- no `sso_exchange`, no csrf and refresh cookies: reauthorization by
  the flow, and oauth's refresh grant when the server has it;
- logout by POST from the site's own pages;
- `x-forwarded-proto` believed only where the policy says a proxy is
  in front;
- a session with no grant stamped as that (state 1) on a route that
  lets the anonymous through, where C stamps it anonymous with no
  `sub`;
- base64url without padding for `state`, the verifier and the
  challenge, as RFC 7636 has them;
- what a login begun must remember sealed in the browser's cookie,
  where C keeps a nonce there and the rest in a JWT in `state`;
- login's own paths matched as the last segment, exactly;
- the native SSO post (`.lws-login-sso`), the device flow and its
  waiting room, and the captcha are not here.

### The policy

```json
"services": {
  "login": { "type": "login",
             "auth": "https://auth.warmcat.com",
             "client-id": "npro-rs",
             "jwk": "/etc/npro/auth.pub.json",
             "cookie": "auth_session", "cookie-domain": "npro.rs" },
  "sai":   { "type": "proxy", "to": "unix:/run/sai.sock" }
},
"vhosts": { "npro.rs": { "routes": [
  { "path": "/oauth/callback", "to": "login" },
  { "path": "/sai", "to": "sai",
    "guard": { "by": "login", "service": "sai", "min-grant": 1 } }
] } }
```

That was the sketch.  **As built (stage 1)**, a guard has a name, as a
service has, and a route gives the name, since a route carries names
and the application resolves them (`Route::guard`, as `Route::to`):

```json
"services": {
  "login": { "type": "login", "key": "/etc/npro/auth.pub.jwk",
             "cookie": "auth_session", "issuer": "warmcat.com", "leeway": 5 },
  "sai":   { "type": "proxy", "address": "unix:/run/sai.sock" }
},
"guards": {
  "sai-users":  { "by": "login", "service": "sai", "min-grant": 1 },
  "sai-anyone": { "by": "login", "service": "sai", "anonymous": true }
},
"vhosts": { "npro.rs": { "routes": [
  { "path": "/sai", "to": "sai", "guard": "sai-users" }
] } }
```

**And with the flow (stage 2)**, the login is told its auth server,
and is a route's service, where logins come back:

```json
"services": {
  "login": { "type": "login", "key": "/etc/npro/auth.pub.jwk",
             "auth": "https://auth.warmcat.com", "client-id": "npro-rs",
             "redirect": "https://npro.rs/oauth/callback",
             "auth-issuer": "https://auth.warmcat.com",
             "ca": "/etc/ssl/certs/ca-bundle.crt", "domain": "npro.rs" }
},
"vhosts": { "npro.rs": { "routes": [
  { "path": "/oauth/callback", "to": "login" },
  { "path": "/sai", "to": "sai", "guard": "sai-users" }
] } }
```

`redirect` is given whole, and not made from the request's host: it
must be, byte for byte, what the auth server has registered, and a
`Host` header is the client's to say.  `ca` is what the token
request's tls verifies the auth server by: npro carries no trust
store of its own.  `service_name` in the authorize url is the
guard's `service`.  A guard `by` what is not a login, or a route naming a
guard that is not there, fails the load, as any name that refers to
nothing does.  The key is a file: the auth server's public key, or a
secret shared with it; a private key is refused, since a front
verifies and has no business holding what signs.  The key is not fetched
from the auth server's `/api/.well-known/jwks.json` ("Decided"): a
new key there is a new file here, and a restart.

## Someone else's provider

Everything above is the lws auth server's own dialect: its paths, a
JWT access token that the client reads, `pur`, `grants`, a pinned key.
None of that is oauth2's, and no other server speaks it.  So that npro
is known to do what oauth2 and OpenID Connect ask of a client, and not
only what one server of our own accepts, a login may be by someone
else's provider: Google's is the one meant first (Andy, 2026-11-30).

What the lws auth server does that a provider does not:

| | the lws auth server | an OpenID provider (Google) |
|---|---|---|
| its endpoints | `/api/authorize`, `/api/token` under one url | three urls on three hosts, from its discovery document |
| the client | public: PKCE alone | has a secret, sent with the token request, and PKCE |
| asked for | nothing | `scope=openid …`, and a `nonce` |
| the access token | a JWT, which is the session | opaque, for Google's own APIs, and nothing a client reads |
| who logged in | the access token's `sub` | the **ID token**, a JWT for this client and this login |
| signed by | one key, pinned | keys it changes when it likes, a JWK Set at `jwks_uri`, named by `kid` |
| what they may do | `grants`, in the token | nothing: it knows who, not what this site grants |
| the session's life | the token's | the client's to say |

### What is the same

The route is guarded and what it serves knows nothing of any of it;
the guard begins the flow and takes it back at the one redirect uri;
the code flow with PKCE (S256), `state`, and what a login begun must
remember sealed in the browser's cookie; the token asked for over a
client stream on tls verified by `ca`; the session a cookie holding a
JWT the guard verifies on every request; the onward headers, the
page's status, script and logout.  **`Guard::check` is not changed at
all.**

### What is added

- **The flow** (`npro_login::flow`): `Client::with_scope`;
  `Client::with_nonce`, a nonce made with the `state` and the verifier,
  sealed with them, sent in the authorize url and given back by
  `finish` (`Returned::nonce`); `basic`, the `Authorization` of a
  client with a secret, HTTP Basic over the id and the secret each
  form-encoded, which RFC 6749 2.3.1 has every server take;
  `id_token`, beside `access_token`.  The lws auth server's
  `service_name` is not sent to a provider.
- **The ID token** (`npro_login::openid`), held to OpenID Connect Core
  3.1.3.7 by `check`:
  - signed by the key it names (`kid`), by an algorithm that has a
    public key.  **One signed by HMAC is not taken**, whatever key is
    offered: OpenID lets a provider sign with the client's secret, and
    then the secret is something that forges logins;
  - `iss` the provider's issuer, exactly;
  - this client among its `aud`; its `azp` this client if it has one,
    and it must have one if there are other audiences;
  - not ended (`exp`), and saying when it was made (`iat`);
  - its `nonce` the login's;
  - naming someone: a `sub` always, and where people are named by
    address, an `email` with `email_verified` true.  An address is
    kept in lower case, and is one a header can carry (printable
    ASCII, 127 at most), as a `sub` is.
- **The provider's keys** are fetched, by the front, from the `keys`
  url, when an ID token names a key not known here: at most once for a
  login (a token whose key the provider's set, just fetched, has not,
  is refused), and what was fetched is believed for an hour, so a key
  the provider withdraws is taken for no longer.  A token that names
  no key is verified by the set's one key for signatures, if it has
  one and no more.
- **The session is made here** (`npro_login::Minter`): a token of the
  lws auth server's shape (`iss`, `pur: "sso"`, `sub`, `iat`, `exp`,
  `grants`), signed by HS256 with a secret this process makes when it
  starts, and verified by the same guard, with the same secret, held
  to an `iss` that is this login's own (`npro:<name>`).  Nothing the
  provider sent is planted in the browser.  What it grants is the
  policy's: `users`, by name, and `everyone`.

### The policy

```json
"login": { "type": "login", "provider": "openid",
           "issuer": "https://accounts.google.com",
           "authorize": "https://accounts.google.com/o/oauth2/v2/auth",
           "token": "https://oauth2.googleapis.com/token",
           "keys": "https://www.googleapis.com/oauth2/v3/certs",
           "auth-issuer": "https://accounts.google.com",
           "client-id": "….apps.googleusercontent.com",
           "client-secret": "/etc/npro/google.secret",
           "redirect": "https://npro.rs/oauth/callback",
           "ca": "/etc/ssl/certs/ca-bundle.crt",
           "names": "email", "session": 28800,
           "users": { "andy@warmcat.com": { "*": 2 } },
           "everyone": {} }
```

Those urls are Google's, as its discovery document had them on
2026-11-30, which also says it takes `client_secret_basic`, S256, signs
by RS256, and sends `iss` back with a code (so `auth-issuer` can be
held to).  npro-cli/README.md says what each member is.  The lws auth
server's login also takes `authorize` and `token` whole in place of
`auth`, and `scope` and `client-secret`, since none of the four is a
provider's alone.

### Not done

1. **No browser has gone round it, and Google has not been asked.**
   It needs a client registered with Google (an id, a secret, and the
   redirect uri of a host npro serves), which is Andy's to make.
   Google's own keys, as published, are read and found by `kid` in a
   test; its tokens have not been seen.
2. **The discovery document is not fetched**: the three urls are
   written in the policy.  Fetching it means a navigation with no
   session waiting on a request out before it can be sent anywhere,
   and trusting the urls it gives.
3. **No renewal without a navigation**, as with the lws auth server:
   a page open past its session finds its script's requests and its ws
   refused until it is loaded again.  Here the session's life is the
   policy's (`session`), so it can be made a working day; oauth's
   refresh grant (Google's `access_type=offline`) is not used.
4. **Logout ends the session here only**: the provider's own goes on,
   and Login after Logout is answered at once.  OpenID's RP-initiated
   logout (`end_session_endpoint`) is not used; Google has none.
5. **What is granted is in the session**: taking a grant away, or a
   user out, takes effect when their session ends, or at a restart
   where the secret is made at start.
6. A client that says who it is in the form (`client_secret_post`), or
   by a signed assertion, is not offered: Basic is the one every
   server must take.
7. Names are an exact match: no rule by domain (Google's `hd`), group
   or role.

## Tests

- **A provider's login**, as the lws auth server's is tested: with no
  library, a scope, Basic and an answer's ID token; over a backend
  (the suite's `openid` part), the flow with its nonce, ID tokens
  signed by RS256 and ES256 as Google writes them, each thing one is
  held to refused as what it is, and a session made here taken by the
  guard that has its secret and by no other; over real sockets
  (`npro-cli/tests/flow.rs`), a provider the test plays on tls: a
  login whose key is fetched, one by a key then known, one after the
  provider changed its key, and what is not its word answered 502;
  the policy; and the fuzz target reading an ID token's claims.
- **The guard**, with no library, by `NoCrypto`, for everything short
  of the signature: cookies, claims, limits, what is refused and as
  what.  Its fuzz target: a cookie header and a request, the verdict
  never passing without a verified token.
- **Over a backend**, a suite in `npro-test` as JOSE's is: tokens
  signed as the auth server signs them, and tokens the C auth server
  did sign, kept as fixtures with how they were made.
- **The flow**, in memory: a scripted auth server answering
  `/api/token`, and every refusal of the callback (no state, one
  that took too long, a wrong `iss`, another browser's cookie, a token
  that does not verify).
- **Against the lws auth server**, at auth.warmcat.com, reached on
  the LAN (Andy, 2026-11-28): it publishes its key (EC, P-256) at
  `/api/.well-known/jwks.json`.  *Run through by hand (2026-11-28)*,
  an `npro serve` on a loopback port with that key in a file, the
  system's ca bundle, and a guard on a grant the test identity holds:
  - a navigation with no session: `302` to its `/api/authorize`;
  - authorize, with a session there: `302` to the redirect uri with
    `code`, `state` and `iss=https://auth.warmcat.com`, so
    `auth-issuer` is that, and holding to it passes;
  - the callback: npro's token request over tls is answered, the
    token (`{"alg":"ES256"}`, `iss` `warmcat.com`, one hour) verifies
    by the published key with `issuer` held to, and the session is
    planted with `Max-Age=3600`;
  - the guarded page with that session: `200`; a route wanting more
    grant than it has: `403`; the token with its signature damaged:
    `401`;
  - the same callback again: `403`, the auth server refusing the
    spent code, which is what the sealed cookie leaves to it.

  The client was one the auth server already has, another site's
  (its redirect uri names that site), and the callback's query was
  carried to npro by hand in place of the browser following it: every
  message of the flow is the real one, but no browser has yet gone
  round it.  That wants a row in `oauth_clients` for a host npro
  serves, which is Andy's to give.  Seen on the way: asked to
  authorize for a `service_name` the session has no grant of, the
  auth server sends the browser to its login page, and nothing comes
  back to the relying party.

## In stages

1. `npro-login`: the guard with the key from a file, its headers, the
   refusal; the route guard in the policy and the front, ws upgrades
   included; tests, fuzz target, the suite's part.  *The crate is
   built (2026-11-28)*: `Guard::check` gives a `Verdict`, `Pass` with
   `Who` and the onward headers or `Refuse`, with its tests, the
   `login` fuzz target, and `npro_test::login`, which a backend's
   tests run (aws-lc's do).  *And the route guard (2026-11-28)*:
   `Route::guard` and `Ss::upgrade` in npro-ss, `Asked::with_header`
   in npro-proxy, and in npro-cli the `login` service, `guards`, and
   the front asking before any service is, with `tests/login.rs`
   over real sockets.  Stage 1 is done: a route is guarded by a
   session a browser got elsewhere; nothing here yet sends one to log
   in.
2. The flow: the redirect to authorize, `/oauth/callback`, the token
   request over a client stream.  *The crate's
   part is built (2026-11-28)*: `npro_login::flow`, sans-IO, with
   `begin` (the redirect and the cookie), `Callback` and `finish`
   (the token request's form, and where to go back to) and
   `access_token` (the answer read); its tests with no library, the
   suite's "the flow" over a backend, and the `login` fuzz target
   reading answers and callbacks too.  *And the front carries it
   (2026-11-28)*: a navigation with no session answered 302 to the
   auth server; `Service::Login`, the callback's route; the token
   request over a client stream on tls, the browser's request waiting
   on it; `Guard::plant`, the session's cookie only once the token
   verifies; `npro-cli/tests/flow.rs`, against an auth server the
   test plays over tls.  The key stays a file ("Decided").
3. What a page asks: the status, the script and stylesheet, logout.
   *Built (2026-11-28)*: `npro_login::page` and `Guard::who`, with
   their tests, the suite's "a page's status", and the `login` fuzz
   target reading what a request asks; and in npro-cli the front
   answering the five names on any guarded route, in
   `tests/flow.rs` over real sockets.  The script has been run in no
   browser yet: there is no JavaScript engine where this was built.
4. Revocation ("Open").
5. Against auth.warmcat.com, and then npro.rs' own routes.  *The
   flow has been run against it (2026-11-28)*, as "Tests" says, the
   callback carried by hand; a browser round it, and npro.rs' routes,
   wait on its own client there.

6. Someone else's provider.  *Built (2026-11-30)*, as "Someone else's
   provider" says, in the crate, the suite, the fuzz target and
   npro-cli; a browser round it, and Google itself, wait on a client
   registered there.

## Asked of C

For the lws auth server, found on the way; none stops stages 1 to 3.

1. **The refresh grant**: `grant_type=refresh_token` at `/api/token`,
   rotating the token, for renewal without a navigation.
2. **Logout begun by a relying party**: a way for one to end the auth
   server's session that is not a cross-site GET (its own GET refuses
   those by `Sec-Fetch-Site`, and its POST wants its own csrf).
3. `username` and service names go into the token's JSON unescaped.
4. The `iss` claim is the bare domain while the callback's `iss` is
   `https://<Host>`: one issuer has two names.

## Decided

- 2026-11-28: not a port of `lws-login`: a cleaner implementation
  aligned with the oauth flow, which lws is brought to later.  The
  constraint is the lws auth server, fixed first where it must be.
- 2026-11-28: the interceptor's shape is kept: the route is guarded,
  the guard acts on the route's own urls, and what is served knows
  nothing of oauth; a page's status display is the guard's too.
- 2026-11-28: the onward headers stay `x-lws-login-*`.
- 2026-11-28: one service.
- 2026-11-28: logout is a POST, protected against other sites.
- 2026-11-28: tested against auth.warmcat.com, on the LAN.
- 2026-11-28: the key is pinned, a file, and not fetched from the
  auth server's JWKS, for now (Andy).  Pinned, a guard trusts the one
  key it was given, as npro.rs' `lws-login` does; fetched, it would
  trust whatever the auth server's tls endpoint serves, by every CA
  in `ca`.  Fetching would also want a verifier that owns its key, a
  guard whose keys can change, and an answer for a guard with no key
  yet.

## Proposed

For a provider, made while building it (2026-11-30) and **not yet
settled with Andy**: each is how it is built now, and can be changed.

1. **The session is made here, and nothing of the provider's is the
   browser's.**  The other way is to plant the ID token as the cookie
   and verify it on every request: then the guard needs the provider's
   changing keys on every request, the session is an hour because
   Google's token is, and there is nowhere for grants.
2. **Grants are the policy's**, by name, baked into the session.
   Looking them up on every request instead would make taking one
   away immediate, at the cost of a guard that reads the policy's
   table where it now reads only the token.
3. **The provider's keys are fetched**, which "Decided" has not for
   the lws auth server.  A provider's keys cannot be pinned: it
   changes them.  The trust is then in its tls endpoint, by the CAs
   in `ca`, which is what OpenID Connect itself rests on.  The lws
   auth server's key stays pinned.
4. **The secret sessions are signed with is made at start**, unless
   `key` gives one: a restart ends every session, and a navigation
   gets another without the user seeing it while the provider's own
   session lasts.
5. **The urls are written, not discovered** ("Not done", 2).
6. **An ID token signed by HMAC is refused.**
7. **A name is `sub` unless the policy says `email`**, and an address
   only if verified.

## Open

1. **Revocation.**  With the key alone, a user revoked at the auth
   server stays in until the token ends, a day at its default.  C
   closes that with the *auth feed*, a ws link the auth server pushes
   its users' epochs and grants down, of its own design.  Whether
   npro.rs' `lws-login` uses it now, and whether npro takes it as it
   is or something of oauth's (short tokens with the refresh grant, or
   RFC 7662 introspection), is not settled.
2. **A token's lifetime** is the auth server's; with reauthorization
   by navigation only, a page open past it finds its script's
   requests refused until it is loaded again.
