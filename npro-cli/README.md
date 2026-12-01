# npro, the utility

`npro` is one program, server and client: the server for npro.rs, and
the thing a test runs against.  Its package is `npro-cli`, since
`npro` is the library's name on crates.io.  What it does is said by a
policy (docs/ss-policy.md), never by options mirroring the policy's
keys.

So far it serves, and has the JOSE tools ("Keys, signatures and
encryption", at the end).

```text
npro serve [--policy FILE] [-p FRAGMENT]...
npro jwk -t RSA|OCT|EC|OKP [-b BITS] [--curve NAME] [--kid ID]
         [--use sig|enc] [--alg ALG] [--key-ops OPS] [--public FILE]
npro jws -k KEY [-s ALG] [-f]
npro jwe -k KEY [-e "ALG ENC"] [-f]
npro --help | --version
```

`--version` says npro's version and the git commit it was built from,
`npro 0.0.2 (3410e924ac)`, with `-dirty` after the commit if the tree
had changes not committed; the version alone where the build could not
ask git (build.rs).

`serve` serves everything the policy says until it is killed.  The
policy is read in layers, each over the last:

1. what is built in:
   `{"npro": {"slots": 64, "workers": 2, "tasks": 0, "task-queue": 0, "log": "warn"}}`;
2. `/etc/npro/defaults.json`, if there;
3. `~/.config/npro/defaults.json`, if there;
4. `--policy FILE`, or `/etc/npro/policy.json` if none is named (which
   may be absent; a file named must be there);
5. each `-p FRAGMENT`, in order: a JSON object, or `key.path=value`
   with the value JSON if it reads as JSON (`npro.slots=8`,
   `listeners.www.bind="[::]:8080"`) and a string otherwise.

A higher layer's member replaces a lower's, except an object, whose
members are merged one by one.  Within one layer a member named twice
is refused, as npro-json refuses it.  Nothing is accepted and ignored:
a member nothing is declared for fails the load, naming its path, as
does a wrong type, a missing requirement, or a name that refers to
nothing (`vhosts.x.routes[1].to: no "login"; there is www, git`).

Once its listeners are bound the process drops every capability it
has, so it is started with `CAP_NET_BIND_SERVICE` alone (docs/ss-design.md,
"Privileges").

## The policy, as this version reads it

The first form (docs/ss-policy.md's layers, parameters and the
authority come after; nothing here stops them):

```json
{
  "listeners": {
    "https": { "bind": "[::]:443",
               "tls": { "cert": "/path/fullchain.pem", "key": "/path/key.pem" },
               "h2": "on",
               "vhosts": ["example.com"] },
    "http":  { "bind": "[::]:80", "vhosts": ["example.com-http"] }
  },
  "vhosts": {
    "example.com": {
      "headers": { "strict-transport-security": "max-age=15768000" },
      "not-found": "/404.html",
      "access-log": "/var/log/npro/example.com.log",
      "routes": [
        { "path": "/",     "to": "www" },
        { "path": "/git",  "to": "git", "headers": { "x-git": "1" } },
        { "path": "/chat", "to": "www", "exact": true,
          "ws": { "protocols": ["chat"], "default": "chat", "binary": false, "deflate": true } },
        { "path": "/count", "to": "count", "exact": true,
          "ws": { "protocols": ["count"], "default": "count" } },
        { "path": "/admin", "to": "git", "guard": "admins" }
      ]
    },
    "example.com-http": { "routes": [ { "path": "/", "to": "to-https" } ] }
  },
  "services": {
    "www":      { "type": "files", "root": "/var/www/example.com",
                  "default": "index.html",
                  "cache": { "max-age": 172800, "revalidate": false, "public": false },
                  "mimes": { ".tar.gz": "application/x-gtar" } },
    "git":      { "type": "proxy", "address": "unix:/var/run/gitohashi", "path": "/git" },
    "repo":     { "type": "cgi", "exec": "/usr/libexec/git-core/git-http-backend",
                  "env": { "GIT_PROJECT_ROOT": "/srv/git", "GIT_HTTP_EXPORT_ALL": "" },
                  "dir": "/tmp", "timeout": 30 },
    "to-https": { "type": "redirect", "to": "https://example.com", "append-path": true },
    "count":    { "type": "counter", "period": 1000 },
    "login":    { "type": "login", "key": "/etc/npro/auth.pub.jwk",
                  "cookie": "auth_session", "issuer": "example.com", "leeway": 5,
                  "auth": "https://auth.example.com", "client-id": "example",
                  "redirect": "https://example.com/oauth/callback",
                  "ca": "/etc/ssl/certs/ca-bundle.crt" }
  },
  "guards": {
    "admins":   { "by": "login", "service": "git", "min-grant": 2, "anonymous": false }
  },
  "npro": { "slots": 64, "workers": 2, "tasks": 16, "task-queue": 0, "log": "warn" },
  "cert-dist": {
    "server": "wss://distribution.example.com",
    "ca": "/etc/npro/dist-server-ca.pem",
    "pki": "/var/npro/pki",
    "certs": { "example.com": { "cert": "/etc/npro/example.com-client.pem",
                                "key": "/etc/npro/example.com-client.key" } }
  }
}
```

- **listeners**: each binds where `bind` says (`[::]:443`,
  `127.0.0.1:8080`, `unix:/run/npro/www.sock`), with tls if `tls`
  names a certificate chain and key (PEM, looked at again every 10s and
  reloaded when they change), and serves the named `vhosts`, at least
  one: a request goes to the one its `Host` names, or the first.  `h2`
  says whether its connections may be h2: `"on"` takes it when the peer
  asks, by ALPN on a tls listener and by the h2c upgrade on a plain one
  (`curl --http2`); `"prior-knowledge"` speaks it from the first byte on
  a plain listener (`curl --http2-prior-knowledge`); `"off"`, the
  default, is h1 alone.  Each stream of an h2 connection is a stream of
  its own, served as an h1 request is, and takes a slot while it lives.
- **vhosts**: each has `routes`, C's mounts, the longest `path` that
  leads the request's winning (`exact` for one that must match whole),
  each sent `to` a service by name, with its own `headers` and, if `ws`
  is given, ws taken on it with those `protocols`, and, if `guard`
  names one of the `guards`, asked of it first; `headers` on every
  response; `not-found`, a document a request nothing serves is
  redirected to (C's `error-document-404`); and `access-log`, a file
  a line is appended to for each request, in C's (Apache's) form, as
  its transaction ends: the peer's address (`-` on a unix domain
  socket), the time in UTC, the request line, the status, the bytes
  the answer took, the referrer and the user agent.  The file is
  opened before the listeners are bound, made if it is not there.
  A request upgraded to ws is not yet logged.
- **services**, by name, each of a `type` built into this program:
  - `files`: the directory `root` served, `default` (`index.html`) for
    a directory, `cache` as C's `cache-*` (`no-cache`, or `max-age`
    with `revalidate` and `public`; nothing for `no-store`), and
    `mimes`, the mount's own types by suffix before the built-in table;
  - `proxy`: requests passed to the origin at `address` (`unix:/path`
    or a host and port) under its `path`, with `host` the `Host` sent
    when the request had none;
  - `redirect`: 301 to `to`, the rest of the request's path and its
    query appended if `append-path`;
  - `cgi`: each request answered by a process running `exec` (C's
    `cgi://` origin), given the request as its environment (RFC 3875's
    variables as lwsws sets them, `PATH_INFO` the path after the
    route's) and the script's own `env` (C's `cgi-env`), run in `dir`
    (`/tmp` if none, C's `cgi-chdir`), its stdin the request's body,
    its stdout the answer: `Status`, `Location` (a 302), the headers,
    then the payload, close-delimited when the script gives no length.
    It may take `timeout` seconds (C's `cgi-timeout`; 30 if not given or 0)
    to begin its answer, counted again from the end of the request's
    body, while which the body's own timeout stands in.  Its stderr is this process' stderr.  Each read
    of its output occupies a worker thread while it waits, so `workers`
    should allow for the scripts expected at once.
  - `counter`: for a route that takes ws, the example of a task, a
    thread that lives with a stream (docs/tasks.md, C's
    `minimal-ws-server-threadpool`): each stream is sent a count, a
    text message every `period` milliseconds (1000 if not given), and
    sets the period itself by sending the milliseconds in decimal; 0
    counts as fast as the peer reads.  Anything else it sends closes
    it, 1008.  Each stream occupies one of `npro.tasks` threads for as
    long as it lives; one there is no thread for is closed, 1013.  A
    request on its route that does not ask for ws is answered 426.
    `src/counter.rs` is what to read before writing a service with a
    task of its own.
  - `login`: what the `guards` are `by`.  It knows a session of the lws auth server's when it sees one: the
    JWT in the cookie `cookie` (`auth_session` if not given), verified
    by the JWK in the file `key`, which is the auth server's public key
    (`npro jwk --public` writes one) or a secret shared with it, read
    once at start; a private key is refused.  `issuer`, if given, is
    what a session's `iss` must be; `leeway` is the seconds of clock
    difference allowed (0).

    With `auth`, the lws auth server's url (`https://host[:port][/path]`,
    under which are its `/api/authorize` and `/api/token`), a browser
    navigating to a guarded route with no session is sent there to log
    in: oauth2's authorization code flow with PKCE.  `client-id` is
    this site's id there, and `redirect` the redirect uri registered
    for it, byte for byte, which must be a route here that goes `to`
    this service (`{ "path": "/oauth/callback", "to": "login" }`),
    with no guard of its own, which is refused when the policy is
    loaded: the auth server sends the browser back to it with a
    code, npro asks the auth server for the session's token, over tls
    verified by the CA file `ca` (PEM; a private CA's, or the system's
    bundle), and only a token that verifies as a session by `key` is
    planted as the cookie, for this host, or for `domain` and every
    host under it if given.  The browser is then sent on to where it
    was going.  `auth-issuer`, if given, is what the auth server must
    say it is when it sends a login back (`iss`, RFC 9207).  What is
    not a navigation (a script's request, a POST, a ws upgrade) is
    not sent anywhere: 401, as with no `auth`.  A login come back that
    was not begun here by that browser in the last 300 s is 400; one
    the auth server refused, 403; a token request that fails or is
    answered with no session, 502.  What a login begun must remember
    is kept by the browser, sealed, in `__Host-auth_oauth_state`,
    under a key made at start: a restart ends the logins under way,
    which begin again.  The cookies are `Secure`: the site is to be
    served over tls.  docs/login.md is the design, and says what is
    still to come (revocation).

    The lws auth server's two endpoints may be given whole in place of
    `auth`, as `authorize` and `token`, for one that is not where C has
    it.  `scope` is what a login asks leave for (RFC 6749 3.3), and
    `client-secret` the file a client's secret is in, if it has one:
    the token request then says who asks, by HTTP Basic (RFC 6749
    2.3.1).  The lws auth server needs neither.

    With `"provider": "openid"` the auth server is someone else's, an
    OpenID Connect provider that knows who logs in and nothing of this
    site: Google's, a Keycloak.

    ```json
    "login": { "type": "login", "provider": "openid",
               "issuer": "https://accounts.google.com",
               "authorize": "https://accounts.google.com/o/oauth2/v2/auth",
               "token": "https://oauth2.googleapis.com/token",
               "keys": "https://www.googleapis.com/oauth2/v3/certs",
               "auth-issuer": "https://accounts.google.com",
               "client-id": "….apps.googleusercontent.com",
               "client-secret": "/etc/npro/google.secret",
               "redirect": "https://example.com/oauth/callback",
               "ca": "/etc/ssl/certs/ca-bundle.crt",
               "names": "email", "session": 28800,
               "users": { "andy@example.com": { "*": 2 },
                          "bob@example.com": { "git": 1 } },
               "everyone": {} }
    ```

    `issuer` is what its ID tokens' `iss` must be, exactly; `authorize`,
    `token` and `keys` are the three urls its discovery document
    (`<issuer>/.well-known/openid-configuration`) gives as
    `authorization_endpoint`, `token_endpoint` and `jwks_uri`, which
    npro does not fetch: they are written here.  `client-id`,
    `client-secret`, `redirect`, `auth-issuer`, `ca` and `domain` are
    as above.  `scope` is `openid`, or `openid email` where people are
    named by their address, if not given; one given must have `openid`
    in it.

    What comes back from the provider is its *ID token*, saying who
    logged in.  It is held to OpenID Connect Core 3.1.3.7: signed by
    the key of the provider's that it names, by an algorithm that has a
    public key (never by a secret); its `iss` the `issuer`, this client
    its `aud` and its `azp`; not ended; and of this login, by the
    `nonce` the login was begun with.  The provider's keys are fetched
    from `keys` when a token names one not known, at most once for a
    login, and are kept for an hour.  `leeway` is the seconds an ID
    token is taken past its end.

    The session is then made here, since the provider knows nothing of
    what this site grants: a token of the lws auth server's shape, in
    the cookie `cookie` (`npro_session` if not given), signed with a
    secret made at start, so a restart ends every session, and a
    navigation gets one again.  `key`, if given, is a file with that
    secret instead (a JWK, `kty` `oct`, of 32 bytes or more), for
    processes that share one.  It lasts `session` seconds, or as long
    as the ID token did if not given.  `names` says which claim names
    someone: `sub`, the provider's own name for them, often only a
    number; or `email`, in lower case, taken only if the provider says
    it has verified it (`email_verified`).  `users` is what each so
    named is granted, a level by each service's name (`*` is every
    service) as the `guards` ask; `everyone` is what anyone else the
    provider vouches for is granted, and with none of either they are
    logged in and granted nothing, 403 where a grant is asked.  What is
    granted is in the session: taking it away takes effect when the
    session ends.  What is behind a guard, and a page's status, see no
    difference.

    A login whose answer has no ID token that is the provider's word,
    or whose keys cannot be had, is 502, and why is said to the log, at
    `warn`.
- **guards**: by name, what a route's `guard` asks before the route's
  service sees a request, C's `interceptor-path`: `by` a login;
  `service`, the name the auth server grants by; `min-grant`, the
  least level granted for it that passes (1 if not given; a grant for
  `*` stands in where the service has none); `anonymous`, whether a
  request with no session, or too little granted, is served anyway,
  as what it is.  A request with no session is answered 401, or, if
  it is a browser navigating and the login has an `auth` server, sent
  there to log in; one with too little granted 403; and neither
  reaches the service.  One that
  passes to a `proxy` service goes onward with who is asking in C's
  headers, `x-lws-login-state` (0 anonymous, 1 no grant, 2 user, 3 the
  service's admin, 4 admin of everything), `-admin`, `-grant-level`,
  `-sub` and `-service`; nothing a client sends under those names
  reaches an origin, guarded or not.  A ws upgrade on a guarded route
  is taken only once the guard has passed it.

  A page on a guarded route shows who is logged in by loading
  `lws-login.js` beside itself and calling
  `renderLwsLoginStatus('the-id-of-a-div')`, as a page behind C's
  `lws-login` does.  The guard answers five names itself, each as the
  last segment of any url on its route, to anyone, and what the route
  serves never sees them:

  | | |
  |---|---|
  | `GET lws-login.js`, `lws-login.css` | npro's script and its stylesheet.  The script makes no markup of text and runs none: a `content-security-policy` of `script-src 'self'; style-src 'self'; connect-src 'self'` is enough for it |
  | `GET .lws-login-status` | who is there, as JSON: `logged_in`, `login_state` (as `x-lws-login-state`), `server_now`, `unauth_allow` (the guard's `anonymous`), `login_url` (`.lws-login-start`, or empty if the login has no `auth`), and of someone logged in `exp`, `identity`, `grant_level` (-1 for none), `has_grant` (it is `min-grant` or more) and `is_admin` (of everything) |
  | `GET .lws-login-start[?back=/path]` | begins a login, as navigating to the route with no session does, and comes back to `back`, a path on this site (400 if it is not), or with none to where it was asked from; 404 if the login has no `auth` |
  | `POST .lws-login-logout` | ends the session here: 204, with the cookie cleared.  Only from the site's own pages: the request's `Sec-Fetch-Site` must be `same-origin`, or, from a browser that sends none, its `Origin` must be the `Host` asked; 403 otherwise.  C's is a GET, which any site's page can cause |

  Any other method on one of them is 405.  Logging out here does not
  end the session at the auth server, which has no way yet for a site
  to ask that: until it has, someone logged out who logs in again is
  let straight back while that session lasts.
- **npro**: `slots`, how many streams at once; `workers`, how many
  threads for what is done off the loop (file reads); `tasks`, how many
  threads for tasks, each a stream's own for as long as the stream
  lives, and `task-queue`, how many more tasks may wait for one (0:
  none wait, which suits tasks that live as long as their streams).
  Both are 0 unless given, and a policy with a `counter` and no `tasks`
  is refused.  `log` is how much of what npro has to say goes to
  stderr (docs/logging.md): `off`, `error`, `warn`, `info`, `debug` or
  `trace`, each with those before it.  `warn`, the default, is silent
  while nothing is wrong: it says a connection refused for want of a
  slot, tls that failed and what was wrong with it, a connect that
  failed and why, a certificate that could not be installed.  `info`
  adds what happens once (each listener, a certificate installed);
  `debug` each connection as it comes and goes.  `-p npro.log=debug`
  turns it up for one run.  Each line has its time (UTC), its level's
  letter, and who it is about:
  `[2026/11/27 14:03:01:1234] W: [conn 3.1] closed: tls failed: ...`.
  The access log is separate, per vhost, as above.
- **cert-dist**: the certificate distribution client, lws'
  `lws-cert-dist-client` as `npro serve` runs it in its own process:
  for each of `certs`, by name, a ws link kept open to `server`
  (`wss://host[:port]`) under mTLS with that entry's client `cert` and
  `key`, the server's own certificate verified by `ca`; the chain and
  key the server sends are installed under `<pki>/<name>/` as
  `fullchain.pem` and `privkey.pem` (symlinks moved atomically onto
  timestamped files, the key readable by this user alone), and
  renewals come down the same link.  A listener whose `tls` names
  those paths may be bound before they are there: it refuses
  connections until the client has installed them, and serves each
  renewal as it comes.  The pki directory must be this process'
  own; `/var/npro/pki` if `pki` is not given.  Each `<pki>/<name>/` is
  made private (0700) if it is not there, and an install into one
  that is not a directory owned by this process' uid, or that its
  group or others may write to, is refused, as C refuses it.  A dropped link is made
  again after 1 to 5 seconds; a certificate that could not be
  installed is fetched again after 10 seconds, growing to hourly.

`policies/npro.rs.json` is npro.rs' policy in this form, from its lwsws
configuration: its certificate fetched by the distribution client into
`/var/npro/pki/npro.rs/` and served from there (the server's address,
CA and the client certificate's paths are placeholders), files, git and
sai proxied over their unix domain sockets, `/repo` served by
`git-http-backend` as a cgi (its `GIT_PROJECT_ROOT` is a guess until
the box's is known), the port-80 redirect, and the mounts not yet
ported proxied
to an lwsws kept listening on a unix domain socket of its own (the
path there is a placeholder until that lwsws is set up).  A test keeps
it loading.

Not in this form yet: the h1 limits and timeouts per listener (the
defaults are C's), client streamtypes, the deployment and front layers
with their instances, the login guard, and `cgi-chroot`.

## Keys, signatures and encryption

`npro jwk`, `npro jws` and `npro jwe` are C's `lws-crypto-jwk`,
`lws-crypto-jws` and `lws-crypto-jwe`, with their options, over
npro-jose and aws-lc (docs/crypto.md).  They are subcommands, not
programs of their own, and `src/jose.rs` is the worked example of
npro-jose: a key made ready once, a token taken apart, its header
read, and only then anything verified or decrypted.

```text
$ npro jwk -t EC --kid site-1 --use sig --public site.pub.json > site.key.json
$ printf '{"iss":"me","exp":4102444800}' | npro jws -s ES256 -k site.key.json > token
$ npro jws -k site.pub.json < token
{"iss":"me","exp":4102444800}

$ npro jwk -t RSA -b 2048 --public box.pub.json > box.key.json
$ echo secret | npro jwe -e "RSA-OAEP A256GCM" -k box.pub.json | npro jwe -k box.key.json
secret
```

### `npro jwk`: a key made

The key is written to stdout as a JWK, private part and all, so stdout
is to go somewhere only its owner reads.

| | |
|---|---|
| `-t TYPE` | `RSA`, `OCT` (symmetric), `EC` or `OKP`; needed |
| `-b BITS` | of an RSA key, 2048 to 4096, 4096 if not given; of an OCT one, in whole bytes, 256 if not given |
| `--curve NAME` | of an EC key, `P-256` (if not given), `P-384` or `P-521`; of an OKP one, `Ed25519` (if not given) or `X25519`.  C's tool has it as `-v`, which is taken too |
| `--kid ID` | the key's `kid` |
| `--use USE` | its `use`: `sig` or `enc` |
| `--alg ALG` | its `alg`: the one algorithm it is for |
| `--key-ops OPS` | its `key_ops`, with commas or spaces between: `sign`, `verify`, `encrypt`, `decrypt`, `wrapKey`, `unwrapKey`, `deriveKey`, `deriveBits` |
| `--public FILE` | also writes the public key alone to FILE, with `use` and `alg` as they are and of `key_ops` what a public key does |

`Ed448` and `X448` are names npro-jose has and aws-lc has not the
curves for: asked for, they fail saying so.  C's `-c`, a key as a C
string, is not here.

What a key says of itself it is held to, by these tools and by
anything else over npro-jose: a key with `--use sig` does not decrypt,
one with `--alg ES256` does not sign as ES384.  C's tools hold a key
to none of it.

### `npro jws`: signed, and verified

With `-s ALG` stdin is the payload and stdout the JWS; without, stdin
is a JWS and stdout its payload, exactly, if the signature is the
key's.

| | |
|---|---|
| `-k KEY` | the key's file, a JWK: the private key to sign, either to verify; needed |
| `-s ALG` | signs: `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512` or `EdDSA` |
| `-f` | the JWS is flattened JSON, written or read; the compact form if not given |

A verification takes whichever algorithm the token names of those the
key's own type does, and no other: an RSA public key verifies RS256
and PS256, never HS256.  The header of what is signed is its `alg`,
and the key's `kid` if it has one.

### `npro jwe`: encrypted, and decrypted

With `-e "ALG ENC"` stdin is the plaintext and stdout the JWE;
without, stdin is a JWE and stdout its plaintext.

| | |
|---|---|
| `-k KEY` | the key's file, a JWK: either to encrypt, the private key to decrypt; needed |
| `-e "ALG ENC"` | encrypts.  ALG: `RSA-OAEP`, `RSA-OAEP-256`, `A128KW`, `A192KW`, `A256KW`, `dir`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW`.  ENC: `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`, `A128GCM`, `A192GCM`, `A256GCM` |
| `-f` | the JWE is flattened JSON, written or read |

Every ALG goes with every ENC.  A key wrap's key is its own length
(`A128KW`, 128 bits), and `dir`'s is the content encryption's: 128,
192 or 256 bits for the GCMs, 256, 384 and 512 for the CBC-HMACs.

### What they share

- Exit 0 when done; 1, with why on stderr and nothing on stdout, when
  not: a key that is not one or is for something else, a signature
  that is not the key's, a JWE that does not decrypt (of which no more
  is said than that).  2 for a command line not understood, with the
  help.  C's `lws-crypto-jwe` exits 0 either way.
- A key and flattened JSON are written with a new line after them; a
  compact token with nothing after it, as C's tools write one; a
  payload or a plaintext as the bytes it is.  White space after a
  compact token is passed over when it is read.
- At most 1 MiB is read from stdin, and 64 KiB of a key file.
- What they make C's tools read, and what C's make they read, but for
  what docs/crypto.md lists as differences: "Against C" there has what
  was tried, each way.
