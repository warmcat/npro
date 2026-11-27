# npro, the utility

`npro` is one program, server and client: the server for npro.rs, and
the thing a test runs against.  Its package is `npro-cli`, since
`npro` is the library's name on crates.io.  What it does is said by a
policy (docs/ss-policy.md), never by options mirroring the policy's
keys.

So far it serves.

```text
npro serve [--policy FILE] [-p FRAGMENT]...
npro --help | --version
```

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
          "ws": { "protocols": ["count"], "default": "count" } }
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
    "count":    { "type": "counter", "period": 1000 }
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
  is given, ws taken on it with those `protocols`; `headers` on every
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
