//! `npro`: npro's utility.  So far, the server, and the JOSE tools:
//! `npro serve` serves everything its policy says (docs/ss-design.md,
//! "Where the utility lives"), and `npro jwk`, `jws` and `jwe` make
//! keys, sign and verify, and encrypt and decrypt, as C's
//! `lws-crypto-jwk`, `-jws` and `-jwe` (`npro_cli::jose`).
//!
//! ```text
//! npro serve [--policy FILE] [-p FRAGMENT]...
//! npro jwk -t RSA|OCT|EC|OKP [-b BITS] [--curve NAME] [--kid ID]
//!          [--use sig|enc] [--alg ALG] [--key-ops OPS] [--public FILE]
//! npro jws -k KEY [-s ALG] [-f]
//! npro jwe -k KEY [-e "ALG ENC"] [-f]
//! npro --help | --version
//! ```
//!
//! The policy is read in layers (`npro_cli::policy`): what is built in,
//! `/etc/npro/defaults.json`, `~/.config/npro/defaults.json`, the
//! `--policy` file (`/etc/npro/policy.json` when none is named), and
//! each `-p` fragment, a JSON object or `key.path=value`, each layer
//! over the last.  Once its listeners are bound the process drops every
//! capability it has, and serves until it is killed.

#![forbid(unsafe_code)]
#![expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "the command line's own: what it says to its user"
)]
#![expect(
    unused_crate_dependencies,
    reason = "the binary goes through the library crate alone; the dependencies are the library's, which the binary sees too"
)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use npro_cli::certdist::Dist;
use npro_cli::front::{App, Front, Logs, act, check, check_guards, check_logins};
use npro_cli::jose::{self, Tool};
use npro_cli::policy::{self, Policy};
use npro_cli::random::ProviderRandom;
use npro_cli::runner::{Identities, Streams, bind_awaiting};
use npro_cli::tls;
use npro_core::log::Log;
use npro_io::log::Stderr;
use npro_io::threads::{Stop, Workers};
use npro_ss::id::ListenerId;

const HELP: &str = r#"npro: npro's utility

usage:
  npro serve [--policy FILE] [-p FRAGMENT]...
  npro jwk -t RSA|OCT|EC|OKP [-b BITS] [--curve NAME] [--kid ID]
           [--use sig|enc] [--alg ALG] [--key-ops OPS] [--public FILE]
  npro jws -k KEY [-s ALG] [-f]
  npro jwe -k KEY [-e "ALG ENC"] [-f]
  npro --help
  npro --version

serve        serves everything the policy says, until killed
--policy     the policy file; /etc/npro/policy.json if not given
-p FRAGMENT  one more layer over the policy: a JSON object, or
             key.path=value, as many times as wanted

What npro has to say of what it is doing goes to stderr: only what
went wrong, unless the policy's npro.log says more (error, warn,
info, debug, trace) or nothing (off).  -p npro.log=debug shows each
connection come and go, and why.

The policy is read in layers, each over the last: what is built in,
/etc/npro/defaults.json, ~/.config/npro/defaults.json, the policy
file, then the fragments.  docs/ss-policy.md says what goes in it;
npro-cli/README.md, the shape this version reads.

jwk          makes a key, and writes it, private part and all, to
             stdout as a JWK
-t TYPE      RSA, OCT (symmetric), EC or OKP
-b BITS      of an RSA key, 2048 to 4096 (4096 if not given), or of
             an OCT one (256)
--curve NAME of an EC key, P-256 (if not given), P-384 or P-521; of
             an OKP one, Ed25519 (if not given) or X25519.  Also -v
--kid ID     the key's "kid"
--use USE    its "use": sig or enc
--alg ALG    its "alg": the one algorithm it is for
--key-ops OPS  its "key_ops", with commas or spaces between: sign,
             verify, encrypt, decrypt, wrapKey, unwrapKey, deriveKey,
             deriveBits
--public FILE  also writes the public key alone to FILE

jws          signs stdin, or with no -s verifies the JWS on stdin and
             writes its payload to stdout
-k KEY       the key's file, a JWK: the private key to sign, either
             to verify
-s ALG       signs, by HS256, HS384, HS512, RS256, RS384, RS512,
             PS256, PS384, PS512, ES256, ES384, ES512 or EdDSA
-f           the JWS is flattened JSON, written or read; compact if
             not given

jwe          encrypts stdin, or with no -e decrypts the JWE on stdin
             and writes its plaintext to stdout
-k KEY       the key's file, a JWK: either to encrypt, the private
             key to decrypt
-e "ALG ENC" encrypts: ALG is RSA-OAEP, RSA-OAEP-256, A128KW, A192KW,
             A256KW, dir, ECDH-ES, ECDH-ES+A128KW, ECDH-ES+A192KW or
             ECDH-ES+A256KW; ENC is A128CBC-HS256, A192CBC-HS384,
             A256CBC-HS512, A128GCM, A192GCM or A256GCM
-f           the JWE is flattened JSON, written or read

A key is held to what it says it is for: its "use", "key_ops" and
"alg".  jws and jwe exit 1, having written nothing, when a signature
is not the key's or a JWE does not decrypt.  They read at most 1 MiB.
"#;

/// What the command line asked for.
enum Command {
    Help,
    Version,
    Serve {
        policy: Option<PathBuf>,
        fragments: Vec<String>,
    },
    Jose(Tool),
}

/// Why the command line was not understood.
struct Usage(String);

fn parse(args: &[String]) -> Result<Command, Usage> {
    let mut it = args.iter();
    let Some(first) = it.next() else {
        return Err(Usage("nothing to do".into()));
    };
    match first.as_str() {
        "--help" | "-h" | "help" => Ok(Command::Help),
        "--version" | "-V" => Ok(Command::Version),
        "serve" => {
            let mut policy = None;
            let mut fragments = Vec::new();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--policy" => {
                        let f = it
                            .next()
                            .ok_or_else(|| Usage("--policy needs a file".into()))?;
                        policy = Some(PathBuf::from(f));
                    }
                    "-p" => {
                        let f = it
                            .next()
                            .ok_or_else(|| Usage("-p needs a fragment".into()))?;
                        fragments.push(f.clone());
                    }
                    other => return Err(Usage(format!("serve: {other:?} is not an option"))),
                }
            }
            Ok(Command::Serve { policy, fragments })
        }
        tool @ ("jwk" | "jws" | "jwe") => {
            let rest = it.as_slice();
            if rest.iter().any(|a| a == "--help" || a == "-h") {
                return Ok(Command::Help);
            }
            let asked = match tool {
                "jwk" => Tool::jwk(rest),
                "jws" => Tool::jws(rest),
                _ => Tool::jwe(rest),
            };
            match asked {
                Ok(t) => Ok(Command::Jose(t)),
                Err(e) => Err(Usage(e.to_string())),
            }
        }
        other => Err(Usage(format!("{other:?} is not a command"))),
    }
}

/// Serves the policy until killed: why it stopped before, if it did.
fn serve(policy: Option<&Path>, fragments: &[String]) -> Result<(), String> {
    let merged = policy::layers(policy, fragments).map_err(|e| format!("policy: {e}"))?;
    let Policy {
        listeners,
        services,
        guards,
        logs,
        dist,
        awaited,
        slots,
        workers,
        tasks,
        log: level,
    } = policy::policy(&merged).map_err(|e| format!("policy: {e}"))?;
    if listeners.is_empty() {
        return Err("policy: no listeners: nothing to serve".into());
    }
    check(&services, listeners).map_err(|e| format!("policy: {e}"))?;
    check_guards(&guards, listeners).map_err(|e| format!("policy: {e}"))?;
    check_logins(&services, listeners).map_err(|e| format!("policy: {e}"))?;
    // what npro has to say, to stderr at the policy's level: the sink
    // lives as long as the process, as a logger does
    let log = level.map_or_else(Log::none, |l| {
        let sink: &'static Stderr = Box::leak(Box::new(Stderr::new(l)));
        Log::to(sink)
    });
    // the logs before the listeners: a log that cannot be opened is
    // refused before a port is taken
    let logs = Logs::open(logs).map_err(|e| e.to_string())?;
    // the distribution client's identities, before the privileges go
    let mut identities = Identities::new();
    let dist = match dist {
        None => None,
        Some(d) => {
            let names: Vec<&str> = d.certs.iter().map(|c| c.name).collect();
            for c in &d.certs {
                let config = tls::identity(&d.ca, &c.cert, &c.key)
                    .map_err(|e| format!("cert-dist: {}: {e}", c.name))?;
                identities.add(c.name, config);
            }
            Some(
                Dist::new(
                    d.server.clone(),
                    d.pki.clone(),
                    &names,
                    ProviderRandom::new(),
                )
                .with_log(log),
            )
        }
    };
    // and what each login's auth server is trusted by
    for login in services.logins() {
        // why a login come back got no session is worth hearing
        login.hear(log);
    }
    for (name, ca) in services.logins().filter_map(|l| l.trust()) {
        let config = tls::trust(ca).map_err(|e| format!("{name}: {e}"))?;
        identities.add(name, config);
    }
    let bound = bind_awaiting(listeners, awaited)
        .map_err(|e| e.to_string())?
        .with_identities(identities)
        .with_log(log);
    for name in awaited {
        let id = listeners.iter().position(|l| l.name == *name);
        let there =
            id.and_then(|i| bound.has_certificate(ListenerId::new(u32::try_from(i).unwrap_or(0))));
        if there == Some(false) {
            npro_core::warn!(
                log,
                "{name}: certificate not there yet; refusing connections until it is distributed"
            );
        }
    }
    let mut app = App {
        services,
        logs,
        dist,
        guards,
    };
    let stop = Stop::new();
    bound
        .serve(
            slots,
            move |ss: &mut Streams<'_, Front>, now, jobs| act(&mut app, ss, now, jobs),
            Workers(workers),
            tasks,
            &stop,
        )
        .map_err(|e| e.to_string())
}

/// npro's version and the git commit it was built from, as `--version`
/// says them: `0.0.2 (3410e924ac)`, or the version alone where the
/// build could not tell the commit (build.rs).
fn build() -> String {
    let version = npro_core::version::VERSION;
    match option_env!("NPRO_GIT_REV") {
        Some(rev) => format!("{version} ({rev})"),
        None => version.to_owned(),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse(&args) {
        Ok(c) => c,
        Err(Usage(why)) => {
            eprintln!("npro: {why}\n\n{HELP}");
            return ExitCode::from(2);
        }
    };
    match command {
        Command::Help => {
            print!("{HELP}");
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("npro {}", build());
            ExitCode::SUCCESS
        }
        Command::Serve { policy, fragments } => match serve(policy.as_deref(), &fragments) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("npro: {why}");
                ExitCode::FAILURE
            }
        },
        Command::Jose(tool) => {
            // what is made is written whole or not at all
            let (mut stdin, mut stdout) = (std::io::stdin().lock(), std::io::stdout().lock());
            match tool.run(&mut stdin, &mut stdout) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e @ jose::Error::Usage(_)) => {
                    eprintln!("npro: {e}\n\n{HELP}");
                    ExitCode::from(2)
                }
                Err(e) => {
                    eprintln!("npro: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
