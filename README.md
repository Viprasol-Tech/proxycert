# proxycert

**Fix `unable to get local issuer certificate` behind Zscaler and other company proxies, for every developer tool, in one command, without turning certificate checks off.**

[![CI](https://github.com/Viprasol-Tech/proxycert/actions/workflows/ci.yml/badge.svg)](https://github.com/Viprasol-Tech/proxycert/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Your browser works, but `npm install`, `pip install`, `git clone`, `curl`,
Claude Code, Codex or Gemini CLI fail with one of these:

```text
UNABLE_TO_GET_ISSUER_CERT_LOCALLY
unable to get local issuer certificate
self signed certificate in certificate chain
[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed
SSL certificate problem: unable to get local issuer certificate
```

Your company inspects HTTPS traffic (Zscaler, Netskope, Palo Alto, Fortinet,
Cisco Umbrella and others) and re-signs every site with its own root
certificate. IT put that root in your operating system, so the browser trusts
it. Developer tools carry their own list of trusted roots, so they do not.

`proxycert` finds the company root in your system's certificate store, builds
one bundle (the public roots plus the ones your system trusts), and points all
your tools at it. One command to fix, one command to undo.

## Quick start

You need Python 3.10 or newer. Nothing else is installed.

**Windows (PowerShell).** PowerShell trusts your company root, so the download works behind the proxy:

```powershell
irm https://raw.githubusercontent.com/Viprasol-Tech/proxycert/main/proxycert.py -OutFile proxycert.py
```

```powershell
python proxycert.py fix
```

**macOS, Linux, WSL.** If `curl` itself fails behind the proxy, download
[proxycert.py](https://github.com/Viprasol-Tech/proxycert/releases/latest/download/proxycert.py)
in your browser instead.

```bash
curl -fsSLO https://raw.githubusercontent.com/Viprasol-Tech/proxycert/main/proxycert.py
python3 proxycert.py fix
```

Then **open a new terminal** (and restart your editor) so the new settings load.

Or install it as a command (works when pip can reach PyPI and GitHub, which recent pip versions do behind most proxies):

```bash
python -m pip install https://github.com/Viprasol-Tech/proxycert/archive/refs/tags/v1.0.0.zip
proxycert fix
```

## Commands

| Command | What it does |
|---------|--------------|
| `proxycert` or `proxycert doctor` | Tests a few sites, tells you whether your network re-signs HTTPS (and with which certificate), shows what each tool will read, and warns about insecure workarounds. Changes nothing. |
| `proxycert fix` | Builds the bundle and points every tool below at it. Safe to run again (for example after IT rotates the root). `--dry-run` shows the changes first. |
| `proxycert fix --add company-root.crt` | Also trust a certificate file you exported yourself (PEM or DER). Use it when the root is not in your system store, for example in a container. |
| `proxycert undo` | Puts back everything `fix` changed. Values you changed yourself since are left alone. |
| `proxycert env --shell sh\|fish\|powershell\|cmd\|dotenv` | Prints the variables, for CI, Docker or a single shell. |

Example `doctor` output on a network with TLS inspection:

```text
Network (who signs the certificate each site sends you):
  github.com          public roots: untrusted  with system store: ok   issuer: Zscaler Intermediate Root CA (Zscaler Inc.)
  registry.npmjs.org  public roots: untrusted  with system store: ok   issuer: Zscaler Intermediate Root CA (Zscaler Inc.)

TLS inspection detected: your network re-signs HTTPS traffic with a company certificate.

WARNING: certificate checks are turned off here. With proxycert they are no longer needed:
  - NODE_TLS_REJECT_UNAUTHORIZED=0 (Node.js accepts any certificate)
      undo: remove the NODE_TLS_REJECT_UNAUTHORIZED environment variable

Next step: run `proxycert fix`, then open a new terminal.
```

## What it covers

`fix` sets these to the bundle (`~/.proxycert/ca-bundle.pem`):

| Setting | Tools |
|---------|-------|
| `NODE_EXTRA_CA_CERTS` | Node.js, npm, yarn, pnpm, Bun, Claude Code, Gemini CLI |
| `SSL_CERT_FILE` | OpenSSL-based tools, Python `ssl`, httpx, uv, Ruby, PHP |
| `REQUESTS_CA_BUNDLE` | Python requests, conda, Azure CLI |
| `PIP_CERT` | pip |
| `CURL_CA_BUNDLE` | curl |
| `AWS_CA_BUNDLE` | AWS CLI and SDKs |
| `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE` | Google Cloud CLI |
| `CODEX_CA_CERTIFICATE` | OpenAI Codex CLI |
| `CARGO_HTTP_CAINFO` | Rust cargo |
| `DENO_CERT` | Deno |
| `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` | gRPC clients |
| `git config --global http.sslCAInfo` | git (skipped when Git for Windows is set to use the Windows store, `http.sslBackend=schannel`) |

Where the certificates come from:

- **Windows**: the Windows root store (roots trusted for server authentication, minus anything in the Disallowed store).
- **macOS**: Apple's built-in roots, plus certificates in the System keychain (where IT and MDM install company roots) and your login keychain that macOS trusts for SSL (a "Never Trust" setting on those is honoured).
- **Linux**: the system bundle (`/etc/ssl/certs/ca-certificates.crt` and the other usual places).
- **WSL**: the Linux bundle **plus the Windows store**, read through `powershell.exe`. This is the usual reason things work in Windows but fail in WSL.
- **Public roots** from Node.js, certifi, Debian/Ubuntu's Mozilla list or Git for Windows, so sites your system has not cached a root for still work.
- **Certificates you added** with `--add`, and **CA files your tools already use**, so running `fix` again never drops a root that was working.

## What it changes, exactly

- Writes `~/.proxycert/ca-bundle.pem`, `~/.proxycert/state.json` (the old values, saved before anything changes, for undo) and `~/.proxycert/added.pem` (certificates you added).
- Windows: user environment variables (`HKCU\Environment`). No admin rights needed.
- macOS and Linux: a marked block in your shell's startup files (`~/.bashrc`, `~/.zshrc` or `$ZDOTDIR/.zshrc`, `~/.profile`, and the others you already have), and `~/.config/fish/conf.d/proxycert.fish` if you use fish. If a marker line was edited by hand, proxycert stops and asks you to fix it rather than guess.
- git: one key in your global git config.

It never turns verification off. It never touches system files or needs admin
or sudo. `undo` removes all of the above.

## CI, Docker and devcontainers

On a self-hosted CI runner behind the proxy:

```bash
python proxycert.py env --shell dotenv >> "$GITHUB_ENV"
```

For a Docker image, copy the bundle into the build context and point the same variables at it:

```dockerfile
COPY ca-bundle.pem /usr/local/share/proxycert/ca-bundle.pem
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/proxycert/ca-bundle.pem \
    SSL_CERT_FILE=/usr/local/share/proxycert/ca-bundle.pem \
    REQUESTS_CA_BUNDLE=/usr/local/share/proxycert/ca-bundle.pem \
    PIP_CERT=/usr/local/share/proxycert/ca-bundle.pem \
    CURL_CA_BUNDLE=/usr/local/share/proxycert/ca-bundle.pem
```

## Limits

- **Java** (Maven, Gradle) keeps its own `cacerts` keystore and is not changed. On Windows you can add `-Djavax.net.ssl.trustStoreType=Windows-ROOT` to your JVM options.
- **macOS apps started from the Dock** do not read shell files. Start the editor from a terminal, or set the variables in the app's own settings.
- **Explicit proxy settings** (`HTTPS_PROXY`) are your own; proxycert reads them for `doctor` but does not set them.
- The bundle trusts what your operating system trusts. If your system trusts something it should not, so will your tools.

## FAQ

**Is this safe?** It is the opposite of the usual fix. Instead of telling tools
to accept any certificate, it tells them to accept the roots your operating
system already trusts for websites. `doctor` also finds the
"accept anything" settings left over from old workarounds.

**My company root changed and things broke again.** Run `proxycert fix` again.

**How do I see what it would do first?** `proxycert fix --dry-run`.

**How do I remove it?** `proxycert undo`, then delete `proxycert.py`.

## Develop

```bash
python -m unittest discover -s tests -v
```

The tests build a private root CA, a local HTTPS server signed by it and a
CONNECT proxy, then check that `doctor` detects the "inspection" and that the
bundle `fix` writes makes Python and Node trust the server. They never touch
your real home folder, registry or git config.

Why this tool exists, with the evidence: [docs/WHY.md](docs/WHY.md).

## License

MIT, by [Viprasol Tech](https://github.com/Viprasol-Tech).
