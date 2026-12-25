# Why proxycert exists

## The problem

Many companies inspect HTTPS traffic with tools such as Zscaler, Netskope,
Palo Alto GlobalProtect, Fortinet or Cisco Umbrella. The proxy re-signs every
site with the company's own root certificate. IT installs that root in the
operating system, so the browser works.

Developer tools do not use the operating system's list. Node.js, npm, yarn,
pnpm, Python `requests`, pip (older versions), uv, curl, git (OpenSSL build),
cargo, the AWS and Google Cloud CLIs, and AI coding CLIs (Claude Code, Codex,
Gemini CLI) each carry their own list of trusted roots, or read their own
setting. The company root is not in any of them. The result is one of:

- `unable to get local issuer certificate`
- `self signed certificate in certificate chain` / `SELF_SIGNED_CERT_IN_CHAIN`
- `[SSL: CERTIFICATE_VERIFY_FAILED]`
- `UNABLE_TO_GET_ISSUER_CERT_LOCALLY`

Each tool has a different fix (an environment variable, a config key, a file
path), so a developer has to find and set about ten of them by hand. Most
answers online tell people to turn verification off
(`NODE_TLS_REJECT_UNAUTHORIZED=0`, `npm config set strict-ssl false`,
`git config http.sslVerify false`, `pip --trusted-host`), which leaves them
open to real man-in-the-middle attacks.

## Who has it

Developers at companies with TLS inspection, which is most large companies,
banks, governments and universities. It also hits WSL users, because the
company root is in the Windows store, not in the Linux one.

## Evidence (checked 2026-12-24)

Stack Overflow questions about this one error, views at the time of checking:

| Views | Question |
|------:|----------|
| 2.59 M | [pip install fails with CERTIFICATE_VERIFY_FAILED](https://stackoverflow.com/questions/25981703) |
| 1.74 M | [unable to get local issuer certificate using git on Windows](https://stackoverflow.com/questions/23885449) |
| 1.55 M | [curl: (60) unable to get local issuer certificate](https://stackoverflow.com/questions/24611640) |
| 1.39 M | [urllib and SSL: CERTIFICATE_VERIFY_FAILED](https://stackoverflow.com/questions/27835619) |
| 0.80 M | [certificate verify failed: unable to get local issuer certificate](https://stackoverflow.com/questions/52805115) |
| 0.61 M | [npm install error - unable to get local issuer certificate](https://stackoverflow.com/questions/36494336) |
| 0.54 M | [nodejs - self signed certificate in certificate chain](https://stackoverflow.com/questions/45088006) |
| 0.10 M | [self signed certificate in certificate chain on GitHub Copilot](https://stackoverflow.com/questions/71367058) |

Recent issues in AI coding tools:

- anthropics/claude-code [#20194](https://github.com/anthropics/claude-code/issues/20194) Native Claude Code not using system certs on macOS
- google-gemini/gemini-cli [#2300](https://github.com/google-gemini/gemini-cli/issues/2300) Failed to login on company proxy/VPN: self-signed certificate in certificate chain
- google-gemini/gemini-cli [#15543](https://github.com/google-gemini/gemini-cli/issues/15543) Documentation and configuration support for corporate proxies
- openai/codex [#1849](https://github.com/openai/codex/issues/1849) Token exchange failed: SSL error
- [github/community discussion #8866](https://github.com/orgs/community/discussions/8866) unable to get local issuer certificate behind Zscaler

## What already exists, and why it falls short

| Tool | What it does | Gap |
|------|--------------|-----|
| [truststore](https://github.com/sethmlarson/truststore), pip-system-certs | Python uses the OS store | Python only |
| Node `--use-system-ca` (22.15+) | Node uses the OS store | Node only, needs a new Node, every command needs the flag or env var |
| `git config http.sslBackend schannel` | Git on Windows uses the OS store | Git on Windows only |
| Vendor guides (Zscaler, Netskope) | Pages of per-tool steps | Manual, easy to get wrong, no undo |
| Stack Overflow answers | Mostly "disable verification" | Insecure |

No tool we found reads the company root from the OS store (or the Windows
store, from inside WSL), builds one bundle that still contains the public
roots, points every common developer tool at it, warns about insecure
workarounds already in place, and can undo all of it.
