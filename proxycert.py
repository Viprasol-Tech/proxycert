#!/usr/bin/env python3
"""proxycert: make developer tools trust your company's TLS-inspection certificate.

Fixes "unable to get local issuer certificate", "self signed certificate in
certificate chain" and "CERTIFICATE_VERIFY_FAILED" behind Zscaler, Netskope and
similar proxies, for npm, Node, pip, Python, uv, git, curl, cargo, cloud CLIs and
AI coding CLIs, without turning certificate checks off.

One file, standard library only, Python 3.8+. Run `python proxycert.py --help`.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import http.client
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

__version__ = "1.0.0"
REPO_URL = "https://github.com/Viprasol-Tech/proxycert"

# Each variable points one family of tools at a CA bundle file.
ENV_VARS = {
    "NODE_EXTRA_CA_CERTS": "Node.js, npm, yarn, pnpm, Bun, Claude Code, Gemini CLI",
    "SSL_CERT_FILE": "OpenSSL-based tools, Python ssl, httpx, uv, Ruby, PHP",
    "REQUESTS_CA_BUNDLE": "Python requests, conda, Azure CLI",
    "PIP_CERT": "pip",
    "CURL_CA_BUNDLE": "curl",
    "AWS_CA_BUNDLE": "AWS CLI and SDKs",
    "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE": "Google Cloud CLI",
    "CODEX_CA_CERTIFICATE": "OpenAI Codex CLI",
    "CARGO_HTTP_CAINFO": "Rust cargo",
    "DENO_CERT": "Deno",
    "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH": "gRPC clients",
}
DEFAULT_HOSTS = ["github.com", "registry.npmjs.org", "pypi.org", "api.anthropic.com"]
SERVER_AUTH_OID = "1.3.6.1.5.5.7.3.1"
BLOCK_START = "# >>> proxycert >>>"
BLOCK_END = "# <<< proxycert <<<"
BLOCK_RE = re.compile(r"\n?" + re.escape(BLOCK_START) + r".*?" + re.escape(BLOCK_END) + r"\n?", re.S)
PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)
GIT_KEY = "http.sslCAInfo"
LINUX_BUNDLES = [
    "/etc/ssl/certs/ca-certificates.crt",  # Debian, Ubuntu, Alpine, Arch
    "/etc/pki/tls/certs/ca-bundle.crt",  # Fedora, RHEL, CentOS
    "/etc/ssl/ca-bundle.pem",  # openSUSE
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",  # macOS, BSD
]
GIT_FOR_WINDOWS_BUNDLES = [
    r"C:\Program Files\Git\mingw64\etc\ssl\certs\ca-bundle.crt",
    r"C:\Program Files\Git\mingw64\ssl\certs\ca-bundle.crt",
]


# ---------------------------------------------------------------- certificates

def parse_certs(data: bytes) -> list[bytes]:
    """Return the DER certificates in PEM text, or the one DER cert given."""
    if b"-----BEGIN CERTIFICATE-----" in data:
        out = []
        for m in PEM_RE.finditer(data):
            try:
                out.append(base64.b64decode(b"".join(m.group(1).split()), validate=True))
            except ValueError:
                continue
        return out
    return [data] if data[:1] == b"\x30" else []


def valid_certs(ders: list[bytes]) -> list[bytes]:
    """Drop duplicates and anything OpenSSL cannot load, keeping order."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    seen, out = set(), []
    for der in ders:
        if der in seen:
            continue
        seen.add(der)
        try:
            ctx.load_verify_locations(cadata=der)
        except (ssl.SSLError, ValueError):
            continue
        out.append(der)
    return out


def to_pem(ders: list[bytes]) -> str:
    return "".join(ssl.DER_cert_to_PEM_cert(d) for d in ders)


def cert_name(der: bytes) -> str:
    """Best-effort 'CN (O)' of a certificate's subject, or '' if unknown."""
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            path = f.name
        info = ssl._ssl._test_decode_cert(path)  # private but stable since Python 2.7
        return _name(info.get("subject", ()))
    except Exception:  # noqa: BLE001 - a name is only a nicety
        return ""
    finally:
        if path:
            os.unlink(path)


def _name(rdns) -> str:
    fields = dict(kv for rdn in rdns for kv in rdn)
    cn, org = fields.get("commonName", ""), fields.get("organizationName", "")
    return f"{cn} ({org})" if cn and org and org not in cn else (cn or org)


def _read(path) -> list[bytes]:
    try:
        return parse_certs(Path(path).read_bytes())
    except OSError:
        return []


def _run(cmd: list[str], timeout: int = 60):
    """Run a command, return stdout text or None if it is missing or fails."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def public_roots() -> list[bytes]:
    """The public (Mozilla) roots that tools ship with, from whatever is installed."""
    ders: list[bytes] = []
    for mod in ("certifi", "pip._vendor.certifi"):
        try:
            ders += _read(__import__(mod, fromlist=["where"]).where())
        except Exception:  # noqa: BLE001 - optional source
            pass
    node = shutil.which("node")
    if node:
        out = _run([node, "-p", "require('tls').rootCertificates.join('\\n')"])
        ders += parse_certs(out.encode()) if out else []
    if os.name == "nt":
        for p in GIT_FOR_WINDOWS_BUNDLES:
            ders += _read(p)
    return ders


def windows_store() -> list[bytes]:
    ders = []
    for store in ("ROOT", "CA"):
        try:
            entries = ssl.enum_certificates(store)
        except (AttributeError, OSError):
            continue
        for der, encoding, trust in entries:
            if encoding == "x509_asn" and (trust is True or SERVER_AUTH_OID in trust):
                ders.append(der)
    return ders


def macos_store() -> list[bytes]:
    keychains = [
        "/System/Library/Keychains/SystemRootCertificates.keychain",
        "/Library/Keychains/System.keychain",  # where IT/MDM installs company roots
        str(Path.home() / "Library/Keychains/login.keychain-db"),
    ]
    ders = []
    for kc in keychains:
        if os.path.exists(kc):
            out = _run(["security", "find-certificate", "-a", "-p", kc])
            ders += parse_certs(out.encode()) if out else []
    return ders


def linux_store(skip: Path) -> list[bytes]:
    for p in LINUX_BUNDLES:
        if os.path.exists(p) and Path(p).resolve() != skip.resolve():
            return _read(p)
    return []


def is_wsl() -> bool:
    return platform.system() == "Linux" and "microsoft" in platform.release().lower()


def wsl_windows_store() -> list[bytes]:
    """From inside WSL, read the Windows store, where IT installs the company root."""
    ps = shutil.which("powershell.exe") or "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
    script = (r"Get-ChildItem Cert:\CurrentUser\Root,Cert:\LocalMachine\Root,"
              r"Cert:\CurrentUser\CA,Cert:\LocalMachine\CA | "
              r"ForEach-Object { [Convert]::ToBase64String($_.RawData) }")
    out = _run([ps, "-NoProfile", "-NonInteractive", "-Command", script], timeout=120)
    ders = []
    for line in (out or "").split():
        try:
            ders.append(base64.b64decode(line, validate=True))
        except ValueError:
            continue
    return ders


def system_store(bundle: Path) -> list[bytes]:
    system = platform.system()
    if system == "Windows":
        return windows_store()
    if system == "Darwin":
        return macos_store()
    return linux_store(bundle) + (wsl_windows_store() if is_wsl() else [])


def collect(bundle: Path, extra_files: list[str]) -> tuple[list[bytes], list[bytes]]:
    """Return (all certs for the bundle, certs that are not public roots)."""
    public = valid_certs(public_roots())
    extra: list[bytes] = []
    for f in extra_files:
        found = _read(f)
        if not found:
            raise SystemExit(f"proxycert: no certificate found in {f}")
        extra += found
    everything = valid_certs(public + system_store(bundle) + extra)
    known = set(public)
    return everything, [d for d in everything if d not in known]


# ---------------------------------------------------------------- probing

def _proxy_for(host: str):
    if urllib.request.proxy_bypass(host):
        return None
    proxies = urllib.request.getproxies()
    return proxies.get("https") or proxies.get("all")


def split_host(target: str) -> tuple[str, int]:
    """'example.com' or 'example.com:8443' -> (host, port)."""
    if target.count(":") > 1 and not target.startswith("["):
        return target, 443  # bare IPv6 address
    host, sep, port = target.rpartition(":")
    if sep and port.isdigit():
        return host.strip("[]"), int(port)
    return target, 443


def _connect(target: str, ctx: ssl.SSLContext, timeout: float):
    host, port = split_host(target)
    proxy = _proxy_for(host)
    if proxy:
        u = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
        conn = http.client.HTTPSConnection(u.hostname, u.port or 8080, context=ctx, timeout=timeout)
        headers = {}
        if u.username:
            cred = f"{urllib.parse.unquote(u.username)}:{urllib.parse.unquote(u.password or '')}"
            headers["Proxy-Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()
        conn.set_tunnel(host, port, headers)
    else:
        conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
    conn.connect()
    return conn


def _verify(host: str, cadata: str, timeout: float) -> str:
    """'ok', 'untrusted' or 'error: ...' for a TLS handshake trusting only cadata."""
    if not cadata:
        return "error: no certificates"
    try:
        _connect(host, ssl.create_default_context(cadata=cadata), timeout).close()
        return "ok"
    except ssl.SSLCertVerificationError:
        return "untrusted"
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        return f"error: {e}"


def probe(host: str, public_pem: str, bundle_pem: str, timeout: float = 8.0) -> dict:
    """Check one host: who signed what we receive, and which CA set trusts it."""
    result = {"host": host, "issuer": "", "public": "", "bundle": ""}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        conn = _connect(host, ctx, timeout)
        leaf = conn.sock.getpeercert(binary_form=True)
        conn.close()
    except (OSError, ssl.SSLError, http.client.HTTPException) as e:
        result["public"] = result["bundle"] = f"error: {e}"
        return result
    result["issuer"] = issuer_name(leaf)
    result["public"] = _verify(host, public_pem, timeout)
    result["bundle"] = _verify(host, bundle_pem, timeout)
    return result


def issuer_name(der: bytes) -> str:
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            path = f.name
        return _name(ssl._ssl._test_decode_cert(path).get("issuer", ()))
    except Exception:  # noqa: BLE001 - a name is only a nicety
        return ""
    finally:
        if path:
            os.unlink(path)


# ---------------------------------------------------------------- settings

def home() -> Path:
    return Path.home()


def state_dir() -> Path:
    return home() / ".proxycert"


def bundle_path() -> Path:
    return state_dir() / "ca-bundle.pem"


def load_state() -> dict:
    try:
        return json.loads((state_dir() / "state.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(state: dict) -> None:
    state_dir().mkdir(parents=True, exist_ok=True)
    (state_dir() / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")


def git_get(key: str):
    if not shutil.which("git"):
        return None
    out = _run(["git", "config", "--global", "--get", key], timeout=20)
    return out.strip() if out else None


def git_set(key: str, value) -> None:
    args = ["--unset", key] if value is None else [key, value]
    subprocess.run(["git", "config", "--global"] + args, capture_output=True, timeout=20)


# Windows: user environment variables live in HKCU\Environment.
def win_env_get(name: str):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
            value, kind = winreg.QueryValueEx(k, name)
            return [value, kind]
    except FileNotFoundError:
        return None


def win_env_set(name: str, entry) -> None:
    """entry is [value, registry type] or None to delete."""
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as k:
        if entry is None:
            try:
                winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(k, name, 0, entry[1], entry[0])


def win_broadcast() -> None:
    """Tell Explorer the environment changed, so new terminals see it."""
    try:
        import ctypes
        result = ctypes.c_ulong()
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x1A, 0, "Environment", 2, 5000, ctypes.byref(result))
    except Exception:  # noqa: BLE001 - new terminals after sign-in still pick it up
        pass


def rc_files() -> list[Path]:
    h = home()
    found = [h / n for n in (".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile") if (h / n).exists()]
    if found:
        return found
    shell = os.path.basename(os.environ.get("SHELL", ""))
    return [h / ".zshrc"] if shell == "zsh" else [h / ".bashrc", h / ".profile"]


def fish_file():
    conf = home() / ".config" / "fish"
    return conf / "conf.d" / "proxycert.fish" if conf.is_dir() else None


def set_block(path: Path, body) -> None:
    """Replace (or with body None, remove) the proxycert block in a shell file."""
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    new = BLOCK_RE.sub("\n", text).rstrip("\n")
    if body is not None:
        new = (new + "\n\n" if new else "") + f"{BLOCK_START}\n{body}\n{BLOCK_END}"
    new = new + "\n" if new else ""
    if new != text:
        path.write_text(new, encoding="utf-8")


def env_lines(shell: str, values: dict) -> str:
    def q(v: str, quote="'", esc="'\\''") -> str:
        return quote + v.replace(quote, esc) + quote
    fmt = {
        "sh": lambda k, v: f"export {k}={q(v)}",
        "fish": lambda k, v: f"set -gx {k} {q(v, esc=chr(92) + chr(39))}",
        "powershell": lambda k, v: f"$env:{k} = {q(v, esc=chr(39) * 2)}",
        "cmd": lambda k, v: f'set "{k}={v}"',
        "dotenv": lambda k, v: f"{k}={v}",
    }[shell]
    return "\n".join(fmt(k, v) for k, v in values.items())


INSECURE_ENV = {
    "NODE_TLS_REJECT_UNAUTHORIZED": ("0", "Node.js accepts any certificate"),
    "PYTHONHTTPSVERIFY": ("0", "Python accepts any certificate"),
    "NPM_CONFIG_STRICT_SSL": ("false", "npm accepts any certificate"),
    "GIT_SSL_NO_VERIFY": (None, "git accepts any certificate"),
    "PIP_TRUSTED_HOST": (None, "pip skips checks for these hosts"),
}


def insecure_settings() -> list[tuple[str, str]]:
    """Find 'turn verification off' workarounds; return (what, how to undo)."""
    found = []
    for name, (bad, why) in INSECURE_ENV.items():
        val = os.environ.get(name)
        if val is not None and (bad is None or val.strip().lower() == bad):
            found.append((f"{name}={val} ({why})", f"remove the {name} environment variable"))
    if (git_get("http.sslVerify") or "").lower() in ("false", "0", "no", "off"):
        found.append(("git http.sslVerify=false", "git config --global --unset http.sslVerify"))
    h = home()
    appdata = os.environ.get("APPDATA", str(h / "AppData" / "Roaming"))
    checks = [
        (h / ".npmrc", r"^\s*strict-ssl\s*=\s*false", "npm strict-ssl=false", "npm config delete strict-ssl"),
        (h / ".yarnrc", r"^\s*strict-ssl\s+false", "yarn strict-ssl false", "yarn config delete strict-ssl"),
        (h / ".yarnrc.yml", r"^\s*enableStrictSsl\s*:\s*false", "yarn enableStrictSsl: false",
         "remove enableStrictSsl from ~/.yarnrc.yml"),
        (h / ".condarc", r"^\s*ssl_verify\s*:\s*false", "conda ssl_verify: false", "conda config --remove-key ssl_verify"),
    ]
    for pip_conf in (Path(appdata) / "pip" / "pip.ini", h / ".config" / "pip" / "pip.conf", h / ".pip" / "pip.conf"):
        checks.append((pip_conf, r"^\s*trusted-host\s*=", f"pip trusted-host in {pip_conf}",
                       f"remove the trusted-host line from {pip_conf}"))
    for path, pattern, what, how in checks:
        try:
            if re.search(pattern, path.read_text(encoding="utf-8", errors="replace"), re.M | re.I):
                found.append((what, how))
        except OSError:
            continue
    return found


# ---------------------------------------------------------------- commands

def write_bundle(extra_files: list[str]) -> tuple[Path, list[bytes], list[bytes]]:
    path = bundle_path()
    everything, extra = collect(path, extra_files)
    if not everything:
        raise SystemExit("proxycert: found no certificates at all; pass the company root with --add FILE")
    path.parent.mkdir(parents=True, exist_ok=True)
    header = f"# CA bundle written by proxycert {__version__} ({REPO_URL}). Rebuild: proxycert fix\n"
    path.write_text(header + to_pem(everything), encoding="utf-8")
    return path, everything, extra


def describe_extra(extra: list[bytes]) -> None:
    print(f"  {len(extra)} certificate(s) trusted by your system but not in the public list"
          " (a company root, if any, is one of these):")
    names = sorted({cert_name(d) or "(unnamed)" for d in extra})
    for n in names[:15]:
        print(f"    - {n}")
    if len(names) > 15:
        print(f"    ... and {len(names) - 15} more")


def cmd_fix(args) -> int:
    path, everything, extra = (bundle_path(), [], [])
    if args.dry_run:
        everything, extra = collect(path, args.add)
    else:
        path, everything, extra = write_bundle(args.add)
    print(f"Bundle: {path} ({len(everything)} certificates)")
    describe_extra(extra)
    if not extra:
        print("  Note: no company certificate found. If tools still fail, export your company's root\n"
              "  certificate from the browser and run: proxycert fix --add company-root.crt")
    values = {k: str(path) for k in ENV_VARS}
    state = load_state()
    state.update({"version": 1, "bundle": str(path)})
    print("\nEnvironment variables:")
    for k, who in ENV_VARS.items():
        print(f"  {k:<34} {who}")
    if os.name == "nt":
        saved = state.setdefault("windows_env", {})
        for k, v in values.items():
            current = win_env_get(k)
            if k not in saved and not (current and current[0] == v):
                saved[k] = current
            if not args.dry_run:
                win_env_set(k, [v, 1])  # 1 = REG_SZ
        if not args.dry_run:
            win_broadcast()
        print(f"  -> {'would be ' if args.dry_run else ''}saved as user environment variables (HKCU\\Environment)")
    else:
        body = f"# Added by proxycert ({REPO_URL}). Remove with: proxycert undo\n" + env_lines("sh", values)
        files = rc_files()
        fish = fish_file()
        if not args.dry_run:
            for f in files:
                set_block(f, body)
            if fish:
                fish.parent.mkdir(parents=True, exist_ok=True)
                fish.write_text(env_lines("fish", values) + "\n", encoding="utf-8")
        state["rc_files"] = sorted(set(state.get("rc_files", [])) | {str(f) for f in files})
        state["fish_file"] = str(fish) if fish else state.get("fish_file")
        print(f"  -> {'would be ' if args.dry_run else ''}added to "
              + ", ".join(str(f) for f in files + ([fish] if fish else [])))
    fix_git(state, str(path), args.dry_run)
    if not args.dry_run:
        save_state(state)
    report_insecure()
    print("\nDone (dry run, nothing changed)." if args.dry_run else
          "\nDone. Open a NEW terminal (and restart your editor), then run: proxycert doctor")
    return 0


def fix_git(state: dict, path: str, dry_run: bool) -> None:
    if not shutil.which("git"):
        return
    if os.name == "nt" and (git_get("http.sslBackend") or "").lower() == "schannel":
        print("\ngit: uses the Windows certificate store already (http.sslBackend=schannel), left as is")
        return
    current = git_get(GIT_KEY)
    if "git" not in state and current != path:
        state["git"] = {"previous": current}
    if not dry_run:
        git_set(GIT_KEY, path)
    print(f"\ngit: {'would run ' if dry_run else ''}git config --global {GIT_KEY} {path}")


def report_insecure() -> int:
    found = insecure_settings()
    if found:
        print("\nWARNING: certificate checks are turned off here. With proxycert they are no longer needed:")
        for what, how in found:
            print(f"  - {what}\n      undo: {how}")
    return len(found)


def cmd_undo(args) -> int:
    state = load_state()
    if not state:
        print("proxycert: nothing to undo (no saved state).")
        return 0
    ours = state.get("bundle", str(bundle_path()))
    act = "would " if args.dry_run else ""
    for k, previous in state.get("windows_env", {}).items():
        current = win_env_get(k)
        if current and current[0] != ours:
            print(f"  {k}: changed since proxycert set it, left as is")
            continue
        if not args.dry_run:
            win_env_set(k, previous)
        print(f"  {k}: {act}" + ("restore previous value" if previous else "remove"))
    if os.name == "nt" and state.get("windows_env") and not args.dry_run:
        win_broadcast()
    for f in state.get("rc_files", []):
        if Path(f).exists():
            if not args.dry_run:
                set_block(Path(f), None)
            print(f"  {f}: {act}remove proxycert block")
    fish = state.get("fish_file")
    if fish and Path(fish).exists():
        if not args.dry_run:
            Path(fish).unlink()
        print(f"  {fish}: {act}delete")
    if "git" in state and git_get(GIT_KEY) == ours:
        previous = state["git"].get("previous")
        if not args.dry_run:
            git_set(GIT_KEY, previous)
        print(f"  git {GIT_KEY}: {act}" + ("restore previous value" if previous else "unset"))
    if not args.dry_run:
        shutil.rmtree(state_dir(), ignore_errors=True)
    print(f"  {state_dir()}: {act}delete")
    print("Done (dry run)." if args.dry_run else "Done. Open a new terminal for the change to apply.")
    return 0


def cmd_env(args) -> int:
    path, _, _ = write_bundle(args.add)
    print(env_lines(args.shell, {k: str(path) for k in ENV_VARS}))
    return 0


def cmd_doctor(args) -> int:
    path = bundle_path()
    print(f"proxycert {__version__} on {platform.system()} {platform.release()}, Python {platform.python_version()}")
    public = valid_certs(public_roots())
    everything, extra = collect(path, args.add)
    public_pem, bundle_pem = to_pem(public), to_pem(everything)
    print(f"Public roots found: {len(public)}. System store adds {len(extra)} more.")
    if extra:
        describe_extra(extra)
    print("\nNetwork (who signs the certificate each site sends you):")
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda h: probe(h, public_pem, bundle_pem, args.timeout), args.host))
    inspected = unfixable = 0
    for r in results:
        print(f"  {r['host']:<22} public roots: {r['public']:<10} with system store: {r['bundle']:<10} "
              f"issuer: {r['issuer'] or '?'}")
        inspected += r["public"] == "untrusted"
        unfixable += r["bundle"] == "untrusted"
    problems = 0
    print()
    if unfixable:
        problems += 1
        print("PROBLEM: some sites are signed by a certificate your system does not know either.\n"
              "  Export your company's root certificate (ask IT, or open the site in a browser and\n"
              "  export the top certificate of the chain), then run: proxycert fix --add company-root.crt")
    elif inspected:
        print("TLS inspection detected: your network re-signs HTTPS traffic with a company certificate.")
    elif all(r["public"] == "ok" for r in results):
        print("No TLS inspection seen on these hosts.")
    print("\nSettings that tools read (in this terminal):")
    missing = []
    for k in ENV_VARS:
        v = os.environ.get(k)
        status = "not set" if not v else (v if os.path.isfile(v) else f"{v}  <- FILE MISSING")
        if v and not os.path.isfile(v):
            problems += 1
        if not v:
            missing.append(k)
        print(f"  {k:<34} {status}")
    git_ca = git_get(GIT_KEY)
    if git_ca:
        print(f"  git {GIT_KEY:<30} {git_ca}" + ("" if os.path.isfile(git_ca) else "  <- FILE MISSING"))
    problems += report_insecure()
    if inspected and missing:
        problems += 1
        print("\nNext step: run `proxycert fix`, then open a new terminal.")
    print("\nResult: " + ("problems found" if problems else "all good"))
    return 1 if problems else 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="proxycert",
        description="Make npm, Node, pip, Python, git, curl, cloud CLIs and AI coding CLIs trust your "
                    "company's TLS-inspection certificate (Zscaler, Netskope, ...), without disabling checks.")
    p.add_argument("--version", action="version", version=f"proxycert {__version__}")
    sub = p.add_subparsers(dest="command")
    d = sub.add_parser("doctor", help="diagnose (default): detect TLS inspection and check tool settings")
    d.add_argument("--host", action="append", help="host to test (repeatable)")
    d.add_argument("--timeout", type=float, default=8.0, help="seconds per connection (default 8)")
    f = sub.add_parser("fix", help="build one CA bundle and point every tool at it")
    f.add_argument("--dry-run", action="store_true", help="show what would change")
    u = sub.add_parser("undo", help="restore everything fix changed")
    u.add_argument("--dry-run", action="store_true", help="show what would change")
    e = sub.add_parser("env", help="print the variables for CI, Docker or one shell (changes nothing else)")
    e.add_argument("--shell", choices=["sh", "fish", "powershell", "cmd", "dotenv"],
                   default="powershell" if os.name == "nt" else "sh")
    for s in (d, f, e):
        s.add_argument("--add", action="append", default=[], metavar="FILE",
                       help="also trust the certificate(s) in this PEM/DER file (repeatable)")
    args = p.parse_args(argv)
    if args.command is None:
        args = p.parse_args(["doctor"] + list(argv if argv is not None else sys.argv[1:]))
    if args.command == "doctor":
        args.host = args.host or DEFAULT_HOSTS
    return {"doctor": cmd_doctor, "fix": cmd_fix, "undo": cmd_undo, "env": cmd_env}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
