"""Tests for proxycert. Standard library only: python -m unittest discover -s tests

The end-to-end tests build a fake "TLS inspection" setup: a private root CA, an
HTTPS server whose certificate it signed, and an HTTP CONNECT proxy, then check
that proxycert detects it and that its bundle makes Python and Node trust it.
They never touch the real home folder, registry or global git config.
"""
from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import proxycert  # noqa: E402

OPENSSL = shutil.which("openssl")
CA_NAME = "Test Inspection Root CA"
EXT = """[req]
distinguished_name = dn
prompt = no
[dn]
CN = {cn}
O = proxycert tests
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
authorityKeyIdentifier = keyid
"""


def openssl(*args: str, cwd: str) -> None:
    subprocess.run([OPENSSL, *args], cwd=cwd, check=True, capture_output=True)


def make_pki(d: str) -> dict:
    """Write ca.pem, leaf.pem, leaf.key, other.pem (an unrelated CA) into d."""
    for cn, name in ((CA_NAME, "ca"), ("localhost", "leaf"), ("Unrelated Root", "other")):
        Path(d, f"{name}.cnf").write_text(EXT.format(cn=cn), encoding="utf-8")
    for name in ("ca", "other"):
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key",
                "-out", f"{name}.pem", "-days", "2", "-config", f"{name}.cnf", "-extensions", "ca", cwd=d)
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr",
            "-config", "leaf.cnf", cwd=d)
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-out", "leaf.pem", "-days", "2", "-extfile", "leaf.cnf", "-extensions", "leaf", cwd=d)
    paths = {n: str(Path(d, f"{n}.pem")) for n in ("ca", "leaf", "other")}
    paths["key"] = str(Path(d, "leaf.key"))
    return paths


def der(path: str) -> bytes:
    return proxycert.parse_certs(Path(path).read_bytes())[0]


def some_public_roots(n: int = 5) -> list[bytes]:
    roots = proxycert.valid_certs(proxycert.public_roots())
    if len(roots) < n:
        raise unittest.SkipTest("no public root bundle installed")
    return roots[:n]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello")

    def log_message(self, *args) -> None:
        pass


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address) -> None:
        pass  # probes close connections early on purpose


class ConnectProxy(threading.Thread):
    """Minimal HTTP CONNECT proxy that records the targets it was asked for."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.targets: list[str] = []

    def run(self) -> None:
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client: socket.socket) -> None:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = client.recv(4096)
            if not chunk:
                return
            data += chunk
        target = data.split(b" ")[1].decode()
        self.targets.append(target)
        host, port = target.rsplit(":", 1)
        upstream = socket.create_connection((host, int(port)))
        client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        for a, b in ((client, upstream), (upstream, client)):
            threading.Thread(target=self.pipe, args=(a, b), daemon=True).start()

    @staticmethod
    def pipe(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                chunk = src.recv(65536)
                if not chunk:
                    break
                dst.sendall(chunk)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.close()
                except OSError:
                    pass


class TempHome(unittest.TestCase):
    """Each test gets a fake home folder, git config and (on Windows) registry."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.home = Path(self.tmp, "home")
        self.home.mkdir()
        self.gitconfig = Path(self.tmp, "gitconfig")
        self.gitconfig.write_text("", encoding="utf-8")
        env = {"GIT_CONFIG_GLOBAL": str(self.gitconfig), "GIT_CONFIG_NOSYSTEM": "1",
               "APPDATA": str(self.home / "AppData"),
               "SHELL": "/bin/bash", "HOME": str(self.home), "USERPROFILE": str(self.home)}
        for k in list(proxycert.ENV_VARS) + list(proxycert.INSECURE_ENV):
            env[k] = ""
        self.registry: dict = {}
        patches = [
            mock.patch.dict(os.environ, env),
            mock.patch.object(proxycert, "home", lambda: self.home),
            mock.patch.object(proxycert, "win_env_get", lambda k: self.registry.get(k)),
            mock.patch.object(proxycert, "win_env_set", self._reg_set),
            mock.patch.object(proxycert, "win_broadcast", lambda: None),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        for k in list(proxycert.ENV_VARS) + list(proxycert.INSECURE_ENV) + ["ZDOTDIR"]:
            os.environ.pop(k, None)
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _reg_set(self, k: str, entry) -> None:
        if entry is None:
            self.registry.pop(k, None)
        else:
            self.registry[k] = entry


class ParseTests(unittest.TestCase):
    def test_pem_der_and_garbage(self) -> None:
        roots = some_public_roots(3)
        pem = proxycert.to_pem(roots)
        self.assertEqual(proxycert.parse_certs(pem.encode()), roots)
        self.assertEqual(proxycert.parse_certs(pem.replace("\n", "\r\n").encode()), roots)
        self.assertEqual(proxycert.parse_certs(roots[0]), [roots[0]])
        self.assertEqual(proxycert.parse_certs(b"not a certificate"), [])
        broken = b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n" + pem.encode()
        self.assertEqual(proxycert.parse_certs(broken), roots)

    def test_valid_certs_dedupes_and_drops_junk(self) -> None:
        a, b = some_public_roots(2)
        self.assertEqual(proxycert.valid_certs([a, b, a, b"\x30\x03junk"]), [a, b])

    def test_split_host(self) -> None:
        self.assertEqual(proxycert.split_host("example.com"), ("example.com", 443))
        self.assertEqual(proxycert.split_host("localhost:8443"), ("localhost", 8443))
        self.assertEqual(proxycert.split_host("[::1]:9443"), ("::1", 9443))
        self.assertEqual(proxycert.split_host("::1"), ("::1", 443))

    def test_env_lines_quote_safely(self) -> None:
        v = {"SSL_CERT_FILE": "/tmp/it's here/b.pem"}
        self.assertEqual(proxycert.env_lines("sh", v), "export SSL_CERT_FILE='/tmp/it'\\''s here/b.pem'")
        self.assertEqual(proxycert.env_lines("fish", v), "set -gx SSL_CERT_FILE '/tmp/it\\'s here/b.pem'")
        self.assertEqual(proxycert.env_lines("powershell", v), "$env:SSL_CERT_FILE = '/tmp/it''s here/b.pem'")
        self.assertEqual(proxycert.env_lines("cmd", v), 'set "SSL_CERT_FILE=/tmp/it\'s here/b.pem"')
        self.assertEqual(proxycert.env_lines("dotenv", v), "SSL_CERT_FILE=/tmp/it's here/b.pem")


class SourceTests(unittest.TestCase):
    def test_certifi_pointing_at_system_bundle_is_skipped(self) -> None:
        roots = some_public_roots(60)
        with tempfile.TemporaryDirectory() as d:
            system = Path(d, "ca-certificates.crt")
            system.write_text(proxycert.to_pem(roots), encoding="utf-8")
            fake = mock.Mock(where=lambda: str(system))
            with mock.patch.object(proxycert, "LINUX_BUNDLES", [str(system)]), \
                    mock.patch.object(proxycert.shutil, "which", return_value=None), \
                    mock.patch.object(proxycert, "GIT_FOR_WINDOWS_BUNDLES", []), \
                    mock.patch.object(proxycert, "MOZILLA_DIR", str(Path(d, "no-such-dir"))), \
                    mock.patch.dict(sys.modules, {"certifi": fake, "pip._vendor.certifi": fake}):
                self.assertEqual(proxycert.public_roots(), [])
            with mock.patch.object(proxycert, "LINUX_BUNDLES", []), \
                    mock.patch.object(proxycert.shutil, "which", return_value=None), \
                    mock.patch.object(proxycert, "MOZILLA_DIR", str(Path(d, "no-such-dir"))), \
                    mock.patch.dict(sys.modules, {"certifi": fake}):
                self.assertEqual(len(proxycert.public_roots()), 60)

    @unittest.skipUnless(os.name == "nt", "Windows store")
    def test_windows_store_skips_disallowed(self) -> None:
        a, b = some_public_roots(2)
        stores = {"ROOT": [(a, "x509_asn", True), (b, "x509_asn", True)], "Disallowed": [(b, "x509_asn", True)]}
        with mock.patch.object(proxycert.ssl, "enum_certificates", lambda s: stores.get(s, [])):
            self.assertEqual(proxycert.windows_store(), [a])


class MoreSourceTests(unittest.TestCase):
    def test_debian_mozilla_dir_is_a_public_source(self) -> None:
        roots = some_public_roots(55)
        with tempfile.TemporaryDirectory() as d:
            for i, r in enumerate(roots):
                Path(d, f"root{i}.crt").write_text(proxycert.to_pem([r]), encoding="utf-8")
            empty = mock.Mock(where=lambda: "/nonexistent")
            with mock.patch.object(proxycert, "MOZILLA_DIR", d), \
                    mock.patch.object(proxycert.shutil, "which", return_value=None), \
                    mock.patch.object(proxycert, "GIT_FOR_WINDOWS_BUNDLES", []), \
                    mock.patch.dict(sys.modules, {"certifi": empty, "pip._vendor.certifi": empty}):
                self.assertEqual(sorted(proxycert.public_roots()), sorted(roots))


class BlockTests(TempHome):
    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_private_rc_file_stays_private(self) -> None:
        rc = self.home / ".bashrc"
        rc.write_text("export TOKEN=secret\n", encoding="utf-8")
        os.chmod(rc, 0o600)
        proxycert.set_block(rc, "export A=1")
        self.assertEqual(rc.stat().st_mode & 0o777, 0o600)
        self.assertEqual([f.name for f in self.home.iterdir()], [".bashrc"])  # no temp file left

    @unittest.skipIf(os.name == "nt", "POSIX symlinks")
    def test_symlinked_rc_file_keeps_its_link(self) -> None:
        real = self.home / "dotfiles-bashrc"
        real.write_text("x=1\n", encoding="utf-8")
        (self.home / ".bashrc").symlink_to(real)
        proxycert.set_block(self.home / ".bashrc", "export A=1")
        self.assertTrue((self.home / ".bashrc").is_symlink())
        self.assertIn("export A=1", real.read_text(encoding="utf-8"))

    def test_block_add_replace_remove_keeps_user_lines(self) -> None:
        rc = self.home / ".bashrc"
        rc.write_text("alias ll='ls -l'\n", encoding="utf-8")
        proxycert.set_block(rc, "export A=1")
        proxycert.set_block(rc, "export A=2")
        text = rc.read_text(encoding="utf-8")
        self.assertEqual(text.count(proxycert.BLOCK_START), 1)
        self.assertIn("export A=2", text)
        self.assertNotIn("export A=1", text)
        self.assertTrue(text.startswith("alias ll='ls -l'\n"))
        proxycert.set_block(rc, None)
        self.assertEqual(rc.read_text(encoding="utf-8"), "alias ll='ls -l'\n")

    def test_rc_files_always_include_current_shell(self) -> None:
        bash_login = [self.home / ".profile"] if sys.platform == "darwin" else []
        self.assertEqual(proxycert.rc_files(), [self.home / ".bashrc"] + bash_login)
        os.environ["SHELL"] = "/bin/zsh"
        self.assertEqual(proxycert.rc_files(), [self.home / ".zshrc"])
        (self.home / ".profile").write_text("", encoding="utf-8")
        self.assertEqual(proxycert.rc_files(), [self.home / ".profile", self.home / ".zshrc"])
        zdot = self.home / "zsh"
        zdot.mkdir()
        os.environ["ZDOTDIR"] = str(zdot)
        self.assertIn(zdot / ".zshrc", proxycert.rc_files())
        os.environ["SHELL"] = "/usr/bin/fish"
        self.assertEqual(proxycert.rc_files(), [self.home / ".profile"])

    def test_unbalanced_markers_are_refused_not_eaten(self) -> None:
        rc = self.home / ".bashrc"
        original = f"a=1\n{proxycert.BLOCK_START}\nexport X=1\nuser_line=keep\n"
        rc.write_text(original, encoding="utf-8")
        with self.assertRaises(SystemExit):
            proxycert.set_block(rc, "export A=1")
        with self.assertRaises(SystemExit):
            proxycert.set_block(rc, None)
        self.assertEqual(rc.read_text(encoding="utf-8"), original)
        rc.write_text(f"x\n{proxycert.BLOCK_END}\n", encoding="utf-8")
        with self.assertRaises(SystemExit):
            proxycert.set_block(rc, None)

    def test_marker_text_inside_a_line_is_not_a_marker(self) -> None:
        rc = self.home / ".bashrc"
        rc.write_text(f"echo '{proxycert.BLOCK_START}'\n", encoding="utf-8")
        proxycert.set_block(rc, "export A=1")
        proxycert.set_block(rc, None)
        self.assertEqual(rc.read_text(encoding="utf-8"), f"echo '{proxycert.BLOCK_START}'\n")

    def test_non_utf8_bytes_survive(self) -> None:
        rc = self.home / ".bashrc"
        rc.write_bytes(b"PS1='\xff\xfe'\n")
        proxycert.set_block(rc, "export A=1")
        proxycert.set_block(rc, None)
        self.assertEqual(rc.read_bytes().replace(b"\r\n", b"\n"), b"PS1='\xff\xfe'\n")


class InsecureTests(TempHome):
    def test_finds_disabled_verification(self) -> None:
        self.assertEqual(proxycert.insecure_settings(), [])
        os.environ["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"
        (self.home / ".npmrc").write_text("registry=https://r\nstrict-ssl=false\n", encoding="utf-8")
        pip_ini = self.home / "AppData" / "pip" / "pip.ini"
        pip_ini.parent.mkdir(parents=True)
        pip_ini.write_text("[global]\ntrusted-host = pypi.org\n", encoding="utf-8")
        if shutil.which("git"):
            subprocess.run(["git", "config", "--global", "http.sslVerify", "false"], check=True)
        found = " | ".join(w for w, _ in proxycert.insecure_settings())
        self.assertIn("NODE_TLS_REJECT_UNAUTHORIZED", found)
        self.assertIn("npm strict-ssl=false", found)
        self.assertIn("pip trusted-host", found)
        if shutil.which("git"):
            self.assertIn("git http.sslVerify=false", found)

    def test_git_ca_path_with_tilde_is_expanded(self) -> None:
        if not shutil.which("git"):
            self.skipTest("git not installed")
        subprocess.run(["git", "config", "--global", proxycert.GIT_KEY, "~/corp.pem"], check=True)
        got = proxycert.git_get(proxycert.GIT_KEY)
        self.assertFalse(got.startswith("~"), got)
        self.assertTrue(got.replace("\\", "/").endswith("/corp.pem"), got)

    def test_safe_values_are_not_flagged(self) -> None:
        os.environ["NODE_TLS_REJECT_UNAUTHORIZED"] = "1"
        (self.home / ".npmrc").write_text("strict-ssl=true\n", encoding="utf-8")
        self.assertEqual(proxycert.insecure_settings(), [])


class FixUndoTests(TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.public = some_public_roots(4)
        self.company = self.public[3]  # stands in for a company root found in the system store
        for name, value in (("public_roots", lambda: self.public[:3]),
                            ("system_store", lambda bundle: [self.company])):
            p = mock.patch.object(proxycert, name, value)
            p.start()
            self.addCleanup(p.stop)

    def run_cli(self, *argv: str) -> int:
        with mock.patch("sys.stdout", new=open(os.devnull, "w")) as out:
            try:
                return proxycert.main(list(argv))
            finally:
                out.close()

    def test_dry_run_changes_nothing(self) -> None:
        self.assertEqual(self.run_cli("fix", "--dry-run"), 0)
        self.assertFalse((self.home / ".proxycert").exists())
        self.assertEqual(self.registry, {})
        self.assertFalse((self.home / ".bashrc").exists())
        self.assertEqual(self.gitconfig.read_text(encoding="utf-8"), "")

    def test_fix_then_undo_restores_everything(self) -> None:
        rc = self.home / ".bashrc"
        rc.write_text("export KEEP=1\n", encoding="utf-8")
        self.registry["SSL_CERT_FILE"] = ["C:\\old.pem", 2]
        git = shutil.which("git")
        if git:
            subprocess.run(["git", "config", "--global", proxycert.GIT_KEY, "/old/git.pem"], check=True)

        self.assertEqual(self.run_cli("fix"), 0)
        self.assertEqual(self.run_cli("fix"), 0)  # running twice must not lose the originals
        bundle = self.home / ".proxycert" / "ca-bundle.pem"
        written = proxycert.parse_certs(bundle.read_bytes())
        self.assertEqual(written, self.public[:3] + [self.company])
        if os.name == "nt":
            self.assertEqual(self.registry["NODE_EXTRA_CA_CERTS"], [str(bundle), 1])
        else:
            text = rc.read_text(encoding="utf-8")
            self.assertIn(f"export NODE_EXTRA_CA_CERTS='{bundle}'", text)
            self.assertEqual(text.count(proxycert.BLOCK_START), 1)
        if git:
            self.assertEqual(proxycert.git_get(proxycert.GIT_KEY), str(bundle))

        self.assertEqual(self.run_cli("undo"), 0)
        self.assertFalse((self.home / ".proxycert").exists())
        self.assertEqual(rc.read_text(encoding="utf-8"), "export KEEP=1\n")
        if os.name == "nt":
            self.assertEqual(self.registry, {"SSL_CERT_FILE": ["C:\\old.pem", 2]})
        if git:
            self.assertEqual(proxycert.git_get(proxycert.GIT_KEY), "/old/git.pem")

    @unittest.skipUnless(os.name == "nt", "Windows registry behaviour")
    def test_undo_leaves_values_the_user_changed_or_removed(self) -> None:
        self.registry["CURL_CA_BUNDLE"] = ["C:\\old.pem", 1]
        self.run_cli("fix")
        self.registry["PIP_CERT"] = ["D:\\mine.pem", 1]
        del self.registry["CURL_CA_BUNDLE"]  # user removed it on purpose
        self.run_cli("undo")
        self.assertEqual(self.registry, {"PIP_CERT": ["D:\\mine.pem", 1]})

    def test_undo_removes_files_fix_created(self) -> None:
        self.run_cli("fix")
        self.run_cli("undo")
        self.assertEqual(sorted(p.name for p in self.home.iterdir()), [])

    def test_state_is_saved_before_changes(self) -> None:
        with mock.patch.object(proxycert, "git_set", side_effect=RuntimeError("git crashed")), \
                self.assertRaises(RuntimeError):
            self.run_cli("fix")
        self.assertTrue((self.home / ".proxycert" / "state.json").exists())
        self.assertEqual(self.run_cli("undo"), 0)
        if os.name == "nt":
            self.assertEqual(self.registry, {})
        else:
            self.assertNotIn("proxycert", (self.home / ".bashrc").read_text(encoding="utf-8")
                             if (self.home / ".bashrc").exists() else "")

    def test_corrupt_state_stops_instead_of_guessing(self) -> None:
        (self.home / ".proxycert").mkdir()
        (self.home / ".proxycert" / "state.json").write_text("{not json", encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.run_cli("undo")

    def test_added_cert_is_kept_on_later_runs(self) -> None:
        extra = self.home / "company.crt"
        extra.write_bytes(self.public[2])  # DER file
        with mock.patch.object(proxycert, "public_roots", lambda: self.public[:2]), \
                mock.patch.object(proxycert, "system_store", lambda bundle: []):
            self.run_cli("fix", "--add", str(extra))
            self.run_cli("fix")
            self.run_cli("env", "--shell", "sh")
        written = proxycert.parse_certs((self.home / ".proxycert" / "ca-bundle.pem").read_bytes())
        self.assertIn(self.public[2], written)

    def test_ca_file_already_in_use_is_merged(self) -> None:
        old = self.home / "old-bundle.pem"
        old.write_text(proxycert.to_pem([self.public[2]]), encoding="utf-8")
        os.environ["REQUESTS_CA_BUNDLE"] = str(old)
        with mock.patch.object(proxycert, "public_roots", lambda: self.public[:2]), \
                mock.patch.object(proxycert, "system_store", lambda bundle: []), \
                mock.patch("sys.stderr"):
            self.run_cli("fix")
            os.environ["REQUESTS_CA_BUNDLE"] = str(self.home / ".proxycert" / "ca-bundle.pem")  # new terminal
            old.unlink()
            self.run_cli("fix")  # second run must still have the merged cert
            self.run_cli("env", "--shell", "sh")
        written = proxycert.parse_certs((self.home / ".proxycert" / "ca-bundle.pem").read_bytes())
        self.assertIn(self.public[2], written)

    def test_undo_continues_past_a_hand_broken_file(self) -> None:
        self.run_cli("fix")
        broken, fine = self.home / ".zshrc", self.home / "my-shell-rc"  # a file fix did not create
        broken.write_text(f"{proxycert.BLOCK_START}\nno end\n", encoding="utf-8")
        proxycert.set_block(fine, "export A=1")
        state = proxycert.load_state()
        state["rc_files"] = [str(broken), str(fine)]
        proxycert.save_state(state)
        self.assertEqual(self.run_cli("undo"), 1)
        self.assertNotIn("proxycert", fine.read_text(encoding="utf-8"))
        self.assertTrue((self.home / ".proxycert").exists(), "state must be kept for a retry")

    def test_git_failure_is_reported(self) -> None:
        if not shutil.which("git"):
            self.skipTest("git not installed")
        with mock.patch.object(proxycert, "git_set", return_value=False):
            self.assertEqual(self.run_cli("fix"), 1)

    def test_add_file_without_cert_fails(self) -> None:
        for name, data in (("empty.crt", b"nothing"), ("junk.der", b"\x30\x03abc")):
            bad = self.home / name
            bad.write_bytes(data)
            with self.assertRaises(SystemExit):
                self.run_cli("fix", "--add", str(bad))

    def test_env_prints_every_variable(self) -> None:
        with mock.patch("sys.stdout") as out:
            proxycert.main(["env", "--shell", "dotenv"])
        printed = "".join(c.args[0] for c in out.write.call_args_list)
        for k in proxycert.ENV_VARS:
            self.assertIn(f"{k}=", printed)


@unittest.skipUnless(OPENSSL, "openssl not installed")
class InspectionEndToEnd(TempHome):
    """A private CA signs a local server, the way a TLS-inspecting proxy re-signs sites."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.pki_dir = tempfile.mkdtemp()
        cls.pki = make_pki(cls.pki_dir)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cls.pki["leaf"], cls.pki["key"])
        cls.server = QuietServer(("127.0.0.1", 0), Handler)
        cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.target = f"localhost:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.pki_dir, True)

    def setUp(self) -> None:
        super().setUp()
        for k in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
            os.environ.pop(k, None)
        os.environ["no_proxy"] = os.environ["NO_PROXY"] = "*"

    def test_probe_detects_inspection_and_bundle_fixes_it(self) -> None:
        public = proxycert.to_pem([der(self.pki["other"])])
        bundle = proxycert.to_pem([der(self.pki["other"]), der(self.pki["ca"])])
        r = proxycert.probe(self.target, public, bundle, timeout=5)
        self.assertEqual(r["public"], "untrusted")
        self.assertEqual(r["bundle"], "ok")
        self.assertIn(CA_NAME, r["issuer"])

    def test_probe_through_connect_proxy(self) -> None:
        proxy = ConnectProxy()
        proxy.start()
        self.addCleanup(proxy.sock.close)
        os.environ.pop("no_proxy", None)
        os.environ.pop("NO_PROXY", None)
        os.environ["https_proxy"] = os.environ["HTTPS_PROXY"] = f"http://127.0.0.1:{proxy.port}"
        r = proxycert.probe(self.target, "", proxycert.to_pem([der(self.pki["ca"])]), timeout=5)
        self.assertEqual(r["bundle"], "ok")
        self.assertIn(self.target, proxy.targets)

    def test_unreachable_host_reports_error(self) -> None:
        r = proxycert.probe("127.0.0.1:1", "", "", timeout=2)
        self.assertTrue(r["public"].startswith("error"))

    def test_bad_proxy_url_is_reported_not_raised(self) -> None:
        os.environ.pop("no_proxy", None)
        os.environ.pop("NO_PROXY", None)
        os.environ["https_proxy"] = os.environ["HTTPS_PROXY"] = "http://127.0.0.1:80a"
        r = proxycert.probe(self.target, "", "", timeout=2)
        self.assertTrue(r["bundle"].startswith("error"))

    def test_doctor_without_public_roots_is_inconclusive(self) -> None:
        with mock.patch.object(proxycert, "system_store", lambda bundle: [der(self.pki["ca"])]), \
                mock.patch.object(proxycert, "public_roots", lambda: []), \
                mock.patch("sys.stdout") as out:
            code = proxycert.main(["doctor", "--host", self.target, "--timeout", "5"])
        printed = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertEqual(code, 1)
        self.assertIn("INCONCLUSIVE", printed)

    def test_doctor_all_unreachable_is_inconclusive(self) -> None:
        with mock.patch.object(proxycert, "system_store", lambda bundle: []), \
                mock.patch("sys.stdout") as out:
            code = proxycert.main(["doctor", "--host", "127.0.0.1:1", "--timeout", "2"])
        printed = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertEqual(code, 1)
        self.assertIn("INCONCLUSIVE", printed)
        self.assertNotIn("all good", printed)

    def fixed_bundle(self) -> Path:
        """Run `proxycert fix --add ca.pem` and return the bundle it wrote."""
        with mock.patch.object(proxycert, "system_store", lambda bundle: []), \
                mock.patch("sys.stdout", new=open(os.devnull, "w")) as out:
            proxycert.main(["fix", "--add", self.pki["ca"]])
            out.close()
        return self.home / ".proxycert" / "ca-bundle.pem"

    def test_python_trusts_server_with_fixed_bundle(self) -> None:
        url_ctx = ssl.create_default_context(cafile=self.pki["other"])
        with self.assertRaises(ssl.SSLCertVerificationError):
            socket_check(self.target, url_ctx)
        bundle = self.fixed_bundle()
        socket_check(self.target, ssl.create_default_context(cafile=str(bundle)))

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_node_trusts_server_with_fixed_bundle(self) -> None:
        bundle = self.fixed_bundle()
        script = ("require('https').get('https://%s/', r => { process.exit(r.statusCode === 200 ? 0 : 3) })"
                  ".on('error', e => { console.error(e.code); process.exit(2) })" % self.target)
        env = {k: v for k, v in os.environ.items() if k != "NODE_EXTRA_CA_CERTS"}
        without = subprocess.run(["node", "-e", script], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(without.returncode, 2, without.stderr)
        env["NODE_EXTRA_CA_CERTS"] = str(bundle)
        with_bundle = subprocess.run(["node", "-e", script], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(with_bundle.returncode, 0, with_bundle.stderr)

    def test_doctor_reports_inspection_and_next_step(self) -> None:
        with mock.patch.object(proxycert, "system_store", lambda bundle: [der(self.pki["ca"])]), \
                mock.patch.object(proxycert, "public_roots", lambda: [der(self.pki["other"])]), \
                mock.patch("sys.stdout") as out:
            code = proxycert.main(["doctor", "--host", self.target, "--timeout", "5"])
        printed = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertEqual(code, 1)
        self.assertIn("TLS inspection detected", printed)
        self.assertIn("proxycert fix", printed)

    def test_doctor_explains_unknown_root(self) -> None:
        with mock.patch.object(proxycert, "system_store", lambda bundle: []), \
                mock.patch.object(proxycert, "public_roots", lambda: [der(self.pki["other"])]), \
                mock.patch("sys.stdout") as out:
            code = proxycert.main(["doctor", "--host", self.target, "--timeout", "5"])
        printed = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertEqual(code, 1)
        self.assertIn("--add company-root.crt", printed)


def socket_check(target: str, ctx: ssl.SSLContext) -> None:
    host, port = proxycert.split_host(target)
    with socket.create_connection((host, port), timeout=5) as s:
        with ctx.wrap_socket(s, server_hostname=host):
            pass


if __name__ == "__main__":
    unittest.main()
