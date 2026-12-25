"""A device for the sync and unlock tests: real HTTP, real vault crypto, no shortcuts into the server."""
import base64
import hashlib
import json
import multiprocessing
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SUPPORT = Path(__file__).resolve().parent
ITERATIONS = 100_000
AAD = b"au1password-vault-v1"
b64 = lambda raw: base64.b64encode(raw).decode()
unb64 = base64.b64decode


def request(base, method, path, body=None, token=None, headers=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method, headers=dict(headers or {}))
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as err:
        status, raw = err.code, err.read()
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, {"raw": raw.decode("utf-8", "replace")}


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Server:
    running = []

    def __init__(self, root, github_url, data_dir=None, env=None, copy_of=None, database_proxy=None, public_host=None):
        """copy_of starts a second machine from a stopped server's data. AU1_TEST_PG=<admin url> uses PostgreSQL.

        public_host is the name devices ask for, as they do when the server runs behind a hosting provider.
        """
        self.root, self.github_url = Path(root), github_url
        self.data_dir = Path(data_dir or tempfile.mkdtemp(prefix="au1_test_"))
        self.extra_env = dict(env or {})
        self.database_url, self.database_proxy = None, database_proxy
        self.headers = {"Host": public_host} if public_host else {}
        if copy_of:
            shutil.copytree(copy_of.data_dir, self.data_dir, dirs_exist_ok=True)
        if os.environ.get("AU1_TEST_PG"):
            self.database = self.data_dir.name.lower()
            self.admin(f"CREATE DATABASE {self.database}" + (f" TEMPLATE {copy_of.database}" if copy_of else ""))
            self.database_url = os.environ["AU1_TEST_PG"].rsplit("/", 1)[0] + "/" + self.database
        self.log_path = self.data_dir.parent / f"{self.data_dir.name}.log"
        self.start()
        Server.running.append(self)

    @staticmethod
    def admin(sql):
        import psycopg2
        conn = psycopg2.connect(os.environ["AU1_TEST_PG"])
        conn.autocommit = True
        conn.cursor().execute(sql)
        conn.close()

    def query(self, sql):
        if self.database_url:
            import psycopg2
            conn = psycopg2.connect(self.database_url)
        else:
            conn = sqlite3.connect(self.data_dir / "au1password.db")
        try:
            cursor = conn.cursor()
            cursor.execute(sql)
            conn.commit()
            return cursor.fetchall() if cursor.description else []
        finally:
            conn.close()

    def start(self):
        """Another test can take the free port before this server does. Then the server exits, and a new port is tried."""
        for _ in range(5):
            if self._start_on(free_port()):
                return
        raise RuntimeError(f"server did not start: {self.log_path.read_text()[-2000:]}")

    def _start_on(self, port):
        env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET")}
        env.update(AU1_DATA_DIR=str(self.data_dir), AU1_FAKE_GITHUB=self.github_url, PORT=str(port),
                   PYTHONUNBUFFERED="1", **self.extra_env)
        if self.database_url:
            env["DATABASE_URL"] = self.database_proxy.url(self.database_url) if self.database_proxy else self.database_url
        self.log = open(self.log_path, "ab")
        written = self.log_path.stat().st_size
        self.proc = subprocess.Popen([sys.executable, str(SUPPORT / "serve.py"), str(self.root)],
                                     env=env, stdout=self.log, stderr=self.log)
        self.port, self.url = port, f"http://127.0.0.1:{port}"
        deadline = time.time() + 20
        while time.time() < deadline and self.proc.poll() is None:
            if b"server running on" in self.log_path.read_bytes()[written:]:
                return True
            time.sleep(0.05)
        self.stop()
        return False

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)
        self.log.close()

    def restart(self):
        self.stop()
        self.start()

    def cleanup(self):
        if self.proc.poll() is None:
            self.stop()
        if self.database_url:
            self.admin(f"DROP DATABASE {self.database} WITH (FORCE)")
        shutil.rmtree(self.data_dir, ignore_errors=True)
        self.log_path.unlink(missing_ok=True)


def seal(plain, key):
    iv = os.urandom(12)
    sealed = AESGCM(key).encrypt(iv, plain, AAD)
    return {"cipher": {"algorithm": "AES-256-GCM", "iv_base64": b64(iv), "tag_base64": b64(sealed[-16:])}, "ciphertext_base64": b64(sealed[:-16])}


def encrypt(vault, key, salt, iterations=ITERATIONS):
    return {
        "version": 1, "format": "au1password-vault-v1",
        "kdf": {"algorithm": "PBKDF2-HMAC-SHA256", "salt_base64": b64(salt), "iterations": iterations},
        **seal(json.dumps(vault).encode(), key),
        "meta": {"last_modified": int(time.time()), "item_count": len(vault.get("items", []))},
    }


def decrypt(envelope, key):
    sealed = unb64(envelope["ciphertext_base64"]) + unb64(envelope["cipher"]["tag_base64"])
    return json.loads(AESGCM(key).decrypt(unb64(envelope["cipher"]["iv_base64"]), sealed, AAD))


def item(item_id, title, **extra):
    return {"id": item_id, "type": "login", "title": title, "updated_at": int(time.time()), **extra}


class Device:
    """One signed-in client. Two Devices with the same credentials are two machines on one account."""

    def __init__(self, server, username, password="correct horse battery staple"):
        self.server, self.username, self.password = server, username, password
        self.token = self.account_id = None

    def call(self, method, path, body=None):
        return request(self.server.url, method, path, body, self.token, self.server.headers)

    def derive(self, salt, iterations=ITERATIONS):
        return hashlib.pbkdf2_hmac("sha256", self.password.encode(), salt, iterations, dklen=32)

    def register(self, items=()):
        auth_salt, vault_salt = os.urandom(32), os.urandom(32)
        self.key, self.salt = self.derive(vault_salt), vault_salt
        st, res = self.call("POST", "/api/auth/zk/register", {
            "username": self.username, "auth_salt_base64": b64(auth_salt), "auth_proof_base64": b64(self.derive(auth_salt)),
            "kdf_iterations": ITERATIONS, "envelope": encrypt({"version": 1, "items": list(items), "folders": []}, self.key, vault_salt)})
        assert st == 200, f"register {self.username}: {st} {res}"
        self.token, self.account_id = res["token"], res["account_id"]
        return self

    def proof(self):
        _, pre = self.call("POST", "/api/auth/zk/prelogin", {"username": self.username})
        return b64(self.derive(unb64(pre["auth_salt_base64"]), pre["kdf_iterations"]))

    def login(self, totp_code=None):
        body = {"username": self.username, "auth_proof_base64": self.proof()}
        if totp_code:
            body["totp_code"] = totp_code
        st, res = self.call("POST", "/api/auth/zk/login", body)
        assert st == 200, f"login {self.username}: {st} {res}"
        self.token, self.account_id = res.get("token"), res.get("account_id")
        self.login_response = res
        if self.token:
            env = self.blob()["envelope"]
            self.salt = unb64(env["kdf"]["salt_base64"])
            self.key = self.derive(self.salt, env["kdf"]["iterations"])
        return self

    def blob(self):
        st, res = self.call("GET", "/api/vault/blob")
        assert st == 200, f"blob: {st} {res}"
        return res

    def vault(self):
        return decrypt(self.blob()["envelope"], self.key)

    def titles(self):
        return sorted(i["title"] for i in self.vault()["items"])

    def save(self, items, extra=None):
        before = self.blob()
        env = encrypt({"version": 1, "items": list(items), "folders": [], **(extra or {})}, self.key, self.salt,
                      before["envelope"]["kdf"]["iterations"])
        st, res = self.call("PUT", "/api/vault/blob", {"envelope": env, "expected_etag": before["etag"]})
        assert st == 200, f"save: {st} {res}"
        return env

    def connect(self, github_token, repo="vault"):
        st, res = self.call("POST", "/api/sync/github/create-repo", {"token": github_token, "repo_name": repo})
        assert st == 200, f"connect: {st} {res}"
        return res

    def settings(self, **values):
        st, res = self.call("POST", "/api/sync/config", values)
        assert st == 200, f"sync config: {st} {res}"

    def status(self):
        st, res = self.call("GET", "/api/sync/status")
        assert st == 200, f"status: {st} {res}"
        return res

    def push(self, **body):
        return self.call("POST", "/api/sync/push", body)

    def pull(self, **body):
        """Pull the way a real client does: whatever the server hands back is opened with the vault key first."""
        st, res = self.call("POST", "/api/sync/pull", body)
        if st != 200 or res.get("status") != "ready":
            return st, res
        try:
            remote = decrypt(res["envelope"], self.key)
        except Exception:
            self.call("POST", "/api/sync/unreadable", {"revision": res["revision"]})
            return 422, {"code": "remote_unreadable", "error": "client could not decrypt the cloud file"}
        envelope = res["envelope"]
        if res["mode"] == "merge":
            local = self.vault()
            by_id = {i["id"]: i for i in remote["items"]}
            for it in local["items"]:
                if it["id"] not in by_id or it["updated_at"] > by_id[it["id"]]["updated_at"]:
                    by_id[it["id"]] = it
            envelope = encrypt({**remote, "items": list(by_id.values())}, self.key, self.salt, envelope["kdf"]["iterations"])
        st, done = self.call("POST", "/api/sync/commit", {
            "envelope": envelope, "expected_etag": res["expected_etag"], "revision": res["revision"]})
        return st, {**res, **done}


def eventually(check, timeout=8.0, every=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if check():
            return True
        time.sleep(every)
    return bool(check())


def run_checks(title, checks, jobs=6):
    """Run (name, function) pairs, each in its own process, and print one line per check. Returns an exit code."""
    print(f"\n=== {title} ===", flush=True)
    failed = 0
    with multiprocessing.get_context("fork").Pool(jobs, maxtasksperchild=1) as pool:
        for name, error in pool.imap(_run_check, checks):
            failed += bool(error)
            print(f"  FAIL  {name}\n        {error}" if error else f"  PASS  {name}", flush=True)
    print(f"\n{title}: {len(checks) - failed} passed, {failed} failed")
    return 1 if failed else 0


def _run_check(check):
    name, fn = check
    try:
        fn()
        return name, None
    except Exception as err:
        return name, f"{type(err).__name__}: {str(err)[:400]}"
    finally:
        while Server.running:
            Server.running.pop().cleanup()
