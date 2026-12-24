"""A device for the sync and unlock tests: real HTTP, real vault crypto, no shortcuts into the server."""
import base64
import hashlib
import json
import os
import shutil
import socket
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


class Server:
    def __init__(self, root, github_url, data_dir=None, env=None):
        self.root, self.github_url = Path(root), github_url
        self.data_dir = Path(data_dir or tempfile.mkdtemp(prefix="au1_test_"))
        self.extra_env = dict(env or {})
        self.log_path = self.data_dir.parent / f"{self.data_dir.name}.log"
        self.start()

    def start(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET")}
        env.update(AU1_DATA_DIR=str(self.data_dir), AU1_FAKE_GITHUB=self.github_url, PORT=str(self.port),
                   PYTHONUNBUFFERED="1", **self.extra_env)
        self.log = open(self.log_path, "ab")
        self.proc = subprocess.Popen([sys.executable, str(SUPPORT / "serve.py"), str(self.root)],
                                     env=env, stdout=self.log, stderr=self.log)
        self.url = f"http://127.0.0.1:{self.port}"
        for _ in range(100):
            try:
                if request(self.url, "GET", "/api/vault/status", timeout=1)[0] == 200:
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError(f"server did not start: {self.log_path.read_text()[-2000:]}")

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
        shutil.rmtree(self.data_dir, ignore_errors=True)
        self.log_path.unlink(missing_ok=True)


def encrypt(vault, key, salt, iterations=ITERATIONS):
    iv = os.urandom(12)
    sealed = AESGCM(key).encrypt(iv, json.dumps(vault).encode(), AAD)
    return {
        "version": 1, "format": "au1password-vault-v1",
        "kdf": {"algorithm": "PBKDF2-HMAC-SHA256", "salt_base64": b64(salt), "iterations": iterations},
        "cipher": {"algorithm": "AES-256-GCM", "iv_base64": b64(iv), "tag_base64": b64(sealed[-16:])},
        "ciphertext_base64": b64(sealed[:-16]),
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
        return request(self.server.url, method, path, body, self.token)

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
            return 422, {"code": "remote_corrupt", "error": "client could not decrypt the cloud file"}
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


class Checks:
    """Runs named checks and prints one line each. Exits non-zero when any failed."""

    def __init__(self, title):
        self.title, self.results = title, []
        print(f"\n=== {title} ===")

    def run(self, name, fn, *args):
        try:
            fn(*args)
            self.results.append((name, None))
            print(f"  PASS  {name}", flush=True)
        except Exception as err:
            self.results.append((name, err))
            print(f"  FAIL  {name}\n        {type(err).__name__}: {str(err)[:400]}", flush=True)

    def finish(self):
        failed = [n for n, e in self.results if e]
        print(f"\n{self.title}: {len(self.results) - len(failed)} passed, {len(failed)} failed")
        return 1 if failed else 0
