#!/usr/bin/env python3
"""
Au1Password Item #32 Path A QA Suite:
Pure Legacy Crypto Helpers, Offline Local CLI Migration Engine,
Backup/Rollback Atomicity, Node WebCrypto Recovery Interop & Security Boundaries.
"""
import base64
import contextlib
import hashlib
import importlib
import io
import json
import os
import pty
import re
import secrets
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest.mock as mock
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


def _derive_raw(password: str, salt: bytes, iterations: int) -> bytes:
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    ).derive(password.encode("utf-8"))


def _make_legacy_envelope(
    vault_obj: dict,
    password: str,
    *,
    fmt: str = "otter-vault-v1",
    aad: bytes | None = None,
    iterations: int = 250_000,
    salt: bytes | None = None,
) -> tuple[dict, bytes]:
    salt = salt if salt is not None else os.urandom(32)
    key = _derive_raw(password, salt, iterations)
    iv = os.urandom(12)
    aad_bytes = aad if aad is not None else fmt.encode("ascii")
    ct_tag = AESGCM(key).encrypt(iv, json.dumps(vault_obj).encode("utf-8"), aad_bytes)
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    env = {
        "version": 1,
        "format": fmt,
        "kdf": {
            "algorithm": "PBKDF2-HMAC-SHA256",
            "salt_base64": base64.b64encode(salt).decode("ascii"),
            "iterations": iterations,
        },
        "cipher": {
            "algorithm": "AES-256-GCM",
            "iv_base64": base64.b64encode(iv).decode("ascii"),
            "tag_base64": base64.b64encode(tag).decode("ascii"),
        },
        "ciphertext_base64": base64.b64encode(ct).decode("ascii"),
        "meta": {
            "last_modified": int(time.time()),
            "item_count": len(vault_obj.get("items", [])),
        },
    }
    return env, salt


def _totp_now(secret: str) -> str:
    clean = secret.strip().replace(" ", "").upper()
    clean += "=" * ((8 - len(clean) % 8) % 8)
    key = base64.b32decode(clean, casefold=True)
    counter = struct.pack(">Q", int(time.time() // 30))
    import hmac as _hmac

    digest = _hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[19] & 0x0F
    val = (
        ((digest[offset] & 0x7F) << 24)
        | ((digest[offset + 1] & 0xFF) << 16)
        | ((digest[offset + 2] & 0xFF) << 8)
        | (digest[offset + 3] & 0xFF)
    ) % 1_000_000
    return f"{val:06d}"


def _http_json(url: str, method: str = "GET", payload=None, headers=None):
    hdrs = {"Content-Type": "application/json"} if payload is not None else {}
    if headers:
        hdrs.update(headers)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8")
        try:
            return he.code, json.loads(raw) if raw else {}
        except Exception:
            return he.code, {"error": raw}


def _start_server(data_dir: str):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = os.environ.copy()
    env["AU1_DATA_DIR"] = data_dir
    env["PORT"] = str(port)
    proc = subprocess.Popen(
        [sys.executable, str(ROOT_DIR / "app" / "server.py"), "--headless"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base_url = f"http://127.0.0.1:{port}"
    for _ in range(80):
        try:
            st, _ = _http_json(f"{base_url}/api/vault/status")
            if st == 200:
                return proc, base_url
        except Exception:
            time.sleep(0.1)
    proc.terminate()
    raise RuntimeError("Isolated server failed to start")


def _stop_server(proc):
    if proc:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


def _create_item29_sqlite_db(db_path: Path):
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY COLLATE NOCASE,
                salt TEXT,
                envelope TEXT,
                created_at REAL,
                updated_at REAL,
                totp_secret TEXT,
                totp_enabled INTEGER DEFAULT 0,
                auth_salt TEXT,
                auth_verifier TEXT,
                account_id TEXT,
                account_version INTEGER NOT NULL DEFAULT 1,
                migration_verified INTEGER NOT NULL DEFAULT 0,
                recovery_generation INTEGER NOT NULL DEFAULT 0,
                recovery_key_id TEXT,
                recovery_public_key TEXT,
                recovery_wrapper_json TEXT,
                backup_generation INTEGER NOT NULL DEFAULT 0,
                backup_active_set_id TEXT
            )
            """
        )
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_account_id_unique ON users (account_id)")
        conn.commit()


def _copy_sqlite_db(src_db: Path, dst_db: Path):
    with contextlib.closing(sqlite3.connect(src_db)) as src_conn:
        with contextlib.closing(sqlite3.connect(dst_db)) as dst_conn:
            src_conn.backup(dst_conn)
            dst_conn.commit()


def _run_cli_with_fd(args: list[str], password: str | None = None, *, entrypoint: str = "module") -> subprocess.CompletedProcess:
    if entrypoint == "module":
        cmd = [sys.executable, "-m", "app.migrate_legacy", *args]
    elif entrypoint == "script":
        cmd = [sys.executable, str(ROOT_DIR / "scripts" / "migrate_legacy_zk.py"), *args]
    else:
        cmd = [sys.executable, str(ROOT_DIR / "app" / "migrate_legacy.py"), *args]

    if password is None:
        return subprocess.run(cmd, cwd=str(ROOT_DIR), capture_output=True, text=True, timeout=30)

    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, (password + "\n").encode("utf-8"))
        os.close(w_fd)
        w_fd = -1
        replaced_args = [str(r_fd) if a == "__PASS_FD__" else a for a in cmd]
        return subprocess.run(
            replaced_args,
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            pass_fds=(r_fd,),
            timeout=30,
        )
    finally:
        if w_fd >= 0:
            os.close(w_fd)
        os.close(r_fd)


def _node_verify_recovery(recovery_key_str: str, account_id: str, wrapper: dict, envelope: dict) -> dict:
    script = r"""
const path = require("node:path");
const fs = require("node:fs");
const Au1Crypto = require(path.resolve(process.cwd(), "extension/scripts/crypto.js"));
(async () => {
  const payload = JSON.parse(fs.readFileSync(0, "utf8"));
  const parsedKey = await Au1Crypto.parseRecoveryKeyString(payload.recovery_key);
  const unwrapped = await Au1Crypto.unwrapVaultKeyWithRecovery({
    scalarBytes: parsedKey.scalarBytes,
    accountId: payload.account_id,
    wrapper: payload.wrapper
  });
  const dec = await Au1Crypto.decryptVaultEnvelope(payload.envelope, unwrapped.vaultKey);
  let signature = null;
  if (payload.challenge_b64u) {
    signature = await Au1Crypto.signChallengeBase64Url(parsedKey.privateKey, payload.challenge_b64u);
  }
  process.stdout.write(JSON.stringify({
    ok: true,
    publicKeyB64u: parsedKey.publicKeyB64u,
    rawVaultKeyB64: unwrapped.rawVaultKeyB64,
    vault: dec.vault,
    signature
  }));
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"""
    proc = subprocess.run(
        ["node", "-e", script],
        cwd=str(ROOT_DIR),
        input=json.dumps({
            "recovery_key": recovery_key_str,
            "account_id": account_id,
            "wrapper": wrapper,
            "envelope": envelope,
        }),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"Node Au1Crypto verification failed: {proc.stderr}"
    return json.loads(proc.stdout)


def _node_sign_challenge(recovery_key_str: str, challenge_message_b64u: str) -> str:
    script = r"""
const path = require("node:path");
const fs = require("node:fs");
const Au1Crypto = require(path.resolve(process.cwd(), "extension/scripts/crypto.js"));
(async () => {
  const payload = JSON.parse(fs.readFileSync(0, "utf8"));
  const parsedKey = await Au1Crypto.parseRecoveryKeyString(payload.recovery_key);
  const signature = await Au1Crypto.signChallengeBase64Url(parsedKey.privateKey, payload.message_b64u);
  process.stdout.write(JSON.stringify({ signature }));
})().catch((err) => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
"""
    proc = subprocess.run(
        ["node", "-e", script],
        cwd=str(ROOT_DIR),
        input=json.dumps({
            "recovery_key": recovery_key_str,
            "message_b64u": challenge_message_b64u,
        }),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"Node Au1Crypto signing failed: {proc.stderr}"
    return json.loads(proc.stdout)["signature"]


class _FakePgCursor:
    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn
        self._cur = None
        self.rowcount = -1

    def _translate_sql(self, sql: str) -> str:
        # Remove PostgreSQL-only FOR UPDATE clause and translate %s placeholders to ?
        translated = re.sub(r"\s+FOR\s+UPDATE\b", "", sql, flags=re.IGNORECASE)
        translated = translated.replace("%s", "?")
        return translated

    def execute(self, sql: str, params=()):
        norm = " ".join(sql.strip().split())
        if "information_schema.columns" in norm.lower():
            rows = self._conn.execute("PRAGMA table_info(users)").fetchall()
            self._cur = iter([(r[1],) for r in rows])
            self.rowcount = len(rows)
            return self
        if norm.upper() in ("BEGIN", "COMMIT", "ROLLBACK"):
            self._conn.execute(norm.upper())
            self._cur = iter([])
            self.rowcount = -1
            return self
        if norm.upper().startswith("ALTER TABLE USERS ADD COLUMN IF NOT EXISTS"):
            col_spec = norm[len("ALTER TABLE users ADD COLUMN IF NOT EXISTS "):]
            col_name = col_spec.split()[0]
            existing = {r[1].lower() for r in self._conn.execute("PRAGMA table_info(users)").fetchall()}
            if col_name.lower() in existing:
                self._cur = iter([])
                self.rowcount = 0
                return self
            sql_sqlite = f"ALTER TABLE users ADD COLUMN {col_spec}"
            self._conn.execute(sql_sqlite)
            self._cur = iter([])
            self.rowcount = 0
            return self

        translated = self._translate_sql(sql)
        cur = self._conn.execute(translated, tuple(params))
        self.rowcount = cur.rowcount
        self._cur = cur
        return self

    def fetchone(self):
        if self._cur is None:
            return None
        try:
            return next(self._cur) if isinstance(self._cur, type(iter([]))) else self._cur.fetchone()
        except StopIteration:
            return None

    def fetchall(self):
        if self._cur is None:
            return []
        return list(self._cur) if isinstance(self._cur, type(iter([]))) else self._cur.fetchall()


class _FakePgConnection:
    def __init__(self, db_path: Path):
        self._conn = sqlite3.connect(db_path, isolation_level=None)
        self.autocommit = False

    def cursor(self):
        return _FakePgCursor(self._conn)

    def commit(self):
        if self._conn.in_transaction:
            self._conn.execute("COMMIT")

    def rollback(self):
        if self._conn.in_transaction:
            self._conn.execute("ROLLBACK")

    def close(self):
        self._conn.close()


def run_tests():
    passed = 0
    failed = 0
    errors = []

    def log_test(name, success, err=None):
        nonlocal passed, failed
        if success:
            passed += 1
            print(f"  \033[32m✔ PASS\033[0m: {name}")
        else:
            failed += 1
            print(f"  \033[31m✖ FAIL\033[0m: {name}")
            if err:
                print(f"    \033[33mError\033[0m: {err}")
                errors.append((name, err))

    print("\n\033[1;36m=== Item #32 Path A Legacy Migration & Crypto QA Tests ===\033[0m")

    # 1. Pure app/legacy_crypto.py isolation, helpers, recovery wrap & Rust normalization
    try:
        phantom_dir = Path(tempfile.mkdtemp(prefix="au1_iso_parent_"))
        shutil.rmtree(phantom_dir)
        iso_env = os.environ.copy()
        iso_env["AU1_DATA_DIR"] = str(phantom_dir)
        iso_probe = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys, app.legacy_crypto, app.migrate_legacy; "
                "assert 'app.server' not in sys.modules, 'server imported unexpectedly'; "
                "print('OK')",
            ],
            cwd=str(ROOT_DIR),
            env=iso_env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert iso_probe.returncode == 0 and "OK" in iso_probe.stdout, iso_probe.stderr
        assert not phantom_dir.exists(), "Importing legacy_crypto/migrate_legacy created AU1_DATA_DIR!"

        from app.legacy_crypto import (
            build_auth_verifier,
            build_recovery_wrap_aad,
            canonical_envelope_sha256,
            compute_envelope_etag,
            decrypt_vault,
            derive_key,
            encrypt_vault,
            generate_recovery_keypair_and_wrapper,
            normalize_legacy_vault_payload,
            validate_encrypted_envelope,
            verify_auth_proof,
        )
        from app.recovery import validate_p256_public_key, validate_recovery_wrapper

        pw = "CryptoTestMaster!2026"
        sample_vault = {"version": 1, "items": [{"id": "i1", "title": "Email", "password": "pw"}], "folders": ["Personal"]}

        # Legacy otter-vault-v1 with otter-vault-v1 AAD and 250k iters (even if metadata claims 150k)
        leg_env, _ = _make_legacy_envelope(sample_vault, pw, fmt="otter-vault-v1", aad=b"otter-vault-v1", iterations=250_000)
        validate_encrypted_envelope(leg_env, allow_legacy_format=True)
        try:
            validate_encrypted_envelope(leg_env, allow_legacy_format=False)
            raise AssertionError("Expected otter-vault-v1 rejected when allow_legacy_format=False")
        except ValueError:
            pass
        leg_env_mismatch = json.loads(json.dumps(leg_env))
        leg_env_mismatch["kdf"]["iterations"] = 150_000
        dec_v, _, _ = decrypt_vault(leg_env_mismatch, password=pw)
        assert dec_v["items"][0]["title"] == "Email"

        # Verify auth verifier + proof
        auth_salt = os.urandom(32)
        k_auth = derive_key(pw, auth_salt, 100_000)
        verifier = build_auth_verifier(k_auth)
        assert verify_auth_proof(k_auth, verifier) is True
        assert verify_auth_proof(os.urandom(32), verifier) is False

        # Canonical sha256 & etag
        assert canonical_envelope_sha256(leg_env) == compute_envelope_etag(leg_env)

        # Recovery keypair + wrapper + Node interop
        acct_id = str(uuid.uuid4())
        new_env, k_vault, _ = encrypt_vault(sample_vault, password=pw, iterations=120_000)
        rk_str, pub_b64u, wrapper = generate_recovery_keypair_and_wrapper(acct_id, k_vault, generation=1)
        assert rk_str.startswith("au1rk1_")
        validate_p256_public_key(pub_b64u)
        validate_recovery_wrapper(wrapper, 1)
        aad_bytes = build_recovery_wrap_aad(acct_id, wrapper)
        assert list(json.loads(aad_bytes.decode("utf-8")).keys()) == [
            "format", "version", "account_id", "key_id", "generation",
            "vault_key_id", "vault_format", "kdf_algorithm", "wrap_algorithm",
            "salt_base64", "iv_base64",
        ]
        node_res = _node_verify_recovery(rk_str, acct_id, wrapper, new_env)
        assert node_res["publicKeyB64u"] == pub_b64u
        assert node_res["rawVaultKeyB64"] == base64.b64encode(k_vault).decode("ascii")
        assert node_res["vault"]["items"][0]["title"] == "Email"

        # Normalize Rust otter-cli items + strip prototype pollution
        rust_vault = {
            "version": 1,
            "__proto__": {"polluted": True},
            "constructor": "evil",
            "items": [
                {
                    "id": "11111111-1111-4111-8111-111111111111",
                    "title": "Rust Login",
                    "tags": ["work"],
                    "notes": "Extra note",
                    "prototype": {"bad": 1},
                    "payload": {
                        "kind": "login",
                        "data": {
                            "username": "alice@rust",
                            "password": "RustSecret!1",
                            "url": "https://rust.example",
                            "totp_secret": "JBSWY3DPEHPK3PXP",
                        },
                    },
                    "created_at": "2026-01-02T03:04:05Z",
                    "updated_at": "2026-01-02T03:05:05Z",
                },
                {
                    "id": "22222222-2222-4222-8222-222222222222",
                    "title": "Rust Note",
                    "tags": [],
                    "notes": None,
                    "payload": {"kind": "note", "data": {"content": "Secret note body"}},
                    "created_at": "2026-01-02T03:04:05Z",
                    "updated_at": "2026-01-02T03:04:05Z",
                },
                {
                    "id": "33333333-3333-4333-8333-333333333333",
                    "title": "Rust Image",
                    "tags": ["id"],
                    "notes": None,
                    "payload": {
                        "kind": "image",
                        "data": {
                            "filename": "scan.png",
                            "mime_type": "image/png",
                            "dimensions": "640x480",
                            "data_base64": base64.b64encode(b"PNGDATA").decode("ascii"),
                            "checksum_sha256": "abc123",
                        },
                    },
                    "created_at": "2026-01-02T03:04:05Z",
                    "updated_at": "2026-01-02T03:04:05Z",
                },
                {
                    "id": "44444444-4444-4444-8444-444444444444",
                    "title": "Rust File",
                    "tags": [],
                    "notes": None,
                    "payload": {
                        "kind": "file",
                        "data": {
                            "filename": "key.pem",
                            "mime_type": "application/x-pem-file",
                            "size_bytes": 7,
                            "data_base64": base64.b64encode(b"PEMDATA").decode("ascii"),
                            "checksum_sha256": "def456",
                        },
                    },
                    "created_at": "2026-01-02T03:04:05Z",
                    "updated_at": "2026-01-02T03:04:05Z",
                },
            ],
            "created_at": "2026-01-02T03:04:05Z",
            "updated_at": "2026-01-02T03:05:05Z",
        }
        norm = normalize_legacy_vault_payload(rust_vault)
        assert "__proto__" not in norm and "constructor" not in norm
        assert isinstance(norm["created_at"], int) and isinstance(norm["updated_at"], int)
        assert norm["items"][0]["type"] == "login"
        assert norm["items"][0]["username"] == "alice@rust"
        assert norm["items"][0]["password"] == "RustSecret!1"
        assert norm["items"][0]["totp"] == "JBSWY3DPEHPK3PXP"
        assert "payload" not in norm["items"][0] and "prototype" not in norm["items"][0]
        assert norm["items"][1]["type"] == "note" and norm["items"][1]["notes"] == "Secret note body"
        assert norm["items"][2]["attachments"][0]["name"] == "scan.png"
        assert norm["items"][2]["attachments"][0]["data"].startswith("data:image/png;base64,")
        assert norm["items"][3]["attachments"][0]["name"] == "key.pem"
        assert norm["items"][3]["attachments"][0]["size"] == 7
        assert normalize_legacy_vault_payload(norm) == norm, "Normalization must be idempotent"

        log_test("legacy_crypto: zero import side-effects, crypto helpers, recovery wrap & Rust normalization", True)
    except Exception as e:
        log_test("legacy_crypto unit & interop", False, str(e))

    # 2. Acceptance Test 1: Inventory (--inspect --json) & Passwordless Export (--export-legacy)
    tmp_t1 = Path(tempfile.mkdtemp(prefix="au1_mig_t1_"))
    try:
        db_t1 = tmp_t1 / "au1password.db"
        _create_item29_sqlite_db(db_t1)

        pre_zk_pw = "PreZkSecret!11"
        pre_zk_vault = {
            "version": 1,
            "items": [{"id": "leg1", "title": "LegacyBank", "type": "login", "username": "alice", "password": "BankSecret!99"}],
            "folders": ["Personal", "Finance"],
            "created_at": 1732000000,
            "updated_at": 1732500000,
        }
        pre_zk_env, pre_zk_salt = _make_legacy_envelope(pre_zk_vault, pre_zk_pw, fmt="otter-vault-v1", aad=b"otter-vault-v1", iterations=250_000)

        pwful_pw = "PwfulSecret!22"
        pwful_env, pwful_salt = _make_legacy_envelope({"version": 1, "items": [{"id": "p1", "title": "PwfulItem"}]}, pwful_pw, fmt="au1password-vault-v1", iterations=250_000)
        pwful_auth_salt = os.urandom(32)
        pwful_auth_ver = build_auth_verifier(derive_key(pwful_pw, pwful_auth_salt, 250_000))

        part_env, part_salt = _make_legacy_envelope({"version": 1, "items": []}, "PartialPass!33", fmt="au1password-vault-v1", iterations=250_000)

        zk_pw = "NativeZkPass!44"
        zk_env, zk_salt, _ = (lambda e, k, s: (e, s, k))(*encrypt_vault({"version": 1, "items": [{"id": "z1", "title": "NativeItem"}]}, password=zk_pw, iterations=600_000))
        zk_auth_salt = os.urandom(32)
        zk_auth_ver = build_auth_verifier(derive_key(zk_pw, zk_auth_salt, 600_000))

        now_ts = time.time()
        with contextlib.closing(sqlite3.connect(db_t1)) as conn:
            conn.execute(
                "INSERT INTO users (username, salt, envelope, created_at, updated_at, totp_secret, totp_enabled, auth_salt, auth_verifier, account_id, migration_verified) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, 0)",
                ("legacy_pre_zk", pre_zk_salt, json.dumps(pre_zk_env), 1732000000.0, 1732500000.0, "JBSWY3DPEHPK3PXP", 1),
            )
            conn.execute(
                "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier, account_id, migration_verified) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0)",
                ("legacy_passwordful", pwful_salt, json.dumps(pwful_env), now_ts, now_ts, base64.b64encode(pwful_auth_salt).decode("ascii"), pwful_auth_ver),
            )
            conn.execute(
                "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier, account_id, migration_verified) "
                "VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, 0)",
                ("legacy_partial", base64.b64encode(part_salt).decode("ascii"), json.dumps(part_env), now_ts, now_ts, str(uuid.uuid4())),
            )
            conn.execute(
                "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier, account_id, migration_verified) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
                ("zk_native", base64.b64encode(zk_salt).decode("ascii"), json.dumps(zk_env), now_ts, now_ts, base64.b64encode(zk_auth_salt).decode("ascii"), zk_auth_ver, str(uuid.uuid4())),
            )
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

        # Single-user Rust vault.enc + config.json with client_secret
        rust_su_vault = {
            "version": 1,
            "items": [{
                "id": "550e8400-e29b-41d4-a716-446655440000",
                "title": "SingleUserRust",
                "tags": ["cli"],
                "notes": None,
                "payload": {"kind": "login", "data": {"username": "su", "password": "SuPass!1", "url": None, "totp_secret": None}},
                "created_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            }],
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-01-01T00:00:00Z",
        }
        rust_su_env, _ = _make_legacy_envelope(rust_su_vault, "RustSuPass!99", fmt="otter-vault-v1", aad=b"otter-vault-v1", iterations=250_000)
        (tmp_t1 / "vault.enc").write_text(json.dumps(rust_su_env), encoding="utf-8")
        (tmp_t1 / "config.json").write_text(json.dumps({
            "gdrive": {"client_secret": "GDRIVE_SECRET_DO_NOT_LEAK"},
            "security": {"kdf_iterations": 250000},
            "vault": {"file_path": str(tmp_t1 / "vault.enc")},
        }), encoding="utf-8")

        wal_t1 = Path(f"{db_t1}-wal")
        mtime_before = db_t1.stat().st_mtime_ns
        wal_before = (wal_t1.exists(), wal_t1.stat().st_mtime_ns if wal_t1.exists() else None)
        time.sleep(0.05)

        res_ins = _run_cli_with_fd(["--data-dir", str(tmp_t1), "--inspect", "--json"])
        assert res_ins.returncode == 0, f"--inspect failed: {res_ins.stderr}"
        ins_data = json.loads(res_ins.stdout)
        assert ins_data["database"]["counts"]["legacy_pre_zk"] == 1
        assert ins_data["database"]["counts"]["legacy_passwordful"] == 1
        assert ins_data["database"]["counts"]["legacy_partial"] == 1
        assert ins_data["database"]["counts"]["zk_native"] == 1
        assert ins_data["database"]["counts"]["total_users"] == 4
        assert ins_data["database"]["counts"]["legacy_total"] == 3
        u_pre = next(u for u in ins_data["database"]["users"] if u["username"] == "legacy_pre_zk")
        assert u_pre["salt_storage"] == "blob_bytes"
        assert u_pre["totp_enabled"] is True
        assert u_pre["envelope_format"] == "otter-vault-v1"
        assert u_pre["kdf_iterations"] == 250000
        assert ins_data["single_user"]["envelope_format"] == "otter-vault-v1"

        # Zero secrets leaked
        combined_out = res_ins.stdout + res_ins.stderr
        for secret_val in ("JBSWY3DPEHPK3PXP", "GDRIVE_SECRET_DO_NOT_LEAK", pre_zk_env["ciphertext_base64"], pwful_auth_ver):
            assert secret_val not in combined_out, f"Secret leaked in --inspect output: {secret_val}"

        assert db_t1.stat().st_mtime_ns == mtime_before, "--inspect modified DB mtime!"
        wal_after = (wal_t1.exists(), wal_t1.stat().st_mtime_ns if wal_t1.exists() else None)
        assert wal_after == wal_before, "--inspect modified DB WAL state!"

        # Pre-Item-29 DB (missing modern columns) inspect works cleanly without altering DB
        pre29_db = tmp_t1 / "pre29.db"
        with contextlib.closing(sqlite3.connect(pre29_db)) as c29:
            c29.execute("CREATE TABLE users (username TEXT PRIMARY KEY COLLATE NOCASE, salt TEXT, envelope TEXT, created_at REAL, updated_at REAL)")
            c29.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?)", ("old_user", pre_zk_salt, json.dumps(pre_zk_env), 1700000000.0, 1700000000.0))
            c29.commit()
        pre29_mtime = pre29_db.stat().st_mtime_ns
        res_29 = _run_cli_with_fd(["--db-path", str(pre29_db), "--inspect", "--json"])
        assert res_29.returncode == 0
        assert json.loads(res_29.stdout)["database"]["counts"]["legacy_pre_zk"] == 1
        assert pre29_db.stat().st_mtime_ns == pre29_mtime

        # Verify DB untouched after export
        # (checked below after export)

        # Passwordless --export-legacy
        bundle_path = tmp_t1 / "legacy_pre_zk.au1legacy.json"
        res_exp = _run_cli_with_fd([
            "--data-dir", str(tmp_t1),
            "--export-legacy", "--username", "legacy_pre_zk", "--out", str(bundle_path),
        ])
        assert res_exp.returncode == 0, f"--export-legacy failed: {res_exp.stderr}"
        assert stat.S_IMODE(bundle_path.stat().st_mode) == 0o600
        bundle_txt = bundle_path.read_text(encoding="utf-8")
        assert "JBSWY3DPEHPK3PXP" not in bundle_txt
        assert "BankSecret!99" not in bundle_txt
        bundle = json.loads(bundle_txt)
        assert bundle["format"] == "au1password-legacy-export-v1"
        assert bundle["version"] == 1
        assert bundle["source"]["kind"] == "multi_user_db"
        assert bundle["source"]["legacy_username"] == "legacy_pre_zk"
        assert bundle["source"]["legacy_state"] == "legacy_pre_zk"
        assert bundle["source"]["had_totp_enabled"] is True
        assert "totp_secret" not in bundle["source"]
        assert bundle["integrity"]["envelope_sha256"] == canonical_envelope_sha256(bundle["envelope"])

        # Verify DB untouched after export
        assert db_t1.stat().st_mtime_ns == mtime_before
        with contextlib.closing(sqlite3.connect(db_t1)) as conn:
            row = conn.execute("SELECT account_id, migration_verified FROM users WHERE username = 'legacy_pre_zk'").fetchone()
            assert row == (None, 0)

        # --all-legacy exports only the 3 LEGACY_* rows
        exp_dir = tmp_t1 / "all_exports"
        res_all = _run_cli_with_fd([
            "--data-dir", str(tmp_t1),
            "--export-legacy", "--all-legacy", "--out-dir", str(exp_dir), "--json",
        ])
        assert res_all.returncode == 0, res_all.stderr
        exported_files = sorted(p.name for p in exp_dir.glob("*.au1legacy.json"))
        assert len(exported_files) == 3 and all("zk_native" not in fn for fn in exported_files), exported_files

        log_test("Acceptance Test 1: --inspect & passwordless --export-legacy (0o600, SHA-256, no secrets, DB untouched)", True)
    except Exception as e:
        log_test("Acceptance Test 1: Inventory & Passwordless Export", False, str(e))

    # 3. Acceptance Test 2a: In-place migration, backup, Node interop, live server, --reset-totp, idempotency & single-user Rust upgrade
    tmp_t2 = Path(tempfile.mkdtemp(prefix="au1_mig_t2_"))
    srv_proc = None
    try:
        _copy_sqlite_db(db_t1, tmp_t2 / "au1password.db")
        rk_file = tmp_t2 / "legacy_pre_zk.recovery.key"
        backup_dir = tmp_t2 / "backups"

        res_mig = _run_cli_with_fd(
            [
                "--data-dir", str(tmp_t2),
                "--migrate-in-place",
                "--username", "legacy_pre_zk",
                "--password-fd", "__PASS_FD__",
                "--enroll-recovery",
                "--recovery-key-out", str(rk_file),
                "--backup-dir", str(backup_dir),
                "--json",
            ],
            password=pre_zk_pw,
            entrypoint="script",  # Also verifies scripts/migrate_legacy_zk.py wrapper!
        )
        assert res_mig.returncode == 0, f"--migrate-in-place failed: {res_mig.stderr} {res_mig.stdout}"
        assert stat.S_IMODE(rk_file.stat().st_mode) == 0o600
        rk_str = rk_file.read_text(encoding="utf-8").strip()
        assert rk_str.startswith("au1rk1_")

        # Backup exists, 0o600, decrypts to original items
        bak_files = list(backup_dir.glob("au1password.db.pre_migrate_*.bak"))
        assert len(bak_files) == 1
        assert stat.S_IMODE(bak_files[0].stat().st_mode) == 0o600
        with contextlib.closing(sqlite3.connect(bak_files[0])) as bconn:
            b_env_str = bconn.execute("SELECT envelope FROM users WHERE username = 'legacy_pre_zk'").fetchone()[0]
        bak_dec, _, _ = decrypt_vault(json.loads(b_env_str), password=pre_zk_pw)
        assert bak_dec["items"][0]["title"] == "LegacyBank"

        # Check migrated DB row
        with contextlib.closing(sqlite3.connect(tmp_t2 / "au1password.db")) as conn:
            row = conn.execute(
                "SELECT salt, envelope, auth_salt, auth_verifier, account_id, migration_verified, "
                "recovery_generation, recovery_key_id, recovery_public_key, recovery_wrapper_json, "
                "totp_secret, totp_enabled FROM users WHERE username = 'legacy_pre_zk'"
            ).fetchone()
        salt_db, env_str, auth_salt_db, auth_ver_db, acct_id, mig_ver, rec_gen, rec_kid, rec_pub, rec_wrap_str, totp_sec, totp_en = row
        assert isinstance(salt_db, str)
        env_up = json.loads(env_str)
        assert env_up["format"] == "au1password-vault-v1"
        assert env_up["kdf"]["iterations"] == 600_000
        assert env_up["kdf"]["salt_base64"] == salt_db
        assert str(uuid.UUID(acct_id, version=4)) == acct_id
        assert mig_ver == 1
        assert rec_gen == 1 and rec_kid and rec_pub and rec_wrap_str
        assert totp_sec == "JBSWY3DPEHPK3PXP" and totp_en == 1
        wrapper = json.loads(rec_wrap_str)

        # Node Au1Crypto.unwrapVaultKeyWithRecovery interop proof
        node_unwrap = _node_verify_recovery(rk_str, acct_id, wrapper, env_up)
        assert node_unwrap["vault"]["items"][0]["password"] == "BankSecret!99"

        # Idempotent re-run exits 0 without modifying account_id or recovery_key_id
        res_idem = _run_cli_with_fd(
            [
                "--data-dir", str(tmp_t2),
                "--migrate-in-place",
                "--username", "legacy_pre_zk",
                "--password-fd", "__PASS_FD__",
                "--json",
            ],
            password=pre_zk_pw,
        )
        assert res_idem.returncode == 0, f"Idempotent re-run failed: {res_idem.stderr}"
        with contextlib.closing(sqlite3.connect(tmp_t2 / "au1password.db")) as conn:
            row2 = conn.execute("SELECT account_id, recovery_key_id FROM users WHERE username = 'legacy_pre_zk'").fetchone()
        assert row2 == (acct_id, rec_kid), "Idempotent re-run mutated account_id or recovery_key_id!"

        # Migrate legacy_passwordful with --reset-totp (after setting totp on it first)
        with contextlib.closing(sqlite3.connect(tmp_t2 / "au1password.db")) as conn:
            conn.execute("UPDATE users SET totp_secret = 'JBSWY3DPEHPK3PXP', totp_enabled = 1 WHERE username = 'legacy_passwordful'")
            conn.commit()
        res_reset = _run_cli_with_fd(
            [
                "--data-dir", str(tmp_t2),
                "--migrate-in-place",
                "--username", "legacy_passwordful",
                "--password-fd", "__PASS_FD__",
                "--reset-totp",
                "--backup-dir", str(backup_dir),
            ],
            password=pwful_pw,
        )
        assert res_reset.returncode == 0, res_reset.stderr
        with contextlib.closing(sqlite3.connect(tmp_t2 / "au1password.db")) as conn:
            trow = conn.execute("SELECT totp_secret, totp_enabled, migration_verified FROM users WHERE username = 'legacy_passwordful'").fetchone()
        assert trow == (None, 0, 1)

        # Migrate legacy_partial via --password-stdin (non-TTY pipe)
        res_partial = subprocess.run(
            [
                sys.executable, "-m", "app.migrate_legacy",
                "--data-dir", str(tmp_t2),
                "--migrate-in-place",
                "--username", "legacy_partial",
                "--password-stdin",
                "--backup-dir", str(backup_dir),
            ],
            cwd=str(ROOT_DIR),
            input="PartialPass!33\n",
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res_partial.returncode == 0, f"legacy_partial --password-stdin failed: {res_partial.stderr}"
        with contextlib.closing(sqlite3.connect(tmp_t2 / "au1password.db")) as conn:
            prow = conn.execute("SELECT migration_verified, auth_verifier FROM users WHERE username = 'legacy_partial'").fetchone()
        assert prow[0] == 1 and prow[1] is not None

        # Live server verification
        srv_proc, base_url = _start_server(str(tmp_t2))
        st_pre, pre_res = _http_json(f"{base_url}/api/auth/zk/prelogin", "POST", {"username": "legacy_pre_zk"})
        assert st_pre == 200 and pre_res["mode"] == "zk"
        assert pre_res["auth_salt_base64"] == auth_salt_db and pre_res["kdf_iterations"] == 600_000

        client_auth_proof = base64.b64encode(derive_key(pre_zk_pw, base64.b64decode(pre_res["auth_salt_base64"]), pre_res["kdf_iterations"])).decode("ascii")
        st_login, login_res = _http_json(
            f"{base_url}/api/auth/zk/login",
            "POST",
            {"username": "legacy_pre_zk", "auth_proof_base64": client_auth_proof, "totp_code": _totp_now("JBSWY3DPEHPK3PXP")},
        )
        assert st_login == 200 and login_res.get("zk_only") is True and login_res.get("token"), f"ZK login failed: {st_login} {login_res}"
        st_blob, blob_res = _http_json(f"{base_url}/api/vault/blob", "GET", headers={"Authorization": f"Bearer {login_res['token']}"})
        assert st_blob == 200 and blob_res["envelope"] == env_up

        # Verify live recovery challenge/verify/material works with Node-signed proof!
        st_state, st_payload = _http_json(
            f"{base_url}/api/recovery/state?account_id={urllib.parse.quote(acct_id)}",
            headers={"Authorization": f"Bearer {login_res['token']}"},
        )
        assert st_state == 200 and st_payload["recovery_enrolled"] is True
        st_ch, ch_res = _http_json(
            f"{base_url}/api/recovery/challenge",
            "POST",
            {
                "account_id": acct_id,
                "expected_version": st_payload["account_version"],
                "expected_etag": st_payload["account_etag"],
                "expected_generation": st_payload["recovery_generation"],
                "purpose": "recovery",
            },
        )
        assert st_ch == 200, ch_res
        sig_b64u = _node_sign_challenge(rk_str, ch_res["message_base64url"])
        st_ver, ver_res = _http_json(
            f"{base_url}/api/recovery/verify",
            "POST",
            {"account_id": acct_id, "challenge_id": ch_res["challenge_id"], "signature_base64url": sig_b64u},
        )
        assert st_ver == 200 and ver_res.get("recovery_token"), ver_res

        # Legacy passwordful login endpoints MUST fail closed (401)
        st_leg_login, _ = _http_json(f"{base_url}/api/auth/login", "POST", {"username": "legacy_pre_zk", "password": pre_zk_pw})
        assert st_leg_login == 401
        st_leg_unlock, _ = _http_json(f"{base_url}/api/vault/unlock", "POST", {"username": "legacy_pre_zk", "password": pre_zk_pw})
        assert st_leg_unlock == 401

        # Passwordless-TOTP login on --reset-totp account succeeds
        st_p2, p2 = _http_json(f"{base_url}/api/auth/zk/prelogin", "POST", {"username": "legacy_passwordful"})
        proof2 = base64.b64encode(derive_key(pwful_pw, base64.b64decode(p2["auth_salt_base64"]), p2["kdf_iterations"])).decode("ascii")
        st_l2, l2 = _http_json(f"{base_url}/api/auth/zk/login", "POST", {"username": "legacy_passwordful", "auth_proof_base64": proof2})
        assert st_l2 == 200 and l2.get("zk_only") is True
        _stop_server(srv_proc)
        srv_proc = None

        # Single-user Rust otter-vault-v1 upgrade + --to-db
        su_vault_path = tmp_t2 / "vault.enc"
        su_vault_path.write_text(json.dumps(rust_su_env), encoding="utf-8")
        res_su = _run_cli_with_fd(
            [
                "--vault-path", str(su_vault_path),
                "--migrate-in-place", "--single-user",
                "--password-fd", "__PASS_FD__",
                "--backup-dir", str(backup_dir),
            ],
            password="RustSuPass!99",
        )
        assert res_su.returncode == 0, res_su.stderr
        assert stat.S_IMODE(su_vault_path.stat().st_mode) == 0o600
        su_up_env = json.loads(su_vault_path.read_text(encoding="utf-8"))
        assert su_up_env["format"] == "au1password-vault-v1" and su_up_env["kdf"]["iterations"] == 600_000
        su_dec, _, _ = decrypt_vault(su_up_env, password="RustSuPass!99")
        assert su_dec["items"][0]["type"] == "login" and su_dec["items"][0]["username"] == "su"
        assert "payload" not in su_dec["items"][0]

        # Single-user idempotent re-run exits 0 without rewriting vault.enc
        su_mtime = su_vault_path.stat().st_mtime_ns
        res_su_idem = _run_cli_with_fd(
            [
                "--vault-path", str(su_vault_path),
                "--migrate-in-place", "--single-user",
                "--password-fd", "__PASS_FD__",
                "--json",
            ],
            password="RustSuPass!99",
            entrypoint="direct",  # Also verifies direct app/migrate_legacy.py execution!
        )
        assert res_su_idem.returncode == 0, res_su_idem.stderr
        assert json.loads(res_su_idem.stdout)["status"] == "already_migrated"
        assert su_vault_path.stat().st_mtime_ns == su_mtime

        # Pre-Item-29 DB (missing modern columns) in-place migration adds columns after backup
        pre29_mig_db = tmp_t2 / "pre29_mig.db"
        shutil.copy2(pre29_db, pre29_mig_db)
        res_29_mig = _run_cli_with_fd(
            [
                "--db-path", str(pre29_mig_db),
                "--migrate-in-place",
                "--username", "old_user",
                "--password-fd", "__PASS_FD__",
                "--backup-dir", str(backup_dir),
                "--json",
            ],
            password=pre_zk_pw,
        )
        assert res_29_mig.returncode == 0, res_29_mig.stderr
        assert json.loads(res_29_mig.stdout)["migration_verified"] == 1
        with contextlib.closing(sqlite3.connect(pre29_mig_db)) as c29m:
            r29 = c29m.execute("SELECT account_id, migration_verified FROM users WHERE username = 'old_user'").fetchone()
            assert r29[0] is not None and r29[1] == 1

        # --to-db --new-username
        res_todb = _run_cli_with_fd(
            [
                "--vault-path", str(su_vault_path),
                "--db-path", str(tmp_t2 / "au1password.db"),
                "--migrate-in-place", "--single-user",
                "--to-db", "--new-username", "rust_migrated",
                "--password-fd", "__PASS_FD__",
                "--backup-dir", str(backup_dir),
            ],
            password="RustSuPass!99",
        )
        assert res_todb.returncode == 0, res_todb.stderr
        with contextlib.closing(sqlite3.connect(tmp_t2 / "au1password.db")) as conn:
            rm_row = conn.execute("SELECT account_id, migration_verified FROM users WHERE username = 'rust_migrated'").fetchone()
            assert rm_row[0] is not None and rm_row[1] == 1
        assert Path(f"{su_vault_path}.migrated").exists()
        # Re-running --to-db on existing target username exits 3
        res_todb_dup = _run_cli_with_fd(
            [
                "--vault-path", str(su_vault_path),
                "--db-path", str(tmp_t2 / "au1password.db"),
                "--migrate-in-place", "--single-user",
                "--to-db", "--new-username", "rust_migrated",
                "--password-fd", "__PASS_FD__",
            ],
            password="RustSuPass!99",
        )
        assert res_todb_dup.returncode == 3

        log_test("Acceptance Test 2a: --migrate-in-place, backup, Node interop, live server, --reset-totp, idempotency & single-user", True)
    except Exception as e:
        log_test("Acceptance Test 2a: In-place migration & interop", False, str(e))
    finally:
        _stop_server(srv_proc)

    # 4. Acceptance Test 2b: Fault-injection rollback
    tmp_t3 = Path(tempfile.mkdtemp(prefix="au1_mig_t3_"))
    try:
        _copy_sqlite_db(db_t1, tmp_t3 / "au1password.db")
        with contextlib.closing(sqlite3.connect(tmp_t3 / "au1password.db")) as conn:
            conn.execute(
                "CREATE TRIGGER fail_migrate_update BEFORE UPDATE ON users "
                "BEGIN SELECT RAISE(ABORT, 'injected migration failure'); END"
            )
            conn.commit()
        rk_fail = tmp_t3 / "fail.recovery.key"
        bdir_fail = tmp_t3 / "backups"
        res_fail = _run_cli_with_fd(
            [
                "--data-dir", str(tmp_t3),
                "--migrate-in-place",
                "--username", "legacy_pre_zk",
                "--password-fd", "__PASS_FD__",
                "--enroll-recovery",
                "--recovery-key-out", str(rk_fail),
                "--backup-dir", str(bdir_fail),
            ],
            password=pre_zk_pw,
        )
        assert res_fail.returncode == 1, f"Expected exit 1 on trigger abort, got {res_fail.returncode}"
        assert not rk_fail.exists(), "Recovery key file must not remain after aborted transaction"
        assert len(list(bdir_fail.glob("au1password.db.pre_migrate_*.bak"))) == 1
        with contextlib.closing(sqlite3.connect(tmp_t3 / "au1password.db")) as conn:
            conn.execute("DROP TRIGGER fail_migrate_update")
            conn.commit()
            r_after = conn.execute(
                "SELECT account_id, auth_salt, auth_verifier, migration_verified, envelope FROM users WHERE username = 'legacy_pre_zk'"
            ).fetchone()
        assert r_after[:4] == (None, None, None, 0)
        assert json.loads(r_after[4])["format"] == "otter-vault-v1"

        # Also verify active uncheckpointed WAL frames are captured by --inspect & Connection.backup()
        wal_db = tmp_t3 / "wal_active.db"
        _create_item29_sqlite_db(wal_db)
        wal_pw = "WalActivePass!55"
        wal_env, wal_salt = _make_legacy_envelope({"version": 1, "items": [{"id": "w1", "title": "WalFrameItem"}]}, wal_pw, fmt="otter-vault-v1", aad=b"otter-vault-v1")
        with contextlib.closing(sqlite3.connect(wal_db)) as active_writer:
            active_writer.execute(
                "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier, account_id, migration_verified) "
                "VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, 0)",
                ("wal_user", wal_salt, json.dumps(wal_env), 1.0, 1.0),
            )
            active_writer.commit()
            # Keep active_writer open so frames remain in wal_active.db-wal!
            wal_file = Path(f"{wal_db}-wal")
            assert wal_file.exists() and wal_file.stat().st_size > 0
            wal_mtime_before = (wal_db.stat().st_mtime_ns, wal_file.stat().st_mtime_ns, wal_file.stat().st_size)
            time.sleep(0.05)
            r_wal_ins = _run_cli_with_fd(["--db-path", str(wal_db), "--inspect", "--json"])
            assert r_wal_ins.returncode == 0, r_wal_ins.stderr
            assert json.loads(r_wal_ins.stdout)["database"]["counts"]["legacy_pre_zk"] == 1
            wal_mtime_after = (wal_db.stat().st_mtime_ns, wal_file.stat().st_mtime_ns, wal_file.stat().st_size)
            assert wal_mtime_before == wal_mtime_after, "--inspect touched active WAL!"
            r_wal_mig = _run_cli_with_fd(
                ["--db-path", str(wal_db), "--migrate-in-place", "--username", "wal_user", "--password-fd", "__PASS_FD__", "--backup-dir", str(tmp_t3 / "wal_bak")],
                password=wal_pw,
            )
            assert r_wal_mig.returncode == 0, r_wal_mig.stderr
        wal_baks = list((tmp_t3 / "wal_bak").glob("au1password.db.pre_migrate_*.bak"))
        assert len(wal_baks) == 1
        with contextlib.closing(sqlite3.connect(wal_baks[0])) as wbconn:
            wb_env = wbconn.execute("SELECT envelope FROM users WHERE username = 'wal_user'").fetchone()[0]
        assert decrypt_vault(json.loads(wb_env), password=wal_pw)[0]["items"][0]["title"] == "WalFrameItem"

        log_test("Acceptance Test 2b: Fault-injection trigger rollback & active WAL backup", True)
    except Exception as e:
        log_test("Acceptance Test 2b: Fault-injection rollback", False, str(e))

    # 5. Acceptance Test 2c: Boundary security, PG case-collision & --archive-legacy
    tmp_t4 = Path(tempfile.mkdtemp(prefix="au1_mig_t4_"))
    try:
        _copy_sqlite_db(db_t1, tmp_t4 / "au1password.db")

        # --password / -p rejection (including malformed tails & after --) without echoing secret
        for bad_args in (
            ["--data-dir", str(tmp_t4), "--migrate-in-place", "--username", "legacy_pre_zk", "--password", "SuperSecretEchoCheck99"],
            ["--data-dir", str(tmp_t4), "--migrate-in-place", "--username", "legacy_pre_zk", "--password=SuperSecretEchoCheck99"],
            ["--data-dir", str(tmp_t4), "--migrate-in-place", "--username", "legacy_pre_zk", "-p", "SuperSecretEchoCheck99"],
            ["--data-dir", str(tmp_t4), "--inspect", "--password-stdin=SuperSecretEchoCheck99"],
            ["--data-dir", str(tmp_t4), "--inspect", "--password-fd=SuperSecretEchoCheck99"],
            ["--data-dir", str(tmp_t4), "--inspect", "--", "-p", "SuperSecretEchoCheck99"],
            ["--data-dir", str(tmp_t4), "--inspect", "--", "--password", "SuperSecretEchoCheck99"],
        ):
            r_bad = _run_cli_with_fd(bad_args)
            assert r_bad.returncode == 2, f"Expected exit 2 for {bad_args}, got {r_bad.returncode}"
            assert "SuperSecretEchoCheck99" not in (r_bad.stdout + r_bad.stderr), (
                f"Secret echoed in output for {bad_args}: {r_bad.stdout + r_bad.stderr}"
            )

        # --password-stdin refused on TTY
        master_fd, slave_fd = pty.openpty()
        try:
            r_tty = subprocess.run(
                [sys.executable, "-m", "app.migrate_legacy", "--data-dir", str(tmp_t4), "--migrate-in-place", "--username", "legacy_pre_zk", "--password-stdin"],
                cwd=str(ROOT_DIR),
                stdin=slave_fd,
                capture_output=True,
                text=True,
                timeout=15,
            )
        finally:
            os.close(master_fd)
            os.close(slave_fd)
        assert r_tty.returncode == 2

        # Symlink refusal
        real_target = tmp_t4 / "real.txt"
        real_target.write_text("do-not-overwrite", encoding="utf-8")
        sym_out = tmp_t4 / "sym.au1legacy.json"
        os.symlink(real_target, sym_out)
        r_sym_exp = _run_cli_with_fd([
            "--data-dir", str(tmp_t4), "--export-legacy", "--username", "legacy_pre_zk", "--out", str(sym_out)
        ])
        assert r_sym_exp.returncode == 2
        assert real_target.read_text(encoding="utf-8") == "do-not-overwrite"

        sym_rk = tmp_t4 / "sym.rk"
        os.symlink(real_target, sym_rk)
        r_sym_rk = _run_cli_with_fd(
            [
                "--data-dir", str(tmp_t4), "--migrate-in-place", "--username", "legacy_pre_zk",
                "--password-fd", "__PASS_FD__", "--enroll-recovery", "--recovery-key-out", str(sym_rk),
            ],
            password=pre_zk_pw,
        )
        assert r_sym_rk.returncode == 2, f"Expected exit 2 for symlink recovery-key-out, got {r_sym_rk.returncode}"

        # Pre-existing --recovery-key-out -> exit 3, zero DB mutation
        existing_rk = tmp_t4 / "already_exists.rk"
        existing_rk.write_text("existing-key", encoding="utf-8")
        r_exist_rk = _run_cli_with_fd(
            [
                "--data-dir", str(tmp_t4), "--migrate-in-place", "--username", "legacy_pre_zk",
                "--password-fd", "__PASS_FD__", "--enroll-recovery", "--recovery-key-out", str(existing_rk),
            ],
            password=pre_zk_pw,
        )
        assert r_exist_rk.returncode == 3, f"Expected exit 3 for existing recovery-key-out, got {r_exist_rk.returncode}"
        assert existing_rk.read_text(encoding="utf-8") == "existing-key"

        # Wrong password -> exit 4, zero mutations
        mtime_t4 = (tmp_t4 / "au1password.db").stat().st_mtime_ns
        r_wpw = _run_cli_with_fd(
            ["--data-dir", str(tmp_t4), "--migrate-in-place", "--username", "legacy_pre_zk", "--password-fd", "__PASS_FD__"],
            password="WrongMasterPassword!",
        )
        assert r_wpw.returncode == 4, f"Expected exit 4 for wrong password, got {r_wpw.returncode} ({r_wpw.stderr})"
        assert (tmp_t4 / "au1password.db").stat().st_mtime_ns == mtime_t4

        # Interactive TTY confirmation decline -> exit 5, zero DB mutations
        with mock.patch("sys.stdin.isatty", return_value=True), \
             mock.patch("getpass.getpass", return_value=pre_zk_pw), \
             mock.patch("builtins.input", return_value="NO"):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_abort = importlib.import_module("app.migrate_legacy").main([
                    "--data-dir", str(tmp_t4), "--migrate-in-place", "--username", "legacy_pre_zk", "--enroll-recovery",
                ])
        assert rc_abort == 5, f"Expected exit 5 on declined interactive recovery confirmation, got {rc_abort}"
        assert (tmp_t4 / "au1password.db").stat().st_mtime_ns == mtime_t4

        # PostgreSQL adapter simulation: duplicate LOWER(username) exits 3, valid PG row migrates with \x hex salt
        pg_sim_db = tmp_t4 / "pg_sim.db"
        with contextlib.closing(sqlite3.connect(pg_sim_db)) as pconn:
            pconn.execute(
                """
                CREATE TABLE users (
                    username TEXT PRIMARY KEY,
                    salt TEXT,
                    envelope TEXT,
                    created_at REAL,
                    updated_at REAL,
                    totp_secret TEXT,
                    totp_enabled INTEGER DEFAULT 0,
                    auth_salt TEXT,
                    auth_verifier TEXT,
                    account_id TEXT,
                    account_version INTEGER NOT NULL DEFAULT 1,
                    migration_verified INTEGER NOT NULL DEFAULT 0,
                    recovery_generation INTEGER NOT NULL DEFAULT 0,
                    recovery_key_id TEXT,
                    recovery_public_key TEXT,
                    recovery_wrapper_json TEXT,
                    backup_generation INTEGER NOT NULL DEFAULT 0,
                    backup_active_set_id TEXT
                )
                """
            )
            e1, s1 = _make_legacy_envelope({"version": 1, "items": [{"id": "pg1", "title": "PG1"}]}, "PgPass!1", fmt="otter-vault-v1", aad=b"otter-vault-v1")
            e2, s2 = _make_legacy_envelope({"version": 1, "items": [{"id": "pg2", "title": "PG2"}]}, "PgPass!2", fmt="otter-vault-v1", aad=b"otter-vault-v1")
            eb, sb = _make_legacy_envelope({"version": 1, "items": [{"id": "pgb", "title": "PG_Bob"}]}, "PgBobPass!3", fmt="otter-vault-v1", aad=b"otter-vault-v1")
            pconn.execute("INSERT INTO users (username, salt, envelope, created_at, updated_at) VALUES (?, ?, ?, ?, ?)", ("Alice", "\\x" + s1.hex(), json.dumps(e1), 1.0, 1.0))
            pconn.execute("INSERT INTO users (username, salt, envelope, created_at, updated_at) VALUES (?, ?, ?, ?, ?)", ("alice", "\\x" + s2.hex(), json.dumps(e2), 1.0, 1.0))
            pconn.execute("INSERT INTO users (username, salt, envelope, created_at, updated_at) VALUES (?, ?, ?, ?, ?)", ("bob_pg", "\\x" + sb.hex(), json.dumps(eb), 1.0, 1.0))
            pconn.commit()

        fake_pg_mod = type("FakePsycopg2", (), {"connect": staticmethod(lambda dsn, **kw: _FakePgConnection(pg_sim_db))})()
        from app import migrate_legacy

        with mock.patch.dict(sys.modules, {"psycopg2": fake_pg_mod}):
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc_pg_ins = migrate_legacy.main(["--database-url", "postgresql://pguser:PgSecretPW@pg.example.com:5432/au1", "--inspect", "--json"])
            assert rc_pg_ins == 0
            assert "PgSecretPW" not in (out_buf.getvalue() + err_buf.getvalue())
            pg_ins = json.loads(out_buf.getvalue())
            assert len(pg_ins["database"]["case_collisions"]) == 1

            # Duplicate LOWER(username) -> exit 3
            r_fd, w_fd = os.pipe()
            os.write(w_fd, b"PgPass!1\n")
            os.close(w_fd)
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc_pg_dup = migrate_legacy.main([
                        "--database-url", "postgresql://pguser:PgSecretPW@pg.example.com:5432/au1",
                        "--migrate-in-place", "--username", "alice", "--password-fd", str(r_fd),
                        "--backup-dir", str(tmp_t4 / "pg_backups"),
                    ])
            finally:
                os.close(r_fd)
            assert rc_pg_dup == 3

            # Valid PG user migration + non-secret snapshot JSON
            r_fd2, w_fd2 = os.pipe()
            os.write(w_fd2, b"PgBobPass!3\n")
            os.close(w_fd2)
            try:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    rc_pg_ok = migrate_legacy.main([
                        "--database-url", "postgresql://pguser:PgSecretPW@pg.example.com:5432/au1",
                        "--migrate-in-place", "--username", "bob_pg", "--password-fd", str(r_fd2),
                        "--backup-dir", str(tmp_t4 / "pg_backups"),
                    ])
            finally:
                os.close(r_fd2)
            assert rc_pg_ok == 0
            snaps = list((tmp_t4 / "pg_backups").glob("pg_bob_pg_pre_migrate_*.json"))
            assert len(snaps) == 1 and stat.S_IMODE(snaps[0].stat().st_mode) == 0o600
            snap_txt = snaps[0].read_text(encoding="utf-8")
            assert eb["ciphertext_base64"] not in snap_txt

        # --archive-legacy guards & actions
        # Missing --yes -> exit 2
        r_arch_noyes = _run_cli_with_fd([
            "--data-dir", str(tmp_t4), "--archive-legacy", "--username", "legacy_pre_zk", "--rename-to", "legacy_pre_zk_bak"
        ])
        assert r_arch_noyes.returncode == 2
        # Refuses ZK accounts -> exit 3
        r_arch_zk = _run_cli_with_fd([
            "--data-dir", str(tmp_t4), "--archive-legacy", "--username", "zk_native", "--delete-row", "--yes"
        ])
        assert r_arch_zk.returncode == 3
        # Archives legacy row cleanly with backup
        r_arch_ok = _run_cli_with_fd([
            "--data-dir", str(tmp_t4), "--archive-legacy", "--username", "legacy_pre_zk",
            "--rename-to", "legacy_pre_zk_archived", "--backup-dir", str(tmp_t4 / "arch_bak"), "--yes",
        ])
        assert r_arch_ok.returncode == 0
        assert len(list((tmp_t4 / "arch_bak").glob("au1password.db.pre_migrate_*.bak"))) == 1
        with contextlib.closing(sqlite3.connect(tmp_t4 / "au1password.db")) as conn:
            assert conn.execute("SELECT username FROM users WHERE username = 'legacy_pre_zk'").fetchone() is None
            assert conn.execute("SELECT username FROM users WHERE username = 'legacy_pre_zk_archived'").fetchone() is not None
        r_arch_del = _run_cli_with_fd([
            "--data-dir", str(tmp_t4), "--archive-legacy", "--username", "legacy_partial",
            "--delete-row", "--backup-dir", str(tmp_t4 / "arch_bak"), "--yes",
        ])
        assert r_arch_del.returncode == 0, r_arch_del.stderr
        with contextlib.closing(sqlite3.connect(tmp_t4 / "au1password.db")) as conn:
            assert conn.execute("SELECT username FROM users WHERE username = 'legacy_partial'").fetchone() is None

        log_test("Acceptance Test 2c: --password rejection, symlinks, wrong pw, PG collisions & --archive-legacy", True)
    except Exception as e:
        log_test("Acceptance Test 2c: Security boundaries & PG simulation", False, str(e))
    finally:
        for d in (tmp_t1, tmp_t2, tmp_t3, tmp_t4):
            shutil.rmtree(d, ignore_errors=True)

    # 6. CLI Hardening Carry-Overs: redact_dsn query/libpq & --all-legacy filename collision disambiguation
    tmp_t5 = Path(tempfile.mkdtemp(prefix="au1_mig_t5_"))
    try:
        from app.migrate_legacy import redact_dsn

        uri_userinfo = redact_dsn("postgresql://admin:Sup3rS3cret!@pg.internal:5432/au1")
        assert "Sup3rS3cret!" not in uri_userinfo and "admin" in uri_userinfo

        uri_query = redact_dsn("postgresql://admin@pg.internal:5432/au1?sslmode=require&password=QuerySecret99")
        assert "QuerySecret99" not in uri_query and "sslmode=require" in uri_query, f"Query password leaked: {uri_query}"

        uri_both = redact_dsn("postgres://admin:UserinfoSec1@pg.internal:5432/au1?password=QuerySec2&connect_timeout=5")
        assert "UserinfoSec1" not in uri_both and "QuerySec2" not in uri_both and "connect_timeout=5" in uri_both

        libpq_unquoted = redact_dsn("host=pg.internal dbname=au1 user=admin password=LibpqSecret99 sslmode=require")
        assert "LibpqSecret99" not in libpq_unquoted and "host=pg.internal" in libpq_unquoted, f"Libpq leaked: {libpq_unquoted}"

        libpq_quoted = redact_dsn("host=pg.internal dbname=au1 user=admin password='Libpq Quoted 99' port=5432")
        assert "Libpq Quoted 99" not in libpq_quoted and "port=5432" in libpq_quoted, f"Quoted libpq leaked: {libpq_quoted}"

        # Colliding sanitized usernames during --export-legacy --all-legacy --out-dir
        col_db = tmp_t5 / "collide.db"
        col_out_dir = tmp_t5 / "exports"
        with contextlib.closing(sqlite3.connect(col_db)) as conn:
            conn.execute(
                """
                CREATE TABLE users (
                    username TEXT PRIMARY KEY COLLATE NOCASE,
                    salt TEXT,
                    envelope TEXT,
                    created_at REAL,
                    updated_at REAL,
                    totp_secret TEXT,
                    totp_enabled INTEGER DEFAULT 0
                )
                """
            )
            env_a, s_a = _make_legacy_envelope({"version": 1, "items": [{"id": "ca", "title": "CA"}]}, "ColPassA!1", fmt="otter-vault-v1", aad=b"otter-vault-v1")
            env_b, s_b = _make_legacy_envelope({"version": 1, "items": [{"id": "cb", "title": "CB"}]}, "ColPassB!2", fmt="otter-vault-v1", aad=b"otter-vault-v1")
            conn.execute(
                "INSERT INTO users (username, salt, envelope, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                ("alice/evil", s_a, json.dumps(env_a), 1.0, 1.0),
            )
            conn.execute(
                "INSERT INTO users (username, salt, envelope, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                ("alice:evil", s_b, json.dumps(env_b), 1.0, 1.0),
            )
            conn.commit()

        r_col = _run_cli_with_fd([
            "--db-path", str(col_db), "--export-legacy", "--all-legacy", "--out-dir", str(col_out_dir), "--json",
        ])
        assert r_col.returncode == 0, f"--export-legacy collision test failed: {r_col.stderr}"
        col_rep = json.loads(r_col.stdout)
        assert len(col_rep["exported"]) == 2
        disk_files = sorted(col_out_dir.glob("*.au1legacy.json"))
        assert len(disk_files) == 2, f"Expected 2 distinct export files, got {len(disk_files)}: {disk_files}"
        exported_users = {json.loads(p.read_text(encoding="utf-8"))["source"]["legacy_username"] for p in disk_files}
        assert exported_users == {"alice/evil", "alice:evil"}

        log_test("CLI Hardening Carry-Overs: redact_dsn (query/libpq), argv no-echo, --all-legacy filename disambiguation", True)
    except Exception as e:
        log_test("CLI Hardening Carry-Overs", False, str(e))
    finally:
        shutil.rmtree(tmp_t5, ignore_errors=True)

    return passed, failed, errors


if __name__ == "__main__":
    p, f, errs = run_tests()
    print(f"\nLegacy Migration Result: {p} passed, {f} failed")
    sys.exit(0 if f == 0 else 1)
