#!/usr/bin/env python3
"""
Au1Password - Linux Desktop Application & Local Backend Server
Handles zero-knowledge vault storage, real Google OAuth 2.0 PKCE / Web flow,
Multi-Cloud Sync (GitHub, GitLab, SafeHost), and local REST API.
"""

import os
import copy
import secrets
import selectors
import sys
import json
import base64
import time
import shutil
import uuid
import socket
import subprocess
import tempfile
import sqlite3
import threading
import re
import hmac
import hashlib
from html import escape as html_escape
from http.client import HTTPException
import ipaddress
import struct
import urllib.parse
import urllib.request
import urllib.error
from contextlib import contextmanager
from http.server import HTTPServer, ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path

try:
    from .recovery import (
        BACKUP_STAGE_TTL_SECONDS,
        CHALLENGE_TTL_SECONDS,
        RECOVERY_RATE_LIMIT,
        RECOVERY_RATE_WINDOW_SECONDS,
        RecoveryProtocolError,
        challenge_message,
        decode_base64url,
        encode_base64url,
        validate_account_id,
        validate_code_list,
        validate_p256_public_key,
        validate_recovery_wrapper,
        validate_uuid,
        verify_p256_signature,
    )
    from . import quick_unlock
    from .quick_unlock import UnlockError
    from .sync_engine import LOCAL, MODES, POLICIES, SyncEngine, SyncError, account_key, file_revision, sync_target
except ImportError:
    from recovery import (
        BACKUP_STAGE_TTL_SECONDS,
        CHALLENGE_TTL_SECONDS,
        RECOVERY_RATE_LIMIT,
        RECOVERY_RATE_WINDOW_SECONDS,
        RecoveryProtocolError,
        challenge_message,
        decode_base64url,
        encode_base64url,
        validate_account_id,
        validate_code_list,
        validate_p256_public_key,
        validate_recovery_wrapper,
        validate_uuid,
        verify_p256_signature,
    )
    import quick_unlock
    from quick_unlock import UnlockError
    from sync_engine import LOCAL, MODES, POLICIES, SyncEngine, SyncError, account_key, file_revision, sync_target

# Paths
data_dir_env = os.environ.get("AU1_DATA_DIR") or os.environ.get("OTTER_DATA_DIR")
if data_dir_env:
    DEFAULT_DATA_DIR = Path(data_dir_env)
else:
    new_dir = Path.home() / ".local" / "share" / "au1password"
    legacy_dir = Path.home() / ".local" / "share" / "otter-vault"
    DEFAULT_DATA_DIR = legacy_dir if (not new_dir.exists() and legacy_dir.exists()) else new_dir

CURRENT_FORMAT_ID = "au1password-vault-v1"
DEFAULT_CONFIG_PATH = DEFAULT_DATA_DIR / "config.json"
DEFAULT_TOKEN_PATH = DEFAULT_DATA_DIR / "token.json"
DEFAULT_VAULT_PATH = DEFAULT_DATA_DIR / "vault.enc"
DEFAULT_BACKUP_DIR = DEFAULT_DATA_DIR / "backups"
APP_DIR = Path(__file__).resolve().parent
WEB_FILES = {
    "/": ("index.html", "text/html"),
    "/index.html": ("index.html", "text/html"),
    **{f"/assets/{name}.js": (f"assets/{name}.js", "text/javascript") for name in ("vault-merge", "sync-center", "quick-unlock")},
}

DEFAULT_CONFIG = {
    "vault": {
        "file_path": str(DEFAULT_VAULT_PATH),
        "backup_dir": str(DEFAULT_BACKUP_DIR),
        "auto_backup": True,
        "max_backups": 5
    },
    "gdrive": {
        "enabled": True,
        "client_id": "",
        "client_secret": "",
        "target_folder": "appDataFolder",
        "sync_mode": "auto",
        "sync_interval_mins": 15,
        "last_sync": None,
        "account_email": None
    },
    "sync": {
        "active_provider": "gdrive",
        "sync_mode": "auto",
        "conflict_policy": "prompt",
        "github": {
            "enabled": False,
            "token": "",
            "target_type": "repo",
            "repo": "",
            "branch": "main",
            "file_path": "vault.enc",
            "gist_id": "",
            "last_sync": None
        },
        "gitlab": {
            "enabled": False,
            "server_url": "https://gitlab.com",
            "token": "",
            "project_id": "",
            "branch": "main",
            "file_path": "vault.enc",
            "last_sync": None
        },
        "safehost": {
            "enabled": False,
            "endpoint_url": "",
            "auth_type": "bearer",
            "auth_token": "",
            "last_sync": None
        }
    },
    "security": {
        "auto_lock_mins": 15,
        "clear_clipboard_secs": 30,
        "mask_passwords_default": True,
        "kdf_iterations": 600000
    },
    "appearance": {
        "theme": "adwaita-dark",
        "default_layout": "adwaita",
        "compact_mode": False
    }
}

current_session = {
    "username": None,
    "unlocked": False,
    "derived_key": None,
    "salt": None,
    "vault": None,
    "session_token": None,
    "token_created_at": 0,
    "master_password": None
}

# Multi-User Database & Active Sessions Store
DB_PATH = DEFAULT_DATA_DIR / "au1password.db"
DEFAULT_PERSISTENT_SESSION_TTL = 7 * 86400  # 7 days


class PersistentSessionDict(dict):
    """RAM-backed session cache persisted to PostgreSQL/SQLite `user_sessions`.

    Stores only SHA-256(token) + metadata (username, account_id, zk_only, timestamps);
    never stores plaintext passwords, vault keys, or raw bearer tokens in the DB.
    """

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(str(token).encode("utf-8")).hexdigest()

    def _persist_session(self, token: str, sess: dict) -> None:
        if not token or not isinstance(sess, dict) or not sess.get("unlocked"):
            return
        now = time.time()
        created_at = float(sess.get("token_created_at") or now)
        expires_at = float(sess.get("expires_at") or (created_at + DEFAULT_PERSISTENT_SESSION_TTL))
        token_hash = self._hash_token(token)
        username = sess.get("username")
        account_id = sess.get("account_id")
        zk_only = 1 if sess.get("zk_only") else 0
        auth_method = sess.get("auth_method")
        try:
            init_db()
            with get_db() as conn:
                if conn.is_pg:
                    conn.execute(
                        """
                        INSERT INTO user_sessions (token_hash, username, account_id, zk_only, created_at, expires_at, auth_method)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT (token_hash) DO UPDATE SET
                            username = EXCLUDED.username,
                            account_id = EXCLUDED.account_id,
                            zk_only = EXCLUDED.zk_only,
                            created_at = EXCLUDED.created_at,
                            expires_at = EXCLUDED.expires_at,
                            auth_method = EXCLUDED.auth_method
                        """,
                        (token_hash, username, account_id, zk_only, created_at, expires_at, auth_method),
                    )
                else:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO user_sessions (token_hash, username, account_id, zk_only, created_at, expires_at, auth_method)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (token_hash, username, account_id, zk_only, created_at, expires_at, auth_method),
                    )
        except Exception:
            pass

    def _load_from_db(self, token: str):
        if not token or not isinstance(token, str):
            return None
        token_hash = self._hash_token(token)
        now = time.time()
        try:
            init_db()
            with get_db() as conn:
                cursor = conn.execute(
                    "SELECT username, account_id, zk_only, created_at, expires_at, auth_method FROM user_sessions WHERE token_hash = ?",
                    (token_hash,),
                )
                row = cursor.fetchone()
                if not row:
                    return None
                username, account_id, zk_only, created_at, expires_at, auth_method = row
                if expires_at is not None and now > float(expires_at):
                    conn.execute("DELETE FROM user_sessions WHERE token_hash = ?", (token_hash,))
                    return None
                sess = {
                    "unlocked": True,
                    "username": username,
                    "account_id": account_id,
                    "zk_only": bool(zk_only),
                    "auth_method": auth_method,
                    "derived_key": None,
                    "salt": None,
                    "vault": None,
                    "session_token": token,
                    "token_created_at": float(created_at),
                    "expires_at": float(expires_at),
                }
                super().__setitem__(token, sess)
                return sess
        except Exception:
            return None

    def _delete_from_db(self, token: str) -> None:
        if not token or not isinstance(token, str):
            return
        try:
            init_db()
            with get_db() as conn:
                conn.execute("DELETE FROM user_sessions WHERE token_hash = ?", (self._hash_token(token),))
        except Exception:
            pass

    def __setitem__(self, token, sess):
        super().__setitem__(token, sess)
        self._persist_session(token, sess)

    def __contains__(self, token):
        if super().__contains__(token):
            return True
        return self._load_from_db(token) is not None

    def get(self, token, default=None):
        if super().__contains__(token):
            return super().__getitem__(token)
        loaded = self._load_from_db(token)
        return loaded if loaded is not None else default

    def __getitem__(self, token):
        if super().__contains__(token):
            return super().__getitem__(token)
        loaded = self._load_from_db(token)
        if loaded is not None:
            return loaded
        raise KeyError(token)

    def __delitem__(self, token):
        if super().__contains__(token):
            super().__delitem__(token)
        self._delete_from_db(token)

    def pop(self, token, *args):
        existed = super().__contains__(token)
        val = super().pop(token, *args) if existed else (args[0] if args else None)
        self._delete_from_db(token)
        if not existed and not args:
            raise KeyError(token)
        return val

    def clear(self):
        super().clear()
        try:
            init_db()
            with get_db() as conn:
                conn.execute("DELETE FROM user_sessions")
        except Exception:
            pass

    def purge_account(self, account_id=None, username=None):
        try:
            init_db()
            with get_db() as conn:
                if account_id:
                    conn.execute("DELETE FROM user_sessions WHERE account_id = ?", (account_id,))
                if username:
                    conn.execute("DELETE FROM user_sessions WHERE LOWER(username) = LOWER(?)", (username,))
        except Exception:
            pass

    def prune_expired(self, now: float) -> None:
        try:
            init_db()
            with get_db() as conn:
                conn.execute("DELETE FROM user_sessions WHERE expires_at < ?", (now,))
        except Exception:
            pass


active_sessions = PersistentSessionDict()
temp_2fa_sessions = {}
temp_2fa_setups = {}
oauth_states = {}
recovery_sessions = {}
passkey_challenges = {}

def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    """Verify standard RFC 6238 TOTP 6-digit code with +/- window steps."""
    if not secret or not code:
        return False
    try:
        clean = str(secret).strip().replace(" ", "").upper()
        clean += "=" * ((8 - len(clean) % 8) % 8)
        key = base64.b32decode(clean, casefold=True)
    except Exception:
        return False

    current_t = int(time.time() // 30)
    target = str(code).strip()
    if len(target) != 6 or not target.isdigit():
        return False

    for t in range(current_t - window, current_t + window + 1):
        counter = struct.pack(">Q", t)
        digest = hmac.new(key, counter, hashlib.sha1).digest()
        offset = digest[19] & 0x0F
        val = (
            ((digest[offset] & 0x7F) << 24)
            | ((digest[offset + 1] & 0xFF) << 16)
            | ((digest[offset + 2] & 0xFF) << 8)
            | (digest[offset + 3] & 0xFF)
        ) % 1_000_000
        step_code = f"{val:06d}"
        if hmac.compare_digest(step_code, target):
            return True
    return False

class DBWrapper:
    """Unified Database Adapter for SQLite and PostgreSQL."""
    def __init__(self, conn, is_pg=False):
        self.conn = conn
        self.is_pg = is_pg

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if not self.is_pg and exc_type is None:
            try:
                self.conn.commit()
            except Exception:
                pass
        conn, self.conn = self.conn, None
        if self.is_pg:
            _idle_connections.give_back(conn)
            return
        try:
            conn.close()
        except Exception:
            pass

    def execute(self, sql, params=()):
        if self.is_pg:
            # PostgreSQL compatibility adjustments
            sql_pg = sql.replace("?", "%s").replace("COLLATE NOCASE", "")
            cursor = self.conn.cursor()
            cursor.execute(sql_pg, params)
            return cursor
        else:
            return self.conn.execute(sql, params)

    def commit(self):
        if not self.is_pg:
            self.conn.commit()

    def cursor(self):
        return self.conn.cursor()

class IdleConnections:
    """PostgreSQL connections kept for the next request. Opening one takes about eight round trips, a query takes one."""
    KEEP = 8
    MAX_IDLE_SECONDS = 240

    def __init__(self):
        self._lock, self._idle = threading.Lock(), []

    def take(self):
        while True:
            with self._lock:
                if not self._idle:
                    return None
                conn, since = self._idle.pop()
            if time.monotonic() - since < self.MAX_IDLE_SECONDS and not self._has_ended(conn):
                return conn
            conn.close()

    def give_back(self, conn):
        """Only a connection with nothing left open on it is kept."""
        if not conn.closed and conn.autocommit and conn.get_transaction_status() == 0:
            with self._lock:
                if len(self._idle) < self.KEEP:
                    self._idle.append((conn, time.monotonic()))
                    return
        conn.close()

    @staticmethod
    def _has_ended(conn):
        """An idle connection has nothing to read, unless the database closed it, as Neon does when it goes to sleep."""
        with selectors.DefaultSelector() as selector:
            selector.register(conn, selectors.EVENT_READ)
            return bool(selector.select(0))


_idle_connections = IdleConnections()
state_lock = threading.RLock()
_config_lock = threading.RLock()
_db_lock = threading.RLock()
_db_initialized = False

def get_db():
    """Returns database connection wrapped in DBWrapper (PostgreSQL if DATABASE_URL is set, else SQLite)."""
    db_url = os.environ.get("DATABASE_URL")
    if db_url:
        conn = _idle_connections.take()
        if conn:
            return DBWrapper(conn, is_pg=True)
        import psycopg2
        if db_url.startswith("postgres://"):
            db_url = "postgresql://" + db_url[len("postgres://"):]
        last_err = None
        for attempt in range(3):
            try:
                conn = psycopg2.connect(db_url, connect_timeout=10, keepalives_idle=30, keepalives_interval=10,
                                        keepalives_count=3, tcp_user_timeout=15000)
                conn.autocommit = True
                return DBWrapper(conn, is_pg=True)
            except Exception as e:
                last_err = e
                sys.stderr.write(f"[DB] PostgreSQL connect attempt {attempt + 1} failed: {e}\n")
                time.sleep(0.3 * (attempt + 1))
        raise RuntimeError(f"PostgreSQL connection failed after retries: {last_err}")
    DEFAULT_DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=20.0, check_same_thread=False)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
    except Exception:
        pass
    return DBWrapper(conn, is_pg=False)

def _forget_shared_team_tokens(conn) -> None:
    """Teams used to get the one GitHub token of the server. A team may only use the connection of its owner."""
    for org_id, owner, token in conn.execute("SELECT org_id, owner_username, github_token FROM organizations WHERE github_token <> ''").fetchall():
        row = conn.execute("SELECT config_json FROM sync_accounts WHERE account_key = ?", (account_key(owner),)).fetchone()
        if not row or json.loads(row[0] or "{}").get("github", {}).get("token") != token:
            conn.execute("UPDATE organizations SET github_token = '' WHERE org_id = ?", (org_id,))


def init_db(force=False):
    global _db_initialized
    if _db_initialized and not force:
        return
    with _db_lock:
        if _db_initialized and not force:
            return
        with get_db() as conn:
            if conn.is_pg:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        username VARCHAR(255) PRIMARY KEY,
                        salt TEXT,
                        envelope TEXT,
                        created_at DOUBLE PRECISION,
                        updated_at DOUBLE PRECISION,
                        totp_secret TEXT,
                        totp_enabled INTEGER DEFAULT 0,
                        auth_salt TEXT,
                        auth_verifier TEXT
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS app_config (
                        key VARCHAR(128) PRIMARY KEY,
                        value_json TEXT NOT NULL,
                        updated_at DOUBLE PRECISION NOT NULL
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS user_sessions (
                        token_hash VARCHAR(64) PRIMARY KEY,
                        username VARCHAR(255),
                        account_id TEXT,
                        zk_only INTEGER NOT NULL DEFAULT 1,
                        created_at DOUBLE PRECISION NOT NULL,
                        expires_at DOUBLE PRECISION NOT NULL
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ephemeral_sends (
                        send_id VARCHAR(64) PRIMARY KEY,
                        ciphertext TEXT NOT NULL,
                        expires_at DOUBLE PRECISION NOT NULL,
                        views_left INTEGER NOT NULL,
                        created_at DOUBLE PRECISION NOT NULL
                    )
                """)
                for ddl in (
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_salt TEXT",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_verifier TEXT",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS account_id TEXT",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS account_version INTEGER NOT NULL DEFAULT 1",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS migration_verified INTEGER NOT NULL DEFAULT 0",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_generation INTEGER NOT NULL DEFAULT 0",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_key_id TEXT",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_public_key TEXT",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_wrapper_json TEXT",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS backup_generation INTEGER NOT NULL DEFAULT 0",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS backup_active_set_id TEXT",
                    "ALTER TABLE users ADD COLUMN IF NOT EXISTS sharing_public_key_jwk TEXT",
                    "ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS auth_method TEXT",
                ):
                    try:
                        conn.execute(ddl)
                    except Exception:
                        pass
                for ddl in (
                    "CREATE UNIQUE INDEX IF NOT EXISTS users_account_id_unique ON users (account_id)",
                    "CREATE TABLE IF NOT EXISTS recovery_challenges (challenge_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, purpose TEXT NOT NULL, generation INTEGER NOT NULL, account_version INTEGER NOT NULL, account_etag TEXT, nonce_base64url TEXT NOT NULL, context_id TEXT, proof_id TEXT, subject TEXT, expires_at DOUBLE PRECISION NOT NULL, consumed_at DOUBLE PRECISION, created_at DOUBLE PRECISION NOT NULL)",
                    "CREATE INDEX IF NOT EXISTS recovery_challenges_account_idx ON recovery_challenges (account_id, purpose, expires_at)",
                    "CREATE TABLE IF NOT EXISTS backup_sets (set_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation INTEGER NOT NULL, status TEXT NOT NULL, fingerprint TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL, expires_at DOUBLE PRECISION NOT NULL)",
                    "CREATE INDEX IF NOT EXISTS backup_sets_account_idx ON backup_sets (account_id, status, expires_at)",
                    "CREATE TABLE IF NOT EXISTS backup_keys (code_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, set_id TEXT NOT NULL, public_key_base64url TEXT NOT NULL, status TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL, used_at DOUBLE PRECISION)",
                    "CREATE INDEX IF NOT EXISTS backup_keys_set_idx ON backup_keys (account_id, set_id, status)",
                    "CREATE TABLE IF NOT EXISTS recovery_rate_limits (account_id TEXT NOT NULL, ip_hash TEXT NOT NULL, window_started_at DOUBLE PRECISION NOT NULL, failure_count INTEGER NOT NULL, PRIMARY KEY (account_id, ip_hash))",
                    "CREATE TABLE IF NOT EXISTS organizations (org_id VARCHAR(64) PRIMARY KEY, name VARCHAR(255) NOT NULL, owner_username VARCHAR(255) NOT NULL, github_repo TEXT, github_branch VARCHAR(128) DEFAULT 'main', github_token TEXT, vault_etag VARCHAR(64), created_at DOUBLE PRECISION NOT NULL, updated_at DOUBLE PRECISION NOT NULL)",
                    "CREATE TABLE IF NOT EXISTS org_members (org_id VARCHAR(64) NOT NULL, username VARCHAR(255) NOT NULL, role VARCHAR(32) NOT NULL DEFAULT 'member', wrapped_org_key_json TEXT NOT NULL, added_by VARCHAR(255), created_at DOUBLE PRECISION NOT NULL, PRIMARY KEY (org_id, username))",
                    "CREATE INDEX IF NOT EXISTS org_members_user_idx ON org_members (LOWER(username))",
                    "CREATE TABLE IF NOT EXISTS org_files (file_id VARCHAR(64) PRIMARY KEY, org_id VARCHAR(64) NOT NULL, encrypted_meta_json TEXT NOT NULL, storage_backend VARCHAR(32) NOT NULL, storage_ref TEXT NOT NULL, size_bytes INTEGER NOT NULL, uploaded_by VARCHAR(255) NOT NULL, created_at DOUBLE PRECISION NOT NULL)",
                    "CREATE INDEX IF NOT EXISTS org_files_org_idx ON org_files (org_id, created_at)",
                    "CREATE TABLE IF NOT EXISTS org_blobs (blob_key VARCHAR(160) PRIMARY KEY, org_id VARCHAR(64) NOT NULL, ciphertext TEXT NOT NULL, etag VARCHAR(64), updated_at DOUBLE PRECISION NOT NULL)",
                    "CREATE TABLE IF NOT EXISTS sync_accounts (account_key TEXT PRIMARY KEY, config_json TEXT, state_json TEXT, base_envelope TEXT, updated_at DOUBLE PRECISION NOT NULL)",
                    quick_unlock.TABLE.format(real="DOUBLE PRECISION"),
                    "CREATE INDEX IF NOT EXISTS quick_unlock_account_idx ON quick_unlock (account_id)",
                    "CREATE TABLE IF NOT EXISTS vault_snapshots (account_key TEXT NOT NULL, id TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL, source TEXT NOT NULL, item_count INTEGER, envelope TEXT NOT NULL, PRIMARY KEY (account_key, id))",
                ):
                    conn.execute(ddl)
                try:
                    conn.execute("ALTER TABLE recovery_challenges ADD COLUMN IF NOT EXISTS account_etag TEXT")
                except Exception:
                    pass
                try:
                    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_unique ON users (LOWER(username))")
                except Exception:
                    pass
            else:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS users (
                        username TEXT PRIMARY KEY COLLATE NOCASE,
                        salt TEXT,
                        envelope TEXT,
                        created_at REAL,
                        updated_at REAL,
                        totp_secret TEXT,
                        totp_enabled INTEGER DEFAULT 0,
                        auth_salt TEXT,
                        auth_verifier TEXT
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS user_sessions (
                        token_hash TEXT PRIMARY KEY,
                        username TEXT,
                        account_id TEXT,
                        zk_only INTEGER NOT NULL DEFAULT 1,
                        created_at REAL NOT NULL,
                        expires_at REAL NOT NULL
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ephemeral_sends (
                        send_id TEXT PRIMARY KEY,
                        ciphertext TEXT NOT NULL,
                        expires_at REAL NOT NULL,
                        views_left INTEGER NOT NULL,
                        created_at REAL NOT NULL
                    )
                """)
                for ddl in (
                    "ALTER TABLE users ADD COLUMN totp_secret TEXT",
                    "ALTER TABLE users ADD COLUMN totp_enabled INTEGER DEFAULT 0",
                    "ALTER TABLE users ADD COLUMN auth_salt TEXT",
                    "ALTER TABLE users ADD COLUMN auth_verifier TEXT",
                    "ALTER TABLE users ADD COLUMN account_id TEXT",
                    "ALTER TABLE users ADD COLUMN account_version INTEGER NOT NULL DEFAULT 1",
                    "ALTER TABLE users ADD COLUMN migration_verified INTEGER NOT NULL DEFAULT 0",
                    "ALTER TABLE users ADD COLUMN recovery_generation INTEGER NOT NULL DEFAULT 0",
                    "ALTER TABLE users ADD COLUMN recovery_key_id TEXT",
                    "ALTER TABLE users ADD COLUMN recovery_public_key TEXT",
                    "ALTER TABLE users ADD COLUMN recovery_wrapper_json TEXT",
                    "ALTER TABLE users ADD COLUMN backup_generation INTEGER NOT NULL DEFAULT 0",
                    "ALTER TABLE users ADD COLUMN backup_active_set_id TEXT",
                    "ALTER TABLE users ADD COLUMN sharing_public_key_jwk TEXT",
                    "ALTER TABLE user_sessions ADD COLUMN auth_method TEXT",
                ):
                    try:
                        conn.execute(ddl)
                    except Exception:
                        pass
                for ddl in (
                    "CREATE UNIQUE INDEX IF NOT EXISTS users_account_id_unique ON users (account_id)",
                    "CREATE TABLE IF NOT EXISTS recovery_challenges (challenge_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, purpose TEXT NOT NULL, generation INTEGER NOT NULL, account_version INTEGER NOT NULL, account_etag TEXT, nonce_base64url TEXT NOT NULL, context_id TEXT, proof_id TEXT, subject TEXT, expires_at REAL NOT NULL, consumed_at REAL, created_at REAL NOT NULL)",
                    "CREATE INDEX IF NOT EXISTS recovery_challenges_account_idx ON recovery_challenges (account_id, purpose, expires_at)",
                    "CREATE TABLE IF NOT EXISTS backup_sets (set_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation INTEGER NOT NULL, status TEXT NOT NULL, fingerprint TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL)",
                    "CREATE INDEX IF NOT EXISTS backup_sets_account_idx ON backup_sets (account_id, status, expires_at)",
                    "CREATE TABLE IF NOT EXISTS backup_keys (code_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, set_id TEXT NOT NULL, public_key_base64url TEXT NOT NULL, status TEXT NOT NULL, created_at REAL NOT NULL, used_at REAL)",
                    "CREATE INDEX IF NOT EXISTS backup_keys_set_idx ON backup_keys (account_id, set_id, status)",
                    "CREATE TABLE IF NOT EXISTS recovery_rate_limits (account_id TEXT NOT NULL, ip_hash TEXT NOT NULL, window_started_at REAL NOT NULL, failure_count INTEGER NOT NULL, PRIMARY KEY (account_id, ip_hash))",
                    "CREATE TABLE IF NOT EXISTS organizations (org_id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_username TEXT NOT NULL, github_repo TEXT, github_branch TEXT DEFAULT 'main', github_token TEXT, vault_etag TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL)",
                    "CREATE TABLE IF NOT EXISTS org_members (org_id TEXT NOT NULL, username TEXT NOT NULL COLLATE NOCASE, role TEXT NOT NULL DEFAULT 'member', wrapped_org_key_json TEXT NOT NULL, added_by TEXT, created_at REAL NOT NULL, PRIMARY KEY (org_id, username))",
                    "CREATE INDEX IF NOT EXISTS org_members_user_idx ON org_members (username)",
                    "CREATE TABLE IF NOT EXISTS org_files (file_id TEXT PRIMARY KEY, org_id TEXT NOT NULL, encrypted_meta_json TEXT NOT NULL, storage_backend TEXT NOT NULL, storage_ref TEXT NOT NULL, size_bytes INTEGER NOT NULL, uploaded_by TEXT NOT NULL, created_at REAL NOT NULL)",
                    "CREATE INDEX IF NOT EXISTS org_files_org_idx ON org_files (org_id, created_at)",
                    "CREATE TABLE IF NOT EXISTS org_blobs (blob_key TEXT PRIMARY KEY, org_id TEXT NOT NULL, ciphertext TEXT NOT NULL, etag TEXT, updated_at REAL NOT NULL)",
                    "CREATE TABLE IF NOT EXISTS sync_accounts (account_key TEXT PRIMARY KEY, config_json TEXT, state_json TEXT, base_envelope TEXT, updated_at REAL NOT NULL)",
                    quick_unlock.TABLE.format(real="REAL"),
                    "CREATE INDEX IF NOT EXISTS quick_unlock_account_idx ON quick_unlock (account_id)",
                    "CREATE TABLE IF NOT EXISTS vault_snapshots (account_key TEXT NOT NULL, id TEXT NOT NULL, created_at REAL NOT NULL, source TEXT NOT NULL, item_count INTEGER, envelope TEXT NOT NULL, PRIMARY KEY (account_key, id))",
                ):
                    conn.execute(ddl)
                try:
                    conn.execute("ALTER TABLE recovery_challenges ADD COLUMN account_etag TEXT")
                except Exception:
                    pass
            _forget_shared_team_tokens(conn)
        _db_initialized = True

try:
    init_db()
except Exception as e:
    sys.stderr.write(f"[DB] Startup init_db warning (will retry on first request): {e}\n")

_account_count = 0

def count_accounts() -> int:
    """Accounts are only ever added, so a count above zero holds until accounts_changed()."""
    global _account_count
    if not _account_count:
        init_db()
        with get_db() as conn:
            _account_count = int(conn.execute("SELECT count(*) FROM users").fetchone()[0])
    return _account_count

def accounts_changed() -> None:
    global _account_count
    _account_count = 0

def save_ephemeral_send(send_id, ciphertext, expires_at, views_left, created_at):
    init_db()
    with _db_lock:
        with get_db() as conn:
            now = time.time()
            conn.execute("DELETE FROM ephemeral_sends WHERE expires_at < ? OR views_left <= 0", (now,))
            conn.execute(
                "INSERT INTO ephemeral_sends (send_id, ciphertext, expires_at, views_left, created_at) VALUES (?, ?, ?, ?, ?)",
                (send_id, ciphertext, expires_at, views_left, created_at)
            )

def get_and_consume_ephemeral_send(send_id):
    init_db()
    now = time.time()
    with _db_lock:
        with get_db() as conn:
            cursor = conn.execute("SELECT ciphertext, expires_at, views_left FROM ephemeral_sends WHERE send_id = ?", (send_id,))
            row = cursor.fetchone()
            if not row:
                return None
            ciphertext, expires_at, views_left = row[0], row[1], row[2]
            if now > expires_at or views_left <= 0:
                conn.execute("DELETE FROM ephemeral_sends WHERE send_id = ?", (send_id,))
                return {"expired": True}
            new_views = views_left - 1
            if new_views <= 0:
                conn.execute("DELETE FROM ephemeral_sends WHERE send_id = ?", (send_id,))
            else:
                conn.execute("UPDATE ephemeral_sends SET views_left = ? WHERE send_id = ?", (new_views, send_id))
            return {"ciphertext": ciphertext, "views_left": new_views}

ephemeral_sends = {}

unlock_rate_limiter = {
    "failed_attempts": 0,
    "lockout_until": 0.0,
    "last_attempt": 0.0
}

def check_single_user_rate_limit() -> int:
    """Thread-safe check for single-user unlock lockout remaining seconds."""
    now = time.time()
    with state_lock:
        if now < unlock_rate_limiter["lockout_until"]:
            return int(unlock_rate_limiter["lockout_until"] - now) + 1
        return 0

def record_single_user_failed_attempt() -> int:
    """Thread-safe failure recorder for single-user unlock; returns lockout penalty seconds if triggered."""
    now = time.time()
    with state_lock:
        if now - unlock_rate_limiter.get("last_attempt", 0.0) > 900:
            unlock_rate_limiter["failed_attempts"] = 0
        unlock_rate_limiter["failed_attempts"] += 1
        unlock_rate_limiter["last_attempt"] = now
        attempts = unlock_rate_limiter["failed_attempts"]
        if attempts >= 5:
            penalty = min(300, 2 ** (attempts - 4) * 5)
            unlock_rate_limiter["lockout_until"] = now + penalty
            print(f"[Security Alert] Brute-force threshold reached ({attempts} failed attempts). Locked for {penalty}s.")
            return penalty
        return 0

def reset_single_user_rate_limit():
    """Thread-safe reset for single-user unlock rate limiter."""
    with state_lock:
        unlock_rate_limiter["failed_attempts"] = 0
        unlock_rate_limiter["lockout_until"] = 0.0
        unlock_rate_limiter["last_attempt"] = 0.0

per_key_rate_limiter = {}

def check_rate_limit(key: str) -> int:
    """Returns remaining lockout seconds (>0) if key is currently rate-limited, else 0."""
    now = time.time()
    with state_lock:
        rec = per_key_rate_limiter.get(key)
        if not rec:
            return 0
        if now < rec.get("lockout_until", 0.0):
            return int(rec["lockout_until"] - now) + 1
        return 0

def record_failed_attempt(key: str):
    now = time.time()
    with state_lock:
        if len(per_key_rate_limiter) > 5000:
            stale = [k for k, v in per_key_rate_limiter.items() if now - v.get("last_attempt", 0) > 3600]
            for k in stale:
                per_key_rate_limiter.pop(k, None)
        rec = per_key_rate_limiter.setdefault(key, {"failed_attempts": 0, "lockout_until": 0.0, "last_attempt": 0.0})
        if now - rec["last_attempt"] > 900:
            rec["failed_attempts"] = 0
        rec["failed_attempts"] += 1
        rec["last_attempt"] = now
        attempts = rec["failed_attempts"]
        if attempts >= 5:
            penalty = min(300, 2 ** (attempts - 4) * 5)
            rec["lockout_until"] = now + penalty
            print(f"[Security Alert] Rate limit triggered for {key} ({attempts} attempts). Locked for {penalty}s.")

def reset_rate_limit(key: str):
    with state_lock:
        per_key_rate_limiter.pop(key, None)

def prune_expired_sessions():
    now = time.time()
    with state_lock:
        expired_2fa = [k for k, v in temp_2fa_sessions.items() if v.get("expires_at", 0) < now]
        for k in expired_2fa:
            temp_2fa_sessions.pop(k, None)
        expired_setups = [k for k, v in temp_2fa_setups.items() if v.get("expires_at", 0) < now]
        for k in expired_setups:
            temp_2fa_setups.pop(k, None)
        expired_oauth = [k for k, v in oauth_states.items() if v.get("expires_at", 0) < now]
        for k in expired_oauth:
            oauth_states.pop(k, None)
        expired_sess = [
            k for k, v in active_sessions.items()
            if (v.get("expires_at") is not None and now > v["expires_at"])
            or (v.get("expires_at") is None and now - v.get("token_created_at", now) > DEFAULT_PERSISTENT_SESSION_TTL)
        ]
        for k in expired_sess:
            active_sessions.pop(k, None)
        active_sessions.prune_expired(now)
        expired_recovery = [k for k, v in recovery_sessions.items() if v.get("expires_at", 0) < now]
        for k in expired_recovery:
            recovery_sessions.pop(k, None)

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"

SECRET_CONFIG_KEYS = {
    "client_secret", "access_token", "refresh_token", "auth_token",
    "token", "pat", "password", "secret", "api_key", "private_key"
}

def is_masked_or_empty_secret(val) -> bool:
    """Return True if secret value is None, empty, or a masked placeholder."""
    if val is None:
        return True
    s = str(val).strip()
    if not s:
        return True
    if "••••" in s or "***" in s or set(s) <= {"*", "•"}:
        return True
    return False

def _deep_merge_config(dst: dict, src: dict, preserve_secrets: bool = True) -> dict:
    """Recursively merge src dict into dst, preserving existing secrets when omitted or masked."""
    if not isinstance(src, dict):
        return dst
    for k, v in src.items():
        if isinstance(v, dict):
            if not isinstance(dst.get(k), dict):
                dst[k] = {}
            _deep_merge_config(dst[k], v, preserve_secrets=preserve_secrets)
        elif preserve_secrets and k in SECRET_CONFIG_KEYS:
            if is_masked_or_empty_secret(v):
                continue
            dst[k] = v
        else:
            dst[k] = v
    return dst

def _redact_dict_secrets(obj):
    if isinstance(obj, dict):
        res = {}
        for k, v in obj.items():
            if k in SECRET_CONFIG_KEYS:
                is_set = bool(v)
                res[f"{k}_configured"] = is_set
                res[k] = "••••••••" if is_set else ""
            else:
                res[k] = _redact_dict_secrets(v)
        return res
    if isinstance(obj, list):
        return [_redact_dict_secrets(item) for item in obj]
    return obj

def redact_config(cfg: dict) -> dict:
    """Return a deep-copied config with all secrets masked and *_configured flags added."""
    return _redact_dict_secrets(copy.deepcopy(cfg))

_stored_config = None  # The settings row of PostgreSQL as text, "" when there is none, None until it was read.

def _read_stored_config() -> str:
    """Every request needs the settings and the database can be far away, so they are read once. One process serves an installation."""
    global _stored_config
    if _stored_config is None:
        init_db()
        with get_db() as conn:
            row = conn.execute("SELECT value_json FROM app_config WHERE key = ?", ("global_config",)).fetchone()
        _stored_config = (row and row[0]) or ""
    return _stored_config

def load_config():
    with _config_lock:
        cfg = copy.deepcopy(DEFAULT_CONFIG)
        if os.environ.get("DATABASE_URL"):
            try:
                stored = _read_stored_config()
                if stored:
                    db_cfg = json.loads(stored)
                    if isinstance(db_cfg, dict):
                        _deep_merge_config(cfg, db_cfg, preserve_secrets=False)
                        return cfg
            except Exception as e:
                print(f"[Config] Error loading DB config: {e}")
        if DEFAULT_CONFIG_PATH.exists():
            try:
                with open(DEFAULT_CONFIG_PATH, "r", encoding="utf-8") as f:
                    user_cfg = json.load(f)
                    if isinstance(user_cfg, dict):
                        _deep_merge_config(cfg, user_cfg, preserve_secrets=False)
                    return cfg
            except Exception as e:
                print(f"[Config] Error loading config: {e}, using defaults")
        return cfg

def save_config(cfg):
    global _stored_config
    with _config_lock:
        if os.environ.get("DATABASE_URL"):
            text, _stored_config = json.dumps(cfg), None
            try:
                init_db()
                with get_db() as conn:
                    conn.execute(
                        """
                        INSERT INTO app_config (key, value_json, updated_at)
                        VALUES (?, ?, ?)
                        ON CONFLICT (key) DO UPDATE SET
                            value_json = EXCLUDED.value_json,
                            updated_at = EXCLUDED.updated_at
                        """,
                        ("global_config", text, time.time()),
                    )
                _stored_config = text
            except Exception as e:
                print(f"[Config] Error saving DB config: {e}")
        cfg_dir = DEFAULT_CONFIG_PATH.parent
        cfg_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".config_", suffix=".tmp", dir=str(cfg_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            os.replace(tmp_name, DEFAULT_CONFIG_PATH)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return cfg

def load_tokens():
    if DEFAULT_TOKEN_PATH.exists():
        try:
            with open(DEFAULT_TOKEN_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return None

def save_tokens(tokens):
    DEFAULT_DATA_DIR.mkdir(parents=True, exist_ok=True)
    with open(DEFAULT_TOKEN_PATH, "w", encoding="utf-8") as f:
        json.dump(tokens, f, indent=2)

def open_system_browser(url):
    import subprocess
    import shutil
    for cmd in ["google-chrome-stable", "google-chrome", "chromium", "firefox", "xdg-open"]:
        if shutil.which(cmd):
            try:
                subprocess.Popen([cmd, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                print(f"[Au1Password] Launched system browser using {cmd}: {url[:60]}...")
                return True
            except Exception as e:
                print(f"[Au1Password] Failed to launch {cmd}: {e}")
    import webbrowser
    return webbrowser.open(url)

# Cryptography helpers (PBKDF2-HMAC-SHA256 & AES-256-GCM)
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations
    )
    return kdf.derive(password.encode("utf-8"))

def encrypt_vault(vault_data: dict, password: str = None, key: bytes = None, salt: bytes = None, iterations: int = 600000) -> tuple:
    if key is None:
        if not password:
            raise ValueError("Either password or key must be provided")
        salt = os.urandom(32)
        key = derive_key(password, salt, iterations)
    elif salt is None:
        salt = os.urandom(32)

    iv = os.urandom(12)
    aesgcm = AESGCM(key)

    plaintext = json.dumps(vault_data).encode("utf-8")
    ciphertext_and_tag = aesgcm.encrypt(iv, plaintext, b"au1password-vault-v1")

    split_idx = len(ciphertext_and_tag) - 16
    ciphertext = ciphertext_and_tag[:split_idx]
    tag = ciphertext_and_tag[split_idx:]

    envelope = {
        "version": 1,
        "format": "au1password-vault-v1",
        "kdf": {
            "algorithm": "PBKDF2-HMAC-SHA256",
            "salt_base64": base64.b64encode(salt).decode("ascii"),
            "iterations": iterations
        },
        "cipher": {
            "algorithm": "AES-256-GCM",
            "iv_base64": base64.b64encode(iv).decode("ascii"),
            "tag_base64": base64.b64encode(tag).decode("ascii")
        },
        "ciphertext_base64": base64.b64encode(ciphertext).decode("ascii"),
        "meta": {
            "last_modified": int(time.time()),
            "item_count": len(vault_data.get("items", []))
        }
    }
    return envelope, key, salt

def decrypt_vault(envelope: dict, password: str = None, key: bytes = None) -> tuple:
    fmt = envelope.get("format")
    if fmt not in ("au1password-vault-v1", "otter-vault-v1"):
        raise ValueError(f"Unsupported format: {fmt}")

    salt = base64.b64decode(envelope["kdf"]["salt_base64"])
    iterations = envelope["kdf"]["iterations"]

    iv = base64.b64decode(envelope["cipher"]["iv_base64"])
    tag = base64.b64decode(envelope["cipher"]["tag_base64"])
    ciphertext = base64.b64decode(envelope["ciphertext_base64"])
    ciphertext_and_tag = ciphertext + tag

    # AAD candidates: primary first, fallback second
    primary_aad = b"au1password-vault-v1" if fmt == "au1password-vault-v1" else b"otter-vault-v1"
    candidate_aads = [primary_aad, b"otter-vault-v1" if primary_aad == b"au1password-vault-v1" else b"au1password-vault-v1"]

    if key is not None:
        aesgcm = AESGCM(key)
        for aad in candidate_aads:
            try:
                plaintext = aesgcm.decrypt(iv, ciphertext_and_tag, aad)
                return json.loads(plaintext.decode("utf-8")), key, salt
            except Exception:
                pass
        raise ValueError("Decryption failed with provided key")

    if not password:
        raise ValueError("Either password or key must be provided")

    # Seamless Iteration Compatibility:
    # Try envelope iteration count first (e.g. 600,000), then fallback to legacy 250,000
    candidate_iterations = [iterations]
    if 250000 not in candidate_iterations:
        candidate_iterations.append(250000)
    if 600000 not in candidate_iterations:
        candidate_iterations.append(600000)

    last_error = None
    for it in candidate_iterations:
        candidate_key = derive_key(password, salt, it)
        aesgcm = AESGCM(candidate_key)
        for aad in candidate_aads:
            try:
                plaintext = aesgcm.decrypt(iv, ciphertext_and_tag, aad)
                return json.loads(plaintext.decode("utf-8")), candidate_key, salt
            except Exception as e:
                last_error = e

    raise last_error

def write_envelope_atomically(path: Path, envelope: dict, backup: bool = True):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(".tmp")
    with open(temp_path, "w", encoding="utf-8") as f:
        json.dump(envelope, f, indent=2)

    if backup and path.exists():
        backup_dir = DEFAULT_BACKUP_DIR
        backup_dir.mkdir(parents=True, exist_ok=True)
        backup_file = backup_dir / f"vault_{int(time.time())}.bak"
        shutil.copy2(path, backup_file)

    os.replace(temp_path, path)

# ==============================================================================
# ZERO-KNOWLEDGE AUTH & ENCRYPTED ENVELOPE HELPERS
# ==============================================================================

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-\.]{3,32}$")
FORBIDDEN_PLAINTEXT_ENVELOPE_KEYS = {"items", "folders", "password", "vault"}
_ZK_PRELOGIN_KEYS = {}
_prelogin_rate_limiter = {}

def _get_zk_prelogin_key() -> bytes:
    """Return a persistent per-install HMAC key for deterministic anti-enumeration fake salts."""
    key_path = DEFAULT_DATA_DIR / ".zk_prelogin_key"
    cache_key = str(key_path)
    with _config_lock:
        if cache_key in _ZK_PRELOGIN_KEYS:
            return _ZK_PRELOGIN_KEYS[cache_key]
        try:
            if key_path.exists():
                raw = bytes.fromhex(key_path.read_text(encoding="utf-8").strip())
                if len(raw) >= 32:
                    _ZK_PRELOGIN_KEYS[cache_key] = raw[:32]
                    return _ZK_PRELOGIN_KEYS[cache_key]
            key_path.parent.mkdir(parents=True, exist_ok=True)
            new_key = os.urandom(32)
            fd, tmp_name = tempfile.mkstemp(prefix=".zkkey_", suffix=".tmp", dir=str(key_path.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(new_key.hex())
                    f.flush()
                try:
                    os.chmod(tmp_name, 0o600)
                except OSError:
                    pass
                os.replace(tmp_name, key_path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
            _ZK_PRELOGIN_KEYS[cache_key] = new_key
            return new_key
        except Exception:
            fallback = os.urandom(32)
            _ZK_PRELOGIN_KEYS[cache_key] = fallback
            return fallback

def _check_prelogin_rate_limit(client_ip: str, limit: int = 60, window_secs: int = 60, scope: str = "prelogin") -> int:
    now = time.time()
    key = f"{scope}:{client_ip}"
    with state_lock:
        if len(_prelogin_rate_limiter) > 5000:
            stale = [k for k, v in _prelogin_rate_limiter.items() if not v or now - v[-1] > window_secs]
            for k in stale:
                _prelogin_rate_limiter.pop(k, None)
        timestamps = [ts for ts in _prelogin_rate_limiter.get(key, []) if now - ts < window_secs]
        if len(timestamps) >= limit:
            _prelogin_rate_limiter[key] = timestamps
            return max(1, int(window_secs - (now - timestamps[0])) + 1)
        timestamps.append(now)
        _prelogin_rate_limiter[key] = timestamps
        return 0

def _decode_b64_strict(val, field_name: str) -> bytes:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{field_name} must be a non-empty Base64 string")
    try:
        return base64.b64decode(val.strip(), validate=True)
    except Exception:
        raise ValueError(f"{field_name} is not valid Base64")

def _build_auth_verifier(auth_proof_bytes: bytes) -> str:
    if not isinstance(auth_proof_bytes, (bytes, bytearray)) or len(auth_proof_bytes) != 32:
        raise ValueError("auth_proof must be 32 bytes")
    server_salt = os.urandom(16)
    iterations = 100_000
    digest = hashlib.pbkdf2_hmac("sha256", bytes(auth_proof_bytes), server_salt, iterations, dklen=32)
    return (
        f"pbkdf2_sha256${iterations}$"
        f"{base64.b64encode(server_salt).decode('ascii')}$"
        f"{base64.b64encode(digest).decode('ascii')}"
    )

def _verify_auth_proof(auth_proof_bytes: bytes, stored_verifier: str) -> bool:
    if not isinstance(auth_proof_bytes, (bytes, bytearray)) or not isinstance(stored_verifier, str):
        return False
    parts = stored_verifier.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iters = int(parts[1])
        if not (100_000 <= iters <= 5_000_000):
            return False
        server_salt = base64.b64decode(parts[2], validate=True)
        expected_digest = base64.b64decode(parts[3], validate=True)
    except Exception:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", bytes(auth_proof_bytes), server_salt, iters, dklen=len(expected_digest))
    return secrets.compare_digest(candidate, expected_digest)

def _derive_legacy_auth_material(password: str, kdf_iterations: int) -> tuple:
    auth_salt = os.urandom(32)
    auth_salt_b64 = base64.b64encode(auth_salt).decode("ascii")
    k_auth = derive_key(password, auth_salt, kdf_iterations)
    return auth_salt_b64, _build_auth_verifier(k_auth)

def validate_encrypted_envelope(env, allow_legacy_format: bool = False, min_iterations: int = 100_000) -> dict:
    """Validate VaultEnvelope boundary (Spec §3.4): strict au1password-vault-v1, no plaintext keys."""
    if not isinstance(env, dict):
        raise ValueError("Envelope must be a JSON object")
    if any(k in env for k in FORBIDDEN_PLAINTEXT_ENVELOPE_KEYS):
        raise ValueError("Plaintext vault fields (items, folders, password, vault) are forbidden in encrypted envelope")
    fmt = env.get("format")
    if allow_legacy_format:
        if fmt not in ("au1password-vault-v1", "otter-vault-v1"):
            raise ValueError("Unsupported envelope format")
    elif fmt != "au1password-vault-v1":
        raise ValueError("Envelope format must be 'au1password-vault-v1'")

    version = env.get("version")
    if isinstance(version, bool) or version != 1:
        raise ValueError("Envelope version must be 1")

    kdf = env.get("kdf")
    if not isinstance(kdf, dict) or kdf.get("algorithm") != "PBKDF2-HMAC-SHA256":
        raise ValueError("Envelope kdf.algorithm must be 'PBKDF2-HMAC-SHA256'")
    salt_bytes = _decode_b64_strict(kdf.get("salt_base64"), "kdf.salt_base64")
    if len(salt_bytes) < 16:
        raise ValueError("Envelope kdf.salt_base64 must decode to at least 16 bytes")
    iters = kdf.get("iterations")
    if isinstance(iters, bool) or not isinstance(iters, int) or not (min_iterations <= iters <= 5_000_000):
        raise ValueError(f"Envelope kdf.iterations must be an integer between {min_iterations} and 5000000")

    cipher = env.get("cipher")
    if not isinstance(cipher, dict) or cipher.get("algorithm") != "AES-256-GCM":
        raise ValueError("Envelope cipher.algorithm must be 'AES-256-GCM'")
    iv_bytes = _decode_b64_strict(cipher.get("iv_base64"), "cipher.iv_base64")
    if len(iv_bytes) != 12:
        raise ValueError("Envelope cipher.iv_base64 must decode to 12 bytes")
    tag_bytes = _decode_b64_strict(cipher.get("tag_base64"), "cipher.tag_base64")
    if len(tag_bytes) != 16:
        raise ValueError("Envelope cipher.tag_base64 must decode to 16 bytes")

    ct_bytes = _decode_b64_strict(env.get("ciphertext_base64"), "ciphertext_base64")
    if len(ct_bytes) == 0:
        raise ValueError("Envelope ciphertext_base64 must be non-empty")
    return env

def validate_cloud_envelope(env) -> dict:
    """Only the ciphertext is authenticated, so nothing may stand around it that this app did not write.

    An old vault can have a low iteration count. The caller compares it with the count of the stored vault.
    """
    validate_encrypted_envelope(env, allow_legacy_format=True, min_iterations=1)
    meta = env.get("meta", {})
    for part, fields in ((env, {"version", "format", "kdf", "cipher", "ciphertext_base64", "meta"}), (meta, {"last_modified", "item_count"}),
                         (env["kdf"], {"algorithm", "salt_base64", "iterations"}), (env["cipher"], {"algorithm", "iv_base64", "tag_base64"})):
        if not isinstance(part, dict) or not part.keys() <= fields:
            raise ValueError("The envelope has unknown fields")
    if type(env["version"]) is not int or any(type(value) is not int or not 0 <= value < 2 ** 53 for value in meta.values()):
        raise ValueError("The envelope has invalid numbers")
    return env

def is_vault(vault) -> bool:
    """A file can open with the right key and still hold no vault. Such a file must not replace one."""
    folders = vault.get("folders") if isinstance(vault, dict) else None
    return (isinstance(vault, dict) and isinstance(vault.get("items"), list) and all(isinstance(i, dict) for i in vault["items"])
            and (folders is None or isinstance(folders, list) and all(isinstance(f, str) for f in folders)))

def _has_another_key(envelope, stored) -> bool:
    """A save that does so must name the version it replaces. Otherwise a mix-up of two vaults would go unnoticed."""
    return any(envelope["kdf"][field] != stored["kdf"][field] for field in ("salt_base64", "iterations"))

ANOTHER_KEY_ERROR = {"error": "This vault was locked with another key. Name the version it replaces.", "code": "another_key"}

def _compute_envelope_etag(env_or_str) -> str:
    if isinstance(env_or_str, str):
        try:
            parsed = json.loads(env_or_str)
            canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":")).encode("utf-8")
        except Exception:
            canonical = env_or_str.encode("utf-8")
    elif isinstance(env_or_str, dict):
        canonical = json.dumps(env_or_str, sort_keys=True, separators=(",", ":")).encode("utf-8")
    else:
        canonical = json.dumps(env_or_str, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()

def _compute_account_etag(account_id, account_version, envelope):
    material = "\x00".join((
        str(account_id),
        str(account_version),
        _compute_envelope_etag(envelope or ""),
    )).encode("utf-8")
    return hashlib.sha256(material).hexdigest()

_GENERIC_RECOVERY_ERROR = "Unable to process recovery request"

def _generic_recovery_failure(status=401):
    return {"error": _GENERIC_RECOVERY_ERROR}, status

@contextmanager
def _db_transaction(conn):
    prev_autocommit = None
    if conn.is_pg:
        prev_autocommit = conn.conn.autocommit
        conn.conn.autocommit = False
        conn.execute("BEGIN")
    else:
        conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.conn.commit()
    except Exception:
        conn.conn.rollback()
        raise
    finally:
        if conn.is_pg and prev_autocommit is not None:
            conn.conn.autocommit = prev_autocommit

def _forget_old_vault_key(conn, username):
    """Call in the transaction that changes an account's vault key: nothing the old key opens may stay usable."""
    conn.execute("DELETE FROM vault_snapshots WHERE account_key = ?", (account_key(username),))
    conn.execute("UPDATE sync_accounts SET base_envelope = NULL WHERE account_key = ?", (account_key(username),))
    conn.execute("DELETE FROM quick_unlock WHERE account_id = (SELECT account_id FROM users WHERE LOWER(username) = LOWER(?))", (username,))

def _valid_expected_version(value):
    return not isinstance(value, bool) and isinstance(value, int) and value > 0

def _validate_expected_state(body):
    version = body.get("expected_version")
    etag = body.get("expected_etag")
    if not _valid_expected_version(version) or not isinstance(etag, str) or not etag:
        raise RecoveryProtocolError("invalid request")
    return version, etag

def _account_row_by_id(conn, account_id):
    return conn.execute(
        "SELECT username, account_id, account_version, envelope, recovery_generation, recovery_key_id, recovery_public_key, recovery_wrapper_json, backup_generation, backup_active_set_id, auth_salt, auth_verifier, totp_secret, totp_enabled "
        "FROM users WHERE account_id = ?",
        (account_id,),
    ).fetchone()

def _lock_account_row_by_id(conn, account_id):
    if conn.is_pg:
        conn.execute("SELECT account_id FROM users WHERE account_id = ? FOR UPDATE", (account_id,)).fetchone()
    return _account_row_by_id(conn, account_id)

class _RecoveryStateConflict(Exception):
    pass

def _account_state_payload(row):
    if not row:
        return None
    return {
        "account_id": row[1],
        "account_version": int(row[2] or 1),
        "account_etag": _compute_account_etag(row[1], int(row[2] or 1), row[3]),
        "recovery_generation": int(row[4] or 0),
        "recovery_enrolled": bool(row[6] and row[7]),
        "backup_generation": int(row[8] or 0),
        "backup_active": bool(row[9]),
    }

def _recovery_ip_hash(client_ip):
    return hashlib.sha256(str(client_ip or "unknown").encode("utf-8")).hexdigest()

def _recovery_rate_limited(conn, account_id, ip_hash, now):
    row = conn.execute(
        "SELECT window_started_at, failure_count FROM recovery_rate_limits WHERE account_id = ? AND ip_hash = ?",
        (account_id, ip_hash),
    ).fetchone()
    if not row:
        return False
    started, failures = float(row[0]), int(row[1])
    return now - started < RECOVERY_RATE_WINDOW_SECONDS and failures >= RECOVERY_RATE_LIMIT

def _record_recovery_failure(conn, account_id, ip_hash, now):
    conn.execute(
        "INSERT INTO recovery_rate_limits (account_id, ip_hash, window_started_at, failure_count) VALUES (?, ?, ?, 1) "
        "ON CONFLICT (account_id, ip_hash) DO UPDATE SET "
        "window_started_at = CASE WHEN excluded.window_started_at - recovery_rate_limits.window_started_at >= ? "
        "THEN excluded.window_started_at ELSE recovery_rate_limits.window_started_at END, "
        "failure_count = CASE WHEN excluded.window_started_at - recovery_rate_limits.window_started_at >= ? "
        "THEN 1 ELSE recovery_rate_limits.failure_count + 1 END",
        (account_id, ip_hash, now, RECOVERY_RATE_WINDOW_SECONDS, RECOVERY_RATE_WINDOW_SECONDS),
    )
    row = conn.execute(
        "SELECT failure_count FROM recovery_rate_limits WHERE account_id = ? AND ip_hash = ?",
        (account_id, ip_hash),
    ).fetchone()
    return int(row[0])

def _clear_recovery_failures(conn, account_id, ip_hash):
    conn.execute("DELETE FROM recovery_rate_limits WHERE account_id = ? AND ip_hash = ?", (account_id, ip_hash))

def _require_protocol_fields(body, required, optional=()):
    if not isinstance(body, dict):
        raise RecoveryProtocolError("invalid request")
    keys = set(body)
    if not set(required).issubset(keys) or keys.difference(set(required) | set(optional)):
        raise RecoveryProtocolError("invalid request")

# ==============================================================================
# REAL GOOGLE DRIVE V3 & OAUTH 2.0 INTEGRATION
# ==============================================================================

def gdrive_refresh_access_token(tokens, client_id, client_secret):
    refresh_token = tokens.get("refresh_token")
    if not refresh_token:
        raise ValueError("No refresh token available")

    token_url = "https://oauth2.googleapis.com/token"
    post_data = {
        "client_id": client_id,
        "refresh_token": refresh_token,
        "grant_type": "refresh_token"
    }
    if client_secret:
        post_data["client_secret"] = client_secret

    encoded_data = urllib.parse.urlencode(post_data).encode("utf-8")
    req = urllib.request.Request(token_url, data=encoded_data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")

    with urllib.request.urlopen(req) as resp:
        new_tokens = json.loads(resp.read().decode("utf-8"))

    tokens["access_token"] = new_tokens["access_token"]
    tokens["expires_at"] = time.time() + new_tokens.get("expires_in", 3600)
    save_tokens(tokens)
    return tokens["access_token"]

def gdrive_get_valid_token(cfg):
    tokens = load_tokens()
    if not tokens:
        raise ValueError("Google Drive is not connected. Please authenticate in Settings.")

    target_folder = cfg["gdrive"].get("target_folder", "appDataFolder")
    if target_folder in ("MyDrive", "root"):
        token_scopes = tokens.get("scope", "").split()
        has_drive_scope = any(s in ("https://www.googleapis.com/auth/drive", "https://www.googleapis.com/auth/drive.file") for s in token_scopes)
        if not has_drive_scope:
            raise ValueError(
                "Google Account needs 'drive.file' scope for My Drive. "
                "Please click 'Re-connect' in Settings to grant Drive access, or change Target Folder back to 'appDataFolder'."
            )

    client_id = cfg["gdrive"]["client_id"]
    client_secret = cfg["gdrive"]["client_secret"]

    # If expires in under 60 seconds, refresh
    if time.time() >= (tokens.get("expires_at", 0) - 60):
        return gdrive_refresh_access_token(tokens, client_id, client_secret)
    return tokens["access_token"]

def gdrive_find_vault_file(token, target_folder="appDataFolder"):
    spaces = "drive" if target_folder in ("MyDrive", "root") else "appDataFolder"
    # Search for canonical au1password-vault.enc first, then fallback to legacy otter-vault.enc
    for fname in ("au1password-vault.enc", "otter-vault.enc"):
        q = urllib.parse.quote(f"name = '{fname}' and trashed = false")
        fields = urllib.parse.quote("files(id, name, modifiedTime, size)")
        url = f"https://www.googleapis.com/drive/v3/files?spaces={spaces}&q={q}&fields={fields}"

        req = urllib.request.Request(url, method="GET")
        req.add_header("Authorization", f"Bearer {token}")

        try:
            with urllib.request.urlopen(req) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                files = data.get("files", [])
                if files:
                    return files[0]
        except Exception:
            pass
    return None

def gdrive_upload_vault(token, vault_path, target_folder="appDataFolder"):
    with open(vault_path, "rb") as f:
        file_bytes = f.read()

    existing_file = gdrive_find_vault_file(token, target_folder)

    if existing_file:
        # Update existing file content
        file_id = existing_file["id"]
        upload_url = f"https://www.googleapis.com/upload/drive/v3/files/{file_id}?uploadType=media"
        req = urllib.request.Request(upload_url, data=file_bytes, method="PATCH")
        req.add_header("Authorization", f"Bearer {token}")
        req.add_header("Content-Type", "application/octet-stream")
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8")), "updated"
    else:
        # Create new file using multipart upload
        boundary = f"-------Au1PasswordBoundary{int(time.time())}"
        parent_id = "root" if target_folder in ("MyDrive", "root") else "appDataFolder"
        metadata = {
            "name": "au1password-vault.enc",
            "parents": [parent_id]
        }
        meta_part = json.dumps(metadata).encode("utf-8")

        body = (
            f"--{boundary}\r\n"
            f"Content-Type: application/json; charset=UTF-8\r\n\r\n"
        ).encode("utf-8") + meta_part + f"\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n".encode("utf-8") + file_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

        upload_url = "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart"
        req = urllib.request.Request(upload_url, data=body, method="POST")
        req.add_header("Authorization", f"Bearer {token}")
        req.add_header("Content-Type", f"multipart/related; boundary={boundary}")
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read().decode("utf-8")), "created"

def gdrive_download_vault(token, file_id, dest_path):
    download_url = f"https://www.googleapis.com/drive/v3/files/{file_id}?alt=media"
    req = urllib.request.Request(download_url, method="GET")
    req.add_header("Authorization", f"Bearer {token}")

    with urllib.request.urlopen(req) as resp:
        content = resp.read()

    # Validate that it is valid JSON envelope
    parsed = json.loads(content.decode("utf-8"))
    if parsed.get("format") not in ("au1password-vault-v1", "otter-vault-v1"):
        raise ValueError("Downloaded file is not a valid vault envelope")

    write_envelope_atomically(dest_path, parsed, backup=True)
    return parsed

# ==============================================================================
# MULTI-CLOUD SYNC ENGINES: GITHUB, GITLAB, SAFEHOST
# ==============================================================================

def github_test_connection(token: str) -> dict:
    """Validate GitHub Personal Access Token."""
    if not token:
        raise ValueError("GitHub token is required")
    req = urllib.request.Request("https://api.github.com/user")
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/vnd.github.v3+json")
    req.add_header("User-Agent", "Au1Password-Vault/1.0")
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return {"login": data.get("login"), "name": data.get("name"), "id": data.get("id")}


def github_create_private_repo(token: str, repo_name: str = "au1password-vault") -> dict:
    """Auto-create (or reuse existing private) GitHub repository for Zero-Knowledge vault sync."""
    if not token:
        raise ValueError("GitHub Personal Access Token (PAT) is required")
    user_info = github_test_connection(token)
    login = str(user_info.get("login") or "").strip()
    if not login:
        raise ValueError("Could not determine GitHub username from token")

    raw_name = str(repo_name or "").strip()
    if "/" in raw_name:
        raw_name = raw_name.split("/", 1)[1].strip()
    if not raw_name:
        raw_name = "au1password-vault"
    if not re.match(r"^[A-Za-z0-9._-]{1,100}$", raw_name):
        raise ValueError("Invalid repository name. Use letters, numbers, '.', '_' or '-' only.")

    payload = {
        "name": raw_name,
        "description": "Au1Password Zero-Knowledge Encrypted Vault",
        "private": True,
        "auto_init": True
    }
    req = urllib.request.Request(
        "https://api.github.com/user/repos",
        data=json.dumps(payload).encode("utf-8"),
        method="POST"
    )
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/vnd.github.v3+json")
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "Au1Password-Vault/1.0")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return {
                "full_name": data.get("full_name") or f"{login}/{raw_name}",
                "default_branch": data.get("default_branch") or "main",
                "html_url": data.get("html_url") or f"https://github.com/{login}/{raw_name}",
                "created": True,
                "already_exists": False,
                "login": login
            }
    except urllib.error.HTTPError as e:
        if e.code == 403:
            raise ValueError("GitHub token lacks 'repo' scope to create repositories. Create a PAT with 'repo' scope.")
        if e.code == 422:
            # Repo may already exist under this user — inspect and reuse if private
            check_req = urllib.request.Request(f"https://api.github.com/repos/{login}/{raw_name}")
            check_req.add_header("Authorization", f"Bearer {token}")
            check_req.add_header("Accept", "application/vnd.github.v3+json")
            check_req.add_header("User-Agent", "Au1Password-Vault/1.0")
            existing = None
            try:
                with urllib.request.urlopen(check_req, timeout=10) as existing_resp:
                    existing = json.loads(existing_resp.read().decode("utf-8"))
            except Exception:
                pass
            if existing and not existing.get("private"):
                raise ValueError(f"The repository {login}/{raw_name} is public. Make it private or choose another name.")
            if existing:
                return {
                    "full_name": existing.get("full_name") or f"{login}/{raw_name}",
                    "default_branch": existing.get("default_branch") or "main",
                    "html_url": existing.get("html_url") or f"https://github.com/{login}/{raw_name}",
                    "created": False,
                    "already_exists": True,
                    "private": True,
                    "login": login
                }
        body = ""
        try:
            body = e.read().decode("utf-8", errors="ignore")
        except Exception:
            pass
        raise ValueError(f"GitHub repo creation failed (HTTP {e.code}): {body[:200]}")

def _github_api(token: str, path: str, method: str = "GET", payload: dict = None, accept: str = "application/vnd.github+json") -> bytes:
    req = urllib.request.Request(
        f"https://api.github.com{path}",
        data=json.dumps(payload).encode("utf-8") if payload is not None else None,
        method=method,
    )
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", accept)
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "Au1Password-Vault/1.0")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def github_can_write(token: str, repo: str) -> bool:
    try:
        return bool((json.loads(_github_api(token, f"/repos/{repo}")).get("permissions") or {}).get("push"))
    except (OSError, ValueError, HTTPException):
        return False


def _github_contents_path(cfg_gh: dict) -> str:
    repo = cfg_gh["repo"].strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", repo):
        raise ValueError("GitHub repository must be specified as 'owner/repo'")
    return f"/repos/{repo}/contents/{urllib.parse.quote(cfg_gh.get('file_path') or 'vault.enc')}"


def github_read_vault(cfg_gh: dict):
    """Bytes of the vault file on GitHub, or None. The raw media type is the one that also works above 1 MB."""
    token = cfg_gh["token"].strip()
    if cfg_gh.get("target_type") == "gist":
        data = json.loads(_github_api(token, f"/gists/{urllib.parse.quote(cfg_gh['gist_id'], safe='')}"))
        found = (data.get("files") or {}).get(cfg_gh.get("file_path") or "vault.enc")
        if found and found.get("truncated"):
            raise ValueError("This vault is too large for a Gist. Connect a repository instead.")
        return found["content"].encode("utf-8") if found else None
    ref = urllib.parse.quote(cfg_gh.get("branch") or "main")
    try:
        return _github_api(token, f"{_github_contents_path(cfg_gh)}?ref={ref}", accept="application/vnd.github.raw+json")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def github_write_vault(cfg_gh: dict, raw: bytes, previous) -> dict:
    """Store the vault file. GitHub refuses the write when the file is no longer `previous`."""
    token = cfg_gh["token"].strip()
    if cfg_gh.get("target_type") == "gist":
        files = {cfg_gh.get("file_path") or "vault.enc": {"content": raw.decode("utf-8")}}
        _github_api(token, f"/gists/{urllib.parse.quote(cfg_gh['gist_id'], safe='')}", "PATCH", {"files": files})
        return {"action": "updated", "provider": "github_gist"}
    payload = {
        "message": f"Au1Password vault sync [{time.strftime('%Y-%m-%d %H:%M:%S')}]",
        "content": base64.b64encode(raw).decode("ascii"),
        "branch": cfg_gh.get("branch") or "main",
    }
    if previous is not None:
        payload["sha"] = file_revision(previous)
    res = json.loads(_github_api(token, _github_contents_path(cfg_gh), "PUT", payload))
    return {"commit": res.get("commit", {}).get("sha", "")[:7], "action": "updated" if previous is not None else "created", "provider": "github"}


def github_put_raw_file(token: str, repo: str, branch: str, file_path: str, raw_bytes: bytes, commit_msg: str) -> dict:
    """Relay zero-knowledge encrypted bytes to a GitHub Private Repository file."""
    if not token or not repo or "/" not in repo:
        raise ValueError("Organization GitHub repo is not configured")
    branch = (branch or "main").strip() or "main"
    clean_path = file_path.lstrip("/")
    api_url = f"https://api.github.com/repos/{repo}/contents/{urllib.parse.quote(clean_path)}"
    sha = None
    try:
        check_req = urllib.request.Request(f"{api_url}?ref={urllib.parse.quote(branch)}")
        check_req.add_header("Authorization", f"Bearer {token}")
        check_req.add_header("Accept", "application/vnd.github.v3+json")
        check_req.add_header("User-Agent", "Au1Password-Vault/1.0")
        with urllib.request.urlopen(check_req, timeout=12) as resp:
            sha = json.loads(resp.read().decode("utf-8")).get("sha")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    payload = {
        "message": commit_msg,
        "content": base64.b64encode(raw_bytes).decode("ascii"),
        "branch": branch,
    }
    if sha:
        payload["sha"] = sha
    put_req = urllib.request.Request(api_url, data=json.dumps(payload).encode("utf-8"), method="PUT")
    put_req.add_header("Authorization", f"Bearer {token}")
    put_req.add_header("Accept", "application/vnd.github.v3+json")
    put_req.add_header("Content-Type", "application/json")
    put_req.add_header("User-Agent", "Au1Password-Vault/1.0")
    with urllib.request.urlopen(put_req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return {"sha": data.get("content", {}).get("sha"), "path": clean_path}


def github_get_raw_file(token: str, repo: str, branch: str, file_path: str) -> tuple:
    """Fetch zero-knowledge encrypted bytes from a GitHub Private Repository file."""
    if not token or not repo or "/" not in repo:
        raise ValueError("Organization GitHub repo is not configured")
    branch = (branch or "main").strip() or "main"
    clean_path = file_path.lstrip("/")
    api_url = f"https://api.github.com/repos/{repo}/contents/{urllib.parse.quote(clean_path)}?ref={urllib.parse.quote(branch)}"
    req = urllib.request.Request(api_url)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/vnd.github.v3+json")
    req.add_header("User-Agent", "Au1Password-Vault/1.0")
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        content_b64 = data.get("content", "")
        if not content_b64 and data.get("download_url"):
            dl_req = urllib.request.Request(data["download_url"])
            dl_req.add_header("Authorization", f"Bearer {token}")
            dl_req.add_header("User-Agent", "Au1Password-Vault/1.0")
            with urllib.request.urlopen(dl_req, timeout=30) as dl_resp:
                return dl_resp.read(), data.get("sha")
        return base64.b64decode(content_b64), data.get("sha")


def github_delete_raw_file(token: str, repo: str, branch: str, file_path: str, commit_msg: str) -> None:
    """Delete an encrypted file from a GitHub Private Repository."""
    if not token or not repo or "/" not in repo:
        return
    branch = (branch or "main").strip() or "main"
    clean_path = file_path.lstrip("/")
    api_url = f"https://api.github.com/repos/{repo}/contents/{urllib.parse.quote(clean_path)}"
    try:
        check_req = urllib.request.Request(f"{api_url}?ref={urllib.parse.quote(branch)}")
        check_req.add_header("Authorization", f"Bearer {token}")
        check_req.add_header("Accept", "application/vnd.github.v3+json")
        check_req.add_header("User-Agent", "Au1Password-Vault/1.0")
        with urllib.request.urlopen(check_req, timeout=12) as resp:
            sha = json.loads(resp.read().decode("utf-8")).get("sha")
    except Exception:
        return
    if not sha:
        return
    payload = {"message": commit_msg, "sha": sha, "branch": branch}
    del_req = urllib.request.Request(api_url, data=json.dumps(payload).encode("utf-8"), method="DELETE")
    del_req.add_header("Authorization", f"Bearer {token}")
    del_req.add_header("Accept", "application/vnd.github.v3+json")
    del_req.add_header("Content-Type", "application/json")
    del_req.add_header("User-Agent", "Au1Password-Vault/1.0")
    try:
        urllib.request.urlopen(del_req, timeout=15).close()
    except Exception:
        pass


_DISALLOWED_SYNC_HOSTNAMES = {
    "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback",
    "metadata", "metadata.google.internal", "instance-data",
}

def _is_unsafe_ip(ip_obj) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        return _is_unsafe_ip(ip_obj.ipv4_mapped)
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in ipaddress.ip_network("100.64.0.0/10") or ip_obj in ipaddress.ip_network("0.0.0.0/8"):
            return True
    return False

def _parse_ip_literal(host: str):
    clean = host.strip("[]")
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(clean))
    except OSError:
        return None

def validate_sync_url(url: str, resolve_dns: bool = True) -> str:
    """Validate remote sync URLs against SSRF (HTTPS only, public hosts/IPs)."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Sync URL is required")
    cleaned = url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError("Sync URL must use the https:// scheme")
    if parsed.username or parsed.password:
        raise ValueError("Sync URL must not contain embedded credentials")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Sync URL must include a valid hostname")
    if (
        host in _DISALLOWED_SYNC_HOSTNAMES
        or host.endswith(".local")
        or host.endswith(".localhost")
        or host.endswith(".internal")
        or host.endswith(".arpa")
    ):
        raise ValueError(f"Sync URL host '{host}' is disallowed")

    ip_lit = _parse_ip_literal(host)
    if ip_lit is not None:
        if _is_unsafe_ip(ip_lit):
            raise ValueError(f"Sync URL IP '{ip_lit}' is in a disallowed private, loopback, or metadata range")
        return cleaned

    if resolve_dns:
        port = parsed.port or 443
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            for info in infos:
                sockaddr = info[4]
                if sockaddr:
                    resolved_ip = _parse_ip_literal(sockaddr[0])
                    if resolved_ip is not None and _is_unsafe_ip(resolved_ip):
                        raise ValueError(f"Sync URL host '{host}' resolves to a disallowed IP address")
        except socket.gaierror:
            pass

    return cleaned

class _SafeSyncRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_sync_url(newurl, resolve_dns=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

_SAFE_SYNC_OPENER = urllib.request.build_opener(_SafeSyncRedirectHandler)

def _safe_sync_urlopen(req, timeout=15):
    validate_sync_url(req.full_url, resolve_dns=True)
    return _SAFE_SYNC_OPENER.open(req, timeout=timeout)

def _normalize_sync_provider_fields(provider: str, p_cfg: dict) -> dict:
    if not isinstance(p_cfg, dict):
        return {}
    out = dict(p_cfg)
    if provider == "github" and "type" in out and "target_type" not in out:
        out["target_type"] = out.pop("type")
    elif provider == "gitlab":
        if "server" in out and "server_url" not in out:
            out["server_url"] = out.pop("server")
        if "project" in out and "project_id" not in out:
            out["project_id"] = out.pop("project")
    elif provider == "safehost":
        if "endpoint" in out and "endpoint_url" not in out:
            out["endpoint_url"] = out.pop("endpoint")
        if "token" in out and "auth_token" not in out:
            out["auth_token"] = out.pop("token")
    return out

def _validate_sync_urls_in_config(sync_section: dict):
    if not isinstance(sync_section, dict):
        return
    gl = sync_section.get("gitlab")
    if isinstance(gl, dict):
        raw_gl_url = gl.get("server_url")
        if raw_gl_url is not None and not isinstance(raw_gl_url, str):
            raise ValueError("GitLab server_url must be a string")
        gl_url = (raw_gl_url or "").strip()
        if gl_url:
            validate_sync_url(gl_url, resolve_dns=True)
    sh = sync_section.get("safehost")
    if isinstance(sh, dict):
        raw_sh_url = sh.get("endpoint_url")
        if raw_sh_url is not None and not isinstance(raw_sh_url, str):
            raise ValueError("SafeHost endpoint_url must be a string")
        sh_url = (raw_sh_url or "").strip()
        if sh_url:
            validate_sync_url(sh_url, resolve_dns=True)

def gitlab_test_connection(server_url: str, token: str) -> dict:
    """Validate GitLab Personal/Project Access Token."""
    if not token:
        raise ValueError("GitLab token is required")
    base_url = validate_sync_url((server_url or "https://gitlab.com").rstrip("/"))
    req = urllib.request.Request(f"{base_url}/api/v4/user")
    req.add_header("PRIVATE-TOKEN", token)
    req.add_header("User-Agent", "Au1Password-Vault/1.0")
    with _safe_sync_urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return {"username": data.get("username"), "name": data.get("name"), "id": data.get("id")}

def _gitlab_file_url(cfg_gl: dict) -> str:
    server_url = validate_sync_url((cfg_gl.get("server_url") or "https://gitlab.com").rstrip("/"))
    project = urllib.parse.quote(str(cfg_gl["project_id"]).strip(), safe="")
    file_path = urllib.parse.quote(cfg_gl.get("file_path") or "vault.enc", safe="")
    return f"{server_url}/api/v4/projects/{project}/repository/files/{file_path}"


def gitlab_read_vault(cfg_gl: dict):
    ref = urllib.parse.quote(cfg_gl.get("branch") or "main")
    req = urllib.request.Request(f"{_gitlab_file_url(cfg_gl)}/raw?ref={ref}")
    req.add_header("PRIVATE-TOKEN", cfg_gl["token"].strip())
    req.add_header("User-Agent", "Au1Password-Vault/1.0")
    return _read_or_none(req)


def gitlab_write_vault(cfg_gl: dict, raw: bytes, previous) -> dict:
    payload = {
        "branch": cfg_gl.get("branch") or "main",
        "content": base64.b64encode(raw).decode("ascii"),
        "encoding": "base64",
        "commit_message": "Au1Password vault sync [skip ci]"
    }
    method = "POST" if previous is None else "PUT"
    req = urllib.request.Request(_gitlab_file_url(cfg_gl), data=json.dumps(payload).encode("utf-8"), method=method)
    req.add_header("PRIVATE-TOKEN", cfg_gl["token"].strip())
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", "Au1Password-Vault/1.0")
    with _safe_sync_urlopen(req, timeout=60):
        return {"action": "created" if previous is None else "updated", "provider": "gitlab"}


def _safehost_request(cfg_sh: dict, method: str, raw: bytes = None):
    req = urllib.request.Request(validate_sync_url(cfg_sh["endpoint_url"].strip()), data=raw, method=method)
    req.add_header("User-Agent", "Au1Password-Vault/1.0")
    if raw is not None:
        req.add_header("Content-Type", "application/json; charset=utf-8")
    auth_token = (cfg_sh.get("auth_token") or "").strip()
    header = {
        "bearer": ("Authorization", f"Bearer {auth_token}"),
        "basic": ("Authorization", f"Basic {auth_token}"),
        "header": ("X-SafeHost-Key", auth_token),
    }.get((cfg_sh.get("auth_type") or "bearer").lower())
    if auth_token and header:
        req.add_header(*header)
    return req


def safehost_read_vault(cfg_sh: dict):
    return _read_or_none(_safehost_request(cfg_sh, "GET"))


def safehost_write_vault(cfg_sh: dict, raw: bytes) -> dict:
    with _safe_sync_urlopen(_safehost_request(cfg_sh, "PUT", raw), timeout=60) as resp:
        return {"status": resp.status, "action": "pushed", "provider": "safehost"}


def _read_or_none(req):
    try:
        with _safe_sync_urlopen(req, timeout=60) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


SYNC_PROVIDER_NAMES = {"github": "GitHub", "gitlab": "GitLab", "safehost": "SafeHost", "gdrive": "Google Drive"}


def sync_pull_active(cfg: dict, vault_path: Path) -> tuple:
    settings = cfg["sync"]
    provider = settings.get("active_provider")
    if not sync_target(settings):
        raise SyncError("not_connected", "Connect a cloud provider first.")
    if provider == "github":
        raw = github_read_vault(settings["github"])
    elif provider == "gitlab":
        raw = gitlab_read_vault(settings["gitlab"])
    elif provider == "safehost":
        raw = safehost_read_vault(settings["safehost"])
    else:
        token = gdrive_get_valid_token(cfg)
        cloud_file = gdrive_find_vault_file(token, cfg["gdrive"].get("target_folder", "appDataFolder"))
        if cloud_file:
            gdrive_download_vault(token, cloud_file["id"], vault_path)
        raw = vault_path.read_bytes() if cloud_file else None
    if raw is None:
        raise SyncError("remote_missing", "There is no vault in the cloud yet. Push first.", 409)
    vault_path.write_bytes(raw)
    return raw, SYNC_PROVIDER_NAMES[provider]


def sync_push_active(cfg: dict, raw: bytes, previous) -> dict:
    """Upload raw as the active provider's vault file, replacing `previous` (None when there is no file yet)."""
    settings = cfg["sync"]
    provider = settings["active_provider"]
    if provider == "github":
        return github_write_vault(settings["github"], raw, previous)
    if provider == "gitlab":
        return gitlab_write_vault(settings["gitlab"], raw, previous)
    if provider == "safehost":
        return safehost_write_vault(settings["safehost"], raw)
    with tempfile.TemporaryDirectory() as tmp_dir:
        vault_path = Path(tmp_dir) / "vault.enc"
        vault_path.write_bytes(raw)
        _, action = gdrive_upload_vault(gdrive_get_valid_token(cfg), vault_path, cfg["gdrive"].get("target_folder", "appDataFolder"))
    return {"action": action, "provider": "gdrive"}


def _sync_config(settings: dict) -> dict:
    return {**load_config(), "sync": settings}


def _sync_read_remote(settings: dict):
    with tempfile.TemporaryDirectory() as tmp_dir:
        vault_path = Path(tmp_dir) / "vault.enc"
        try:
            sync_pull_active(_sync_config(settings), vault_path)
        except SyncError as err:
            if err.code == "remote_missing":
                return None
            raise
        return vault_path.read_bytes()


def _local_vault_path() -> Path:
    return Path(os.path.expanduser(load_config()["vault"]["file_path"]))


def _load_stored_vault(key: str):
    if key == LOCAL:
        vault_path = _local_vault_path()
        return vault_path.read_text(encoding="utf-8") if vault_path.exists() else None
    with get_db() as conn:
        row = conn.execute("SELECT envelope FROM users WHERE LOWER(username) = LOWER(?)", (key.removeprefix("user:"),)).fetchone()
    return row[0] if row and row[0] else None


def _replace_stored_vault(key: str, text: str, expected_etag: str) -> bool:
    """Store text only if the vault still has expected_etag. Returns whether it did."""
    if key == LOCAL:
        with state_lock:
            current = _load_stored_vault(key)
            if (_compute_envelope_etag(current) if current else "") != expected_etag:
                return False
            write_envelope_atomically(_local_vault_path(), json.loads(text))
            return True
    username = key.removeprefix("user:")
    with _db_lock, get_db() as conn, _db_transaction(conn):
        lock = " FOR UPDATE" if conn.is_pg else ""
        row = conn.execute(f"SELECT envelope FROM users WHERE LOWER(username) = LOWER(?){lock}", (username,)).fetchone()
        if not row or (_compute_envelope_etag(row[0]) if row[0] else "") != expected_etag:
            return False
        conn.execute("UPDATE users SET envelope = ?, updated_at = ? WHERE LOWER(username) = LOWER(?)", (text, time.time(), username))
        return True


def _load_local_sync_settings() -> dict:
    cfg, tokens = load_config(), load_tokens()
    return {**cfg["sync"], "gdrive": {"enabled": cfg["gdrive"].get("enabled", True), "connected": bool(tokens and tokens.get("access_token"))}}


def _update_local_sync_settings(change) -> None:
    with _config_lock:
        cfg = load_config()
        change(cfg["sync"])
        save_config(cfg)


def _sync_db():
    init_db()
    return get_db()


def _pause_teams(key, token) -> None:
    """Forget a GitHub token that this account replaced or removed in the teams it owns."""
    with _db_lock, _sync_db() as conn:
        conn.execute("UPDATE organizations SET github_token = '' WHERE LOWER(owner_username) = LOWER(?) AND github_token = ?",
                     (key.partition(":")[2], token))


def _paused_teams(username) -> int:
    with _sync_db() as conn:
        return conn.execute("SELECT COUNT(*) FROM organizations WHERE LOWER(owner_username) = LOWER(?) AND github_repo <> '' AND github_token = ''",
                            (username or "",)).fetchone()[0]


def _resume_teams(key) -> None:
    """Teams of this account work again when its GitHub can write to their repository."""
    username, token = key.partition(":")[2], sync_engine.settings(key)["github"].get("token")
    if not username or not token:
        return
    with _sync_db() as conn:
        paused = conn.execute("SELECT org_id, github_repo FROM organizations WHERE LOWER(owner_username) = LOWER(?) AND github_repo <> '' AND github_token = ''",
                              (username,)).fetchall()
    writable = [org_id for org_id, repo in paused if github_can_write(token, repo)]
    with _db_lock, _sync_db() as conn:
        if sync_engine.settings(key)["github"]["token"] == token:
            for org_id in writable:
                conn.execute("UPDATE organizations SET github_token = ? WHERE org_id = ?", (token, org_id))


sync_engine = SyncEngine(
    db=_sync_db,
    transaction=_db_transaction,
    db_lock=_db_lock,
    validate=validate_cloud_envelope,
    etag=_compute_envelope_etag,
    load_local=_load_stored_vault,
    store_local=_replace_stored_vault,
    load_local_settings=_load_local_sync_settings,
    update_local_settings=_update_local_sync_settings,
    read_remote=_sync_read_remote,
    write_remote=lambda settings, raw, previous: sync_push_active(_sync_config(settings), raw, previous),
    github_token_ended=_pause_teams,
    interval=float(os.environ.get("AU1_SYNC_INTERVAL_SECONDS") or 900),
)

# ==============================================================================
# GOOGLE AUTHENTICATOR MIGRATION & QR CODE DECODER (PURE NATIVE)
# ==============================================================================

def base32_encode(raw_bytes: bytes) -> str:
    """Encode raw bytes to RFC 4648 Base32 string without external libs."""
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    bits = ""
    for b in raw_bytes:
        bits += f"{b:08b}"
    padding = (5 - (len(bits) % 5)) % 5
    bits += "0" * padding
    res = []
    for i in range(0, len(bits), 5):
        chunk = bits[i:i+5]
        res.append(chars[int(chunk, 2)])
    return "".join(res)

def parse_varint(buffer: bytes, offset: int) -> tuple:
    """Parse a protobuf varint starting at offset."""
    res = 0
    shift = 0
    while True:
        if offset >= len(buffer):
            raise ValueError("Truncated protobuf varint")
        b = buffer[offset]
        offset += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return res, offset

def parse_protobuf(buffer: bytes) -> list:
    """Parse protobuf wire format into list of (field_num, wire_type, data)."""
    offset = 0
    fields = []
    while offset < len(buffer):
        try:
            tag, offset = parse_varint(buffer, offset)
        except ValueError:
            break
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:  # Varint
            val, offset = parse_varint(buffer, offset)
            fields.append((field_num, wire_type, val))
        elif wire_type == 2:  # Length-delimited
            length, offset = parse_varint(buffer, offset)
            if offset + length > len(buffer):
                break
            val = buffer[offset:offset+length]
            offset += length
            fields.append((field_num, wire_type, val))
        else:
            break
    return fields

def parse_migration_uri(uri: str) -> list:
    """
    Parse a Google Authenticator 'otpauth-migration://offline?data=...' URI.
    Extracts all accounts and returns list of dicts with Base32 secret, name, issuer.
    """
    parsed = urllib.parse.urlparse(uri)
    query = urllib.parse.parse_qs(parsed.query)
    data_b64 = query.get("data", [""])[0]
    if not data_b64:
        raise ValueError("Missing 'data' parameter in migration URI")
    
    data_b64 = urllib.parse.unquote(data_b64)
    missing_padding = len(data_b64) % 4
    if missing_padding:
        data_b64 += "=" * (4 - missing_padding)
    
    payload_bytes = base64.b64decode(data_b64)
    top_fields = parse_protobuf(payload_bytes)
    accounts = []

    for f_num, w_type, val in top_fields:
        if f_num == 1 and w_type == 2:  # otp_parameters
            subfields = parse_protobuf(val)
            acc = {
                "secret": "",
                "name": "",
                "issuer": "",
                "algorithm": "SHA1",
                "digits": 6,
                "type": "TOTP"
            }
            for sf_num, sw_type, sval in subfields:
                if sf_num == 1:  # secret bytes
                    acc["secret"] = base32_encode(sval)
                elif sf_num == 2:  # name string
                    acc["name"] = sval.decode("utf-8", errors="replace")
                elif sf_num == 3:  # issuer string
                    acc["issuer"] = sval.decode("utf-8", errors="replace")
                elif sf_num == 4:  # algorithm enum
                    acc["algorithm"] = {1: "SHA1", 2: "SHA256", 3: "SHA512", 4: "MD5"}.get(sval, "SHA1")
                elif sf_num == 5:  # digits enum
                    acc["digits"] = 8 if sval == 2 else 6
                elif sf_num == 6:  # type enum
                    acc["type"] = "HOTP" if sval == 1 else "TOTP"
            if acc["secret"]:
                if not acc["issuer"] and ":" in acc["name"]:
                    acc["issuer"] = acc["name"].split(":", 1)[0].strip()
                accounts.append(acc)
    return accounts

def parse_standard_otpauth(uri: str) -> dict:
    """Parse standard otpauth://totp/... single account URI."""
    parsed = urllib.parse.urlparse(uri)
    path = urllib.parse.unquote(parsed.path.lstrip("/"))
    query = urllib.parse.parse_qs(parsed.query)
    secret = query.get("secret", [""])[0].strip().upper().replace(" ", "")
    issuer = query.get("issuer", [""])[0].strip()
    if not issuer and ":" in path:
        issuer = path.split(":", 1)[0].strip()
    name = path or "Authenticator Account"
    algo = query.get("algorithm", ["SHA1"])[0].upper()
    try:
        digits = int(query.get("digits", [6])[0])
    except Exception:
        digits = 6
    otp_type = parsed.netloc.upper() or "TOTP"
    return {
        "secret": secret,
        "name": name,
        "issuer": issuer,
        "algorithm": algo,
        "digits": digits,
        "type": otp_type
    }

def decode_qr_image(img_data: bytes) -> str:
    """Decode QR code from image bytes using system zbarimg safely."""
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
        tf.write(img_data)
        tf_path = tf.name
    try:
        res = subprocess.run(
            ["zbarimg", "--raw", "-q", tf_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5
        )
        out = res.stdout.strip()
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("otpauth-migration://") or line.startswith("otpauth://") or line:
                return line
        return out
    finally:
        if os.path.exists(tf_path):
            try:
                os.remove(tf_path)
            except Exception:
                pass

# ==============================================================================
# HTTP SERVER & API HANDLERS
# ==============================================================================

class Au1RequestHandler(BaseHTTPRequestHandler):
    ALLOWED_ORIGINS = {
        "http://127.0.0.1:8765",
        "http://localhost:8765",
        "https://127.0.0.1:8765",
        "https://localhost:8765"
    }

    headers = {}

    def setup(self):
        super().setup()
        try:
            self.connection.settimeout(30)
        except Exception:
            pass

    def _apply_security_headers(self, origin: str = None):
        """Inject production-grade security headers on all responses."""
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Vault-Token")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, OPTIONS")
            self.send_header("Vary", "Origin")

        # Hardened defense-in-depth headers
        self.send_header("X-Content-Type-Options", "nosniff")
        host_header = self.headers.get("Host", "").split(":")[0].lower()
        is_hf = host_header.endswith(".hf.space") or host_header.endswith(".huggingface.co") or os.environ.get("ENABLE_HF_EMBED") == "1"

        if is_hf:
            # Allow embedding in Hugging Face Spaces interface
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' http://127.0.0.1:8765 http://localhost:8765 https:; frame-ancestors 'self' https://huggingface.co https://*.huggingface.co;"
            )
        else:
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' http://127.0.0.1:8765 http://localhost:8765 https:;"
            )
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

    def _normalize_host_header(self) -> str:
        """Extract hostname from HTTP Host header, handling bracketed IPv6 literals cleanly."""
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return ""
        if host.startswith("["):
            end_bracket = host.find("]")
            if end_bracket == -1:
                return host
            inner = host[1:end_bracket]
            rest = host[end_bracket + 1:]
            if not rest or (rest.startswith(":") and rest[1:].isdigit()):
                return inner
            return host
        if host.count(":") > 1:
            return host
        return host.split(":", 1)[0]

    def _validate_origin_and_host(self) -> tuple:
        """Check Origin and Host against strict whitelist to prevent DNS Rebinding and CSRF/SOP bypass."""
        origin = self.headers.get("Origin")
        host_header = self._normalize_host_header()

        # 1. Host Validation (Prevent DNS Rebinding attacks)
        hosting = (".onrender.com", ".hf.space", ".huggingface.co")
        if host_header and host_header not in ("127.0.0.1", "localhost", "0.0.0.0", "::1", "huggingface.co") and not host_header.endswith(hosting):
            cfg = load_config()
            allowed_hosts = set(cfg.get("server", {}).get("allowed_hosts", []))
            env_allowed_hosts = os.environ.get("ALLOWED_HOSTS", "")
            if env_allowed_hosts:
                allowed_hosts.update([h.strip().lower() for h in env_allowed_hosts.split(",") if h.strip()])

            is_allowed = (
                "*" in allowed_hosts
                or host_header in allowed_hosts
                or any(h.startswith("*.") and host_header.endswith(h[1:]) for h in allowed_hosts)
            )

            if not is_allowed:
                print(f"[Security Alert] Blocked suspicious Host header: {host_header}")
                return False, ""

        # 2. Origin Validation
        if not origin:
            # Same-origin direct requests, curl, or CLI
            return True, ""

        if origin in self.ALLOWED_ORIGINS:
            return True, origin

        parsed_origin = urllib.parse.urlparse(origin)
        origin_scheme = (parsed_origin.scheme or "").lower()
        origin_host = (parsed_origin.hostname or "").lower()
        origin_netloc = (parsed_origin.netloc or "").strip()

        if origin_scheme == "chrome-extension":
            if (
                not origin_netloc
                or parsed_origin.path not in ("", "/")
                or parsed_origin.query
                or parsed_origin.fragment
                or not re.match(r"^[a-zA-Z0-9_-]{3,64}$", origin_netloc)
            ):
                print(f"[Security Alert] Rejected malformed extension origin: {origin}")
                return False, ""
            cfg = load_config()
            allowed_ext_ids = set(cfg.get("server", {}).get("allowed_extension_ids", []))
            env_ext_ids = os.environ.get("ALLOWED_EXTENSION_IDS", "")
            if env_ext_ids:
                allowed_ext_ids.update([e.strip() for e in env_ext_ids.split(",") if e.strip()])
            if allowed_ext_ids and origin_netloc not in allowed_ext_ids:
                print(f"[Security Alert] Rejected non-allowlisted extension origin: {origin}")
                return False, ""
            return True, origin

        if origin_scheme == "https" and (
            origin_host.endswith(".onrender.com")
            or origin_host.endswith(".hf.space")
            or origin_host == "huggingface.co"
            or origin_host.endswith(".huggingface.co")
        ):
            return True, origin

        clean_origin = origin.lower()
        cfg = load_config()
        allowed_origins = set(cfg.get("server", {}).get("allowed_origins", []))
        env_allowed_origins = os.environ.get("ALLOWED_ORIGINS", "")
        if env_allowed_origins:
            allowed_origins.update([o.strip().lower() for o in env_allowed_origins.split(",") if o.strip()])

        is_origin_allowed = (
            "*" in allowed_origins
            or clean_origin in allowed_origins
            or any(o.startswith("*.") and origin_host.endswith(o[1:]) for o in allowed_origins)
        )

        if is_origin_allowed:
            return True, origin

        print(f"[Security Alert] Rejected unauthorized cross-origin request from: {origin}")
        return False, ""

    def _extract_token(self) -> str:
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            return auth_header[7:].strip()
        if "X-Vault-Token" in self.headers:
            return self.headers.get("X-Vault-Token", "").strip()
        return ""

    def _is_loopback_host(self) -> bool:
        return self._normalize_host_header() in ("127.0.0.1", "localhost", "::1")

    def _validate_session_token(self) -> bool:
        """Enforce cryptographic Bearer Session Token for sensitive vault operations."""
        return bool(self._get_active_session().get("unlocked"))

    def _get_active_session(self) -> dict:
        return self._session_of(self._extract_token())

    def _session_of(self, token) -> dict:
        sess = self._stored_session(token)
        # A local session is given out without a password while the machine has no accounts. It ends with the first one.
        if sess.get("zk_only") and not sess.get("username") and self._get_user_count() > 0:
            return {}
        return sess

    @staticmethod
    def _stored_session(token) -> dict:
        if not token:
            return {}
        now = time.time()
        with state_lock:
            if token in active_sessions:
                sess = active_sessions[token]
                if sess.get("expires_at") is not None and now > sess["expires_at"]:
                    active_sessions.pop(token, None)
                    return {}
                return sess
            if (
                current_session.get("unlocked")
                and current_session.get("session_token")
                and secrets.compare_digest(token, current_session["session_token"])
            ):
                return current_session
            return {}

    def _save_session_vault(self, sess: dict, auto_backup: bool = True):
        username = sess.get("username")
        cfg = load_config()
        with state_lock:
            envelope, _, _ = encrypt_vault(
                sess["vault"],
                key=sess["derived_key"],
                salt=sess["salt"],
                iterations=cfg["security"]["kdf_iterations"]
            )
        if username:
            init_db()
            with _db_lock:
                with get_db() as conn:
                    conn.execute(
                        "UPDATE users SET envelope = ?, updated_at = ? WHERE LOWER(username) = LOWER(?)",
                        (json.dumps(envelope), time.time(), username)
                    )
                    conn.commit()
        else:
            vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
            write_envelope_atomically(vault_path, envelope, auto_backup)
        sync_engine.vault_changed(account_key(username))

    class _BadRequestError(ValueError):
        pass

    class _PayloadTooLargeError(ValueError):
        pass

    MAX_BODY_SIZE = 10 * 1024 * 1024

    def _read_json(self) -> dict:
        cached = getattr(self, "_cached_json_body", None)
        if cached is not None:
            return cached

        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None or not str(raw_cl).strip():
            content_len = 0
        else:
            try:
                content_len = int(str(raw_cl).strip())
            except (ValueError, TypeError):
                raise self._BadRequestError("Invalid Content-Length header")
            if content_len < 0:
                raise self._BadRequestError("Invalid Content-Length header")

        MAX_BODY_SIZE = 10 * 1024 * 1024
        if content_len > MAX_BODY_SIZE:
            raise self._PayloadTooLargeError("Payload Too Large: maximum allowed body size is 10MB")

        if content_len == 0:
            self._cached_json_body = {}
            return self._cached_json_body

        raw_bytes = self.rfile.read(content_len)
        try:
            text = raw_bytes.decode("utf-8")
            parsed = json.loads(text) if text.strip() else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise self._BadRequestError("Invalid JSON request body")

        if not isinstance(parsed, dict):
            raise self._BadRequestError("Request body must be a JSON object")

        self._cached_json_body = parsed
        return parsed

    def _read_json_body(self) -> dict:
        return self._read_json()

    def _gdrive_session(self, origin):
        """The Google Drive connection belongs to the machine's single-user vault. Accounts never see it."""
        if not self._validate_session_token():
            self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
            return None
        sess = self._get_active_session()
        if sess.get("username"):
            self._send_json({"error": "Google Drive sync is not available for accounts. Connect GitHub instead.", "code": "not_available"}, 403, origin)
            return None
        return sess

    def _apply_pulled_envelope(self, sess: dict, envelope: dict) -> int:
        """Replace the single-user vault with a pulled one that this session's key opens. Returns the item count."""
        if not sess.get("derived_key"):
            raise ValueError("Unlock the vault again before pulling")
        validate_cloud_envelope(envelope)
        if json.loads(_load_stored_vault(LOCAL))["kdf"] != envelope["kdf"]:
            raise ValueError("The cloud file is locked with a different key")
        vault, _, _ = decrypt_vault(envelope, key=sess["derived_key"])
        write_envelope_atomically(_local_vault_path(), envelope)
        sync_engine.vault_changed(LOCAL)
        with state_lock:
            sess["vault"] = vault
        return len(vault.get("items", []))

    def _get_user_count(self) -> int:
        try:
            return count_accounts()
        except Exception:
            return 0

    def _authorize_blob_access(self, origin) -> tuple:
        """Authorize GET/PUT /api/vault/blob per Spec §3.2 & §3.4."""
        sess = self._get_active_session()
        has_valid_token = self._validate_session_token()
        user_count = self._get_user_count()
        if user_count > 0 or has_valid_token:
            if not has_valid_token or not sess.get("unlocked"):
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return False, "", {}
            mode = "multi_user" if sess.get("username") else "single_user"
            return True, mode, sess

        origin_hdr = self.headers.get("Origin") or ""
        if self._is_loopback_host() and origin_hdr.startswith("chrome-extension://"):
            return True, "single_user", {}

        self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
        return False, "", {}

    def _handle_get_vault_blob(self, origin):
        ok, mode, sess = self._authorize_blob_access(origin)
        if not ok:
            return

        if mode == "multi_user" or sess.get("username"):
            username = sess.get("username")
            init_db()
            with get_db() as conn:
                row = conn.execute(
                    "SELECT envelope, updated_at FROM users WHERE LOWER(username) = LOWER(?)",
                    (username,)
                ).fetchone()
            if not row or not row[0]:
                self._send_json({"error": "No vault initialized"}, 404, origin)
                return
            envelope = json.loads(row[0])
            etag = _compute_envelope_etag(envelope)
            self._send_json({
                "success": True,
                "envelope": envelope,
                "etag": etag,
                "updated_at": int(row[1] or 0),
                "mode": "multi_user",
            }, 200, origin)
            return

        cfg = load_config()
        vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
        if not vault_path.exists():
            self._send_json({"error": "No vault initialized"}, 404, origin)
            return
        with state_lock:
            with open(vault_path, "r", encoding="utf-8") as f:
                envelope = json.load(f)
            updated_at = int(vault_path.stat().st_mtime)
        etag = _compute_envelope_etag(envelope)
        self._send_json({
            "success": True,
            "envelope": envelope,
            "etag": etag,
            "updated_at": updated_at,
            "mode": "single_user",
        }, 200, origin)

    def _handle_put_vault_blob(self, body: dict, origin):
        ok, mode, sess = self._authorize_blob_access(origin)
        if not ok:
            return

        ctype = (self.headers.get("Content-Type") or "").lower()
        if "application/json" not in ctype:
            self._send_json({"error": "Content-Type must be application/json"}, 400, origin)
            return

        try:
            envelope = validate_encrypted_envelope(body.get("envelope"))
        except ValueError as ve:
            self._send_json({"error": str(ve)}, 400, origin)
            return

        expected_etag = body.get("expected_etag")
        if expected_etag is not None and not isinstance(expected_etag, str):
            self._send_json({"error": "expected_etag must be a string"}, 400, origin)
            return

        if mode == "multi_user" or sess.get("username"):
            username = sess.get("username")
            init_db()
            conflict_etag = None
            now = time.time()
            with _db_lock:
                with get_db() as conn:
                    row = conn.execute(
                        "SELECT envelope FROM users WHERE LOWER(username) = LOWER(?)",
                        (username,)
                    ).fetchone()
                    if not row:
                        self._send_json({"error": "User account not found"}, 404, origin)
                        return
                    if row[0]:
                        server_etag = _compute_envelope_etag(row[0])
                        if expected_etag is not None and not secrets.compare_digest(expected_etag.strip(), server_etag):
                            conflict_etag = server_etag
                    elif expected_etag:
                        conflict_etag = ""

                    another_key = bool(row[0]) and _has_another_key(envelope, json.loads(row[0]))
                    if another_key and expected_etag is None:
                        self._send_json(ANOTHER_KEY_ERROR, 409, origin)
                        return
                    if conflict_etag is None:
                        conn.execute(
                            "UPDATE users SET salt = ?, envelope = ?, updated_at = ? WHERE LOWER(username) = LOWER(?)",
                            (envelope["kdf"]["salt_base64"], json.dumps(envelope), now, username)
                        )
                        if another_key:
                            _forget_old_vault_key(conn, username)
                        conn.commit()

            if conflict_etag is not None:
                self._send_json({
                    "error": "Conflict: vault modified on server",
                    "server_etag": conflict_etag,
                }, 409, origin)
                return

            sync_engine.vault_changed(account_key(username))
            new_etag = _compute_envelope_etag(envelope)
            self._send_json({
                "success": True,
                "etag": new_etag,
                "updated_at": int(now),
                "mode": "multi_user",
            }, 200, origin)
            return

        cfg = load_config()
        vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
        conflict_etag = None
        with state_lock:
            if vault_path.exists():
                with open(vault_path, "r", encoding="utf-8") as f:
                    cur_env = json.load(f)
                server_etag = _compute_envelope_etag(cur_env)
                if expected_etag is not None and not secrets.compare_digest(expected_etag.strip(), server_etag):
                    conflict_etag = server_etag
                elif expected_etag is None and _has_another_key(envelope, cur_env):
                    self._send_json(ANOTHER_KEY_ERROR, 409, origin)
                    return
            elif expected_etag:
                conflict_etag = ""

            if conflict_etag is None:
                write_envelope_atomically(vault_path, envelope, cfg["vault"]["auto_backup"])

        if conflict_etag is not None:
            self._send_json({
                "error": "Conflict: vault modified on server",
                "server_etag": conflict_etag,
            }, 409, origin)
            return

        sync_engine.vault_changed(LOCAL)
        sync_result = None
        if cfg["gdrive"]["enabled"] and load_tokens():
            try:
                token = gdrive_get_valid_token(cfg)
                gdrive_upload_vault(token, vault_path, cfg["gdrive"]["target_folder"])
                with _config_lock:
                    cfg_u = load_config()
                    cfg_u["gdrive"]["last_sync"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    save_config(cfg_u)
                sync_result = "synced_to_drive"
            except Exception as ex:
                sync_result = f"drive_error: {str(ex)}"

        new_etag = _compute_envelope_etag(envelope)
        self._send_json({
            "success": True,
            "etag": new_etag,
            "updated_at": int(time.time()),
            "auto_sync": sync_result,
            "mode": "single_user",
        }, 200, origin)

    def _complete_2fa_and_issue_session(
        self,
        username_db: str,
        totp_secret,
        totp_enabled,
        raw_totp_code,
        sess_template: dict,
        user_rl_key: str,
        origin,
        include_session_token_field: bool = True,
    ):
        if raw_totp_code is not None and not isinstance(raw_totp_code, str):
            self._send_json({"error": "totp_code must be a string"}, 400, origin)
            return
        totp_code = (raw_totp_code or "").strip()

        if totp_enabled and totp_secret:
            tfa_rl_key = f"2fa:{username_db.lower()}"
            if not totp_code:
                temp_token = secrets.token_hex(32)
                with state_lock:
                    temp_2fa_sessions[temp_token] = {
                        "username": username_db,
                        "derived_key": sess_template.get("derived_key"),
                        "salt": sess_template.get("salt"),
                        "vault": sess_template.get("vault"),
                        "zk_only": bool(sess_template.get("zk_only")),
                        "account_id": sess_template.get("account_id"),
                        "totp_secret": totp_secret,
                        "failed_attempts": 0,
                        "expires_at": time.time() + 300,
                    }
                resp_2fa = {
                    "success": True,
                    "requires_2fa": True,
                    "temp_token": temp_token,
                    "username": username_db,
                    "message": "Two-factor authentication code required",
                }
                if sess_template.get("zk_only") and sess_template.get("account_id"):
                    resp_2fa["account_id"] = sess_template["account_id"]
                self._send_json(resp_2fa, 200, origin)
                return

            tfa_err_payload = None
            tfa_err_status = 401
            with state_lock:
                tfa_lock_rem = check_rate_limit(tfa_rl_key)
                if tfa_lock_rem > 0:
                    tfa_err_payload = {
                        "error": f"Too many failed 2FA attempts. Rate limited for security. Retry in {tfa_lock_rem}s."
                    }
                    tfa_err_status = 429
                elif not verify_totp(totp_secret, totp_code):
                    record_failed_attempt(tfa_rl_key)
                    tfa_lock_rem = check_rate_limit(tfa_rl_key)
                    if tfa_lock_rem > 0:
                        tfa_err_payload = {
                            "error": f"Too many failed 2FA attempts. Rate limited for security. Retry in {tfa_lock_rem}s."
                        }
                        tfa_err_status = 429
                    else:
                        tfa_err_payload = {"error": "Invalid 2FA Authenticator code"}
                        tfa_err_status = 401
                else:
                    reset_rate_limit(tfa_rl_key)

            if tfa_err_payload is not None:
                self._send_json(tfa_err_payload, tfa_err_status, origin)
                return

        session_token = secrets.token_hex(32)
        is_zk_only = bool(sess_template.get("zk_only"))
        sess = {
            "username": username_db,
            "account_id": sess_template.get("account_id"),
            "unlocked": True,
            "zk_only": is_zk_only,
            "derived_key": None if is_zk_only else sess_template.get("derived_key"),
            "salt": None if is_zk_only else sess_template.get("salt"),
            "vault": None if is_zk_only else sess_template.get("vault"),
            "session_token": session_token,
            "token_created_at": time.time(),
            "master_password": None,
        }
        with state_lock:
            reset_rate_limit(user_rl_key)
            active_sessions[session_token] = sess

        if is_zk_only:
            resp_payload = {
                "success": True,
                "token": session_token,
                "session_token": session_token,
                "username": username_db,
                "zk_only": True,
            }
            if sess_template.get("account_id"):
                resp_payload["account_id"] = sess_template["account_id"]
        else:
            vault_obj = sess_template.get("vault") or {}
            resp_payload = {
                "success": True,
                "token": session_token,
                "username": username_db,
                "items": vault_obj.get("items", []),
                "folders": vault_obj.get("folders", []),
            }
            if include_session_token_field:
                resp_payload["session_token"] = session_token
        self._send_json(resp_payload, 200, origin)

    def _authenticate_user_login(self, username: str, password: str, raw_totp_code, origin, include_session_token_field: bool = True):
        if raw_totp_code is not None and not isinstance(raw_totp_code, str):
            self._send_json({"error": "totp_code must be a string"}, 400, origin)
            return

        rl_key = f"user:{username.lower()}"
        lock_rem = check_rate_limit(rl_key)
        if lock_rem > 0:
            self._send_json({
                "error": f"Too many failed login attempts for this account. Retry in {lock_rem}s."
            }, 429, origin)
            return

        prune_expired_sessions()
        init_db()
        with get_db() as conn:
            cursor = conn.execute(
                "SELECT username, salt, envelope, totp_secret, totp_enabled, account_id FROM users WHERE LOWER(username) = LOWER(?)",
                (username,)
            )
            row = cursor.fetchone()

        if not row:
            record_failed_attempt(rl_key)
            self._send_json({"error": "Invalid username or password"}, 401, origin)
            return

        username_db, salt_db, envelope_str, totp_secret, totp_enabled, account_id = row
        if account_id:
            record_failed_attempt(rl_key)
            self._send_json({"error": "Invalid username or password"}, 401, origin)
            return
        try:
            envelope = json.loads(envelope_str)
            decrypted, key, salt = decrypt_vault(envelope, password)
        except Exception:
            record_failed_attempt(rl_key)
            self._send_json({"error": "Invalid username or password"}, 401, origin)
            return

        self._complete_2fa_and_issue_session(
            username_db=username_db,
            totp_secret=totp_secret,
            totp_enabled=totp_enabled,
            raw_totp_code=raw_totp_code,
            sess_template={"derived_key": key, "salt": salt, "vault": decrypted, "zk_only": False},
            user_rl_key=rl_key,
            origin=origin,
            include_session_token_field=include_session_token_field,
        )

    def _send_html(self, title, text, status, origin, extra=""):
        """A small standalone page for browser redirects. title and text are escaped, extra is trusted markup."""
        page = f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Au1Password</title><style>
:root{{color-scheme:light dark}}
body{{font:16px/1.6 system-ui,"Noto Sans Thai",sans-serif;background:light-dark(#f3f5f8,#0f1218);color:light-dark(#171b24,#e9ecf2);display:grid;place-items:center;min-height:100vh;margin:0;padding:16px;box-sizing:border-box}}
main{{max-width:420px;padding:28px;border:1px solid light-dark(#d9dee7,#2a313d);border-radius:14px;background:light-dark(#fff,#171b23)}}
h1{{font-size:20px;margin:0 0 8px}}p{{margin:0 0 16px;overflow-wrap:anywhere}}
button{{font:inherit;font-weight:600;padding:10px 18px;border:0;border-radius:9px;background:#2563eb;color:#fff;cursor:pointer}}
</style><script>document.documentElement.style.colorScheme = ["light", "white"].includes(localStorage.getItem("au1_theme")) ? "light" : "dark";</script></head><body><main><h1>{html_escape(title)}</h1><p>{html_escape(text)}</p>{extra}</main></body></html>"""
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self._apply_security_headers(origin)
        self.end_headers()
        self.wfile.write(page.encode("utf-8"))

    def _send_json(self, data, status=200, origin=None):
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self._apply_security_headers(origin)
        self.end_headers()
        self.wfile.write(json.dumps(data).encode("utf-8"))

    def _send_recovery_error(self, status=401, origin=None):
        self._send_json({"error": _GENERIC_RECOVERY_ERROR}, status, origin)

    def _get_recovery_zk_session(self, account_id, origin, allow_pending=False, require_fresh=False):
        token = self._extract_token()
        session = None
        is_pending = False
        with state_lock:
            if token:
                session = active_sessions.get(token)
                if session is None and allow_pending:
                    candidate = temp_2fa_sessions.get(token)
                    if candidate:
                        if candidate.get("expires_at", 0) < time.time() or candidate.get("failed_attempts", 0) >= 5:
                            temp_2fa_sessions.pop(token, None)
                        else:
                            session = candidate
                            is_pending = True
        if not session or session.get("zk_only") is not True or session.get("account_id") != account_id:
            self._send_recovery_error(401, origin)
            return None, False
        if not is_pending and not session.get("unlocked"):
            self._send_recovery_error(401, origin)
            return None, False
        quick = session.get("auth_method") in ("pin", "passkey")
        if require_fresh and not is_pending and (quick or time.time() - session.get("token_created_at", 0) > 300):
            self._send_recovery_error(401, origin)
            return None, False
        return session, is_pending

    def _handle_recovery_get(self, url, params, origin):
        try:
            raw_account_id = params.get("account_id", [""])[0]
            account_id = validate_account_id(raw_account_id)
            if url.path == "/api/recovery/state":
                session, _ = self._get_recovery_zk_session(account_id, origin, allow_pending=True)
                if not session:
                    return
                init_db()
                with get_db() as conn:
                    row = _account_row_by_id(conn, account_id)
                    remaining_count = 0
                    if row and row[9]:
                        remaining_count = int(conn.execute(
                            "SELECT count(*) FROM backup_keys WHERE account_id = ? AND set_id = ? AND status = 'active'",
                            (account_id, row[9]),
                        ).fetchone()[0])
                payload = _account_state_payload(row)
                if not payload or not row[11]:
                    self._send_recovery_error(401, origin)
                    return
                self._send_json({"success": True, "backup_remaining_count": remaining_count, **payload}, 200, origin)
                return

            token = self._extract_token()
            token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest() if token else ""
            with state_lock:
                recovery_session = recovery_sessions.get(token_digest)
                if recovery_session and recovery_session.get("expires_at", 0) < time.time():
                    recovery_sessions.pop(token_digest, None)
                    recovery_session = None
            raw_version = params.get("expected_version", [""])[0]
            expected_etag = params.get("expected_etag", [""])[0]
            if not recovery_session or recovery_session["account_id"] != account_id:
                self._send_recovery_error(401, origin)
                return
            try:
                expected_version = int(raw_version)
            except (TypeError, ValueError):
                self._send_recovery_error(400, origin)
                return
            init_db()
            with get_db() as conn:
                row = _account_row_by_id(conn, account_id)
            state = _account_state_payload(row)
            if (
                not row
                or not row[6]
                or not row[7]
                or state["account_version"] != expected_version
                or not secrets.compare_digest(state["account_etag"], expected_etag)
                or recovery_session["generation"] != state["recovery_generation"]
                or recovery_session["account_version"] != expected_version
            ):
                self._send_recovery_error(401, origin)
                return
            self._send_json({
                "success": True,
                "account_id": account_id,
                "account_version": state["account_version"],
                "account_etag": state["account_etag"],
                "recovery_generation": state["recovery_generation"],
                "envelope": json.loads(row[3]) if row[3] else None,
                "recovery_public_key_base64url": row[6],
                "recovery_wrapper": json.loads(row[7]),
            }, 200, origin)
        except RecoveryProtocolError:
            self._send_recovery_error(400, origin)
        except Exception:
            sys.stderr.write("[Recovery protocol] Read failed\n")
            self._send_recovery_error(500, origin)

    def _handle_recovery_post(self, path, body, origin):
        try:
            if path == "/api/auth/zk/registration-challenge":
                self._create_registration_challenge(body, origin)
            elif path == "/api/recovery/challenge":
                self._create_recovery_challenge(body, origin)
            elif path == "/api/recovery/verify":
                self._verify_recovery_challenge(body, origin)
            elif path == "/api/recovery/complete":
                self._complete_recovery(body, origin)
            elif path == "/api/recovery/rotate":
                self._rotate_recovery_key(body, origin)
            elif path == "/api/recovery/revoke":
                self._revoke_recovery_key(body, origin)
            elif path == "/api/backup-codes/stage":
                self._stage_backup_codes(body, origin)
            elif path == "/api/backup-codes/activate":
                self._activate_backup_codes(body, origin)
            elif path == "/api/backup-codes/cancel":
                self._cancel_backup_codes(body, origin)
            elif path == "/api/backup-codes/use":
                self._use_backup_code(body, origin)
        except _RecoveryStateConflict:
            self._send_recovery_error(409, origin)
        except RecoveryProtocolError:
            self._send_recovery_error(400, origin)
        except Exception:
            sys.stderr.write("[Recovery protocol] Request failed\n")
            self._send_recovery_error(500, origin)

    def _handle_recovery_put(self, body, origin):
        try:
            self._enroll_recovery(body, origin)
        except RecoveryProtocolError:
            self._send_recovery_error(400, origin)
        except Exception:
            sys.stderr.write("[Recovery protocol] Enrollment failed\n")
            self._send_recovery_error(500, origin)

    def _insert_recovery_challenge(
        self,
        conn,
        account_id,
        purpose,
        generation,
        account_version,
        account_etag,
        context_id=None,
        proof_id=None,
        subject=None,
        now=None,
        ttl=CHALLENGE_TTL_SECONDS,
    ):
        now = time.time() if now is None else now
        challenge_id = str(uuid.uuid4())
        nonce = encode_base64url(secrets.token_bytes(32))
        expires_at = now + ttl
        conn.execute(
            "INSERT INTO recovery_challenges (challenge_id, account_id, purpose, generation, account_version, account_etag, nonce_base64url, context_id, proof_id, subject, expires_at, consumed_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
            (challenge_id, account_id, purpose, generation, account_version, account_etag, nonce, context_id, proof_id, subject, expires_at, now),
        )
        return {
            "challenge_id": challenge_id,
            "nonce_base64url": nonce,
            "expires_at": int(expires_at),
        }

    def _create_registration_challenge(self, body, origin):
        _require_protocol_fields(body, {"username"})
        username = body.get("username")
        if not isinstance(username, str) or not USERNAME_RE.match(username.strip()):
            self._send_recovery_error(400, origin)
            return
        username = username.strip()
        client_ip = self.client_address[0] if self.client_address else "unknown"
        if _check_prelogin_rate_limit(client_ip, scope="registration_challenge") > 0:
            self._send_recovery_error(429, origin)
            return
        account_id = str(uuid.uuid4())
        init_db()
        with _db_lock:
            with get_db() as conn:
                with _db_transaction(conn):
                    challenge = self._insert_recovery_challenge(
                        conn,
                        account_id,
                        "registration",
                        0,
                        1,
                        None,
                        subject=username.lower(),
                    )
        self._send_json({
            "success": True,
            "purpose": "registration",
            "account_id": account_id,
            **challenge,
        }, 200, origin)

    def _create_recovery_challenge(self, body, origin):
        if not isinstance(body, dict):
            raise RecoveryProtocolError("invalid request")
        purpose = body.get("purpose")
        if purpose not in ("recovery", "recovery_rotate", "backup_use", "backup_activate"):
            raise RecoveryProtocolError("invalid request")
        now = time.time()
        client_ip = self.client_address[0] if self.client_address else "unknown"
        ip_hash = _recovery_ip_hash(client_ip)
        if _check_prelogin_rate_limit(client_ip, limit=300, window_secs=60, scope="recovery_challenge") > 0:
            self._send_recovery_error(429, origin)
            return
        init_db()

        if purpose == "recovery":
            lookup_username = None
            has_expected_fields = False
            if "username" in body and "account_id" not in body:
                _require_protocol_fields(body, {"username", "purpose"})
                raw_username = body.get("username")
                if not isinstance(raw_username, str) or not USERNAME_RE.match(raw_username.strip()):
                    raise RecoveryProtocolError("invalid request")
                lookup_username = raw_username.strip()
                account_id = None
                expected_version = 1
                expected_etag = ""
                generation = 1
            elif any(k in body for k in ("expected_version", "expected_etag", "expected_generation")):
                _require_protocol_fields(body, {"account_id", "purpose", "expected_version", "expected_etag", "expected_generation"})
                account_id = validate_account_id(body.get("account_id"))
                expected_version, expected_etag = _validate_expected_state(body)
                generation = body.get("expected_generation")
                if isinstance(generation, bool) or not isinstance(generation, int) or generation < 0:
                    raise RecoveryProtocolError("invalid request")
                has_expected_fields = True
            else:
                _require_protocol_fields(body, {"account_id", "purpose"})
                account_id = validate_account_id(body.get("account_id"))
                expected_version = 1
                expected_etag = ""
                generation = 1

            challenge = None
            err_status = None
            with _db_lock:
                with get_db() as conn:
                    if lookup_username is not None:
                        row = conn.execute(
                            "SELECT username, account_id, account_version, envelope, recovery_generation, recovery_key_id, recovery_public_key, recovery_wrapper_json "
                            "FROM users WHERE LOWER(username) = LOWER(?)",
                            (lookup_username,),
                        ).fetchone()
                        if row and row[1] and row[5] and row[6] and row[7]:
                            account_id = row[1]
                            generation = int(row[4] or 0)
                            expected_version = int(row[2] or 1)
                            expected_etag = _compute_account_etag(account_id, expected_version, row[3])
                        else:
                            fake_digest = hmac.new(
                                _get_zk_prelogin_key(),
                                b"recovery-fake-id:" + lookup_username.lower().encode("utf-8"),
                                hashlib.sha256,
                            ).digest()[:16]
                            account_id = str(uuid.UUID(bytes=fake_digest, version=4))
                            generation = 1
                            expected_version = 1
                            expected_etag = hmac.new(
                                _get_zk_prelogin_key(),
                                b"recovery-fake-etag:" + lookup_username.lower().encode("utf-8"),
                                hashlib.sha256,
                            ).hexdigest()
                    elif not has_expected_fields:
                        row = _account_row_by_id(conn, account_id)
                        if row and row[5] and row[6] and row[7]:
                            generation = int(row[4] or 0)
                            expected_version = int(row[2] or 1)
                            expected_etag = _compute_account_etag(account_id, expected_version, row[3])
                        else:
                            generation = 1
                            expected_version = 1
                            expected_etag = hmac.new(
                                _get_zk_prelogin_key(),
                                b"recovery-fake-id-etag:" + account_id.encode("ascii"),
                                hashlib.sha256,
                            ).hexdigest()
                    if _recovery_rate_limited(conn, account_id, ip_hash, now):
                        err_status = 429
                    else:
                        with _db_transaction(conn):
                            challenge = self._insert_recovery_challenge(
                                conn,
                                account_id,
                                "recovery-proof",
                                generation,
                                expected_version,
                                expected_etag,
                                now=now,
                            )
            if err_status is not None:
                self._send_recovery_error(err_status, origin)
                return
            message = challenge_message(
                "recovery-proof", account_id, 0, challenge["challenge_id"], challenge["nonce_base64url"]
            )
            self._send_json({
                "success": True,
                "purpose": "recovery-proof",
                "account_id": account_id,
                **challenge,
                "message_base64url": encode_base64url(message),
            }, 200, origin)
            return

        account_id = validate_account_id(body.get("account_id"))
        expected_version, expected_etag = _validate_expected_state(body)

        if purpose == "recovery_rotate":
            _require_protocol_fields(body, {
                "account_id", "purpose", "expected_version", "expected_etag", "expected_generation"
            })
            generation = body.get("expected_generation")
            if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
                raise RecoveryProtocolError("invalid request")
            session, _ = self._get_recovery_zk_session(account_id, origin, require_fresh=True)
            if not session:
                return
            challenge = None
            err_status = None
            with _db_lock:
                with get_db() as conn:
                    row = _account_row_by_id(conn, account_id)
                    state = _account_state_payload(row)
                    if (
                        not row
                        or not row[6]
                        or not row[7]
                        or int(row[4] or 0) != generation
                        or state["account_version"] != expected_version
                        or not secrets.compare_digest(state["account_etag"], expected_etag)
                    ):
                        err_status = 409
                    elif _recovery_rate_limited(conn, account_id, ip_hash, now):
                        err_status = 429
                    else:
                        with _db_transaction(conn):
                            challenge = self._insert_recovery_challenge(
                                conn,
                                account_id,
                                "recovery-rotation",
                                generation,
                                expected_version,
                                expected_etag,
                                now=now,
                            )
            if err_status is not None:
                self._send_recovery_error(err_status, origin)
                return
            message = challenge_message(
                "recovery-rotation", account_id, generation, challenge["challenge_id"], challenge["nonce_base64url"]
            )
            self._send_json({
                "success": True,
                "purpose": "recovery-rotation",
                "account_id": account_id,
                "generation": generation,
                "account_version": expected_version,
                "account_etag": expected_etag,
                **challenge,
                "message_base64url": encode_base64url(message),
            }, 200, origin)
            return

        _require_protocol_fields(body, {"account_id", "purpose", "expected_version", "expected_etag", "code_id"}, {"set_id"})
        context_id = body.get("set_id")
        code_id = validate_uuid(body.get("code_id"))
        if purpose == "backup_activate":
            context_id = validate_uuid(context_id)
        session, _ = self._get_recovery_zk_session(
            account_id,
            origin,
            allow_pending=purpose == "backup_use",
            require_fresh=purpose == "backup_activate",
        )
        if not session:
            return

        purpose_name = "backup-use" if purpose == "backup_use" else "backup-activate"
        challenge = None
        generation = None
        err_status = None
        with _db_lock:
            with get_db() as conn:
                row = _account_row_by_id(conn, account_id)
                state = _account_state_payload(row)
                if (
                    not row
                    or not row[11]
                    or state["account_version"] != expected_version
                    or not secrets.compare_digest(state["account_etag"], expected_etag)
                ):
                    err_status = 409
                else:
                    code_row = None
                    if purpose == "backup_use":
                        context_id = row[9]
                        generation = int(row[8] or 0)
                        if not context_id:
                            err_status = 401
                        else:
                            code_row = conn.execute(
                                "SELECT code_id FROM backup_keys WHERE account_id = ? AND set_id = ? AND code_id = ? AND status = 'active'",
                                (account_id, context_id, code_id),
                            ).fetchone()
                    else:
                        set_row = conn.execute(
                            "SELECT generation, expires_at FROM backup_sets WHERE set_id = ? AND account_id = ? AND status = 'staged'",
                            (context_id, account_id),
                        ).fetchone()
                        if not set_row or float(set_row[1]) <= now:
                            err_status = 401
                        else:
                            generation = int(set_row[0])
                            code_row = conn.execute(
                                "SELECT code_id FROM backup_keys WHERE account_id = ? AND set_id = ? AND code_id = ? AND status = 'staged'",
                                (account_id, context_id, code_id),
                            ).fetchone()
                    if err_status is None and not code_row:
                        err_status = 401
                    elif err_status is None and _recovery_rate_limited(conn, account_id, ip_hash, now):
                        err_status = 429
                    elif err_status is None:
                        with _db_transaction(conn):
                            challenge = self._insert_recovery_challenge(
                                conn,
                                account_id,
                                purpose_name,
                                generation,
                                expected_version,
                                expected_etag,
                                context_id=context_id,
                                proof_id=code_id,
                                now=now,
                            )
        if err_status is not None:
            self._send_recovery_error(err_status, origin)
            return
        message = challenge_message(
            purpose_name,
            account_id,
            generation,
            challenge["challenge_id"],
            challenge["nonce_base64url"],
            context_id,
            code_id,
        )
        self._send_json({
            "success": True,
            "purpose": purpose_name,
            "account_id": account_id,
            "generation": generation,
            "context_id": context_id,
            "proof_id": code_id,
            "account_version": expected_version,
            "account_etag": expected_etag,
            **challenge,
            "message_base64url": encode_base64url(message),
        }, 200, origin)

    def _enroll_recovery(self, body, origin):
        _require_protocol_fields(body, {
            "account_id", "expected_version", "expected_etag", "recovery_public_key_base64url", "recovery_wrapper"
        })
        account_id = validate_account_id(body.get("account_id"))
        expected_version, expected_etag = _validate_expected_state(body)
        public_key = validate_p256_public_key(body.get("recovery_public_key_base64url"))
        session, _ = self._get_recovery_zk_session(account_id, origin)
        if not session:
            return
        init_db()
        now = time.time()
        payload = None
        err_status = None
        with _db_lock:
            with get_db() as conn:
                with _db_transaction(conn):
                    row = _lock_account_row_by_id(conn, account_id)
                    state = _account_state_payload(row)
                    if (
                        not row
                        or not row[11]
                        or state["account_version"] != expected_version
                        or not secrets.compare_digest(state["account_etag"], expected_etag)
                    ):
                        err_status = 409
                    elif row[5] or row[6] or row[7]:
                        err_status = 409
                    else:
                        current_generation = int(row[4] or 0)
                        next_generation = current_generation + 1
                        wrapper = validate_recovery_wrapper(body.get("recovery_wrapper"), next_generation)
                        cursor = conn.execute(
                            "UPDATE users SET recovery_generation = ?, recovery_key_id = ?, recovery_public_key = ?, recovery_wrapper_json = ?, account_version = account_version + 1, updated_at = ? "
                            "WHERE account_id = ? AND account_version = ? AND recovery_generation = ? AND recovery_key_id IS NULL",
                            (
                                next_generation,
                                wrapper["key_id"],
                                public_key,
                                json.dumps(wrapper, sort_keys=True),
                                now,
                                account_id,
                                expected_version,
                                current_generation,
                            ),
                        )
                        if cursor.rowcount != 1:
                            err_status = 409
                        else:
                            payload = _account_state_payload(_account_row_by_id(conn, account_id))
        if err_status is not None:
            self._send_recovery_error(err_status, origin)
            return
        self._send_json({"success": True, **payload}, 200, origin)

    def _verify_recovery_challenge(self, body, origin):
        _require_protocol_fields(body, {"account_id", "challenge_id", "signature_base64url"})
        account_id = validate_account_id(body.get("account_id"))
        challenge_id = validate_uuid(body.get("challenge_id"))
        decode_base64url(body.get("signature_base64url"), "signature", expected_length=64)
        client_ip = self.client_address[0] if self.client_address else "unknown"
        ip_hash = _recovery_ip_hash(client_ip)
        if _check_prelogin_rate_limit(client_ip, limit=300, window_secs=60, scope="recovery_verify") > 0:
            self._send_recovery_error(429, origin)
            return
        now = time.time()
        init_db()
        recovery_context = None
        response_status = 401
        with _db_lock:
            with get_db() as conn:
                with _db_transaction(conn):
                    row = _lock_account_row_by_id(conn, account_id)
                    state = _account_state_payload(row)
                    if _recovery_rate_limited(conn, account_id, ip_hash, now):
                        response_status = 429
                    else:
                        challenge = conn.execute(
                            "SELECT purpose, generation, account_version, account_etag, nonce_base64url, context_id, proof_id, expires_at, consumed_at FROM recovery_challenges WHERE challenge_id = ? AND account_id = ?",
                            (challenge_id, account_id),
                        ).fetchone()
                        challenge_valid = bool(
                            challenge
                            and challenge[0] == "recovery-proof"
                            and challenge[8] is None
                            and float(challenge[7]) > now
                            and row
                            and row[5]
                            and row[6]
                            and row[7]
                            and int(challenge[1]) == state["recovery_generation"]
                            and int(challenge[2]) == state["account_version"]
                            and secrets.compare_digest(challenge[3] or "", state["account_etag"])
                        )
                        signature_valid = False
                        if challenge_valid:
                            message = challenge_message(
                                "recovery-proof",
                                account_id,
                                int(challenge[1]),
                                challenge_id,
                                challenge[4],
                            )
                            signature_valid = verify_p256_signature(row[6], body["signature_base64url"], message)
                        challenge_consumed = False
                        if challenge:
                            consume_cursor = conn.execute(
                                "UPDATE recovery_challenges SET consumed_at = ? WHERE challenge_id = ? AND account_id = ? AND consumed_at IS NULL",
                                (now, challenge_id, account_id),
                            )
                            challenge_consumed = consume_cursor.rowcount == 1
                        if challenge_valid and signature_valid and challenge_consumed:
                            _clear_recovery_failures(conn, account_id, ip_hash)
                            recovery_context = {
                                "account_id": account_id,
                                "generation": int(challenge[1]),
                                "account_version": int(challenge[2]),
                                "account_etag": challenge[3],
                            }
                            response_status = 200
                        else:
                            failures = _record_recovery_failure(conn, account_id, ip_hash, now)
                            response_status = 429 if failures >= RECOVERY_RATE_LIMIT else 401
        if not recovery_context:
            self._send_recovery_error(response_status, origin)
            return
        token = secrets.token_urlsafe(32)
        token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expiry = now + CHALLENGE_TTL_SECONDS
        recovery_context["expires_at"] = expiry
        with state_lock:
            recovery_sessions[token_digest] = recovery_context
        self._send_json({
            "success": True,
            "recovery_token": token,
            "account_id": account_id,
            "account_version": recovery_context["account_version"],
            "account_etag": recovery_context["account_etag"],
            "recovery_generation": recovery_context["generation"],
            "expires_in": CHALLENGE_TTL_SECONDS,
        }, 200, origin)

    def _purge_account_sessions(self, account_id, username, keep=None):
        with state_lock:
            kept = active_sessions.get(keep) if keep else None
            for session_token, session in list(active_sessions.items()):
                if session.get("account_id") == account_id or (username and session.get("username") == username):
                    active_sessions.pop(session_token, None)
            active_sessions.purge_account(account_id=account_id, username=username)
            if kept:
                active_sessions[keep] = kept
            for temp_token, session in list(temp_2fa_sessions.items()):
                if session.get("account_id") == account_id or (username and session.get("username") == username):
                    temp_2fa_sessions.pop(temp_token, None)
            if username:
                temp_2fa_setups.pop(username, None)
            for digest, session in list(recovery_sessions.items()):
                if session.get("account_id") == account_id:
                    recovery_sessions.pop(digest, None)

    def _purge_recovery_sessions(self, account_id):
        with state_lock:
            for digest, session in list(recovery_sessions.items()):
                if session.get("account_id") == account_id:
                    recovery_sessions.pop(digest, None)

    def _complete_recovery(self, body, origin):
        _require_protocol_fields(body, {
            "account_id", "expected_version", "expected_etag", "new_auth_salt_base64",
            "new_auth_proof_base64", "new_kdf_iterations", "new_envelope",
            "recovery_public_key_base64url", "recovery_wrapper",
        })
        account_id = validate_account_id(body.get("account_id"))
        expected_version, expected_etag = _validate_expected_state(body)
        new_auth_salt = _decode_b64_strict(body.get("new_auth_salt_base64"), "new_auth_salt_base64")
        new_auth_proof = _decode_b64_strict(body.get("new_auth_proof_base64"), "new_auth_proof_base64")
        if len(new_auth_salt) < 16 or len(new_auth_proof) != 32:
            raise RecoveryProtocolError("invalid request")
        new_kdf_iterations = body.get("new_kdf_iterations")
        if isinstance(new_kdf_iterations, bool) or not isinstance(new_kdf_iterations, int) or not (100_000 <= new_kdf_iterations <= 5_000_000):
            raise RecoveryProtocolError("invalid request")
        new_envelope = validate_encrypted_envelope(body.get("new_envelope"))
        if new_kdf_iterations != new_envelope["kdf"]["iterations"]:
            raise RecoveryProtocolError("invalid request")
        new_public_key = validate_p256_public_key(body.get("recovery_public_key_base64url"))
        token = self._extract_token()
        token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest() if token else ""
        with state_lock:
            recovery_session = recovery_sessions.get(token_digest)
            if recovery_session and recovery_session.get("expires_at", 0) < time.time():
                recovery_sessions.pop(token_digest, None)
                recovery_session = None
        if not recovery_session or recovery_session.get("account_id") != account_id:
            self._send_recovery_error(401, origin)
            return

        init_db()
        now = time.time()
        auth_salt_b64 = base64.b64encode(new_auth_salt).decode("ascii")
        new_auth_verifier = _build_auth_verifier(new_auth_proof)
        result_state = None
        username = None
        err_status = None
        with _db_lock:
            with get_db() as conn:
                with _db_transaction(conn):
                    row = _lock_account_row_by_id(conn, account_id)
                    state = _account_state_payload(row)
                    if (
                        not row
                        or not row[11]
                        or not row[6]
                        or not row[7]
                        or state["account_version"] != expected_version
                        or not secrets.compare_digest(state["account_etag"], expected_etag)
                        or recovery_session["account_version"] != expected_version
                        or recovery_session["generation"] != state["recovery_generation"]
                        or int(row[4] or 0) != recovery_session["generation"]
                        or int(row[4] or 0) < 1
                    ):
                        err_status = 409
                    else:
                        new_generation = int(row[4]) + 1
                        new_wrapper = validate_recovery_wrapper(body.get("recovery_wrapper"), new_generation)
                        username = row[0]
                        cursor = conn.execute(
                            "UPDATE users SET salt = ?, auth_salt = ?, auth_verifier = ?, envelope = ?, recovery_generation = ?, recovery_key_id = ?, recovery_public_key = ?, recovery_wrapper_json = ?, backup_generation = backup_generation + 1, backup_active_set_id = NULL, account_version = account_version + 1, totp_secret = NULL, totp_enabled = 0, updated_at = ? WHERE account_id = ? AND account_version = ? AND recovery_generation = ?",
                            (
                                new_envelope["kdf"]["salt_base64"],
                                auth_salt_b64,
                                new_auth_verifier,
                                json.dumps(new_envelope),
                                new_generation,
                                new_wrapper["key_id"],
                                new_public_key,
                                json.dumps(new_wrapper, sort_keys=True),
                                now,
                                account_id,
                                expected_version,
                                recovery_session["generation"],
                            ),
                        )
                        if cursor.rowcount != 1:
                            err_status = 409
                        else:
                            conn.execute("DELETE FROM backup_keys WHERE account_id = ?", (account_id,))
                            conn.execute("DELETE FROM backup_sets WHERE account_id = ?", (account_id,))
                            conn.execute("DELETE FROM recovery_challenges WHERE account_id = ?", (account_id,))
                            conn.execute("DELETE FROM recovery_rate_limits WHERE account_id = ?", (account_id,))
                            _forget_old_vault_key(conn, username)
                            result_state = _account_state_payload(_account_row_by_id(conn, account_id))
        if err_status is not None:
            self._send_recovery_error(err_status, origin)
            return
        self._purge_account_sessions(account_id, username)
        sync_engine.vault_changed(account_key(username))
        self._send_json({
            "success": True,
            "account_id": account_id,
            "account_version": result_state["account_version"],
            "account_etag": result_state["account_etag"],
            "recovery_generation": result_state["recovery_generation"],
            "backup_generation": result_state["backup_generation"],
            "totp_enabled": False,
        }, 200, origin)

    def _rotate_recovery_key(self, body, origin):
        _require_protocol_fields(body, {
            "account_id", "expected_version", "expected_etag", "challenge_id",
            "signature_base64url", "new_recovery_public_key_base64url", "new_recovery_wrapper",
        })
        account_id = validate_account_id(body.get("account_id"))
        expected_version, expected_etag = _validate_expected_state(body)
        challenge_id = validate_uuid(body.get("challenge_id"))
        decode_base64url(body.get("signature_base64url"), "signature", expected_length=64)
        new_public_key = validate_p256_public_key(body.get("new_recovery_public_key_base64url"))
        session, _ = self._get_recovery_zk_session(account_id, origin, require_fresh=True)
        if not session:
            return
        client_ip = self.client_address[0] if self.client_address else "unknown"
        ip_hash = _recovery_ip_hash(client_ip)
        now = time.time()
        init_db()
        failure_status = 401
        result_state = None
        with _db_lock:
            with get_db() as conn:
                with _db_transaction(conn):
                    row = _lock_account_row_by_id(conn, account_id)
                    if _recovery_rate_limited(conn, account_id, ip_hash, now):
                        failure_status = 429
                    else:
                        state = _account_state_payload(row)
                        if (
                            not row
                            or not row[11]
                            or not row[5]
                            or not row[6]
                            or not row[7]
                            or state["account_version"] != expected_version
                            or not secrets.compare_digest(state["account_etag"], expected_etag)
                        ):
                            failure_status = 409
                        else:
                            next_generation = int(row[4] or 0) + 1
                            new_wrapper = validate_recovery_wrapper(body.get("new_recovery_wrapper"), next_generation)
                            challenge = conn.execute(
                                "SELECT purpose, generation, account_version, account_etag, nonce_base64url, expires_at, consumed_at FROM recovery_challenges WHERE challenge_id = ? AND account_id = ?",
                                (challenge_id, account_id),
                            ).fetchone()
                            challenge_valid = bool(
                                challenge
                                and challenge[0] == "recovery-rotation"
                                and challenge[6] is None
                                and float(challenge[5]) > now
                                and int(challenge[1]) == int(row[4] or 0)
                                and int(challenge[2]) == expected_version
                                and secrets.compare_digest(challenge[3] or "", expected_etag)
                            )
                            signature_valid = False
                            if challenge_valid:
                                message = challenge_message(
                                    "recovery-rotation",
                                    account_id,
                                    int(challenge[1]),
                                    challenge_id,
                                    challenge[4],
                                )
                                signature_valid = verify_p256_signature(new_public_key, body["signature_base64url"], message)
                            challenge_consumed = False
                            if challenge:
                                consume_cursor = conn.execute(
                                    "UPDATE recovery_challenges SET consumed_at = ? WHERE challenge_id = ? AND account_id = ? AND consumed_at IS NULL",
                                    (now, challenge_id, account_id),
                                )
                                challenge_consumed = consume_cursor.rowcount == 1
                            if not challenge_valid or not signature_valid or not challenge_consumed:
                                failures = _record_recovery_failure(conn, account_id, ip_hash, now)
                                failure_status = 429 if failures >= RECOVERY_RATE_LIMIT else 401
                            else:
                                cursor = conn.execute(
                                    "UPDATE users SET recovery_generation = ?, recovery_key_id = ?, recovery_public_key = ?, recovery_wrapper_json = ?, account_version = account_version + 1, updated_at = ? "
                                    "WHERE account_id = ? AND account_version = ? AND recovery_generation = ?",
                                    (
                                        next_generation,
                                        new_wrapper["key_id"],
                                        new_public_key,
                                        json.dumps(new_wrapper, sort_keys=True),
                                        now,
                                        account_id,
                                        expected_version,
                                        int(row[4] or 0),
                                    ),
                                )
                                if cursor.rowcount != 1:
                                    failure_status = 409
                                else:
                                    conn.execute("DELETE FROM recovery_challenges WHERE account_id = ?", (account_id,))
                                    _clear_recovery_failures(conn, account_id, ip_hash)
                                    result_state = _account_state_payload(_account_row_by_id(conn, account_id))
        if not result_state:
            self._send_recovery_error(failure_status, origin)
            return
        self._purge_recovery_sessions(account_id)
        self._send_json({"success": True, **result_state}, 200, origin)

    def _revoke_recovery_key(self, body, origin):
        _require_protocol_fields(body, {"account_id", "expected_version", "expected_etag"})
        account_id = validate_account_id(body.get("account_id"))
        expected_version, expected_etag = _validate_expected_state(body)
        session, _ = self._get_recovery_zk_session(account_id, origin, require_fresh=True)
        if not session:
            return
        init_db()
        now = time.time()
        result_state = None
        err_status = None
        with _db_lock:
            with get_db() as conn:
                with _db_transaction(conn):
                    row = _lock_account_row_by_id(conn, account_id)
                    state = _account_state_payload(row)
                    if (
                        not row
                        or not row[11]
                        or not row[5]
                        or not row[6]
                        or not row[7]
                        or state["account_version"] != expected_version
                        or not secrets.compare_digest(state["account_etag"], expected_etag)
                    ):
                        err_status = 409
                    else:
                        next_generation = int(row[4] or 0) + 1
                        cursor = conn.execute(
                            "UPDATE users SET recovery_generation = ?, recovery_key_id = NULL, recovery_public_key = NULL, recovery_wrapper_json = NULL, account_version = account_version + 1, updated_at = ? "
                            "WHERE account_id = ? AND account_version = ? AND recovery_generation = ?",
                            (next_generation, now, account_id, expected_version, int(row[4] or 0)),
                        )
                        if cursor.rowcount != 1:
                            err_status = 409
                        else:
                            conn.execute("DELETE FROM recovery_challenges WHERE account_id = ?", (account_id,))
                            conn.execute("DELETE FROM recovery_rate_limits WHERE account_id = ?", (account_id,))
                            result_state = _account_state_payload(_account_row_by_id(conn, account_id))
        if err_status is not None:
            self._send_recovery_error(err_status, origin)
            return
        self._purge_recovery_sessions(account_id)
        self._send_json({
            "success": True,
            "forgotten_password_recovery_disabled": True,
            "warning": "Recovery key revoked; forgotten-password recovery is no longer available unless a new recovery key is enrolled.",
            **result_state,
        }, 200, origin)

    def _stage_backup_codes(self, body, origin):
        _require_protocol_fields(body, {
            "account_id", "expected_version", "expected_etag", "set_id", "codes"
        })
        account_id = validate_account_id(body.get("account_id"))
        expected_version, expected_etag = _validate_expected_state(body)
        set_id = validate_uuid(body.get("set_id"))
        codes = validate_code_list(body.get("codes"))
        codes = sorted(codes, key=lambda code: code["code_id"])
        fingerprint = hashlib.sha256(json.dumps(codes, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        session, _ = self._get_recovery_zk_session(account_id, origin, require_fresh=True)
        if not session:
            return
        init_db()
        now = time.time()
        result_state = None
        set_generation = None
        set_status = None
        err_status = None
        with _db_lock:
            with get_db() as conn:
                with _db_transaction(conn):
                    row = _lock_account_row_by_id(conn, account_id)
                    state = _account_state_payload(row)
                    existing = conn.execute(
                        "SELECT generation, status, fingerprint, expires_at FROM backup_sets WHERE set_id = ? AND account_id = ?",
                        (set_id, account_id),
                    ).fetchone()
                    if existing:
                        if existing[2] != fingerprint:
                            err_status = 409
                        else:
                            set_generation, set_status = int(existing[0]), existing[1]
                            result_state = state
                    else:
                        if (
                            not row
                            or not row[11]
                            or state["account_version"] != expected_version
                            or not secrets.compare_digest(state["account_etag"], expected_etag)
                        ):
                            err_status = 409
                        else:
                            set_generation = int(row[8] or 0) + 1
                            set_status = "staged"
                            conn.execute(
                                "UPDATE backup_sets SET status = 'expired' WHERE account_id = ? AND status = 'staged' AND expires_at <= ?",
                                (account_id, now),
                            )
                            conn.execute(
                                "INSERT INTO backup_sets (set_id, account_id, generation, status, fingerprint, created_at, expires_at) VALUES (?, ?, ?, 'staged', ?, ?, ?)",
                                (set_id, account_id, set_generation, fingerprint, now, now + BACKUP_STAGE_TTL_SECONDS),
                            )
                            for code in codes:
                                conn.execute(
                                    "INSERT INTO backup_keys (code_id, account_id, set_id, public_key_base64url, status, created_at, used_at) VALUES (?, ?, ?, ?, 'staged', ?, NULL)",
                                    (code["code_id"], account_id, set_id, code["public_key_base64url"], now),
                                )
                            cursor = conn.execute(
                                "UPDATE users SET account_version = account_version + 1, updated_at = ? WHERE account_id = ? AND account_version = ?",
                                (now, account_id, expected_version),
                            )
                            if cursor.rowcount != 1:
                                raise _RecoveryStateConflict()
                            result_state = _account_state_payload(_account_row_by_id(conn, account_id))
        if err_status is not None:
            self._send_recovery_error(err_status, origin)
            return
        self._send_json({
            "success": True,
            "set_id": set_id,
            "generation": set_generation,
            "status": set_status,
            **result_state,
        }, 200, origin)

    def _activate_backup_codes(self, body, origin):
        _require_protocol_fields(body, {
            "account_id", "expected_version", "expected_etag", "set_id", "code_id", "challenge_id", "signature_base64url"
        })
        account_id = validate_account_id(body.get("account_id"))
        expected_version, expected_etag = _validate_expected_state(body)
        set_id = validate_uuid(body.get("set_id"))
        code_id = validate_uuid(body.get("code_id"))
        challenge_id = validate_uuid(body.get("challenge_id"))
        decode_base64url(body.get("signature_base64url"), "signature", expected_length=64)
        session, _ = self._get_recovery_zk_session(account_id, origin, require_fresh=True)
        if not session:
            return
        client_ip = self.client_address[0] if self.client_address else "unknown"
        ip_hash = _recovery_ip_hash(client_ip)
        now = time.time()
        init_db()
        failure_status = 401
        result_state = None
        remaining = 0
        with _db_lock:
            with get_db() as conn:
                with _db_transaction(conn):
                    row = _lock_account_row_by_id(conn, account_id)
                    if _recovery_rate_limited(conn, account_id, ip_hash, now):
                        failure_status = 429
                    else:
                        challenge = conn.execute(
                            "SELECT purpose, generation, account_version, account_etag, nonce_base64url, context_id, proof_id, expires_at, consumed_at FROM recovery_challenges WHERE challenge_id = ? AND account_id = ?",
                            (challenge_id, account_id),
                        ).fetchone()
                        state = _account_state_payload(row)
                        set_row = conn.execute(
                            "SELECT generation, status, expires_at FROM backup_sets WHERE set_id = ? AND account_id = ?",
                            (set_id, account_id),
                        ).fetchone()
                        code_row = conn.execute(
                            "SELECT public_key_base64url, status FROM backup_keys WHERE code_id = ? AND account_id = ? AND set_id = ?",
                            (code_id, account_id, set_id),
                        ).fetchone()
                        valid = bool(
                            challenge
                            and challenge[0] == "backup-activate"
                            and challenge[8] is None
                            and float(challenge[7]) > now
                            and challenge[5] == set_id
                            and challenge[6] == code_id
                            and set_row
                            and int(challenge[1]) == int(set_row[0])
                            and challenge[2] == expected_version
                            and secrets.compare_digest(challenge[3] or "", expected_etag)
                            and state
                            and state["account_version"] == expected_version
                            and secrets.compare_digest(state["account_etag"], expected_etag)
                            and set_row[1] == "staged"
                            and float(set_row[2]) > now
                            and int(row[8] or 0) + 1 == int(set_row[0])
                            and code_row
                            and code_row[1] == "staged"
                        )
                        if valid:
                            message = challenge_message(
                                "backup-activate", account_id, int(challenge[1]), challenge_id,
                                challenge[4], set_id, code_id,
                            )
                            valid = verify_p256_signature(code_row[0], body["signature_base64url"], message)
                        challenge_consumed = False
                        if challenge:
                            consume_cursor = conn.execute(
                                "UPDATE recovery_challenges SET consumed_at = ? WHERE challenge_id = ? AND account_id = ? AND consumed_at IS NULL",
                                (now, challenge_id, account_id),
                            )
                            challenge_consumed = consume_cursor.rowcount == 1
                        if valid and challenge_consumed:
                            old_set_id = row[9]
                            if old_set_id:
                                conn.execute("UPDATE backup_sets SET status = 'retired' WHERE set_id = ? AND account_id = ? AND status = 'active'", (old_set_id, account_id))
                                conn.execute("UPDATE backup_keys SET status = 'revoked' WHERE set_id = ? AND account_id = ? AND status = 'active'", (old_set_id, account_id))
                            set_cursor = conn.execute("UPDATE backup_sets SET status = 'active' WHERE set_id = ? AND account_id = ? AND status = 'staged'", (set_id, account_id))
                            key_cursor = conn.execute("UPDATE backup_keys SET status = 'active' WHERE set_id = ? AND account_id = ? AND status = 'staged'", (set_id, account_id))
                            if set_cursor.rowcount != 1 or key_cursor.rowcount != 10:
                                raise _RecoveryStateConflict()
                            cursor = conn.execute(
                                "UPDATE users SET backup_generation = ?, backup_active_set_id = ?, account_version = account_version + 1, updated_at = ? WHERE account_id = ? AND account_version = ?",
                                (int(set_row[0]), set_id, now, account_id, expected_version),
                            )
                            if cursor.rowcount != 1:
                                raise _RecoveryStateConflict()
                            _clear_recovery_failures(conn, account_id, ip_hash)
                            remaining = int(conn.execute(
                                "SELECT count(*) FROM backup_keys WHERE account_id = ? AND set_id = ? AND status = 'active'",
                                (account_id, set_id),
                            ).fetchone()[0])
                            result_state = _account_state_payload(_account_row_by_id(conn, account_id))
                        else:
                            failures = _record_recovery_failure(conn, account_id, ip_hash, now)
                            failure_status = 429 if failures >= RECOVERY_RATE_LIMIT else 401
        if not result_state:
            self._send_recovery_error(failure_status, origin)
            return
        self._send_json({"success": True, "set_id": set_id, "remaining_count": remaining, **result_state}, 200, origin)

    def _cancel_backup_codes(self, body, origin):
        _require_protocol_fields(body, {"account_id", "expected_version", "expected_etag", "set_id"})
        account_id = validate_account_id(body.get("account_id"))
        expected_version, expected_etag = _validate_expected_state(body)
        set_id = validate_uuid(body.get("set_id"))
        session, _ = self._get_recovery_zk_session(account_id, origin, require_fresh=True)
        if not session:
            return
        init_db()
        now = time.time()
        result_state = None
        set_generation = None
        remaining = 0
        err_status = None
        with _db_lock:
            with get_db() as conn:
                with _db_transaction(conn):
                    row = _lock_account_row_by_id(conn, account_id)
                    state = _account_state_payload(row)
                    existing = conn.execute(
                        "SELECT generation, status FROM backup_sets WHERE set_id = ? AND account_id = ?",
                        (set_id, account_id),
                    ).fetchone()
                    if not row or not row[11] or not existing:
                        err_status = 409
                    elif existing[1] == "canceled":
                        set_generation = int(existing[0])
                        result_state = state
                    elif (
                        existing[1] != "staged"
                        or state["account_version"] != expected_version
                        or not secrets.compare_digest(state["account_etag"], expected_etag)
                    ):
                        err_status = 409
                    else:
                        set_generation = int(existing[0])
                        conn.execute(
                            "UPDATE backup_sets SET status = 'canceled' WHERE set_id = ? AND account_id = ? AND status = 'staged'",
                            (set_id, account_id),
                        )
                        conn.execute(
                            "UPDATE backup_keys SET status = 'revoked' WHERE set_id = ? AND account_id = ? AND status = 'staged'",
                            (set_id, account_id),
                        )
                        conn.execute(
                            "DELETE FROM recovery_challenges WHERE account_id = ? AND purpose = 'backup-activate' AND context_id = ?",
                            (account_id, set_id),
                        )
                        cursor = conn.execute(
                            "UPDATE users SET account_version = account_version + 1, updated_at = ? WHERE account_id = ? AND account_version = ?",
                            (now, account_id, expected_version),
                        )
                        if cursor.rowcount != 1:
                            raise _RecoveryStateConflict()
                        result_state = _account_state_payload(_account_row_by_id(conn, account_id))
                    if err_status is None and row and row[9]:
                        remaining = int(conn.execute(
                            "SELECT count(*) FROM backup_keys WHERE account_id = ? AND set_id = ? AND status = 'active'",
                            (account_id, row[9]),
                        ).fetchone()[0])
        if err_status is not None:
            self._send_recovery_error(err_status, origin)
            return
        self._send_json({
            "success": True,
            "set_id": set_id,
            "generation": set_generation,
            "status": "canceled",
            "remaining_count": remaining,
            **result_state,
        }, 200, origin)

    def _use_backup_code(self, body, origin):
        _require_protocol_fields(body, {
            "account_id", "expected_version", "expected_etag", "code_id", "challenge_id", "signature_base64url"
        })
        account_id = validate_account_id(body.get("account_id"))
        expected_version, expected_etag = _validate_expected_state(body)
        code_id = validate_uuid(body.get("code_id"))
        challenge_id = validate_uuid(body.get("challenge_id"))
        decode_base64url(body.get("signature_base64url"), "signature", expected_length=64)
        session, is_pending = self._get_recovery_zk_session(account_id, origin, allow_pending=True)
        if not session:
            return
        client_ip = self.client_address[0] if self.client_address else "unknown"
        ip_hash = _recovery_ip_hash(client_ip)
        now = time.time()
        init_db()
        failure_status = 401
        result_state = None
        remaining = 0
        account_username = None
        with _db_lock:
            with get_db() as conn:
                with _db_transaction(conn):
                    row = _lock_account_row_by_id(conn, account_id)
                    if _recovery_rate_limited(conn, account_id, ip_hash, now):
                        failure_status = 429
                    else:
                        challenge = conn.execute(
                            "SELECT purpose, generation, account_version, account_etag, nonce_base64url, context_id, proof_id, expires_at, consumed_at FROM recovery_challenges WHERE challenge_id = ? AND account_id = ?",
                            (challenge_id, account_id),
                        ).fetchone()
                        state = _account_state_payload(row)
                        context_id = challenge[5] if challenge else None
                        code_row = conn.execute(
                            "SELECT public_key_base64url, status FROM backup_keys WHERE code_id = ? AND account_id = ? AND set_id = ?",
                            (code_id, account_id, context_id),
                        ).fetchone() if context_id else None
                        valid = bool(
                            challenge
                            and challenge[0] == "backup-use"
                            and challenge[8] is None
                            and float(challenge[7]) > now
                            and challenge[6] == code_id
                            and row
                            and state
                            and row[9] == context_id
                            and int(row[8] or 0) == int(challenge[1])
                            and challenge[2] == expected_version
                            and secrets.compare_digest(challenge[3] or "", expected_etag)
                            and state["account_version"] == expected_version
                            and secrets.compare_digest(state["account_etag"], expected_etag)
                            and code_row
                            and code_row[1] == "active"
                        )
                        if valid:
                            message = challenge_message(
                                "backup-use", account_id, int(challenge[1]), challenge_id,
                                challenge[4], context_id, code_id,
                            )
                            valid = verify_p256_signature(code_row[0], body["signature_base64url"], message)
                        challenge_consumed = False
                        if challenge:
                            consume_cursor = conn.execute(
                                "UPDATE recovery_challenges SET consumed_at = ? WHERE challenge_id = ? AND account_id = ? AND consumed_at IS NULL",
                                (now, challenge_id, account_id),
                            )
                            challenge_consumed = consume_cursor.rowcount == 1
                        if valid and challenge_consumed:
                            code_cursor = conn.execute(
                                "UPDATE backup_keys SET status = 'used', used_at = ? WHERE code_id = ? AND account_id = ? AND set_id = ? AND status = 'active'",
                                (now, code_id, account_id, context_id),
                            )
                            account_cursor = conn.execute(
                                "UPDATE users SET account_version = account_version + 1, updated_at = ? WHERE account_id = ? AND account_version = ? AND backup_active_set_id = ? AND backup_generation = ?",
                                (now, account_id, expected_version, context_id, int(challenge[1])),
                            )
                            if code_cursor.rowcount != 1 or account_cursor.rowcount != 1:
                                raise _RecoveryStateConflict()
                            _clear_recovery_failures(conn, account_id, ip_hash)
                            remaining = int(conn.execute(
                                "SELECT count(*) FROM backup_keys WHERE account_id = ? AND set_id = ? AND status = 'active'",
                                (account_id, context_id),
                            ).fetchone()[0])
                            account_username = row[0]
                            result_state = _account_state_payload(_account_row_by_id(conn, account_id))
                        else:
                            failures = _record_recovery_failure(conn, account_id, ip_hash, now)
                            failure_status = 429 if failures >= RECOVERY_RATE_LIMIT else 401
        if not result_state:
            if is_pending:
                pending_token = self._extract_token()
                with state_lock:
                    pending_sess = temp_2fa_sessions.get(pending_token)
                    if not pending_sess:
                        failure_status = 429
                    else:
                        pending_sess["failed_attempts"] = pending_sess.get("failed_attempts", 0) + 1
                        if pending_sess["failed_attempts"] >= 5 or failure_status == 429:
                            temp_2fa_sessions.pop(pending_token, None)
                            failure_status = 429
            self._send_recovery_error(failure_status, origin)
            return
        response = {
            "success": True,
            "account_id": account_id,
            "remaining_count": remaining,
            **result_state,
        }
        if is_pending:
            pending_token = self._extract_token()
            session_token = secrets.token_hex(32)
            new_session = {
                "username": account_username,
                "account_id": account_id,
                "unlocked": True,
                "zk_only": True,
                "derived_key": None,
                "salt": None,
                "vault": None,
                "session_token": session_token,
                "token_created_at": time.time(),
                "master_password": None,
            }
            promoted_ok = False
            with state_lock:
                if temp_2fa_sessions.pop(pending_token, None) is not None:
                    active_sessions[session_token] = new_session
                    if account_username:
                        per_key_rate_limiter.pop(f"2fa:{account_username.lower()}", None)
                    promoted_ok = True
            if not promoted_ok:
                self._send_recovery_error(401, origin)
                return
            response["token"] = session_token
            response["session_token"] = session_token
            response["username"] = account_username
            response["zk_only"] = True
        self._send_json(response, 200, origin)

    def do_OPTIONS(self):
        valid, origin = self._validate_origin_and_host()
        if not valid:
            self.send_response(403)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self._apply_security_headers()
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Forbidden: cross-origin preflight rejected"}).encode("utf-8"))
            return

        self.send_response(200)
        self._apply_security_headers(origin)
        self.end_headers()

    def do_HEAD(self):
        self.do_GET()

    # ------------------------------------------------------------------
    # Zero-Knowledge Organization Sharing (Owner GitHub Relay + ECDH Keys)
    # ------------------------------------------------------------------

    def _sync_account(self, origin):
        if not self._validate_session_token():
            self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
            return None, None
        sess = self._get_active_session()
        return sess, account_key(sess.get("username"))

    def _account_config(self, cfg: dict, username: str) -> dict:
        """The server configuration as one account may see it: its own sync settings and nobody's credentials."""
        return {
            "vault": cfg["vault"],
            "security": cfg["security"],
            "appearance": cfg["appearance"],
            "gdrive": {"enabled": False, "connected": False},
            "sync": sync_engine.settings(account_key(username)),
        }

    def _sync_status(self, key: str) -> dict:
        settings, status = sync_engine.settings(key), sync_engine.status(key)
        last_sync = status["last_sync_at"] and time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(status["last_sync_at"]))
        shown = redact_config({name: settings.get(name) or {} for name in ("github", "gitlab", "safehost")})
        providers = {}
        for name, label, secret in (("github", "GitHub", "token"), ("gitlab", "GitLab", "token"), ("safehost", "SafeHost", "auth_token")):
            cfg = shown[name]
            providers[name] = {
                "name": label,
                **{k: v for k, v in cfg.items() if not k.startswith("client_")},
                "connected": bool(sync_target({**settings, "active_provider": name})),
                "has_token": bool(cfg.get(f"{secret}_configured")),
                "last_sync": last_sync if settings["active_provider"] == name else cfg.get("last_sync"),
            }
        gdrive = {"name": "Google Drive", "enabled": False, "connected": False, "available": False}
        if key == LOCAL:
            cfg = load_config()["gdrive"]
            gdrive = {
                "name": "Google Drive", "available": True, "enabled": cfg.get("enabled", True),
                "connected": settings["gdrive"]["connected"], "email": cfg.get("account_email"),
                "target_folder": cfg.get("target_folder", "appDataFolder"), "last_sync": cfg.get("last_sync"),
            }
        return {
            **status,
            "active_provider": settings["active_provider"],
            "sync_mode": settings["sync_mode"],
            "conflict_policy": settings["conflict_policy"],
            "providers": {"gdrive": gdrive, **providers},
        }

    def _update_sync_settings(self, key: str, req: dict, origin, provider_changes: dict) -> None:
        """Validate and store sync settings. Secrets that arrive empty or masked keep their stored value."""
        allowed = ("github", "gitlab", "safehost") + (("gdrive",) if key == LOCAL else ())

        def change(settings):
            for name, values in provider_changes.items():
                _deep_merge_config(settings.setdefault(name, {}), _normalize_sync_provider_fields(name, values), preserve_secrets=True)
            for field, choices in (("active_provider", allowed), ("sync_mode", MODES), ("conflict_policy", POLICIES)):
                if field in req:
                    value = str(req[field]).lower().strip()
                    if value not in choices:
                        raise ValueError(f"Invalid {field}. Supported: {', '.join(choices)}")
                    settings[field] = value
            _validate_sync_urls_in_config(settings)

        try:
            settings = sync_engine.update_settings(key, change)
        except ValueError as err:
            self._send_json({"error": str(err)}, 400, origin)
            return
        if "github" in provider_changes:
            _resume_teams(key)
        self._send_json({"success": True, "active_provider": settings["active_provider"], "message": "Cloud sync settings saved"}, 200, origin)

    def _handle_sync_get(self, path: str, origin) -> None:
        _, key = self._sync_account(origin)
        if key is None:
            return
        if path in ("/api/sync/providers", "/api/sync/status"):
            self._send_json(self._sync_status(key), 200, origin)
        elif path == "/api/sync/snapshots":
            self._send_json({"snapshots": sync_engine.snapshots(key)}, 200, origin)
        elif path.startswith("/api/sync/snapshots/"):
            envelope = sync_engine.snapshot(key, path.rsplit("/", 1)[1])
            self._send_json({"envelope": envelope} if envelope else {"error": "No such version"}, 200 if envelope else 404, origin)
        elif path == "/api/sync/other-file":
            try:
                envelope = sync_engine.other_file(key)
            except SyncError as err:
                self._send_json(err.payload(), err.status, origin)
                return
            self._send_json({"envelope": envelope} if envelope else {"error": "No other vault file was found"}, 200 if envelope else 404, origin)
        else:
            self._send_json({"error": "Not found"}, 404, origin)

    def _handle_sync_post(self, path: str, origin) -> None:
        if path == "/api/sync/github/confirm":
            self._confirm_github_oauth(self._read_json(), origin)
            return
        sess, key = self._sync_account(origin)
        if key is None:
            return
        req = self._read_json()
        try:
            if path == "/api/sync/config":
                name = req.get("provider")
                changes = {}
                if name in ("github", "gitlab", "safehost"):
                    changes[name] = dict(req["config"]) if isinstance(req.get("config"), dict) else {}
                    if "enabled" in req:
                        changes[name]["enabled"] = bool(req["enabled"])
                self._update_sync_settings(key, req, origin, changes)
            elif path == "/api/sync/provider/select":
                self._update_sync_settings(key, {"active_provider": req.get("provider", "")}, origin, {})
            elif path == "/api/sync/push":
                self._sync_push(key, req, origin)
            elif path == "/api/sync/pull":
                self._sync_pull(sess, key, req, origin)
            elif path == "/api/sync/commit":
                done = sync_engine.commit(key, req.get("envelope"), str(req.get("expected_etag") or ""), req.get("revision"))
                self._send_json({"success": True, **done}, 200, origin)
            elif path == "/api/sync/unreadable":
                sync_engine.unreadable(key, req.get("revision"))
                self._send_json({"success": True}, 200, origin)
            elif path == "/api/sync/snapshots/restore":
                done = sync_engine.restore(key, str(req.get("id")), str(req.get("expected_etag") or ""))
                self._send_json({"success": True, **done}, 200, origin)
            elif path == "/api/sync/disconnect":
                sync_engine.disconnect(key)
                self._send_json({"success": True, "paused_teams": _paused_teams(sess.get("username"))}, 200, origin)
            elif path == "/api/sync/notice/dismiss":
                sync_engine.dismiss_notice(key)
                self._send_json({"success": True}, 200, origin)
            elif path == "/api/sync/github/auth-url":
                self._start_github_oauth(sess, key, req, origin)
            elif path == "/api/sync/github/create-repo":
                self._connect_github_with_token(key, req, origin)
            elif path == "/api/sync/test":
                self._test_sync_provider(key, req, origin)
            else:
                self._send_json({"error": "Not found"}, 404, origin)
        except SyncError as err:
            self._send_json(err.payload(), err.status, origin)

    @staticmethod
    def _sync_resolution(req: dict):
        resolution = req.get("resolution")
        if resolution not in (None, "merge", "cloud", "local"):
            raise SyncError("invalid_resolution", "resolution must be merge, cloud or local")
        return resolution

    def _sync_push(self, key: str, req: dict, origin) -> None:
        result = sync_engine.push(key, self._sync_resolution(req))
        provider = SYNC_PROVIDER_NAMES[sync_engine.settings(key)["active_provider"]]
        self._send_json({
            "success": True,
            "direction": "push",
            "provider": provider,
            "result": result,
            "overwrote_cloud": result.get("overwrote_cloud", False),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "message": f"Pushed the encrypted vault to {provider}"
        }, 200, origin)

    def _sync_pull(self, sess: dict, key: str, req: dict, origin) -> None:
        """A zero-knowledge session gets the file to open itself. Only an old session, whose key is held here, is applied here."""
        resolution = self._sync_resolution(req)
        provider = SYNC_PROVIDER_NAMES.get(sync_engine.settings(key)["active_provider"])
        if not sess.get("derived_key"):
            if (self.headers.get("Origin") or "").startswith("chrome-extension://") and req.get("protocol") != 2:
                raise SyncError("client_outdated", "Update the Au1Password extension to pull from the cloud.", 409)
            self._send_json({"success": True, "provider": provider, **sync_engine.pull(key, resolution)}, 200, origin)
            return

        if resolution == "merge":
            raise SyncError("merge_unavailable", "This session cannot merge. Choose cloud or local.")

        opened = {}

        def check(envelope):
            vault, _, _ = decrypt_vault(envelope, key=sess["derived_key"])
            if not is_vault(vault):
                raise ValueError("The file holds no vault")
            opened["vault"] = vault

        res = sync_engine.pull(key, resolution, check)
        updated = res["status"] == "ready"
        if updated:
            res.update(sync_engine.commit(key, res.pop("envelope"), res["expected_etag"], res["revision"], check))
            with state_lock:
                sess["vault"] = opened["vault"]
        items_count = len(sess["vault"].get("items", []))
        self._send_json({
            **res,
            "success": True,
            "status": "applied" if updated else res["status"],
            "direction": "pull",
            "provider": provider,
            "item_count": items_count,
            "unlocked_updated": updated,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "message": f"Pulled the vault from {provider} ({items_count} items)"
        }, 200, origin)

    def _test_sync_provider(self, key: str, req: dict, origin) -> None:
        provider = str(req.get("provider", "")).lower().strip()
        settings = sync_engine.settings(key)
        stored = settings.get(provider) or {}
        token = str(req.get("token", "")).strip()
        if is_masked_or_empty_secret(token):
            token = stored.get("token") or stored.get("auth_token", "")
        try:
            if provider == "github":
                message = f"Connected to GitHub as {github_test_connection(token).get('login')}"
            elif provider == "gitlab":
                server_url = req.get("server_url") or req.get("server") or stored.get("server_url") or "https://gitlab.com"
                message = f"Connected to GitLab as {gitlab_test_connection(server_url, token).get('username')}"
            elif provider == "safehost":
                endpoint_url = req.get("endpoint_url") or req.get("endpoint") or stored.get("endpoint_url")
                if not endpoint_url:
                    raise ValueError("SafeHost endpoint URL is required")
                message = f"SafeHost endpoint ready ({validate_sync_url(endpoint_url)})"
            elif provider == "gdrive" and key == LOCAL:
                gdrive_get_valid_token(load_config())
                message = "Connected to Google Drive"
            else:
                raise ValueError(f"Unknown provider: {provider}")
        except Exception as e:
            self._send_json({"error": f"Connection test failed: {str(e)}"}, 400, origin)
            return
        self._send_json({"success": True, "provider": SYNC_PROVIDER_NAMES[provider], "message": message}, 200, origin)

    def _connect_github_with_token(self, key: str, req: dict, origin) -> None:
        token = str(req.get("token", "")).strip()
        stored = is_masked_or_empty_secret(token)
        if stored:
            token = sync_engine.settings(key)["github"].get("token", "")
        try:
            created = github_create_private_repo(token, str(req.get("repo_name", "")).strip())
        except Exception as e:
            self._send_json({"error": str(e)}, 400, origin)
            return
        sync_engine.connect_github(key, token, created, token_was_stored=stored)
        _resume_teams(key)
        self._send_json({
            "success": True,
            "repo": created["full_name"],
            "branch": created["default_branch"],
            "html_url": created["html_url"],
            "created": created["created"],
            "already_exists": created["already_exists"],
            "active_provider": "github",
            "message": f"{'Created private' if created['created'] else 'Connected to existing'} repo {created['full_name']}"
        }, 200, origin)

    # Connecting GitHub with OAuth. The state ties the redirect to the account that started it. The person who comes
    # back from GitHub can be someone else, by a shared link or a shared browser, so the page names the account and asks.

    @staticmethod
    def _github_oauth_app() -> tuple:
        cfg = load_config().get("sync", {}).get("github", {})
        return tuple((os.environ.get(env) or cfg.get(name) or "").strip()
                     for env, name in (("GITHUB_CLIENT_ID", "client_id"), ("GITHUB_CLIENT_SECRET", "client_secret")))

    def _start_github_oauth(self, sess: dict, key: str, req: dict, origin) -> None:
        client_id, client_secret = self._github_oauth_app()
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or f"127.0.0.1:{DEFAULT_PORT}").split(",")[0].strip()
        if proto not in ("http", "https"):
            proto = "http" if host.startswith(("127.0.0.1", "localhost")) else "https"
        callback_url = f"{proto}://{host}/api/sync/github/callback"
        if not client_id or not client_secret:
            self._send_json({
                "success": False,
                "needs_oauth_app": True,
                "callback_url": callback_url,
                "error": f"GitHub sign-in is not set up on this server. Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET (callback URL: {callback_url})."
            }, 400, origin)
            return
        state, now = secrets.token_urlsafe(24), time.time()
        with state_lock:
            for old in [k for k, v in oauth_states.items() if v.get("expires_at", 0) < now]:
                oauth_states.pop(old, None)
            oauth_states[state] = {
                "provider": "github",
                "account_key": key,
                "username": sess.get("username") or "",
                "session_token": self._extract_token(),
                "lang": "th" if req.get("lang") == "th" else "en",
                "redirect_uri": callback_url,
                "repo_name": str(req.get("repo_name", "")).strip(),
                "expires_at": now + 600
            }
        query = urllib.parse.urlencode({"client_id": client_id, "redirect_uri": callback_url, "scope": "repo", "state": state})
        self._send_json({"success": True, "auth_url": f"https://github.com/login/oauth/authorize?{query}", "callback_url": callback_url}, 200, origin)

    def _github_oauth_state(self, state, take: bool):
        with state_lock:
            record = oauth_states.pop(state, None) if take else oauth_states.get(state)
        if not record or record.get("provider") != "github" or record["expires_at"] <= time.time():
            return None
        return record if self._session_of(record["session_token"]).get("unlocked") else None

    def _handle_github_callback(self, params: dict, origin) -> None:
        state, code = params.get("state", [""])[0], params.get("code", [""])[0]
        record = self._github_oauth_state(state, take=False)
        if not record or not code:
            self._send_html("GitHub was not connected", params.get("error", ["This sign-in link is invalid or has expired. Start again from the Sync Center."])[0], 400, origin)
            return
        thai = record["lang"] == "th"
        account = record["username"] or ("vault ในเครื่องนี้" if thai else "the vault on this computer")
        ask = json.dumps({"state": state, "code": code}).replace("<", "\\u003c")
        self._send_html(
            "เชื่อม GitHub กับบัญชีนี้หรือไม่" if thai else "Connect your GitHub to this account?",
            f"บัญชี Au1Password “{account}” จะเก็บ vault ไว้ใน GitHub ของคุณ ทำต่อเฉพาะเมื่อนี่คือบัญชีของคุณเอง" if thai
            else f"The Au1Password account “{account}” will store its vault in your GitHub. Continue only if this is your own account.",
            200, origin,
            f"""<button id="go">{'ใช่ เชื่อมต่อ' if thai else 'Yes, connect it'}</button><script>
document.getElementById("go").onclick = async () => {{
  document.getElementById("go").disabled = true;
  const res = await fetch("/api/sync/github/confirm", {{method: "POST", headers: {{"Content-Type": "application/json"}}, body: JSON.stringify({ask})}});
  const data = await res.json();
  document.querySelector("h1").textContent = data.title;
  document.querySelector("p").textContent = data.text;
  document.getElementById("go").remove();
  if (!data.success) return;
  new BroadcastChannel("au1_sync").postMessage("connected");
  setTimeout(() => window.close(), 800);
}};</script>""")

    def _confirm_github_oauth(self, req: dict, origin) -> None:
        title, text, connected = self._finish_github_oauth(str(req.get("state") or ""), str(req.get("code") or ""))
        self._send_json({"success": connected, "title": title, "text": text}, 200 if connected else 502, origin)

    def _finish_github_oauth(self, state: str, code: str) -> tuple:
        """Exchange the code and connect the account that started the flow. Returns (title, text, connected)."""
        record = self._github_oauth_state(state, take=True)
        if not record:
            return "GitHub was not connected", "This sign-in link is invalid or has expired. Start again from the Sync Center.", False
        thai = record["lang"] == "th"
        client_id, client_secret = self._github_oauth_app()
        try:
            req = urllib.request.Request("https://github.com/login/oauth/access_token", method="POST", data=urllib.parse.urlencode({
                "client_id": client_id, "client_secret": client_secret, "code": code, "redirect_uri": record["redirect_uri"]
            }).encode("utf-8"))
            req.add_header("Accept", "application/json")
            req.add_header("User-Agent", "Au1Password-Vault/1.0")
            with urllib.request.urlopen(req, timeout=15) as resp:
                answer = json.loads(resp.read().decode("utf-8"))
            if not answer.get("access_token"):
                raise ValueError(answer.get("error_description") or "GitHub did not return an access token")
            created = github_create_private_repo(answer["access_token"], record["repo_name"])
            if not self._session_of(record["session_token"]).get("unlocked"):
                raise ValueError("ออกจากระบบ Au1Password ไปแล้ว ให้เริ่มใหม่จาก Sync Center" if thai else "You signed out of Au1Password in the meantime. Start again from the Sync Center.")
            sync_engine.connect_github(record["account_key"], answer["access_token"], created)
            _resume_teams(record["account_key"])
        except Exception as e:
            return "เชื่อมต่อ GitHub ไม่สำเร็จ" if thai else "GitHub was not connected", str(e), False
        repo = created["full_name"]
        return (
            "เชื่อมต่อ GitHub แล้ว" if thai else "GitHub connected",
            f"vault จะซิงก์กับ private repo {repo} ปิดหน้านี้ได้เลย" if thai else f"Your vault syncs with the private repo {repo}. You can close this page.",
            True,
        )

    def _quick_unlock_session(self, origin):
        sess = self._get_active_session()
        if not sess.get("unlocked"):
            self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
            return None
        if not sess.get("zk_only") or not sess.get("account_id"):
            self._send_json({"error": "PIN and passkey unlock need a zero-knowledge account", "code": "not_available"}, 403, origin)
            return None
        init_db()
        return sess

    @staticmethod
    def _owner_credentials(conn, account_id: str) -> tuple:
        verifier, totp_secret, totp_enabled = conn.execute(
            "SELECT auth_verifier, totp_secret, totp_enabled FROM users WHERE account_id = ?", (account_id,)).fetchone()
        return verifier, totp_secret if totp_enabled else None

    def _require_same_owner(self, conn, account_id: str, confirmed: tuple) -> None:
        """Call in the transaction that adds a PIN or passkey: the password or 2FA may have changed since the owner was asked."""
        if self._owner_credentials(conn, account_id) != confirmed:
            raise UnlockError("challenge_expired", "The master password or 2FA changed in the meantime. Try again.", 409)

    def _confirm_owner(self, sess: dict, body: dict) -> tuple:
        """Ask again for the master password proof, and for the second factor when the account has one. Returns what was asked for."""
        login_key, totp_key = (f"{kind}:{sess['username'].lower()}" for kind in ("user", "2fa"))
        for key in (login_key, totp_key):
            wait = check_rate_limit(key)
            if wait:
                raise UnlockError("rate_limited", f"Too many attempts. Try again in {wait}s.", 429, retry_after=wait)
        with get_db() as conn:
            verifier, totp_secret = confirmed = self._owner_credentials(conn, sess["account_id"])
        proof = quick_unlock.decode(str(body.get("auth_proof") or "").replace("+", "-").replace("/", "_").rstrip("="), "auth_proof", 32)
        if not _verify_auth_proof(proof, verifier):
            record_failed_attempt(login_key)
            raise UnlockError("wrong_password", "The master password is not correct.", 403)
        if totp_secret:
            code = str(body.get("totp_code") or "").strip()
            if not code:
                raise UnlockError("totp_required", "Enter the code from your authenticator app.", 403)
            if not verify_totp(totp_secret, code):
                record_failed_attempt(totp_key)
                raise UnlockError("wrong_totp", "The authenticator code is not correct.", 403)
            reset_rate_limit(totp_key)
        reset_rate_limit(login_key)
        return confirmed

    def _passkey_site(self) -> tuple:
        """(relying party id, origin) of the page that talks to this request's host."""
        name, proto = self._normalize_host_header(), (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        scheme = "http" if name == "localhost" and proto != "https" else "https"
        return name, f"{scheme}://{self.headers.get('Host', '').strip().lower()}"

    @staticmethod
    def _new_passkey_challenge(purpose: str, account_id=None, confirmed=None) -> str:
        challenge, now = quick_unlock.encode(secrets.token_bytes(32)), time.time()
        with state_lock:
            for old in [k for k, v in passkey_challenges.items() if v["expires_at"] < now]:
                del passkey_challenges[old]
            if len(passkey_challenges) >= 10_000:
                raise UnlockError("busy", "Too many sign-ins at once. Try again shortly.", 503)
            passkey_challenges[challenge] = {"purpose": purpose, "account_id": account_id, "confirmed": confirmed,
                                             "expires_at": now + quick_unlock.CHALLENGE_SECONDS}
        return challenge

    @staticmethod
    def _take_passkey_challenge(challenge, purpose: str, account_id=None) -> tuple:
        """Returns (challenge bytes, what the owner was asked for)."""
        with state_lock:
            record = passkey_challenges.pop(challenge, None) if isinstance(challenge, str) else None
        if not record or (record["purpose"], record["account_id"]) != (purpose, account_id) or record["expires_at"] < time.time():
            raise UnlockError("challenge_expired", "This passkey request has expired. Try again.", 409)
        return quick_unlock.decode(challenge, "challenge"), record["confirmed"]

    def _open_quick_session(self, account_id: str, method: str) -> dict:
        with get_db() as conn:
            username, = conn.execute("SELECT username FROM users WHERE account_id = ?", (account_id,)).fetchone()
        token = secrets.token_hex(32)
        with state_lock:
            active_sessions[token] = {
                "username": username, "account_id": account_id, "unlocked": True, "zk_only": True, "auth_method": method,
                "derived_key": None, "salt": None, "vault": None, "session_token": token, "token_created_at": time.time(),
                "master_password": None,
            }
        return {"success": True, "token": token, "username": username, "account_id": account_id}

    def _handle_unlock_post(self, path: str, body: dict, origin) -> None:
        init_db()
        if path == "/api/unlock/pin":
            with _db_lock, get_db() as conn, _db_transaction(conn):
                account_id, share = quick_unlock.try_pin(conn, body.get("id"), body.get("pin_proof"))
            if account_id is None:
                if share == 0:
                    raise UnlockError("pin_disabled", "This PIN no longer works. Use your master password.", 410, attempts_left=0)
                raise UnlockError("wrong_pin", "Wrong PIN.", 403, attempts_left=share)
            self._send_json({**self._open_quick_session(account_id, "pin"), "server_share": share}, 200, origin)
            return
        if path == "/api/unlock/passkey/options":
            self._send_json({"challenge": self._new_passkey_challenge("unlock"), "rp_id": self._passkey_site()[0]}, 200, origin)
            return
        if path == "/api/unlock/passkey":
            challenge, _ = self._take_passkey_challenge(body.get("challenge"), "unlock")
            rp_id, page_origin = self._passkey_site()
            with _db_lock, get_db() as conn, _db_transaction(conn):
                account_id, wrapped_key = quick_unlock.use_passkey(conn, body, challenge, page_origin, rp_id)
            self._send_json({**self._open_quick_session(account_id, "passkey"), "wrapped_key": wrapped_key}, 200, origin)
            return

        sess = self._quick_unlock_session(origin)
        if not sess:
            return
        account_id = sess["account_id"]
        if path == "/api/unlock/pin/enroll":
            confirmed = self._confirm_owner(sess, body)
            with _db_lock, get_db() as conn, _db_transaction(conn):
                self._require_same_owner(conn, account_id, confirmed)
                enrolled = quick_unlock.enroll_pin(conn, account_id, body.get("pin_proof"), body.get("label"))
            self._send_json({"success": True, **enrolled}, 200, origin)
        elif path == "/api/unlock/passkey/register-options":
            confirmed = self._confirm_owner(sess, body)
            with get_db() as conn:
                existing = [m["id"] for m in quick_unlock.methods(conn, account_id) if m["kind"] == "passkey"]
            self._send_json({
                "challenge": self._new_passkey_challenge("register", account_id, confirmed), "rp_id": self._passkey_site()[0],
                "user_id": quick_unlock.encode(uuid.UUID(account_id).bytes), "username": sess["username"], "existing": existing,
            }, 200, origin)
        elif path == "/api/unlock/passkey/register":
            challenge, confirmed = self._take_passkey_challenge(body.get("challenge"), "register", account_id)
            rp_id, page_origin = self._passkey_site()
            with _db_lock, get_db() as conn, _db_transaction(conn):
                self._require_same_owner(conn, account_id, confirmed)
                added = quick_unlock.register_passkey(conn, account_id, body, challenge, page_origin, rp_id)
            self._send_json({"success": True, **added}, 200, origin)
        elif path == "/api/unlock/remove":
            with _db_lock, get_db() as conn, _db_transaction(conn):
                removed = quick_unlock.remove(conn, account_id, str(body.get("id")))
            self._send_json({"success": removed}, 200 if removed else 404, origin)
        else:
            self._send_json({"error": "Not found"}, 404, origin)

    def _org_require_user(self, origin):
        sess = self._get_active_session()
        username = (sess.get("username") or "").strip()
        if not sess.get("unlocked") or not username:
            self._send_json({"error": "Unauthorized: valid multi-user session required"}, 401, origin)
            return None, None
        return sess, username

    def _org_get_membership(self, conn, org_id: str, username: str):
        row = conn.execute(
            """
            SELECT o.org_id, o.name, o.owner_username, o.github_repo, o.github_branch, o.github_token, o.vault_etag,
                   m.role, m.wrapped_org_key_json
            FROM organizations o
            JOIN org_members m ON m.org_id = o.org_id
            WHERE o.org_id = ? AND LOWER(m.username) = LOWER(?)
            """,
            (org_id, username),
        ).fetchone()
        if not row:
            return None
        return {
            "org_id": row[0],
            "name": row[1],
            "owner_username": row[2],
            "github_repo": row[3] or "",
            "github_branch": row[4] or "main",
            "github_token": row[5] or "",
            "vault_etag": row[6] or "",
            "role": row[7],
            "wrapped_org_key_json": row[8],
        }

    def _org_is_paused(self, org_info: dict, origin) -> bool:
        """The files of this team are in GitHub and nowhere else, so without a connection they are unavailable, not empty."""
        paused = bool(org_info["github_repo"] and not org_info["github_token"])
        if paused:
            self._send_json({"error": "The files of this team are in a GitHub repository that its owner is not connected to. They come back when the owner connects a GitHub account that can write to it.",
                             "code": "team_paused"}, 409, origin)
        return paused

    def _org_save_blob(self, conn, org_info: dict, blob_key: str, file_path: str, ciphertext_str: str, etag: str, commit_msg: str) -> str:
        """Relay encrypted ciphertext to Owner's GitHub Private Repo when configured, else encrypted org_blobs fallback."""
        if org_info.get("github_repo") and org_info.get("github_token"):
            github_put_raw_file(
                org_info["github_token"],
                org_info["github_repo"],
                org_info.get("github_branch") or "main",
                file_path,
                ciphertext_str.encode("utf-8"),
                commit_msg,
            )
            return "github"
        now = time.time()
        if conn.is_pg:
            conn.execute(
                """
                INSERT INTO org_blobs (blob_key, org_id, ciphertext, etag, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (blob_key) DO UPDATE SET
                    ciphertext = EXCLUDED.ciphertext,
                    etag = EXCLUDED.etag,
                    updated_at = EXCLUDED.updated_at
                """,
                (blob_key, org_info["org_id"], ciphertext_str, etag, now),
            )
        else:
            conn.execute(
                "INSERT OR REPLACE INTO org_blobs (blob_key, org_id, ciphertext, etag, updated_at) VALUES (?, ?, ?, ?, ?)",
                (blob_key, org_info["org_id"], ciphertext_str, etag, now),
            )
        return "db_fallback"

    def _org_load_blob(self, conn, org_info: dict, blob_key: str, file_path: str):
        if org_info.get("github_repo") and org_info.get("github_token"):
            try:
                raw_bytes, sha = github_get_raw_file(
                    org_info["github_token"],
                    org_info["github_repo"],
                    org_info.get("github_branch") or "main",
                    file_path,
                )
                return raw_bytes.decode("utf-8"), sha or org_info.get("vault_etag") or ""
            except urllib.error.HTTPError as he:
                if he.code == 404:
                    return None, ""
                raise
        row = conn.execute("SELECT ciphertext, etag FROM org_blobs WHERE blob_key = ?", (blob_key,)).fetchone()
        if not row:
            return None, ""
        return row[0], row[1] or ""

    def _handle_orgs_get(self, url, params, origin):
        _, username = self._org_require_user(origin)
        if not username:
            return
        init_db()

        if url.path == "/api/users/public-key":
            target_user = (params.get("username", [username])[0] or "").strip()
            if not target_user:
                self._send_json({"error": "username is required"}, 400, origin)
                return
            with get_db() as conn:
                row = conn.execute(
                    "SELECT username, sharing_public_key_jwk FROM users WHERE LOWER(username) = LOWER(?)",
                    (target_user,),
                ).fetchone()
            if not row:
                self._send_json({"error": "User not found"}, 404, origin)
                return
            if not row[1]:
                self._send_json({"error": "User has not initialized their sharing key yet (ask them to sign in once)."}, 404, origin)
                return
            self._send_json({"success": True, "username": row[0], "public_key_jwk": json.loads(row[1])}, 200, origin)
            return

        if url.path == "/api/orgs":
            with get_db() as conn:
                rows = conn.execute(
                    """
                    SELECT o.org_id, o.name, o.owner_username, o.github_repo, o.github_branch, o.vault_etag,
                           m.role, m.wrapped_org_key_json,
                           (SELECT COUNT(*) FROM org_members m2 WHERE m2.org_id = o.org_id),
                           (SELECT COUNT(*) FROM org_files f2 WHERE f2.org_id = o.org_id)
                    FROM organizations o
                    JOIN org_members m ON m.org_id = o.org_id
                    WHERE LOWER(m.username) = LOWER(?)
                    ORDER BY o.created_at DESC
                    """,
                    (username,),
                ).fetchall()
            orgs = []
            for r in rows:
                orgs.append({
                    "org_id": r[0],
                    "name": r[1],
                    "owner_username": r[2],
                    "github_repo": (r[3] or "") if r[6] == "owner" else "",
                    "github_branch": r[4] or "main",
                    "storage_backend": "github" if r[3] else "db_fallback",
                    "vault_etag": r[5] or "",
                    "role": r[6],
                    "wrapped_org_key": json.loads(r[7]),
                    "member_count": int(r[8] or 0),
                    "file_count": int(r[9] or 0),
                })
            self._send_json({"success": True, "organizations": orgs}, 200, origin)
            return

        parts = [p for p in url.path.split("/") if p]
        # /api/orgs/<org_id>/members | /vault | /files | /files/<file_id>
        if len(parts) < 4 or parts[0] != "api" or parts[1] != "orgs":
            self._send_json({"error": "Not found"}, 404, origin)
            return
        org_id = parts[2]
        sub = parts[3]

        with get_db() as conn:
            org_info = self._org_get_membership(conn, org_id, username)
            if not org_info:
                self._send_json({"error": "Forbidden: not a member of this organization"}, 403, origin)
                return

            if sub == "members" and len(parts) == 4:
                m_rows = conn.execute(
                    "SELECT username, role, added_by, created_at FROM org_members WHERE org_id = ? ORDER BY created_at ASC",
                    (org_id,),
                ).fetchall()
                members = [{"username": r[0], "role": r[1], "added_by": r[2] or "", "created_at": r[3]} for r in m_rows]
                self._send_json({"success": True, "org_id": org_id, "members": members}, 200, origin)
                return

            if (sub == "vault" or len(parts) == 5) and self._org_is_paused(org_info, origin):
                return

            if sub == "vault" and len(parts) == 4:
                try:
                    ct, etag = self._org_load_blob(conn, org_info, f"org:{org_id}:vault", "shared-vault.enc")
                except Exception as e:
                    self._send_json({"error": f"Failed to load organization vault: {e}"}, 502, origin)
                    return
                self._send_json({
                    "success": True,
                    "org_id": org_id,
                    "ciphertext": ct,
                    "etag": etag or org_info.get("vault_etag") or "",
                    "storage_backend": "github" if (org_info["github_repo"] and org_info["github_token"]) else "db_fallback",
                }, 200, origin)
                return

            if sub == "files" and len(parts) == 4:
                f_rows = conn.execute(
                    "SELECT file_id, encrypted_meta_json, storage_backend, size_bytes, uploaded_by, created_at FROM org_files WHERE org_id = ? ORDER BY created_at DESC",
                    (org_id,),
                ).fetchall()
                files = [{
                    "file_id": r[0],
                    "encrypted_meta": json.loads(r[1]),
                    "storage_backend": r[2],
                    "size_bytes": int(r[3]),
                    "uploaded_by": r[4],
                    "created_at": r[5],
                } for r in f_rows]
                self._send_json({"success": True, "org_id": org_id, "files": files}, 200, origin)
                return

            if sub == "files" and len(parts) == 5:
                file_id = parts[4]
                f_row = conn.execute(
                    "SELECT encrypted_meta_json, storage_backend, storage_ref, size_bytes, uploaded_by, created_at FROM org_files WHERE org_id = ? AND file_id = ?",
                    (org_id, file_id),
                ).fetchone()
                if not f_row:
                    self._send_json({"error": "File not found"}, 404, origin)
                    return
                try:
                    if f_row[1] == "github":
                        raw_bytes, _ = github_get_raw_file(
                            org_info["github_token"],
                            org_info["github_repo"],
                            org_info.get("github_branch") or "main",
                            f_row[2],
                        )
                        ct_str = raw_bytes.decode("utf-8")
                    else:
                        b_row = conn.execute("SELECT ciphertext FROM org_blobs WHERE blob_key = ?", (f_row[2],)).fetchone()
                        if not b_row:
                            self._send_json({"error": "Encrypted file blob missing"}, 404, origin)
                            return
                        ct_str = b_row[0]
                except Exception as e:
                    self._send_json({"error": f"Failed to fetch encrypted file: {e}"}, 502, origin)
                    return
                self._send_json({
                    "success": True,
                    "file_id": file_id,
                    "encrypted_meta": json.loads(f_row[0]),
                    "ciphertext": ct_str,
                    "size_bytes": int(f_row[3]),
                    "uploaded_by": f_row[4],
                    "created_at": f_row[5],
                }, 200, origin)
                return

        self._send_json({"error": "Not found"}, 404, origin)

    def _handle_orgs_put(self, url, body, origin):
        _, username = self._org_require_user(origin)
        if not username:
            return
        parts = [p for p in url.path.split("/") if p]
        if len(parts) != 4 or parts[0] != "api" or parts[1] != "orgs" or parts[3] != "vault":
            self._send_json({"error": "Not found"}, 404, origin)
            return
        org_id = parts[2]
        ciphertext = body.get("ciphertext")
        if not isinstance(ciphertext, str) or not ciphertext or len(ciphertext) > 10 * 1024 * 1024:
            self._send_json({"error": "Valid encrypted ciphertext payload is required"}, 400, origin)
            return

        init_db()
        new_etag = hashlib.sha256(ciphertext.encode("utf-8")).hexdigest()[:24]
        now = time.time()
        with get_db() as conn:
            org_info = self._org_get_membership(conn, org_id, username)
            if not org_info:
                self._send_json({"error": "Forbidden: not a member of this organization"}, 403, origin)
                return
            if org_info["role"] == "readonly":
                self._send_json({"error": "Forbidden: read-only members cannot modify shared vault"}, 403, origin)
                return
            if self._org_is_paused(org_info, origin):
                return
            expected_etag = body.get("if_match")
            if expected_etag and org_info.get("vault_etag") and expected_etag != org_info["vault_etag"]:
                self._send_json({"error": "Conflict: organization vault was updated by another member", "etag": org_info["vault_etag"]}, 409, origin)
                return
            try:
                backend = self._org_save_blob(
                    conn,
                    org_info,
                    f"org:{org_id}:vault",
                    "shared-vault.enc",
                    ciphertext,
                    new_etag,
                    f"Au1Password org shared vault update by {username}",
                )
            except Exception as e:
                self._send_json({"error": f"Failed to store organization vault: {e}"}, 502, origin)
                return
            conn.execute("UPDATE organizations SET vault_etag = ?, updated_at = ? WHERE org_id = ?", (new_etag, now, org_id))
        self._send_json({"success": True, "org_id": org_id, "etag": new_etag, "storage_backend": backend}, 200, origin)

    def _handle_orgs_post(self, url, origin):
        _, username = self._org_require_user(origin)
        if not username:
            return
        try:
            body = self._read_json()
        except self._PayloadTooLargeError as ple:
            self._send_json({"error": str(ple)}, 413, origin)
            return
        except self._BadRequestError as bre:
            self._send_json({"error": str(bre)}, 400, origin)
            return

        init_db()
        if url.path == "/api/users/public-key":
            jwk = body.get("public_key_jwk")
            if (
                not isinstance(jwk, dict)
                or jwk.get("kty") != "EC"
                or jwk.get("crv") != "P-256"
                or not jwk.get("x")
                or not jwk.get("y")
                or "d" in jwk
            ):
                self._send_json({"error": "Invalid ECDH P-256 public key JWK (private key 'd' must never be sent)"}, 400, origin)
                return
            clean_jwk = {"kty": "EC", "crv": "P-256", "x": str(jwk["x"]), "y": str(jwk["y"]), "ext": True}
            with get_db() as conn:
                conn.execute(
                    "UPDATE users SET sharing_public_key_jwk = ? WHERE LOWER(username) = LOWER(?)",
                    (json.dumps(clean_jwk), username),
                )
            self._send_json({"success": True, "username": username}, 200, origin)
            return

        if url.path == "/api/orgs":
            name = str(body.get("name") or "").strip()
            wrapped_key = body.get("wrapped_org_key")
            use_github = bool(body.get("use_github_repo", True))
            if not name or len(name) > 80:
                self._send_json({"error": "Organization name (1–80 chars) is required"}, 400, origin)
                return
            if not isinstance(wrapped_key, dict) or not wrapped_key.get("ct") or not wrapped_key.get("epk"):
                self._send_json({"error": "Valid wrapped_org_key is required"}, 400, origin)
                return

            org_id = "org_" + secrets.token_hex(8)
            now = time.time()
            gh_repo = ""
            gh_branch = "main"
            gh_token = ""
            if use_github:
                owner_gh_token = sync_engine.settings(account_key(username))["github"]["token"]
                if owner_gh_token:
                    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", name.lower()).strip("-")[:32] or org_id
                    repo_name = f"au1password-org-{slug}-{org_id[-4:]}"
                    try:
                        created = github_create_private_repo(owner_gh_token, repo_name)
                        gh_repo = created["full_name"]
                        gh_branch = created.get("default_branch") or "main"
                        gh_token = owner_gh_token
                    except Exception as e:
                        print(f"[Org] GitHub repo auto-create skipped, falling back to encrypted DB: {e}")

            with _db_lock, get_db() as conn:
                if gh_token and sync_engine.settings(account_key(username))["github"]["token"] != gh_token:
                    gh_token = ""
                conn.execute(
                    """
                    INSERT INTO organizations (org_id, name, owner_username, github_repo, github_branch, github_token, vault_etag, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (org_id, name, username, gh_repo, gh_branch, gh_token, "", now, now),
                )
                conn.execute(
                    """
                    INSERT INTO org_members (org_id, username, role, wrapped_org_key_json, added_by, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (org_id, username, "owner", json.dumps(wrapped_key), username, now),
                )
            self._send_json({
                "success": True,
                "org": {
                    "org_id": org_id,
                    "name": name,
                    "owner_username": username,
                    "github_repo": gh_repo,
                    "github_branch": gh_branch,
                    "storage_backend": "github" if gh_repo else "db_fallback",
                    "role": "owner",
                    "wrapped_org_key": wrapped_key,
                    "member_count": 1,
                    "file_count": 0,
                },
            }, 201, origin)
            return

        parts = [p for p in url.path.split("/") if p]
        if len(parts) < 4 or parts[0] != "api" or parts[1] != "orgs":
            self._send_json({"error": "Not found"}, 404, origin)
            return
        org_id = parts[2]
        sub = parts[3]

        with get_db() as conn:
            org_info = self._org_get_membership(conn, org_id, username)
            if not org_info:
                self._send_json({"error": "Forbidden: not a member of this organization"}, 403, origin)
                return

            if sub == "members" and len(parts) == 4:
                if org_info["role"] not in ("owner", "admin"):
                    self._send_json({"error": "Forbidden: only owners or admins can add members"}, 403, origin)
                    return
                member_user = str(body.get("username") or "").strip()
                role = str(body.get("role") or "member").strip().lower()
                wrapped_key = body.get("wrapped_org_key")
                if not member_user or role not in ("admin", "member", "readonly"):
                    self._send_json({"error": "Valid username and role (admin/member/readonly) required"}, 400, origin)
                    return
                if not isinstance(wrapped_key, dict) or not wrapped_key.get("ct") or not wrapped_key.get("epk"):
                    self._send_json({"error": "Valid wrapped_org_key is required"}, 400, origin)
                    return
                u_row = conn.execute("SELECT username FROM users WHERE LOWER(username) = LOWER(?)", (member_user,)).fetchone()
                if not u_row:
                    self._send_json({"error": "Target user does not exist"}, 404, origin)
                    return
                canonical_user = u_row[0]
                now = time.time()
                if conn.is_pg:
                    conn.execute(
                        """
                        INSERT INTO org_members (org_id, username, role, wrapped_org_key_json, added_by, created_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT (org_id, username) DO UPDATE SET
                            role = EXCLUDED.role,
                            wrapped_org_key_json = EXCLUDED.wrapped_org_key_json,
                            added_by = EXCLUDED.added_by
                        """,
                        (org_id, canonical_user, role, json.dumps(wrapped_key), username, now),
                    )
                else:
                    conn.execute(
                        "INSERT OR REPLACE INTO org_members (org_id, username, role, wrapped_org_key_json, added_by, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (org_id, canonical_user, role, json.dumps(wrapped_key), username, now),
                    )
                self._send_json({"success": True, "username": canonical_user, "role": role}, 200, origin)
                return

            if sub == "members" and len(parts) == 5 and parts[4] == "remove":
                if org_info["role"] not in ("owner", "admin"):
                    self._send_json({"error": "Forbidden: only owners or admins can remove members"}, 403, origin)
                    return
                target_user = str(body.get("username") or "").strip()
                if not target_user:
                    self._send_json({"error": "username is required"}, 400, origin)
                    return
                if target_user.lower() == org_info["owner_username"].lower():
                    self._send_json({"error": "Cannot remove organization owner"}, 400, origin)
                    return
                conn.execute(
                    "DELETE FROM org_members WHERE org_id = ? AND LOWER(username) = LOWER(?)",
                    (org_id, target_user),
                )
                self._send_json({"success": True, "removed": target_user}, 200, origin)
                return

            if sub == "files" and self._org_is_paused(org_info, origin):
                return

            if sub == "files" and len(parts) == 4:
                if org_info["role"] == "readonly":
                    self._send_json({"error": "Forbidden: read-only members cannot upload files"}, 403, origin)
                    return
                enc_meta = body.get("encrypted_meta")
                ciphertext = body.get("ciphertext")
                size_bytes = int(body.get("size_bytes") or 0)
                if not isinstance(enc_meta, dict) or not enc_meta.get("ct") or not isinstance(ciphertext, str) or not ciphertext:
                    self._send_json({"error": "Valid encrypted_meta and ciphertext are required"}, 400, origin)
                    return
                if len(ciphertext) > 15 * 1024 * 1024:
                    self._send_json({"error": "Encrypted file exceeds 15MB limit"}, 413, origin)
                    return
                file_id = "orgf_" + secrets.token_hex(8)
                file_path = f"files/{file_id}.enc"
                blob_key = f"org:{org_id}:file:{file_id}"
                now = time.time()
                try:
                    backend = self._org_save_blob(
                        conn,
                        org_info,
                        blob_key,
                        file_path,
                        ciphertext,
                        file_id,
                        f"Au1Password org file upload {file_id} by {username}",
                    )
                except Exception as e:
                    self._send_json({"error": f"Failed to relay encrypted file: {e}"}, 502, origin)
                    return
                storage_ref = file_path if backend == "github" else blob_key
                conn.execute(
                    """
                    INSERT INTO org_files (file_id, org_id, encrypted_meta_json, storage_backend, storage_ref, size_bytes, uploaded_by, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (file_id, org_id, json.dumps(enc_meta), backend, storage_ref, size_bytes, username, now),
                )
                self._send_json({
                    "success": True,
                    "file": {
                        "file_id": file_id,
                        "encrypted_meta": enc_meta,
                        "storage_backend": backend,
                        "size_bytes": size_bytes,
                        "uploaded_by": username,
                        "created_at": now,
                    },
                }, 201, origin)
                return

            if sub == "files" and len(parts) == 6 and parts[5] == "delete":
                file_id = parts[4]
                f_row = conn.execute(
                    "SELECT storage_backend, storage_ref, uploaded_by FROM org_files WHERE org_id = ? AND file_id = ?",
                    (org_id, file_id),
                ).fetchone()
                if not f_row:
                    self._send_json({"error": "File not found"}, 404, origin)
                    return
                if org_info["role"] not in ("owner", "admin") and (f_row[2] or "").lower() != username.lower():
                    self._send_json({"error": "Forbidden: cannot delete another member's file"}, 403, origin)
                    return
                if f_row[0] == "github":
                    github_delete_raw_file(
                        org_info["github_token"],
                        org_info["github_repo"],
                        org_info.get("github_branch") or "main",
                        f_row[1],
                        f"Au1Password delete org file {file_id} by {username}",
                    )
                else:
                    conn.execute("DELETE FROM org_blobs WHERE blob_key = ?", (f_row[1],))
                conn.execute("DELETE FROM org_files WHERE org_id = ? AND file_id = ?", (org_id, file_id))
                self._send_json({"success": True, "deleted": file_id}, 200, origin)
                return

        self._send_json({"error": "Not found"}, 404, origin)

    def do_GET(self):
        valid, origin = self._validate_origin_and_host()
        if not valid:
            self.send_response(403)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self._apply_security_headers()
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Forbidden: cross-origin request rejected"}).encode("utf-8"))
            return

        url = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(url.query)

        if url.path in ("/api/recovery/state", "/api/recovery/material"):
            self._handle_recovery_get(url, params, origin)
            return

        # Au1Send Zero-Knowledge Fetch
        if url.path.startswith("/api/send/"):
            send_id = url.path[len("/api/send/"):]
            res = get_and_consume_ephemeral_send(send_id)
            with state_lock:
                if not res or res.get("expired") or res.get("views_left", 0) <= 0:
                    ephemeral_sends.pop(send_id, None)
                elif send_id in ephemeral_sends:
                    remaining_views = res["views_left"]
                    ephemeral_sends[send_id]["views_left"] = min(
                        ephemeral_sends[send_id].get("views_left", remaining_views),
                        remaining_views,
                    )
            if not res:
                self._send_json({"error": "Secure link not found or already deleted"}, 404, origin)
                return
            if res.get("expired"):
                self._send_json({"error": "This secure link has expired or reached maximum views"}, 410, origin)
                return

            self._send_json({
                "success": True,
                "ciphertext": res["ciphertext"],
                "views_left": res.get("views_left", 0)
            }, 200, origin)
            return

        elif url.path.startswith("/send/"):
            # Serve native zero-knowledge decryption viewer page
            send_viewer_html = '''<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Au1Send - Zero-Knowledge Secure Item</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  body { background: #090a0f; color: #f4f4f5; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 20px; }
  .card { background: #11131c; border: 1px solid #1e2638; border-radius: 14px; padding: 28px; max-width: 480px; width: 100%; box-shadow: 0 16px 40px rgba(0,0,0,0.5); }
  .brand { display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; }
  .brand-logo { display: flex; align-items: center; gap: 8px; font-weight: 800; font-size: 16px; }
  .badge-zk { font-size: 10.5px; font-weight: 700; color: #38bdf8; background: rgba(56, 189, 248, 0.1); border: 1px solid rgba(56, 189, 248, 0.25); padding: 3px 8px; border-radius: 20px; }
  .box { background: #08090d; border: 1px solid #272833; border-radius: 8px; padding: 14px; font-family: monospace; font-size: 13px; color: #38bdf8; word-break: break-all; margin: 14px 0; user-select: all; }
  .field-group { background: #08090d; border: 1px solid #1e2638; border-radius: 8px; padding: 12px; margin: 14px 0; display: flex; flex-direction: column; gap: 10px; }
  .field-row { display: flex; flex-direction: column; gap: 3px; }
  .field-label { font-size: 11px; font-weight: 700; color: #71717a; text-transform: uppercase; letter-spacing: 0.05em; }
  .field-val-wrap { display: flex; align-items: center; justify-content: space-between; gap: 8px; background: #11131c; border: 1px solid #272833; border-radius: 6px; padding: 7px 10px; font-size: 13px; }
  .field-val { color: #f4f4f5; word-break: break-all; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  .field-val.mono { font-family: monospace; color: #38bdf8; }
  .btn-mini { background: transparent; border: none; color: #94a3b8; cursor: pointer; padding: 2px 4px; display: inline-flex; align-items: center; justify-content: center; border-radius: 4px; }
  .btn-mini:hover { color: #f4f4f5; background: #1e2638; }
  .btn-primary { display: flex; align-items: center; justify-content: center; gap: 8px; width: 100%; padding: 11px; background: #3b82f6; border: none; color: #fff; border-radius: 8px; font-weight: 700; font-size: 13.5px; cursor: pointer; transition: background 0.15s; }
  .btn-primary:hover { background: #2563eb; }
  .btn-secondary { display: flex; align-items: center; justify-content: center; gap: 8px; width: 100%; padding: 10px; background: #181b26; border: 1px solid #272833; color: #e4e4e7; border-radius: 8px; font-weight: 600; font-size: 13px; cursor: pointer; margin-top: 8px; transition: background 0.15s; }
  .btn-secondary:hover { background: #222736; color: #ffffff; }
  .meta { font-size: 11px; color: #71717a; text-align: center; margin-top: 14px; line-height: 1.45; }
  .burn-banner { background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.25); color: #fca5a5; font-size: 11.5px; padding: 8px 12px; border-radius: 6px; margin-bottom: 14px; text-align: center; }
  .err { color: #f87171; font-size: 13px; text-align: center; line-height: 1.5; padding: 14px; background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.2); border-radius: 8px; }
</style>
</head>
<body>
  <div class="card">
    <div class="brand">
      <div class="brand-logo">
        <svg width="22" height="22" viewBox="0 0 32 32" fill="none">
          <path d="M7.5 24.5L15 7.5" stroke="#3B82F6" stroke-width="2.6" stroke-linecap="round"/>
          <path d="M15 7.5V24.5" stroke="#FFFFFF" stroke-width="2.6" stroke-linecap="round"/>
          <path d="M15 7.5H19.5C22 7.5 24 9.5 24 12C24 14.5 22 16.5 19.5 16.5H15" stroke="#3B82F6" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
          <path d="M11 17.5H15" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round"/>
        </svg>
        <span><span style="color:#3B82F6;">Au1</span>Send</span>
      </div>
      <span class="badge-zk">End-to-End Encrypted</span>
    </div>

    <div id="loading" style="text-align: center; color: #94a3b8; font-size: 13px; padding: 24px 0;">
      <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#3b82f6" stroke-width="2" style="animation: spin 1s linear infinite; margin-bottom: 8px;"><circle cx="12" cy="12" r="10" stroke-opacity="0.25"/><path d="M12 2a10 10 0 0 1 10 10"/></svg>
      <div>Decrypting zero-knowledge payload...</div>
      <style>@keyframes spin { 100% { transform: rotate(360deg); } }</style>
    </div>

    <div id="contentBox" style="display: none;">
      <div id="burnNotice" class="burn-banner" style="display: none;">
        🔥 This link was set to 1-time view and has now been permanently deleted from the server.
      </div>

      <!-- Structured Object View -->
      <div id="structuredView" style="display: none;">
        <div class="field-group" id="structuredFields"></div>
      </div>

      <!-- Plain Text Box View -->
      <div id="plainTextView" style="display: none;">
        <p style="font-size: 12px; color: #cbd5e1; font-weight: 600;">Secure Shared Message:</p>
        <div class="box" id="secretText"></div>
      </div>

      <!-- Main Actions -->
      <button class="btn-primary" id="btnSaveVault" onclick="saveToAu1Password()">
        <svg width="15" height="15" viewBox="0 0 32 32" fill="none">
          <path d="M7.5 24.5L15 7.5" stroke="#FFFFFF" stroke-width="2.8" stroke-linecap="round"/>
          <path d="M15 7.5V24.5" stroke="#FFFFFF" stroke-width="2.8" stroke-linecap="round"/>
          <path d="M15 7.5H19.5C22 7.5 24 9.5 24 12C24 14.5 22 16.5 19.5 16.5H15" stroke="#FFFFFF" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
          <path d="M11 17.5H15" stroke="#FFFFFF" stroke-width="2.4" stroke-linecap="round"/>
        </svg>
        <span>Save to Au1Password (บันทึกลงคลังรหัสผ่าน)</span>
      </button>

      <button class="btn-secondary" id="btnCopy" onclick="copySecret()">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
        <span id="btnCopyText">Copy to Clipboard</span>
      </button>

      <p class="meta">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="vertical-align:-1px; margin-right:4px;"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
        Zero-Knowledge AES-256-GCM. Decryption key was kept in the URL hash fragment (#key) and never sent to the server.
      </p>
    </div>

    <div id="errorBox" class="err" style="display: none;"></div>
  </div>

  <script>
    let globalDecryptedPayload = null;
    let globalPassword = "";

    async function decryptPayload() {
      try {
        const hash = window.location.hash.substring(1);
        const params = new URLSearchParams(hash);
        const keyB64 = params.get("key");
        const ivB64 = params.get("iv");
        if (!keyB64 || !ivB64) {
          throw new Error("Invalid or missing decryption key in link fragment (#key).");
        }

        const pathParts = window.location.pathname.split("/");
        const sendId = pathParts[pathParts.length - 1];

        const res = await fetch("/api/send/" + sendId);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Failed to fetch secure item (link may have expired or already been viewed).");

        if (data.views_left === 0) {
          document.getElementById("burnNotice").style.display = "block";
        }

        // Native WebCrypto AES-GCM Decryption
        const rawKey = base64ToUint8(keyB64);
        const iv = base64ToUint8(ivB64);
        const ct = base64ToUint8(data.ciphertext);

        const cryptoKey = await window.crypto.subtle.importKey(
          "raw", rawKey, { name: "AES-GCM" }, false, ["decrypt"]
        );
        const ptBuffer = await window.crypto.subtle.decrypt(
          { name: "AES-GCM", iv: iv }, cryptoKey, ct
        );
        const ptText = new TextDecoder().decode(ptBuffer);

        document.getElementById("loading").style.display = "none";
        document.getElementById("contentBox").style.display = "block";

        // Determine if content is structured JSON or plain text
        let parsed = null;
        try {
          parsed = JSON.parse(ptText);
        } catch (_) {}

        if (parsed && typeof parsed === "object" && (parsed.password || parsed.username || parsed.title || parsed.notes || parsed.file)) {
          globalDecryptedPayload = parsed;
          globalPassword = parsed.password || "";
          renderStructuredItem(parsed);
        } else {
          globalDecryptedPayload = {
            title: "Shared Secret",
            password: ptText,
            notes: "Received via Au1Send One-Time Link"
          };
          globalPassword = ptText;
          document.getElementById("secretText").textContent = ptText;
          document.getElementById("plainTextView").style.display = "block";
        }
      } catch (err) {
        document.getElementById("loading").style.display = "none";
        document.getElementById("errorBox").textContent = err.message;
        document.getElementById("errorBox").style.display = "block";
      }
    }

    function renderStructuredItem(item) {
      const container = document.getElementById("structuredFields");
      let html = "";

      if (item.title) {
        html += `
          <div class="field-row">
            <span class="field-label">Title</span>
            <div class="field-val-wrap"><span class="field-val" style="font-weight:600;">${escapeHtml(item.title)}</span></div>
          </div>
        `;
      }

      if (item.username) {
        html += `
          <div class="field-row">
            <span class="field-label">Username</span>
            <div class="field-val-wrap">
              <span class="field-val">${escapeHtml(item.username)}</span>
              <button class="btn-mini" data-copy-value="${escapeAttr(item.username)}" title="Copy Username">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
              </button>
            </div>
          </div>
        `;
      }

      if (item.password) {
        html += `
          <div class="field-row">
            <span class="field-label">Password</span>
            <div class="field-val-wrap">
              <span class="field-val mono" id="passDisplay">••••••••••••</span>
              <div style="display:flex; align-items:center; gap:4px;">
                <button class="btn-mini" id="btnTogglePass" type="button" title="Show/Hide Password">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
                </button>
                <button class="btn-mini" data-copy-value="${escapeAttr(item.password)}" title="Copy Password">
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
              </div>
            </div>
          </div>
        `;
      }

      if (item.url) {
        const safeUrl = sanitizeSafeUrl(item.url);
        const linkHtml = safeUrl
          ? `<a class="btn-mini" href="${escapeAttr(safeUrl)}" target="_blank" rel="noopener noreferrer" title="Open Link">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/></svg>
              </a>`
          : "";
        html += `
          <div class="field-row">
            <span class="field-label">Website URL</span>
            <div class="field-val-wrap">
              <span class="field-val" style="font-size:12px; color:#38bdf8;">${escapeHtml(item.url)}</span>
              ${linkHtml}
            </div>
          </div>
        `;
      }

      if (item.notes) {
        html += `
          <div class="field-row">
            <span class="field-label">Notes</span>
            <div class="field-val-wrap" style="white-space:pre-wrap; font-size:12px; color:#cbd5e1;"><span class="field-val">${escapeHtml(item.notes)}</span></div>
          </div>
        `;
      }

      if (item.file && item.file.data) {
        const fSize = item.file.size ? (item.file.size > 1048576 ? (item.file.size / 1048576).toFixed(1) + ' MB' : (item.file.size / 1024).toFixed(1) + ' KB') : '';
        html += `
          <div class="field-row">
            <span class="field-label">Attached Encrypted File</span>
            <div class="field-val-wrap" style="background:rgba(59,130,246,0.08); border:1px solid rgba(59,130,246,0.3); padding:10px 12px; display:flex; justify-content:space-between; align-items:center;">
              <div style="display:flex; align-items:center; gap:8px; overflow:hidden;">
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="#3b82f6" stroke-width="2" style="flex-shrink:0;"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/></svg>
                <div style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
                  <div style="font-weight:700; color:#f4f4f5; font-size:13px;">${escapeHtml(item.file.name)}</div>
                  <div style="font-size:11px; color:#94a3b8;">${fSize}</div>
                </div>
              </div>
              <button class="btn-mini" id="btnDownloadAttachedFile" type="button" title="Download Decrypted File" style="background:#3b82f6; color:#fff; padding:6px 12px; border-radius:6px; font-weight:700; font-size:12px; display:flex; align-items:center; gap:6px;">
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
                <span>Download</span>
              </button>
            </div>
          </div>
        `;
      }

      container.innerHTML = html;
      container.querySelectorAll("[data-copy-value]").forEach(btn => {
        btn.addEventListener("click", () => {
          copyText(btn.getAttribute("data-copy-value") || "", btn);
        });
      });
      const toggleBtn = document.getElementById("btnTogglePass");
      if (toggleBtn) toggleBtn.addEventListener("click", togglePassVisibility);
      const dlBtn = document.getElementById("btnDownloadAttachedFile");
      if (dlBtn) dlBtn.addEventListener("click", downloadAttachedFile);
      document.getElementById("structuredView").style.display = "block";
    }

    function downloadAttachedFile() {
      if (!globalDecryptedPayload || !globalDecryptedPayload.file) return;
      const f = globalDecryptedPayload.file;
      if (typeof f.data !== "string" || !/^data:/i.test(f.data.trim())) return;
      const a = document.createElement("a");
      a.href = f.data;
      a.download = f.name || "downloaded-file";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    }

    let passVisible = false;
    function togglePassVisibility() {
      const el = document.getElementById("passDisplay");
      if (!el) return;
      passVisible = !passVisible;
      el.textContent = passVisible ? globalPassword : "••••••••••••";
    }

    function copySecret() {
      const textToCopy = globalPassword || (document.getElementById("secretText")?.textContent || "");
      navigator.clipboard.writeText(textToCopy);
      const btn = document.getElementById("btnCopyText");
      btn.textContent = "Copied to Clipboard!";
      setTimeout(() => btn.textContent = "Copy to Clipboard", 2000);
    }

    function copyText(val, btnEl) {
      navigator.clipboard.writeText(val);
      if (btnEl) {
        const orig = btnEl.innerHTML;
        btnEl.innerHTML = `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="#4ade80" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>`;
        setTimeout(() => btnEl.innerHTML = orig, 1800);
      }
    }

    function saveToAu1Password() {
      if (!globalDecryptedPayload) return;
      try {
        localStorage.setItem("au1_pending_import", JSON.stringify(globalDecryptedPayload));
        // Redirect to main Au1Password vault application
        window.location.href = "/?import_send=1";
      } catch (err) {
        alert("Failed to save to local storage: " + err.message);
      }
    }

    function base64ToUint8(b64) {
      const bin = atob(b64);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
      }
      return out;
    }

    function sanitizeSafeUrl(rawUrl) {
      if (!rawUrl) return "";
      const trimmed = String(rawUrl).trim();
      if (!/^https?:[/][/]/i.test(trimmed)) return "";
      try {
        const parsed = new URL(trimmed);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
          return parsed.href;
        }
      } catch (_) {}
      return "";
    }

    function escapeHtml(str) {
      if (str === null || str === undefined) return "";
      return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function escapeAttr(str) {
      if (str === null || str === undefined) return "";
      return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    decryptPayload();
  </script>
</body>
</html>'''
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self._apply_security_headers(origin)
            self.end_headers()
            self.wfile.write(send_viewer_html.encode("utf-8"))
            return

        # Google OAuth Loopback Callback
        if url.path == "/api/sync/github/callback":
            self._handle_github_callback(params, origin)
            return

        if url.path == "/oauth/callback":
            code = params.get("code", [None])[0]
            error = params.get("error", [None])[0]
            state = params.get("state", [None])[0]
            if error:
                self.send_response(400)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self._apply_security_headers(origin)
                self.end_headers()
                safe_err = html_escape(str(error), quote=True)
                self.wfile.write(f"<h2>Google OAuth Error: {safe_err}</h2>".encode("utf-8"))
                return

            now = time.time()
            with state_lock:
                expired_oauth = [k for k, v in oauth_states.items() if v.get("expires_at", 0) < now]
                for k in expired_oauth:
                    oauth_states.pop(k, None)
                st_rec = oauth_states.pop(state, None) if state else None
            if not st_rec or st_rec.get("expires_at", 0) < now:
                self.send_response(400)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self._apply_security_headers(origin)
                self.end_headers()
                self.wfile.write(b"<h2>Invalid or expired OAuth state parameter</h2>")
                return

            if not code:
                self.send_response(400)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self._apply_security_headers(origin)
                self.end_headers()
                self.wfile.write(b"Missing authorization code")
                return

            cfg = load_config()
            client_id = cfg["gdrive"]["client_id"]
            client_secret = cfg["gdrive"]["client_secret"]

            token_url = "https://oauth2.googleapis.com/token"
            post_data = {
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": "http://127.0.0.1:8765/oauth/callback",
                "grant_type": "authorization_code"
            }
            try:
                encoded_data = urllib.parse.urlencode(post_data).encode("utf-8")
                req = urllib.request.Request(token_url, data=encoded_data, method="POST")
                with urllib.request.urlopen(req) as resp:
                    tokens = json.loads(resp.read().decode("utf-8"))

                tokens["expires_at"] = time.time() + tokens.get("expires_in", 3600)
                save_tokens(tokens)

                # Fetch user email for display
                email = None
                try:
                    userinfo_req = urllib.request.Request("https://www.googleapis.com/oauth2/v2/userinfo")
                    userinfo_req.add_header("Authorization", f"Bearer {tokens['access_token']}")
                    with urllib.request.urlopen(userinfo_req) as uresp:
                        uinfo = json.loads(uresp.read().decode("utf-8"))
                        email = uinfo.get("email")
                        cfg["gdrive"]["account_email"] = email
                        save_config(cfg)
                except Exception:
                    pass

                safe_email = html_escape(str(email), quote=True) if email else "Authorized User"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self._apply_security_headers(origin)
                self.end_headers()
                html = f"""
                <!DOCTYPE html>
                <html>
                <head>
                  <title>Google Drive Connected - Au1Password</title>
                  <style>
                    body {{ font-family: system-ui, sans-serif; background: #181825; color: #cdd6f4; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }}
                    .card {{ background: #1e1e2e; padding: 32px; border-radius: 12px; border: 1px solid #313244; text-align: center; max-width: 420px; }}
                    h2 {{ color: #60a5fa; margin-bottom: 12px; }}
                    p {{ color: #a6adc8; font-size: 14px; line-height: 1.5; }}
                  </style>
                </head>
                <body>
                  <div class="card">
                    <h2>Google Drive Connected!</h2>
                    <p>Connected account: <strong>{safe_email}</strong></p>
                    <p>You can close this tab now and return to Au1Password.</p>
                    <script>
                      setTimeout(() => {{ window.close(); }}, 2500);
                    </script>
                  </div>
                </body>
                </html>
                """
                self.wfile.write(html.encode("utf-8"))
            except Exception as e:
                self.send_response(500)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self._apply_security_headers(origin)
                self.end_headers()
                safe_exc = html_escape(str(e), quote=True)
                self.wfile.write(f"<h2>OAuth Exchange Failed</h2><p>{safe_exc}</p>".encode("utf-8"))
            return

        elif url.path == "/api/config":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            cfg = load_config()
            username = self._get_active_session().get("username")
            if username:
                self._send_json(redact_config(self._account_config(cfg, username)), 200, origin)
                return
            tokens = load_tokens()
            token_scopes = tokens.get("scope", "").split() if tokens else []
            cfg["gdrive"]["connected"] = bool(tokens and tokens.get("access_token"))
            cfg["gdrive"]["has_drive_scope"] = any(s in ("https://www.googleapis.com/auth/drive", "https://www.googleapis.com/auth/drive.file") for s in token_scopes)
            self._send_json(redact_config(cfg), 200, origin)

        elif url.path == "/api/auth/me":
            sess = self._get_active_session()
            if sess.get("unlocked") and self._validate_session_token():
                self._send_json({
                    "authenticated": True,
                    "username": sess.get("username", "Default User"),
                    "item_count": len(sess["vault"].get("items", [])) if sess.get("vault") else 0
                }, 200, origin)
            else:
                self._send_json({"authenticated": False}, 200, origin)

        elif url.path == "/api/auth/2fa/status":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized"}, 401, origin)
                return
            sess = self._get_active_session()
            username = sess.get("username")
            if not username:
                self._send_json({"error": "No user session"}, 401, origin)
                return
            init_db()
            with get_db() as conn:
                cursor = conn.execute("SELECT totp_enabled FROM users WHERE LOWER(username) = LOWER(?)", (username,))
                row = cursor.fetchone()
                enabled = bool(row and row[0])
            self._send_json({"success": True, "enabled": enabled, "username": username}, 200, origin)

        elif url.path in ("/api/auth/logout", "/api/auth/signout"):
            token = self._extract_token()
            with state_lock:
                if token and token in active_sessions:
                    del active_sessions[token]
                cur_tok = current_session.get("session_token")
                if token and cur_tok and secrets.compare_digest(cur_tok, token):
                    current_session["unlocked"] = False
                    current_session["derived_key"] = None
                    current_session["vault"] = None
                    current_session["session_token"] = None
                    current_session["username"] = None
            self._send_json({"success": True, "message": "Signed out successfully"}, 200, origin)

        elif url.path == "/api/vault/status":
            cfg = load_config()
            vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
            tokens = load_tokens()
            token_scopes = tokens.get("scope", "").split() if tokens else []
            exists = vault_path.exists()
            sess = self._get_active_session()

            user_count = self._get_user_count()
            if user_count > 0:
                tokens, token_scopes = None, []
                cfg["gdrive"].update(account_email=None, last_sync=None)

            status = {
                "exists": exists or (user_count > 0),
                "user_count": user_count,
                "mode": "single_user" if user_count == 0 else "multi_user",
                "zk_supported": True,
                "file_path": str(vault_path),
                "unlocked": bool(sess.get("unlocked")),
                "username": sess.get("username"),
                "account_id": sess.get("account_id") if sess.get("unlocked") else None,
                "version": None,
                "item_count": 0,
                "gdrive_connected": bool(tokens and tokens.get("access_token")),
                "gdrive_email": cfg["gdrive"].get("account_email"),
                "has_drive_scope": any(s in ("https://www.googleapis.com/auth/drive", "https://www.googleapis.com/auth/drive.file") for s in token_scopes),
                "last_sync": cfg["gdrive"].get("last_sync")
            }
            if exists:
                try:
                    with open(vault_path, "r", encoding="utf-8") as f:
                        env = json.load(f)
                    status["version"] = env.get("version")
                    status["format"] = env.get("format")
                    status["item_count"] = env.get("meta", {}).get("item_count", 0)
                    status["last_modified"] = env.get("meta", {}).get("last_modified")
                except Exception:
                    pass
            elif sess.get("vault"):
                status["item_count"] = len(sess["vault"].get("items", []))
            self._send_json(status, 200, origin)

        elif url.path == "/api/vault/blob":
            self._handle_get_vault_blob(origin)

        elif url.path == "/api/vault/items":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            sess = self._get_active_session()
            if not sess.get("unlocked"):
                self._send_json({"error": "Vault is locked"}, 401, origin)
                return
            if sess.get("zk_only") or sess.get("vault") is None:
                self._send_json({"error": "Zero-knowledge session must use /api/vault/blob"}, 403, origin)
                return
            self._send_json({
                "username": sess.get("username"),
                "items": sess["vault"].get("items", []),
                "folders": sess["vault"].get("folders", [])
            }, 200, origin)

        elif url.path == "/api/gdrive/status":
            if self._validate_session_token() and self._get_active_session().get("username"):
                self._send_json({"connected": False, "email": None, "last_sync": None, "cloud_file": None}, 200, origin)
                return
            if not self._gdrive_session(origin):
                return
            cfg = load_config()
            vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
            tokens = load_tokens()
            connected = bool(tokens and tokens.get("access_token"))
            res = {
                "connected": connected,
                "email": cfg["gdrive"].get("account_email"),
                "target_folder": cfg["gdrive"].get("target_folder", "appDataFolder"),
                "last_sync": cfg["gdrive"].get("last_sync"),
                "cloud_file": None,
                "local_file": {
                    "exists": vault_path.exists(),
                    "size": vault_path.stat().st_size if vault_path.exists() else 0,
                    "mtime": int(vault_path.stat().st_mtime) if vault_path.exists() else 0,
                    "mtime_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(vault_path.stat().st_mtime)) if vault_path.exists() else None
                }
            }
            if connected:
                try:
                    token = gdrive_get_valid_token(cfg)
                    cf = gdrive_find_vault_file(token, res["target_folder"])
                    if cf:
                        res["cloud_file"] = cf
                except Exception as e:
                    res["cloud_error"] = str(e)
            self._send_json(res, 200, origin)

        elif url.path.startswith("/api/sync/"):
            self._handle_sync_get(url.path, origin)

        elif url.path == "/api/unlock/methods":
            sess = self._quick_unlock_session(origin)
            if sess:
                with get_db() as conn:
                    self._send_json({"methods": quick_unlock.methods(conn, sess["account_id"])}, 200, origin)

        elif url.path == "/api/system/network":
            local_ip = get_local_ip()
            self._send_json({
                "local_ip": local_ip,
                "port": 8765,
                "lan_url": f"http://{local_ip}:8765"
            }, 200, origin)

        elif url.path == "/api/vault/export":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            sess = self._get_active_session()
            if not sess.get("unlocked"):
                self._send_json({"error": "Vault is locked"}, 401, origin)
                return
            format_type = params.get("format", ["json"])[0]
            if format_type == "encrypted":
                username = sess.get("username")
                if username:
                    init_db()
                    with get_db() as conn:
                        c = conn.execute("SELECT envelope FROM users WHERE LOWER(username) = LOWER(?)", (username,))
                        row = c.fetchone()
                    if not row:
                        self._send_json({"error": "No vault data found"}, 404, origin)
                        return
                    data = row[0].encode("utf-8")
                else:
                    cfg = load_config()
                    vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
                    if not vault_path.exists():
                        self._send_json({"error": "No vault file exists"}, 404, origin)
                        return
                    with open(vault_path, "rb") as f:
                        data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", 'attachment; filename="au1password-backup.enc"')
                self._apply_security_headers(origin)
                self.end_headers()
                self.wfile.write(data)
            else:
                if sess.get("zk_only") or sess.get("vault") is None:
                    self._send_json({"error": "Zero-knowledge session must use /api/vault/blob"}, 403, origin)
                    return
                export_data = {
                    "generator": "Au1Password Pro",
                    "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "items": sess["vault"].get("items", [])
                }
                export_bytes = json.dumps(export_data, indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="au1password-export.json"')
                self._apply_security_headers(origin)
                self.end_headers()
                self.wfile.write(export_bytes)

        elif url.path in ("/favicon.svg", "/favicon.png", "/favicon.ico", "/apple-touch-icon.png"):
            file_name = url.path.lstrip("/")
            file_path = APP_DIR / file_name
            if not file_path.exists():
                file_path = APP_DIR / "favicon.svg"
            if file_path.exists():
                with open(file_path, "rb") as f:
                    content = f.read()
                content_type = "image/svg+xml"
                if file_name.endswith(".png"):
                    content_type = "image/png"
                elif file_name.endswith(".ico"):
                    content_type = "image/x-icon"
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Cache-Control", "public, max-age=86400")
                self.end_headers()
                self.wfile.write(content)
            else:
                self.send_response(404)
                self.end_headers()


        elif url.path == "/api/users/public-key" or url.path == "/api/orgs" or url.path.startswith("/api/orgs/"):
            self._handle_orgs_get(url, params, origin)

        elif url.path in WEB_FILES:
            file_name, content_type = WEB_FILES[url.path]
            content = (APP_DIR / file_name).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", f"{content_type}; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self._apply_security_headers(origin)
            self.end_headers()
            self.wfile.write(content)
        else:
            self.send_response(404)
            self.end_headers()

    def do_PUT(self):
        valid, origin = self._validate_origin_and_host()
        if not valid:
            self._send_json({"error": "Forbidden: cross-origin request rejected"}, 403, origin)
            return

        self._cached_json_body = None
        url = urllib.parse.urlparse(self.path)
        try:
            body = self._read_json()
        except self._PayloadTooLargeError as ple:
            self._send_json({"error": str(ple)}, 413, origin)
            return
        except self._BadRequestError as bre:
            self._send_json({"error": str(bre)}, 400, origin)
            return

        try:
            if url.path == "/api/recovery/enrollment":
                self._handle_recovery_put(body, origin)
            elif url.path == "/api/vault/blob":
                self._handle_put_vault_blob(body, origin)
            elif url.path.startswith("/api/orgs/"):
                self._handle_orgs_put(url, body, origin)
            else:
                self.send_response(404)
                self.end_headers()
        except Exception as ex:
            sys.stderr.write(f"[Server Exception in do_PUT] {ex}\n")
            import traceback
            traceback.print_exc()
            self._send_json({"error": f"Database / Server error: {str(ex)}"}, 500, origin)

    def do_POST(self):
        valid, origin = self._validate_origin_and_host()
        if not valid:
            self.send_response(403)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self._apply_security_headers()
            self.end_headers()
            self.wfile.write(json.dumps({"error": "Forbidden: cross-origin request rejected"}).encode("utf-8"))
            return

        self._cached_json_body = None
        url = urllib.parse.urlparse(self.path)
        try:
            body = self._read_json()
        except self._PayloadTooLargeError as ple:
            self._send_json({"error": str(ple)}, 413, origin)
            return
        except self._BadRequestError as bre:
            self._send_json({"error": str(bre)}, 400, origin)
            return

        try:
            self._handle_post(url, body, origin)
        except self._PayloadTooLargeError as ple:
            self._send_json({"error": str(ple)}, 413, origin)
        except self._BadRequestError as bre:
            self._send_json({"error": str(bre)}, 400, origin)
        except Exception as ex:
            sys.stderr.write(f"[Server Exception in do_POST] {ex}\n")
            import traceback
            traceback.print_exc()
            self._send_json({"error": f"Database / Server error: {str(ex)}"}, 500, origin)

    def _handle_post(self, url, body, origin):
        if url.path in (
            "/api/auth/zk/registration-challenge",
            "/api/recovery/challenge",
            "/api/recovery/verify",
            "/api/recovery/complete",
            "/api/recovery/rotate",
            "/api/recovery/revoke",
            "/api/backup-codes/stage",
            "/api/backup-codes/activate",
            "/api/backup-codes/cancel",
            "/api/backup-codes/use",
        ):
            self._handle_recovery_post(url.path, body, origin)
            return

        if url.path == "/api/send/create":
            ciphertext = body.get("ciphertext")
            raw_expires = body.get("expires_secs", 86400)
            raw_max_views = body.get("max_views", 1)
            if isinstance(raw_expires, bool) or not isinstance(raw_expires, int):
                self._send_json({"error": "expires_secs must be an integer"}, 400, origin)
                return
            if isinstance(raw_max_views, bool) or not isinstance(raw_max_views, int):
                self._send_json({"error": "max_views must be an integer"}, 400, origin)
                return
            if not (60 <= raw_expires <= 604800):
                self._send_json({"error": "expires_secs must be between 60 and 604800"}, 400, origin)
                return
            if not (1 <= raw_max_views <= 100):
                self._send_json({"error": "max_views must be between 1 and 100"}, 400, origin)
                return
            expires_secs = raw_expires
            max_views = raw_max_views
            if not isinstance(ciphertext, str) or not ciphertext:
                self._send_json({"error": "Missing ciphertext"}, 400, origin)
                return
            if len(ciphertext) > 10 * 1024 * 1024:  # 10 MB max for ephemeral encrypted secrets and files
                self._send_json({"error": "Payload too large for ephemeral send (max 10MB)"}, 413, origin)
                return

            # Prune expired entries to prevent memory exhaustion DoS
            now = time.time()
            send_id = None
            with state_lock:
                expired_keys = [k for k, v in ephemeral_sends.items() if v.get("expires_at", 0) < now or v.get("views_left", 0) <= 0]
                for k in expired_keys:
                    ephemeral_sends.pop(k, None)
                if len(ephemeral_sends) >= 100:
                    send_id = None
                else:
                    send_id = secrets.token_urlsafe(16)
                    ephemeral_sends[send_id] = {
                        "ciphertext": ciphertext,
                        "expires_at": now + expires_secs,
                        "views_left": max_views,
                        "created_at": now
                    }
            if send_id is None:
                self._send_json({"error": "Ephemeral send capacity reached. Please try again later."}, 503, origin)
                return
            save_ephemeral_send(send_id, ciphertext, now + expires_secs, max_views, now)
            self._send_json({"success": True, "send_id": send_id}, 200, origin)
            return

        elif url.path == "/api/qr/decode":
            img_b64 = body.get("image_base64", "")
            raw_url = body.get("url", "")

            # 1. Direct URI string supplied
            if raw_url:
                try:
                    if raw_url.startswith("otpauth-migration://"):
                        accounts = parse_migration_uri(raw_url)
                        self._send_json({"success": True, "raw": raw_url, "accounts": accounts}, 200, origin)
                        return
                    elif raw_url.startswith("otpauth://"):
                        acc = parse_standard_otpauth(raw_url)
                        self._send_json({"success": True, "raw": raw_url, "accounts": [acc]}, 200, origin)
                        return
                    else:
                        self._send_json({"success": True, "raw": raw_url, "accounts": []}, 200, origin)
                        return
                except Exception as e:
                    self._send_json({"error": f"Failed to parse OTP URI: {str(e)}"}, 400, origin)
                    return

            # 2. Image payload supplied
            if not img_b64:
                self._send_json({"error": "No image or URI provided"}, 400, origin)
                return

            try:
                if "," in img_b64:
                    img_b64 = img_b64.split(",", 1)[1]
                img_data = base64.b64decode(img_b64)
                decoded_text = decode_qr_image(img_data)
                if not decoded_text:
                    self._send_json({"error": "No QR code could be detected in this image"}, 400, origin)
                    return

                accounts = []
                if decoded_text.startswith("otpauth-migration://"):
                    accounts = parse_migration_uri(decoded_text)
                elif decoded_text.startswith("otpauth://"):
                    acc = parse_standard_otpauth(decoded_text)
                    if acc:
                        accounts = [acc]

                self._send_json({
                    "success": True,
                    "text": decoded_text,
                    "accounts": accounts
                }, 200, origin)
            except Exception as e:
                self._send_json({"error": f"QR decoding failed: {str(e)}"}, 500, origin)
            return

        elif url.path == "/api/config":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            username = self._get_active_session().get("username")
            if username:
                if set(body) - {"sync"}:
                    self._send_json({"error": "Server-wide settings cannot be changed from an account"}, 403, origin)
                    return
                changes = body.get("sync") if isinstance(body.get("sync"), dict) else {}
                self._update_sync_settings(account_key(username), changes, origin, {
                    name: changes[name] for name in ("github", "gitlab", "safehost") if isinstance(changes.get(name), dict)})
                return
            config_error = None
            with _config_lock:
                cfg = load_config()
                normalized_body = copy.deepcopy(body)
                if isinstance(normalized_body.get("sync"), dict):
                    for pname in ("github", "gitlab", "safehost"):
                        if isinstance(normalized_body["sync"].get(pname), dict):
                            normalized_body["sync"][pname] = _normalize_sync_provider_fields(
                                pname, normalized_body["sync"][pname]
                            )
                _deep_merge_config(cfg, normalized_body, preserve_secrets=True)
                try:
                    _validate_sync_urls_in_config(cfg.get("sync", {}))
                except ValueError as ve:
                    config_error = str(ve)
                if config_error is None:
                    save_config(cfg)
            if config_error is not None:
                self._send_json({"error": config_error}, 400, origin)
                return
            sync_engine.vault_changed(LOCAL)
            self._send_json({"success": True, "config": redact_config(cfg)}, 200, origin)

        elif url.path == "/api/gdrive/auth-url":
            if not self._gdrive_session(origin):
                return
            cfg = load_config()
            client_id = cfg["gdrive"]["client_id"].strip()
            if not client_id:
                self._send_json({"error": "Google Client ID is not configured. Please paste it in Settings first."}, 400, origin)
                return

            oauth_state = secrets.token_urlsafe(24)
            now = time.time()
            with state_lock:
                expired_oauth = [k for k, v in oauth_states.items() if v.get("expires_at", 0) < now]
                for k in expired_oauth:
                    oauth_states.pop(k, None)
                oauth_states[oauth_state] = {"expires_at": now + 600}

            redirect_uri = "http://127.0.0.1:8765/oauth/callback"
            scope = "https://www.googleapis.com/auth/drive.appdata https://www.googleapis.com/auth/drive.file https://www.googleapis.com/auth/userinfo.email"
            auth_url = (
                f"https://accounts.google.com/o/oauth2/v2/auth?"
                f"client_id={urllib.parse.quote(client_id)}&"
                f"redirect_uri={urllib.parse.quote(redirect_uri)}&"
                f"response_type=code&"
                f"scope={urllib.parse.quote(scope)}&"
                f"access_type=offline&"
                f"prompt=consent&"
                f"state={urllib.parse.quote(oauth_state)}"
            )
            # Directly launch system browser on Linux
            launched = open_system_browser(auth_url)
            self._send_json({"auth_url": auth_url, "launched": launched, "state": oauth_state}, 200, origin)

        elif url.path == "/api/gdrive/disconnect":
            if not self._gdrive_session(origin):
                return
            if DEFAULT_TOKEN_PATH.exists():
                DEFAULT_TOKEN_PATH.unlink()
            with _config_lock:
                cfg = load_config()
                cfg["gdrive"]["account_email"] = None
                save_config(cfg)
            self._send_json({"success": True, "message": "Google Drive disconnected"}, 200, origin)

        elif url.path == "/api/gdrive/sync":
            if not self._gdrive_session(origin):
                return
            cfg = load_config()
            vault_path = _local_vault_path()
            if not vault_path.exists():
                self._send_json({"error": "Local vault file does not exist yet. Please add an item first."}, 400, origin)
                return

            try:
                token = gdrive_get_valid_token(cfg)
                target_folder = cfg["gdrive"].get("target_folder", "appDataFolder")
                res_meta, action = gdrive_upload_vault(token, vault_path, target_folder)

                with _config_lock:
                    cfg = load_config()
                    cfg["gdrive"]["last_sync"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    save_config(cfg)

                self._send_json({
                    "success": True,
                    "action": action,
                    "drive_file_id": res_meta.get("id"),
                    "timestamp": cfg["gdrive"]["last_sync"],
                    "message": f"Successfully synced vault to Google Drive ({action})"
                }, 200, origin)
            except ValueError as ve:
                print(f"[OtterVault] Sync notice: {ve}")
                self._send_json({"error": str(ve)}, 400, origin)
            except urllib.error.HTTPError as e:
                err_body = e.read().decode("utf-8", errors="ignore")
                try:
                    err_json = json.loads(err_body)
                    msg = err_json.get("error", {}).get("message", err_body)
                except Exception:
                    msg = err_body or str(e)
                if "granted scopes" in msg.lower() or "spaces" in msg.lower():
                    msg = "Google Account needs updated permissions for My Drive. Please click 'Re-connect' in Settings to grant Drive file access."
                print(f"[Au1Password] Google Drive API Error ({e.code}): {msg}")
                self._send_json({"error": msg}, 403 if e.code == 403 else 500, origin)
            except Exception as e:
                print(f"[Au1Password] Sync Exception: {str(e)}")
                self._send_json({"error": f"Google Drive sync failed: {str(e)}"}, 500, origin)

        elif url.path == "/api/gdrive/sync-push":
            if not self._gdrive_session(origin):
                return
            cfg = load_config()
            vault_path = _local_vault_path()
            if not vault_path.exists():
                self._send_json({"error": "Local vault file does not exist yet. Please add an item first."}, 400, origin)
                return

            try:
                token = gdrive_get_valid_token(cfg)
                target_folder = cfg["gdrive"].get("target_folder", "appDataFolder")
                res_meta, action = gdrive_upload_vault(token, vault_path, target_folder)
                with _config_lock:
                    cfg = load_config()
                    cfg["gdrive"]["last_sync"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    save_config(cfg)
                self._send_json({
                    "success": True,
                    "direction": "push",
                    "action": action,
                    "drive_file_id": res_meta.get("id"),
                    "timestamp": cfg["gdrive"]["last_sync"],
                    "message": f"Successfully pushed vault to Google Drive ({action})"
                }, 200, origin)
            except Exception as e:
                self._send_json({"error": f"Push failed: {str(e)}"}, 500, origin)

        elif url.path == "/api/gdrive/sync-pull":
            sess = self._gdrive_session(origin)
            if not sess:
                return
            cfg = load_config()
            try:
                token = gdrive_get_valid_token(cfg)
                target_folder = cfg["gdrive"].get("target_folder", "appDataFolder")
                cloud_file = gdrive_find_vault_file(token, target_folder)
                if not cloud_file:
                    self._send_json({"error": "No vault file (au1password-vault.enc) found on Google Drive. Sync Up first."}, 404, origin)
                    return
                with tempfile.TemporaryDirectory() as tmp_dir:
                    downloaded_envelope = gdrive_download_vault(token, cloud_file["id"], Path(tmp_dir) / "vault.enc")
                items_count = self._apply_pulled_envelope(sess, downloaded_envelope)
                with _config_lock:
                    cfg = load_config()
                    cfg["gdrive"]["last_sync"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    save_config(cfg)

                self._send_json({
                    "success": True,
                    "direction": "pull",
                    "action": "downloaded",
                    "cloud_modified": cloud_file.get("modifiedTime"),
                    "item_count": items_count,
                    "unlocked_updated": True,
                    "timestamp": cfg["gdrive"]["last_sync"],
                    "message": f"Successfully pulled vault from Google Drive ({items_count} items)"
                }, 200, origin)
            except Exception as e:
                self._send_json({"error": f"Pull failed: {str(e)}"}, 500, origin)

        # ----------------------------------------------------------------------
        # MULTI-CLOUD SYNC CONTROLS: GITHUB, GITLAB, SAFEHOST, GDRIVE
        # ----------------------------------------------------------------------
        elif url.path.startswith("/api/sync/"):
            self._handle_sync_post(url.path, origin)

        elif url.path.startswith("/api/unlock/"):
            try:
                self._handle_unlock_post(url.path, body, origin)
            except UnlockError as err:
                self._send_json(err.payload(), err.status, origin)

        elif url.path == "/api/users/public-key" or url.path == "/api/orgs" or url.path.startswith("/api/orgs/"):
            self._handle_orgs_post(url, origin)

        elif url.path == "/api/vault/import":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            sess = self._get_active_session()
            if not sess.get("unlocked"):
                self._send_json({"error": "Vault is locked. Unlock before importing."}, 401, origin)
                return
            if sess.get("zk_only") or sess.get("vault") is None:
                self._send_json({"error": "Zero-knowledge session must use /api/vault/blob"}, 403, origin)
                return
            imported_items = body.get("items", [])
            if not isinstance(imported_items, list):
                self._send_json({"error": "Invalid items list payload"}, 400, origin)
                return

            with state_lock:
                existing_items = list(sess["vault"].get("items", []))
                existing_ids = {it.get("id") for it in existing_items if isinstance(it, dict) and it.get("id")}
                count = 0
                for item in imported_items:
                    if not isinstance(item, dict):
                        continue
                    item_copy = copy.deepcopy(item)
                    if not item_copy.get("id") or item_copy.get("id") in existing_ids:
                        item_copy["id"] = str(uuid.uuid4())
                    existing_items.append(item_copy)
                    existing_ids.add(item_copy["id"])
                    count += 1

                sess["vault"]["items"] = existing_items
                sess["vault"]["updated_at"] = int(time.time())
                total_items = len(existing_items)

            cfg = load_config()
            self._save_session_vault(sess, cfg["vault"]["auto_backup"])
            vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))

            auto_synced = False
            if not sess.get("username") and cfg["gdrive"]["enabled"] and load_tokens():
                try:
                    token = gdrive_get_valid_token(cfg)
                    gdrive_upload_vault(token, vault_path, cfg["gdrive"]["target_folder"])
                    with _config_lock:
                        cfg = load_config()
                        cfg["gdrive"]["last_sync"] = time.strftime("%Y-%m-%d %H:%M:%S")
                        save_config(cfg)
                    auto_synced = True
                except Exception:
                    pass

            self._send_json({
                "success": True,
                "imported_count": count,
                "total_items": total_items,
                "auto_synced": auto_synced,
                "message": f"Successfully imported {count} items into vault."
            }, 200, origin)

        elif url.path in ("/api/auth/register", "/api/auth/signup"):
            raw_username = body.get("username", "")
            raw_password = body.get("password", "")
            if not isinstance(raw_username, str) or not isinstance(raw_password, str):
                self._send_json({"error": "Username and password must be strings"}, 400, origin)
                return
            username = raw_username.strip()
            password = raw_password
            if not username or len(username) < 3 or len(username) > 32:
                self._send_json({"error": "Username must be between 3 and 32 characters"}, 400, origin)
                return
            if not re.match(r"^[a-zA-Z0-9_\-\.]{3,32}$", username):
                self._send_json({"error": "Username can only contain letters, numbers, hyphens, and underscores"}, 400, origin)
                return
            if not password or len(password) < 4:
                self._send_json({"error": "Password must be at least 4 characters"}, 400, origin)
                return

            init_db()
            with _db_lock:
                with get_db() as conn:
                    cursor = conn.execute("SELECT username FROM users WHERE LOWER(username) = LOWER(?)", (username,))
                    if cursor.fetchone():
                        self._send_json({"error": f"Username '{username}' is already taken. Please sign in or choose another name."}, 409, origin)
                        return

                    empty_vault = {
                        "version": 1,
                        "items": [],
                        "folders": ["Personal", "Work", "Finance", "Social"],
                        "created_at": int(time.time()),
                        "updated_at": int(time.time())
                    }
                    cfg = load_config()
                    kdf_iters = cfg["security"]["kdf_iterations"]
                    envelope, key, salt = encrypt_vault(
                        empty_vault,
                        password=password,
                        iterations=kdf_iters
                    )
                    auth_salt_b64, auth_verifier = _derive_legacy_auth_material(password, kdf_iters)
                    now = time.time()
                    conn.execute(
                        "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier) VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (username, salt, json.dumps(envelope), now, now, auth_salt_b64, auth_verifier)
                    )
            accounts_changed()

            prune_expired_sessions()
            session_token = secrets.token_hex(32)
            sess = {
                "username": username,
                "unlocked": True,
                "derived_key": key,
                "salt": salt,
                "vault": empty_vault,
                "session_token": session_token,
                "token_created_at": time.time(),
                "master_password": None
            }
            with state_lock:
                active_sessions[session_token] = sess

            self._send_json({
                "success": True,
                "token": session_token,
                "session_token": session_token,
                "username": username,
                "items": [],
                "folders": empty_vault["folders"],
                "message": "User registered and vault created successfully"
            }, 200, origin)

        elif url.path == "/api/auth/zk/local-session":
            if not self._is_loopback_host():
                self._send_json({"error": "Unauthorized: loopback host required"}, 401, origin)
                return
            origin_hdr = self.headers.get("Origin") or ""
            if not origin_hdr:
                self._send_json({"error": "Unauthorized: extension Origin required"}, 401, origin)
                return
            if not origin_hdr.startswith("chrome-extension://"):
                self._send_json({"error": "Forbidden: chrome-extension Origin required"}, 403, origin)
                return
            if isinstance(body, dict) and "password" in body:
                self._send_json({"error": "Password must not be sent to local-session"}, 400, origin)
                return
            if self._get_user_count() > 0:
                self._send_json({"error": "Single-user local session is disabled in multi-user mode"}, 409, origin)
                return

            prune_expired_sessions()
            now = time.time()
            ttl_seconds = 3600
            session_token = secrets.token_hex(32)
            sess = {
                "username": None,
                "account_id": None,
                "unlocked": True,
                "zk_only": True,
                "derived_key": None,
                "salt": None,
                "vault": None,
                "session_token": session_token,
                "token_created_at": now,
                "expires_at": now + ttl_seconds,
                "master_password": None,
            }
            with state_lock:
                active_sessions[session_token] = sess

            self._send_json({
                "success": True,
                "token": session_token,
                "session_token": session_token,
                "mode": "single_user",
                "zk_only": True,
                "expires_in": ttl_seconds,
            }, 200, origin)

        elif url.path == "/api/auth/zk/prelogin":
            raw_username = body.get("username", "")
            if not isinstance(raw_username, str) or not raw_username.strip():
                self._send_json({"error": "Username is required"}, 400, origin)
                return
            username = raw_username.strip()
            client_ip = self.client_address[0] if self.client_address else "127.0.0.1"
            prelogin_wait = _check_prelogin_rate_limit(client_ip)
            if prelogin_wait > 0:
                self._send_json({
                    "error": f"Too many prelogin requests. Retry in {prelogin_wait}s."
                }, 429, origin)
                return

            cfg = load_config()
            default_iters = cfg["security"]["kdf_iterations"]
            init_db()
            with get_db() as conn:
                row = conn.execute(
                    "SELECT auth_salt, auth_verifier, envelope, account_id FROM users WHERE LOWER(username) = LOWER(?)",
                    (username,)
                ).fetchone()

            if row:
                auth_salt, auth_verifier, envelope_str, account_id = row
                if account_id and auth_verifier and auth_salt:
                    kdf_iterations = default_iters
                    if envelope_str:
                        try:
                            env_iterations = json.loads(envelope_str).get("kdf", {}).get("iterations")
                            if isinstance(env_iterations, int) and 100_000 <= env_iterations <= 5_000_000:
                                kdf_iterations = env_iterations
                        except Exception:
                            pass
                    self._send_json({
                        "success": True,
                        "mode": "zk",
                        "auth_salt_base64": auth_salt,
                        "kdf_iterations": kdf_iterations,
                    }, 200, origin)
                    return

            fake_salt = hmac.new(_get_zk_prelogin_key(), username.lower().encode("utf-8"), hashlib.sha256).digest()
            self._send_json({
                "success": True,
                "mode": "zk",
                "auth_salt_base64": base64.b64encode(fake_salt).decode("ascii"),
                "kdf_iterations": default_iters,
            }, 200, origin)

        elif url.path == "/api/auth/zk/register":
            client_ip = self.client_address[0] if self.client_address else "unknown"
            reg_wait = _check_prelogin_rate_limit(client_ip, limit=60, window_secs=60, scope="zk_register")
            if reg_wait > 0:
                self._send_json(
                    {"error": f"Too many registration requests. Retry in {reg_wait}s."},
                    429,
                    origin,
                )
                return
            try:
                _require_protocol_fields(body, set(), {
                    "username", "auth_salt_base64", "auth_proof_base64", "envelope",
                    "kdf_iterations", "registration_challenge_id", "account_id",
                    "recovery_public_key_base64url", "recovery_wrapper",
                })
            except RecoveryProtocolError:
                self._send_recovery_error(400, origin)
                return
            raw_username = body.get("username")
            if not isinstance(raw_username, str):
                self._send_json({"error": "Username must be a string"}, 400, origin)
                return
            username = raw_username.strip()
            if not username or not USERNAME_RE.match(username):
                self._send_json({"error": "Username must be 3-32 characters (letters, numbers, _, -, .)"}, 400, origin)
                return

            try:
                auth_salt_bytes = _decode_b64_strict(body.get("auth_salt_base64"), "auth_salt_base64")
                if len(auth_salt_bytes) < 16:
                    raise ValueError("auth_salt_base64 must decode to at least 16 bytes")
                auth_proof_bytes = _decode_b64_strict(body.get("auth_proof_base64"), "auth_proof_base64")
                if len(auth_proof_bytes) != 32:
                    raise ValueError("auth_proof_base64 must decode to 32 bytes")
                kdf_iters = body.get("kdf_iterations", 600000)
                if isinstance(kdf_iters, bool) or not isinstance(kdf_iters, int) or not (100_000 <= kdf_iters <= 5_000_000):
                    raise ValueError("kdf_iterations must be an integer between 100000 and 5000000")
                envelope = validate_encrypted_envelope(body.get("envelope"))
                if kdf_iters != envelope["kdf"]["iterations"]:
                    raise ValueError("kdf_iterations must match the vault envelope")
            except ValueError as ve:
                self._send_json({"error": str(ve)}, 400, origin)
                return

            try:
                registration_challenge_id = body.get("registration_challenge_id")
                raw_account_id = body.get("account_id")
                has_recovery_key = "recovery_public_key_base64url" in body
                has_recovery_wrapper = "recovery_wrapper" in body
                if has_recovery_key != has_recovery_wrapper:
                    raise RecoveryProtocolError("invalid request")
                if registration_challenge_id is not None:
                    registration_challenge_id = validate_uuid(registration_challenge_id)
                    account_id = validate_account_id(raw_account_id)
                else:
                    if raw_account_id is not None or has_recovery_key:
                        raise RecoveryProtocolError("invalid request")
                    account_id = str(uuid.uuid4())
                recovery_public_key = None
                recovery_wrapper = None
                if has_recovery_key:
                    if registration_challenge_id is None:
                        raise RecoveryProtocolError("invalid request")
                    recovery_public_key = validate_p256_public_key(body.get("recovery_public_key_base64url"))
                    recovery_wrapper = validate_recovery_wrapper(body.get("recovery_wrapper"), 1)
            except (ValueError, RecoveryProtocolError):
                self._send_recovery_error(400, origin)
                return

            auth_salt_b64 = base64.b64encode(auth_salt_bytes).decode("ascii")
            auth_verifier = _build_auth_verifier(auth_proof_bytes)

            init_db()
            now = time.time()
            account_state = None
            username_conflict = False
            recovery_conflict = False
            with _db_lock:
                with get_db() as conn:
                    with _db_transaction(conn):
                        existing_row = conn.execute(
                            "SELECT account_id FROM users WHERE LOWER(username) = LOWER(?)",
                            (username,),
                        ).fetchone()
                        if existing_row:
                            username_conflict = True
                        elif registration_challenge_id:
                            registration = conn.execute(
                                "SELECT purpose, generation, account_version, subject, expires_at, consumed_at FROM recovery_challenges WHERE challenge_id = ? AND account_id = ?",
                                (registration_challenge_id, account_id),
                            ).fetchone()
                            if (
                                not registration
                                or registration[0] != "registration"
                                or int(registration[1]) != 0
                                or int(registration[2]) != 1
                                or registration[3] != username.lower()
                                or float(registration[4]) <= now
                                or registration[5] is not None
                            ):
                                recovery_conflict = True
                            else:
                                consumed = conn.execute(
                                    "UPDATE recovery_challenges SET consumed_at = ? WHERE challenge_id = ? AND account_id = ? AND consumed_at IS NULL AND expires_at > ?",
                                    (now, registration_challenge_id, account_id, now),
                                )
                                if consumed.rowcount != 1:
                                    recovery_conflict = True
                        if not username_conflict and not recovery_conflict:
                            conn.execute(
                                "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier, account_id, account_version, recovery_generation, recovery_key_id, recovery_public_key, recovery_wrapper_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)",
                                (
                                    username,
                                    envelope["kdf"]["salt_base64"],
                                    json.dumps(envelope),
                                    now,
                                    now,
                                    auth_salt_b64,
                                    auth_verifier,
                                    account_id,
                                    1 if recovery_wrapper else 0,
                                    recovery_wrapper["key_id"] if recovery_wrapper else None,
                                    recovery_public_key,
                                    json.dumps(recovery_wrapper, sort_keys=True) if recovery_wrapper else None,
                                ),
                            )
                            account_state = _account_state_payload(_account_row_by_id(conn, account_id))
            if username_conflict:
                self._send_json(
                    {"error": f"Username '{username}' is already taken", "code": "username_taken"},
                    409,
                    origin,
                )
                return
            if recovery_conflict:
                self._send_recovery_error(409, origin)
                return
            accounts_changed()

            prune_expired_sessions()
            session_token = secrets.token_hex(32)
            sess = {
                "username": username,
                "account_id": account_id,
                "unlocked": True,
                "zk_only": True,
                "derived_key": None,
                "salt": None,
                "vault": None,
                "session_token": session_token,
                "token_created_at": time.time(),
                "master_password": None,
            }
            with state_lock:
                active_sessions[session_token] = sess

            self._send_json({
                "success": True,
                "token": session_token,
                "session_token": session_token,
                "username": username,
                "zk_only": True,
                "etag": _compute_envelope_etag(envelope),
                **account_state,
            }, 200, origin)

        elif url.path == "/api/auth/zk/login":
            raw_username = body.get("username")
            raw_proof = body.get("auth_proof_base64")
            raw_totp = body.get("totp_code")
            if not isinstance(raw_username, str) or not isinstance(raw_proof, str):
                self._send_json({"error": "username and auth_proof_base64 must be strings"}, 400, origin)
                return
            if raw_totp is not None and not isinstance(raw_totp, str):
                self._send_json({"error": "totp_code must be a string"}, 400, origin)
                return
            username = raw_username.strip()
            if not username:
                self._send_json({"error": "username and auth_proof_base64 are required"}, 400, origin)
                return
            try:
                auth_proof_bytes = _decode_b64_strict(raw_proof, "auth_proof_base64")
                if len(auth_proof_bytes) != 32:
                    raise ValueError("auth_proof_base64 must decode to 32 bytes")
            except ValueError as ve:
                self._send_json({"error": str(ve)}, 400, origin)
                return

            rl_key = f"user:{username.lower()}"
            lock_rem = check_rate_limit(rl_key)
            if lock_rem > 0:
                self._send_json({
                    "error": f"Too many failed login attempts for this account. Retry in {lock_rem}s."
                }, 429, origin)
                return

            prune_expired_sessions()
            init_db()
            with get_db() as conn:
                row = conn.execute(
                    "SELECT username, auth_verifier, totp_secret, totp_enabled, account_id FROM users WHERE LOWER(username) = LOWER(?)",
                    (username,)
                ).fetchone()

            if not row or not row[1] or not row[4] or not _verify_auth_proof(auth_proof_bytes, row[1]):
                record_failed_attempt(rl_key)
                self._send_json({"error": "Invalid username or authentication proof"}, 401, origin)
                return

            username_db, _, totp_secret, totp_enabled, account_id = row
            self._complete_2fa_and_issue_session(
                username_db=username_db,
                totp_secret=totp_secret,
                totp_enabled=totp_enabled,
                raw_totp_code=raw_totp,
                sess_template={"zk_only": True, "account_id": account_id},
                user_rl_key=rl_key,
                origin=origin,
                include_session_token_field=True,
            )

        elif url.path == "/api/auth/zk/enroll":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            sess = self._get_active_session()
            username = sess.get("username")
            if not sess.get("unlocked") or not username:
                self._send_json({"error": "Authenticated multi-user session required"}, 401, origin)
                return
            if sess.get("zk_only") is not True or not sess.get("account_id"):
                self._send_recovery_error(403, origin)
                return

            init_db()
            with get_db() as conn:
                migration_row = conn.execute(
                    "SELECT account_id, migration_verified FROM users WHERE LOWER(username) = LOWER(?)",
                    (username,),
                ).fetchone()
            if not migration_row or migration_row[0] != sess.get("account_id") or int(migration_row[1] or 0) != 1:
                self._send_recovery_error(403, origin)
                return

            try:
                auth_salt_bytes = _decode_b64_strict(body.get("auth_salt_base64"), "auth_salt_base64")
                if len(auth_salt_bytes) < 16:
                    raise ValueError("auth_salt_base64 must decode to at least 16 bytes")
                auth_proof_bytes = _decode_b64_strict(body.get("auth_proof_base64"), "auth_proof_base64")
                if len(auth_proof_bytes) != 32:
                    raise ValueError("auth_proof_base64 must decode to 32 bytes")
                kdf_iters = body.get("kdf_iterations", 600000)
                if isinstance(kdf_iters, bool) or not isinstance(kdf_iters, int) or not (100_000 <= kdf_iters <= 5_000_000):
                    raise ValueError("kdf_iterations must be an integer between 100000 and 5000000")
            except ValueError as ve:
                self._send_json({"error": str(ve)}, 400, origin)
                return

            auth_salt_b64 = base64.b64encode(auth_salt_bytes).decode("ascii")
            auth_verifier = _build_auth_verifier(auth_proof_bytes)

            init_db()
            with _db_lock:
                with get_db() as conn:
                    row = conn.execute(
                        "SELECT auth_verifier FROM users WHERE LOWER(username) = LOWER(?)",
                        (username,)
                    ).fetchone()
                    if not row:
                        self._send_json({"error": "User account not found"}, 404, origin)
                        return
                    if row[0] is not None:
                        self._send_json({"error": "Zero-Knowledge auth is already enrolled for this account"}, 409, origin)
                        return
                    conn.execute(
                        "UPDATE users SET auth_salt = ?, auth_verifier = ?, updated_at = ? WHERE LOWER(username) = LOWER(?)",
                        (auth_salt_b64, auth_verifier, time.time(), username)
                    )
                    conn.commit()

            self._send_json({"success": True, "message": "Zero-Knowledge auth enrolled"}, 200, origin)

        elif url.path == "/api/auth/zk/change-password":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            sess = self._get_active_session()
            username = sess.get("username")
            if not sess.get("unlocked") or not username:
                self._send_json({"error": "Authenticated multi-user session required"}, 401, origin)
                return

            expected_etag = body.get("expected_etag")
            if not isinstance(expected_etag, str) or not expected_etag.strip():
                self._send_json({"error": "expected_etag is required"}, 400, origin)
                return

            try:
                cur_proof_bytes = _decode_b64_strict(body.get("current_auth_proof_base64"), "current_auth_proof_base64")
                if len(cur_proof_bytes) != 32:
                    raise ValueError("current_auth_proof_base64 must decode to 32 bytes")
                new_salt_bytes = _decode_b64_strict(body.get("new_auth_salt_base64"), "new_auth_salt_base64")
                if len(new_salt_bytes) < 16:
                    raise ValueError("new_auth_salt_base64 must decode to at least 16 bytes")
                new_proof_bytes = _decode_b64_strict(body.get("new_auth_proof_base64"), "new_auth_proof_base64")
                if len(new_proof_bytes) != 32:
                    raise ValueError("new_auth_proof_base64 must decode to 32 bytes")
                new_kdf_iters = body.get("new_kdf_iterations", 600000)
                if isinstance(new_kdf_iters, bool) or not isinstance(new_kdf_iters, int) or not (100_000 <= new_kdf_iters <= 5_000_000):
                    raise ValueError("new_kdf_iterations must be an integer between 100000 and 5000000")
                raw_env = body.get("new_envelope") if "new_envelope" in body else body.get("envelope")
                new_envelope = validate_encrypted_envelope(raw_env)
                if new_kdf_iters != new_envelope["kdf"]["iterations"]:
                    raise ValueError("new_kdf_iterations must match the new envelope")
            except ValueError as ve:
                self._send_json({"error": str(ve)}, 400, origin)
                return

            new_auth_salt_b64 = base64.b64encode(new_salt_bytes).decode("ascii")
            new_auth_verifier = _build_auth_verifier(new_proof_bytes)
            rl_key = f"zk_cpw:{username.lower()}"
            lock_rem = check_rate_limit(rl_key)
            if lock_rem > 0:
                self._send_json({"error": f"Too many attempts. Retry in {lock_rem}s."}, 429, origin)
                return

            rotation_fields = {
                "account_id", "expected_version", "expected_account_etag",
                "recovery_rotation_challenge_id", "recovery_rotation_signature_base64url",
                "new_recovery_public_key_base64url", "new_recovery_wrapper",
            }
            rotation_requested = bool(rotation_fields.intersection(body))
            rotation = None
            if rotation_requested:
                try:
                    _require_protocol_fields(body, {
                        "current_auth_proof_base64", "new_auth_salt_base64", "new_auth_proof_base64",
                        "new_envelope", "expected_etag", *rotation_fields,
                    }, {"new_kdf_iterations", "envelope"})
                    rotation_account_id = validate_account_id(body.get("account_id"))
                    rotation_version, rotation_etag = _validate_expected_state({
                        "expected_version": body.get("expected_version"),
                        "expected_etag": body.get("expected_account_etag"),
                    })
                    rotation_challenge_id = validate_uuid(body.get("recovery_rotation_challenge_id"))
                    rotation_signature = body.get("recovery_rotation_signature_base64url")
                    decode_base64url(rotation_signature, "signature", expected_length=64)
                    new_recovery_public_key = validate_p256_public_key(body.get("new_recovery_public_key_base64url"))
                    rotation = {
                        "account_id": rotation_account_id,
                        "expected_version": rotation_version,
                        "expected_etag": rotation_etag,
                        "challenge_id": rotation_challenge_id,
                        "signature": rotation_signature,
                        "new_public_key": new_recovery_public_key,
                        "new_wrapper": body.get("new_recovery_wrapper"),
                    }
                except RecoveryProtocolError:
                    self._send_recovery_error(400, origin)
                    return
                if sess.get("account_id") != rotation["account_id"]:
                    self._send_recovery_error(401, origin)
                    return

            init_db()
            now = time.time()
            response_status = None
            response_payload = None
            result_state = None
            ip_hash = _recovery_ip_hash(self.client_address[0] if self.client_address else "unknown")
            with _db_lock:
                with get_db() as conn:
                    with _db_transaction(conn):
                        if rotation_requested:
                            _lock_account_row_by_id(conn, rotation["account_id"])
                        row = conn.execute(
                            "SELECT auth_verifier, envelope, account_id, account_version, recovery_generation, recovery_key_id, recovery_public_key, recovery_wrapper_json FROM users WHERE LOWER(username) = LOWER(?)",
                            (username,)
                        ).fetchone()
                        if rotation_requested and _recovery_rate_limited(conn, rotation["account_id"], ip_hash, now):
                            response_payload, response_status = _generic_recovery_failure(429)
                        elif not row:
                            response_payload, response_status = _generic_recovery_failure(401) if rotation_requested else ({"error": "User account not found"}, 404)
                        elif not row[0] or not _verify_auth_proof(cur_proof_bytes, row[0]):
                            if rotation_requested:
                                failures = _record_recovery_failure(conn, rotation["account_id"], ip_hash, now)
                                response_payload, response_status = _generic_recovery_failure(429 if failures >= RECOVERY_RATE_LIMIT else 401)
                            else:
                                response_payload, response_status = {"error": "Current authentication proof does not match"}, 401
                        else:
                            server_etag = _compute_envelope_etag(row[1]) if row[1] else ""
                            if not secrets.compare_digest(expected_etag.strip(), server_etag):
                                response_payload, response_status = _generic_recovery_failure(409) if row[6] else ({"error": "Conflict: vault modified on server", "server_etag": server_etag}, 409)
                            elif row[6] and not rotation_requested:
                                response_payload, response_status = _generic_recovery_failure(409)
                            elif rotation_requested and (
                                row[2] != rotation["account_id"]
                                or not row[6]
                                or not row[7]
                                or int(row[3] or 1) != rotation["expected_version"]
                                or not secrets.compare_digest(_compute_account_etag(row[2], int(row[3] or 1), row[1]), rotation["expected_etag"])
                            ):
                                response_payload, response_status = _generic_recovery_failure(409)
                            elif rotation_requested:
                                try:
                                    next_generation = int(row[4] or 0) + 1
                                    new_wrapper = validate_recovery_wrapper(rotation["new_wrapper"], next_generation)
                                except RecoveryProtocolError:
                                    response_payload, response_status = _generic_recovery_failure(400)
                                if response_status is None:
                                    challenge = conn.execute(
                                        "SELECT purpose, generation, account_version, account_etag, nonce_base64url, expires_at, consumed_at FROM recovery_challenges WHERE challenge_id = ? AND account_id = ?",
                                        (rotation["challenge_id"], rotation["account_id"]),
                                    ).fetchone()
                                    challenge_valid = bool(
                                        challenge
                                        and challenge[0] == "recovery-rotation"
                                        and challenge[6] is None
                                        and float(challenge[5]) > now
                                        and int(challenge[1]) == int(row[4] or 0)
                                        and int(challenge[2]) == rotation["expected_version"]
                                        and secrets.compare_digest(challenge[3] or "", rotation["expected_etag"])
                                    )
                                    signature_valid = False
                                    if challenge_valid:
                                        message = challenge_message(
                                            "recovery-rotation", rotation["account_id"], int(challenge[1]),
                                            rotation["challenge_id"], challenge[4],
                                        )
                                        signature_valid = (
                                            verify_p256_signature(row[6], rotation["signature"], message)
                                            or verify_p256_signature(rotation["new_public_key"], rotation["signature"], message)
                                        )
                                    challenge_consumed = False
                                    if challenge:
                                        consume_cursor = conn.execute(
                                            "UPDATE recovery_challenges SET consumed_at = ? WHERE challenge_id = ? AND account_id = ? AND consumed_at IS NULL",
                                            (now, rotation["challenge_id"], rotation["account_id"]),
                                        )
                                        challenge_consumed = consume_cursor.rowcount == 1
                                    if not challenge_valid or not signature_valid or not challenge_consumed:
                                        failures = _record_recovery_failure(conn, rotation["account_id"], ip_hash, now)
                                        response_payload, response_status = _generic_recovery_failure(429 if failures >= RECOVERY_RATE_LIMIT else 401)
                                    else:
                                        cursor = conn.execute(
                                            "UPDATE users SET salt = ?, auth_salt = ?, auth_verifier = ?, envelope = ?, recovery_generation = ?, recovery_key_id = ?, recovery_public_key = ?, recovery_wrapper_json = ?, account_version = account_version + 1, updated_at = ? WHERE account_id = ? AND account_version = ? AND recovery_generation = ?",
                                            (
                                                new_envelope["kdf"]["salt_base64"],
                                                new_auth_salt_b64,
                                                new_auth_verifier,
                                                json.dumps(new_envelope),
                                                next_generation,
                                                new_wrapper["key_id"],
                                                rotation["new_public_key"],
                                                json.dumps(new_wrapper, sort_keys=True),
                                                now,
                                                rotation["account_id"],
                                                rotation["expected_version"],
                                                int(row[4] or 0),
                                            ),
                                        )
                                        if cursor.rowcount != 1:
                                            response_payload, response_status = _generic_recovery_failure(409)
                                        else:
                                            conn.execute("DELETE FROM recovery_challenges WHERE account_id = ?", (rotation["account_id"],))
                                            _clear_recovery_failures(conn, rotation["account_id"], ip_hash)
                                            _forget_old_vault_key(conn, username)
                                            updated = _account_row_by_id(conn, rotation["account_id"])
                                            result_state = _account_state_payload(updated)
                            else:
                                conn.execute(
                                    "UPDATE users SET salt = ?, auth_salt = ?, auth_verifier = ?, envelope = ?, updated_at = ? WHERE LOWER(username) = LOWER(?)",
                                    (
                                        new_envelope["kdf"]["salt_base64"],
                                        new_auth_salt_b64,
                                        new_auth_verifier,
                                        json.dumps(new_envelope),
                                        now,
                                        username,
                                    )
                                )
                                _forget_old_vault_key(conn, username)
                                response_payload, response_status = {"success": True}, 200

            if response_status is not None and response_status != 200:
                if response_status == 401 and not rotation_requested:
                    record_failed_attempt(rl_key)
                self._send_json(response_payload, response_status, origin)
                return

            reset_rate_limit(rl_key)
            sync_engine.vault_changed(account_key(username))
            new_etag = _compute_envelope_etag(new_envelope)
            success_response = {
                "success": True,
                "etag": new_etag,
                "updated_at": int(now),
                "message": "Master password rotated cleanly",
            }
            if result_state:
                success_response.update({
                    "account_id": result_state["account_id"],
                    "account_version": result_state["account_version"],
                    "account_etag": result_state["account_etag"],
                    "recovery_generation": result_state["recovery_generation"],
                })
                with state_lock:
                    for digest, recovery_session in list(recovery_sessions.items()):
                        if recovery_session.get("account_id") == result_state["account_id"]:
                            recovery_sessions.pop(digest, None)
            self._send_json(success_response, 200, origin)

        elif url.path in ("/api/auth/login", "/api/auth/signin"):
            raw_username = body.get("username", "")
            raw_password = body.get("password", "")
            if not isinstance(raw_username, str) or not isinstance(raw_password, str):
                self._send_json({"error": "Username and password must be strings"}, 400, origin)
                return
            username = raw_username.strip()
            password = raw_password
            if not username or not password:
                self._send_json({"error": "Username and password are required"}, 400, origin)
                return
            self._authenticate_user_login(username, password, body.get("totp_code"), origin, include_session_token_field=True)

        elif url.path == "/api/auth/2fa/verify":
            raw_temp_token = body.get("temp_token")
            raw_totp_code = body.get("totp_code")
            if not isinstance(raw_temp_token, str) or not isinstance(raw_totp_code, str):
                self._send_json({"error": "temp_token and totp_code must be strings"}, 400, origin)
                return
            temp_token = raw_temp_token.strip()
            totp_code = raw_totp_code.strip()
            if not temp_token or not totp_code:
                self._send_json({"error": "temp_token and totp_code are required"}, 400, origin)
                return

            now = time.time()
            response_payload = None
            response_status = 200
            with state_lock:
                sess_2fa = temp_2fa_sessions.get(temp_token)
                if not sess_2fa or sess_2fa.get("expires_at", 0) < now or sess_2fa.get("failed_attempts", 0) >= 5:
                    temp_2fa_sessions.pop(temp_token, None)
                    response_payload = {"error": "2FA session expired. Please sign in again."}
                    response_status = 401
                else:
                    username_2fa = sess_2fa["username"]
                    totp_secret_2fa = sess_2fa["totp_secret"]
                    rl_key = f"2fa:{username_2fa.lower()}"
                    lock_rem = check_rate_limit(rl_key)
                    if lock_rem > 0:
                        response_payload = {
                            "error": f"Too many failed 2FA attempts. Rate limited for security. Retry in {lock_rem}s."
                        }
                        response_status = 429
                    elif not verify_totp(totp_secret_2fa, totp_code):
                        sess_2fa["failed_attempts"] = sess_2fa.get("failed_attempts", 0) + 1
                        invalidated = False
                        if sess_2fa["failed_attempts"] >= 5:
                            temp_2fa_sessions.pop(temp_token, None)
                            invalidated = True
                        record_failed_attempt(rl_key)
                        lock_rem = check_rate_limit(rl_key)
                        if invalidated or lock_rem > 0:
                            response_payload = {
                                "error": "Too many failed 2FA attempts. Please sign in again."
                            }
                            response_status = 429
                        else:
                            response_payload = {"error": "Invalid 2FA Authenticator code"}
                            response_status = 401
                    else:
                        promoted = temp_2fa_sessions.pop(temp_token, None)
                        session_token = secrets.token_hex(32)
                        is_zk_only = bool(promoted.get("zk_only"))
                        sess = {
                            "username": promoted["username"],
                            "account_id": promoted.get("account_id"),
                            "unlocked": True,
                            "zk_only": is_zk_only,
                            "derived_key": None if is_zk_only else promoted.get("derived_key"),
                            "salt": None if is_zk_only else promoted.get("salt"),
                            "vault": None if is_zk_only else promoted.get("vault"),
                            "session_token": session_token,
                            "token_created_at": time.time(),
                            "master_password": None
                        }
                        active_sessions[session_token] = sess
                        reset_rate_limit(rl_key)
                        if is_zk_only:
                            response_payload = {
                                "success": True,
                                "token": session_token,
                                "session_token": session_token,
                                "username": promoted["username"],
                                "zk_only": True,
                                "account_id": promoted.get("account_id"),
                            }
                        else:
                            response_payload = {
                                "success": True,
                                "token": session_token,
                                "session_token": session_token,
                                "username": promoted["username"],
                                "items": promoted["vault"].get("items", []),
                                "folders": promoted["vault"].get("folders", [])
                            }
                        response_status = 200

            self._send_json(response_payload, response_status, origin)

        elif url.path == "/api/auth/2fa/setup":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized"}, 401, origin)
                return
            sess = self._get_active_session()
            username = sess.get("username")
            if not username:
                self._send_json({"error": "No user session"}, 401, origin)
                return

            # Generate standard Base32 secret (20 bytes = 32 base32 characters)
            secret = base64.b32encode(secrets.token_bytes(20)).decode("utf-8").replace("=", "")
            with state_lock:
                temp_2fa_setups[username] = {
                    "secret": secret,
                    "expires_at": time.time() + 600
                }
            otpauth_url = f"otpauth://totp/Au1Password:{urllib.parse.quote(username)}?secret={secret}&issuer=Au1Password&algorithm=SHA1&digits=6&period=30"
            self._send_json({
                "success": True,
                "secret": secret,
                "otpauth_url": otpauth_url,
                "username": username
            }, 200, origin)

        elif url.path == "/api/auth/2fa/enable":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized"}, 401, origin)
                return
            sess = self._get_active_session()
            username = sess.get("username")
            if not sess.get("unlocked") or not username:
                self._send_json({"error": "No user session"}, 401, origin)
                return
            raw_code = body.get("code")
            if not isinstance(raw_code, str):
                self._send_json({"error": "2FA code must be a string"}, 400, origin)
                return
            code = raw_code.strip()

            with state_lock:
                setup = temp_2fa_setups.get(username)
            if not setup or setup.get("expires_at", 0) < time.time():
                self._send_json({"error": "2FA setup session expired. Please start setup again."}, 400, origin)
                return

            secret = setup["secret"]
            if not verify_totp(secret, code):
                self._send_json({"error": "Invalid verification code. Check your authenticator app."}, 400, origin)
                return

            init_db()
            now = time.time()
            with _db_lock:
                with get_db() as conn:
                    conn.execute(
                        "UPDATE users SET totp_secret = ?, totp_enabled = 1, updated_at = ? WHERE LOWER(username) = LOWER(?)",
                        (secret, now, username)
                    )
                    if sess.get("account_id"):
                        quick_unlock.remove_all(conn, sess["account_id"])

            self._purge_account_sessions(sess.get("account_id"), username, keep=self._extract_token())

            self._send_json({
                "success": True,
                "message": "Two-factor authentication enabled successfully"
            }, 200, origin)

        elif url.path == "/api/auth/2fa/disable":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized"}, 401, origin)
                return
            sess = self._get_active_session()
            username = sess.get("username")
            if not sess.get("unlocked") or not username:
                self._send_json({"error": "No user session"}, 401, origin)
                return
            raw_code = body.get("code")
            if raw_code is None:
                self._send_json({"error": "Current 2FA code is required"}, 400, origin)
                return
            if not isinstance(raw_code, str):
                self._send_json({"error": "Current 2FA code must be a string"}, 400, origin)
                return
            code = raw_code.strip()
            if not code:
                self._send_json({"error": "Current 2FA code is required"}, 400, origin)
                return

            init_db()
            with get_db() as conn:
                cursor = conn.execute("SELECT totp_secret, totp_enabled FROM users WHERE LOWER(username) = LOWER(?)", (username,))
                row = cursor.fetchone()

            if not row or not row[0] or not row[1]:
                self._send_json({"error": "2FA is not enabled"}, 400, origin)
                return

            secret = row[0]
            tfa_rl_key = f"2fa:{username.lower()}"
            verify_err_payload = None
            verify_err_status = 401
            with state_lock:
                lock_rem = check_rate_limit(tfa_rl_key)
                if lock_rem > 0:
                    verify_err_payload = {
                        "error": f"Too many failed 2FA attempts. Rate limited for security. Retry in {lock_rem}s."
                    }
                    verify_err_status = 429
                elif not verify_totp(secret, code):
                    record_failed_attempt(tfa_rl_key)
                    lock_rem = check_rate_limit(tfa_rl_key)
                    if lock_rem > 0:
                        verify_err_payload = {
                            "error": f"Too many failed 2FA attempts. Rate limited for security. Retry in {lock_rem}s."
                        }
                        verify_err_status = 429
                    else:
                        verify_err_payload = {"error": "Invalid 2FA code"}
                        verify_err_status = 401
                else:
                    reset_rate_limit(tfa_rl_key)

            if verify_err_payload is not None:
                self._send_json(verify_err_payload, verify_err_status, origin)
                return

            now = time.time()
            with _db_lock:
                with get_db() as conn:
                    conn.execute(
                        "UPDATE users SET totp_secret = NULL, totp_enabled = 0, updated_at = ? WHERE LOWER(username) = LOWER(?)",
                        (now, username)
                    )

            self._send_json({
                "success": True,
                "message": "Two-factor authentication disabled successfully"
            }, 200, origin)

        elif url.path in ("/api/auth/logout", "/api/auth/signout"):
            token = self._extract_token()
            with state_lock:
                if token and token in active_sessions:
                    del active_sessions[token]
                cur_tok = current_session.get("session_token")
                if token and cur_tok and secrets.compare_digest(cur_tok, token):
                    current_session["unlocked"] = False
                    current_session["derived_key"] = None
                    current_session["vault"] = None
                    current_session["session_token"] = None
                    current_session["username"] = None
            self._send_json({"success": True, "message": "Signed out successfully"}, 200, origin)

        elif url.path == "/api/vault/init":
            raw_username = body.get("username")
            if raw_username is not None and not isinstance(raw_username, str):
                self._send_json({"error": "Username must be a string"}, 400, origin)
                return
            username = (raw_username or "").strip()
            master_pass = body.get("password")
            if master_pass is not None and not isinstance(master_pass, str):
                self._send_json({"error": "Master password must be a string"}, 400, origin)
                return
            if username:
                if not USERNAME_RE.match(username):
                    self._send_json({"error": "Username must be 3-32 characters (letters, numbers, _, -, .)"}, 400, origin)
                    return
                if not master_pass or len(master_pass) < 4:
                    self._send_json({"error": "Master password must be at least 4 characters"}, 400, origin)
                    return
                init_db()
                with _db_lock:
                    with get_db() as conn:
                        c = conn.execute("SELECT username FROM users WHERE LOWER(username) = LOWER(?)", (username,))
                        if c.fetchone():
                            self._send_json({"error": f"Username '{username}' already exists"}, 409, origin)
                            return
                        empty_vault = {
                            "version": 1,
                            "items": [],
                            "folders": ["Personal", "Work", "Finance", "Social"],
                            "created_at": int(time.time()),
                            "updated_at": int(time.time())
                        }
                        cfg = load_config()
                        kdf_iters = cfg["security"]["kdf_iterations"]
                        envelope, key, salt = encrypt_vault(empty_vault, password=master_pass, iterations=kdf_iters)
                        auth_salt_b64, auth_verifier = _derive_legacy_auth_material(master_pass, kdf_iters)
                        now = time.time()
                        conn.execute(
                            "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (username, salt, json.dumps(envelope), now, now, auth_salt_b64, auth_verifier)
                        )
                        conn.commit()
                accounts_changed()

                session_token = secrets.token_hex(32)
                sess = {
                    "username": username,
                    "unlocked": True,
                    "derived_key": key,
                    "salt": salt,
                    "vault": empty_vault,
                    "session_token": session_token,
                    "token_created_at": time.time(),
                    "master_password": None
                }
                with state_lock:
                    active_sessions[session_token] = sess
                self._send_json({"success": True, "token": session_token, "username": username, "message": "Vault initialized successfully"}, 200, origin)
                return

            if not master_pass:
                self._send_json({"error": "Master password is required"}, 400, origin)
                return
            init_db()
            with get_db() as conn:
                has_accounts = conn.execute("SELECT 1 FROM users LIMIT 1").fetchone()
            if has_accounts:
                self._send_json({"error": "This server has user accounts. Register an account instead."}, 403, origin)
                return
            cfg = load_config()
            vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
            empty_vault = {
                "version": 1,
                "items": [],
                "folders": ["Personal", "Work", "Finance", "Social"],
                "created_at": int(time.time()),
                "updated_at": int(time.time())
            }
            envelope, key, salt = encrypt_vault(empty_vault, password=master_pass, iterations=cfg["security"]["kdf_iterations"])
            with state_lock:
                taken = vault_path.exists()
                if not taken:
                    write_envelope_atomically(vault_path, envelope)
            if taken:
                self._send_json({"error": "This machine already has a vault. Unlock it with its master password."}, 409, origin)
                return
            sync_engine.vault_changed(LOCAL)

            session_token = secrets.token_hex(32)
            sess = {
                "username": None,
                "unlocked": True,
                "derived_key": key,
                "salt": salt,
                "vault": empty_vault,
                "session_token": session_token,
                "token_created_at": time.time(),
                "master_password": None
            }
            with state_lock:
                active_sessions[session_token] = sess
                current_session.update(sess)

            self._send_json({"success": True, "token": session_token, "message": "Vault initialized successfully"}, 200, origin)

        elif url.path == "/api/vault/unlock":
            now = time.time()
            raw_username = body.get("username")
            if raw_username is not None and not isinstance(raw_username, str):
                self._send_json({"error": "Username must be a string"}, 400, origin)
                return
            username = (raw_username or "").strip()
            master_pass = body.get("password")
            if master_pass is not None and not isinstance(master_pass, str):
                self._send_json({"error": "Password must be a string"}, 400, origin)
                return

            if username:
                if not master_pass:
                    self._send_json({"error": "Username and password are required"}, 400, origin)
                    return
                self._authenticate_user_login(username, master_pass, body.get("totp_code"), origin, include_session_token_field=False)
                return

            remaining = check_single_user_rate_limit()
            if remaining > 0:
                self._send_json({
                    "error": f"Too many failed unlock attempts. Rate limited for security. Retry in {remaining}s."
                }, 429, origin)
                return

            cfg = load_config()
            vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
            if not vault_path.exists():
                self._send_json({"error": "Vault file does not exist, run init first"}, 404, origin)
                return
            try:
                with open(vault_path, "r", encoding="utf-8") as f:
                    envelope = json.load(f)
                decrypted, key, salt = decrypt_vault(envelope, master_pass)

                # Reset rate limiter on success
                reset_single_user_rate_limit()

                session_token = secrets.token_hex(32)
                sess = {
                    "username": None,
                    "unlocked": True,
                    "derived_key": key,
                    "salt": salt,
                    "vault": decrypted,
                    "session_token": session_token,
                    "token_created_at": time.time(),
                    "master_password": None
                }
                with state_lock:
                    active_sessions[session_token] = sess
                    current_session.update(sess)

                self._send_json({
                    "success": True,
                    "token": session_token,
                    "items": decrypted.get("items", []),
                    "folders": decrypted.get("folders", [])
                }, 200, origin)
            except Exception:
                penalty = record_single_user_failed_attempt()
                if penalty > 0:
                    self._send_json({
                        "error": f"Too many failed unlock attempts. Rate limited for security. Retry in {penalty}s."
                    }, 429, origin)
                    return
                self._send_json({"error": "Invalid master password or corrupted envelope"}, 401, origin)

        elif url.path == "/api/vault/lock":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            token = self._extract_token()
            with state_lock:
                if token in active_sessions:
                    del active_sessions[token]
                cur_tok = current_session.get("session_token")
                if cur_tok and secrets.compare_digest(cur_tok, token):
                    current_session["unlocked"] = False
                    current_session["derived_key"] = None
                    current_session["salt"] = None
                    current_session["vault"] = None
                    current_session["session_token"] = None
                    current_session["master_password"] = None
                    current_session["username"] = None
            self._send_json({"success": True, "message": "Vault locked"}, 200, origin)

        elif url.path in ("/api/vault/save", "/api/vault/items"):
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            sess = self._get_active_session()
            if not sess.get("unlocked"):
                self._send_json({"error": "Vault is locked"}, 401, origin)
                return
            if sess.get("zk_only") or sess.get("vault") is None:
                self._send_json({"error": "Zero-knowledge session must use /api/vault/blob"}, 403, origin)
                return
            items = body.get("items", [])
            sess["vault"]["items"] = items
            if "folders" in body:
                sess["vault"]["folders"] = body["folders"]
            sess["vault"]["updated_at"] = int(time.time())

            try:
                self._save_session_vault(sess)
            except Exception as e:
                self._send_json({"error": f"Failed to save vault: {str(e)}"}, 500, origin)
                return

            cfg = load_config()
            sync_result = None
            if not sess.get("username") and cfg["gdrive"]["enabled"] and load_tokens():
                try:
                    vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
                    token = gdrive_get_valid_token(cfg)
                    res_meta, action = gdrive_upload_vault(token, vault_path, cfg["gdrive"]["target_folder"])
                    cfg["gdrive"]["last_sync"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    save_config(cfg)
                    sync_result = "synced_to_drive"
                except Exception as ex:
                    sync_result = f"drive_error: {str(ex)}"

            self._send_json({
                "success": True,
                "message": "Vault saved successfully",
                "auto_sync": sync_result
            })

        elif url.path == "/api/vault/items/bulk-delete":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            sess = self._get_active_session()
            if not sess.get("unlocked"):
                self._send_json({"error": "Vault is locked"}, 401, origin)
                return
            if sess.get("zk_only") or sess.get("vault") is None:
                self._send_json({"error": "Zero-knowledge session must use /api/vault/blob"}, 403, origin)
                return
            item_ids = set(body.get("item_ids", []))
            permanent = bool(body.get("permanent", False))
            if not item_ids:
                self._send_json({"error": "item_ids array is required"}, 400, origin)
                return

            vault_items = sess["vault"].get("items", [])
            affected_count = 0
            if permanent:
                before_len = len(vault_items)
                vault_items = [it for it in vault_items if it.get("id") not in item_ids]
                affected_count = before_len - len(vault_items)
            else:
                now_ts = int(time.time())
                for it in vault_items:
                    if it.get("id") in item_ids:
                        it["trashed"] = True
                        it["trashed_at"] = now_ts
                        affected_count += 1

            sess["vault"]["items"] = vault_items
            sess["vault"]["updated_at"] = int(time.time())

            try:
                self._save_session_vault(sess)
            except Exception as e:
                self._send_json({"error": f"Failed to save vault: {str(e)}"}, 500, origin)
                return

            cfg = load_config()
            sync_result = None
            if not sess.get("username") and cfg["gdrive"]["enabled"] and load_tokens():
                try:
                    vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
                    token = gdrive_get_valid_token(cfg)
                    res_meta, action = gdrive_upload_vault(token, vault_path, cfg["gdrive"]["target_folder"])
                    cfg["gdrive"]["last_sync"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    save_config(cfg)
                    sync_result = "synced_to_drive"
                except Exception as ex:
                    sync_result = f"drive_error: {str(ex)}"

            self._send_json({
                "success": True,
                "deleted_count": affected_count,
                "permanent": permanent,
                "remaining_count": len(vault_items),
                "auto_sync": sync_result
            }, 200, origin)

        elif url.path == "/api/vault/items/bulk-restore":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            sess = self._get_active_session()
            if not sess.get("unlocked"):
                self._send_json({"error": "Vault is locked"}, 401, origin)
                return
            if sess.get("zk_only") or sess.get("vault") is None:
                self._send_json({"error": "Zero-knowledge session must use /api/vault/blob"}, 403, origin)
                return
            item_ids = set(body.get("item_ids", []))
            if not item_ids:
                self._send_json({"error": "item_ids array is required"}, 400, origin)
                return

            vault_items = sess["vault"].get("items", [])
            restored_count = 0
            for it in vault_items:
                if it.get("id") in item_ids:
                    it["trashed"] = False
                    it.pop("trashed_at", None)
                    restored_count += 1

            sess["vault"]["items"] = vault_items
            sess["vault"]["updated_at"] = int(time.time())

            try:
                self._save_session_vault(sess)
            except Exception as e:
                self._send_json({"error": f"Failed to save vault: {str(e)}"}, 500, origin)
                return

            self._send_json({
                "success": True,
                "restored_count": restored_count,
                "total_items": len(vault_items)
            }, 200, origin)

        elif url.path == "/api/vault/change-password":
            if not self._validate_session_token():
                self._send_json({"error": "Unauthorized: valid session token required"}, 401, origin)
                return
            sess = self._get_active_session()
            if not sess.get("unlocked"):
                self._send_json({"error": "Vault is locked"}, 401, origin)
                return
            if sess.get("zk_only") or sess.get("vault") is None:
                self._send_json({"error": "Zero-knowledge session must use /api/auth/zk/change-password"}, 403, origin)
                return
            current_pass = body.get("current_password")
            new_pass = body.get("new_password")
            if not new_pass or len(new_pass) < 4:
                self._send_json({"error": "New password must be at least 4 characters"}, 400, origin)
                return

            cfg = load_config()
            username = sess.get("username")
            if username:
                init_db()
                with get_db() as conn:
                    c = conn.execute("SELECT envelope FROM users WHERE LOWER(username) = LOWER(?)", (username,))
                    row = c.fetchone()
                if not row:
                    self._send_json({"error": "User account not found"}, 404, origin)
                    return
                try:
                    disk_env = json.loads(row[0])
                    decrypt_vault(disk_env, current_pass)
                except Exception:
                    self._send_json({"error": "Current password does not match"}, 400, origin)
                    return

                kdf_iters = cfg["security"]["kdf_iterations"]
                envelope, new_key, new_salt = encrypt_vault(
                    sess["vault"],
                    password=new_pass,
                    iterations=kdf_iters
                )
                with _db_lock:
                    with get_db() as conn:
                        conn.execute(
                            "UPDATE users SET salt = ?, envelope = ?, updated_at = ? WHERE LOWER(username) = LOWER(?)",
                            (new_salt, json.dumps(envelope), time.time(), username)
                        )
                        _forget_old_vault_key(conn, username)
                        conn.commit()
            else:
                vault_path = Path(os.path.expanduser(cfg["vault"]["file_path"]))
                try:
                    with open(vault_path, "r", encoding="utf-8") as f:
                        disk_env = json.load(f)
                    decrypt_vault(disk_env, current_pass)
                except Exception:
                    self._send_json({"error": "Current password does not match"}, 400, origin)
                    return

                envelope, new_key, new_salt = encrypt_vault(
                    sess["vault"],
                    password=new_pass,
                    iterations=cfg["security"]["kdf_iterations"]
                )
                write_envelope_atomically(vault_path, envelope, True)

            with state_lock:
                sess["derived_key"] = new_key
                sess["salt"] = new_salt
                sess["master_password"] = None
                current_session["master_password"] = None
            sync_engine.vault_changed(account_key(username))
            self._send_json({"success": True, "message": "Master password changed and vault re-encrypted"}, 200, origin)

        else:
            self.send_response(404)
            self.end_headers()

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765

class ConcurrentHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

def run_server(port=DEFAULT_PORT, host=DEFAULT_HOST):
    sync_engine.start()
    server = ConcurrentHTTPServer((host, port), Au1RequestHandler)
    print(f"[Au1Password] Live multi-threaded server running on http://{host}:{port}")
    server.serve_forever()

def launch_gtk_window(port=8765):
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    from gi.repository import Gtk, WebKit2

    win = Gtk.Window(title="Au1Password - Linux Personal Vault")
    win.set_default_size(1240, 800)
    win.set_position(Gtk.WindowPosition.CENTER)
    win.connect("destroy", Gtk.main_quit)

    webview = WebKit2.WebView()
    settings = webview.get_settings()
    settings.set_enable_developer_extras(True)
    settings.set_javascript_can_open_windows_automatically(True)

    # Intercept any external links or popups and open in the system browser
    def on_decide_policy(view, decision, decision_type):
        if decision_type in (WebKit2.PolicyDecisionType.NAVIGATION_ACTION, WebKit2.PolicyDecisionType.NEW_WINDOW_ACTION):
            req = decision.get_request()
            uri = req.get_uri()
            if uri and not uri.startswith("http://127.0.0.1") and not uri.startswith("http://localhost"):
                open_system_browser(uri)
                decision.ignore()
                return True
        return False

    webview.connect("decide-policy", on_decide_policy)

    webview.load_uri(f"http://127.0.0.1:{port}")
    win.add(webview)
    win.show_all()
    Gtk.main()

if __name__ == "__main__":
    import threading
    port = int(os.environ.get("PORT", "8765"))
    host = os.environ.get("HOST", DEFAULT_HOST)
    server_thread = threading.Thread(target=run_server, args=(port, host), daemon=True)
    server_thread.start()
    time.sleep(0.5)

    if "--headless" in sys.argv or "--server" in sys.argv or os.environ.get("HEADLESS") == "1":
        print(f"Server running at http://{host}:{port}. Press Ctrl+C to stop.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    elif "--browser" in sys.argv:
        import webbrowser
        webbrowser.open(f"http://127.0.0.1:{port}")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
    else:
        try:
            launch_gtk_window(port)
        except Exception as e:
            print(f"[Au1Password] GTK window error: {e}")
            import webbrowser
            webbrowser.open(f"http://127.0.0.1:{port}")
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                pass
