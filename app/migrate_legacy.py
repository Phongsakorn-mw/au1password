#!/usr/bin/env python3
"""
Au1Password Item #32 Path A: Zero-Knowledge Offline / Local Legacy Migration CLI.

Strictly local/offline database & single-user vault.enc migration engine with
zero HTTP endpoints and zero import-time side effects (never imports app.server
or calls init_db()).
"""
from __future__ import annotations

import argparse
import base64
from enum import Enum
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import tempfile
import time
import urllib.parse
import uuid

try:
    from .legacy_crypto import (
        CURRENT_VAULT_FORMAT,
        DEFAULT_KDF_ITERATIONS,
        MAX_KDF_ITERATIONS,
        MIN_KDF_ITERATIONS,
        build_auth_verifier,
        canonical_envelope_sha256,
        decrypt_vault,
        derive_key,
        encrypt_vault,
        generate_recovery_keypair_and_wrapper,
        normalize_legacy_vault_payload,
        validate_encrypted_envelope,
        verify_auth_proof,
    )
except ImportError:
    _APP_DIR = Path(__file__).resolve().parent
    _ROOT_DIR = _APP_DIR.parent
    for _p in (str(_ROOT_DIR), str(_APP_DIR)):
        if _p not in sys.path:
            sys.path.insert(0, _p)
    from legacy_crypto import (  # type: ignore[no-redef]
        CURRENT_VAULT_FORMAT,
        DEFAULT_KDF_ITERATIONS,
        MAX_KDF_ITERATIONS,
        MIN_KDF_ITERATIONS,
        build_auth_verifier,
        canonical_envelope_sha256,
        decrypt_vault,
        derive_key,
        encrypt_vault,
        generate_recovery_keypair_and_wrapper,
        normalize_legacy_vault_payload,
        validate_encrypted_envelope,
        verify_auth_proof,
    )


EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_CONFLICT = 3
EXIT_AUTH = 4
EXIT_ABORT = 5

EXPORT_BUNDLE_FORMAT = "au1password-legacy-export-v1"
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-\.]{3,32}$")
ARCHIVE_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-\.]{3,128}$")

USER_COLUMNS_ORDERED = (
    "username",
    "salt",
    "envelope",
    "created_at",
    "updated_at",
    "totp_secret",
    "totp_enabled",
    "auth_salt",
    "auth_verifier",
    "account_id",
    "account_version",
    "migration_verified",
    "recovery_generation",
    "recovery_key_id",
    "recovery_public_key",
    "recovery_wrapper_json",
    "backup_generation",
    "backup_active_set_id",
)

SQLITE_ITEM29_COLUMNS = (
    ("totp_secret", "TEXT"),
    ("totp_enabled", "INTEGER DEFAULT 0"),
    ("auth_salt", "TEXT"),
    ("auth_verifier", "TEXT"),
    ("account_id", "TEXT"),
    ("account_version", "INTEGER NOT NULL DEFAULT 1"),
    ("migration_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("recovery_generation", "INTEGER NOT NULL DEFAULT 0"),
    ("recovery_key_id", "TEXT"),
    ("recovery_public_key", "TEXT"),
    ("recovery_wrapper_json", "TEXT"),
    ("backup_generation", "INTEGER NOT NULL DEFAULT 0"),
    ("backup_active_set_id", "TEXT"),
)


class RowState(str, Enum):
    """Explicit domain classification for `users` table rows (§2.1)."""

    LEGACY_PRE_ZK = "legacy_pre_zk"
    LEGACY_PASSWORDFUL = "legacy_passwordful"
    LEGACY_PARTIAL = "legacy_partial"
    ZK_MIGRATED = "zk_migrated"
    ZK_NATIVE = "zk_native"

    @property
    def is_legacy(self) -> bool:
        return self in (
            RowState.LEGACY_PRE_ZK,
            RowState.LEGACY_PASSWORDFUL,
            RowState.LEGACY_PARTIAL,
        )

    @property
    def is_zk(self) -> bool:
        return self in (RowState.ZK_MIGRATED, RowState.ZK_NATIVE)


class CliError(Exception):
    """Structured boundary error mapping deterministically to CLI exit codes."""

    def __init__(self, exit_code: int, message: str):
        super().__init__(message)
        self.exit_code = exit_code
        self.message = message


def classify_user_row(row: dict) -> RowState:
    """Classify a `users` row into its discriminated migration state (§2.1)."""
    has_account_id = bool(row.get("account_id"))
    has_auth_verifier = bool(row.get("auth_verifier"))
    has_auth_salt = bool(row.get("auth_salt"))
    mig_verified = int(row.get("migration_verified") or 0) == 1

    if not has_account_id:
        if has_auth_verifier and has_auth_salt:
            return RowState.LEGACY_PASSWORDFUL
        return RowState.LEGACY_PRE_ZK
    if not has_auth_verifier or not has_auth_salt:
        return RowState.LEGACY_PARTIAL
    return RowState.ZK_MIGRATED if mig_verified else RowState.ZK_NATIVE


def classify_salt_storage(raw_salt) -> str:
    """Identify how a legacy or ZK `users.salt` value is encoded in storage."""
    if raw_salt is None:
        return "missing"
    if isinstance(raw_salt, (bytes, bytearray, memoryview)):
        return "blob_bytes"
    if isinstance(raw_salt, str):
        if raw_salt.startswith("\\x"):
            return "pg_hex_str"
        try:
            decoded = base64.b64decode(raw_salt.strip(), validate=True)
            if len(decoded) >= 16:
                return "base64_str"
        except Exception:
            pass
        return "other_str"
    return "other"


_LIBPQ_PW_RE = re.compile(
    r"(?i)(^|\s)(password\s*=\s*)(?:'(?:\\.|[^'])*'|\"(?:\\.|[^\"])*\"|\S+)"
)
_URI_QUERY_PW_RE = re.compile(r"(?i)(^|&)password=[^&]*")


def redact_dsn(dsn: str) -> str:
    """Mask password credentials in PostgreSQL URIs (userinfo & query) and libpq DSNs."""
    if not dsn:
        return ""
    try:
        parts = urllib.parse.urlsplit(dsn)
        if parts.scheme or parts.netloc:
            netloc = parts.netloc
            if parts.password is not None:
                user = parts.username or ""
                host = parts.hostname or ""
                if ":" in host and not host.startswith("["):
                    host = f"[{host}]"
                port = f":{parts.port}" if parts.port is not None else ""
                auth = f"{urllib.parse.quote(user, safe='')}:%2A%2A%2A@" if user else "***@"
                netloc = f"{auth}{host}{port}"
            redacted_query = _URI_QUERY_PW_RE.sub(r"\1password=***", parts.query) if parts.query else parts.query
            return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, redacted_query, parts.fragment))
        return _LIBPQ_PW_RE.sub(r"\1\2***", dsn)
    except Exception:
        return "postgresql://***"


def _reject_symlink(path: Path, label: str) -> None:
    if os.path.islink(str(path)):
        raise CliError(EXIT_USAGE, f"Refusing symlink target for {label}: {path}")


def _fsync_parent_dir(path: Path) -> None:
    try:
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def _write_bytes_atomically(dest: Path, data: bytes, label: str = "output file") -> None:
    _reject_symlink(dest, label)
    if dest.exists() and dest.is_dir():
        raise CliError(EXIT_USAGE, f"Expected file path for {label}, got directory: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlink(dest.parent, f"{label} directory")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, dest)
        _fsync_parent_dir(dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_json_atomically(dest: Path, payload: dict, label: str = "JSON file") -> None:
    raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    _write_bytes_atomically(dest, raw, label=label)


def _write_exclusive_secret_file(dest: Path, content: str, label: str) -> None:
    """Write a secret file using O_CREAT|O_EXCL with 0o600 permissions; refuse symlinks."""
    _reject_symlink(dest, label)
    if dest.exists():
        raise CliError(EXIT_CONFLICT, f"{label} already exists: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlink(dest.parent, f"{label} directory")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(dest), flags, 0o600)
    except FileExistsError:
        raise CliError(EXIT_CONFLICT, f"{label} already exists: {dest}") from None
    except OSError as exc:
        raise CliError(EXIT_USAGE, f"Cannot create {label} at {dest}: {exc}") from None

    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        _fsync_parent_dir(dest)
    except Exception:
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise


def _safe_filename_component(name: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_.\-]", "_", name.strip())
    return cleaned or "user"


def _unique_backup_path(backup_dir: Path, stem: str, suffix: str) -> Path:
    ts = int(time.time())
    pid = os.getpid()
    candidate = backup_dir / f"{stem}_{ts}_{pid}{suffix}"
    if not candidate.exists() and not os.path.islink(str(candidate)):
        return candidate
    return backup_dir / f"{stem}_{ts}_{pid}_{secrets.token_hex(3)}{suffix}"


def inspect_envelope_metadata(envelope_raw) -> dict:
    """Extract non-secret metadata from a raw JSON envelope string or dict."""
    if envelope_raw is None:
        return {"present": False, "valid": False, "format": "missing", "kdf_iterations": None, "item_count": None}
    try:
        env = json.loads(envelope_raw) if isinstance(envelope_raw, str) else envelope_raw
    except Exception:
        return {"present": True, "valid": False, "format": "malformed", "kdf_iterations": None, "item_count": None}
    if not isinstance(env, dict):
        return {"present": True, "valid": False, "format": "malformed", "kdf_iterations": None, "item_count": None}
    try:
        validate_encrypted_envelope(env, allow_legacy_format=True)
        valid = True
    except ValueError:
        valid = False
    kdf = env.get("kdf") if isinstance(env.get("kdf"), dict) else {}
    meta = env.get("meta") if isinstance(env.get("meta"), dict) else {}
    iters = kdf.get("iterations")
    item_count = meta.get("item_count")
    return {
        "present": True,
        "valid": valid,
        "format": str(env.get("format") or "unknown"),
        "kdf_iterations": iters if isinstance(iters, int) and not isinstance(iters, bool) else None,
        "item_count": item_count if isinstance(item_count, int) and not isinstance(item_count, bool) else None,
        "last_modified": meta.get("last_modified") if isinstance(meta.get("last_modified"), (int, float)) else None,
    }


def _parse_validated_envelope(envelope_raw, source_label: str) -> dict:
    if envelope_raw is None:
        raise CliError(EXIT_USAGE, f"Malformed or missing vault envelope in {source_label}")
    try:
        env = json.loads(envelope_raw) if isinstance(envelope_raw, str) else envelope_raw
        return validate_encrypted_envelope(env, allow_legacy_format=True)
    except Exception as exc:
        raise CliError(EXIT_USAGE, f"Invalid vault envelope in {source_label}: {exc}") from None


def build_legacy_export_bundle(
    *,
    kind: str,
    envelope: dict,
    legacy_username: str | None = None,
    legacy_state: str = "single_user_file",
    had_totp_enabled: bool = False,
    created_at=None,
    updated_at=None,
) -> dict:
    """Construct a schema-valid, secret-free `au1password-legacy-export-v1` bundle."""
    validated_env = validate_encrypted_envelope(envelope, allow_legacy_format=True)
    return {
        "format": EXPORT_BUNDLE_FORMAT,
        "version": 1,
        "exported_at": int(time.time()),
        "source": {
            "kind": kind,
            "legacy_username": legacy_username,
            "legacy_state": legacy_state,
            "had_totp_enabled": bool(had_totp_enabled),
            "created_at": created_at,
            "updated_at": updated_at,
        },
        "envelope": validated_env,
        "integrity": {
            "envelope_sha256": canonical_envelope_sha256(validated_env),
        },
    }


def _find_case_collisions(rows: list[dict]) -> list[dict]:
    groups: dict[str, list[str]] = {}
    for row in rows:
        uname = row.get("username")
        if isinstance(uname, str):
            groups.setdefault(uname.lower(), []).append(uname)
    return [
        {"lower_username": low, "usernames": names}
        for low, names in sorted(groups.items())
        if len(names) > 1
    ]


def _user_row_to_public_summary(row: dict) -> dict:
    state = classify_user_row(row)
    env_meta = inspect_envelope_metadata(row.get("envelope"))
    recovery_enrolled = bool(
        row.get("recovery_key_id") and row.get("recovery_public_key") and row.get("recovery_wrapper_json")
    )
    return {
        "username": row.get("username"),
        "state": state.value,
        "account_id": row.get("account_id"),
        "envelope_format": env_meta["format"],
        "envelope_valid": env_meta["valid"],
        "kdf_iterations": env_meta["kdf_iterations"],
        "item_count": env_meta["item_count"],
        "salt_storage": classify_salt_storage(row.get("salt")),
        "totp_enabled": bool(int(row.get("totp_enabled") or 0) == 1),
        "recovery_enrolled": recovery_enrolled,
        "migration_verified": int(row.get("migration_verified") or 0),
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


def _rows_from_cursor(columns: list[str], raw_rows: list[tuple]) -> list[dict]:
    result = []
    for raw in raw_rows:
        row = {col: None for col in USER_COLUMNS_ORDERED}
        for idx, col in enumerate(columns):
            row[col] = raw[idx]
        result.append(row)
    return result


class _SqliteAdapter:
    """SQLite database adapter with WAL-safe read-only mode, Connection.backup(), and BEGIN IMMEDIATE."""

    kind = "sqlite"

    def __init__(self, db_path: Path):
        self.db_path = db_path

    def exists(self) -> bool:
        return self.db_path.exists()

    def _ro_uri(self) -> str:
        wal_path = Path(f"{self.db_path}-wal")
        has_wal = wal_path.exists() and wal_path.stat().st_size > 0
        query = "mode=ro" if has_wal else "mode=ro&immutable=1"
        return f"{self.db_path.resolve().as_uri()}?{query}"

    def _connect_ro(self) -> sqlite3.Connection:
        _reject_symlink(self.db_path, "SQLite database")
        if not self.db_path.exists():
            raise CliError(EXIT_USAGE, f"Database file not found: {self.db_path}")
        return sqlite3.connect(self._ro_uri(), uri=True, timeout=20.0)

    def _discover_columns(self, conn: sqlite3.Connection) -> list[str]:
        info = conn.execute("PRAGMA table_info(users)").fetchall()
        present = {r[1] for r in info}
        return [col for col in USER_COLUMNS_ORDERED if col in present]

    def _has_users_table(self, conn: sqlite3.Connection) -> bool:
        row = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'").fetchone()
        return row is not None

    def list_users(self) -> list[dict]:
        conn = self._connect_ro()
        try:
            if not self._has_users_table(conn):
                return []
            cols = self._discover_columns(conn)
            if not cols:
                return []
            col_sql = ", ".join(cols)
            raw_rows = conn.execute(f"SELECT {col_sql} FROM users ORDER BY LOWER(username)").fetchall()
            return _rows_from_cursor(cols, raw_rows)
        finally:
            conn.close()

    def find_users_by_lower(self, username: str) -> list[dict]:
        conn = self._connect_ro()
        try:
            if not self._has_users_table(conn):
                return []
            cols = self._discover_columns(conn)
            col_sql = ", ".join(cols)
            raw_rows = conn.execute(
                f"SELECT {col_sql} FROM users WHERE LOWER(username) = LOWER(?)",
                (username,),
            ).fetchall()
            return _rows_from_cursor(cols, raw_rows)
        finally:
            conn.close()

    def take_backup(self, backup_dir: Path, username_hint: str = "") -> Path:
        _reject_symlink(backup_dir, "backup directory")
        backup_dir.mkdir(parents=True, exist_ok=True)
        _reject_symlink(backup_dir, "backup directory")
        bak_path = _unique_backup_path(backup_dir, "au1password.db.pre_migrate", ".bak")
        _reject_symlink(bak_path, "backup file")
        fd, tmp_name = tempfile.mkstemp(prefix=".au1_db_bak_", suffix=".tmp", dir=str(backup_dir))
        os.close(fd)
        os.chmod(tmp_name, 0o600)
        src_conn = self._connect_ro()
        dst_conn = None
        try:
            dst_conn = sqlite3.connect(tmp_name)
            src_conn.backup(dst_conn)
            dst_conn.close()
            dst_conn = None
            os.chmod(tmp_name, 0o600)
            sync_fd = os.open(tmp_name, os.O_RDONLY)
            try:
                os.fsync(sync_fd)
            finally:
                os.close(sync_fd)
            os.replace(tmp_name, bak_path)
            _fsync_parent_dir(bak_path)
            return bak_path
        except Exception as exc:
            if dst_conn is not None:
                try:
                    dst_conn.close()
                except Exception:
                    pass
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise CliError(EXIT_ERROR, f"Failed to back up SQLite database: {exc}") from None
        finally:
            src_conn.close()

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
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
                auth_verifier TEXT
            )
            """
        )
        existing = {r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        for col_name, col_type in SQLITE_ITEM29_COLUMNS:
            if col_name not in existing:
                conn.execute(f"ALTER TABLE users ADD COLUMN {col_name} {col_type}")
        for ddl in (
            "CREATE UNIQUE INDEX IF NOT EXISTS users_account_id_unique ON users (account_id)",
            "CREATE TABLE IF NOT EXISTS recovery_challenges (challenge_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, purpose TEXT NOT NULL, generation INTEGER NOT NULL, account_version INTEGER NOT NULL, account_etag TEXT, nonce_base64url TEXT NOT NULL, context_id TEXT, proof_id TEXT, subject TEXT, expires_at REAL NOT NULL, consumed_at REAL, created_at REAL NOT NULL)",
            "CREATE INDEX IF NOT EXISTS recovery_challenges_account_idx ON recovery_challenges (account_id, purpose, expires_at)",
            "CREATE TABLE IF NOT EXISTS backup_sets (set_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, generation INTEGER NOT NULL, status TEXT NOT NULL, fingerprint TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL)",
            "CREATE INDEX IF NOT EXISTS backup_sets_account_idx ON backup_sets (account_id, status, expires_at)",
            "CREATE TABLE IF NOT EXISTS backup_keys (code_id TEXT PRIMARY KEY, account_id TEXT NOT NULL, set_id TEXT NOT NULL, public_key_base64url TEXT NOT NULL, status TEXT NOT NULL, created_at REAL NOT NULL, used_at REAL)",
            "CREATE INDEX IF NOT EXISTS backup_keys_set_idx ON backup_keys (account_id, set_id, status)",
            "CREATE TABLE IF NOT EXISTS recovery_rate_limits (account_id TEXT NOT NULL, ip_hash TEXT NOT NULL, window_started_at REAL NOT NULL, failure_count INTEGER NOT NULL, PRIMARY KEY (account_id, ip_hash))",
        ):
            conn.execute(ddl)

    def _connect_rw(self) -> sqlite3.Connection:
        _reject_symlink(self.db_path, "SQLite database")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=20.0, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
        except sqlite3.Error:
            pass
        return conn

    def update_user_migrated(
        self,
        *,
        username: str,
        salt_b64: str,
        envelope_json: str,
        auth_salt_b64: str,
        auth_verifier: str,
        account_id: str,
        recovery_generation: int,
        recovery_key_id: str | None,
        recovery_public_key: str | None,
        recovery_wrapper_json: str | None,
        reset_totp: bool,
        now_ts: float,
        k_auth: bytes,
        k_vault: bytes,
        before_commit_hook=None,
    ) -> None:
        conn = self._connect_rw()
        created_hook = False
        try:
            self._ensure_schema(conn)
            conn.execute("BEGIN IMMEDIATE")
            set_clauses = [
                "salt = ?",
                "envelope = ?",
                "auth_salt = ?",
                "auth_verifier = ?",
                "account_id = ?",
                "account_version = 1",
                "migration_verified = 1",
                "recovery_generation = ?",
                "recovery_key_id = ?",
                "recovery_public_key = ?",
                "recovery_wrapper_json = ?",
                "updated_at = ?",
            ]
            params: list = [
                salt_b64,
                envelope_json,
                auth_salt_b64,
                auth_verifier,
                account_id,
                recovery_generation,
                recovery_key_id,
                recovery_public_key,
                recovery_wrapper_json,
                now_ts,
            ]
            if reset_totp:
                set_clauses.extend(["totp_secret = NULL", "totp_enabled = 0"])
            params.append(username)
            sql = (
                f"UPDATE users SET {', '.join(set_clauses)} "
                "WHERE LOWER(username) = LOWER(?) AND (account_id IS NULL OR auth_verifier IS NULL OR auth_salt IS NULL)"
            )
            cur = conn.execute(sql, tuple(params))
            if cur.rowcount != 1:
                conn.execute("ROLLBACK")
                raise CliError(EXIT_CONFLICT, "Concurrent or conflicting account state during migration update")

            verify_row = conn.execute(
                "SELECT account_id, migration_verified, auth_verifier, envelope FROM users WHERE LOWER(username) = LOWER(?)",
                (username,),
            ).fetchone()
            _verify_post_write_row(verify_row, account_id, k_auth, k_vault)
            if before_commit_hook is not None:
                before_commit_hook()
                created_hook = True
            conn.execute("COMMIT")
        except CliError:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        except Exception as exc:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
            raise CliError(EXIT_ERROR, f"Database migration transaction failed and rolled back: {exc}") from None
        finally:
            conn.close()
        _ = created_hook

    def insert_user_migrated(
        self,
        *,
        username: str,
        salt_b64: str,
        envelope_json: str,
        auth_salt_b64: str,
        auth_verifier: str,
        account_id: str,
        recovery_generation: int,
        recovery_key_id: str | None,
        recovery_public_key: str | None,
        recovery_wrapper_json: str | None,
        now_ts: float,
        k_auth: bytes,
        k_vault: bytes,
        before_commit_hook=None,
    ) -> None:
        conn = self._connect_rw()
        try:
            self._ensure_schema(conn)
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT username FROM users WHERE LOWER(username) = LOWER(?)", (username,)).fetchone()
            if existing:
                conn.execute("ROLLBACK")
                raise CliError(EXIT_CONFLICT, f"Target username already exists in database: {username}")

            conn.execute(
                "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier, "
                "account_id, account_version, migration_verified, recovery_generation, recovery_key_id, "
                "recovery_public_key, recovery_wrapper_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?)",
                (
                    username,
                    salt_b64,
                    envelope_json,
                    now_ts,
                    now_ts,
                    auth_salt_b64,
                    auth_verifier,
                    account_id,
                    recovery_generation,
                    recovery_key_id,
                    recovery_public_key,
                    recovery_wrapper_json,
                ),
            )
            verify_row = conn.execute(
                "SELECT account_id, migration_verified, auth_verifier, envelope FROM users WHERE LOWER(username) = LOWER(?)",
                (username,),
            ).fetchone()
            _verify_post_write_row(verify_row, account_id, k_auth, k_vault)
            if before_commit_hook is not None:
                before_commit_hook()
            conn.execute("COMMIT")
        except CliError:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        except Exception as exc:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
            raise CliError(EXIT_ERROR, f"Database insert transaction failed and rolled back: {exc}") from None
        finally:
            conn.close()

    def archive_legacy_user(self, *, username: str, rename_to: str | None, delete_row: bool, now_ts: float) -> None:
        conn = self._connect_rw()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if rename_to:
                clash = conn.execute("SELECT username FROM users WHERE LOWER(username) = LOWER(?)", (rename_to,)).fetchone()
                if clash:
                    conn.execute("ROLLBACK")
                    raise CliError(EXIT_CONFLICT, f"Target archive username already exists: {rename_to}")
                cur = conn.execute(
                    "UPDATE users SET username = ?, updated_at = ? "
                    "WHERE LOWER(username) = LOWER(?) AND (account_id IS NULL OR auth_verifier IS NULL OR auth_salt IS NULL)",
                    (rename_to, now_ts, username),
                )
            elif delete_row:
                cur = conn.execute(
                    "DELETE FROM users "
                    "WHERE LOWER(username) = LOWER(?) AND (account_id IS NULL OR auth_verifier IS NULL OR auth_salt IS NULL)",
                    (username,),
                )
            else:
                conn.execute("ROLLBACK")
                raise CliError(EXIT_USAGE, "Must specify either --rename-to or --delete-row")
            if cur.rowcount != 1:
                conn.execute("ROLLBACK")
                raise CliError(EXIT_CONFLICT, "Target row missing or is not a legacy account")
            conn.execute("COMMIT")
        except CliError:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        except Exception as exc:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK")
                except Exception:
                    pass
            raise CliError(EXIT_ERROR, f"Archive transaction failed and rolled back: {exc}") from None
        finally:
            conn.close()


class _PostgresAdapter:
    """PostgreSQL database adapter using psycopg2, information_schema.columns, and BEGIN + FOR UPDATE."""

    kind = "postgres"

    def __init__(self, dsn: str):
        if dsn.startswith("postgres://"):
            dsn = "postgresql://" + dsn[len("postgres://"):]
        self.dsn = dsn

    def exists(self) -> bool:
        return True

    def _connect(self):
        try:
            import psycopg2
        except ImportError as exc:
            raise CliError(EXIT_ERROR, f"psycopg2 is required for PostgreSQL DSN targets: {exc}") from None
        try:
            return psycopg2.connect(self.dsn, connect_timeout=10)
        except Exception as exc:
            raise CliError(EXIT_ERROR, f"Failed to connect to PostgreSQL ({redact_dsn(self.dsn)}): {exc}") from None

    def _discover_columns(self, cur) -> list[str]:
        cur.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = %s",
            ("users",),
        )
        present = {r[0] for r in cur.fetchall()}
        return [col for col in USER_COLUMNS_ORDERED if col in present]

    def list_users(self) -> list[dict]:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cols = self._discover_columns(cur)
            if not cols:
                return []
            cur.execute(f"SELECT {', '.join(cols)} FROM users ORDER BY LOWER(username)")
            return _rows_from_cursor(cols, cur.fetchall())
        finally:
            conn.close()

    def find_users_by_lower(self, username: str) -> list[dict]:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cols = self._discover_columns(cur)
            if not cols:
                return []
            cur.execute(f"SELECT {', '.join(cols)} FROM users WHERE LOWER(username) = LOWER(%s)", (username,))
            return _rows_from_cursor(cols, cur.fetchall())
        finally:
            conn.close()

    def take_backup(self, backup_dir: Path, username_hint: str = "") -> Path:
        _reject_symlink(backup_dir, "backup directory")
        backup_dir.mkdir(parents=True, exist_ok=True)
        _reject_symlink(backup_dir, "backup directory")
        rows = self.find_users_by_lower(username_hint) if username_hint else self.list_users()
        safe_user = _safe_filename_component(username_hint or "all")
        snap_path = _unique_backup_path(backup_dir, f"pg_{safe_user}_pre_migrate", ".json")
        snapshot = {
            "kind": "postgres_pre_migration_snapshot",
            "captured_at": int(time.time()),
            "database_url": redact_dsn(self.dsn),
            "users": [
                {
                    **_user_row_to_public_summary(row),
                    "envelope_sha256": (
                        canonical_envelope_sha256(json.loads(row["envelope"]))
                        if isinstance(row.get("envelope"), str) and inspect_envelope_metadata(row["envelope"])["valid"]
                        else None
                    ),
                }
                for row in rows
            ],
        }
        _write_json_atomically(snap_path, snapshot, label="PostgreSQL snapshot")
        return snap_path

    def _ensure_schema(self, cur) -> None:
        cur.execute(
            """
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
            """
        )
        for col_name, col_type in SQLITE_ITEM29_COLUMNS:
            pg_type = col_type.replace("REAL", "DOUBLE PRECISION")
            cur.execute(f"ALTER TABLE users ADD COLUMN IF NOT EXISTS {col_name} {pg_type}")

    def update_user_migrated(
        self,
        *,
        username: str,
        salt_b64: str,
        envelope_json: str,
        auth_salt_b64: str,
        auth_verifier: str,
        account_id: str,
        recovery_generation: int,
        recovery_key_id: str | None,
        recovery_public_key: str | None,
        recovery_wrapper_json: str | None,
        reset_totp: bool,
        now_ts: float,
        k_auth: bytes,
        k_vault: bytes,
        before_commit_hook=None,
    ) -> None:
        conn = self._connect()
        try:
            conn.autocommit = False
            cur = conn.cursor()
            self._ensure_schema(cur)
            cur.execute("BEGIN")
            cur.execute(
                "SELECT username FROM users WHERE LOWER(username) = LOWER(%s) FOR UPDATE",
                (username,),
            )
            locked = cur.fetchall()
            if len(locked) > 1:
                conn.rollback()
                raise CliError(EXIT_CONFLICT, f"Duplicate LOWER(username) collision in PostgreSQL for {username}")
            if len(locked) == 0:
                conn.rollback()
                raise CliError(EXIT_USAGE, f"Target user not found: {username}")

            set_clauses = [
                "salt = %s",
                "envelope = %s",
                "auth_salt = %s",
                "auth_verifier = %s",
                "account_id = %s",
                "account_version = 1",
                "migration_verified = 1",
                "recovery_generation = %s",
                "recovery_key_id = %s",
                "recovery_public_key = %s",
                "recovery_wrapper_json = %s",
                "updated_at = %s",
            ]
            params: list = [
                salt_b64,
                envelope_json,
                auth_salt_b64,
                auth_verifier,
                account_id,
                recovery_generation,
                recovery_key_id,
                recovery_public_key,
                recovery_wrapper_json,
                now_ts,
            ]
            if reset_totp:
                set_clauses.extend(["totp_secret = NULL", "totp_enabled = 0"])
            params.append(username)

            cur.execute(
                f"UPDATE users SET {', '.join(set_clauses)} "
                "WHERE LOWER(username) = LOWER(%s) AND (account_id IS NULL OR auth_verifier IS NULL OR auth_salt IS NULL)",
                tuple(params),
            )
            if cur.rowcount != 1:
                conn.rollback()
                raise CliError(EXIT_CONFLICT, "Concurrent or conflicting account state during migration update")

            cur.execute(
                "SELECT account_id, migration_verified, auth_verifier, envelope FROM users WHERE LOWER(username) = LOWER(%s)",
                (username,),
            )
            _verify_post_write_row(cur.fetchone(), account_id, k_auth, k_vault)
            if before_commit_hook is not None:
                before_commit_hook()
            conn.commit()
        except CliError:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            raise CliError(EXIT_ERROR, f"PostgreSQL migration failed and rolled back: {exc}") from None
        finally:
            conn.close()

    def insert_user_migrated(
        self,
        *,
        username: str,
        salt_b64: str,
        envelope_json: str,
        auth_salt_b64: str,
        auth_verifier: str,
        account_id: str,
        recovery_generation: int,
        recovery_key_id: str | None,
        recovery_public_key: str | None,
        recovery_wrapper_json: str | None,
        now_ts: float,
        k_auth: bytes,
        k_vault: bytes,
        before_commit_hook=None,
    ) -> None:
        conn = self._connect()
        try:
            conn.autocommit = False
            cur = conn.cursor()
            self._ensure_schema(cur)
            cur.execute("BEGIN")
            cur.execute("SELECT username FROM users WHERE LOWER(username) = LOWER(%s) FOR UPDATE", (username,))
            if cur.fetchone():
                conn.rollback()
                raise CliError(EXIT_CONFLICT, f"Target username already exists in database: {username}")
            cur.execute(
                "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier, "
                "account_id, account_version, migration_verified, recovery_generation, recovery_key_id, "
                "recovery_public_key, recovery_wrapper_json) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1, 1, %s, %s, %s, %s)",
                (
                    username,
                    salt_b64,
                    envelope_json,
                    now_ts,
                    now_ts,
                    auth_salt_b64,
                    auth_verifier,
                    account_id,
                    recovery_generation,
                    recovery_key_id,
                    recovery_public_key,
                    recovery_wrapper_json,
                ),
            )
            cur.execute(
                "SELECT account_id, migration_verified, auth_verifier, envelope FROM users WHERE LOWER(username) = LOWER(%s)",
                (username,),
            )
            _verify_post_write_row(cur.fetchone(), account_id, k_auth, k_vault)
            if before_commit_hook is not None:
                before_commit_hook()
            conn.commit()
        except CliError:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            raise CliError(EXIT_ERROR, f"PostgreSQL insert failed and rolled back: {exc}") from None
        finally:
            conn.close()

    def archive_legacy_user(self, *, username: str, rename_to: str | None, delete_row: bool, now_ts: float) -> None:
        conn = self._connect()
        try:
            conn.autocommit = False
            cur = conn.cursor()
            cur.execute("BEGIN")
            cur.execute("SELECT username FROM users WHERE LOWER(username) = LOWER(%s) FOR UPDATE", (username,))
            locked = cur.fetchall()
            if len(locked) > 1:
                conn.rollback()
                raise CliError(EXIT_CONFLICT, f"Duplicate LOWER(username) collision for {username}")
            if len(locked) == 0:
                conn.rollback()
                raise CliError(EXIT_USAGE, f"Target user not found: {username}")

            if rename_to:
                cur.execute("SELECT username FROM users WHERE LOWER(username) = LOWER(%s)", (rename_to,))
                if cur.fetchone():
                    conn.rollback()
                    raise CliError(EXIT_CONFLICT, f"Target archive username already exists: {rename_to}")
                cur.execute(
                    "UPDATE users SET username = %s, updated_at = %s "
                    "WHERE LOWER(username) = LOWER(%s) AND (account_id IS NULL OR auth_verifier IS NULL OR auth_salt IS NULL)",
                    (rename_to, now_ts, username),
                )
            elif delete_row:
                cur.execute(
                    "DELETE FROM users "
                    "WHERE LOWER(username) = LOWER(%s) AND (account_id IS NULL OR auth_verifier IS NULL OR auth_salt IS NULL)",
                    (username,),
                )
            else:
                conn.rollback()
                raise CliError(EXIT_USAGE, "Must specify either --rename-to or --delete-row")
            if cur.rowcount != 1:
                conn.rollback()
                raise CliError(EXIT_CONFLICT, "Target row missing or is not a legacy account")
            conn.commit()
        except CliError:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                conn.rollback()
            except Exception:
                pass
            raise CliError(EXIT_ERROR, f"PostgreSQL archive failed and rolled back: {exc}") from None
        finally:
            conn.close()


def _verify_post_write_row(verify_row, expected_account_id: str, k_auth: bytes, k_vault: bytes) -> None:
    if not verify_row:
        raise RuntimeError("Post-write verification read returned no row")
    got_account_id, got_mig_ver, got_auth_verifier, got_env_str = verify_row
    if got_account_id != expected_account_id or int(got_mig_ver or 0) != 1:
        raise RuntimeError("Post-write verification failed on account_id or migration_verified")
    if not verify_auth_proof(k_auth, got_auth_verifier):
        raise RuntimeError("Post-write auth_verifier verification failed")
    parsed_env = json.loads(got_env_str)
    decrypt_vault(parsed_env, key=k_vault)


def _check_forbidden_password_flags(argv: list[str]) -> None:
    """Reject --password / -p and malformed secret-carrying argv tails before argparse."""
    for idx, tok in enumerate(argv):
        if (
            tok == "--password"
            or tok.startswith("--password=")
            or tok == "-p"
            or (tok.startswith("-p") and len(tok) > 2 and not tok.startswith("--"))
        ):
            raise CliError(
                EXIT_USAGE,
                "Passing a master password via CLI arguments (--password / -p) is forbidden; "
                "use an interactive TTY prompt, --password-stdin, or --password-fd.",
            )
        if tok.startswith("--password-stdin="):
            raise CliError(
                EXIT_USAGE,
                "--password-stdin does not take an inline value; pass password via stdin pipe.",
            )
        if tok.startswith("--password-fd="):
            fd_tail = tok[len("--password-fd="):]
            if not re.fullmatch(r"-?\d+", fd_tail):
                raise CliError(
                    EXIT_USAGE,
                    "--password-fd requires a non-negative integer file descriptor.",
                )
        elif tok == "--password-fd" and idx + 1 < len(argv):
            next_tok = argv[idx + 1]
            if not next_tok.startswith("-") and not re.fullmatch(r"\d+", next_tok):
                raise CliError(
                    EXIT_USAGE,
                    "--password-fd requires a non-negative integer file descriptor.",
                )


def _read_password_boundary(args) -> str:
    """Read master password strictly via TTY getpass, non-TTY stdin, or explicit FD."""
    if args.password_stdin and args.password_fd is not None:
        raise CliError(EXIT_USAGE, "--password-stdin and --password-fd are mutually exclusive")

    if args.password_fd is not None:
        if args.password_fd < 0:
            raise CliError(EXIT_USAGE, "--password-fd must be a non-negative file descriptor")
        try:
            with os.fdopen(args.password_fd, "rb", closefd=False) as f:
                raw = f.read()
        except OSError as exc:
            raise CliError(EXIT_USAGE, f"Cannot read password from fd {args.password_fd}: {exc}") from None
        try:
            pw = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise CliError(EXIT_USAGE, "Password read from --password-fd is not valid UTF-8") from None
        if pw.endswith("\n"):
            pw = pw[:-1]
        if pw.endswith("\r"):
            pw = pw[:-1]
        if not pw:
            raise CliError(EXIT_USAGE, "Empty password provided on --password-fd")
        return pw

    if args.password_stdin:
        if sys.stdin.isatty():
            raise CliError(EXIT_USAGE, "--password-stdin is forbidden on an interactive TTY")
        raw = sys.stdin.buffer.read()
        try:
            pw = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise CliError(EXIT_USAGE, "Password read from stdin is not valid UTF-8") from None
        if pw.endswith("\n"):
            pw = pw[:-1]
        if pw.endswith("\r"):
            pw = pw[:-1]
        if not pw:
            raise CliError(EXIT_USAGE, "Empty password provided on stdin")
        return pw

    if not sys.stdin.isatty():
        raise CliError(EXIT_USAGE, "Non-interactive invocation requires --password-stdin or --password-fd")

    pw = getpass.getpass("Enter legacy master password: ")
    if not pw:
        raise CliError(EXIT_USAGE, "Master password cannot be empty")
    return pw


def _resolve_default_data_dir() -> Path:
    env_dir = os.environ.get("AU1_DATA_DIR") or os.environ.get("OTTER_DATA_DIR")
    if env_dir:
        return Path(env_dir)
    new_dir = Path.home() / ".local" / "share" / "au1password"
    legacy_dir = Path.home() / ".local" / "share" / "otter-vault"
    return legacy_dir if (not new_dir.exists() and legacy_dir.exists()) else new_dir


def _load_safe_config_summary(config_path: Path) -> dict | None:
    if not config_path.exists() or os.path.islink(str(config_path)):
        return None
    try:
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(cfg, dict):
        return None
    vault_sec = cfg.get("vault") if isinstance(cfg.get("vault"), dict) else {}
    sec_sec = cfg.get("security") if isinstance(cfg.get("security"), dict) else {}
    return {
        "vault_file_path": str(vault_sec.get("file_path") or ""),
        "backup_dir": str(vault_sec.get("backup_dir") or ""),
        "kdf_iterations": sec_sec.get("kdf_iterations"),
    }


def _resolve_targets(args) -> dict:
    """Resolve database adapter, single-user vault path, data_dir, and config summary."""
    if args.db_path and args.database_url:
        raise CliError(EXIT_USAGE, "--db-path and --database-url are mutually exclusive")

    for label, raw_p in (
        ("--data-dir", args.data_dir),
        ("--db-path", args.db_path),
        ("--vault-path", args.vault_path),
        ("--backup-dir", args.backup_dir),
        ("--out", args.out),
        ("--out-dir", args.out_dir),
        ("--recovery-key-out", args.recovery_key_out),
    ):
        if raw_p:
            _reject_symlink(Path(raw_p), label)

    data_dir = Path(args.data_dir) if args.data_dir else None
    if data_dir is not None and args.inspect and not data_dir.exists():
        raise CliError(EXIT_USAGE, f"Data directory does not exist: {data_dir}")

    if data_dir is None and not args.db_path and not args.database_url and not args.vault_path:
        env_dsn = os.environ.get("DATABASE_URL")
        if env_dsn:
            args.database_url = env_dsn
        else:
            data_dir = _resolve_default_data_dir()

    if data_dir is None and args.db_path:
        data_dir = Path(args.db_path).parent
    elif data_dir is None and args.vault_path:
        data_dir = Path(args.vault_path).parent

    cfg_summary = _load_safe_config_summary(data_dir / "config.json") if data_dir else None

    if args.database_url:
        db_adapter = _PostgresAdapter(args.database_url)
    else:
        db_file = Path(args.db_path) if args.db_path else (data_dir / "au1password.db" if data_dir else None)
        db_adapter = _SqliteAdapter(db_file) if db_file else None

    if args.vault_path:
        vault_path = Path(args.vault_path)
    elif cfg_summary and cfg_summary.get("vault_file_path"):
        vault_path = Path(os.path.expanduser(cfg_summary["vault_file_path"]))
    elif data_dir is not None:
        vault_path = data_dir / "vault.enc"
    else:
        vault_path = None

    if args.backup_dir:
        backup_dir = Path(args.backup_dir)
    elif cfg_summary and cfg_summary.get("backup_dir"):
        backup_dir = Path(os.path.expanduser(cfg_summary["backup_dir"]))
    elif data_dir is not None:
        backup_dir = data_dir / "backups"
    else:
        backup_dir = Path.cwd() / "backups"

    return {
        "data_dir": data_dir,
        "db": db_adapter,
        "vault_path": vault_path,
        "backup_dir": backup_dir,
        "config": cfg_summary,
        "explicit_db": bool(args.db_path or args.database_url),
        "explicit_vault": bool(args.vault_path),
    }


def _handle_inspect(args, targets: dict) -> tuple[int, dict]:
    db = targets["db"]
    vault_path: Path | None = targets["vault_path"]
    if targets["explicit_db"] and db is not None and not db.exists():
        raise CliError(EXIT_USAGE, f"Database target does not exist: {getattr(db, 'db_path', '')}")
    if targets["explicit_vault"] and (vault_path is None or not vault_path.exists()):
        raise CliError(EXIT_USAGE, f"Single-user vault file does not exist: {vault_path}")

    db_report = None
    if db is not None and db.exists():
        rows = db.list_users()
        counts = {state.value: 0 for state in RowState}
        users_out = []
        for row in rows:
            summary = _user_row_to_public_summary(row)
            counts[summary["state"]] += 1
            users_out.append(summary)
        counts["total_users"] = len(users_out)
        counts["legacy_total"] = (
            counts[RowState.LEGACY_PRE_ZK.value]
            + counts[RowState.LEGACY_PASSWORDFUL.value]
            + counts[RowState.LEGACY_PARTIAL.value]
        )
        db_report = {
            "backend": db.kind,
            "location": redact_dsn(db.dsn) if isinstance(db, _PostgresAdapter) else str(db.db_path),
            "counts": counts,
            "case_collisions": _find_case_collisions(rows),
            "users": users_out,
        }

    su_report = None
    if vault_path is not None and vault_path.exists():
        _reject_symlink(vault_path, "vault file")
        raw_text = vault_path.read_text(encoding="utf-8")
        meta = inspect_envelope_metadata(raw_text)
        needs_upgrade = (
            not meta["valid"]
            or meta["format"] != CURRENT_VAULT_FORMAT
            or (meta["kdf_iterations"] is None or meta["kdf_iterations"] < DEFAULT_KDF_ITERATIONS)
        )
        su_report = {
            "path": str(vault_path),
            "exists": True,
            "envelope_format": meta["format"],
            "envelope_valid": meta["valid"],
            "kdf_iterations": meta["kdf_iterations"],
            "item_count": meta["item_count"],
            "last_modified": meta["last_modified"],
            "needs_upgrade": needs_upgrade,
        }

    report = {
        "ok": True,
        "mode": "inspect",
        "database": db_report,
        "single_user": su_report,
        "config": targets["config"],
    }
    return EXIT_OK, report


def _handle_export_legacy(args, targets: dict) -> tuple[int, dict]:
    target_flags = sum(bool(x) for x in (args.username, args.all_legacy, args.single_user))
    if target_flags != 1:
        raise CliError(EXIT_USAGE, "--export-legacy requires exactly one of --username, --all-legacy, or --single-user")
    if bool(args.out) == bool(args.out_dir):
        raise CliError(EXIT_USAGE, "--export-legacy requires exactly one of --out or --out-dir")
    if args.all_legacy and args.out:
        raise CliError(EXIT_USAGE, "--all-legacy requires --out-dir DIR (cannot use --out FILE)")

    out_path = Path(args.out) if args.out else None
    out_dir = Path(args.out_dir) if args.out_dir else None
    if out_dir is not None:
        _reject_symlink(out_dir, "--out-dir")
        out_dir.mkdir(parents=True, exist_ok=True)
        _reject_symlink(out_dir, "--out-dir")

    exported = []
    if args.single_user:
        vault_path: Path | None = targets["vault_path"]
        if vault_path is None or not vault_path.exists():
            raise CliError(EXIT_USAGE, f"Single-user vault file not found: {vault_path}")
        _reject_symlink(vault_path, "vault file")
        env = _parse_validated_envelope(vault_path.read_text(encoding="utf-8"), str(vault_path))
        stat_res = vault_path.stat()
        bundle = build_legacy_export_bundle(
            kind="single_user_file",
            envelope=env,
            legacy_username=None,
            legacy_state="single_user_file",
            had_totp_enabled=False,
            created_at=int(stat_res.st_ctime),
            updated_at=int(stat_res.st_mtime),
        )
        dest = out_path if out_path is not None else (out_dir / "single_user.au1legacy.json")
        _write_json_atomically(dest, bundle, label="--out")
        exported.append({"source": str(vault_path), "out": str(dest), "state": "single_user_file"})
        return EXIT_OK, {"ok": True, "mode": "export-legacy", "exported": exported}

    db = targets["db"]
    if db is None or not db.exists():
        raise CliError(EXIT_USAGE, "Database target not found for --export-legacy")

    if args.username:
        matches = db.find_users_by_lower(args.username)
        if len(matches) > 1:
            raise CliError(EXIT_CONFLICT, f"Duplicate LOWER(username) collision for '{args.username}'")
        if len(matches) == 0:
            raise CliError(EXIT_USAGE, f"User not found: {args.username}")
        rows = matches
        state = classify_user_row(rows[0])
        if not state.is_legacy and not args.include_migrated:
            raise CliError(
                EXIT_CONFLICT,
                f"User '{rows[0]['username']}' is already Zero-Knowledge ({state.value}); pass --include-migrated to export",
            )
    else:
        all_rows = db.list_users()
        collisions = _find_case_collisions(all_rows)
        if collisions:
            raise CliError(EXIT_CONFLICT, f"Duplicate LOWER(username) collisions detected: {collisions[0]['lower_username']}")
        rows = [
            r for r in all_rows
            if args.include_migrated or classify_user_row(r).is_legacy
        ]

    used_stems: set[str] = set()
    for row in rows:
        uname = row["username"]
        state = classify_user_row(row)
        env = _parse_validated_envelope(row.get("envelope"), f"user '{uname}'")
        bundle = build_legacy_export_bundle(
            kind="multi_user_db",
            envelope=env,
            legacy_username=uname,
            legacy_state=state.value,
            had_totp_enabled=bool(int(row.get("totp_enabled") or 0) == 1),
            created_at=row.get("created_at"),
            updated_at=row.get("updated_at"),
        )
        if out_path is not None:
            dest = out_path
        else:
            base_stem = _safe_filename_component(uname)
            stem = base_stem
            if stem.lower() in used_stems:
                suffix = hashlib.sha256(uname.encode("utf-8")).hexdigest()[:8]
                stem = f"{base_stem}_{suffix}"
                counter = 2
                while stem.lower() in used_stems:
                    stem = f"{base_stem}_{suffix}_{counter}"
                    counter += 1
            used_stems.add(stem.lower())
            dest = out_dir / f"{stem}.au1legacy.json"
        _write_json_atomically(dest, bundle, label="export bundle")
        exported.append({
            "username": uname,
            "state": state.value,
            "out": str(dest),
            "envelope_sha256": bundle["integrity"]["envelope_sha256"],
        })

    return EXIT_OK, {"ok": True, "mode": "export-legacy", "exported": exported}


def _confirm_tty_recovery_key(rk_str: str) -> None:
    if not sys.stdin.isatty():
        raise CliError(EXIT_USAGE, "--enroll-recovery in non-interactive mode requires --recovery-key-out FILE")
    sys.stderr.write(
        "\n=== RECOVERY KEY (SHOWN ONCE) ===\n"
        f"{rk_str}\n"
        "Save this recovery key securely offline before migration commits.\n"
    )
    sys.stderr.flush()
    answer = input("Type YES to confirm you have saved this recovery key: ").strip()
    if answer.upper() != "YES":
        raise CliError(EXIT_ABORT, "Aborted by user before database commit (zero mutations performed)")


def _validate_migrate_flags(args) -> int:
    if bool(args.username) == bool(args.single_user):
        raise CliError(EXIT_USAGE, "--migrate-in-place requires exactly one of --username or --single-user")
    if (args.to_db or args.new_username) and not args.single_user:
        raise CliError(EXIT_USAGE, "--to-db and --new-username are only valid with --single-user")
    if args.to_db and not args.new_username:
        raise CliError(EXIT_USAGE, "--to-db requires --new-username USER")
    if args.new_username and not args.to_db:
        raise CliError(EXIT_USAGE, "--new-username requires --to-db")
    if args.new_username and not USERNAME_RE.match(args.new_username.strip()):
        raise CliError(EXIT_USAGE, "Invalid --new-username (must be 3-32 chars: letters, numbers, _, -, .)")
    if args.recovery_key_out and not args.enroll_recovery:
        raise CliError(EXIT_USAGE, "--recovery-key-out requires --enroll-recovery")
    if args.single_user and args.enroll_recovery and not args.to_db:
        raise CliError(EXIT_USAGE, "--enroll-recovery with --single-user requires --to-db")

    kdf_iters = args.kdf_iterations if args.kdf_iterations is not None else DEFAULT_KDF_ITERATIONS
    if not (MIN_KDF_ITERATIONS <= kdf_iters <= MAX_KDF_ITERATIONS):
        raise CliError(EXIT_USAGE, f"--kdf-iterations must be between {MIN_KDF_ITERATIONS} and {MAX_KDF_ITERATIONS}")

    if args.recovery_key_out:
        rk_path = Path(args.recovery_key_out)
        _reject_symlink(rk_path, "--recovery-key-out")
        if rk_path.exists():
            raise CliError(EXIT_CONFLICT, f"--recovery-key-out already exists: {rk_path}")
    return kdf_iters


def _decrypt_legacy_vault_or_fail(envelope: dict, password: str) -> dict:
    try:
        decrypted, _, _ = decrypt_vault(envelope, password=password)
        return decrypted
    except Exception:
        raise CliError(EXIT_AUTH, "Authentication failed: incorrect legacy master password") from None


def _prepare_zk_migration_artifacts(
    password: str,
    normalized_vault: dict,
    kdf_iters: int,
    enroll_recovery: bool,
    recovery_key_out: str | None,
) -> dict:
    """Derive fresh ZK auth + vault + optional recovery material and confirm TTY display."""
    account_id = str(uuid.uuid4())
    auth_salt = os.urandom(32)
    auth_salt_b64 = base64.b64encode(auth_salt).decode("ascii")
    k_auth = derive_key(password, auth_salt, kdf_iters)
    auth_verifier = build_auth_verifier(k_auth)
    new_envelope, k_vault, new_vault_salt = encrypt_vault(
        normalized_vault, password=password, iterations=kdf_iters
    )
    new_salt_b64 = base64.b64encode(new_vault_salt).decode("ascii")

    rk_str = None
    rec_gen = 0
    rec_kid = None
    rec_pub = None
    rec_wrap_json = None
    if enroll_recovery:
        rk_str, rec_pub, wrapper = generate_recovery_keypair_and_wrapper(account_id, k_vault, generation=1)
        rec_gen = 1
        rec_kid = wrapper["key_id"]
        rec_wrap_json = json.dumps(wrapper, sort_keys=True)
        if not recovery_key_out:
            _confirm_tty_recovery_key(rk_str)

    return {
        "account_id": account_id,
        "auth_salt_b64": auth_salt_b64,
        "k_auth": k_auth,
        "auth_verifier": auth_verifier,
        "new_envelope": new_envelope,
        "k_vault": k_vault,
        "new_salt_b64": new_salt_b64,
        "rk_str": rk_str,
        "rec_gen": rec_gen,
        "rec_kid": rec_kid,
        "rec_pub": rec_pub,
        "rec_wrap_json": rec_wrap_json,
    }


def _execute_with_recovery_key_out(recovery_key_out: str | None, rk_str: str | None, db_op) -> None:
    """Write --recovery-key-out inside the pre-commit hook and unlink it cleanly on rollback."""
    rk_out_path = Path(recovery_key_out) if recovery_key_out else None
    wrote_rk_file = False

    def _before_commit():
        nonlocal wrote_rk_file
        if rk_out_path is not None and rk_str is not None:
            _write_exclusive_secret_file(rk_out_path, rk_str + "\n", "--recovery-key-out")
            wrote_rk_file = True

    try:
        db_op(_before_commit if rk_out_path is not None else None)
    except Exception:
        if wrote_rk_file and rk_out_path is not None:
            try:
                os.unlink(rk_out_path)
            except OSError:
                pass
        raise


def _handle_migrate_single_user(args, targets: dict, kdf_iters: int) -> tuple[int, dict]:
    vault_path: Path | None = targets["vault_path"]
    if vault_path is None or not vault_path.exists():
        raise CliError(EXIT_USAGE, f"Single-user vault file not found: {vault_path}")
    _reject_symlink(vault_path, "vault file")

    envelope = _parse_validated_envelope(vault_path.read_text(encoding="utf-8"), str(vault_path))
    password = _read_password_boundary(args)
    decrypted = _decrypt_legacy_vault_or_fail(envelope, password)
    has_rust_items = any(
        isinstance(it, dict) and isinstance(it.get("payload"), dict) and "kind" in it["payload"]
        for it in (decrypted.get("items") or [])
    )
    normalized_vault = normalize_legacy_vault_payload(decrypted)

    if not args.to_db:
        already_upgraded = (
            envelope.get("format") == CURRENT_VAULT_FORMAT
            and int(envelope.get("kdf", {}).get("iterations") or 0) >= kdf_iters
            and not has_rust_items
        )
        if already_upgraded:
            return EXIT_OK, {
                "ok": True,
                "mode": "migrate-in-place",
                "target": "single_user_file",
                "status": "already_migrated",
                "vault_path": str(vault_path),
            }

        backup_dir: Path = targets["backup_dir"]
        _reject_symlink(backup_dir, "backup directory")
        backup_dir.mkdir(parents=True, exist_ok=True)
        bak_path = _unique_backup_path(backup_dir, "vault.pre_migrate", ".bak")
        _write_bytes_atomically(bak_path, vault_path.read_bytes(), label="single-user backup")

        new_envelope, _, _ = encrypt_vault(normalized_vault, password=password, iterations=kdf_iters)
        _write_json_atomically(vault_path, new_envelope, label="vault.enc")
        return EXIT_OK, {
            "ok": True,
            "mode": "migrate-in-place",
            "target": "single_user_file",
            "status": "migrated",
            "vault_path": str(vault_path),
            "backup_path": str(bak_path),
            "kdf_iterations": kdf_iters,
            "item_count": len(normalized_vault.get("items", [])),
        }

    # --single-user --to-db --new-username
    new_username = args.new_username.strip()
    db = targets["db"]
    if db is None:
        raise CliError(EXIT_USAGE, "No target database resolved for --to-db")
    if db.exists() and db.find_users_by_lower(new_username):
        raise CliError(EXIT_CONFLICT, f"Target username already exists in database: {new_username}")

    mat = _prepare_zk_migration_artifacts(
        password, normalized_vault, kdf_iters, bool(args.enroll_recovery), args.recovery_key_out
    )

    backup_dir = targets["backup_dir"]
    _reject_symlink(backup_dir, "backup directory")
    backup_dir.mkdir(parents=True, exist_ok=True)
    vault_bak = _unique_backup_path(backup_dir, "vault.pre_migrate", ".bak")
    _write_bytes_atomically(vault_bak, vault_path.read_bytes(), label="single-user backup")
    db_bak = db.take_backup(backup_dir, username_hint=new_username) if db.exists() else None

    _execute_with_recovery_key_out(
        args.recovery_key_out,
        mat["rk_str"],
        lambda hook: db.insert_user_migrated(
            username=new_username,
            salt_b64=mat["new_salt_b64"],
            envelope_json=json.dumps(mat["new_envelope"]),
            auth_salt_b64=mat["auth_salt_b64"],
            auth_verifier=mat["auth_verifier"],
            account_id=mat["account_id"],
            recovery_generation=mat["rec_gen"],
            recovery_key_id=mat["rec_kid"],
            recovery_public_key=mat["rec_pub"],
            recovery_wrapper_json=mat["rec_wrap_json"],
            now_ts=time.time(),
            k_auth=mat["k_auth"],
            k_vault=mat["k_vault"],
            before_commit_hook=hook,
        ),
    )

    marker_path = Path(f"{vault_path}.migrated")
    _write_json_atomically(
        marker_path,
        {
            "migrated_at": int(time.time()),
            "username": new_username,
            "account_id": mat["account_id"],
            "backup_path": str(vault_bak),
        },
        label="vault migration marker",
    )
    return EXIT_OK, {
        "ok": True,
        "mode": "migrate-in-place",
        "target": "single_user_to_db",
        "status": "migrated",
        "username": new_username,
        "account_id": mat["account_id"],
        "migration_verified": 1,
        "kdf_iterations": kdf_iters,
        "recovery_enrolled": bool(args.enroll_recovery),
        "recovery_key_id": mat["rec_kid"],
        "backup_path": str(vault_bak),
        "db_backup_path": str(db_bak) if db_bak else None,
        "marker_path": str(marker_path),
    }


def _handle_migrate_in_place(args, targets: dict) -> tuple[int, dict]:
    kdf_iters = _validate_migrate_flags(args)
    if args.single_user:
        return _handle_migrate_single_user(args, targets, kdf_iters)

    db = targets["db"]
    if db is None or not db.exists():
        raise CliError(EXIT_USAGE, "Database target not found for --migrate-in-place")

    target_user = args.username.strip()
    matches = db.find_users_by_lower(target_user)
    if len(matches) > 1:
        raise CliError(EXIT_CONFLICT, f"Duplicate LOWER(username) collision for '{target_user}'")
    if len(matches) == 0:
        raise CliError(EXIT_USAGE, f"Target user not found: {target_user}")

    row = matches[0]
    state = classify_user_row(row)
    if state.is_zk:
        return EXIT_OK, {
            "ok": True,
            "mode": "migrate-in-place",
            "status": "already_migrated",
            "username": row["username"],
            "state": state.value,
            "account_id": row["account_id"],
            "recovery_key_id": row.get("recovery_key_id"),
            "migration_verified": int(row.get("migration_verified") or 0),
        }

    envelope = _parse_validated_envelope(row.get("envelope"), f"user '{row['username']}'")
    password = _read_password_boundary(args)
    decrypted = _decrypt_legacy_vault_or_fail(envelope, password)
    normalized_vault = normalize_legacy_vault_payload(decrypted)

    mat = _prepare_zk_migration_artifacts(
        password, normalized_vault, kdf_iters, bool(args.enroll_recovery), args.recovery_key_out
    )

    bak_path = db.take_backup(targets["backup_dir"], username_hint=row["username"])
    _execute_with_recovery_key_out(
        args.recovery_key_out,
        mat["rk_str"],
        lambda hook: db.update_user_migrated(
            username=row["username"],
            salt_b64=mat["new_salt_b64"],
            envelope_json=json.dumps(mat["new_envelope"]),
            auth_salt_b64=mat["auth_salt_b64"],
            auth_verifier=mat["auth_verifier"],
            account_id=mat["account_id"],
            recovery_generation=mat["rec_gen"],
            recovery_key_id=mat["rec_kid"],
            recovery_public_key=mat["rec_pub"],
            recovery_wrapper_json=mat["rec_wrap_json"],
            reset_totp=bool(args.reset_totp),
            now_ts=time.time(),
            k_auth=mat["k_auth"],
            k_vault=mat["k_vault"],
            before_commit_hook=hook,
        ),
    )

    return EXIT_OK, {
        "ok": True,
        "mode": "migrate-in-place",
        "status": "migrated",
        "username": row["username"],
        "previous_state": state.value,
        "state": RowState.ZK_MIGRATED.value,
        "account_id": mat["account_id"],
        "migration_verified": 1,
        "kdf_iterations": kdf_iters,
        "totp_reset": bool(args.reset_totp),
        "recovery_enrolled": bool(args.enroll_recovery),
        "recovery_key_id": mat["rec_kid"],
        "backup_path": str(bak_path),
    }


def _handle_archive_legacy(args, targets: dict) -> tuple[int, dict]:
    if not args.yes:
        raise CliError(EXIT_USAGE, "--archive-legacy requires --yes confirmation")
    if not args.username:
        raise CliError(EXIT_USAGE, "--archive-legacy requires --username USER")
    if bool(args.rename_to) == bool(args.delete_row):
        raise CliError(EXIT_USAGE, "--archive-legacy requires exactly one of --rename-to NEW_NAME or --delete-row")
    if args.rename_to:
        new_name = args.rename_to.strip()
        if not ARCHIVE_USERNAME_RE.match(new_name):
            raise CliError(EXIT_USAGE, "Invalid --rename-to username (must be 3-128 safe characters)")
    else:
        new_name = None

    db = targets["db"]
    if db is None or not db.exists():
        raise CliError(EXIT_USAGE, "Database target not found for --archive-legacy")

    target_user = args.username.strip()
    matches = db.find_users_by_lower(target_user)
    if len(matches) > 1:
        raise CliError(EXIT_CONFLICT, f"Duplicate LOWER(username) collision for '{target_user}'")
    if len(matches) == 0:
        raise CliError(EXIT_USAGE, f"Target user not found: {target_user}")

    row = matches[0]
    state = classify_user_row(row)
    if not state.is_legacy:
        raise CliError(
            EXIT_CONFLICT,
            f"Refusing to archive Zero-Knowledge account '{row['username']}' (state={state.value})",
        )

    bak_path = db.take_backup(targets["backup_dir"], username_hint=row["username"])
    db.archive_legacy_user(
        username=row["username"],
        rename_to=new_name,
        delete_row=bool(args.delete_row),
        now_ts=time.time(),
    )
    return EXIT_OK, {
        "ok": True,
        "mode": "archive-legacy",
        "action": "renamed" if new_name else "deleted",
        "username": row["username"],
        "renamed_to": new_name,
        "previous_state": state.value,
        "backup_path": str(bak_path),
    }


class _BoundaryArgumentParser(argparse.ArgumentParser):
    def error(self, message: str):
        raise CliError(EXIT_USAGE, message)


def _build_parser() -> _BoundaryArgumentParser:
    parser = _BoundaryArgumentParser(
        prog="python3 -m app.migrate_legacy",
        description="Au1Password Item #32 Zero-Knowledge Offline / Local Legacy Migration CLI",
    )
    parser.add_argument("--data-dir", help="Data directory containing au1password.db / vault.enc / config.json")
    parser.add_argument("--db-path", help="Explicit SQLite database file path")
    parser.add_argument("--database-url", help="PostgreSQL DSN (postgres:// or postgresql://)")
    parser.add_argument("--vault-path", help="Explicit single-user vault.enc path")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON (never contains secrets)")

    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--inspect", action="store_true", help="Read-only inventory of DB and/or vault.enc")
    mode_group.add_argument("--export-legacy", action="store_true", help="Passwordless export of encrypted legacy bundle")
    mode_group.add_argument("--migrate-in-place", action="store_true", help="Interactive/local ZK migration in place")
    mode_group.add_argument("--archive-legacy", action="store_true", help="Archive or remove confirmed legacy row")

    parser.add_argument("--username", help="Target multi-user account username")
    parser.add_argument("--all-legacy", action="store_true", help="Export all legacy accounts (--export-legacy)")
    parser.add_argument("--single-user", action="store_true", help="Target single-user vault.enc")
    parser.add_argument("--include-migrated", action="store_true", help="Include ZK accounts during --export-legacy")
    parser.add_argument("--out", help="Output file path (--export-legacy)")
    parser.add_argument("--out-dir", help="Output directory path (--export-legacy)")

    parser.add_argument("--to-db", action="store_true", help="Import single-user vault.enc into multi-user DB")
    parser.add_argument("--new-username", help="Username when importing --single-user with --to-db")
    parser.add_argument("--password-stdin", action="store_true", help="Read password from non-TTY stdin")
    parser.add_argument("--password-fd", type=int, default=None, help="Read password from open file descriptor N")
    parser.add_argument("--kdf-iterations", type=int, default=None, help="Target PBKDF2 iterations (default 600000)")
    parser.add_argument("--enroll-recovery", action="store_true", help="Enroll P-256 recovery key during migration")
    parser.add_argument("--recovery-key-out", help="Write au1rk1_ recovery key exclusively with 0o600 permissions")
    parser.add_argument("--reset-totp", action="store_true", help="Clear legacy totp_secret during --migrate-in-place")
    parser.add_argument("--backup-dir", help="Directory for pre-mutation backups")

    parser.add_argument("--rename-to", help="Archive legacy row by renaming username (--archive-legacy)")
    parser.add_argument("--delete-row", action="store_true", help="Delete legacy row (--archive-legacy)")
    parser.add_argument("--yes", action="store_true", help="Confirm destructive/mutating --archive-legacy action")
    return parser


def _emit_result(result: dict, as_json: bool) -> None:
    if as_json:
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
        return
    mode = result.get("mode")
    if mode == "inspect":
        db = result.get("database")
        if db:
            counts = db["counts"]
            sys.stdout.write(
                f"Database ({db['backend']}): {db['location']}\n"
                f"  Total users: {counts['total_users']} (legacy: {counts['legacy_total']})\n"
                f"  legacy_pre_zk={counts['legacy_pre_zk']} legacy_passwordful={counts['legacy_passwordful']} "
                f"legacy_partial={counts['legacy_partial']} zk_migrated={counts['zk_migrated']} zk_native={counts['zk_native']}\n"
            )
            if db["case_collisions"]:
                sys.stdout.write(f"  Case collisions: {db['case_collisions']}\n")
        su = result.get("single_user")
        if su:
            sys.stdout.write(
                f"Single-user vault: {su['path']} (format={su['envelope_format']}, "
                f"iterations={su['kdf_iterations']}, items={su['item_count']}, needs_upgrade={su['needs_upgrade']})\n"
            )
    else:
        sys.stdout.write(json.dumps(result) + "\n")


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in raw_argv
    try:
        _check_forbidden_password_flags(raw_argv)
        parser = _build_parser()
        args = parser.parse_args(raw_argv)
        wants_json = bool(args.json)
        targets = _resolve_targets(args)
        if args.inspect:
            code, payload = _handle_inspect(args, targets)
        elif args.export_legacy:
            code, payload = _handle_export_legacy(args, targets)
        elif args.migrate_in_place:
            code, payload = _handle_migrate_in_place(args, targets)
        elif args.archive_legacy:
            code, payload = _handle_archive_legacy(args, targets)
        else:
            raise CliError(EXIT_USAGE, "No mode specified")
        _emit_result(payload, wants_json)
        return code
    except CliError as exc:
        if wants_json:
            sys.stderr.write(json.dumps({"ok": False, "exit_code": exc.exit_code, "error": exc.message}) + "\n")
        else:
            sys.stderr.write(f"Error: {exc.message}\n")
        return exc.exit_code
    except Exception as exc:
        if wants_json:
            sys.stderr.write(json.dumps({"ok": False, "exit_code": EXIT_ERROR, "error": str(exc)}) + "\n")
        else:
            sys.stderr.write(f"Unexpected error: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
