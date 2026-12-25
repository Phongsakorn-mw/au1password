"""Cloud sync per account: what changed on which side, who wins, and when to push.

A vault is an opaque encrypted envelope here. Nothing in this module can open one, so a file
pulled from the cloud only replaces the stored vault after its owner's key has opened it.
"""

import copy
import hashlib
import json
import string
import sys
import threading
import time
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

LOCAL = "local"
MODES = ("auto", "periodic", "manual")
POLICIES = ("prompt", "cloud", "local")
KEEP_SNAPSHOTS = 10
PUSH_DELAY_SECONDS = 1.0
RETRY_SECONDS = (30, 60, 300, 900)
NEEDS_USER = {"auth_failed", "repo_missing", "remote_foreign", "remote_invalid", "remote_unreadable"}

ACCOUNT_DEFAULTS = {
    "active_provider": "github",
    "sync_mode": "auto",
    "conflict_policy": "prompt",
    "github": {"enabled": False, "token": "", "target_type": "repo", "repo": "", "branch": "main",
               "file_path": "vault.enc", "gist_id": ""},
    "gitlab": {"enabled": False, "server_url": "https://gitlab.com", "token": "", "project_id": "",
               "branch": "main", "file_path": "vault.enc"},
    "safehost": {"enabled": False, "endpoint_url": "", "auth_type": "bearer", "auth_token": ""},
}


class SyncError(Exception):
    def __init__(self, code, message, status=400, **details):
        super().__init__(message)
        self.code, self.status, self.details = code, status, details

    def payload(self):
        return {"error": str(self), "code": self.code, **self.details}


ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def account_key(username):
    """Folds only A-Z, like the users table. str.lower() would give a lookalike such as "mi\u212ae" the key of "mike"."""
    return f"user:{username.translate(ASCII_LOWER)}" if username else LOCAL


def file_revision(raw):
    """The id Git gives a file with these bytes, so it can be compared with GitHub's `sha`."""
    return hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()


def sync_target(settings):
    provider = settings.get("active_provider")
    cfg = settings.get(provider) or {}
    if provider == "github" and cfg.get("token"):
        if cfg.get("target_type") == "gist":
            return f"gist:{cfg['gist_id']}" if cfg.get("gist_id") else None
        return f"github:{cfg['repo']}:{cfg.get('branch')}:{cfg.get('file_path')}" if cfg.get("repo") else None
    if provider == "gitlab" and cfg.get("token") and cfg.get("project_id"):
        return f"gitlab:{cfg.get('server_url')}:{cfg['project_id']}:{cfg.get('branch')}:{cfg.get('file_path')}"
    if provider == "safehost" and cfg.get("endpoint_url"):
        return f"safehost:{cfg['endpoint_url']}"
    return "gdrive" if provider == "gdrive" and cfg.get("connected") else None


def _strict_json(raw):
    """Refuse what two JSON readers can understand differently: a field given twice, and numbers JSON does not have."""
    def fields(pairs):
        found = dict(pairs)
        if len(found) != len(pairs):
            raise ValueError("A field is given twice")
        return found

    def no_number(name):
        raise ValueError(f"{name} is not JSON")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=fields, parse_constant=no_number)
    except RecursionError as err:
        raise ValueError("Nested too deeply") from err


def _meta(envelope):
    """The unencrypted, unauthenticated numbers next to a vault. Good enough to describe it, not to trust it."""
    meta = envelope.get("meta") if isinstance(envelope.get("meta"), dict) else {}
    return {name: meta[name] if type(meta.get(name)) is int else None for name in ("item_count", "last_modified")}


def _provider_error(err):
    if isinstance(err, SyncError):
        return err
    if isinstance(err, urllib.error.HTTPError):
        if err.code == 401:
            return SyncError("auth_failed", "The cloud provider rejected the saved sign-in. Connect again.", 502)
        if err.code == 429 or (err.code == 403 and err.headers.get("X-RateLimit-Remaining") == "0"):
            return SyncError("rate_limited", "The cloud provider is limiting requests. Trying again later.", 502)
        if err.code in (403, 404):
            return SyncError("repo_missing", "The repository is gone or this sign-in can no longer write to it. Connect again.", 502)
        return SyncError("remote_unavailable", f"The cloud provider answered with an error ({err.code}).", 502)
    if isinstance(err, OSError):
        return SyncError("remote_unreachable", "The cloud provider cannot be reached.", 502)
    if isinstance(err, ValueError):
        return SyncError("remote_unavailable", str(err), 502)
    raise err


class SyncEngine:
    """All cloud sync state lives behind this class, keyed by account.

    read_remote(settings) returns the bytes of the cloud file, or None when there is none.
    write_remote(settings, raw, previous) stores raw, and must fail with a 409 or 422 HTTPError
    when the provider can tell that the file is no longer `previous`.
    github_token_ended(key, token) is called when an account's GitHub token was replaced or removed.
    """

    def __init__(self, *, db, transaction, db_lock, validate, etag, load_local, store_local,
                 load_local_settings, update_local_settings, read_remote, write_remote, github_token_ended, interval=900):
        self._db, self._transaction, self._db_lock = db, transaction, db_lock
        self._validate, self._etag = validate, etag
        self._load_local, self._store_local = load_local, store_local
        self._load_local_settings, self._update_local_settings = load_local_settings, update_local_settings
        self._read_remote, self._write_remote = read_remote, write_remote
        self._github_token_ended = github_token_ended
        self._interval = interval
        self._guard = threading.Lock()
        self._account_locks, self._busy_keys, self._offers = {}, set(), {}
        self._wake, self._due = threading.Condition(), {}

    def settings(self, key):
        return self._load_local_settings() if key == LOCAL else self._with_defaults(self._row(key)[0])

    def _settings_and_state(self, key):
        stored, state = self._row(key)
        return (self._load_local_settings() if key == LOCAL else self._with_defaults(stored)), state

    @staticmethod
    def _with_defaults(stored):
        merged = copy.deepcopy(ACCOUNT_DEFAULTS)
        for name, value in stored.items():
            merged[name] = {**merged[name], **value} if isinstance(merged.get(name), dict) else value
        return merged

    def update_settings(self, key, change):
        """Apply change(settings) atomically. Raising inside `change` stores nothing."""
        if key == LOCAL:
            before = self.settings(key)
            self._update_local_settings(change)
        else:
            with self._db_lock:
                before, settings = self.settings(key), self.settings(key)
                change(settings)
                self._write_row(key, config_json=settings)
        settings = self.settings(key)
        if sync_target(settings) != sync_target(before):
            self._update_state(key, last_error=None, conflict=None, cloud_newer=False)
            self._offers.pop(key, None)
        elif settings["conflict_policy"] != before["conflict_policy"]:
            self._update_state(key, conflict=None)
        old_token, new_token = (s.get("github", {}).get("token") for s in (before, settings))
        if old_token and old_token != new_token:
            self._github_token_ended(key, old_token)
        self.vault_changed(key)
        return settings

    def connect_github(self, key, token, repository, *, token_was_stored=False):
        def change(settings):
            if token_was_stored and settings["github"].get("token") != token:
                raise SyncError("not_connected", "GitHub was disconnected in the meantime. Connect again.", 409)
            settings["active_provider"] = "github"
            settings.setdefault("github", {}).update(
                enabled=True, target_type="repo", token=token, repo=repository["full_name"], branch=repository["default_branch"],
                login=repository["login"], html_url=repository["html_url"], file_path="vault.enc")
        self.update_settings(key, change)
        self._update_state(key, last_error=None, conflict=None)
        self.vault_changed(key)

    def disconnect(self, key):
        """Forget every provider: the page shows one connection, so none may stay usable behind it."""
        def change(settings):
            for provider in (settings[name] for name in ("github", "gitlab", "safehost") if name in settings):
                provider.update({name: "" for name in ("token", "auth_token", "repo", "gist_id", "project_id", "endpoint_url") if name in provider})
                provider["enabled"] = False
        self.update_settings(key, change)
        self._update_state(key, last_error=None, conflict=None, notice=None)

    def _row(self, key):
        with self._db() as conn:
            row = conn.execute("SELECT config_json, state_json FROM sync_accounts WHERE account_key = ?", (key,)).fetchone()
        return (json.loads(row[0] or "{}"), json.loads(row[1] or "{}")) if row else ({}, {})

    def _write_row(self, key, **columns):
        (column, value), = columns.items()
        with self._db() as conn:
            conn.execute(
                f"INSERT INTO sync_accounts (account_key, {column}, updated_at) VALUES (?, ?, ?) "
                f"ON CONFLICT (account_key) DO UPDATE SET {column} = EXCLUDED.{column}, updated_at = EXCLUDED.updated_at",
                (key, json.dumps(value), time.time()),
            )

    def _state(self, key):
        return self._row(key)[1]

    def _update_state(self, key, **changes):
        with self._db_lock:
            self._write_row(key, state_json={**self._state(key), **changes})

    @staticmethod
    def _base(settings, state):
        """The version both sides had after the last sync, as (cloud revision, local etag)."""
        if state.get("base_target") != sync_target(settings):
            return None, None
        return state.get("base_rev"), state.get("base_etag")

    def _synced(self, key, settings, revision, etag, text, **changes):
        with self._db_lock:
            self._write_row(key, base_envelope=json.loads(text))
        self._update_state(key, base_target=sync_target(settings), base_rev=revision, base_etag=etag,
                           last_sync_at=time.time(), conflict=None, last_error=None, cloud_newer=False, **changes)

    def _base_envelope(self, key):
        with self._db() as conn:
            row = conn.execute("SELECT base_envelope FROM sync_accounts WHERE account_key = ?", (key,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None

    def status(self, key):
        settings, state = self._settings_and_state(key)
        local = self._load_local(key)
        if not sync_target(settings):
            name = "disconnected"
        elif key in self._busy_keys:
            name = "syncing"
        elif state.get("conflict"):
            name = "conflict"
        elif state.get("last_error"):
            name = "error"
        elif state.get("cloud_newer"):
            name = "behind"
        elif local is None or self._etag(local) == self._base(settings, state)[1]:
            name = "synced"
        else:
            name = "pending"
        shown = {k: state.get(k) for k in ("last_sync_at", "last_push_at", "last_pull_at", "last_error", "conflict", "notice", "other_file")}
        return {"state": name, "interval_minutes": max(1, round(self._interval / 60)), **shown}

    def push(self, key, resolution=None):
        with self._exclusive(key):
            for last_try in (False, True):
                try:
                    return self._push(key, resolution)
                except urllib.error.HTTPError as err:
                    if err.code in (409, 422) and not last_try:
                        continue
                    raise

    def _push(self, key, resolution):
        if not sync_target(self.settings(key)):
            raise SyncError("not_connected", "Connect a cloud provider first.")
        local = self._load_local(key)
        if local is None:
            raise SyncError("no_vault", "There is no vault to sync yet.")
        self._update_state(key, last_attempt_at=time.time())
        settings, remote = self._fetch(key, local)
        base_rev, base_etag = self._base(settings, self._state(key))

        raw, etag = local.encode("utf-8"), self._etag(local)
        revision = file_revision(raw)
        now = time.time()
        if remote is not None and file_revision(remote) == revision:
            self._synced(key, settings, revision, etag, local)
            return {"action": "unchanged"}

        changes = {"last_push_at": now}
        if remote is not None and file_revision(remote) != base_rev:
            replaced = self._settle_push(settings, remote, local, etag == base_etag, resolution)
            if replaced:
                changes["notice"] = {"kind": "overwrote_cloud", "at": now, "snapshot_id": self._snapshot(key, replaced, "cloud")}
        result = self._write_remote(settings, raw, remote)
        self._synced(key, settings, revision, etag, local, **changes)
        return {**result, "overwrote_cloud": "notice" in changes}

    def _settle_push(self, settings, remote, local, local_is_clean, resolution):
        """Decide whether a cloud file this account did not write last may be replaced. Returns it if so."""
        try:
            envelope = self._parse(remote)
        except SyncError:
            if resolution != "local":
                raise
            return None
        if local_is_clean and resolution != "local":
            raise SyncError("remote_newer", "The cloud has a newer version. Pull it first.", 409)
        if (resolution or settings["conflict_policy"]) != "local":
            raise self._conflict(settings, envelope, local)
        return json.dumps(envelope)

    def _fetch(self, key, local):
        """Read the cloud file, first moving this account to a file of its own if another account's is in the way."""
        settings, state = self._settings_and_state(key)
        remote = self._read_remote(settings)
        base_rev, _ = self._base(settings, state)
        if remote is None or local is None or file_revision(remote) == base_rev or self._same_key(remote, local):
            return settings, remote
        provider = settings.get(settings["active_provider"]) or {}
        own = f"vault-{hashlib.sha256(key.encode()).hexdigest()[:8]}.enc"
        if base_rev or provider.get("file_path") in (None, own) or provider.get("target_type") == "gist":
            raise self._foreign()
        self.update_settings(key, lambda changed: changed[changed["active_provider"]].update(file_path=own))
        self._update_state(key, other_file=provider["file_path"])
        return self._fetch(key, local)

    def pull(self, key, resolution=None, check=None):
        """Fetch the cloud file and decide what to do with it. The stored vault is not touched here.

        check(envelope) raises ValueError when the vault inside does not open. Only a session whose key is held
        by the server can pass one. Everybody else opens the file and calls commit() or unreadable().
        """
        with self._exclusive(key):
            local = self._load_local(key)
            settings, remote = self._fetch(key, local)
            if remote is None:
                raise SyncError("remote_missing", "There is no vault in the cloud yet. Push first.", 409)
            envelope = self._parse(remote, check)
            return self._offer(key, settings, remote, envelope, local, resolution)

    def _offer(self, key, settings, remote, envelope, local, resolution):
        revision, remote_etag = file_revision(remote), self._etag(envelope)
        local_etag = self._etag(local) if local is not None else ""
        base_rev, base_etag = self._base(settings, self._state(key))
        now = time.time()
        if remote_etag == local_etag:
            self._synced(key, settings, revision, local_etag, local, last_pull_at=now)
            return {"status": "up_to_date"}
        clean = local is None or local_etag == base_etag
        mode, discards = "replace", False
        if not clean or self._older(envelope, local):
            if revision == base_rev and resolution != "cloud":
                return {"status": "kept_local", "reason": "cloud_unchanged"}
            choice = resolution or (settings["conflict_policy"] if sync_target(settings) else "cloud")
            if choice == "local":
                return {"status": "kept_local", "reason": "local_wins"}
            if choice not in ("merge", "cloud"):
                raise self._conflict(settings, envelope, local)
            mode, discards = ("merge", False) if choice == "merge" else ("replace", True)
        if local is not None and not self._same_key(remote, local):
            raise self._foreign()
        self._offers[key] = {"revision": revision, "etag": remote_etag, "text": remote.decode("utf-8"), "discards": discards}
        return {"status": "ready", "mode": mode, "envelope": envelope, "revision": revision,
                "base": self._base_envelope(key) if mode == "merge" and base_etag else None,
                "expected_etag": local_etag, "replaced_unpushed": discards}

    def commit(self, key, envelope, expected_etag, revision, check=None):
        """Store what the client made of the last pull, unless either side moved on since."""
        with self._exclusive(key):
            offer = self._offers.get(key)
            if not offer or offer["revision"] != revision:
                raise SyncError("stale_pull", "This pull is no longer current. Pull again.", 409)
            try:
                self._validate(envelope)
                if check:
                    check(envelope)
            except ValueError as err:
                raise SyncError("invalid_envelope", str(err))
            local = self._load_local(key)
            if local is not None and not self._same_key(json.dumps(envelope), local):
                raise self._foreign()
            taken_as_is = self._etag(envelope) == offer["etag"]
            text = offer["text"] if taken_as_is else json.dumps(envelope)
            now = time.time()
            notice = {}
            if not taken_as_is:
                self._snapshot(key, offer["text"], "cloud")
            if local is not None:
                snapshot_id = self._snapshot(key, local, "device")
                if offer["discards"]:
                    notice["notice"] = {"kind": "replaced_unpushed", "at": now, "snapshot_id": snapshot_id}
            if not self._store_local(key, text, expected_etag):
                raise SyncError("vault_changed", "The vault changed while pulling. Pull again.", 409)
            self._offers.pop(key, None)
            self._synced(key, self.settings(key), revision, offer["etag"], offer["text"], last_pull_at=now, **notice)
        self.vault_changed(key)
        return {"etag": self._etag(text), "replaced_unpushed": offer["discards"]}

    def unreadable(self, key, revision):
        """The client could not open the file of the last pull. The server cannot tell, because it has no key."""
        with self._exclusive(key):
            offer = self._offers.get(key)
            if offer and offer["revision"] == revision:
                del self._offers[key]
                raise SyncError("remote_unreadable", "The cloud file cannot be opened with this vault's key. Your vault was not changed.", 422)

    def _parse(self, raw, check=None):
        try:
            envelope = _strict_json(raw)
            self._validate(envelope)
            if check:
                check(envelope)
            return envelope
        except ValueError:
            raise SyncError("remote_invalid", "The cloud file is damaged or is not an Au1Password vault. Your vault was not changed.", 422)

    @staticmethod
    def _same_key(remote, local):
        """Whether a master password gives the same key for both. Damaged files count as the same, for _parse to refuse.

        The iteration count matters even when the vault opens: sign-in reads it from the stored file.
        """
        try:
            return json.loads(remote)["kdf"] == json.loads(local)["kdf"]
        except (ValueError, KeyError, TypeError, RecursionError):
            return True

    @staticmethod
    def _older(envelope, local):
        if local is None:
            return False
        remote_at, local_at = _meta(envelope)["last_modified"], _meta(json.loads(local))["last_modified"]
        return isinstance(remote_at, int) and isinstance(local_at, int) and remote_at < local_at

    @staticmethod
    def _foreign():
        return SyncError("remote_foreign", "The cloud file is locked with a different key. It belongs to another account "
                         "or an earlier master password. Nothing was changed.", 409)

    def _conflict(self, settings, envelope, local):
        details = {"cloud": _meta(envelope), "device": _meta(json.loads(local)), "policy": settings["conflict_policy"]}
        return SyncError("sync_conflict", "This device and the cloud both changed since the last sync.", 409, **details)

    def _snapshot(self, key, text, source):
        snapshot_id = self._etag(text)
        with self._db_lock, self._db() as conn, self._transaction(conn):
            conn.execute(
                "INSERT INTO vault_snapshots (account_key, id, created_at, source, item_count, envelope) VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (account_key, id) DO UPDATE SET created_at = EXCLUDED.created_at",
                (key, snapshot_id, time.time(), source, _meta(json.loads(text))["item_count"], text),
            )
            conn.execute(
                "DELETE FROM vault_snapshots WHERE account_key = ? AND id NOT IN "
                "(SELECT id FROM vault_snapshots WHERE account_key = ? ORDER BY created_at DESC LIMIT ?)",
                (key, key, KEEP_SNAPSHOTS),
            )
        return snapshot_id

    def snapshots(self, key):
        with self._db() as conn:
            rows = conn.execute("SELECT id, created_at, source, item_count FROM vault_snapshots WHERE account_key = ? "
                                "ORDER BY created_at DESC", (key,)).fetchall()
        return [{"id": r[0], "created_at": r[1], "source": r[2], "item_count": r[3]} for r in rows]

    def snapshot(self, key, snapshot_id):
        with self._db() as conn:
            row = conn.execute("SELECT envelope FROM vault_snapshots WHERE id = ? AND account_key = ?", (snapshot_id, key)).fetchone()
        return json.loads(row[0]) if row else None

    def restore(self, key, snapshot_id, expected_etag):
        """Put an earlier version back. The version it replaces becomes an earlier version."""
        with self._exclusive(key):
            envelope = self.snapshot(key, snapshot_id)
            if envelope is None:
                raise SyncError("version_missing", "That version is no longer kept.", 404)
            self._snapshot(key, self._load_local(key), "device")
            if not self._store_local(key, json.dumps(envelope), expected_etag):
                raise SyncError("vault_changed", "The vault changed meanwhile. Try again.", 409)
        self.vault_changed(key)
        return {"etag": self._etag(envelope)}

    def dismiss_notice(self, key):
        self._update_state(key, notice=None)

    def other_file(self, key):
        """The vault file found next to this account's own one, for its owner to open with that file's password."""
        path = self._state(key).get("other_file")
        settings = self.settings(key)
        if not path or not sync_target(settings):
            return None
        settings[settings["active_provider"]]["file_path"] = path
        try:
            raw = self._read_remote(settings)
        except Exception as err:
            raise _provider_error(err) from err
        return self._parse(raw) if raw is not None else None

    @contextmanager
    def _exclusive(self, key):
        with self._guard:
            lock = self._account_locks.setdefault(key, threading.Lock())
        with lock:
            self._busy_keys.add(key)
            try:
                yield
            except Exception as err:
                failure = _provider_error(err)
                self._record_failure(key, failure)
                self._look_at(key, time.time() + RETRY_SECONDS[0])
                raise failure from err
            finally:
                self._busy_keys.discard(key)

    def _record_failure(self, key, err):
        if err.code == "sync_conflict":
            self._update_state(key, conflict={"at": time.time(), **err.details}, last_error=None)
        elif err.code == "remote_newer":
            self._update_state(key, cloud_newer=True, last_error=None)
        elif err.code in NEEDS_USER or err.status >= 500:
            count = ((self._state(key).get("last_error") or {}).get("count") or 0) + 1
            self._update_state(key, last_error={"code": err.code, "message": str(err), "at": time.time(), "count": count})

    def start(self):
        threading.Thread(target=self._run, name="sync-worker", daemon=True).start()

    def vault_changed(self, key):
        """Call after every change to a vault or its sync settings: nothing else makes the worker look."""
        self._look_at(key, time.time() + PUSH_DELAY_SECONDS, changed=True)

    def _look_at(self, key, at, changed=False):
        """Have the worker decide at that time whether to push. A change does not wait for the retry of an earlier failure."""
        with self._wake:
            due, was_changed = self._due.get(key, (at, False))
            self._due[key] = (at if changed else min(due, at), changed or was_changed)
            self._wake.notify()

    def _run(self):
        """Look at every account once, for what an earlier run left unpushed. After that the database is left alone
        until something is due, because a hosted database only sleeps when nobody asks it anything."""
        while True:
            try:
                accounts = self._accounts()
                break
            except Exception as err:
                sys.stderr.write(f"[Sync] accounts cannot be read: {type(err).__name__}\n")
                time.sleep(60)
        for key in accounts:
            self._look_at(key, 0, changed=True)
        pool = ThreadPoolExecutor(4, thread_name_prefix="sync")
        while True:
            with self._wake:
                while not (ready := {key: changed for key, (at, changed) in self._due.items() if at <= time.time()}):
                    self._wake.wait(min(at for at, _ in self._due.values()) - time.time() if self._due else None)
                for key in ready:
                    del self._due[key]
            for key, changed in ready.items():
                pool.submit(self._push_if_due, key, changed)

    def _accounts(self):
        with self._db() as conn:
            return [row[0] for row in conn.execute("SELECT account_key FROM sync_accounts").fetchall()] + [LOCAL]

    def _push_if_due(self, key, changed):
        try:
            at = self._next_push(key, changed)
            if at is None:
                return
            if at <= time.time():
                self.push(key)
            else:
                self._look_at(key, at)
        except SyncError as err:
            sys.stderr.write(f"[Sync] background push: {err.code}\n")
        except Exception as err:
            sys.stderr.write(f"[Sync] background push failed: {type(err).__name__}\n")
            self._look_at(key, time.time() + RETRY_SECONDS[-1])

    def _next_push(self, key, changed):
        """When this account wants its next automatic push, or None while there is nothing to do before the next change."""
        settings, state = self._settings_and_state(key)
        provider = settings.get(settings.get("active_provider")) or {}
        if settings.get("sync_mode") not in ("auto", "periodic") or not provider.get("enabled") or sync_target(settings) in (None, "gdrive"):
            return None
        error = state.get("last_error") or {}
        if state.get("conflict") or error.get("code") in NEEDS_USER:
            return None
        local = self._load_local(key)
        if local is None or self._etag(local) == self._base(settings, state)[1]:
            return None
        if settings["sync_mode"] == "periodic":
            return (state.get("last_attempt_at") or 0) + self._interval
        if error and not changed:
            return error["at"] + RETRY_SECONDS[min(error["count"], len(RETRY_SECONDS)) - 1]
        return 0
