#!/usr/bin/env python3
"""In-memory GitHub for the sync tests. Serves the REST, git-blob and OAuth routes the app calls.

Import FakeGitHub from Python tests, or run this file to get a standalone process for browser
tests; it prints its base URL and exposes the same controls under /__admin/.
"""
import base64
import hashlib
import json
import re
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ONE_MB = 1024 * 1024


def git_blob_sha(raw: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()


class FakeGitHub:
    def __init__(self):
        self.lock = threading.RLock()
        self.tokens = {}      # token -> login
        self.oauth_codes = {}  # code -> login
        self.repos = {}       # "owner/name" -> {"private": bool, "files": {path: bytes}}
        self.guests = {}      # (full_name, login) -> whether this collaborator can write
        self.log = []         # every authenticated call: {login, method, path, status}
        self.fail_puts = []   # HTTP statuses returned by the next contents PUTs
        self.offline = False
        self.during = {}      # (method, path) -> function run once while that request is being answered
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def add_user(self, login: str) -> str:
        token = f"gho_{login}_{hashlib.sha256(login.encode()).hexdigest()[:20]}"
        with self.lock:
            self.tokens[token] = login
        return token

    def add_repo(self, full_name: str, private: bool = True):
        with self.lock:
            self.repos.setdefault(full_name, {"private": private, "files": {}})

    def invite(self, full_name: str, login: str, can_write: bool = True):
        with self.lock:
            self.guests[full_name, login] = can_write

    def read(self, full_name: str, path: str = "vault.enc"):
        with self.lock:
            return self.repos.get(full_name, {"files": {}})["files"].get(path)

    def write(self, full_name: str, raw: bytes, path: str = "vault.enc"):
        with self.lock:
            self.add_repo(full_name)
            self.repos[full_name]["files"][path] = raw

    def puts(self, full_name=None):
        with self.lock:
            return [e for e in self.log if e["method"] == "PUT" and e["status"] in (200, 201)
                    and (full_name is None or e["path"].startswith(f"/repos/{full_name}/"))]

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def _handler(fake):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status, payload, raw=False):
                body = payload if raw else json.dumps(payload).encode()
                login = getattr(self, "login", None)
                if login:
                    with fake.lock:
                        fake.log.append({"login": login, "method": self.command,
                                         "path": urllib.parse.urlparse(self.path).path, "status": status})
                self.send_response(status)
                self.send_header("Content-Type", "application/octet-stream" if raw else "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def body(self):
                return self.rfile.read(int(self.headers.get("Content-Length") or 0))

            def handle_any(self):
                url = urllib.parse.urlparse(self.path)
                if url.path.startswith("/__admin/"):
                    return self.admin(url)
                if fake.offline:
                    return self.reply(503, {"message": "Service unavailable"})
                if url.path == "/login/oauth/access_token":
                    form = dict(urllib.parse.parse_qsl(self.body().decode()))
                    login = fake.oauth_codes.pop(form.get("code"), None)
                    if not login:
                        return self.reply(200, {"error": "bad_verification_code"})
                    return self.reply(200, {"access_token": fake.add_user(login), "scope": "repo"})
                token = (self.headers.get("Authorization") or "").split(" ")[-1]
                self.login = fake.tokens.get(token)
                if not self.login:
                    return self.reply(401, {"message": "Bad credentials"})
                fake.during.pop((self.command, url.path), lambda: None)()
                if url.path == "/user":
                    return self.reply(200, {"login": self.login, "id": 1, "name": self.login})
                if url.path == "/user/repos" and self.command == "POST":
                    req = json.loads(self.body())
                    full = f"{self.login}/{req['name']}"
                    with fake.lock:
                        if full in fake.repos:
                            return self.reply(422, {"message": "Repository creation failed.",
                                                    "errors": [{"message": "name already exists on this account"}]})
                        fake.add_repo(full, bool(req.get("private")))
                    return self.reply(201, self.repo_json(full))
                m = re.match(r"^/repos/([^/]+/[^/]+)(/.*)?$", url.path)
                if not m or m[1] not in fake.repos or not (self.owns(m[1]) or (m[1], self.login) in fake.guests):
                    return self.reply(404, {"message": "Not Found"})
                full, rest = m[1], m[2] or ""
                if not rest:
                    return self.reply(200, self.repo_json(full))
                if rest.startswith("/git/blobs/"):
                    return self.git_blob(full, rest.rsplit("/", 1)[1])
                if rest.startswith("/contents/"):
                    return self.contents(full, urllib.parse.unquote(rest[len("/contents/"):]))
                return self.reply(404, {"message": "Not Found"})

            do_GET = do_PUT = do_POST = do_DELETE = do_PATCH = handle_any

            def owns(self, full):
                return full.split("/")[0] == self.login

            def repo_json(self, full):
                return {"full_name": full, "default_branch": "main", "private": fake.repos[full]["private"],
                        "html_url": f"https://github.com/{full}",
                        "permissions": {"pull": True, "push": self.owns(full) or fake.guests[full, self.login]}}

            def wants_raw(self):
                return "raw" in (self.headers.get("Accept") or "")

            def git_blob(self, full, sha):
                for raw in fake.repos[full]["files"].values():
                    if git_blob_sha(raw) == sha:
                        if self.wants_raw():
                            return self.reply(200, raw, raw=True)
                        return self.reply(200, {"sha": sha, "size": len(raw), "encoding": "base64",
                                                "content": base64.encodebytes(raw).decode()})
                return self.reply(404, {"message": "Not Found"})

            def contents(self, full, path):
                files = fake.repos[full]["files"]
                if self.command == "GET":
                    raw = files.get(path)
                    if raw is None:
                        return self.reply(404, {"message": "Not Found"})
                    if self.wants_raw():
                        return self.reply(200, raw, raw=True)
                    big = len(raw) > ONE_MB
                    return self.reply(200, {
                        "type": "file", "path": path, "size": len(raw), "sha": git_blob_sha(raw),
                        "encoding": "none" if big else "base64",
                        "content": "" if big else base64.encodebytes(raw).decode()})
                req = json.loads(self.body())
                with fake.lock:
                    if self.command == "PUT" and fake.fail_puts:
                        return self.reply(fake.fail_puts.pop(0), {"message": "Injected failure"})
                    current = files.get(path)
                    if current is not None and not req.get("sha"):
                        return self.reply(422, {"message": 'Invalid request.\n\n"sha" wasn\'t supplied.'})
                    if req.get("sha") and (current is None or git_blob_sha(current) != req["sha"]):
                        return self.reply(409, {"message": f"{path} does not match {req['sha']}"})
                    if self.command == "DELETE":
                        files.pop(path)
                        return self.reply(200, {"commit": {"sha": "d" * 40}, "content": None})
                    raw = base64.b64decode(req["content"])
                    files[path] = raw
                    return self.reply(200 if current is not None else 201, {
                        "content": {"path": path, "sha": git_blob_sha(raw), "size": len(raw)},
                        "commit": {"sha": hashlib.sha1(raw + str(time.time()).encode()).hexdigest()}})

            def admin(self, url):
                action, q = url.path[len("/__admin/"):], dict(urllib.parse.parse_qsl(url.query))
                raw = self.body()
                if action == "add-user":
                    return self.reply(200, {"token": fake.add_user(q["login"])})
                if action == "oauth-code":
                    fake.oauth_codes[q["code"]] = q["login"]
                    return self.reply(200, {})
                if action == "revoke-token":
                    for tok in [t for t, login in fake.tokens.items() if login == q["login"]]:
                        fake.tokens.pop(tok)
                    return self.reply(200, {})
                if action == "fail-puts":
                    fake.fail_puts = [int(q["status"])] * int(q["count"])
                    return self.reply(200, {})
                if action == "write":
                    fake.write(q["repo"], raw, q.get("path", "vault.enc"))
                    return self.reply(200, {})
                if action == "read":
                    found = fake.read(q["repo"], q.get("path", "vault.enc"))
                    return self.reply(200 if found is not None else 404, found or b"", raw=True)
                if action == "state":
                    return self.reply(200, {"puts": fake.puts(), "log": fake.log, "repos": {
                        name: {p: git_blob_sha(b) for p, b in r["files"].items()} for name, r in fake.repos.items()}})
                return self.reply(404, {"message": "unknown admin action"})

        return Handler


if __name__ == "__main__":
    print(FakeGitHub().url, flush=True)
    try:
        sys.stdin.read()
    except KeyboardInterrupt:
        pass
