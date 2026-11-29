#!/usr/bin/env python3
"""
Au1Password WP3 QA Suite: Sync Endpoints, Multi-User Isolation, SSRF, Auth Callers & Au1Send Security/Scale
"""
import base64
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))


def _http_raw(url, method="GET", body_bytes=None, headers=None):
    hdrs = dict(headers or {})
    req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, raw
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", errors="replace")
        return he.code, raw


def _http_json(url, method="GET", payload=None, headers=None):
    hdrs = {"Content-Type": "application/json"} if payload is not None else {}
    if headers:
        hdrs.update(headers)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    st, raw = _http_raw(url, method=method, body_bytes=data, headers=hdrs)
    try:
        return st, json.loads(raw) if raw else {}
    except Exception:
        return st, {"raw": raw}


def _start_isolated_server():
    data_dir = tempfile.mkdtemp(prefix="au1_wp3_")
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
    for _ in range(50):
        try:
            st, _ = _http_json(f"{base_url}/api/vault/status")
            if st == 200:
                return proc, base_url, data_dir
        except Exception:
            time.sleep(0.1)
    proc.terminate()
    shutil.rmtree(data_dir, ignore_errors=True)
    raise RuntimeError("Isolated WP3 test server did not become ready")


def _stop_isolated_server(proc, data_dir):
    if proc:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()
    shutil.rmtree(data_dir, ignore_errors=True)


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

    print("\n\033[1;36m=== WP3 Sync, Multi-User, SSRF & Au1Send QA Tests ===\033[0m")

    proc, base_url, data_dir = _start_isolated_server()
    try:
        # Setup single-user session for sync/config tests
        st, init_res = _http_json(f"{base_url}/api/vault/init", "POST", {"password": "Wp3MasterPass!2026"})
        assert st == 200 and init_res.get("token"), f"Init failed: {st} {init_res}"
        token = init_res["token"]
        auth_hdr = {"Authorization": f"Bearer {token}"}

        # Test 1: Sync endpoints (/api/sync/provider/select, /api/sync/config, /api/sync/test) & persistence
        try:
            st_sel, res_sel = _http_json(
                f"{base_url}/api/sync/provider/select",
                "POST",
                {"provider": "safehost"},
                auth_hdr,
            )
            assert st_sel == 200 and res_sel.get("success") is True, f"select failed: {st_sel} {res_sel}"
            assert res_sel.get("active_provider") == "safehost"

            st_cfg, res_cfg = _http_json(
                f"{base_url}/api/sync/config",
                "POST",
                {
                    "provider": "safehost",
                    "enabled": True,
                    "config": {
                        "endpoint_url": "https://vault.example.com/vault.enc",
                        "auth_type": "bearer",
                        "auth_token": "sh-real-secret-token-xyz",
                    },
                },
                auth_hdr,
            )
            assert st_cfg == 200 and res_cfg.get("success") is True, f"sync config failed: {st_cfg} {res_cfg}"

            st_test, res_test = _http_json(
                f"{base_url}/api/sync/test",
                "POST",
                {"provider": "safehost"},
                auth_hdr,
            )
            assert st_test == 200 and res_test.get("success") is True, f"sync test failed: {st_test} {res_test}"

            # Check persisted config.json directly & via GET /api/sync/providers
            cfg_file = Path(data_dir) / "config.json"
            assert cfg_file.exists(), "config.json not written"
            disk_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
            assert disk_cfg["sync"]["active_provider"] == "safehost"
            assert disk_cfg["sync"]["safehost"]["endpoint_url"] == "https://vault.example.com/vault.enc"
            assert disk_cfg["sync"]["safehost"]["auth_token"] == "sh-real-secret-token-xyz"

            # Restart server to verify load_config() preserves "sync" across restarts
            _stop_isolated_server(proc, "/tmp/nonexistent_noop_wp3")
            proc = None
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                new_port = s.getsockname()[1]
            env2 = os.environ.copy()
            env2["AU1_DATA_DIR"] = data_dir
            env2["PORT"] = str(new_port)
            proc = subprocess.Popen(
                [sys.executable, str(ROOT_DIR / "app" / "server.py"), "--headless"],
                env=env2,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            base_url = f"http://127.0.0.1:{new_port}"
            for _ in range(50):
                try:
                    if _http_json(f"{base_url}/api/vault/status")[0] == 200:
                        break
                except Exception:
                    time.sleep(0.1)

            st_u, res_u = _http_json(f"{base_url}/api/vault/unlock", "POST", {"password": "Wp3MasterPass!2026"})
            assert st_u == 200 and res_u.get("token"), f"Unlock after restart failed: {st_u} {res_u}"
            token = res_u["token"]
            auth_hdr = {"Authorization": f"Bearer {token}"}

            st_p, res_p = _http_json(f"{base_url}/api/sync/providers", "GET", None, auth_hdr)
            assert st_p == 200 and res_p.get("active_provider") == "safehost", f"Sync config did not persist across restart: {res_p}"
            assert res_p["providers"]["safehost"]["endpoint_url"] == "https://vault.example.com/vault.enc"
            assert res_p["providers"]["safehost"]["has_token"] is True

            log_test("Sync Endpoints & Config Persistence: select/config/test succeed and persist across restart", True)
        except Exception as e:
            log_test("Sync Endpoints & Config Persistence", False, str(e))

        # Test 2: Masked/omitted secret preservation ("***", "••••", "")
        try:
            for masked in ("***", "••••••••", ""):
                st_m, _ = _http_json(
                    f"{base_url}/api/sync/config",
                    "POST",
                    {
                        "provider": "safehost",
                        "config": {
                            "endpoint_url": "https://vault2.example.com/vault.enc",
                            "auth_token": masked,
                        },
                    },
                    auth_hdr,
                )
                assert st_m == 200, f"Update with masked={masked!r} failed: {st_m}"
                disk_cfg = json.loads((Path(data_dir) / "config.json").read_text(encoding="utf-8"))
                assert disk_cfg["sync"]["safehost"]["auth_token"] == "sh-real-secret-token-xyz", (
                    f"Secret wiped by {masked!r}: got {disk_cfg['sync']['safehost']['auth_token']!r}"
                )
            log_test("Config Secret Preservation: '***', '••••', and '' do not wipe stored secrets", True)
        except Exception as e:
            log_test("Config Secret Preservation", False, str(e))

        # Test 3: Consumed one-view sends release in-memory capacity
        try:
            send_ids = []
            for i in range(100):
                st_create, create_res = _http_json(
                    f"{base_url}/api/send/create",
                    "POST",
                    {"ciphertext": f"capacity-test-{i}", "expires_secs": 60, "max_views": 1},
                )
                assert st_create == 200 and create_res.get("send_id"), (
                    f"Send {i + 1} failed before reaching capacity: {st_create} {create_res}"
                )
                send_ids.append(create_res["send_id"])

            for send_id in send_ids:
                st_consume, consume_res = _http_json(f"{base_url}/api/send/{send_id}")
                assert st_consume == 200 and consume_res.get("views_left") == 0, (
                    f"Consuming one-view send {send_id} failed: {st_consume} {consume_res}"
                )

            st_after, after_res = _http_json(
                f"{base_url}/api/send/create",
                "POST",
                {"ciphertext": "capacity-test-after-consume", "expires_secs": 60, "max_views": 1},
            )
            assert st_after == 200 and after_res.get("send_id"), (
                f"Creation after consuming 100 sends was blocked: {st_after} {after_res}"
            )
            log_test("Au1Send Capacity: consumed one-view sends free capacity for new sends", True)
        except Exception as e:
            log_test("Au1Send Capacity: consumed one-view sends free capacity", False, str(e))

        # Test 4: Malformed Content-Length and malformed JSON return 400 (never 500)
        try:
            parsed_port = int(base_url.rsplit(":", 1)[1])
            for bad_cl in ("abc", "-5"):
                with socket.create_connection(("127.0.0.1", parsed_port), timeout=5) as sock:
                    raw_req = (
                        f"POST /api/sync/provider/select HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{parsed_port}\r\n"
                        f"Authorization: Bearer {token}\r\n"
                        f"Content-Length: {bad_cl}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    sock.sendall(raw_req)
                    resp_raw = sock.recv(4096).decode("utf-8", errors="replace")
                status_line = resp_raw.splitlines()[0] if resp_raw else ""
                assert " 400 " in status_line, f"Content-Length={bad_cl!r} returned {status_line!r}, expected 400"

            # Malformed JSON body -> 400
            st_bad_json, _ = _http_raw(
                f"{base_url}/api/sync/config",
                method="POST",
                body_bytes=b"{not-valid-json",
                headers={**auth_hdr, "Content-Type": "application/json"},
            )
            assert st_bad_json == 400, f"Malformed JSON returned {st_bad_json}, expected 400"

            # Oversized Content-Length -> 413
            with socket.create_connection(("127.0.0.1", parsed_port), timeout=5) as sock:
                raw_req = (
                    f"POST /api/sync/config HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{parsed_port}\r\n"
                    f"Authorization: Bearer {token}\r\n"
                    f"Content-Length: {11 * 1024 * 1024}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                sock.sendall(raw_req)
                resp_raw = sock.recv(4096).decode("utf-8", errors="replace")
            status_line = resp_raw.splitlines()[0] if resp_raw else ""
            assert " 413 " in status_line, f"Oversized Content-Length returned {status_line!r}, expected 413"

            log_test("Request Body Parsing: malformed Content-Length/JSON -> 400, oversized -> 413", True)
        except Exception as e:
            log_test("Request Body Parsing: 400/413 enforcement", False, str(e))

        # Test 5: SSRF Rejection on safehost/gitlab URLs
        try:
            ssrf_urls = [
                "http://169.254.169.254/latest/meta-data/",
                "https://169.254.169.254/latest/meta-data/",
                "https://10.0.0.1/vault.enc",
                "https://172.16.0.5/vault.enc",
                "https://192.168.1.10/vault.enc",
                "http://127.0.0.1:8765/api/vault/status",
                "https://127.0.0.1/vault.enc",
                "https://localhost/vault.enc",
                "https://[::1]/vault.enc",
                "https://[::ffff:169.254.169.254]/vault.enc",
                "http://vault.example.com/vault.enc",
                "file:///etc/passwd",
            ]
            for bad_url in ssrf_urls:
                st_sh, _ = _http_json(
                    f"{base_url}/api/sync/config",
                    "POST",
                    {"provider": "safehost", "config": {"endpoint_url": bad_url}},
                    auth_hdr,
                )
                assert st_sh == 400, f"SSRF safehost URL {bad_url!r} was not rejected with 400 (got {st_sh})"

                st_gl, _ = _http_json(
                    f"{base_url}/api/sync/config",
                    "POST",
                    {"provider": "gitlab", "config": {"server_url": bad_url}},
                    auth_hdr,
                )
                assert st_gl == 400, f"SSRF gitlab URL {bad_url!r} was not rejected with 400 (got {st_gl})"

                st_cfg_api, _ = _http_json(
                    f"{base_url}/api/config",
                    "POST",
                    {"sync": {"safehost": {"endpoint_url": bad_url}}},
                    auth_hdr,
                )
                assert st_cfg_api == 400, f"SSRF /api/config URL {bad_url!r} was not rejected with 400 (got {st_cfg_api})"

            log_test("SSRF Defense: Reject metadata, private, loopback, and non-HTTPS sync URLs (400)", True)
        except Exception as e:
            log_test("SSRF Defense: Reject metadata/private/loopback URLs", False, str(e))

        # Test 6: Non-string sync URLs return clean client errors
        try:
            for field, provider in (("server_url", "gitlab"), ("endpoint_url", "safehost")):
                for bad_value in (123, 0, False, [], {}):
                    st_sync, sync_res = _http_json(
                        f"{base_url}/api/sync/config",
                        "POST",
                        {"provider": provider, "config": {field: bad_value}},
                        auth_hdr,
                    )
                    assert st_sync == 400 and "error" in sync_res, (
                        f"/api/sync/config accepted {field}={bad_value!r}: {st_sync} {sync_res}"
                    )

                    st_config, config_res = _http_json(
                        f"{base_url}/api/config",
                        "POST",
                        {"sync": {provider: {field: bad_value}}},
                        auth_hdr,
                    )
                    assert st_config == 400 and "error" in config_res, (
                        f"/api/config accepted {field}={bad_value!r}: {st_config} {config_res}"
                    )
                    assert "must be a string" in sync_res["error"]
                    assert "must be a string" in config_res["error"]
            log_test("Sync URL Types: non-string GitLab and SafeHost URLs return clean 400 errors", True)
        except Exception as e:
            log_test("Sync URL Types: non-string URLs return clean 400 errors", False, str(e))

        # Test 7: Multi-User /api/vault/import & /api/sync/pull isolation
        try:
            st_a, reg_a = _http_json(f"{base_url}/api/auth/register", "POST", {"username": "wp3_alice", "password": "AlicePass!123"})
            st_b, reg_b = _http_json(f"{base_url}/api/auth/register", "POST", {"username": "wp3_bob", "password": "BobPass!456"})
            assert st_a == 200 and st_b == 200
            tok_a = reg_a["session_token"]
            tok_b = reg_b["session_token"]

            # Save an item in single-user session, then import into Bob
            _http_json(f"{base_url}/api/vault/items", "POST", {"items": [{"id": "su-1", "title": "SingleUserItem"}]}, auth_hdr)
            _http_json(f"{base_url}/api/vault/items", "POST", {"items": [{"id": "alice-1", "title": "AliceItem"}]}, {"Authorization": f"Bearer {tok_a}"})

            st_imp, imp_res = _http_json(
                f"{base_url}/api/vault/import",
                "POST",
                {"items": [{"title": "BobImportedItem", "username": "bob@imp", "password": "pw"}]},
                {"Authorization": f"Bearer {tok_b}"},
            )
            assert st_imp == 200 and imp_res.get("imported_count") == 1, f"Import failed: {st_imp} {imp_res}"

            _, bob_items_res = _http_json(f"{base_url}/api/vault/items", "GET", None, {"Authorization": f"Bearer {tok_b}"})
            _, alice_items_res = _http_json(f"{base_url}/api/vault/items", "GET", None, {"Authorization": f"Bearer {tok_a}"})
            _, su_items_res = _http_json(f"{base_url}/api/vault/items", "GET", None, auth_hdr)

            assert [i["title"] for i in bob_items_res["items"]] == ["BobImportedItem"]
            assert [i["title"] for i in alice_items_res["items"]] == ["AliceItem"]
            assert [i["title"] for i in su_items_res["items"]] == ["SingleUserItem"]

            # Test /api/sync/pull isolation via in-process app.server handler with mocked sync_pull_active
            import app.server as srv
            bob_sess = srv.active_sessions.get(tok_b)
            # Note: server runs in subprocess, so let's test in-process handler isolation directly!
            with tempfile.TemporaryDirectory() as iso_tmp:
                orig_data_dir = srv.DEFAULT_DATA_DIR
                orig_cfg_path = srv.DEFAULT_CONFIG_PATH
                orig_db_path = srv.DB_PATH
                orig_vault_path = srv.DEFAULT_VAULT_PATH
                orig_db_init = srv._db_initialized
                orig_pull = srv.sync_pull_active
                try:
                    srv.DEFAULT_DATA_DIR = Path(iso_tmp)
                    srv.DEFAULT_CONFIG_PATH = Path(iso_tmp) / "config.json"
                    srv.DB_PATH = Path(iso_tmp) / "au1password.db"
                    srv.DEFAULT_VAULT_PATH = Path(iso_tmp) / "vault.enc"
                    srv._db_initialized = False
                    srv.save_config({
                        **srv.DEFAULT_CONFIG,
                        "vault": {**srv.DEFAULT_CONFIG["vault"], "file_path": str(srv.DEFAULT_VAULT_PATH)},
                    })
                    srv.init_db(force=True)

                    # Prepare global single-user vault on disk + current_session
                    su_vault = {"version": 1, "items": [{"id": "g1", "title": "GlobalOnly"}], "folders": ["Personal"]}
                    su_env, su_key, su_salt = srv.encrypt_vault(su_vault, password="GlobalPass!1", iterations=10000)
                    srv.write_envelope_atomically(srv.DEFAULT_VAULT_PATH, su_env, backup=False)

                    # User A and User B in active_sessions + DB
                    ua_vault = {"version": 1, "items": [{"id": "a1", "title": "AliceBefore"}], "folders": ["Personal"]}
                    ua_env, ua_key, ua_salt = srv.encrypt_vault(ua_vault, password="AlicePass!1", iterations=10000)
                    ub_vault = {"version": 1, "items": [{"id": "b1", "title": "BobBefore"}], "folders": ["Personal"]}
                    ub_env, ub_key, ub_salt = srv.encrypt_vault(ub_vault, password="BobPass!1", iterations=10000)

                    with srv.get_db() as conn:
                        conn.execute(
                            "INSERT INTO users (username, salt, envelope, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                            ("iso_alice", ua_salt, json.dumps(ua_env), time.time(), time.time()),
                        )
                        conn.execute(
                            "INSERT INTO users (username, salt, envelope, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                            ("iso_bob", ub_salt, json.dumps(ub_env), time.time(), time.time()),
                        )

                    # Pulled vault encrypted for Bob's key
                    pulled_bob_vault = {"version": 1, "items": [{"id": "b2", "title": "BobPulledRemote"}], "folders": ["Personal"]}
                    pulled_env, _, _ = srv.encrypt_vault(pulled_bob_vault, key=ub_key, salt=ub_salt, iterations=10000)

                    def fake_pull(cfg, vp):
                        srv.write_envelope_atomically(vp, pulled_env, backup=False)
                        return pulled_env, "SafeHost"

                    srv.sync_pull_active = fake_pull
                    tok_iso_a = "tok_iso_a_" + "x" * 16
                    tok_iso_b = "tok_iso_b_" + "y" * 16
                    tok_iso_su = "tok_iso_su_" + "z" * 16

                    with srv.state_lock:
                        srv.active_sessions[tok_iso_a] = {
                            "username": "iso_alice", "unlocked": True, "derived_key": ua_key,
                            "salt": ua_salt, "vault": ua_vault, "session_token": tok_iso_a, "token_created_at": time.time(),
                        }
                        srv.active_sessions[tok_iso_b] = {
                            "username": "iso_bob", "unlocked": True, "derived_key": ub_key,
                            "salt": ub_salt, "vault": ub_vault, "session_token": tok_iso_b, "token_created_at": time.time(),
                        }
                        srv.current_session.update({
                            "username": None, "unlocked": True, "derived_key": su_key,
                            "salt": su_salt, "vault": su_vault, "session_token": tok_iso_su, "token_created_at": time.time(),
                        })

                    # Invoke _handle_post directly on handler instance without socket
                    handler = srv.Au1RequestHandler.__new__(srv.Au1RequestHandler)
                    handler.headers = {"Authorization": f"Bearer {tok_iso_b}", "Host": "127.0.0.1:8765"}
                    handler._cached_json_body = {}
                    responses = []
                    handler._send_json = lambda data, status=200, origin=None: responses.append((status, data))
                    handler._handle_post(srv.urllib.parse.urlparse("/api/sync/pull"), {}, None)

                    assert responses and responses[0][0] == 200, f"In-process pull failed: {responses}"
                    assert responses[0][1].get("unlocked_updated") is True
                    assert [i["title"] for i in srv.active_sessions[tok_iso_b]["vault"]["items"]] == ["BobPulledRemote"]
                    assert [i["title"] for i in srv.active_sessions[tok_iso_a]["vault"]["items"]] == ["AliceBefore"]
                    assert [i["title"] for i in srv.current_session["vault"]["items"]] == ["GlobalOnly"]
                    disk_su_after = json.loads(srv.DEFAULT_VAULT_PATH.read_text(encoding="utf-8"))
                    dec_su, _, _ = srv.decrypt_vault(disk_su_after, key=su_key)
                    assert [i["title"] for i in dec_su["items"]] == ["GlobalOnly"], "Multi-user pull overwrote global vault.enc!"
                finally:
                    srv.DEFAULT_DATA_DIR = orig_data_dir
                    srv.DEFAULT_CONFIG_PATH = orig_cfg_path
                    srv.DB_PATH = orig_db_path
                    srv.DEFAULT_VAULT_PATH = orig_vault_path
                    srv._db_initialized = orig_db_init
                    srv.sync_pull_active = orig_pull

            log_test("Multi-User Isolation: /api/vault/import and /api/sync/pull isolate user vaults & global vault", True)
        except Exception as e:
            log_test("Multi-User Isolation: /api/vault/import & /api/sync/pull", False, str(e))

        # Test 8: Au1Send Viewer XSS & URL Scheme Validation (via live HTTP + Node JS execution)
        try:
            st_v, viewer_html = _http_raw(f"{base_url}/send/wp3-xss-test")
            assert st_v == 200, f"GET /send/... returned {st_v}"
            m = re.search(r"<script>([\s\S]*?)</script>", viewer_html)
            assert m, "Could not locate script block in send_viewer_html"
            viewer_js = m.group(1).replace("decryptPayload();", "")

            node_script = """
            const vm = require("vm");
            const elements = {};
            function makeEl(id) {
              return { id, style: {}, textContent: "", innerHTML: "", listeners: {},
                addEventListener(ev, fn) { this.listeners[ev] = fn; },
                querySelectorAll: () => [] };
            }
            ["structuredFields", "structuredView", "loading", "contentBox", "errorBox", "burnNotice", "plainTextView", "secretText", "btnCopyText"].forEach(id => {
              elements[id] = makeEl(id);
            });
            const ctx = {
              window: { location: { hash: "", pathname: "/send/x" }, crypto: { subtle: {} } },
              document: { getElementById: (id) => elements[id] || (elements[id] = makeEl(id)), createElement: () => makeEl("a"), body: { appendChild(){}, removeChild(){} } },
              URL, URLSearchParams, TextDecoder, atob: (s) => Buffer.from(s, "base64").toString("binary"),
              navigator: { clipboard: { writeText() {} } },
              setTimeout, localStorage: { setItem() {} },
              fetch: async () => ({ ok: false, json: async () => ({}) })
            };
            vm.createContext(ctx);
            vm.runInContext(process.argv[1], ctx);

            const esc = ctx.escapeAttr(`a&b<c>d"e'f`);
            if (esc !== "a&amp;b&lt;c&gt;d&quot;e&#39;f") {
              throw new Error("escapeAttr mismatch: " + esc);
            }

            ctx.renderStructuredItem({
              title: `<img src=x onerror=alert(1)>`,
              username: `u');alert(1);//"'><`,
              password: `p');alert(2);//"'><`,
              url: `javascript:alert(1)`,
              notes: `<b>note</b>`
            });
            const htmlBad = elements.structuredFields.innerHTML;
            if (htmlBad.includes("onclick=")) {
              throw new Error("Found inline onclick in rendered structured item: " + htmlBad);
            }
            if (htmlBad.toLowerCase().includes("javascript:alert(1)") && htmlBad.includes("<a ")) {
              throw new Error("Rendered clickable <a href> for javascript: URI!");
            }
            if (htmlBad.includes("<img ") || htmlBad.includes("<b>note</b>")) {
              throw new Error("Unescaped HTML tag in rendered output!");
            }

            ctx.renderStructuredItem({
              title: "Valid",
              url: "https://example.com/login?a=1&b='2'"
            });
            const htmlGood = elements.structuredFields.innerHTML;
            if (!htmlGood.includes('<a class="btn-mini" href="https://example.com/login?a=1&amp;b=&#39;2&#39;"') &&
                !htmlGood.includes('<a class="btn-mini" href="https://example.com/login?a=1&amp;b=%272%27"')) {
              throw new Error("Valid https URL link missing or improperly escaped: " + htmlGood);
            }
            console.log("OK_XSS");
            """
            res_node = subprocess.run(
                ["node", "-e", node_script, viewer_js],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert res_node.returncode == 0 and "OK_XSS" in res_node.stdout, (
                f"Au1Send XSS check failed: stdout={res_node.stdout!r} stderr={res_node.stderr!r}"
            )
            log_test("Au1Send Security: escapeAttr escapes &<>\"', no inline onclick, javascript: URL blocked", True)
        except Exception as e:
            log_test("Au1Send Security: XSS & URL validation", False, str(e))

        # Test 9: app/index.html Auth Headers & Chunked Base64 Scale (>= 1.5 MB)
        try:
            index_html = (ROOT_DIR / "app" / "index.html").read_text(encoding="utf-8")
            assert "String.fromCharCode(..." not in index_html, "Found spread String.fromCharCode(... in app/index.html!"
            assert "uint8ToBase64" in index_html, "Missing chunked uint8ToBase64 helper in app/index.html"

            # Verify every /api/config, /api/sync/*, /api/gdrive/* fetch in app/index.html uses getAuthHeaders
            bad_callers = []
            for m_fetch in re.finditer(r'fetch\(\s*["\'](/api/(?:config|sync/[^"\']+|gdrive/[^"\']+))["\']([^)]*)\)', index_html):
                ep = m_fetch.group(1)
                args_tail = m_fetch.group(2)
                if "getAuthHeaders" not in args_tail:
                    bad_callers.append(ep)
            assert not bad_callers, f"Unauthenticated fetch callers in app/index.html: {bad_callers}"

            # Extract uint8ToBase64 and run on 1.5 MB buffer in Node
            m_b64 = re.search(r"(function uint8ToBase64\s*\([^)]*\)\s*\{[\s\S]*?\n  \})", index_html)
            assert m_b64, "Could not extract uint8ToBase64 function from app/index.html"
            b64_fn_code = m_b64.group(1)
            scale_js = f"""
            {b64_fn_code}
            const size = 1572864; // 1.5 MB
            const buf = new Uint8Array(size);
            for (let i = 0; i < size; i++) buf[i] = (i * 31) & 0xff;
            const b64 = uint8ToBase64(buf);
            const expected = Buffer.from(buf).toString("base64");
            if (b64 !== expected) throw new Error("Base64 mismatch on 1.5MB buffer");
            console.log("OK_B64:" + b64.length);
            """
            res_b64 = subprocess.run(["node", "-e", scale_js], capture_output=True, text=True, timeout=10)
            assert res_b64.returncode == 0 and "OK_B64:" in res_b64.stdout, (
                f"Chunked Base64 scale test failed: {res_b64.stderr}"
            )
            log_test("Frontend Auth & Scale: all config/sync/gdrive fetches use getAuthHeaders + 1.5MB chunked Base64", True)
        except Exception as e:
            log_test("Frontend Auth & Scale", False, str(e))

        # Test 10: Concurrent save_config() / load_config() atomicity (zero JSON corruption)
        try:
            import app.server as srv
            with tempfile.TemporaryDirectory() as cfg_tmp:
                orig_cfg_path = srv.DEFAULT_CONFIG_PATH
                try:
                    srv.DEFAULT_CONFIG_PATH = Path(cfg_tmp) / "config.json"
                    errs_thr = []

                    def worker(idx):
                        try:
                            for j in range(15):
                                c = srv.load_config()
                                c["sync"]["safehost"]["endpoint_url"] = f"https://vault-{idx}-{j}.example.com"
                                srv.save_config(c)
                                loaded = srv.load_config()
                                assert "sync" in loaded and "vault" in loaded
                        except Exception as ex:
                            errs_thr.append(ex)

                    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join(timeout=15)
                    assert not errs_thr, f"Concurrent config errors: {errs_thr}"
                    final_cfg = json.loads(srv.DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
                    assert "sync" in final_cfg and "safehost" in final_cfg["sync"]
                    leftover_tmps = [p for p in Path(cfg_tmp).iterdir() if p.name.startswith(".config_")]
                    assert not leftover_tmps, f"Leftover temp files: {leftover_tmps}"
                finally:
                    srv.DEFAULT_CONFIG_PATH = orig_cfg_path
            log_test("Atomic Config Persistence: concurrent load_config/save_config stays valid JSON with zero leftovers", True)
        except Exception as e:
            log_test("Atomic Config Persistence: concurrent load/save", False, str(e))

        # Test 11: Config response writes happen after releasing the config lock
        try:
            import app.server as srv

            class TrackingLock:
                def __init__(self):
                    self._lock = threading.RLock()
                    self._depth = threading.local()

                def __enter__(self):
                    self._lock.acquire()
                    self._depth.value = getattr(self._depth, "value", 0) + 1
                    return self

                def __exit__(self, exc_type, exc_value, traceback):
                    self._depth.value -= 1
                    self._lock.release()

                def held_by_current_thread(self):
                    return getattr(self._depth, "value", 0) > 0

            with tempfile.TemporaryDirectory() as cfg_tmp:
                original_config_path = srv.DEFAULT_CONFIG_PATH
                original_config_lock = srv._config_lock
                config_lock = TrackingLock()
                srv.DEFAULT_CONFIG_PATH = Path(cfg_tmp) / "config.json"
                srv._config_lock = config_lock
                try:
                    cases = [
                        ("/api/config", {"vault": {"idle_timeout_minutes": 5}}, None),
                        ("/api/config", {"sync": {"safehost": {"endpoint_url": 123}}}, None),
                        ("/api/sync/config", {}, {"provider": "safehost", "config": {"endpoint_url": ""}}),
                        ("/api/sync/config", {}, {"active_provider": "unsupported"}),
                        ("/api/sync/config", {}, {"provider": "safehost", "config": {"endpoint_url": 123}}),
                    ]
                    response_states = []
                    for path, body, request_data in cases:
                        handler = srv.Au1RequestHandler.__new__(srv.Au1RequestHandler)
                        handler._validate_session_token = lambda: True
                        if request_data is not None:
                            handler._read_json = lambda data=request_data: data
                        handler._send_json = lambda data, status=200, origin=None: response_states.append(
                            (path, status, config_lock.held_by_current_thread())
                        )
                        handler._handle_post(srv.urllib.parse.urlparse(path), body, None)

                    locked_writes = [response for response in response_states if response[2]]
                    assert not locked_writes, f"Config responses were written while _config_lock was held: {locked_writes}"
                    assert [response[1] for response in response_states] == [200, 400, 200, 400, 400]
                finally:
                    srv.DEFAULT_CONFIG_PATH = original_config_path
                    srv._config_lock = original_config_lock
            log_test("Config Lock Scope: /api/config and /api/sync/config write responses outside the lock", True)
        except Exception as e:
            log_test("Config Lock Scope: response writes happen outside config lock", False, str(e))

    finally:
        _stop_isolated_server(proc, data_dir)

    return passed, failed, errors


if __name__ == "__main__":
    p, f, errs = run_tests()
    print(f"\nWP3 Result: {p} passed, {f} failed")
    sys.exit(0 if f == 0 else 1)
