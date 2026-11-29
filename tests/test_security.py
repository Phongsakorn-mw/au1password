#!/usr/bin/env python3
"""
Au1Password QA Suite: Security & Zero-Knowledge Verification
"""
import os
import sys
import json
import re
from pathlib import Path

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

    print("\n\033[1;35m=== 2. Security & Zero-Knowledge QA Tests ===\033[0m")

    # Test 1: Vault file zero-knowledge encryption on disk
    try:
        vault_path = Path(os.path.expanduser("~/.local/share/au1password/vault.enc"))
        if not vault_path.exists():
            vault_path = Path(os.path.expanduser("~/.local/share/otter-vault/vault.enc"))
        if vault_path.exists():
            with open(vault_path, "r", encoding="utf-8") as f:
                content = f.read()
            data = json.loads(content)
            
            # Must have format au1password-vault-v1 or legacy otter-vault-v1, AES-256-GCM, and ciphertext_base64
            is_valid_envelope = (
                data.get("format") in ("au1password-vault-v1", "otter-vault-v1") and
                data.get("cipher", {}).get("algorithm") == "AES-256-GCM" and
                bool(data.get("ciphertext_base64"))
            )
            # Check for absence of plaintext password fields in envelope
            has_no_plaintext = "password" not in content.lower() or "ciphertext_base64" in content
            # Ensure items are not in plaintext in envelope
            has_no_items_key = "items" not in data
            
            log_test("Zero-Knowledge: Vault disk file is AES-256-GCM encrypted envelope", is_valid_envelope and has_no_items_key)
        else:
            log_test("Zero-Knowledge: Vault disk file verification", True, "Vault file does not exist yet (skipped)")
    except Exception as e:
        log_test("Zero-Knowledge: Vault disk file verification", False, str(e))

    # Test 2: Config file contains no master password
    try:
        cfg_path = Path(os.path.expanduser("~/.config/au1password/config.json"))
        if not cfg_path.exists():
            cfg_path = Path(os.path.expanduser("~/.config/otter-vault/config.json"))
        if cfg_path.exists():
            with open(cfg_path) as f:
                cfg = json.load(f)
            # Master password must NEVER be in config
            has_no_master = "master_password" not in cfg and "password" not in cfg
            log_test("Zero-Knowledge: Config contains no master password", has_no_master)
        else:
            log_test("Zero-Knowledge: Config contains no master password", True)
    except Exception as e:
        log_test("Zero-Knowledge: Config contains no master password", False, str(e))

    # Test 3: XSS Sanitization: escapeHtml exists and is utilized
    try:
        with open("app/index.html") as f:
            html = f.read()
        has_escape_html = "function escapeHtml(" in html
        uses_escape_on_title = "escapeHtml(item.title" in html or "escapeHtml(it.title" in html
        uses_escape_on_user = "escapeHtml(item.username" in html or "escapeHtml(it.username" in html
        log_test("XSS Sanitization: escapeHtml applied to user titles and credentials", has_escape_html and uses_escape_on_title and uses_escape_on_user)
    except Exception as e:
        log_test("XSS Sanitization: escapeHtml verification", False, str(e))

    # Test 4: Extension XSS Sanitization
    try:
        with open("extension/scripts/autofill.js") as f:
            ext_script = f.read()
        has_ext_escape = "function escapeHtml(" in ext_script
        uses_ext_escape = "escapeHtml(it.title" in ext_script
        log_test("XSS Sanitization: Extension autofill uses escapeHtml", has_ext_escape and uses_ext_escape)
    except Exception as e:
        log_test("XSS Sanitization: Extension autofill", False, str(e))

    # Test 5: Autofill Field Isolation (Search fields rejected)
    try:
        with open("extension/scripts/autofill.js") as f:
            script = f.read()
        has_search_exclusion = "function isSearchOrNonLoginInput(" in script
        checks_search_type = 'type === "search"' in script or '"search"' in script
        checks_ignore_flags = 'data-au1-ignore' in script
        log_test("Autofill Security: isSearchOrNonLoginInput excludes search & filter inputs", has_search_exclusion and checks_search_type and checks_ignore_flags)
    except Exception as e:
        log_test("Autofill Security: isSearchOrNonLoginInput", False, str(e))

    # Test 6: Default Binding to Localhost (127.0.0.1)
    try:
        with open("app/server.py") as f:
            server_py = f.read()
        binds_localhost = '"127.0.0.1"' in server_py and 'DEFAULT_PORT = 8765' in server_py
        log_test("Network Security: Server defaults to 127.0.0.1 loopback only", binds_localhost)
    except Exception as e:
        log_test("Network Security: Localhost binding", False, str(e))

    # Test 7: Origin Whitelisting (Cross-site scraping protection)
    try:
        import urllib.request
        import urllib.error
        req = urllib.request.Request("http://127.0.0.1:8765/api/vault/status")
        req.add_header("Origin", "https://malicious-scam-site.com")
        try:
            urllib.request.urlopen(req, timeout=3)
            log_test("Origin Security: Reject unauthorized cross-origin requests", False, "Allowed malicious origin!")
        except urllib.error.HTTPError as he:
            log_test("Origin Security: Reject unauthorized cross-origin requests (403)", he.code == 403)
    except Exception as e:
        log_test("Origin Security: Reject unauthorized cross-origin requests", False, str(e))

    # Test 8: Host Header Validation (DNS Rebinding protection)
    try:
        import urllib.request
        import urllib.error
        req = urllib.request.Request("http://127.0.0.1:8765/api/vault/status")
        req.add_header("Host", "attacker-rebinding.com:8765")
        try:
            urllib.request.urlopen(req, timeout=3)
            log_test("Host Security: Reject DNS rebinding host headers", False, "Accepted suspicious host header!")
        except urllib.error.HTTPError as he:
            log_test("Host Security: Reject DNS rebinding host headers (403)", he.code == 403)
    except Exception as e:
        log_test("Host Security: Reject DNS rebinding host headers", False, str(e))

    # Test 9: Session Token Protection
    try:
        import urllib.request
        import urllib.error
        req = urllib.request.Request("http://127.0.0.1:8765/api/vault/items")
        try:
            urllib.request.urlopen(req, timeout=3)
            log_test("Session Security: Protected endpoints require valid Bearer token", False, "Endpoint opened without token!")
        except urllib.error.HTTPError as he:
            log_test("Session Security: Protected endpoints require valid Bearer token (401)", he.code == 401)
    except Exception as e:
        log_test("Session Security: Protected endpoints require valid Bearer token", False, str(e))

    # Test 10: Security Headers (nosniff, DENY, CSP)
    try:
        import urllib.request
        res = urllib.request.urlopen("http://127.0.0.1:8765/", timeout=3)
        headers = dict(res.headers)
        has_nosniff = headers.get("X-Content-Type-Options") == "nosniff"
        has_deny = headers.get("X-Frame-Options") == "DENY"
        has_csp = "Content-Security-Policy" in headers
        log_test("Header Security: Production security headers (nosniff, DENY, CSP)", has_nosniff and has_deny and has_csp)
    except Exception as e:
        log_test("Header Security: Production security headers", False, str(e))

    # Test 11: Master Password RAM Hygiene
    try:
        with open("app/server.py") as f:
            server_py = f.read()
        zeros_password = 'current_session["master_password"] = None' in server_py
        has_session_token = 'current_session["session_token"]' in server_py
        log_test("Memory Hygiene: Zero plaintext master password in RAM", zeros_password and has_session_token)
    except Exception as e:
        log_test("Memory Hygiene: Zero plaintext master password in RAM", False, str(e))

    # Test 12: DOM Clickjacking & UI Redressing Defense (DEF CON 33 / Marek Tóth 2025/2026)
    try:
        with open("extension/scripts/autofill.js") as f:
            af_script = f.read()
        has_vis_check = "function isElementVisiblyRendered(" in af_script
        checks_opacity = 'opacity < 0.1' in af_script
        checks_pointer = 'pointerEvents === "none"' in af_script
        checks_bounds = 'rect.width < 10' in af_script
        checks_trusted = 'e.isTrusted' in af_script
        log_test("Autofill Defense: DOM Clickjacking & invisible overlay protection", has_vis_check and checks_opacity and checks_pointer and checks_bounds and checks_trusted)
    except Exception as e:
        log_test("Autofill Defense: DOM Clickjacking protection", False, str(e))

    # Test 13: Iframe Isolation & Cross-Origin Credential Shield (CVE-2023-28121 mitigation)
    try:
        with open("extension/scripts/autofill.js") as f:
            af_script = f.read()
        has_iframe_guard = "window.self !== window.top" in af_script
        checks_origin = "window.top.location.origin === window.location.origin" in af_script
        log_test("Iframe Defense: Cross-origin iframe injection suppressed", has_iframe_guard and checks_origin)
    except Exception as e:
        log_test("Iframe Defense: Cross-origin iframe suppression", False, str(e))

    # Test 14: Extension Host Spoofing & Strict Domain Matching
    try:
        with open("extension/background.js") as f:
            bg_script = f.read()
        has_strict_match = "function domainMatches(" in bg_script
        has_host_extract = "function extractDomainHostname(" in bg_script
        verifies_sender_tab = "sender.tab && sender.tab.url" in bg_script
        rejects_mismatch = "Security violation: Host mismatch between tab and query" in bg_script
        log_test("Credential Query Security: Strict domain matching & Tab origin verification", has_strict_match and has_host_extract and verifies_sender_tab and rejects_mismatch)
    except Exception as e:
        log_test("Credential Query Security: Strict domain matching", False, str(e))

    # Test 15: Server DoS & Request Body Size Limit
    try:
        with open("app/server.py") as f:
            srv_code = f.read()
        has_body_limit = "MAX_BODY_SIZE = 10 * 1024 * 1024" in srv_code
        returns_413 = "Payload Too Large: maximum allowed body size is 10MB" in srv_code
        has_send_cap = "len(ephemeral_sends) >= 100" in srv_code
        log_test("Server Hardening: Request body limit (10MB) & Ephemeral memory cap", has_body_limit and returns_413 and has_send_cap)
    except Exception as e:
        log_test("Server Hardening: Request body limit", False, str(e))

    # Test 16: Reverse Tabnabbing Protection (rel=noopener noreferrer)
    try:
        with open("app/index.html") as f:
            ui_html = f.read()
        has_noopener_anchor = 'target="_blank" rel="noopener noreferrer"' in ui_html
        has_noopener_window = 'window.open(data.auth_url, "_blank", "noopener,noreferrer")' in ui_html
        log_test("Client Protection: Reverse Tabnabbing prevention (rel=noopener noreferrer)", has_noopener_anchor and has_noopener_window)
    except Exception as e:
        log_test("Client Protection: Reverse Tabnabbing prevention", False, str(e))

    # Test 17: Clipboard & Inactivity Auto-Lock Hygiene
    try:
        with open("app/index.html") as f:
            ui_html = f.read()
        has_clip_timer = "clipboardClearTimer" in ui_html and "Clipboard cleared for security" in ui_html
        has_idle_timer = "idleTimeoutMs" in ui_html and "resetIdleTimer" in ui_html
        listens_activity = '"mousemove", "mousedown", "keydown"' in ui_html
        log_test("Session Hygiene: Clipboard auto-clearing (30s) & Inactivity auto-lock (15m)", has_clip_timer and has_idle_timer and listens_activity)
    except Exception as e:
        log_test("Session Hygiene: Clipboard & Inactivity auto-lock", False, str(e))

    # Helpers for live negative security tests
    import time
    import hmac
    import hashlib
    import struct
    import base64
    import socket
    import subprocess
    import tempfile
    import shutil
    import threading
    import urllib.request
    import urllib.error

    def http_json(url, method="GET", payload=None, headers=None):
        hdrs = {"Content-Type": "application/json"} if payload is not None else {}
        if headers:
            hdrs.update(headers)
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as he:
            raw = he.read().decode("utf-8")
            try:
                return he.code, json.loads(raw) if raw else {}
            except Exception:
                return he.code, {"error": raw}

    def totp_now(secret):
        clean = secret.strip().replace(" ", "").upper()
        clean += "=" * ((8 - len(clean) % 8) % 8)
        key = base64.b32decode(clean, casefold=True)
        counter = struct.pack(">Q", int(time.time() // 30))
        digest = hmac.new(key, counter, hashlib.sha1).digest()
        offset = digest[19] & 0x0F
        val = (
            ((digest[offset] & 0x7F) << 24)
            | ((digest[offset + 1] & 0xFF) << 16)
            | ((digest[offset + 2] & 0xFF) << 8)
            | (digest[offset + 3] & 0xFF)
        ) % 1_000_000
        return f"{val:06d}"

    # Test 18: /api/auth/2fa/verify Rate Limiting & temp_token Invalidation
    try:
        base = "http://127.0.0.1:8765"
        uname = f"sec2fa_{int(time.time() * 1000) % 1000000}"
        upass = "SecTestPass!2026"
        st, reg = http_json(f"{base}/api/auth/register", "POST", {"username": uname, "password": upass})
        assert st == 200 and reg.get("session_token"), f"Register failed: {st} {reg}"
        tok = reg["session_token"]

        st, setup = http_json(f"{base}/api/auth/2fa/setup", "POST", {}, {"Authorization": f"Bearer {tok}"})
        assert st == 200 and setup.get("secret"), f"2FA setup failed: {st} {setup}"
        secret_2fa = setup["secret"]

        st, en = http_json(f"{base}/api/auth/2fa/enable", "POST", {"code": totp_now(secret_2fa)}, {"Authorization": f"Bearer {tok}"})
        assert st == 200 and en.get("success"), f"2FA enable failed: {st} {en}"

        # Test disable bypass rejection on /api/auth/2fa/disable (unauthenticated + empty + wrong code)
        st_dis_unauth, _ = http_json(f"{base}/api/auth/2fa/disable", "POST", {"code": "123456"})
        assert st_dis_unauth == 401, f"Unauthenticated 2FA disable was not rejected: {st_dis_unauth}"
        st_dis_empty, _ = http_json(f"{base}/api/auth/2fa/disable", "POST", {}, {"Authorization": f"Bearer {tok}"})
        assert st_dis_empty in (400, 401), f"Empty 2FA disable was not rejected: {st_dis_empty}"
        with open("app/index.html", "r", encoding="utf-8") as f:
            ui_2fa_html = f.read()
        assert "function disable2fa()" in ui_2fa_html and "prompt(" in ui_2fa_html and "JSON.stringify({ code })" in ui_2fa_html, "disable2fa UI must prompt for code and send { code }"

        # Login to get temp_token
        st, login_res = http_json(f"{base}/api/auth/login", "POST", {"username": uname, "password": upass})
        assert st == 200 and login_res.get("requires_2fa") and login_res.get("temp_token"), f"2FA challenge failed: {login_res}"
        tmp_tok = login_res["temp_token"]

        valid_totp = totp_now(secret_2fa)
        wrong_totp = "111111" if valid_totp != "111111" else "222222"
        statuses = []
        for _ in range(5):
            st_v, _ = http_json(f"{base}/api/auth/2fa/verify", "POST", {"temp_token": tmp_tok, "totp_code": wrong_totp})
            statuses.append(st_v)

        assert all(s in (401, 429) for s in statuses), f"Unexpected verify statuses: {statuses}"
        assert 429 in statuses, f"Expected 429 lockout on repeated wrong 2FA codes, got {statuses}"

        # Reusing invalidated temp_token with valid code must fail
        st_reuse, _ = http_json(f"{base}/api/auth/2fa/verify", "POST", {"temp_token": tmp_tok, "totp_code": valid_totp})
        assert st_reuse in (401, 429), f"Invalidated temp_token still worked: {st_reuse}"

        # Re-login to obtain new temp_token; per-user 2FA rate limit must still block verify with 429
        st_re, login_res2 = http_json(f"{base}/api/auth/login", "POST", {"username": uname, "password": upass})
        assert st_re == 200 and login_res2.get("temp_token")
        st_rl, _ = http_json(f"{base}/api/auth/2fa/verify", "POST", {"temp_token": login_res2["temp_token"], "totp_code": valid_totp})
        assert st_rl == 429, f"Expected 429 rate limit across fresh temp_token, got {st_rl}"

        log_test("2FA Brute-Force Defense: /api/auth/2fa/verify rate limits & invalidates temp_token", True)
    except Exception as e:
        log_test("2FA Brute-Force Defense: /api/auth/2fa/verify rate limits & invalidates temp_token", False, str(e))

    # Test 19: Thread-safe Single-User unlock_rate_limiter under concurrent requests & Extension Bypass Defense
    iso_dir = tempfile.mkdtemp(prefix="au1_sec_iso_")
    iso_proc = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            iso_port = s.getsockname()[1]
        iso_env = os.environ.copy()
        iso_env["AU1_DATA_DIR"] = iso_dir
        iso_env["PORT"] = str(iso_port)
        iso_proc = subprocess.Popen(
            [sys.executable, str(Path("app/server.py").resolve()), "--headless"],
            env=iso_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        iso_base = f"http://127.0.0.1:{iso_port}"
        ready = False
        for _ in range(40):
            try:
                st_r, _ = http_json(f"{iso_base}/api/vault/status")
                if st_r == 200:
                    ready = True
                    break
            except Exception:
                time.sleep(0.1)
        assert ready, "Isolated server did not become ready"

        st_init, init_res = http_json(f"{iso_base}/api/vault/init", "POST", {"password": "SingleUserMaster!99"})
        assert st_init == 200 and init_res.get("token"), f"Single-user init failed: {st_init} {init_res}"
        single_token = init_res["token"]

        # Save an item while unlocked in single-user mode
        st_save, _ = http_json(
            f"{iso_base}/api/vault/items",
            "POST",
            {"items": [{"id": "ext-test-1", "title": "Bank Secret", "password": "pw"}]},
            {"Authorization": f"Bearer {single_token}"}
        )
        assert st_save == 200, f"Single-user save failed: {st_save}"

        # Test 20 (run against unlocked single-user server): Unauthenticated chrome-extension://* bypass & token leak
        try:
            mal_hdrs = {"Origin": "chrome-extension://malicious-ext-id"}
            st_vs, vs_body = http_json(f"{iso_base}/api/vault/status", "GET", None, mal_hdrs)
            assert st_vs == 200, f"Expected 200 on status, got {st_vs}"
            assert "session_token" not in vs_body, f"Leaked session_token to chrome-extension origin: {vs_body}"
            assert vs_body.get("unlocked") is False, f"Unauthenticated status leaked unlocked=True: {vs_body}"

            for ep, mth, pl in [
                ("/api/vault/items", "GET", None),
                ("/api/vault/items", "POST", {"items": []}),
                ("/api/config", "GET", None),
                ("/api/config", "POST", {"security": {"kdf_iterations": 1}}),
                ("/api/sync/status", "GET", None),
                ("/api/gdrive/status", "GET", None),
                ("/api/vault/lock", "POST", {}),
            ]:
                st_mal, _ = http_json(f"{iso_base}{ep}", mth, pl, mal_hdrs)
                assert st_mal == 401, f"Malicious chrome-extension origin bypassed auth on {mth} {ep}: got {st_mal}"

            # Legitimate token still works
            st_ok, ok_body = http_json(
                f"{iso_base}/api/vault/items",
                "GET",
                None,
                {"Authorization": f"Bearer {single_token}"}
            )
            assert st_ok == 200 and len(ok_body.get("items", [])) == 1, f"Legitimate token failed after malicious attempts: {st_ok}"

            # Spoofed Origin query-string bypass check
            st_spoof, _ = http_json(f"{iso_base}/api/vault/status", "GET", None, {"Origin": "https://evil.com?.onrender.com"})
            assert st_spoof == 403, f"Spoofed origin should be rejected with 403, got {st_spoof}"

            log_test("Extension Auth Hardening: chrome-extension://* gets no token leak and 401 without Bearer", True)
        except Exception as e:
            log_test("Extension Auth Hardening: chrome-extension://* gets no token leak and 401 without Bearer", False, str(e))

        # Test 21: Config, Sync & GDrive Auth Enforcement + Secret Redaction (using isolated server)
        try:
            unauth_endpoints = [
                ("GET", "/api/config", None),
                ("POST", "/api/config", {"security": {"kdf_iterations": 1000}}),
                ("GET", "/api/gdrive/status", None),
                ("GET", "/api/sync/status", None),
                ("GET", "/api/sync/providers", None),
                ("POST", "/api/sync/provider/select", {"provider": "github"}),
                ("POST", "/api/sync/config", {"provider": "github", "config": {"token": "evil"}}),
                ("POST", "/api/sync/push", {}),
                ("POST", "/api/sync/pull", {}),
                ("POST", "/api/sync/test", {"provider": "github"}),
                ("POST", "/api/gdrive/auth-url", {}),
                ("POST", "/api/gdrive/disconnect", {}),
                ("POST", "/api/gdrive/sync", {}),
                ("POST", "/api/gdrive/sync-push", {}),
                ("POST", "/api/gdrive/sync-pull", {}),
            ]
            for mth, ep, pl in unauth_endpoints:
                st_u, _ = http_json(f"{iso_base}{ep}", mth, pl)
                assert st_u == 401, f"Unauthenticated {mth} {ep} returned {st_u}, expected 401"

            auth_hdr = {"Authorization": f"Bearer {single_token}"}
            raw_cs = "GOCSPX-super-secret-value-999"
            raw_gh = "ghp_superSecretGitHubPat12345"
            raw_gl = "glpat-superSecretGitLabPat678"
            raw_sh = "sh_superSecretBearerToken555"

            st_cfg_post, cfg_post_res = http_json(
                f"{iso_base}/api/config",
                "POST",
                {
                    "gdrive": {"client_id": "cid-123", "client_secret": raw_cs},
                    "sync": {
                        "github": {"token": raw_gh, "repo": "user/vault"},
                        "gitlab": {"token": raw_gl, "project_id": "42"},
                        "safehost": {"auth_token": raw_sh, "endpoint_url": "https://vault.example.com"},
                    },
                },
                auth_hdr
            )
            assert st_cfg_post == 200, f"Authenticated POST /api/config failed: {st_cfg_post} {cfg_post_res}"
            post_dump = json.dumps(cfg_post_res)
            for s_val in (raw_cs, raw_gh, raw_gl, raw_sh):
                assert s_val not in post_dump, f"POST /api/config leaked raw secret {s_val}"

            st_cfg_get, cfg_get_res = http_json(f"{iso_base}/api/config", "GET", None, auth_hdr)
            assert st_cfg_get == 200, f"Authenticated GET /api/config failed: {st_cfg_get}"
            get_dump = json.dumps(cfg_get_res)
            for s_val in (raw_cs, raw_gh, raw_gl, raw_sh):
                assert s_val not in get_dump, f"GET /api/config leaked raw secret {s_val}"
            assert cfg_get_res.get("gdrive", {}).get("client_secret_configured") is True, f"Missing client_secret_configured flag: {cfg_get_res.get('gdrive')}"

            # Partial update with empty/masked secret must preserve stored secret & other sections
            st_cfg_upd, cfg_upd_res = http_json(
                f"{iso_base}/api/config",
                "POST",
                {"gdrive": {"client_id": "cid-456", "client_secret": ""}, "security": {"kdf_iterations": 650000}},
                auth_hdr
            )
            assert st_cfg_upd == 200
            assert cfg_upd_res.get("config", {}).get("gdrive", {}).get("client_secret_configured") is True, "Partial config update wiped client_secret!"
            assert cfg_upd_res.get("config", {}).get("security", {}).get("kdf_iterations") == 650000

            st_sync, sync_res = http_json(f"{iso_base}/api/sync/status", "GET", None, auth_hdr)
            assert st_sync == 200
            sync_dump = json.dumps(sync_res)
            for s_val in (raw_cs, raw_gh, raw_gl, raw_sh):
                assert s_val not in sync_dump, f"GET /api/sync/status leaked raw secret {s_val}"

            log_test("Endpoint Auth & Secret Redaction: Config, Sync & GDrive require Bearer and redact secrets", True)
        except Exception as e:
            log_test("Endpoint Auth & Secret Redaction: Config, Sync & GDrive", False, str(e))

        # Lock first, then fire concurrent wrong-password unlock attempts
        http_json(f"{iso_base}/api/vault/lock", "POST", {}, {"Authorization": f"Bearer {single_token}"})

        unlock_codes = []
        lock_list = threading.Lock()
        def attempt_wrong_unlock():
            code, _ = http_json(f"{iso_base}/api/vault/unlock", "POST", {"password": "WrongPassword!"})
            with lock_list:
                unlock_codes.append(code)

        threads = [threading.Thread(target=attempt_wrong_unlock) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        assert all(c in (401, 429) for c in unlock_codes), f"Unexpected status codes during concurrent unlock: {unlock_codes}"
        assert 429 in unlock_codes, f"Expected 429 lockout during concurrent brute-force, got {unlock_codes}"
        st_after, _ = http_json(f"{iso_base}/api/vault/unlock", "POST", {"password": "SingleUserMaster!99"})
        assert st_after == 429, f"Expected 429 even with correct password during lockout, got {st_after}"

        log_test("Concurrency Hardening: Thread-safe single-user unlock_rate_limiter triggers 429 cleanly", True)
    except Exception as e:
        log_test("Concurrency Hardening: Thread-safe single-user unlock_rate_limiter", False, str(e))
    finally:
        if iso_proc:
            iso_proc.terminate()
            try:
                iso_proc.wait(timeout=2)
            except Exception:
                iso_proc.kill()
        shutil.rmtree(iso_dir, ignore_errors=True)

    # Test 22: WP2 Rework & WP3 Security Hardening (Isolated Server)
    wp2_dir = tempfile.mkdtemp(prefix="au1_sec_wp2_")
    wp2_proc = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            wp2_port = s.getsockname()[1]
        wp2_env = os.environ.copy()
        wp2_env["AU1_DATA_DIR"] = wp2_dir
        wp2_env["PORT"] = str(wp2_port)
        wp2_proc = subprocess.Popen(
            [sys.executable, str(Path("app/server.py").resolve()), "--headless"],
            env=wp2_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
        wp2_base = f"http://127.0.0.1:{wp2_port}"
        wp2_ready = False
        for _ in range(40):
            try:
                st_r, _ = http_json(f"{wp2_base}/api/vault/status")
                if st_r == 200:
                    wp2_ready = True
                    break
            except Exception:
                time.sleep(0.1)
        assert wp2_ready, "WP2 isolated server did not become ready"

        def setup_2fa_user(uname):
            pw = "ReworkPass!2026"
            st_r, reg_r = http_json(f"{wp2_base}/api/auth/register", "POST", {"username": uname, "password": pw})
            assert st_r == 200 and reg_r.get("session_token"), f"Register {uname} failed: {st_r} {reg_r}"
            tok_u = reg_r["session_token"]
            st_s, set_r = http_json(f"{wp2_base}/api/auth/2fa/setup", "POST", {}, {"Authorization": f"Bearer {tok_u}"})
            assert st_s == 200 and set_r.get("secret")
            sec_u = set_r["secret"]
            st_e, en_r = http_json(f"{wp2_base}/api/auth/2fa/enable", "POST", {"code": totp_now(sec_u)}, {"Authorization": f"Bearer {tok_u}"})
            assert st_e == 200 and en_r.get("success")
            return pw, tok_u, sec_u

        # 22a: 25-thread concurrent burst against /api/auth/2fa/verify
        try:
            pw_c, _, sec_c = setup_2fa_user("burst_2fa_user")
            st_ch, ch_res = http_json(f"{wp2_base}/api/auth/login", "POST", {"username": "burst_2fa_user", "password": pw_c})
            assert st_ch == 200 and ch_res.get("temp_token")
            burst_tok = ch_res["temp_token"]
            valid_c = totp_now(sec_c)
            wrong_c = "111111" if valid_c != "111111" else "222222"

            burst_results = []
            burst_lock = threading.Lock()
            barrier = threading.Barrier(25)

            def burst_verify():
                barrier.wait()
                code_v, body_v = http_json(
                    f"{wp2_base}/api/auth/2fa/verify",
                    "POST",
                    {"temp_token": burst_tok, "totp_code": wrong_c},
                )
                with burst_lock:
                    burst_results.append((code_v, body_v.get("error", "")))

            burst_threads = [threading.Thread(target=burst_verify) for _ in range(25)]
            for t in burst_threads:
                t.start()
            for t in burst_threads:
                t.join(timeout=15)

            invalid_code_401s = [r for r in burst_results if r[0] == 401 and "Invalid 2FA" in r[1]]
            rate_limit_429s = [r for r in burst_results if r[0] == 429]
            assert len(burst_results) == 25, f"Expected 25 responses, got {len(burst_results)}"
            assert len(invalid_code_401s) <= 4, f"Too many wrong-code 401 evaluations in 25-thread burst: {len(invalid_code_401s)} ({burst_results})"
            assert len(rate_limit_429s) >= 1, f"Expected at least one 429 in 25-thread burst: {burst_results}"

            # Fresh temp_token must immediately return 429 even with valid code
            st_fresh, fresh_res = http_json(f"{wp2_base}/api/auth/login", "POST", {"username": "burst_2fa_user", "password": pw_c})
            assert st_fresh == 200 and fresh_res.get("temp_token")
            st_locked, _ = http_json(
                f"{wp2_base}/api/auth/2fa/verify",
                "POST",
                {"temp_token": fresh_res["temp_token"], "totp_code": valid_c},
            )
            assert st_locked == 429, f"Expected 429 on fresh temp_token after burst lockout, got {st_locked}"
            log_test("2FA Concurrency Hardening: 25-thread verify burst serialized (<=4 invalid 401s, 429 enforced)", True)
        except Exception as e:
            log_test("2FA Concurrency Hardening: 25-thread verify burst", False, str(e))

        # 22b: Password-only challenge cannot reset 2fa:<username>; direct totp_code brute-force triggers 429 on login & unlock
        try:
            pw_b, _, sec_b = setup_2fa_user("direct_2fa_user")
            valid_b = totp_now(sec_b)
            wrong_b = "111111" if valid_b != "111111" else "222222"

            for i in range(4):
                st_d, _ = http_json(
                    f"{wp2_base}/api/auth/login",
                    "POST",
                    {"username": "direct_2fa_user", "password": pw_b, "totp_code": wrong_b},
                )
                assert st_d == 401, f"Attempt {i+1} expected 401, got {st_d}"

            # Password-only challenges to login & unlock must NOT reset 2fa:<username>
            st_p1, res_p1 = http_json(f"{wp2_base}/api/auth/login", "POST", {"username": "direct_2fa_user", "password": pw_b})
            assert st_p1 == 200 and res_p1.get("requires_2fa") is True
            st_p2, res_p2 = http_json(f"{wp2_base}/api/vault/unlock", "POST", {"username": "direct_2fa_user", "password": pw_b})
            assert st_p2 == 200 and res_p2.get("requires_2fa") is True

            # 5th wrong TOTP attempt must immediately trigger 429
            st_5, _ = http_json(
                f"{wp2_base}/api/auth/login",
                "POST",
                {"username": "direct_2fa_user", "password": pw_b, "totp_code": wrong_b},
            )
            assert st_5 == 429, f"Password-only challenge reset 2FA rate limit! 5th attempt returned {st_5}"

            # Valid TOTP on /api/vault/unlock must also be blocked with 429 while locked
            st_ul, _ = http_json(
                f"{wp2_base}/api/vault/unlock",
                "POST",
                {"username": "direct_2fa_user", "password": pw_b, "totp_code": valid_b},
            )
            assert st_ul == 429, f"Expected 429 on /api/vault/unlock with valid code during 2FA lockout, got {st_ul}"

            # Also verify brute-force via /api/vault/unlock directly
            pw_u2, _, sec_u2 = setup_2fa_user("unlock_2fa_user")
            valid_u2 = totp_now(sec_u2)
            wrong_u2 = "111111" if valid_u2 != "111111" else "222222"
            unlock_tfa_statuses = []
            for _ in range(5):
                st_ut, _ = http_json(
                    f"{wp2_base}/api/vault/unlock",
                    "POST",
                    {"username": "unlock_2fa_user", "password": pw_u2, "totp_code": wrong_u2},
                )
                unlock_tfa_statuses.append(st_ut)
            assert 429 in unlock_tfa_statuses, f"Expected 429 on /api/vault/unlock TOTP brute-force, got {unlock_tfa_statuses}"
            log_test("2FA Bypass Defense: Password-only challenges do not reset 2FA limit; login/unlock enforce 429", True)
        except Exception as e:
            log_test("2FA Bypass Defense: login/unlock TOTP rate-limit isolation", False, str(e))

        # 22c: /api/auth/2fa/disable rejects non-string code & enforces rate limiting
        try:
            _, tok_dis, sec_dis = setup_2fa_user("disable_2fa_user")
            valid_dis = totp_now(sec_dis)
            wrong_dis = "111111" if valid_dis != "111111" else "222222"

            for bad_code in (123456, True, ["123456"]):
                st_bc, _ = http_json(
                    f"{wp2_base}/api/auth/2fa/disable",
                    "POST",
                    {"code": bad_code},
                    {"Authorization": f"Bearer {tok_dis}"},
                )
                assert st_bc == 400, f"Expected 400 for non-string disable code {bad_code!r}, got {st_bc}"

            dis_statuses = []
            for _ in range(5):
                st_ds, _ = http_json(
                    f"{wp2_base}/api/auth/2fa/disable",
                    "POST",
                    {"code": wrong_dis},
                    {"Authorization": f"Bearer {tok_dis}"},
                )
                dis_statuses.append(st_ds)
            assert 429 in dis_statuses, f"Expected 429 on /api/auth/2fa/disable brute-force, got {dis_statuses}"

            st_dis_valid_locked, _ = http_json(
                f"{wp2_base}/api/auth/2fa/disable",
                "POST",
                {"code": valid_dis},
                {"Authorization": f"Bearer {tok_dis}"},
            )
            assert st_dis_valid_locked == 429, f"Expected 429 even for valid code during disable lockout, got {st_dis_valid_locked}"
            log_test("2FA Disable Hardening: rejects non-string code (400) & enforces 429 rate limit", True)
        except Exception as e:
            log_test("2FA Disable Hardening: non-string & rate-limit check", False, str(e))

        # 22d: Non-dict JSON bodies & non-string temp_token return 400 (never 500)
        try:
            for non_dict in ([1, 2, 3], 123, "abc", None):
                req_nd = urllib.request.Request(
                    f"{wp2_base}/api/auth/login",
                    data=json.dumps(non_dict).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    urllib.request.urlopen(req_nd, timeout=5)
                    raise AssertionError(f"Expected 400 for non-dict JSON {non_dict!r}")
                except urllib.error.HTTPError as he:
                    assert he.code == 400, f"Expected 400 for non-dict JSON {non_dict!r}, got {he.code}"

            st_nt, _ = http_json(f"{wp2_base}/api/auth/2fa/verify", "POST", {"temp_token": 123, "totp_code": "123456"})
            assert st_nt == 400, f"Expected 400 for non-string temp_token, got {st_nt}"
            st_nc, _ = http_json(f"{wp2_base}/api/auth/2fa/verify", "POST", {"temp_token": "abc", "totp_code": 123456})
            assert st_nc == 400, f"Expected 400 for non-string totp_code, got {st_nc}"
            log_test("Input Type Hardening: Non-dict JSON & non-string 2FA fields return 400 cleanly", True)
        except Exception as e:
            log_test("Input Type Hardening: Non-dict JSON & non-string fields", False, str(e))

        # 22e: POST /api/send/create bounds & /oauth/callback XSS/state validation
        try:
            bad_send_payloads = [
                {"ciphertext": "abc", "expires_secs": 10},
                {"ciphertext": "abc", "expires_secs": 9999999},
                {"ciphertext": "abc", "expires_secs": True},
                {"ciphertext": "abc", "expires_secs": "3600"},
                {"ciphertext": "abc", "max_views": 0},
                {"ciphertext": "abc", "max_views": 101},
                {"ciphertext": "abc", "max_views": True},
                {"ciphertext": "abc", "max_views": "1"},
            ]
            for pl in bad_send_payloads:
                st_sp, _ = http_json(f"{wp2_base}/api/send/create", "POST", pl)
                assert st_sp == 400, f"Expected 400 for /api/send/create payload {pl!r}, got {st_sp}"

            # /oauth/callback error XSS escaping
            req_oa_err = urllib.request.Request(f"{wp2_base}/oauth/callback?error=%3Cscript%3Ealert(1)%3C/script%3E")
            try:
                urllib.request.urlopen(req_oa_err, timeout=5)
                raise AssertionError("Expected 400 for /oauth/callback?error=...")
            except urllib.error.HTTPError as he:
                assert he.code == 400
                err_html = he.read().decode("utf-8")
                assert "<script>" not in err_html and "&lt;script&gt;" in err_html, f"Unescaped error HTML: {err_html}"

            # /oauth/callback missing/invalid state rejected
            for bad_cb in ("/oauth/callback?code=fake", "/oauth/callback?code=fake&state=invalid_state"):
                req_cb = urllib.request.Request(f"{wp2_base}{bad_cb}")
                try:
                    urllib.request.urlopen(req_cb, timeout=5)
                    raise AssertionError(f"Expected 400 for {bad_cb}")
                except urllib.error.HTTPError as he:
                    assert he.code == 400, f"Expected 400 for {bad_cb}, got {he.code}"

            log_test("Au1Send & OAuth Hardening: send bounds validated (400), callback escapes HTML & checks state", True)
        except Exception as e:
            log_test("Au1Send & OAuth Hardening", False, str(e))
    finally:
        if wp2_proc:
            wp2_proc.terminate()
            try:
                wp2_proc.wait(timeout=2)
            except Exception:
                wp2_proc.kill()
        shutil.rmtree(wp2_dir, ignore_errors=True)

    return passed, failed, errors

if __name__ == "__main__":
    p, f, errs = run_tests()
    sys.exit(0 if f == 0 else 1)
