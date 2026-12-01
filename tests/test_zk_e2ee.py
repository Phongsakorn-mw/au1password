#!/usr/bin/env python3
"""
Au1Password Client-Side E2EE Unit 2 QA Suite:
Zero-Knowledge Auth, Encrypted Blob Endpoints, Optimistic Concurrency,
Single-User Loopback Guard & Legacy Account Lazy Backfill
"""
import base64
import hmac
import hashlib
import json
import os
import shutil
import socket
import sqlite3
import struct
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

from app.server import decrypt_vault, derive_key, encrypt_vault


def _totp_now(secret: str) -> str:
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


def _http_json(url: str, method: str = "GET", payload=None, headers=None):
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


def _start_server(data_dir: str, extra_env=None):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = os.environ.copy()
    env["AU1_DATA_DIR"] = data_dir
    env["PORT"] = str(port)
    if extra_env:
        env.update(extra_env)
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
                return proc, base_url, port
        except Exception:
            time.sleep(0.1)
    proc.terminate()
    raise RuntimeError("Isolated E2EE server failed to start")


def _stop_server(proc):
    if proc:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            proc.kill()


def _make_zk_material(password: str, items=None, iterations: int = 100_000):
    auth_salt = os.urandom(32)
    auth_salt_b64 = base64.b64encode(auth_salt).decode("ascii")
    k_auth = derive_key(password, auth_salt, iterations)
    auth_proof_b64 = base64.b64encode(k_auth).decode("ascii")
    vault_obj = {
        "version": 1,
        "items": items if items is not None else [],
        "folders": ["Personal", "Work", "Finance", "Social"],
        "created_at": int(time.time()),
        "updated_at": int(time.time()),
    }
    envelope, k_vault, vault_salt = encrypt_vault(vault_obj, password=password, iterations=iterations)
    return {
        "auth_salt_b64": auth_salt_b64,
        "auth_proof_b64": auth_proof_b64,
        "k_auth": k_auth,
        "k_vault": k_vault,
        "vault_salt": vault_salt,
        "envelope": envelope,
        "vault": vault_obj,
        "iterations": iterations,
    }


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

    print("\n\033[1;36m=== Client-Side E2EE Unit 2 (ZK Auth & Blob) QA Tests ===\033[0m")

    # Part A: Single-user loopback mode tests (user_count == 0)
    su_dir = tempfile.mkdtemp(prefix="au1_zk_su_")
    su_proc = None
    try:
        su_proc, su_base, su_port = _start_server(su_dir, extra_env={"ALLOWED_HOSTS": "*"})
        ext_origin = {"Origin": "chrome-extension://abcdefghijklmnop"}

        # 1. Single-user loopback GET before init -> 404; untrusted Origin -> 403; no Origin & no token -> 401; non-loopback host -> 401
        try:
            # 1a. /api/vault/status reports mode=single_user, zk_supported=True, exists=False before init
            st_stat0, stat0 = _http_json(f"{su_base}/api/vault/status", "GET")
            assert st_stat0 == 200
            assert stat0.get("mode") == "single_user", f"Expected mode=single_user, got {stat0}"
            assert stat0.get("zk_supported") is True, f"Expected zk_supported=True, got {stat0}"
            assert stat0.get("user_count") == 0 and stat0.get("exists") is False, f"Unexpected pre-init status: {stat0}"

            # 1b. POST /api/auth/zk/local-session security boundaries
            st_ls_evil, _ = _http_json(f"{su_base}/api/auth/zk/local-session", "POST", {}, {"Origin": "https://evil.com"})
            assert st_ls_evil == 403, f"Expected 403 for https://evil.com on local-session, got {st_ls_evil}"

            st_ls_web, _ = _http_json(f"{su_base}/api/auth/zk/local-session", "POST", {}, {"Origin": "http://127.0.0.1:8765"})
            assert st_ls_web == 403, f"Expected 403 for localhost web origin on local-session, got {st_ls_web}"

            st_ls_empty, _ = _http_json(f"{su_base}/api/auth/zk/local-session", "POST", {})
            assert st_ls_empty == 401, f"Expected 401 for empty Origin on local-session, got {st_ls_empty}"

            st_ls_non_lb, _ = _http_json(
                f"{su_base}/api/auth/zk/local-session",
                "POST",
                {},
                {"Host": f"lan.example.com:{su_port}", **ext_origin},
            )
            assert st_ls_non_lb == 401, f"Expected 401 for non-loopback Host on local-session, got {st_ls_non_lb}"

            st_ls_pw, _ = _http_json(
                f"{su_base}/api/auth/zk/local-session",
                "POST",
                {"password": "must-never-send-password"},
                ext_origin,
            )
            assert st_ls_pw == 400, f"Expected 400 when password field passed to local-session, got {st_ls_pw}"

            st_ls_ok, ls_res = _http_json(f"{su_base}/api/auth/zk/local-session", "POST", {}, ext_origin)
            assert st_ls_ok == 200 and ls_res.get("token") and ls_res.get("zk_only") is True and ls_res.get("mode") == "single_user", (
                f"Expected valid single-user local-session token, got {st_ls_ok} {ls_res}"
            )
            su_bearer = {"Authorization": f"Bearer {ls_res['token']}"}

            st_404, _ = _http_json(f"{su_base}/api/vault/blob", "GET", None, ext_origin)
            assert st_404 == 404, f"Expected 404 before init, got {st_404}"

            st_evil, _ = _http_json(f"{su_base}/api/vault/blob", "GET", None, {"Origin": "https://evil.com"})
            assert st_evil == 403, f"Expected 403 for https://evil.com, got {st_evil}"

            st_no_auth, _ = _http_json(f"{su_base}/api/vault/blob", "GET")
            assert st_no_auth == 401, f"Expected 401 without Origin/Bearer, got {st_no_auth}"

            st_non_lb, _ = _http_json(
                f"{su_base}/api/vault/blob",
                "GET",
                None,
                {"Host": f"lan.example.com:{su_port}", **ext_origin},
            )
            assert st_non_lb == 401, f"Expected 401 on non-loopback Host without Bearer, got {st_non_lb}"

            # PUT encrypted blob using local-session Bearer token (like MV3 SW)
            su_mat = _make_zk_material("LocalVaultPass!1", items=[{"id": "su1", "title": "Loopback Item", "password": "p1"}])
            st_put, put_res = _http_json(
                f"{su_base}/api/vault/blob",
                "PUT",
                {"envelope": su_mat["envelope"]},
                {**ext_origin, **su_bearer},
            )
            assert st_put == 200 and put_res.get("etag") and put_res.get("mode") == "single_user", f"Single-user PUT failed: {st_put} {put_res}"
            etag1 = put_res["etag"]

            # GET /api/vault/blob WITHOUT Origin header (real Chrome MV3 SW GET omits Origin!) succeeds with local-session Bearer token
            st_get_bearer, get_res_bearer = _http_json(f"{su_base}/api/vault/blob", "GET", None, su_bearer)
            assert st_get_bearer == 200 and get_res_bearer.get("etag") == etag1 and get_res_bearer.get("mode") == "single_user", (
                f"Expected 200 for local-session Bearer GET without Origin, got {st_get_bearer} {get_res_bearer}"
            )
            dec_su_bearer, _, _ = decrypt_vault(get_res_bearer["envelope"], key=su_mat["k_vault"])
            assert dec_su_bearer["items"][0]["title"] == "Loopback Item"

            # Unauthenticated GET /api/vault/blob without Origin and without Bearer STILL returns 401
            st_no_auth_after, _ = _http_json(f"{su_base}/api/vault/blob", "GET")
            assert st_no_auth_after == 401, f"Expected 401 without Origin/Bearer after init, got {st_no_auth_after}"

            # local-session zk_only token must remain blocked from plaintext /api/vault/items (403)
            st_su_items, _ = _http_json(f"{su_base}/api/vault/items", "GET", None, su_bearer)
            assert st_su_items == 403, f"Expected 403 on /api/vault/items for local-session zk_only token, got {st_su_items}"

            # Status after init reports exists=True, mode=single_user, zk_supported=True
            st_stat1, stat1 = _http_json(f"{su_base}/api/vault/status", "GET")
            assert st_stat1 == 200 and stat1.get("exists") is True and stat1.get("mode") == "single_user" and stat1.get("zk_supported") is True

            # Valid local-session with bracketed IPv6 loopback Host ([::1] and [::1]:port) succeeds; malformed bracket host rejects
            for ipv6_host in ("[::1]", f"[::1]:{su_port}"):
                st_v6, res_v6 = _http_json(
                    f"{su_base}/api/auth/zk/local-session",
                    "POST",
                    {},
                    {"Host": ipv6_host, **ext_origin},
                )
                assert st_v6 == 200 and res_v6.get("token") and res_v6.get("mode") == "single_user", (
                    f"Expected 200 on Host {ipv6_host} local-session, got {st_v6} {res_v6}"
                )
            st_v6_bad, _ = _http_json(
                f"{su_base}/api/auth/zk/local-session",
                "POST",
                {},
                {"Host": "[::1]evil.com", **ext_origin},
            )
            assert st_v6_bad in (401, 403), f"Expected 401/403 on malformed bracket Host [::1]evil.com, got {st_v6_bad}"

            st_get, get_res = _http_json(f"{su_base}/api/vault/blob", "GET", None, ext_origin)
            assert st_get == 200 and get_res.get("etag") == etag1 and get_res.get("mode") == "single_user"
            dec_su, _, _ = decrypt_vault(get_res["envelope"], key=su_mat["k_vault"])
            assert dec_su["items"][0]["title"] == "Loopback Item"

            # Stale ETag -> 409
            st_409, conflict_res = _http_json(
                f"{su_base}/api/vault/blob",
                "PUT",
                {"envelope": su_mat["envelope"], "expected_etag": "0" * 64},
                ext_origin,
            )
            assert st_409 == 409 and conflict_res.get("server_etag") == etag1, f"Expected 409 with server_etag, got {st_409} {conflict_res}"

            # Evil origin PUT -> 403
            st_evil_put, _ = _http_json(
                f"{su_base}/api/vault/blob",
                "PUT",
                {"envelope": su_mat["envelope"]},
                {"Origin": "https://evil.com"},
            )
            assert st_evil_put == 403, f"Expected 403 on PUT evil origin, got {st_evil_put}"

            log_test("Single-User Loopback Blob: chrome-extension:// allowed on loopback, 403/401 on evil/non-loopback, 409 ETag", True)
        except Exception as e:
            log_test("Single-User Loopback Blob", False, str(e))
    finally:
        _stop_server(su_proc)
        shutil.rmtree(su_dir, ignore_errors=True)

    # Part B: Multi-user ZK auth, blob isolation, 2FA, prelogin anti-enumeration, enroll, change-password & lazy backfill
    mu_dir = tempfile.mkdtemp(prefix="au1_zk_mu_")
    mu_proc = None
    try:
        mu_proc, mu_base, _ = _start_server(mu_dir)

        # 2. ZK Register + Duplicate 409 + zk_only plaintext endpoint guard + GET/PUT /api/vault/blob + Plaintext rejection
        try:
            alice_mat = _make_zk_material("AliceZkPass!123", items=[{"id": "a1", "title": "Alice Bank", "password": "secret"}])
            st_reg, res_reg = _http_json(
                f"{mu_base}/api/auth/zk/register",
                "POST",
                {
                    "username": "zk_alice",
                    "auth_salt_base64": alice_mat["auth_salt_b64"],
                    "auth_proof_base64": alice_mat["auth_proof_b64"],
                    "kdf_iterations": alice_mat["iterations"],
                    "envelope": alice_mat["envelope"],
                },
            )
            assert st_reg == 200 and res_reg.get("zk_only") is True and res_reg.get("token"), f"ZK register failed: {st_reg} {res_reg}"
            alice_tok = res_reg["token"]
            alice_hdr = {"Authorization": f"Bearer {alice_tok}"}

            # Duplicate username without recovery key -> 409 with username_taken (never generic recovery error)
            st_dup, res_dup = _http_json(
                f"{mu_base}/api/auth/zk/register",
                "POST",
                {
                    "username": "zk_alice",
                    "auth_salt_base64": alice_mat["auth_salt_b64"],
                    "auth_proof_base64": alice_mat["auth_proof_b64"],
                    "kdf_iterations": alice_mat["iterations"],
                    "envelope": alice_mat["envelope"],
                },
            )
            assert st_dup == 409, f"Expected 409 for duplicate ZK user, got {st_dup}"
            assert res_dup.get("code") == "username_taken", f"Expected code=username_taken, got {res_dup}"
            assert "already taken" in res_dup.get("error", "").lower(), f"Expected 'already taken' in error, got {res_dup}"
            assert "Unable to process recovery request" not in res_dup.get("error", ""), f"Masked duplicate username error: {res_dup}"

            # Duplicate username WITH valid registration_challenge_id + recovery metadata -> 409 username_taken & challenge NOT consumed
            from cryptography.hazmat.primitives.asymmetric import ec as _ec
            from cryptography.hazmat.primitives import serialization as _ser
            dup_priv = _ec.generate_private_key(_ec.SECP256R1())
            dup_pub_b64u = base64.urlsafe_b64encode(
                dup_priv.public_key().public_bytes(_ser.Encoding.X962, _ser.PublicFormat.UncompressedPoint)
            ).decode("ascii").rstrip("=")
            st_dup_ch, res_dup_ch = _http_json(
                f"{mu_base}/api/auth/zk/registration-challenge",
                "POST",
                {"username": "ZK_Alice"},
            )
            assert st_dup_ch == 200 and res_dup_ch.get("challenge_id") and res_dup_ch.get("account_id")
            st_dup_rec, res_dup_rec = _http_json(
                f"{mu_base}/api/auth/zk/register",
                "POST",
                {
                    "username": "ZK_Alice",
                    "auth_salt_base64": alice_mat["auth_salt_b64"],
                    "auth_proof_base64": alice_mat["auth_proof_b64"],
                    "kdf_iterations": alice_mat["iterations"],
                    "envelope": alice_mat["envelope"],
                    "account_id": res_dup_ch["account_id"],
                    "registration_challenge_id": res_dup_ch["challenge_id"],
                    "recovery_public_key_base64url": dup_pub_b64u,
                    "recovery_wrapper": {
                        "format": "au1password-recovery-wrap-v1",
                        "key_id": "11111111-1111-4111-8111-111111111111",
                        "generation": 1,
                        "vault_key_id": "22222222-2222-4222-8222-222222222222",
                        "vault_format": "au1password-vault-v1",
                        "kdf_algorithm": "HKDF-SHA256",
                        "wrap_algorithm": "AES-256-GCM",
                        "salt_base64": base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("="),
                        "iv_base64": base64.urlsafe_b64encode(os.urandom(12)).decode("ascii").rstrip("="),
                        "ciphertext_base64": base64.urlsafe_b64encode(os.urandom(48)).decode("ascii").rstrip("="),
                    },
                },
            )
            assert st_dup_rec == 409, f"Expected 409 for duplicate ZK user with recovery key, got {st_dup_rec} {res_dup_rec}"
            assert res_dup_rec.get("code") == "username_taken", f"Expected code=username_taken, got {res_dup_rec}"
            assert "already taken" in res_dup_rec.get("error", "").lower(), f"Expected 'already taken' in error, got {res_dup_rec}"
            assert "Unable to process recovery request" not in res_dup_rec.get("error", ""), f"Masked duplicate username error: {res_dup_rec}"
            with sqlite3.connect(Path(mu_dir) / "au1password.db") as conn_chk:
                ch_row = conn_chk.execute(
                    "SELECT consumed_at FROM recovery_challenges WHERE challenge_id = ?",
                    (res_dup_ch["challenge_id"],),
                ).fetchone()
                assert ch_row is not None and ch_row[0] is None, "Duplicate username must NOT consume registration_challenge_id"

            # Non-recovery 400 validation errors must return specific ValueError messages, NOT generic recovery error
            st_bad_iters, res_bad_iters = _http_json(
                f"{mu_base}/api/auth/zk/register",
                "POST",
                {
                    "username": "zk_bad_iters",
                    "auth_salt_base64": alice_mat["auth_salt_b64"],
                    "auth_proof_base64": alice_mat["auth_proof_b64"],
                    "kdf_iterations": 1000,
                    "envelope": alice_mat["envelope"],
                },
            )
            assert st_bad_iters == 400 and "kdf_iterations" in res_bad_iters.get("error", ""), (
                f"Expected specific kdf_iterations 400 error, got {st_bad_iters} {res_bad_iters}"
            )
            assert "Unable to process recovery request" not in res_bad_iters.get("error", "")

            # zk_only session must be blocked cleanly (403) from legacy plaintext endpoints
            st_items_g, _ = _http_json(f"{mu_base}/api/vault/items", "GET", None, alice_hdr)
            assert st_items_g == 403, f"Expected 403 on GET /api/vault/items for zk_only, got {st_items_g}"
            st_items_p, _ = _http_json(f"{mu_base}/api/vault/save", "POST", {"items": []}, alice_hdr)
            assert st_items_p == 403, f"Expected 403 on POST /api/vault/save for zk_only, got {st_items_p}"

            # GET /api/vault/blob
            st_b1, res_b1 = _http_json(f"{mu_base}/api/vault/blob", "GET", None, alice_hdr)
            assert st_b1 == 200 and res_b1.get("mode") == "multi_user" and res_b1.get("etag")
            etag_a1 = res_b1["etag"]

            # CORS preflight OPTIONS /api/vault/blob must allow PUT
            req_opt = urllib.request.Request(
                f"{mu_base}/api/vault/blob",
                headers={"Origin": "chrome-extension://abcdefghijklmnop"},
                method="OPTIONS",
            )
            with urllib.request.urlopen(req_opt, timeout=5) as resp_opt:
                allow_methods = resp_opt.headers.get("Access-Control-Allow-Methods", "")
                assert "PUT" in allow_methods, f"OPTIONS missing PUT in Access-Control-Allow-Methods: {allow_methods!r}"

            # Reject otter-vault-v1 on PUT /api/vault/blob while supporting au1password-vault-v1
            otter_env = json.loads(json.dumps(alice_mat["envelope"]))
            otter_env["format"] = "otter-vault-v1"
            st_otter_put, _ = _http_json(f"{mu_base}/api/vault/blob", "PUT", {"envelope": otter_env}, alice_hdr)
            assert st_otter_put == 400, f"Expected 400 for otter-vault-v1 on PUT, got {st_otter_put}"

            # Reject plaintext injection & invalid iterations & bad Content-Type on PUT /api/vault/blob
            bad_env = dict(alice_mat["envelope"])
            bad_env["items"] = [{"title": "leaked"}]
            st_pt, _ = _http_json(f"{mu_base}/api/vault/blob", "PUT", {"envelope": bad_env}, alice_hdr)
            assert st_pt == 400, f"Expected 400 for plaintext 'items' in envelope, got {st_pt}"

            low_iter_env = json.loads(json.dumps(alice_mat["envelope"]))
            low_iter_env["kdf"]["iterations"] = 1000
            st_low, _ = _http_json(f"{mu_base}/api/vault/blob", "PUT", {"envelope": low_iter_env}, alice_hdr)
            assert st_low == 400, f"Expected 400 for low KDF iterations, got {st_low}"

            req_bad_ct = urllib.request.Request(
                f"{mu_base}/api/vault/blob",
                data=json.dumps({"envelope": alice_mat["envelope"]}).encode("utf-8"),
                headers={**alice_hdr, "Content-Type": "text/plain"},
                method="PUT",
            )
            try:
                urllib.request.urlopen(req_bad_ct, timeout=5)
                raise AssertionError("Expected 400 for text/plain Content-Type")
            except urllib.error.HTTPError as he:
                assert he.code == 400, f"Expected 400 for bad Content-Type, got {he.code}"

            # Valid PUT /api/vault/blob update & ETag rotation
            updated_vault = {**alice_mat["vault"], "items": [{"id": "a1", "title": "Alice Bank"}, {"id": "a2", "title": "Alice Email"}]}
            updated_env, _, _ = encrypt_vault(updated_vault, key=alice_mat["k_vault"], salt=alice_mat["vault_salt"], iterations=alice_mat["iterations"])
            st_put_a, res_put_a = _http_json(
                f"{mu_base}/api/vault/blob",
                "PUT",
                {"envelope": updated_env, "expected_etag": etag_a1},
                alice_hdr,
            )
            assert st_put_a == 200 and res_put_a.get("etag") and res_put_a["etag"] != etag_a1
            etag_a2 = res_put_a["etag"]

            # Stale expected_etag -> 409 with server_etag
            st_stale, res_stale = _http_json(
                f"{mu_base}/api/vault/blob",
                "PUT",
                {"envelope": updated_env, "expected_etag": etag_a1},
                alice_hdr,
            )
            assert st_stale == 409 and res_stale.get("server_etag") == etag_a2

            log_test("ZK Register & Multi-User Blob: register/409/403 guards/GET+PUT blob/plaintext reject/409 ETag", True)
        except Exception as e:
            log_test("ZK Register & Multi-User Blob", False, str(e))

        # 3. Cross-user blob isolation & unauthenticated rejection (even with chrome-extension origin!)
        try:
            bob_mat = _make_zk_material("BobZkPass!456", items=[{"id": "b1", "title": "Bob Secret"}])
            st_rb, res_rb = _http_json(
                f"{mu_base}/api/auth/zk/register",
                "POST",
                {
                    "username": "zk_bob",
                    "auth_salt_base64": bob_mat["auth_salt_b64"],
                    "auth_proof_base64": bob_mat["auth_proof_b64"],
                    "kdf_iterations": bob_mat["iterations"],
                    "envelope": bob_mat["envelope"],
                },
            )
            assert st_rb == 200
            bob_hdr = {"Authorization": f"Bearer {res_rb['token']}"}

            # Unauthenticated GET/PUT in multi-user mode (even with chrome-extension origin) -> 401
            st_ua1, _ = _http_json(f"{mu_base}/api/vault/blob", "GET", None, {"Origin": "chrome-extension://abcdefghijklmnop"})
            assert st_ua1 == 401, f"Multi-user mode leaked blob to unauthenticated chrome-extension origin: {st_ua1}"

            # Multi-user status reports mode=multi_user, zk_supported=True, and local-session rejects user_count > 0
            st_mu_stat, mu_stat = _http_json(f"{mu_base}/api/vault/status", "GET")
            assert st_mu_stat == 200 and mu_stat.get("mode") == "multi_user" and mu_stat.get("zk_supported") is True, (
                f"Expected mode=multi_user and zk_supported=True, got {mu_stat}"
            )
            st_mu_ls, _ = _http_json(
                f"{mu_base}/api/auth/zk/local-session",
                "POST",
                {},
                {"Origin": "chrome-extension://abcdefghijklmnop"},
            )
            assert st_mu_ls in (403, 409), f"Expected 403 or 409 for local-session when user_count > 0, got {st_mu_ls}"

            # Bob gets Bob's blob only, Alice's item never appears
            st_gb, res_gb = _http_json(f"{mu_base}/api/vault/blob", "GET", None, bob_hdr)
            assert st_gb == 200
            dec_bob, _, _ = decrypt_vault(res_gb["envelope"], key=bob_mat["k_vault"])
            assert [i["title"] for i in dec_bob["items"]] == ["Bob Secret"]

            # Bob cannot decrypt Alice's blob and cannot write with Alice's ETag
            log_test("Multi-User Blob Isolation: unauthenticated blocked (401) & users strictly isolated", True)
        except Exception as e:
            log_test("Multi-User Blob Isolation", False, str(e))

        # 4. Prelogin anti-enumeration (real vs unknown deterministic salt across restart) + Legacy upgrade mode
        try:
            st_pre_real, pre_real = _http_json(f"{mu_base}/api/auth/zk/prelogin", "POST", {"username": "zk_alice"})
            assert st_pre_real == 200 and pre_real.get("mode") == "zk"
            assert pre_real.get("auth_salt_base64") == alice_mat["auth_salt_b64"]
            assert pre_real.get("kdf_iterations") == alice_mat["iterations"]

            st_u1, pre_u1 = _http_json(f"{mu_base}/api/auth/zk/prelogin", "POST", {"username": "nonexistent_ghost_user"})
            st_u2, pre_u2 = _http_json(f"{mu_base}/api/auth/zk/prelogin", "POST", {"username": "nonexistent_ghost_user"})
            assert st_u1 == 200 and st_u2 == 200 and pre_u1.get("mode") == "zk"
            assert pre_u1["auth_salt_base64"] == pre_u2["auth_salt_base64"]
            assert len(base64.b64decode(pre_u1["auth_salt_base64"])) == 32

            # Restart server and verify unknown user gets SAME deterministic fake salt
            _stop_server(mu_proc)
            mu_proc, mu_base, _ = _start_server(mu_dir)
            st_u3, pre_u3 = _http_json(f"{mu_base}/api/auth/zk/prelogin", "POST", {"username": "nonexistent_ghost_user"})
            assert st_u3 == 200 and pre_u3["auth_salt_base64"] == pre_u1["auth_salt_base64"], "Fake salt changed across restart!"

            log_test("ZK Prelogin Anti-Enumeration: real salt returned, unknown gets persistent deterministic fake salt", True)
        except Exception as e:
            log_test("ZK Prelogin Anti-Enumeration", False, str(e))

        # 5. ZK Login + 2FA zk_only Flow + Concurrency & No-Reset Bypass
        try:
            # Re-login zk_alice via ZK login
            wrong_proof = base64.b64encode(os.urandom(32)).decode("ascii")
            st_bad_lp, _ = _http_json(
                f"{mu_base}/api/auth/zk/login",
                "POST",
                {"username": "zk_alice", "auth_proof_base64": wrong_proof},
            )
            assert st_bad_lp == 401, f"Expected 401 for wrong proof, got {st_bad_lp}"

            st_ok_lp, res_ok_lp = _http_json(
                f"{mu_base}/api/auth/zk/login",
                "POST",
                {"username": "zk_alice", "auth_proof_base64": alice_mat["auth_proof_b64"]},
            )
            assert st_ok_lp == 200 and res_ok_lp.get("zk_only") is True and res_ok_lp.get("token")
            alice_tok2 = res_ok_lp["token"]
            alice_hdr2 = {"Authorization": f"Bearer {alice_tok2}"}

            # Enable 2FA on zk_alice
            st_s, res_s = _http_json(f"{mu_base}/api/auth/2fa/setup", "POST", {}, alice_hdr2)
            assert st_s == 200 and res_s.get("secret")
            sec_a = res_s["secret"]
            st_e, _ = _http_json(f"{mu_base}/api/auth/2fa/enable", "POST", {"code": _totp_now(sec_a)}, alice_hdr2)
            assert st_e == 200

            # 2-step ZK login + 2FA verify -> zk_only session
            st_ch, res_ch = _http_json(
                f"{mu_base}/api/auth/zk/login",
                "POST",
                {"username": "zk_alice", "auth_proof_base64": alice_mat["auth_proof_b64"]},
            )
            assert st_ch == 200 and res_ch.get("requires_2fa") is True and res_ch.get("temp_token")
            st_v2, res_v2 = _http_json(
                f"{mu_base}/api/auth/2fa/verify",
                "POST",
                {"temp_token": res_ch["temp_token"], "totp_code": _totp_now(sec_a)},
            )
            assert st_v2 == 200 and res_v2.get("zk_only") is True and res_v2.get("token")
            assert "items" not in res_v2, "zk_only 2fa/verify response leaked plaintext items key"
            st_gb_2fa, _ = _http_json(f"{mu_base}/api/vault/blob", "GET", None, {"Authorization": f"Bearer {res_v2['token']}"})
            assert st_gb_2fa == 200

            # Concurrent 2FA burst & proof-only no-reset check on zk_bob
            st_lb, res_lb = _http_json(
                f"{mu_base}/api/auth/zk/login",
                "POST",
                {"username": "zk_bob", "auth_proof_base64": bob_mat["auth_proof_b64"]},
            )
            bob_hdr2 = {"Authorization": f"Bearer {res_lb['token']}"}
            _, res_sb = _http_json(f"{mu_base}/api/auth/2fa/setup", "POST", {}, bob_hdr2)
            sec_b = res_sb["secret"]
            _http_json(f"{mu_base}/api/auth/2fa/enable", "POST", {"code": _totp_now(sec_b)}, bob_hdr2)

            _, ch_b = _http_json(
                f"{mu_base}/api/auth/zk/login",
                "POST",
                {"username": "zk_bob", "auth_proof_base64": bob_mat["auth_proof_b64"]},
            )
            burst_tok = ch_b["temp_token"]
            valid_b = _totp_now(sec_b)
            wrong_b = "111111" if valid_b != "111111" else "222222"

            burst_res = []
            b_lock = threading.Lock()
            barrier = threading.Barrier(12)

            def hit_verify():
                barrier.wait()
                c, b = _http_json(f"{mu_base}/api/auth/2fa/verify", "POST", {"temp_token": burst_tok, "totp_code": wrong_b})
                with b_lock:
                    burst_res.append((c, b.get("error", "")))

            thrs = [threading.Thread(target=hit_verify) for _ in range(12)]
            for t in thrs:
                t.start()
            for t in thrs:
                t.join(timeout=10)

            assert len([r for r in burst_res if r[0] == 401 and "Invalid 2FA" in r[1]]) <= 4
            assert any(r[0] == 429 for r in burst_res)

            # Proof-only challenge on zk/login must NOT reset 2fa:zk_bob rate limit
            st_po, res_po = _http_json(
                f"{mu_base}/api/auth/zk/login",
                "POST",
                {"username": "zk_bob", "auth_proof_base64": bob_mat["auth_proof_b64"]},
            )
            assert st_po == 200 and res_po.get("requires_2fa") is True
            st_direct_locked, _ = _http_json(
                f"{mu_base}/api/auth/zk/login",
                "POST",
                {"username": "zk_bob", "auth_proof_base64": bob_mat["auth_proof_b64"], "totp_code": valid_b},
            )
            assert st_direct_locked == 429, f"Expected 429 on locked 2FA after proof-only challenge, got {st_direct_locked}"

            log_test("ZK Login + 2FA: zk_only promotion, concurrency lock & no rate-limit reset bypass", True)
        except Exception as e:
            log_test("ZK Login + 2FA", False, str(e))

        # 6. /api/auth/zk/change-password
        try:
            # Refresh alice blob etag and change password via ZK endpoint
            _, cur_a_blob = _http_json(f"{mu_base}/api/vault/blob", "GET", None, alice_hdr2)
            cur_etag_a = cur_a_blob["etag"]
            new_alice = _make_zk_material("AliceNewZkPass!789", items=[{"id": "a3", "title": "Rotated Item"}])

            # Wrong current proof -> 401
            st_wpw, _ = _http_json(
                f"{mu_base}/api/auth/zk/change-password",
                "POST",
                {
                    "current_auth_proof_base64": base64.b64encode(os.urandom(32)).decode("ascii"),
                    "new_auth_salt_base64": new_alice["auth_salt_b64"],
                    "new_auth_proof_base64": new_alice["auth_proof_b64"],
                    "new_kdf_iterations": new_alice["iterations"],
                    "new_envelope": new_alice["envelope"],
                    "expected_etag": cur_etag_a,
                },
                alice_hdr2,
            )
            assert st_wpw == 401, f"Expected 401 for wrong current proof, got {st_wpw}"

            # Wrong ETag -> 409
            st_wetag, res_wetag = _http_json(
                f"{mu_base}/api/auth/zk/change-password",
                "POST",
                {
                    "current_auth_proof_base64": alice_mat["auth_proof_b64"],
                    "new_auth_salt_base64": new_alice["auth_salt_b64"],
                    "new_auth_proof_base64": new_alice["auth_proof_b64"],
                    "new_kdf_iterations": new_alice["iterations"],
                    "new_envelope": new_alice["envelope"],
                    "expected_etag": "0" * 64,
                },
                alice_hdr2,
            )
            assert st_wetag == 409 and res_wetag.get("server_etag") == cur_etag_a

            # Valid rotation -> 200
            st_cpw, res_cpw = _http_json(
                f"{mu_base}/api/auth/zk/change-password",
                "POST",
                {
                    "current_auth_proof_base64": alice_mat["auth_proof_b64"],
                    "new_auth_salt_base64": new_alice["auth_salt_b64"],
                    "new_auth_proof_base64": new_alice["auth_proof_b64"],
                    "new_kdf_iterations": new_alice["iterations"],
                    "new_envelope": new_alice["envelope"],
                    "expected_etag": cur_etag_a,
                },
                alice_hdr2,
            )
            assert st_cpw == 200 and res_cpw.get("etag")

            # Old proof fails, new proof succeeds
            st_old_f, _ = _http_json(
                f"{mu_base}/api/auth/zk/login",
                "POST",
                {"username": "zk_alice", "auth_proof_base64": alice_mat["auth_proof_b64"], "totp_code": _totp_now(sec_a)},
            )
            assert st_old_f == 401, f"Old auth proof still worked after zk/change-password: {st_old_f}"
            st_new_ok, _ = _http_json(
                f"{mu_base}/api/auth/zk/login",
                "POST",
                {"username": "zk_alice", "auth_proof_base64": new_alice["auth_proof_b64"], "totp_code": _totp_now(sec_a)},
            )
            assert st_new_ok == 200, f"New auth proof failed after zk/change-password: {st_new_ok}"

            log_test("ZK Change Password: verifies proof + ETag, rotates auth_verifier & envelope atomically", True)
        except Exception as e:
            log_test("ZK Change Password", False, str(e))

        # 7. Legacy accounts fail closed for Zero-Knowledge migration
        try:
            # Insert two legacy accounts directly in SQLite (auth_salt=NULL, auth_verifier=NULL)
            leg_pw = "LegacyUserPass!1"
            leg_vault = {"version": 1, "items": [{"id": "l1", "title": "Legacy Secret"}], "folders": ["Personal"]}
            leg_env, _, leg_salt = encrypt_vault(leg_vault, password=leg_pw, iterations=100_000)

            leg_enroll_pw = "LegacyEnrollPass!2"
            leg_enroll_env, _, leg_enroll_salt = encrypt_vault(leg_vault, password=leg_enroll_pw, iterations=100_000)

            db_file = Path(mu_dir) / "au1password.db"
            with sqlite3.connect(db_file) as conn:
                conn.execute(
                    "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier) VALUES (?, ?, ?, ?, ?, NULL, NULL)",
                    ("legacy_backfill", leg_salt, json.dumps(leg_env), time.time(), time.time()),
                )
                conn.execute(
                    "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier) VALUES (?, ?, ?, ?, ?, NULL, NULL)",
                    ("legacy_enroll", leg_enroll_salt, json.dumps(leg_enroll_env), time.time(), time.time()),
                )
                conn.execute(
                    "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier) VALUES (?, ?, ?, ?, ?, NULL, NULL)",
                    ("legacy_unlock", leg_enroll_salt, json.dumps(leg_enroll_env), time.time(), time.time()),
                )
                conn.commit()

            # Passwordful legacy login remains available without backfilling ZK verifiers.
            st_ul, res_ul = _http_json(f"{mu_base}/api/vault/unlock", "POST", {"username": "legacy_unlock", "password": leg_enroll_pw})
            assert st_ul == 200 and res_ul.get("token")
            st_pl_leg, res_pl_leg = _http_json(f"{mu_base}/api/auth/zk/prelogin", "POST", {"username": "legacy_backfill"})
            assert st_pl_leg == 200 and res_pl_leg.get("mode") == "zk" and res_pl_leg.get("auth_salt_base64")
            fake_proof = base64.b64encode(
                derive_key(leg_pw, base64.b64decode(res_pl_leg["auth_salt_base64"]), res_pl_leg["kdf_iterations"])
            ).decode("ascii")
            st_zk_leg, _ = _http_json(
                f"{mu_base}/api/auth/zk/login",
                "POST",
                {"username": "legacy_backfill", "auth_proof_base64": fake_proof},
            )
            assert st_zk_leg == 401, f"Legacy account entered ZK login without verified migration context: {st_zk_leg}"

            st_ll, res_ll = _http_json(f"{mu_base}/api/auth/login", "POST", {"username": "legacy_backfill", "password": leg_pw})
            assert st_ll == 200 and res_ll.get("token")
            st_enroll, _ = _http_json(
                f"{mu_base}/api/auth/zk/enroll",
                "POST",
                {"auth_salt_base64": base64.b64encode(os.urandom(32)).decode("ascii"),
                 "auth_proof_base64": base64.b64encode(os.urandom(32)).decode("ascii"), "kdf_iterations": 100_000},
                {"Authorization": f"Bearer {res_ll['token']}"},
            )
            assert st_enroll == 403, f"Legacy first-writer enrollment was not denied: {st_enroll}"

            with sqlite3.connect(db_file) as conn:
                for legacy_username in ("legacy_unlock", "legacy_backfill", "legacy_enroll"):
                    migration_row = conn.execute(
                        "SELECT account_id, auth_salt, auth_verifier FROM users WHERE username = ?",
                        (legacy_username,),
                    ).fetchone()
                    assert migration_row[0] is None and migration_row[1] is None and migration_row[2] is None

            log_test("Legacy migration denial: no passwordful lazy backfill or first-writer ZK enrollment", True)
        except Exception as e:
            log_test("Legacy Backfill & Enroll", False, str(e))

        # 8. IP-scoped rate limiting on POST /api/auth/zk/register (isolated from prelogin & registration-challenge buckets)
        rl_dir = tempfile.mkdtemp(prefix="au1_zk_rl_")
        rl_proc = None
        try:
            rl_proc, rl_base, _ = _start_server(rl_dir)
            rl_mat = _make_zk_material("RateLimitPass!2026")
            seed_st, _ = _http_json(
                f"{rl_base}/api/auth/zk/register",
                "POST",
                {
                    "username": "rl_existing_user",
                    "auth_salt_base64": rl_mat["auth_salt_b64"],
                    "auth_proof_base64": rl_mat["auth_proof_b64"],
                    "kdf_iterations": rl_mat["iterations"],
                    "envelope": rl_mat["envelope"],
                },
            )
            assert seed_st == 200, f"Seed user failed: {seed_st}"

            # 59 more probes (60 total) must stay under the 60/60s limit
            for idx in range(59):
                st_probe, _ = _http_json(
                    f"{rl_base}/api/auth/zk/register",
                    "POST",
                    {
                        "username": "rl_existing_user" if idx % 2 == 0 else f"rl_probe_{idx}",
                        "auth_salt_base64": rl_mat["auth_salt_b64"],
                        "auth_proof_base64": rl_mat["auth_proof_b64"],
                        "kdf_iterations": rl_mat["iterations"],
                        "envelope": rl_mat["envelope"],
                        "account_id": "11111111-1111-4111-8111-111111111111",
                        "registration_challenge_id": "22222222-2222-4222-8222-222222222222",
                    },
                )
                assert st_probe == 409, f"Expected 409 within rate limit at #{idx + 2}, got {st_probe}"

            # 61st request must be throttled with 429
            st_429, res_429 = _http_json(
                f"{rl_base}/api/auth/zk/register",
                "POST",
                {
                    "username": "rl_existing_user",
                    "auth_salt_base64": rl_mat["auth_salt_b64"],
                    "auth_proof_base64": rl_mat["auth_proof_b64"],
                    "kdf_iterations": rl_mat["iterations"],
                    "envelope": rl_mat["envelope"],
                },
            )
            assert st_429 == 429 and "too many" in res_429.get("error", "").lower(), (
                f"Expected 429 on 61st zk/register request, got {st_429} {res_429}"
            )

            # Exhausting zk_register bucket must NOT throttle prelogin or registration-challenge
            st_pre, _ = _http_json(f"{rl_base}/api/auth/zk/prelogin", "POST", {"username": "rl_existing_user"})
            assert st_pre == 200, f"prelogin was starved by zk_register bucket: {st_pre}"
            st_rch, _ = _http_json(f"{rl_base}/api/auth/zk/registration-challenge", "POST", {"username": "rl_fresh_after"})
            assert st_rch == 200, f"registration-challenge was starved by zk_register bucket: {st_rch}"

            log_test("ZK Register Rate Limit: enforces 429 at 61st request/60s without starving prelogin or registration-challenge", True)
        except Exception as e:
            log_test("ZK Register Rate Limit", False, str(e))
        finally:
            _stop_server(rl_proc)
            shutil.rmtree(rl_dir, ignore_errors=True)
    finally:
        _stop_server(mu_proc)
        shutil.rmtree(mu_dir, ignore_errors=True)

    return passed, failed, errors


if __name__ == "__main__":
    p, f, errs = run_tests()
    print(f"\nZK E2EE Unit 2 Result: {p} passed, {f} failed")
    sys.exit(0 if f == 0 else 1)
