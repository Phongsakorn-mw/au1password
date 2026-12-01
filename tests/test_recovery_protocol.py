#!/usr/bin/env python3
import base64
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from app.server import _compute_envelope_etag, decrypt_vault, derive_key, encrypt_vault
from app.recovery import verify_p256_signature


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_b64u(value):
    return base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))


def _http_json(url, method="GET", payload=None, headers=None):
    request_headers = {"Content-Type": "application/json"} if payload is not None else {}
    if headers:
        request_headers.update(headers)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=8) as response:
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        raw = error.read().decode("utf-8")
        try:
            return error.code, json.loads(raw) if raw else {}
        except Exception:
            return error.code, {"error": raw}


def _start_server(data_dir, log_handle=None):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind(("127.0.0.1", 0))
        port = server_socket.getsockname()[1]
    env = os.environ.copy()
    env["AU1_DATA_DIR"] = data_dir
    env["PORT"] = str(port)
    sink = log_handle if log_handle is not None else subprocess.DEVNULL
    process = subprocess.Popen(
        [sys.executable, str(ROOT_DIR / "app" / "server.py"), "--headless"],
        env=env,
        stdout=sink,
        stderr=subprocess.STDOUT if log_handle is not None else subprocess.DEVNULL,
    )
    base_url = f"http://127.0.0.1:{port}"
    for _ in range(80):
        try:
            status, _ = _http_json(f"{base_url}/api/vault/status")
            if status == 200:
                return process, base_url
        except Exception:
            time.sleep(0.1)
    process.terminate()
    raise RuntimeError("Isolated recovery-protocol server failed to start")


def _stop_server(process):
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()


def _public_key(private_key):
    raw = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return _b64u(raw)


def _sign(private_key, message):
    der_signature = private_key.sign(message, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der_signature)
    return _b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def _new_wrapper(generation):
    return {
        "format": "au1password-recovery-wrap-v1",
        "key_id": str(uuid.uuid4()),
        "generation": generation,
        "vault_key_id": str(uuid.uuid4()),
        "vault_format": "au1password-vault-v1",
        "kdf_algorithm": "HKDF-SHA256",
        "wrap_algorithm": "AES-256-GCM",
        "salt_base64": _b64u(os.urandom(32)),
        "iv_base64": _b64u(os.urandom(12)),
        "ciphertext_base64": _b64u(os.urandom(48)),
    }


def _new_account(base_url, username=None):
    username = username or f"recover_{secrets.token_hex(5)}"
    password = "Protocol-test-password"
    auth_salt = os.urandom(32)
    auth_proof = derive_key(password, auth_salt, 100_000)
    envelope, _, _ = encrypt_vault({"version": 1, "items": []}, password=password, iterations=100_000)
    status, result = _http_json(
        f"{base_url}/api/auth/zk/register",
        "POST",
        {
            "username": username,
            "auth_salt_base64": base64.b64encode(auth_salt).decode("ascii"),
            "auth_proof_base64": base64.b64encode(auth_proof).decode("ascii"),
            "kdf_iterations": 100_000,
            "envelope": envelope,
        },
    )
    assert status == 200 and result.get("token") and result.get("account_id"), "ZK registration did not return an immutable account id"
    token = result["token"]
    headers = {"Authorization": f"Bearer {token}"}
    state_status, state = _http_json(
        f"{base_url}/api/recovery/state?account_id={urllib.parse.quote(result['account_id'])}",
        headers=headers,
    )
    assert state_status == 200, "New ZK registration could not read its recovery state"
    return {
        "username": username,
        "password": password,
        "auth_proof": auth_proof,
        "auth_salt": auth_salt,
        "envelope": envelope,
        "account_id": result["account_id"],
        "token": token,
        "headers": headers,
        "version": state["account_version"],
        "etag": state["account_etag"],
        "recovery_generation": state["recovery_generation"],
    }


def _enroll_recovery(base_url, account, private_key=None, include_extra=None):
    private_key = private_key or ec.generate_private_key(ec.SECP256R1())
    body = {
        "account_id": account["account_id"],
        "expected_version": account["version"],
        "expected_etag": account["etag"],
        "recovery_public_key_base64url": _public_key(private_key),
        "recovery_wrapper": _new_wrapper(1),
    }
    if include_extra:
        body.update(include_extra)
    status, result = _http_json(
        f"{base_url}/api/recovery/enrollment",
        "PUT",
        body,
        account["headers"],
    )
    if status == 200:
        account["version"] = result["account_version"]
        account["etag"] = result["account_etag"]
        account["recovery_generation"] = result["recovery_generation"]
    return status, result, private_key


def _account_state(base_url, account):
    status, state = _http_json(
        f"{base_url}/api/recovery/state?account_id={urllib.parse.quote(account['account_id'])}",
        headers=account["headers"],
    )
    assert status == 200, "Authenticated account could not read recovery state"
    account["version"] = state["account_version"]
    account["etag"] = state["account_etag"]
    account["recovery_generation"] = state["recovery_generation"]
    return state


def _challenge(base_url, account, purpose, headers=None, **extra):
    body = {
        "account_id": account["account_id"],
        "expected_version": account["version"],
        "expected_etag": account["etag"],
        "purpose": purpose,
        **extra,
    }
    if purpose in ("recovery", "recovery_rotate"):
        body["expected_generation"] = account["recovery_generation"]
    status, result = _http_json(
        f"{base_url}/api/recovery/challenge",
        "POST",
        body,
        headers,
    )
    assert status == 200, "Challenge issuance failed"
    return result


def _signature_body(challenge, private_key, extra=None):
    return {
        "account_id": challenge["account_id"],
        "challenge_id": challenge["challenge_id"],
        "signature_base64url": _sign(private_key, _decode_b64u(challenge["message_base64url"])),
        **(extra or {}),
    }


def _run_case(name, test_fn):
    try:
        test_fn()
        print(f"  PASS {name}")
        return 1, 0, []
    except Exception as error:
        detail = f"{name}: {type(error).__name__}: {error}"
        print(f"  FAIL {detail}")
        return 0, 1, [detail]


def _recovery_wrap_aad(account_id, wrapper):
    return json.dumps({
        "format": wrapper["format"],
        "version": 1,
        "account_id": account_id,
        "key_id": wrapper["key_id"],
        "generation": wrapper["generation"],
        "vault_key_id": wrapper["vault_key_id"],
        "vault_format": wrapper["vault_format"],
        "kdf_algorithm": wrapper["kdf_algorithm"],
        "wrap_algorithm": wrapper["wrap_algorithm"],
        "salt_base64": wrapper["salt_base64"],
        "iv_base64": wrapper["iv_base64"],
    }, separators=(",", ":"), sort_keys=False).encode("utf-8")


def _wrap_kvault(private_key, account_id, generation, k_vault, vault_key_id=None):
    scalar = private_key.private_numbers().private_value.to_bytes(32, "big")
    key_id = str(uuid.uuid4())
    vault_key_id = vault_key_id or str(uuid.uuid4())
    salt = os.urandom(32)
    iv = os.urandom(12)
    info = b"\x00".join([
        b"au1password/recovery-wrap/v1",
        account_id.encode("ascii"),
        vault_key_id.encode("ascii"),
        str(generation).encode("ascii"),
    ])
    wrap_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(scalar)
    wrapper = {
        "format": "au1password-recovery-wrap-v1",
        "key_id": key_id,
        "generation": generation,
        "vault_key_id": vault_key_id,
        "vault_format": "au1password-vault-v1",
        "kdf_algorithm": "HKDF-SHA256",
        "wrap_algorithm": "AES-256-GCM",
        "salt_base64": _b64u(salt),
        "iv_base64": _b64u(iv),
        "ciphertext_base64": "",
    }
    aad = _recovery_wrap_aad(account_id, wrapper)
    wrapper["ciphertext_base64"] = _b64u(AESGCM(wrap_key).encrypt(iv, k_vault, aad))
    return wrapper


def _unwrap_kvault(private_key, account_id, wrapper):
    scalar = private_key.private_numbers().private_value.to_bytes(32, "big")
    salt = _decode_b64u(wrapper["salt_base64"])
    iv = _decode_b64u(wrapper["iv_base64"])
    ciphertext = _decode_b64u(wrapper["ciphertext_base64"])
    info = b"\x00".join([
        b"au1password/recovery-wrap/v1",
        account_id.encode("ascii"),
        wrapper["vault_key_id"].encode("ascii"),
        str(wrapper["generation"]).encode("ascii"),
    ])
    wrap_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(scalar)
    aad = _recovery_wrap_aad(account_id, wrapper)
    return AESGCM(wrap_key).decrypt(iv, ciphertext, aad)


def run_tests():
    passed = 0
    failed = 0
    errors = []
    temp_dir = tempfile.mkdtemp(prefix="au1-recovery-qa-")
    log_path = Path(temp_dir) / "server.log"
    log_handle = open(log_path, "w+", encoding="utf-8")
    process = None
    try:
        process, base_url = _start_server(temp_dir, log_handle=log_handle)

        def test_registration_has_uuid_and_recovery_crypto_binding():
            account = _new_account(base_url)
            unauthenticated_status, _, _ = _enroll_recovery(base_url, {**account, "headers": {}})
            assert unauthenticated_status == 401, "Unauthenticated recovery-key enrollment was accepted"
            status, _, private_key = _enroll_recovery(base_url, account)
            assert status == 200, f"P-256 recovery-key enrollment was rejected ({status})"
            state = _account_state(base_url, account)
            challenge = _challenge(base_url, account, "recovery")
            response_status, response = _http_json(
                f"{base_url}/api/recovery/verify",
                "POST",
                _signature_body(challenge, private_key),
            )
            assert response_status == 200 and response.get("recovery_token"), "Valid P-256 proof did not receive a recovery-scoped token"
            material_status, material = _http_json(
                f"{base_url}/api/recovery/material?account_id={urllib.parse.quote(account['account_id'])}"
                f"&expected_version={state['account_version']}&expected_etag={urllib.parse.quote(state['account_etag'])}",
                headers={"Authorization": f"Bearer {response['recovery_token']}"},
            )
            assert material_status == 200 and material.get("envelope") == account["envelope"], "Recovery token could not read the bound encrypted material"

        def test_cross_account_signature_and_replay_rejected():
            alice = _new_account(base_url)
            _, _, alice_key = _enroll_recovery(base_url, alice)
            bob = _new_account(base_url)
            stolen_session_status, _ = _http_json(
                f"{base_url}/api/recovery/state?account_id={urllib.parse.quote(bob['account_id'])}",
                headers=alice["headers"],
            )
            assert stolen_session_status == 401, "Authenticated session was not bound to its account UUID"
            challenge = _challenge(base_url, alice, "recovery")
            valid_signature = _signature_body(challenge, alice_key)["signature_base64url"]
            signed_message = _decode_b64u(challenge["message_base64url"])
            assert verify_p256_signature(_public_key(alice_key), valid_signature, signed_message), "Local P-256 signature verification failed"
            assert not verify_p256_signature(_public_key(alice_key), _b64u(os.urandom(64)), signed_message), "Invalid P-256 signature was accepted"
            wrong_account_status, wrong_account = _http_json(
                f"{base_url}/api/recovery/verify",
                "POST",
                {**_signature_body(challenge, alice_key), "account_id": bob["account_id"]},
            )
            assert wrong_account_status == 401 and "recovery_token" not in wrong_account, "Cross-account challenge was accepted"
            valid_status, valid_result = _http_json(
                f"{base_url}/api/recovery/verify",
                "POST",
                _signature_body(challenge, alice_key),
            )
            assert valid_status == 200, f"Unconsumed recovery challenge did not verify ({valid_status})"
            replay_status, replay_result = _http_json(
                f"{base_url}/api/recovery/verify",
                "POST",
                _signature_body(challenge, alice_key),
            )
            assert replay_status == 401 and replay_result == wrong_account, "Recovery challenge replay response differed or was accepted"

        def test_staging_activation_and_one_time_concurrent_use():
            account = _new_account(base_url)
            _, _, recovery_key = _enroll_recovery(base_url, account)
            codes = []
            for _ in range(10):
                private_key = ec.generate_private_key(ec.SECP256R1())
                codes.append({"code_id": str(uuid.uuid4()), "private_key": private_key, "public_key_base64url": _public_key(private_key)})
            stage_id = str(uuid.uuid4())
            stage_payload = {
                "account_id": account["account_id"],
                "expected_version": account["version"],
                "expected_etag": account["etag"],
                "set_id": stage_id,
                "codes": [{"code_id": code["code_id"], "public_key_base64url": code["public_key_base64url"]} for code in codes],
            }
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute(
                    "CREATE TRIGGER fail_backup_stage BEFORE UPDATE OF account_version ON users "
                    "BEGIN SELECT RAISE(ABORT, 'backup stage atomicity test'); END"
                )
                conn.commit()
            failed_stage_status, _ = _http_json(
                f"{base_url}/api/backup-codes/stage", "POST", stage_payload, account["headers"]
            )
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute("DROP TRIGGER fail_backup_stage")
                state_after_failed_stage = conn.execute(
                    "SELECT account_version, (SELECT count(*) FROM backup_sets WHERE account_id = users.account_id), "
                    "(SELECT count(*) FROM backup_keys WHERE account_id = users.account_id) FROM users WHERE account_id = ?",
                    (account["account_id"],),
                ).fetchone()
                conn.commit()
            assert failed_stage_status == 500, "Injected backup-stage database failure was hidden"
            assert state_after_failed_stage == (account["version"], 0, 0), "Failed backup staging left partial records or advanced the account version"
            stage_status, stage = _http_json(
                f"{base_url}/api/backup-codes/stage",
                "POST",
                stage_payload,
                account["headers"],
            )
            assert stage_status == 200 and stage.get("status") == "staged", "Backup-code set did not stage"
            account["version"] = stage["account_version"]
            account["etag"] = stage["account_etag"]
            activation = _challenge(base_url, account, "backup_activate", account["headers"], set_id=stage_id, code_id=codes[0]["code_id"])
            activation_body = _signature_body(activation, codes[0]["private_key"], {
                "set_id": stage_id,
                "code_id": codes[0]["code_id"],
                "expected_version": account["version"],
                "expected_etag": account["etag"],
            })
            activation_status, activation_result = _http_json(
                f"{base_url}/api/backup-codes/activate", "POST", activation_body, account["headers"]
            )
            assert activation_status == 200 and activation_result.get("remaining_count") == 10, "Backup-code set did not activate after proof"
            account["version"] = activation_result["account_version"]
            account["etag"] = activation_result["account_etag"]
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE account_id = ?", ("JBSWY3DPEHPK3PXP", account["account_id"]))
                conn.commit()
            login_status, login = _http_json(
                f"{base_url}/api/auth/zk/login",
                "POST",
                {"username": account["username"], "auth_proof_base64": base64.b64encode(account["auth_proof"]).decode("ascii")},
            )
            assert login_status == 200 and login.get("requires_2fa") and login.get("temp_token"), "Normal ZK login did not enter the pending 2FA state"
            login_headers = {"Authorization": f"Bearer {login['temp_token']}"}
            use_challenge = _challenge(base_url, account, "backup_use", login_headers, code_id=codes[1]["code_id"])
            use_payload = _signature_body(use_challenge, codes[1]["private_key"], {
                "code_id": codes[1]["code_id"],
                "expected_version": account["version"],
                "expected_etag": account["etag"],
            })
            request_headers = {**login_headers, "Content-Type": "application/json"}
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: _http_json(f"{base_url}/api/backup-codes/use", "POST", use_payload, request_headers), range(2)))
            assert sum(status == 200 for status, _ in results) == 1, "Concurrent duplicate backup-code use did not have exactly one winner"
            success = next(body for status, body in results if status == 200)
            assert success.get("remaining_count") == 9 and success.get("token"), "Backup-code use did not atomically complete pending 2FA"
            account["headers"] = {"Authorization": f"Bearer {success['token']}"}
            login_headers = account["headers"]
            replay_status, _ = _http_json(f"{base_url}/api/backup-codes/use", "POST", use_payload, request_headers)
            assert replay_status in (401, 409), "Backup-code replay was accepted"

            _account_state(base_url, account)
            replacement_codes = []
            for _ in range(10):
                private_key = ec.generate_private_key(ec.SECP256R1())
                replacement_codes.append({"code_id": str(uuid.uuid4()), "private_key": private_key, "public_key_base64url": _public_key(private_key)})
            replacement_set_id = str(uuid.uuid4())
            replacement_status, replacement = _http_json(
                f"{base_url}/api/backup-codes/stage", "POST",
                {"account_id": account["account_id"], "expected_version": account["version"], "expected_etag": account["etag"],
                 "set_id": replacement_set_id, "codes": [{"code_id": code["code_id"], "public_key_base64url": code["public_key_base64url"]} for code in replacement_codes]},
                login_headers,
            )
            assert replacement_status == 200 and replacement.get("status") == "staged", "Backup replacement failed to stage"
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute("UPDATE backup_sets SET expires_at = ? WHERE set_id = ?", (time.time() - 1, replacement_set_id))
                conn.commit()
            expired_status, _ = _http_json(
                f"{base_url}/api/recovery/challenge", "POST",
                {"account_id": account["account_id"], "expected_version": replacement["account_version"],
                 "expected_etag": replacement["account_etag"], "purpose": "backup_activate",
                 "set_id": replacement_set_id, "code_id": replacement_codes[0]["code_id"]},
                login_headers,
            )
            assert expired_status == 401, "Expired staged backup-key set received an activation challenge"
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                active_set = conn.execute("SELECT backup_active_set_id FROM users WHERE account_id = ?", (account["account_id"],)).fetchone()[0]
                active_codes = conn.execute("SELECT count(*) FROM backup_keys WHERE account_id = ? AND set_id = ? AND status = 'active'", (account["account_id"], active_set)).fetchone()[0]
            assert active_set == stage_id and active_codes == 9, "Expired staged replacement changed the active backup set"

        def test_registration_challenge_and_stale_version_binding():
            username = f"challenged_{secrets.token_hex(5)}"
            challenge_status, registration = _http_json(
                f"{base_url}/api/auth/zk/registration-challenge", "POST", {"username": username}
            )
            assert challenge_status == 200 and registration.get("account_id") and registration.get("challenge_id"), "Registration challenge did not issue an immutable UUID"
            password = "Registration-challenge-password"
            auth_salt = os.urandom(32)
            auth_proof = derive_key(password, auth_salt, 100_000)
            envelope, _, _ = encrypt_vault({"version": 1, "items": []}, password=password, iterations=100_000)
            recovery_key = ec.generate_private_key(ec.SECP256R1())
            register_body = {
                "username": username,
                "auth_salt_base64": base64.b64encode(auth_salt).decode("ascii"),
                "auth_proof_base64": base64.b64encode(auth_proof).decode("ascii"),
                "kdf_iterations": 100_000,
                "envelope": envelope,
                "account_id": registration["account_id"],
                "registration_challenge_id": registration["challenge_id"],
                "recovery_public_key_base64url": _public_key(recovery_key),
                "recovery_wrapper": _new_wrapper(1),
            }
            register_status, created = _http_json(f"{base_url}/api/auth/zk/register", "POST", register_body)
            assert register_status == 200 and created.get("account_id") == registration["account_id"] and created.get("recovery_generation") == 1, "Registration challenge did not bind the recovery metadata to the new account"
            replay_status, replay_body = _http_json(f"{base_url}/api/auth/zk/register", "POST", {**register_body, "username": f"replay_{secrets.token_hex(4)}"})
            assert replay_status == 409, "Registration challenge was accepted more than once or for a different account"
            assert replay_body.get("error") == "Unable to process recovery request" and replay_body.get("code") is None, (
                f"Replayed registration challenge must return generic recovery error, got {replay_body}"
            )

            # Expired and wrong-account registration challenges still return generic recovery error (409)
            exp_uname = f"exp_{secrets.token_hex(4)}"
            exp_st, exp_ch = _http_json(f"{base_url}/api/auth/zk/registration-challenge", "POST", {"username": exp_uname})
            assert exp_st == 200
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute("UPDATE recovery_challenges SET expires_at = ? WHERE challenge_id = ?", (time.time() - 10, exp_ch["challenge_id"]))
                conn.commit()
            exp_reg_st, exp_reg_body = _http_json(
                f"{base_url}/api/auth/zk/register",
                "POST",
                {
                    **register_body,
                    "username": exp_uname,
                    "account_id": exp_ch["account_id"],
                    "registration_challenge_id": exp_ch["challenge_id"],
                },
            )
            assert exp_reg_st == 409 and exp_reg_body.get("error") == "Unable to process recovery request", (
                f"Expired registration challenge error mismatch: {exp_reg_st} {exp_reg_body}"
            )

            mismatch_st, mismatch_ch = _http_json(f"{base_url}/api/auth/zk/registration-challenge", "POST", {"username": f"mis_{secrets.token_hex(4)}"})
            assert mismatch_st == 200
            mismatch_reg_st, mismatch_reg_body = _http_json(
                f"{base_url}/api/auth/zk/register",
                "POST",
                {
                    **register_body,
                    "username": f"mis_other_{secrets.token_hex(4)}",
                    "account_id": str(uuid.uuid4()),
                    "registration_challenge_id": mismatch_ch["challenge_id"],
                },
            )
            assert mismatch_reg_st == 409 and mismatch_reg_body.get("error") == "Unable to process recovery request", (
                f"Wrong-account registration challenge error mismatch: {mismatch_reg_st} {mismatch_reg_body}"
            )

            # Malformed recovery field returns 400 generic recovery error, while non-recovery validation error returns specific ValueError
            bad_rec_st, bad_rec_body = _http_json(
                f"{base_url}/api/auth/zk/register",
                "POST",
                {
                    **register_body,
                    "username": f"badrec_{secrets.token_hex(4)}",
                    "recovery_public_key_base64url": "not-a-valid-p256-key",
                },
            )
            assert bad_rec_st == 400 and bad_rec_body.get("error") == "Unable to process recovery request", (
                f"Malformed recovery field 400 mismatch: {bad_rec_st} {bad_rec_body}"
            )
            bad_salt_st, bad_salt_body = _http_json(
                f"{base_url}/api/auth/zk/register",
                "POST",
                {
                    "username": f"badsalt_{secrets.token_hex(4)}",
                    "auth_salt_base64": "short",
                    "auth_proof_base64": base64.b64encode(auth_proof).decode("ascii"),
                    "kdf_iterations": 100_000,
                    "envelope": envelope,
                },
            )
            assert bad_salt_st == 400 and "auth_salt_base64" in bad_salt_body.get("error", ""), (
                f"Non-recovery 400 error mismatch: {bad_salt_st} {bad_salt_body}"
            )

            account = _new_account(base_url)
            stale_status, _ = _http_json(
                f"{base_url}/api/recovery/enrollment", "PUT",
                {"account_id": account["account_id"], "expected_version": account["version"] + 1,
                 "expected_etag": account["etag"], "recovery_public_key_base64url": _public_key(recovery_key),
                 "recovery_wrapper": _new_wrapper(1)},
                account["headers"],
            )
            assert stale_status == 409, "Enrollment ignored a stale expected account version/ETag"
            unchanged = _account_state(base_url, account)
            assert unchanged["recovery_generation"] == 0 and unchanged["account_version"] == account["version"], "Stale enrollment mutated account state"

        def test_expired_recovery_challenge_fails_closed():
            account = _new_account(base_url)
            _, _, private_key = _enroll_recovery(base_url, account)
            challenge = _challenge(base_url, account, "recovery")
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute("UPDATE recovery_challenges SET expires_at = ? WHERE challenge_id = ?", (time.time() - 1, challenge["challenge_id"]))
                conn.commit()
            expired_status, result = _http_json(
                f"{base_url}/api/recovery/verify", "POST", _signature_body(challenge, private_key)
            )
            assert expired_status == 401 and "recovery_token" not in result, "Expired recovery challenge was accepted"

        def test_password_change_rotates_recovery_wrapper_atomically():
            account = _new_account(base_url)
            _, _, old_recovery_key = _enroll_recovery(base_url, account)
            challenge = _challenge(base_url, account, "recovery_rotate", account["headers"])
            new_password = "Changed-local-password"
            new_auth_salt = os.urandom(32)
            new_auth_proof = derive_key(new_password, new_auth_salt, 100_000)
            new_envelope, _, _ = encrypt_vault({"version": 1, "items": [{"id": "password-change"}]}, password=new_password, iterations=100_000)
            new_recovery_key = ec.generate_private_key(ec.SECP256R1())
            body = {
                "current_auth_proof_base64": base64.b64encode(account["auth_proof"]).decode("ascii"),
                "new_auth_salt_base64": base64.b64encode(new_auth_salt).decode("ascii"),
                "new_auth_proof_base64": base64.b64encode(new_auth_proof).decode("ascii"),
                "new_kdf_iterations": 100_000,
                "new_envelope": new_envelope,
                "expected_etag": _compute_envelope_etag(account["envelope"]),
                "account_id": account["account_id"],
                "expected_version": account["version"],
                "expected_account_etag": account["etag"],
                "recovery_rotation_challenge_id": challenge["challenge_id"],
                "recovery_rotation_signature_base64url": _sign(old_recovery_key, _decode_b64u(challenge["message_base64url"])),
                "new_recovery_public_key_base64url": _public_key(new_recovery_key),
                "new_recovery_wrapper": _new_wrapper(account["recovery_generation"] + 1),
            }
            old_version = account["version"]
            status, result = _http_json(f"{base_url}/api/auth/zk/change-password", "POST", body, account["headers"])
            assert status == 200 and result.get("recovery_generation") == 2, "Password change did not atomically rotate the recovery wrapper"
            next_state = _account_state(base_url, account)
            assert next_state["recovery_generation"] == 2 and next_state["account_version"] == old_version + 1, "Password change did not advance the account generation/version"
            next_challenge = _challenge(base_url, account, "recovery")
            old_key_status, _ = _http_json(f"{base_url}/api/recovery/verify", "POST", _signature_body(next_challenge, old_recovery_key))
            assert old_key_status == 401, "Previous recovery key remained valid after password rotation"
            fresh_challenge = _challenge(base_url, account, "recovery")
            new_key_status, new_key_result = _http_json(f"{base_url}/api/recovery/verify", "POST", _signature_body(fresh_challenge, new_recovery_key))
            assert new_key_status == 200 and new_key_result.get("recovery_token"), "Replacement recovery key did not verify after password rotation"

        def test_recovery_rotation_revokes_old_sessions_and_is_atomic():
            account = _new_account(base_url)
            _, _, recovery_key = _enroll_recovery(base_url, account)
            staged_codes = []
            for _ in range(10):
                private_key = ec.generate_private_key(ec.SECP256R1())
                staged_codes.append({"code_id": str(uuid.uuid4()), "private_key": private_key, "public_key_base64url": _public_key(private_key)})
            stage_id = str(uuid.uuid4())
            stage_status, stage = _http_json(
                f"{base_url}/api/backup-codes/stage", "POST",
                {"account_id": account["account_id"], "expected_version": account["version"], "expected_etag": account["etag"], "set_id": stage_id,
                 "codes": [{"code_id": code["code_id"], "public_key_base64url": code["public_key_base64url"]} for code in staged_codes]},
                account["headers"],
            )
            assert stage_status == 200, "Backup setup for atomicity test failed"
            account["version"], account["etag"] = stage["account_version"], stage["account_etag"]
            challenge = _challenge(base_url, account, "backup_activate", account["headers"], set_id=stage_id, code_id=staged_codes[0]["code_id"])
            activation = _signature_body(challenge, staged_codes[0]["private_key"], {"set_id": stage_id, "code_id": staged_codes[0]["code_id"], "expected_version": account["version"], "expected_etag": account["etag"]})
            activation_status, activation_result = _http_json(f"{base_url}/api/backup-codes/activate", "POST", activation, account["headers"])
            assert activation_status == 200, "Backup setup activation for atomicity test failed"
            account["version"], account["etag"] = activation_result["account_version"], activation_result["account_etag"]

            challenge = _challenge(base_url, account, "recovery")
            verified_status, verified = _http_json(f"{base_url}/api/recovery/verify", "POST", _signature_body(challenge, recovery_key))
            assert verified_status == 200, f"Recovery proof for atomicity test failed ({verified_status})"
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE account_id = ?", ("JBSWY3DPEHPK3PXP", account["account_id"]))
                conn.commit()
            new_auth_salt = os.urandom(32)
            new_envelope, _, _ = encrypt_vault({"version": 1, "items": [{"id": "rotated"}]}, password="New local password", iterations=100_000)
            new_recovery_key = ec.generate_private_key(ec.SECP256R1())
            before = _account_state(base_url, account)
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute(
                    "CREATE TRIGGER fail_recovery_delete BEFORE DELETE ON backup_keys "
                    "BEGIN SELECT RAISE(ABORT, 'atomicity test'); END"
                )
                conn.commit()
            completion = {
                "account_id": account["account_id"],
                "expected_version": account["version"],
                "expected_etag": account["etag"],
                "new_auth_salt_base64": base64.b64encode(new_auth_salt).decode("ascii"),
                "new_auth_proof_base64": base64.b64encode(derive_key("New local password", new_auth_salt, 100_000)).decode("ascii"),
                "new_kdf_iterations": 100_000,
                "new_envelope": new_envelope,
                "recovery_public_key_base64url": _public_key(new_recovery_key),
                "recovery_wrapper": _new_wrapper(before["recovery_generation"] + 1),
            }
            failed_status, _ = _http_json(
                f"{base_url}/api/recovery/complete", "POST", completion,
                {"Authorization": f"Bearer {verified['recovery_token']}"},
            )
            assert failed_status >= 400, "Injected recovery-completion failure unexpectedly committed"
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute("DROP TRIGGER fail_recovery_delete")
                row = conn.execute("SELECT account_version, recovery_generation, envelope, totp_enabled FROM users WHERE account_id = ?", (account["account_id"],)).fetchone()
                remaining_keys = conn.execute("SELECT count(*) FROM backup_keys WHERE account_id = ?", (account["account_id"],)).fetchone()[0]
                conn.commit()
            assert row[0] == before["account_version"] and row[1] == before["recovery_generation"] and row[3] == 1, "Failed recovery completion partially advanced generations or disabled TOTP"
            assert json.loads(row[2]) == account["envelope"] and remaining_keys == 10, "Failed recovery completion partially replaced ciphertext or backup factors"

            success_status, success = _http_json(
                f"{base_url}/api/recovery/complete", "POST", completion,
                {"Authorization": f"Bearer {verified['recovery_token']}"},
            )
            assert success_status == 200 and success.get("recovery_generation") == before["recovery_generation"] + 1, f"Recovery generation did not rotate atomically ({success_status})"
            old_session_status, _ = _http_json(
                f"{base_url}/api/recovery/state?account_id={urllib.parse.quote(account['account_id'])}",
                headers=account["headers"],
            )
            assert old_session_status == 401, "Recovery completion did not revoke the prior authenticated session"
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                fields = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
                forbidden = {"master_password", "k_auth", "k_vault", "recovery_private_scalar", "backup_code_plaintext"}
                factor_state = conn.execute("SELECT totp_enabled, backup_active_set_id FROM users WHERE account_id = ?", (account["account_id"],)).fetchone()
                old_key_count = conn.execute("SELECT count(*) FROM backup_keys WHERE account_id = ?", (account["account_id"],)).fetchone()[0]
                serialized = Path(temp_dir, "au1password.db").read_bytes()
            assert not forbidden.intersection(fields), "Database schema contains a prohibited secret field"
            assert all(secret not in serialized for secret in (account["password"].encode(), b"recovery phrase sentinel", b"backup code sentinel")), "Database persisted a protocol secret sentinel"
            assert factor_state == (0, None) and old_key_count == 0, "Recovery completion did not remove old 2FA backup factors"
            old_material_status, _ = _http_json(
                f"{base_url}/api/recovery/material?account_id={urllib.parse.quote(account['account_id'])}"
                f"&expected_version={success['account_version']}&expected_etag={urllib.parse.quote(success['account_etag'])}",
                headers={"Authorization": f"Bearer {verified['recovery_token']}"},
            )
            assert old_material_status == 401, "Recovery completion did not revoke its scoped token"

        def test_rate_limit_and_unverified_legacy_migration_denial():
            account = _new_account(base_url)
            _, _, recovery_key = _enroll_recovery(base_url, account)
            invalid_signature = _b64u(os.urandom(64))
            statuses = []
            for _ in range(5):
                challenge = _challenge(base_url, account, "recovery")
                status, _ = _http_json(f"{base_url}/api/recovery/verify", "POST", {
                    "account_id": account["account_id"], "challenge_id": challenge["challenge_id"], "signature_base64url": invalid_signature,
                })
                statuses.append(status)
            assert statuses[-1] == 429, "Fifth failed recovery proof did not rate-limit"
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute("UPDATE recovery_rate_limits SET window_started_at = ? WHERE account_id = ?", (time.time() - 901, account["account_id"]))
                conn.commit()
            challenge = _challenge(base_url, account, "recovery")
            after_window, _ = _http_json(f"{base_url}/api/recovery/verify", "POST", {
                "account_id": account["account_id"], "challenge_id": challenge["challenge_id"], "signature_base64url": invalid_signature,
            })
            assert after_window == 401, "Expired recovery rate window caused a permanent lockout"

            legacy_username = f"legacy_{secrets.token_hex(5)}"
            legacy_password = "Legacy-only-password"
            legacy_envelope, _, _ = encrypt_vault({"version": 1, "items": []}, password=legacy_password, iterations=100_000)
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute(
                    "INSERT INTO users (username, salt, envelope, created_at, updated_at, auth_salt, auth_verifier) VALUES (?, ?, ?, ?, ?, NULL, NULL)",
                    (legacy_username, legacy_envelope["kdf"]["salt_base64"], json.dumps(legacy_envelope), time.time(), time.time()),
                )
                conn.commit()
            prelogin_status, prelogin = _http_json(f"{base_url}/api/auth/zk/prelogin", "POST", {"username": legacy_username})
            assert prelogin_status == 200 and prelogin.get("mode") != "legacy_upgrade_required", "Legacy prelogin advertises passwordful lazy migration"
            login_status, login = _http_json(f"{base_url}/api/vault/unlock", "POST", {"username": legacy_username, "password": legacy_password})
            assert login_status == 200, "Legacy login compatibility changed unexpectedly"
            denied_status, _ = _http_json(
                f"{base_url}/api/auth/zk/enroll", "POST",
                {"auth_salt_base64": base64.b64encode(os.urandom(32)).decode(), "auth_proof_base64": base64.b64encode(os.urandom(32)).decode()},
                {"Authorization": f"Bearer {login['token']}"},
            )
            assert denied_status == 403, "Unverified legacy account was allowed to enroll a first ZK credential"
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                row = conn.execute("SELECT account_id, auth_salt, auth_verifier FROM users WHERE username = ?", (legacy_username,)).fetchone()
            assert row == (None, None, None), "Legacy account changed during denied migration"

        def test_recovery_wrap_aad_tamper_and_vault_decrypt():
            account = _new_account(base_url)
            sentinel_item = {"id": "item-1", "title": "SentinelVaultSecretTitle-991"}
            envelope, k_vault, _ = encrypt_vault(
                {"version": 1, "items": [sentinel_item]},
                password=account["password"],
                iterations=100_000,
            )
            recovery_key = ec.generate_private_key(ec.SECP256R1())
            wrapper = _wrap_kvault(recovery_key, account["account_id"], 1, k_vault)
            enroll_status, _, _ = _enroll_recovery(
                base_url,
                account,
                private_key=recovery_key,
                include_extra={"recovery_wrapper": wrapper},
            )
            assert enroll_status == 200, "Failed to enroll real HKDF+AESGCM recovery wrapper"
            put_status, put_res = _http_json(
                f"{base_url}/api/vault/blob",
                "PUT",
                {"envelope": envelope, "expected_etag": _compute_envelope_etag(account["envelope"])},
                account["headers"],
            )
            assert put_status == 200 and put_res.get("etag"), "Failed to upload sentinel encrypted vault"
            state = _account_state(base_url, account)
            challenge = _challenge(base_url, account, "recovery")
            verify_status, verified = _http_json(
                f"{base_url}/api/recovery/verify", "POST", _signature_body(challenge, recovery_key)
            )
            assert verify_status == 200
            mat_status, material = _http_json(
                f"{base_url}/api/recovery/material?account_id={urllib.parse.quote(account['account_id'])}"
                f"&expected_version={state['account_version']}&expected_etag={urllib.parse.quote(state['account_etag'])}",
                headers={"Authorization": f"Bearer {verified['recovery_token']}"},
            )
            assert mat_status == 200
            fetched_wrapper = material["recovery_wrapper"]
            unwrapped_k_vault = _unwrap_kvault(recovery_key, account["account_id"], fetched_wrapper)
            assert unwrapped_k_vault == k_vault, "Unwrapped K_vault did not match original K_vault"
            decrypted, _, _ = decrypt_vault(material["envelope"], key=unwrapped_k_vault)
            assert decrypted["items"] == [sentinel_item], "Decrypted vault did not match sentinel item"

            wrong_key = ec.generate_private_key(ec.SECP256R1())
            for tamper_desc, fn in (
                ("wrong R", lambda: _unwrap_kvault(wrong_key, account["account_id"], fetched_wrapper)),
                ("wrong account_id", lambda: _unwrap_kvault(recovery_key, str(uuid.uuid4()), fetched_wrapper)),
                ("tampered generation", lambda: _unwrap_kvault(recovery_key, account["account_id"], {**fetched_wrapper, "generation": 2})),
                ("tampered key_id", lambda: _unwrap_kvault(recovery_key, account["account_id"], {**fetched_wrapper, "key_id": str(uuid.uuid4())})),
                ("tampered vault_key_id", lambda: _unwrap_kvault(recovery_key, account["account_id"], {**fetched_wrapper, "vault_key_id": str(uuid.uuid4())})),
                ("tampered iv", lambda: _unwrap_kvault(recovery_key, account["account_id"], {**fetched_wrapper, "iv_base64": _b64u(os.urandom(12))})),
                ("tampered ciphertext", lambda: _unwrap_kvault(recovery_key, account["account_id"], {**fetched_wrapper, "ciphertext_base64": _b64u(os.urandom(48))})),
                ("tampered wrap_algorithm", lambda: _unwrap_kvault(recovery_key, account["account_id"], {**fetched_wrapper, "wrap_algorithm": "AES-128-GCM"})),
            ):
                threw = False
                try:
                    fn()
                except InvalidTag:
                    threw = True
                assert threw, f"Tampered wrapper ({tamper_desc}) unexpectedly authenticated"

        def test_standalone_rotate_revoke_and_reenroll():
            account = _new_account(base_url)
            _, _, r1 = _enroll_recovery(base_url, account)
            rotate_chal = _challenge(base_url, account, "recovery_rotate", account["headers"])
            r2 = ec.generate_private_key(ec.SECP256R1())
            rotate_status, rotate_res = _http_json(
                f"{base_url}/api/recovery/rotate",
                "POST",
                {
                    "account_id": account["account_id"],
                    "expected_version": account["version"],
                    "expected_etag": account["etag"],
                    "challenge_id": rotate_chal["challenge_id"],
                    "signature_base64url": _sign(r2, _decode_b64u(rotate_chal["message_base64url"])),
                    "new_recovery_public_key_base64url": _public_key(r2),
                    "new_recovery_wrapper": _new_wrapper(2),
                },
                account["headers"],
            )
            assert rotate_status == 200 and rotate_res.get("recovery_generation") == 2, f"Standalone recovery rotate failed: {rotate_status}"
            account["version"] = rotate_res["account_version"]
            account["etag"] = rotate_res["account_etag"]
            account["recovery_generation"] = rotate_res["recovery_generation"]

            old_chal = _challenge(base_url, account, "recovery")
            old_status, _ = _http_json(f"{base_url}/api/recovery/verify", "POST", _signature_body(old_chal, r1))
            assert old_status == 401, "Old recovery key remained valid after standalone rotation"

            # Verify generic failure on bad proof during change-password with recovery rotation (exercises _generic_recovery_failure without 500)
            cpw_chal = _challenge(base_url, account, "recovery_rotate", account["headers"])
            cpw_r3 = ec.generate_private_key(ec.SECP256R1())
            cpw_err_status, cpw_err = _http_json(
                f"{base_url}/api/auth/zk/change-password",
                "POST",
                {
                    "current_auth_proof_base64": base64.b64encode(os.urandom(32)).decode("ascii"),
                    "new_auth_salt_base64": base64.b64encode(os.urandom(32)).decode("ascii"),
                    "new_auth_proof_base64": base64.b64encode(os.urandom(32)).decode("ascii"),
                    "new_kdf_iterations": 100_000,
                    "new_envelope": account["envelope"],
                    "expected_etag": _compute_envelope_etag(account["envelope"]),
                    "account_id": account["account_id"],
                    "expected_version": account["version"],
                    "expected_account_etag": account["etag"],
                    "recovery_rotation_challenge_id": cpw_chal["challenge_id"],
                    "recovery_rotation_signature_base64url": _sign(r2, _decode_b64u(cpw_chal["message_base64url"])),
                    "new_recovery_public_key_base64url": _public_key(cpw_r3),
                    "new_recovery_wrapper": _new_wrapper(account["recovery_generation"] + 1),
                },
                account["headers"],
            )
            assert cpw_err_status == 401 and "Unable to process recovery request" in cpw_err.get("error", ""), f"change-password error failed: {cpw_err_status} {cpw_err}"

            revoke_status, revoke_res = _http_json(
                f"{base_url}/api/recovery/revoke",
                "POST",
                {
                    "account_id": account["account_id"],
                    "expected_version": account["version"],
                    "expected_etag": account["etag"],
                },
                account["headers"],
            )
            assert revoke_status == 200 and revoke_res.get("recovery_enrolled") is False and revoke_res.get("forgotten_password_recovery_disabled") is True, "Recovery revocation failed"
            account["version"] = revoke_res["account_version"]
            account["etag"] = revoke_res["account_etag"]
            account["recovery_generation"] = revoke_res["recovery_generation"]

            revoked_chal = _challenge(base_url, account, "recovery")
            revoked_verify_status, _ = _http_json(f"{base_url}/api/recovery/verify", "POST", _signature_body(revoked_chal, r2))
            assert revoked_verify_status == 401, "Revoked recovery key still verified"

            r3 = ec.generate_private_key(ec.SECP256R1())
            reenroll_status, reenroll_res = _http_json(
                f"{base_url}/api/recovery/enrollment",
                "PUT",
                {
                    "account_id": account["account_id"],
                    "expected_version": account["version"],
                    "expected_etag": account["etag"],
                    "recovery_public_key_base64url": _public_key(r3),
                    "recovery_wrapper": _new_wrapper(account["recovery_generation"] + 1),
                },
                account["headers"],
            )
            assert reenroll_status == 200 and reenroll_res.get("recovery_generation") == account["recovery_generation"] + 1, "Re-enrollment after revocation failed"

        def test_backup_cancel_pending_2fa_rate_limit_and_log_redaction():
            account = _new_account(base_url)
            _, _, r_key = _enroll_recovery(base_url, account)
            codes1 = []
            for _ in range(10):
                pk = ec.generate_private_key(ec.SECP256R1())
                codes1.append({"code_id": str(uuid.uuid4()), "private_key": pk, "public_key_base64url": _public_key(pk)})
            set1_id = str(uuid.uuid4())
            # Reject forbidden secret field in backup staging
            bad_stage_status, _ = _http_json(
                f"{base_url}/api/backup-codes/stage",
                "POST",
                {
                    "account_id": account["account_id"],
                    "expected_version": account["version"],
                    "expected_etag": account["etag"],
                    "set_id": set1_id,
                    "codes": [{"code_id": c["code_id"], "public_key_base64url": c["public_key_base64url"], "backup_code_plaintext": "secret"} for c in codes1],
                },
                account["headers"],
            )
            assert bad_stage_status == 400, "Stage accepted extra plaintext secret field"

            s1_status, s1 = _http_json(
                f"{base_url}/api/backup-codes/stage",
                "POST",
                {"account_id": account["account_id"], "expected_version": account["version"], "expected_etag": account["etag"], "set_id": set1_id,
                 "codes": [{"code_id": c["code_id"], "public_key_base64url": c["public_key_base64url"]} for c in codes1]},
                account["headers"],
            )
            assert s1_status == 200
            account["version"], account["etag"] = s1["account_version"], s1["account_etag"]
            a1_chal = _challenge(base_url, account, "backup_activate", account["headers"], set_id=set1_id, code_id=codes1[0]["code_id"])
            a1_status, a1 = _http_json(
                f"{base_url}/api/backup-codes/activate",
                "POST",
                _signature_body(a1_chal, codes1[0]["private_key"], {"set_id": set1_id, "code_id": codes1[0]["code_id"], "expected_version": account["version"], "expected_etag": account["etag"]}),
                account["headers"],
            )
            assert a1_status == 200 and a1["remaining_count"] == 10
            account["version"], account["etag"] = a1["account_version"], a1["account_etag"]

            # Stage replacement set and cancel it -> active set preserved, cancel is idempotent
            codes2 = []
            for _ in range(10):
                pk = ec.generate_private_key(ec.SECP256R1())
                codes2.append({"code_id": str(uuid.uuid4()), "private_key": pk, "public_key_base64url": _public_key(pk)})
            set2_id = str(uuid.uuid4())
            s2_status, s2 = _http_json(
                f"{base_url}/api/backup-codes/stage",
                "POST",
                {"account_id": account["account_id"], "expected_version": account["version"], "expected_etag": account["etag"], "set_id": set2_id,
                 "codes": [{"code_id": c["code_id"], "public_key_base64url": c["public_key_base64url"]} for c in codes2]},
                account["headers"],
            )
            assert s2_status == 200
            account["version"], account["etag"] = s2["account_version"], s2["account_etag"]
            cancel_status, cancel_res = _http_json(
                f"{base_url}/api/backup-codes/cancel",
                "POST",
                {"account_id": account["account_id"], "expected_version": account["version"], "expected_etag": account["etag"], "set_id": set2_id},
                account["headers"],
            )
            assert cancel_status == 200 and cancel_res["status"] == "canceled" and cancel_res["remaining_count"] == 10, "Backup stage cancel failed"
            # Idempotent retry
            cancel_retry_status, cancel_retry = _http_json(
                f"{base_url}/api/backup-codes/cancel",
                "POST",
                {"account_id": account["account_id"], "expected_version": account["version"], "expected_etag": account["etag"], "set_id": set2_id},
                account["headers"],
            )
            assert cancel_retry_status == 200 and cancel_retry["status"] == "canceled"
            account["version"], account["etag"] = cancel_res["account_version"], cancel_res["account_etag"]

            # Pending 2FA login returns account_id, can read state, and rate limits after 5 bad backup_use attempts
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                conn.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE account_id = ?", ("JBSWY3DPEHPK3PXP", account["account_id"]))
                conn.commit()
            login_status, login = _http_json(
                f"{base_url}/api/auth/zk/login",
                "POST",
                {"username": account["username"], "auth_proof_base64": base64.b64encode(account["auth_proof"]).decode("ascii")},
            )
            assert login_status == 200 and login.get("requires_2fa") and login.get("account_id") == account["account_id"]
            pending_headers = {"Authorization": f"Bearer {login['temp_token']}"}
            pending_state_status, pending_state = _http_json(
                f"{base_url}/api/recovery/state?account_id={urllib.parse.quote(account['account_id'])}",
                headers=pending_headers,
            )
            assert pending_state_status == 200 and pending_state["backup_remaining_count"] == 10
            use_statuses = []
            for _ in range(5):
                use_chal = _challenge(base_url, account, "backup_use", pending_headers, code_id=codes1[1]["code_id"])
                st, _ = _http_json(
                    f"{base_url}/api/backup-codes/use",
                    "POST",
                    {
                        "account_id": account["account_id"],
                        "expected_version": account["version"],
                        "expected_etag": account["etag"],
                        "code_id": codes1[1]["code_id"],
                        "challenge_id": use_chal["challenge_id"],
                        "signature_base64url": _b64u(os.urandom(64)),
                    },
                    pending_headers,
                )
                use_statuses.append(st)
            assert use_statuses[-1] == 429, f"Expected 429 on 5th failed backup-code use, got {use_statuses}"
            after_rl_state, _ = _http_json(
                f"{base_url}/api/recovery/state?account_id={urllib.parse.quote(account['account_id'])}",
                headers=pending_headers,
            )
            assert after_rl_state == 401, "Pending 2FA temp_token was not invalidated after backup-code rate limit"

            # Verify server logs never contain secrets
            log_handle.flush()
            log_text = log_path.read_text(encoding="utf-8", errors="replace")
            for sentinel in (
                account["password"],
                base64.b64encode(account["auth_proof"]).decode("ascii"),
                _b64u(r_key.private_numbers().private_value.to_bytes(32, "big")),
                "SentinelVaultSecretTitle-991",
            ):
                assert sentinel not in log_text, f"Secret sentinel leaked in server logs: {sentinel[:8]}..."

        def test_username_recovery_challenge_parity_and_verify():
            # 1. Signup-enrolled account (account_version=1, recovery_generation=1)
            signup_uname = f"SigEnr_{secrets.token_hex(4)}"
            reg_st, reg_ch = _http_json(
                f"{base_url}/api/auth/zk/registration-challenge",
                "POST",
                {"username": signup_uname},
            )
            assert reg_st == 200, f"registration-challenge failed ({reg_st})"
            signup_key = ec.generate_private_key(ec.SECP256R1())
            signup_salt = os.urandom(32)
            signup_env, _, _ = encrypt_vault({"version": 1, "items": []}, password="SignEnr!Pass123", iterations=100_000)
            su_reg_st, su_reg = _http_json(
                f"{base_url}/api/auth/zk/register",
                "POST",
                {
                    "username": signup_uname,
                    "auth_salt_base64": base64.b64encode(signup_salt).decode("ascii"),
                    "auth_proof_base64": base64.b64encode(derive_key("SignEnr!Pass123", signup_salt, 100_000)).decode("ascii"),
                    "kdf_iterations": 100_000,
                    "envelope": signup_env,
                    "account_id": reg_ch["account_id"],
                    "registration_challenge_id": reg_ch["challenge_id"],
                    "recovery_public_key_base64url": _public_key(signup_key),
                    "recovery_wrapper": _new_wrapper(1),
                },
            )
            assert su_reg_st == 200, f"zk/register with recovery failed ({su_reg_st})"

            # 2. Post-signup enrolled account (account_version=2, recovery_generation=1)
            enrolled_acc = _new_account(base_url, username=f"RecUser_{secrets.token_hex(4)}")
            enroll_st, _, rec_priv = _enroll_recovery(base_url, enrolled_acc)
            assert enroll_st == 200

            # 3. Rotated recovery account (account_version>=3, recovery_generation=2)
            rotated_acc = _new_account(base_url, username=f"RotUser_{secrets.token_hex(4)}")
            _, _, rot_key_1 = _enroll_recovery(base_url, rotated_acc)
            rot_ch = _challenge(base_url, rotated_acc, "recovery_rotate", rotated_acc["headers"])
            rot_key_2 = ec.generate_private_key(ec.SECP256R1())
            rot_st, rot_res = _http_json(
                f"{base_url}/api/recovery/rotate",
                "POST",
                _signature_body(
                    rot_ch,
                    rot_key_2,
                    {
                        "expected_version": rotated_acc["version"],
                        "expected_etag": rotated_acc["etag"],
                        "new_recovery_public_key_base64url": _public_key(rot_key_2),
                        "new_recovery_wrapper": _new_wrapper(2),
                    },
                ),
                rotated_acc["headers"],
            )
            assert rot_st == 200 and rot_res["recovery_generation"] == 2

            # 4. Backup-enrolled account (account_version>=4, recovery_generation=1)
            backup_acc = _new_account(base_url, username=f"BakUser_{secrets.token_hex(4)}")
            _, _, bak_rec_key = _enroll_recovery(base_url, backup_acc)
            bak_code_0 = ec.generate_private_key(ec.SECP256R1())
            bak_codes = [{"code_id": str(uuid.uuid4()), "public_key_base64url": _public_key(bak_code_0)}] + [
                {"code_id": str(uuid.uuid4()), "public_key_base64url": _public_key(ec.generate_private_key(ec.SECP256R1()))}
                for _ in range(9)
            ]
            bak_set_id = str(uuid.uuid4())
            bst, bstage = _http_json(
                f"{base_url}/api/backup-codes/stage",
                "POST",
                {"account_id": backup_acc["account_id"], "expected_version": backup_acc["version"], "expected_etag": backup_acc["etag"], "set_id": bak_set_id, "codes": bak_codes},
                backup_acc["headers"],
            )
            assert bst == 200
            backup_acc["version"], backup_acc["etag"] = bstage["account_version"], bstage["account_etag"]
            bch = _challenge(base_url, backup_acc, "backup_activate", backup_acc["headers"], set_id=bak_set_id, code_id=bak_codes[0]["code_id"])
            act_st, _ = _http_json(
                f"{base_url}/api/backup-codes/activate",
                "POST",
                _signature_body(bch, bak_code_0, {"set_id": bak_set_id, "code_id": bak_codes[0]["code_id"], "expected_version": backup_acc["version"], "expected_etag": backup_acc["etag"]}),
                backup_acc["headers"],
            )
            assert act_st == 200

            # 5. Revoked recovery account
            revoked_acc = _new_account(base_url, username=f"RevUser_{secrets.token_hex(4)}")
            _enroll_recovery(base_url, revoked_acc)
            rev_st, _ = _http_json(
                f"{base_url}/api/recovery/revoke",
                "POST",
                {"account_id": revoked_acc["account_id"], "expected_version": revoked_acc["version"], "expected_etag": revoked_acc["etag"]},
                revoked_acc["headers"],
            )
            assert rev_st == 200

            # 6. Unenrolled ZK account, 7. Legacy account, 8. Unknown username, 9. account_id queries
            unenrolled_acc = _new_account(base_url, username=f"NoRecUser_{secrets.token_hex(4)}")
            legacy_uname = f"LegUser_{secrets.token_hex(4)}"
            leg_st, _ = _http_json(f"{base_url}/api/auth/register", "POST", {"username": legacy_uname, "password": "Legacy!Pass123"})
            assert leg_st in (200, 201)
            ghost_username = f"GhostUser_{secrets.token_hex(4)}"
            unknown_acc_id = str(uuid.uuid4())

            probes = [
                ("signup", {"username": signup_uname, "purpose": "recovery"}),
                ("post_signup", {"username": enrolled_acc["username"].lower(), "purpose": "recovery"}),
                ("rotated", {"username": rotated_acc["username"].upper(), "purpose": "recovery"}),
                ("backup", {"username": backup_acc["username"], "purpose": "recovery"}),
                ("revoked", {"username": revoked_acc["username"], "purpose": "recovery"}),
                ("unenrolled", {"username": unenrolled_acc["username"], "purpose": "recovery"}),
                ("legacy", {"username": legacy_uname, "purpose": "recovery"}),
                ("ghost1", {"username": ghost_username, "purpose": "recovery"}),
                ("ghost2", {"username": ghost_username, "purpose": "recovery"}),
                ("id_rotated", {"account_id": rotated_acc["account_id"], "purpose": "recovery"}),
                ("id_unknown", {"account_id": unknown_acc_id, "purpose": "recovery"}),
            ]
            expected_keys = {"success", "purpose", "account_id", "challenge_id", "nonce_base64url", "expires_at", "message_base64url"}
            results = {}
            for label, payload in probes:
                st, body = _http_json(f"{base_url}/api/recovery/challenge", "POST", payload)
                assert st == 200, f"Probe {label} failed with {st}"
                assert set(body.keys()) == expected_keys, f"Probe {label} leaked keys: {set(body.keys())}"
                for forbidden in ("generation", "account_version", "account_etag"):
                    assert forbidden not in body, f"Probe {label} leaked {forbidden}"
                decoded_msg = _decode_b64u(body["message_base64url"])
                msg_parts = decoded_msg.split(b"\x00", 3)
                assert (
                    len(msg_parts) == 4
                    and msg_parts[0] == b"au1password/recovery-proof/v1"
                    and len(msg_parts[3]) == 32
                ), f"Unexpected message parts for {label}"
                assert len(decoded_msg) == 136, f"Message byte length varied for {label}: {len(decoded_msg)}"
                results[label] = body

            c_real = results["post_signup"]
            c_un = results["unenrolled"]
            c_rev = results["revoked"]
            c_leg = results["legacy"]
            c_ghost1 = results["ghost1"]
            c_ghost2 = results["ghost2"]

            assert results["signup"]["account_id"] == reg_ch["account_id"]
            assert c_real["account_id"] == enrolled_acc["account_id"]
            assert results["rotated"]["account_id"] == rotated_acc["account_id"]
            assert results["backup"]["account_id"] == backup_acc["account_id"]
            assert c_ghost1["account_id"] == c_ghost2["account_id"]
            assert c_un["account_id"] != unenrolled_acc["account_id"], "Unenrolled account must mask real account_id with synthetic parity id"
            assert c_rev["account_id"] != revoked_acc["account_id"], "Revoked account must mask real account_id with synthetic parity id"
            assert c_leg["account_id"] != unknown_acc_id

            # Ghost signature fails closed with generic 401
            ghost_sig = _sign(rec_priv, _decode_b64u(c_ghost1["message_base64url"]))
            ghost_ver_st, _ = _http_json(
                f"{base_url}/api/recovery/verify",
                "POST",
                {
                    "account_id": c_ghost1["account_id"],
                    "challenge_id": c_ghost1["challenge_id"],
                    "signature_base64url": ghost_sig,
                },
            )
            assert ghost_ver_st == 401

            # Case-insensitive enrolled username challenge verifies and reveals metadata ONLY after proof
            real_sig = _sign(rec_priv, _decode_b64u(c_real["message_base64url"]))
            ver_st, ver_body = _http_json(
                f"{base_url}/api/recovery/verify",
                "POST",
                {
                    "account_id": c_real["account_id"],
                    "challenge_id": c_real["challenge_id"],
                    "signature_base64url": real_sig,
                },
            )
            assert ver_st == 200 and ver_body.get("recovery_token")
            assert ver_body.get("account_version") == enrolled_acc["version"]
            assert ver_body.get("account_etag") == enrolled_acc["etag"]
            assert ver_body.get("recovery_generation") == 1
            mat_st, mat = _http_json(
                f"{base_url}/api/recovery/material?account_id={urllib.parse.quote(ver_body['account_id'])}&expected_version={ver_body['account_version']}&expected_etag={urllib.parse.quote(ver_body['account_etag'])}",
                headers={"Authorization": f"Bearer {ver_body['recovery_token']}"},
            )
            assert mat_st == 200 and mat.get("recovery_wrapper") and mat.get("envelope")

            # account_id-only rotated challenge rejects stale key and accepts generation-2 key
            id_rot_ch = results["id_rotated"]
            stale_ver_st, _ = _http_json(
                f"{base_url}/api/recovery/verify",
                "POST",
                {"account_id": id_rot_ch["account_id"], "challenge_id": id_rot_ch["challenge_id"], "signature_base64url": _sign(rot_key_1, _decode_b64u(id_rot_ch["message_base64url"]))},
            )
            assert stale_ver_st == 401, "Rotated account unexpectedly verified old key"
            id_rot_ch2_st, id_rot_ch2 = _http_json(
                f"{base_url}/api/recovery/challenge",
                "POST",
                {"account_id": rotated_acc["account_id"], "purpose": "recovery"},
            )
            assert id_rot_ch2_st == 200
            rot_ver_st, rot_ver = _http_json(
                f"{base_url}/api/recovery/verify",
                "POST",
                {"account_id": id_rot_ch2["account_id"], "challenge_id": id_rot_ch2["challenge_id"], "signature_base64url": _sign(rot_key_2, _decode_b64u(id_rot_ch2["message_base64url"]))},
            )
            assert rot_ver_st == 200 and rot_ver["recovery_generation"] == 2 and rot_ver["account_version"] == rot_res["account_version"]

            # Case-insensitive ZK login & duplicate-case registration guard
            log_st, log_upper = _http_json(
                f"{base_url}/api/auth/zk/login",
                "POST",
                {
                    "username": enrolled_acc["username"].upper(),
                    "auth_proof_base64": base64.b64encode(enrolled_acc["auth_proof"]).decode("ascii"),
                },
            )
            assert log_st == 200 and (log_upper.get("session_token") or log_upper.get("token")), f"Case-insensitive ZK login failed ({log_st})"
            dup_st, dup_body = _http_json(
                f"{base_url}/api/auth/zk/register",
                "POST",
                {
                    "username": enrolled_acc["username"].lower(),
                    "auth_salt_base64": base64.b64encode(signup_salt).decode("ascii"),
                    "auth_proof_base64": base64.b64encode(enrolled_acc["auth_proof"]).decode("ascii"),
                    "kdf_iterations": 100_000,
                    "envelope": signup_env,
                },
            )
            assert dup_st == 409, f"Case-variant duplicate registration unexpectedly succeeded ({dup_st})"
            assert dup_body.get("code") == "username_taken" and "already taken" in dup_body.get("error", "").lower(), (
                f"Case-variant duplicate registration must return username_taken error, got {dup_body}"
            )
            assert "Unable to process recovery request" not in dup_body.get("error", ""), f"Unexpected error: {dup_body}"

            # Case-variant duplicate registration WITH fresh registration challenge + recovery key
            dup_ch_st, dup_ch = _http_json(
                f"{base_url}/api/auth/zk/registration-challenge",
                "POST",
                {"username": enrolled_acc["username"].upper()},
            )
            assert dup_ch_st == 200, f"registration-challenge failed: {dup_ch_st} {dup_ch}"
            dup_rec_priv = ec.generate_private_key(ec.SECP256R1())
            dup_rec_st, dup_rec_body = _http_json(
                f"{base_url}/api/auth/zk/register",
                "POST",
                {
                    "username": enrolled_acc["username"].upper(),
                    "auth_salt_base64": base64.b64encode(signup_salt).decode("ascii"),
                    "auth_proof_base64": base64.b64encode(enrolled_acc["auth_proof"]).decode("ascii"),
                    "kdf_iterations": 100_000,
                    "envelope": signup_env,
                    "account_id": dup_ch["account_id"],
                    "registration_challenge_id": dup_ch["challenge_id"],
                    "recovery_public_key_base64url": _public_key(dup_rec_priv),
                    "recovery_wrapper": _new_wrapper(1),
                },
            )
            assert dup_rec_st == 409 and dup_rec_body.get("code") == "username_taken", (
                f"Duplicate registration with recovery key mismatch: {dup_rec_st} {dup_rec_body}"
            )
            assert "already taken" in dup_rec_body.get("error", "").lower(), f"Missing already taken: {dup_rec_body}"
            assert "Unable to process recovery request" not in dup_rec_body.get("error", ""), f"Masked error: {dup_rec_body}"
            with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                row_ch = conn.execute(
                    "SELECT consumed_at FROM recovery_challenges WHERE challenge_id = ?",
                    (dup_ch["challenge_id"],),
                ).fetchone()
                assert row_ch is not None and row_ch[0] is None, "Duplicate username must not consume registration challenge"

        def test_unified_pending_2fa_failure_budget():
            def _setup_2fa_and_backup_account(tag):
                acc = _new_account(base_url, username=f"Unified2fa_{tag}_{secrets.token_hex(4)}")
                codes = []
                for _ in range(10):
                    priv = ec.generate_private_key(ec.SECP256R1())
                    codes.append({"code_id": str(uuid.uuid4()), "priv": priv, "public_key_base64url": _public_key(priv)})
                set_id = str(uuid.uuid4())
                st_s, s_res = _http_json(
                    f"{base_url}/api/backup-codes/stage",
                    "POST",
                    {
                        "account_id": acc["account_id"],
                        "expected_version": acc["version"],
                        "expected_etag": acc["etag"],
                        "set_id": set_id,
                        "codes": [{"code_id": c["code_id"], "public_key_base64url": c["public_key_base64url"]} for c in codes],
                    },
                    acc["headers"],
                )
                assert st_s == 200
                acc["version"], acc["etag"] = s_res["account_version"], s_res["account_etag"]
                act_ch = _challenge(base_url, acc, "backup_activate", acc["headers"], set_id=set_id, code_id=codes[0]["code_id"])
                st_a, a_res = _http_json(
                    f"{base_url}/api/backup-codes/activate",
                    "POST",
                    _signature_body(act_ch, codes[0]["priv"], {"set_id": set_id, "code_id": codes[0]["code_id"], "expected_version": acc["version"], "expected_etag": acc["etag"]}),
                    acc["headers"],
                )
                assert st_a == 200
                acc["version"], acc["etag"] = a_res["account_version"], a_res["account_etag"]
                totp_sec = "JBSWY3DPEHPK3PXP"
                with sqlite3.connect(Path(temp_dir) / "au1password.db") as conn:
                    conn.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE account_id = ?", (totp_sec, acc["account_id"]))
                    conn.commit()
                return acc, codes, totp_sec

            def _zk_login_pending(acc):
                st, body = _http_json(
                    f"{base_url}/api/auth/zk/login",
                    "POST",
                    {"username": acc["username"], "auth_proof_base64": base64.b64encode(acc["auth_proof"]).decode("ascii")},
                )
                assert st == 200 and body.get("requires_2fa") and body.get("temp_token")
                return body["temp_token"], {"Authorization": f"Bearer {body['temp_token']}"}

            # Direction 1: 3 bad TOTP + 2 bad backup-code attempts on one temp_token -> 5th triggers 429 & invalidates temp_token
            acc1, codes1, _ = _setup_2fa_and_backup_account("u1")
            tok1, hdr1 = _zk_login_pending(acc1)
            for i in range(3):
                st, _ = _http_json(f"{base_url}/api/auth/2fa/verify", "POST", {"temp_token": tok1, "totp_code": "000000"})
                assert st == 401, f"Expected 401 on bad TOTP #{i+1}, got {st}"

            ch4 = _challenge(base_url, acc1, "backup_use", hdr1, code_id=codes1[1]["code_id"])
            st4, _ = _http_json(
                f"{base_url}/api/backup-codes/use",
                "POST",
                {
                    "account_id": acc1["account_id"],
                    "expected_version": acc1["version"],
                    "expected_etag": acc1["etag"],
                    "code_id": codes1[1]["code_id"],
                    "challenge_id": ch4["challenge_id"],
                    "signature_base64url": _b64u(os.urandom(64)),
                },
                hdr1,
            )
            assert st4 == 401, f"Expected 401 on 4th combined failure, got {st4}"

            ch5 = _challenge(base_url, acc1, "backup_use", hdr1, code_id=codes1[1]["code_id"])
            st5, _ = _http_json(
                f"{base_url}/api/backup-codes/use",
                "POST",
                {
                    "account_id": acc1["account_id"],
                    "expected_version": acc1["version"],
                    "expected_etag": acc1["etag"],
                    "code_id": codes1[1]["code_id"],
                    "challenge_id": ch5["challenge_id"],
                    "signature_base64url": _b64u(os.urandom(64)),
                },
                hdr1,
            )
            assert st5 == 429, f"Expected 429 on 5th combined failure (3 TOTP + 2 backup), got {st5}"

            # Invalidated temp_token must fail everywhere
            st_after_state, _ = _http_json(f"{base_url}/api/recovery/state?account_id={urllib.parse.quote(acc1['account_id'])}", headers=hdr1)
            assert st_after_state == 401, f"temp_token remained usable on /api/recovery/state ({st_after_state})"
            st_after_totp, _ = _http_json(f"{base_url}/api/auth/2fa/verify", "POST", {"temp_token": tok1, "totp_code": "000000"})
            assert st_after_totp == 401, f"temp_token remained usable on /api/auth/2fa/verify ({st_after_totp})"

            # Per-key 2fa:<user> rate limit must still be intact (3 prior TOTP + 2 more on fresh token = 429)
            tok1b, _ = _zk_login_pending(acc1)
            st1b_1, _ = _http_json(f"{base_url}/api/auth/2fa/verify", "POST", {"temp_token": tok1b, "totp_code": "000000"})
            st1b_2, _ = _http_json(f"{base_url}/api/auth/2fa/verify", "POST", {"temp_token": tok1b, "totp_code": "000000"})
            assert st1b_1 == 401 and st1b_2 == 429, f"Expected per-key 2fa:<user> limit at 3+2 failures, got {(st1b_1, st1b_2)}"

            # Direction 2: 3 bad backup-code + 2 bad TOTP attempts on one temp_token -> 5th triggers 429 & invalidates temp_token
            acc2, codes2, _ = _setup_2fa_and_backup_account("u2")
            tok2, hdr2 = _zk_login_pending(acc2)
            for i in range(3):
                ch = _challenge(base_url, acc2, "backup_use", hdr2, code_id=codes2[1]["code_id"])
                st, _ = _http_json(
                    f"{base_url}/api/backup-codes/use",
                    "POST",
                    {
                        "account_id": acc2["account_id"],
                        "expected_version": acc2["version"],
                        "expected_etag": acc2["etag"],
                        "code_id": codes2[1]["code_id"],
                        "challenge_id": ch["challenge_id"],
                        "signature_base64url": _b64u(os.urandom(64)),
                    },
                    hdr2,
                )
                assert st == 401, f"Expected 401 on bad backup #{i+1}, got {st}"

            st2_4, _ = _http_json(f"{base_url}/api/auth/2fa/verify", "POST", {"temp_token": tok2, "totp_code": "000000"})
            assert st2_4 == 401, f"Expected 401 on 4th combined failure, got {st2_4}"
            st2_5, _ = _http_json(f"{base_url}/api/auth/2fa/verify", "POST", {"temp_token": tok2, "totp_code": "000000"})
            assert st2_5 == 429, f"Expected 429 on 5th combined failure (3 backup + 2 TOTP), got {st2_5}"

            st2_after, _ = _http_json(f"{base_url}/api/recovery/state?account_id={urllib.parse.quote(acc2['account_id'])}", headers=hdr2)
            assert st2_after == 401, f"temp_token remained usable after 5th combined failure ({st2_after})"

            # DB recovery_rate_limits must still be intact (3 prior backup + 2 more on fresh token = 429)
            tok2b, hdr2b = _zk_login_pending(acc2)
            ch2b_4 = _challenge(base_url, acc2, "backup_use", hdr2b, code_id=codes2[1]["code_id"])
            st2b_4, _ = _http_json(
                f"{base_url}/api/backup-codes/use",
                "POST",
                {
                    "account_id": acc2["account_id"],
                    "expected_version": acc2["version"],
                    "expected_etag": acc2["etag"],
                    "code_id": codes2[1]["code_id"],
                    "challenge_id": ch2b_4["challenge_id"],
                    "signature_base64url": _b64u(os.urandom(64)),
                },
                hdr2b,
            )
            ch2b_5 = _challenge(base_url, acc2, "backup_use", hdr2b, code_id=codes2[1]["code_id"])
            st2b_5, _ = _http_json(
                f"{base_url}/api/backup-codes/use",
                "POST",
                {
                    "account_id": acc2["account_id"],
                    "expected_version": acc2["version"],
                    "expected_etag": acc2["etag"],
                    "code_id": codes2[1]["code_id"],
                    "challenge_id": ch2b_5["challenge_id"],
                    "signature_base64url": _b64u(os.urandom(64)),
                },
                hdr2b,
            )
            assert st2b_4 == 401 and st2b_5 == 429, f"Expected DB recovery_rate_limits intact at 3+2 failures, got {(st2b_4, st2b_5)}"

        for case_name, case_fn in (
            ("registration, signature verification, and recovery-scoped material access", test_registration_has_uuid_and_recovery_crypto_binding),
            ("cross-account binding and recovery challenge replay", test_cross_account_signature_and_replay_rejected),
            ("staged ten-code activation, atomic concurrent use, and replay rejection", test_staging_activation_and_one_time_concurrent_use),
            ("registration challenge consumption and account-version binding", test_registration_challenge_and_stale_version_binding),
            ("challenge expiry", test_expired_recovery_challenge_fails_closed),
            ("password change and recovery-wrapper atomic rotation", test_password_change_rotates_recovery_wrapper_atomically),
            ("recovery rotation, session revocation, and multi-table atomic rollback", test_recovery_rotation_revokes_old_sessions_and_is_atomic),
            ("failure rate limits, legacy migration denial, and secret-field absence", test_rate_limit_and_unverified_legacy_migration_denial),
            ("recovery wrap HKDF/AES-GCM AAD binding, tampering, and vault decrypt", test_recovery_wrap_aad_tamper_and_vault_decrypt),
            ("standalone recovery rotation, revocation, and re-enrollment", test_standalone_rotate_revoke_and_reenroll),
            ("backup stage cancel, pending 2FA state/rate-limit, and log redaction", test_backup_cancel_pending_2fa_rate_limit_and_log_redaction),
            ("username recovery challenge anti-enumeration parity and end-to-end verify", test_username_recovery_challenge_parity_and_verify),
            ("unified pending-2FA failure budget across TOTP and backup codes", test_unified_pending_2fa_failure_budget),
        ):
            case_passed, case_failed, case_errors = _run_case(case_name, case_fn)
            passed += case_passed
            failed += case_failed
            errors.extend(case_errors)
    except Exception as error:
        failed += 1
        errors.append(f"Recovery protocol setup: {type(error).__name__}: {error}")
        print(f"  FAIL Recovery protocol setup: {type(error).__name__}: {error}")
    finally:
        if process:
            _stop_server(process)
        log_handle.close()
        import shutil
        shutil.rmtree(temp_dir, ignore_errors=True)
    return passed, failed, errors


if __name__ == "__main__":
    result = run_tests()
    sys.exit(1 if result[1] else 0)
