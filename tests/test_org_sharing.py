#!/usr/bin/env python3
"""End-to-End QA Suite for Zero-Knowledge Organization Sharing (Owner GitHub Relay + ECDH Key Wrapping)."""
import base64
import hashlib
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_server():
    data_dir = tempfile.mkdtemp(prefix="au1_org_qa_")
    port = _free_port()
    env = os.environ.copy()
    env["AU1_DATA_DIR"] = data_dir
    env["PORT"] = str(port)
    env["ALLOWED_HOSTS"] = "*"
    env.pop("DATABASE_URL", None)
    proc = subprocess.Popen(
        [sys.executable, "app/server.py", "--headless"],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    base_url = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            with urllib.request.urlopen(f"{base_url}/api/vault/status", timeout=1) as r:
                if r.status == 200:
                    return proc, base_url, data_dir
        except Exception:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("Server did not start for org sharing test")


def _req(base_url, method, path, body=None, token=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(f"{base_url}{path}", data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="ignore")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}


def _register_zk_user(base_url, username):
    salt_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    proof_b64 = base64.b64encode(hashlib.sha256(f"auth:{username}".encode()).digest()).decode("ascii")
    envelope = {
        "format": "au1password-vault-v1",
        "version": 1,
        "kdf": {"algorithm": "PBKDF2-HMAC-SHA256", "salt_base64": salt_b64, "iterations": 600000},
        "cipher": {
            "algorithm": "AES-256-GCM",
            "iv_base64": base64.b64encode(os.urandom(12)).decode("ascii"),
            "nonce_base64": base64.b64encode(os.urandom(12)).decode("ascii"),
            "tag_base64": base64.b64encode(os.urandom(16)).decode("ascii"),
        },
        "ciphertext_base64": base64.b64encode(b"opaque_personal_vault_bytes_123456").decode("ascii"),
        "meta": {"item_count": 0},
    }
    st, data = _req(base_url, "POST", "/api/auth/zk/register", {
        "username": username,
        "auth_salt_base64": salt_b64,
        "auth_proof_base64": proof_b64,
        "kdf_iterations": 600000,
        "envelope": envelope,
    })
    assert st in (200, 201) and data.get("token"), f"Register failed for {username}: {st} {data}"
    return data["token"]


def _fake_ecdh_pub_jwk(label):
    x = base64.urlsafe_b64encode(hashlib.sha256(f"x:{label}".encode()).digest()).decode("ascii").rstrip("=")
    y = base64.urlsafe_b64encode(hashlib.sha256(f"y:{label}".encode()).digest()).decode("ascii").rstrip("=")
    return {"kty": "EC", "crv": "P-256", "x": x, "y": y, "ext": True}


def main():
    print("\n=== Zero-Knowledge Organization Sharing QA Suite ===")
    proc, base_url, data_dir = _start_server()
    try:
        alice_tok = _register_zk_user(base_url, "alice_owner")
        naikor_tok = _register_zk_user(base_url, "nai_kor")
        viewer_tok = _register_zk_user(base_url, "readonly_user")
        eve_tok = _register_zk_user(base_url, "eve_outsider")

        # 1. Public key upload rejects private key 'd' and accepts valid ECDH P-256 public JWK
        bad_jwk = {**_fake_ecdh_pub_jwk("alice"), "d": "SHOULD_NEVER_BE_SENT"}
        st, _ = _req(base_url, "POST", "/api/users/public-key", {"public_key_jwk": bad_jwk}, token=alice_tok)
        assert st == 400, f"Expected 400 when private key 'd' is sent, got {st}"

        for tok, name in [(alice_tok, "alice"), (naikor_tok, "nai_kor"), (viewer_tok, "viewer")]:
            st, res = _req(base_url, "POST", "/api/users/public-key", {"public_key_jwk": _fake_ecdh_pub_jwk(name)}, token=tok)
            assert st == 200 and res.get("success") is True
        print("  ✔ PASS: Public key registration validates ECDH P-256 & rejects private key 'd'")

        # 2. Alice creates Organization A with wrapped org key
        alice_wrapped = {"v": 1, "alg": "ECDH-P256-HKDF-AES256GCM", "epk": _fake_ecdh_pub_jwk("eph1"), "salt": "c2FsdA==", "iv": "aXY=", "ct": "YWxpY2Vfd3JhcHBlZF9rZXk="}
        st, org_res = _req(base_url, "POST", "/api/orgs", {"name": "Organization A", "wrapped_org_key": alice_wrapped, "use_github_repo": False}, token=alice_tok)
        assert st == 201 and org_res.get("success") is True
        org_id = org_res["org"]["org_id"]
        print(f"  ✔ PASS: Alice created Organization A ({org_id})")

        # 3. Alice fetches nai_kor & viewer public keys and adds them (neither has GitHub!)
        st, pk_res = _req(base_url, "GET", "/api/users/public-key?username=nai_kor", token=alice_tok)
        assert st == 200 and pk_res["username"] == "nai_kor" and pk_res["public_key_jwk"]["crv"] == "P-256"

        naikor_wrapped = {"v": 1, "alg": "ECDH-P256-HKDF-AES256GCM", "epk": _fake_ecdh_pub_jwk("eph2"), "salt": "c2FsdA==", "iv": "aXY=", "ct": "bmFpa29yX3dyYXBwZWRfa2V5"}
        st, add_res = _req(base_url, "POST", f"/api/orgs/{org_id}/members", {"username": "nai_kor", "role": "member", "wrapped_org_key": naikor_wrapped}, token=alice_tok)
        assert st == 200 and add_res.get("success") is True

        st, add_v = _req(base_url, "POST", f"/api/orgs/{org_id}/members", {"username": "readonly_user", "role": "readonly", "wrapped_org_key": naikor_wrapped}, token=alice_tok)
        assert st == 200 and add_v.get("success") is True
        print("  ✔ PASS: Added nai_kor (member) and readonly_user (readonly) without needing GitHub")

        # 4. Alice shares encrypted vault & uploads encrypted file
        enc_vault = json.dumps({"v": 1, "iv": "aXY=", "ct": "b3BhcXVlX3NoYXJlZF92YXVsdF9jaXBoZXJ0ZXh0"})
        st, put_res = _req(base_url, "PUT", f"/api/orgs/{org_id}/vault", {"ciphertext": enc_vault}, token=alice_tok)
        assert st == 200 and put_res.get("etag")

        enc_meta = {"v": 1, "iv": "aXY=", "ct": "b3BhcXVlX2ZpbGVuYW1l"}
        enc_file = json.dumps({"v": 1, "iv": "aXY=", "ct": "b3BhcXVlX2ZpbGVfYnl0ZXM="})
        st, up_res = _req(base_url, "POST", f"/api/orgs/{org_id}/files", {"encrypted_meta": enc_meta, "ciphertext": enc_file, "size_bytes": 42}, token=alice_tok)
        assert st == 201 and up_res["file"]["file_id"]
        file_id = up_res["file"]["file_id"]
        print(f"  ✔ PASS: Alice shared encrypted vault & uploaded encrypted file ({file_id})")

        # 5. nai_kor sees Organization A, gets wrapped key, reads vault, downloads file (zero links needed!)
        st, orgs_res = _req(base_url, "GET", "/api/orgs", token=naikor_tok)
        assert st == 200 and len(orgs_res["organizations"]) == 1
        assert orgs_res["organizations"][0]["wrapped_org_key"]["ct"] == "bmFpa29yX3dyYXBwZWRfa2V5"

        st, v_res = _req(base_url, "GET", f"/api/orgs/{org_id}/vault", token=naikor_tok)
        assert st == 200 and v_res["ciphertext"] == enc_vault

        st, f_res = _req(base_url, "GET", f"/api/orgs/{org_id}/files/{file_id}", token=naikor_tok)
        assert st == 200 and f_res["ciphertext"] == enc_file
        print("  ✔ PASS: nai_kor accesses shared vault & downloads encrypted file automatically (no link, no GitHub)")

        # 6. Access control: Eve (outsider) -> 403; readonly_user -> can read (200), cannot write/upload (403)
        for path in (f"/api/orgs/{org_id}/vault", f"/api/orgs/{org_id}/files", f"/api/orgs/{org_id}/files/{file_id}", f"/api/orgs/{org_id}/members"):
            st, _ = _req(base_url, "GET", path, token=eve_tok)
            assert st == 403, f"Outsider eve must get 403 on {path}, got {st}"

        st, _ = _req(base_url, "GET", f"/api/orgs/{org_id}/files/{file_id}", token=viewer_tok)
        assert st == 200
        st, _ = _req(base_url, "PUT", f"/api/orgs/{org_id}/vault", {"ciphertext": enc_vault}, token=viewer_tok)
        assert st == 403, f"Readonly member must get 403 on vault PUT, got {st}"
        st, _ = _req(base_url, "POST", f"/api/orgs/{org_id}/files", {"encrypted_meta": enc_meta, "ciphertext": enc_file, "size_bytes": 10}, token=viewer_tok)
        assert st == 403, f"Readonly member must get 403 on file upload, got {st}"
        print("  ✔ PASS: RBAC & isolation enforced (outsider=403, readonly write=403)")

        # 7. Revocation: Alice removes nai_kor -> immediate 403
        st, rm_res = _req(base_url, "POST", f"/api/orgs/{org_id}/members/remove", {"username": "nai_kor"}, token=alice_tok)
        assert st == 200 and rm_res.get("removed") == "nai_kor"
        st, _ = _req(base_url, "GET", f"/api/orgs/{org_id}/files/{file_id}", token=naikor_tok)
        assert st == 403, f"Removed member must immediately get 403, got {st}"
        print("  ✔ PASS: Member removal immediately revokes access (403)")

        print("\nOrganization Sharing QA Result: 7 passed, 0 failed")
    finally:
        proc.kill()
        shutil.rmtree(data_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
