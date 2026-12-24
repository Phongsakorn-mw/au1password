#!/usr/bin/env python3
"""PIN and passkey unlock against the HTTP API: lockout, forged answers, revocation, 2FA, and what the server gets to see.

usage: test_unlock_api.py [--root <checkout>]
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

sys.path.insert(0, str(Path(__file__).resolve().parent / "support"))
from client import ITERATIONS, Device, Server, b64, encrypt, item, request, run_checks, unb64

ap = argparse.ArgumentParser()
ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
ROOT = ap.parse_args().root

b64u = lambda raw: base64.urlsafe_b64encode(raw).decode().rstrip("=")
unb64u = lambda text: base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
hkdf = lambda ikm, info: HKDF(hashes.SHA256(), 32, None, info).derive(ikm)
PIN = "739154"


def server(**kw):
    return Server(ROOT, "http://127.0.0.1:9", **kw)


class Browser(Device):
    """A signed-in browser that keeps PIN enrollments the way the web app does."""

    def owner(self, totp_code=None):
        return {"auth_proof": self.proof(), **({"totp_code": totp_code} if totp_code else {})}

    def pin_secret(self, pin):
        return hashlib.pbkdf2_hmac("sha256", pin.encode(), self.pin_salt, ITERATIONS) + self.device_secret

    def set_pin(self, pin=PIN, **owner):
        self.pin_salt, self.device_secret = os.urandom(16), os.urandom(32)
        secret = self.pin_secret(pin)
        st, res = self.call("POST", "/api/unlock/pin/enroll", {
            **self.owner(**owner), "pin_proof": b64u(hkdf(secret, b"au1-pin-auth-v1")), "label": "Test browser"})
        if st == 200:
            self.pin_id, iv = res["id"], os.urandom(12)
            wrap_key = hkdf(secret + unb64u(res["server_share"]), b"au1-pin-wrap-v1")
            self.wrapped = iv + AESGCM(wrap_key).encrypt(iv, self.key, None)
        return st, res

    def try_pin(self, pin=PIN):
        secret = self.pin_secret(pin)
        st, res = request(self.server.url, "POST", "/api/unlock/pin", {"id": self.pin_id, "pin_proof": b64u(hkdf(secret, b"au1-pin-auth-v1"))})
        if st == 200:
            wrap_key = hkdf(secret + unb64u(res["server_share"]), b"au1-pin-wrap-v1")
            self.key, self.token = AESGCM(wrap_key).decrypt(self.wrapped[:12], self.wrapped[12:], None), res["token"]
        return st, res

    def lock(self):
        assert self.call("POST", "/api/vault/lock", {})[0] == 200
        self.token = self.key = None


class Passkey:
    """A software authenticator that can also lie."""

    def __init__(self, host="localhost"):
        self.key, self.id, self.count, self.host, self.prf = ec.generate_private_key(ec.SECP256R1()), os.urandom(32), 0, host, os.urandom(32)

    def _client_data(self, kind, challenge, origin):
        return json.dumps({"type": f"webauthn.{kind}", "challenge": challenge, "origin": origin, "crossOrigin": False}).encode()

    def _auth_data(self, flags, rp_id):
        self.count += 1
        return hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + struct.pack(">I", self.count)

    def create(self, challenge, origin, rp_id="localhost", flags=0x45, wrapped=b"\0" * 60):
        data = self._auth_data(flags, rp_id) + bytes(16) + struct.pack(">H", len(self.id)) + self.id + b"cose"
        public = self.key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return {"challenge": challenge, "credential_id": b64u(self.id), "client_data": b64u(self._client_data("create", challenge, origin)),
                "authenticator_data": b64u(data), "public_key": b64u(public), "wrapped_key": b64u(wrapped), "label": "Test key"}

    def get(self, challenge, origin, rp_id="localhost", flags=0x05, kind="get", key=None):
        data, client = self._auth_data(flags, rp_id), self._client_data(kind, challenge, origin)
        signature = (key or self.key).sign(data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"challenge": challenge, "credential_id": b64u(self.id), "client_data": b64u(client),
                "authenticator_data": b64u(data), "signature": b64u(signature)}


def on_localhost(srv):
    """Passkeys need a host name, so talk to the same server as http://localhost."""
    srv.url = srv.url.replace("127.0.0.1", "localhost")
    return srv


def add_passkey(dev, **owner):
    st, options = dev.call("POST", "/api/unlock/passkey/register-options", dev.owner(**owner))
    if st != 200:
        return st, options, None
    passkey, iv = Passkey(), os.urandom(12)
    wrapped = iv + AESGCM(hkdf(passkey.prf, b"au1-passkey-wrap-v1")).encrypt(iv, dev.key, None)
    st, res = dev.call("POST", "/api/unlock/passkey/register", passkey.create(options["challenge"], dev.server.url, wrapped=wrapped))
    return st, res, passkey


def unlock_challenge(srv):
    return request(srv.url, "POST", "/api/unlock/passkey/options", {})[1].get("challenge")


def use_passkey(srv, passkey, **lie):
    return request(srv.url, "POST", "/api/unlock/passkey", passkey.get(unlock_challenge(srv) or "", srv.url, **lie))


def totp(secret, at=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int((at or time.time()) // 30)), hashlib.sha1).digest()
    start = digest[19] & 15
    return f"{(struct.unpack('>I', digest[start:start + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def enable_2fa(dev):
    st, setup = dev.call("POST", "/api/auth/2fa/setup", {})
    assert st == 200, setup
    st, res = dev.call("POST", "/api/auth/2fa/enable", {"code": totp(setup["secret"])})
    assert st == 200, res
    return setup["secret"]


def ok(result, what):
    st, res = result[:2]
    assert st == 200, f"{what}: {st} {res}"
    return res


def u1_pin_opens_and_saves():
    srv = server()
    dev = Browser(srv, "alice").register([item("a", "Bank")])
    ok(dev.set_pin(), "set PIN")
    dev.lock()
    srv.restart()
    ok(dev.try_pin(), "unlock with PIN")
    assert dev.titles() == ["Bank"]
    dev.save([item("a", "Bank"), item("b", "Added after PIN unlock")])
    assert dev.titles() == ["Added after PIN unlock", "Bank"]


def u1_master_password_still_works():
    srv = server()
    dev = Browser(srv, "alice").register([item("a", "Bank")])
    ok(dev.set_pin(), "set PIN")
    dev.lock()
    assert dev.login().titles() == ["Bank"]


def u3_passkey_opens_until_removed():
    srv = on_localhost(server())
    dev = Browser(srv, "alice").register([item("a", "Bank")])
    st, res, passkey = add_passkey(dev)
    ok((st, res), "add passkey")
    dev.lock()
    res = ok(use_passkey(srv, passkey), "unlock with passkey")
    wrapped = unb64u(res["wrapped_key"])
    dev.token, dev.key = res["token"], AESGCM(hkdf(passkey.prf, b"au1-passkey-wrap-v1")).decrypt(wrapped[:12], wrapped[12:], None)
    assert dev.titles() == ["Bank"]
    listed = ok(dev.call("GET", "/api/unlock/methods"), "list")["methods"]
    assert [m["kind"] for m in listed] == ["passkey"] and "wrapped_key" not in listed[0]
    ok(dev.call("POST", "/api/unlock/remove", {"id": listed[0]["id"]}), "remove")
    st, res = use_passkey(srv, passkey)
    assert st == 403 and res["code"] == "passkey_unknown", f"a removed passkey still answers {st} {res}"


def u3_forged_passkey_answers_are_refused():
    srv = on_localhost(server())
    alice, mallory = Browser(srv, "alice").register([]), Browser(srv, "mallory").register([])
    st, res, passkey = add_passkey(alice)
    ok((st, res), "add passkey")
    stranger = Passkey()
    lies = {
        "signature of another key": {"key": stranger.key}, "another site's rp id": {"rp_id": "evil.example"},
        "no user verification": {"flags": 0x01}, "no user presence": {"flags": 0x04}, "a registration answer": {"kind": "create"},
    }
    for name, lie in lies.items():
        st, res = use_passkey(srv, passkey, **lie)
        assert st == 403 and "token" not in res, f"{name}: {st} {res}"
    send = lambda body: request(srv.url, "POST", "/api/unlock/passkey", body)
    st, res = send(passkey.get(unlock_challenge(srv), "https://evil.example"))
    assert st == 403, f"another origin: {st} {res}"
    used = passkey.get(unlock_challenge(srv), srv.url)
    ok(send(used), "honest answer")
    assert send(used)[0] == 409, "the same answer was accepted twice"
    assert send(passkey.get(b64u(os.urandom(32)), srv.url))[0] == 409, "a made-up challenge was accepted"
    passkey.count = 0
    assert use_passkey(srv, passkey)[0] == 403, "a copied passkey with an old counter was accepted"
    options = ok(alice.call("POST", "/api/unlock/passkey/register-options", alice.owner()), "options")
    st, res = mallory.call("POST", "/api/unlock/passkey/register", stranger.create(options["challenge"], srv.url))
    assert st == 409, f"mallory used alice's registration challenge: {st} {res}"
    options = ok(mallory.call("POST", "/api/unlock/passkey/register-options", mallory.owner()), "options")
    unknown_kind = b64u(bytes.fromhex("300b300506032a030403020000"))
    st, res = mallory.call("POST", "/api/unlock/passkey/register", {**stranger.create(options["challenge"], srv.url), "public_key": unknown_kind})
    assert (st, res.get("code")) == (400, "passkey_unsupported"), f"an unknown kind of key: {st} {res}"
    victim = ok(alice.call("GET", "/api/unlock/methods"), "list")["methods"][0]["id"]
    assert mallory.call("POST", "/api/unlock/remove", {"id": victim})[0] == 404, "mallory removed alice's passkey"
    assert ok(mallory.call("GET", "/api/unlock/methods"), "list")["methods"] == []


def u2_five_wrong_pins_end_the_pin():
    srv = server()
    dev = Browser(srv, "alice").register([item("a", "Bank")])
    ok(dev.set_pin(), "set PIN")
    dev.lock()
    left = []
    for n in range(5):
        if n == 3:
            srv.restart()
        st, res = dev.try_pin(f"00000{n}")
        assert st in (403, 410) and "token" not in res and "server_share" not in res, f"{st} {res}"
        left.append(res["attempts_left"])
    assert left == [4, 3, 2, 1, 0], f"attempts left after each wrong PIN, with a restart in between: {left}"
    st, res = dev.try_pin(PIN)
    assert st == 410 and "token" not in res, f"the right PIN still works after five wrong ones: {st} {res}"
    assert dev.login().titles() == ["Bank"]


def u2_parallel_guesses_get_no_extra_tries():
    srv = server()
    dev = Browser(srv, "alice").register([])
    ok(dev.set_pin(), "set PIN")
    dev.lock()
    guess = {"id": dev.pin_id, "pin_proof": b64u(os.urandom(32))}
    with ThreadPoolExecutor(30) as pool:
        answers = list(pool.map(lambda _: request(srv.url, "POST", "/api/unlock/pin", guess), range(30)))
    counted = sorted(res["attempts_left"] for st, res in answers if st == 403)
    assert counted == [1, 2, 3, 4], f"30 guesses at once were counted as {counted}"
    assert dev.try_pin(PIN)[0] == 410, "the PIN survived 30 wrong guesses"


def u2_success_restores_the_tries():
    srv = server()
    dev = Browser(srv, "alice").register([])
    ok(dev.set_pin(), "set PIN")
    for _ in range(2):
        for n in range(4):
            assert dev.try_pin(f"00000{n}")[0] == 403
        ok(dev.try_pin(), "right PIN after four wrong ones")


def u4_server_never_holds_the_secrets():
    srv = on_localhost(server())
    dev = Browser(srv, "alice", "a very recognisable master password").register([item("a", "Bank")])
    ok(dev.set_pin(), "set PIN")
    st, res, passkey = add_passkey(dev)
    ok((st, res), "add passkey")
    key = dev.key
    dev.lock()
    ok(dev.try_pin(), "unlock with PIN")
    dev.try_pin("111111")
    ok(use_passkey(srv, passkey), "unlock with passkey")
    srv.stop()
    stored = srv.log_path.read_bytes() + b"".join(p.read_bytes() for p in srv.data_dir.rglob("*") if p.is_file())
    if srv.database_url:
        stored += repr(srv.query("SELECT * FROM quick_unlock") + srv.query("SELECT * FROM users") + srv.query("SELECT * FROM user_sessions")).encode()
    for table in ("quick_unlock", "user_sessions", "users", "sync_accounts", "vault_snapshots"):
        for row in srv.query(f"SELECT * FROM {table}"):
            assert PIN not in [str(v) for v in row], f"PIN stored in {table}"
    for name, secret in {"vault key": key, "device secret": dev.device_secret, "passkey secret": passkey.prf,
                         "PIN key": hashlib.pbkdf2_hmac("sha256", PIN.encode(), dev.pin_salt, ITERATIONS)}.items():
        for form in (secret, secret.hex().encode(), b64(secret).encode().rstrip(b"="), b64u(secret).encode()):
            assert form not in stored, f"{name} found on the server"
    assert dev.password.encode() not in stored, "master password found on the server"
    assert f'"{PIN}"'.encode() not in stored and f" {PIN}".encode() not in stored, "PIN found on the server"


def new_password_body(dev, password):
    auth_salt, vault_salt = os.urandom(32), os.urandom(32)
    vault = dev.vault()
    dev.password = password
    return {"new_auth_salt_base64": b64(auth_salt), "new_auth_proof_base64": b64(dev.derive(auth_salt)), "new_kdf_iterations": ITERATIONS,
            "new_envelope": encrypt(vault, dev.derive(vault_salt), vault_salt)}


def assert_quick_unlock_is_gone(dev, passkey, why):
    st, res = dev.try_pin()
    assert st == 410 and "server_share" not in res, f"the PIN still answers after {why}: {st} {res}"
    st, res = use_passkey(dev.server, passkey)
    assert st == 403 and "wrapped_key" not in res, f"the passkey still answers after {why}: {st} {res}"
    assert dev.login().titles() == ["Bank"], "the new master password does not open the vault"


def with_pin_and_passkey():
    dev = Browser(on_localhost(server()), "alice").register([item("a", "Bank")])
    ok(dev.set_pin(), "set PIN")
    st, res, passkey = add_passkey(dev)
    ok((st, res), "add passkey")
    return dev, passkey


def u5_new_password_ends_quick_unlock():
    dev, passkey = with_pin_and_passkey()
    current, etag = dev.proof(), dev.blob()["etag"]
    ok(dev.call("POST", "/api/auth/zk/change-password", {
        "current_auth_proof_base64": current, "expected_etag": etag, **new_password_body(dev, "another master password")}), "change password")
    assert_quick_unlock_is_gone(dev, passkey, "a new master password")


def u5_a_passkey_request_from_before_a_new_password_is_refused():
    srv = on_localhost(server())
    dev = Browser(srv, "alice").register([])
    options = ok(dev.call("POST", "/api/unlock/passkey/register-options", dev.owner()), "options")
    current, etag = dev.proof(), dev.blob()["etag"]
    ok(dev.call("POST", "/api/auth/zk/change-password", {
        "current_auth_proof_base64": current, "expected_etag": etag, **new_password_body(dev, "another master password")}), "change password")
    st, res = dev.login().call("POST", "/api/unlock/passkey/register", Passkey().create(options["challenge"], srv.url))
    assert st == 409, f"a passkey was confirmed with the old master password: {st} {res}"


def recovery_key():
    key = ec.generate_private_key(ec.SECP256R1())
    return key, b64u(key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint))


def recovery_wrapper(generation):
    return {"format": "au1password-recovery-wrap-v1", "key_id": str(uuid.uuid4()), "generation": generation, "vault_key_id": str(uuid.uuid4()),
            "vault_format": "au1password-vault-v1", "kdf_algorithm": "HKDF-SHA256", "wrap_algorithm": "AES-256-GCM",
            "salt_base64": b64u(os.urandom(32)), "iv_base64": b64u(os.urandom(12)), "ciphertext_base64": b64u(os.urandom(48))}


def account_state(dev):
    state = ok(dev.call("GET", f"/api/recovery/state?account_id={dev.account_id}"), "recovery state")
    return {"account_id": dev.account_id, "expected_version": state["account_version"], "expected_etag": state["account_etag"]}


def enroll_recovery(dev):
    key, public = recovery_key()
    ok(dev.call("PUT", "/api/recovery/enrollment", {
        **account_state(dev), "recovery_public_key_base64url": public, "recovery_wrapper": recovery_wrapper(1)}), "enroll recovery")
    return key


def u5_recovery_ends_quick_unlock():
    dev, passkey = with_pin_and_passkey()
    key, state = enroll_recovery(dev), None
    state = account_state(dev)
    challenge = ok(request(dev.server.url, "POST", "/api/recovery/challenge", {**state, "purpose": "recovery", "expected_generation": 1}), "challenge")
    r, s = utils.decode_dss_signature(key.sign(unb64u(challenge["message_base64url"]), ec.ECDSA(hashes.SHA256())))
    verified = ok(request(dev.server.url, "POST", "/api/recovery/verify", {
        "account_id": dev.account_id, "challenge_id": challenge["challenge_id"],
        "signature_base64url": b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}), "verify")
    ok(request(dev.server.url, "POST", "/api/recovery/complete", {
        **state, **new_password_body(dev, "password after recovery"), "recovery_public_key_base64url": recovery_key()[1],
        "recovery_wrapper": recovery_wrapper(2)}, token=verified["recovery_token"]), "complete recovery")
    assert_quick_unlock_is_gone(dev, passkey, "account recovery")


def u6_2fa_is_required_to_set_up():
    srv = on_localhost(server())
    dev = Browser(srv, "alice").register([])
    ok(dev.set_pin(), "set PIN before 2FA")
    before_2fa = add_passkey(dev)[2]
    secret = enable_2fa(dev)
    assert dev.try_pin()[0] == 410 and use_passkey(srv, before_2fa)[0] == 403, "methods set up without 2FA survived turning 2FA on"
    for code, expected in ((None, "totp_required"), ("000000", "wrong_totp")):
        for name, (st, res) in {"PIN": dev.set_pin(totp_code=code), "passkey": add_passkey(dev, totp_code=code)[:2]}.items():
            assert st == 403 and res["code"] == expected, f"{name} with code {code}: {st} {res}"
    st, res = request(srv.url, "POST", "/api/auth/zk/login", {"username": "alice", "auth_proof_base64": dev.proof()})
    assert res.get("requires_2fa"), res
    half = Browser(srv, "alice")
    half.token, half.key = res["temp_token"], dev.key
    assert half.set_pin(totp_code=totp(secret))[0] == 401, "a sign-in that has not passed 2FA could set a PIN"
    assert add_passkey(half, totp_code=totp(secret))[0] == 401, "a sign-in that has not passed 2FA could add a passkey"
    st, res = dev.call("POST", "/api/unlock/passkey/register", Passkey().create(b64u(os.urandom(32)), srv.url))
    assert st == 409, f"a passkey was registered without passing 2FA first: {st} {res}"
    ok(dev.set_pin(totp_code=totp(secret)), "set PIN with 2FA")
    ok(add_passkey(dev, totp_code=totp(secret)), "add passkey with 2FA")


def u6_a_passkey_request_from_before_2fa_is_refused():
    srv = on_localhost(server())
    dev = Browser(srv, "alice").register([])
    options = ok(dev.call("POST", "/api/unlock/passkey/register-options", dev.owner()), "options before 2FA")
    enable_2fa(dev)
    st, res = dev.call("POST", "/api/unlock/passkey/register", Passkey().create(options["challenge"], srv.url))
    assert st == 409, f"a passkey request from before 2FA was finished without passing 2FA: {st} {res}"
    assert ok(dev.call("GET", "/api/unlock/methods"), "list")["methods"] == []


def u6_turning_on_2fa_ends_the_other_sessions():
    srv = server()
    here = Browser(srv, "alice").register([item("a", "Bank")])
    elsewhere, bob = Browser(srv, "alice").login(), Browser(srv, "bob").register([])
    enable_2fa(here)
    assert elsewhere.call("GET", "/api/vault/blob")[0] == 401, "a sign-in that never passed 2FA is still open"
    srv.restart()
    assert elsewhere.call("GET", "/api/vault/blob")[0] == 401, "a sign-in that never passed 2FA came back after a restart"
    assert here.titles() == ["Bank"], "the browser that turned 2FA on was signed out"
    assert bob.titles() == [], "another account was signed out"


def u6_setup_needs_the_master_password():
    srv = on_localhost(server())
    dev = Browser(srv, "alice").register([])
    dev.owner = lambda **_: {"auth_proof": b64(os.urandom(32))}
    for name, (st, res) in {"PIN": dev.set_pin(), "passkey": add_passkey(dev)[:2]}.items():
        assert st == 403 and res["code"] == "wrong_password", f"{name}: {st} {res}"
    dev.token = None
    assert dev.set_pin()[0] == 401 and dev.call("GET", "/api/unlock/methods")[0] == 401


def u6_pin_session_cannot_take_over_recovery():
    srv = server()
    dev = Browser(srv, "alice").register([])
    enroll_recovery(dev)
    ok(dev.set_pin(), "set PIN")
    ok(dev.try_pin(), "unlock with PIN")
    codes = [{"code_id": str(uuid.uuid4()), "public_key_base64url": recovery_key()[1]} for _ in range(10)]
    stage = lambda: dev.call("POST", "/api/backup-codes/stage", {**account_state(dev), "set_id": str(uuid.uuid4()), "codes": codes})[0]
    assert stage() == 401, "a PIN was enough to create backup codes"
    srv.restart()
    assert stage() == 401, "a PIN was enough to create backup codes after a restart"
    dev.login()
    assert stage() == 200


CHECKS = [
    ("U1 PIN opens the vault after lock and restart, and edits are saved", u1_pin_opens_and_saves),
    ("U1 the master password keeps working next to a PIN", u1_master_password_still_works),
    ("U2 five wrong PINs end the PIN, restart does not reset the count", u2_five_wrong_pins_end_the_pin),
    ("U2 thirty guesses at once get no extra tries", u2_parallel_guesses_get_no_extra_tries),
    ("U2 a right PIN restores the five tries", u2_success_restores_the_tries),
    ("U3 a passkey opens the vault until it is removed", u3_passkey_opens_until_removed),
    ("U3 forged, replayed and borrowed passkey answers are refused", u3_forged_passkey_answers_are_refused),
    ("U4 database and log hold no PIN, vault key or master password", u4_server_never_holds_the_secrets),
    ("U5 a new master password ends PIN and passkey", u5_new_password_ends_quick_unlock),
    ("U5 account recovery ends PIN and passkey", u5_recovery_ends_quick_unlock),
    ("U5 a passkey request from before a new master password is refused", u5_a_passkey_request_from_before_a_new_password_is_refused),
    ("U6 with 2FA on, setting up needs the authenticator code", u6_2fa_is_required_to_set_up),
    ("U6 a passkey request from before 2FA is refused", u6_a_passkey_request_from_before_2fa_is_refused),
    ("U6 turning on 2FA ends the other sessions", u6_turning_on_2fa_ends_the_other_sessions),
    ("U6 setting up needs the master password", u6_setup_needs_the_master_password),
    ("U6 a PIN session cannot take over account recovery", u6_pin_session_cannot_take_over_recovery),
]

if __name__ == "__main__":
    sys.exit(run_checks(f"Quick unlock API ({ROOT})", CHECKS))
