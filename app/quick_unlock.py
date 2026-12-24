"""PIN and passkey unlock. The server checks who may unlock, it never learns what opens the vault.

PIN: the browser keeps the wrapped vault key and a random device secret. The server keeps half of the
wrapping secret and hands it out only for the right PIN proof, at most MAX_PIN_FAILURES wrong tries long.
Passkey: the server keeps the wrapped vault key. The wrapping secret comes out of the authenticator (WebAuthn PRF).
"""

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import time

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

MAX_PIN_FAILURES = 5
MAX_METHODS = 20
CHALLENGE_SECONDS = 300
USER_PRESENT, USER_VERIFIED, HAS_CREDENTIAL = 0x01, 0x04, 0x40

TABLE = """CREATE TABLE IF NOT EXISTS quick_unlock (
    id TEXT PRIMARY KEY, account_id TEXT NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL,
    created_at {real} NOT NULL, last_used_at {real},
    pin_proof_hash TEXT, server_share TEXT, failures INTEGER NOT NULL DEFAULT 0,
    public_key TEXT, sign_count BIGINT NOT NULL DEFAULT 0, wrapped_key TEXT)"""


class UnlockError(Exception):
    def __init__(self, code, message, status=400, **details):
        super().__init__(message)
        self.code, self.status, self.details = code, status, details

    def payload(self):
        return {"error": str(self), "code": self.code, **self.details}


def decode(value, field, length=None):
    if not isinstance(value, str):
        raise UnlockError("invalid_request", f"{field} is required")
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise UnlockError("invalid_request", f"{field} must be base64url") from None
    if length and len(raw) != length:
        raise UnlockError("invalid_request", f"{field} must be {length} bytes")
    return raw


def encode(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _label(value):
    return (" ".join(value.split()) if isinstance(value, str) else "")[:60]


def _wrapped_key(value):
    raw = decode(value, "wrapped_key")
    if len(raw) != 12 + 32 + 16:
        raise UnlockError("invalid_request", "wrapped_key must be a wrapped 32 byte key")
    return value


def methods(conn, account_id):
    rows = conn.execute("SELECT id, kind, label, created_at, last_used_at FROM quick_unlock WHERE account_id = ? ORDER BY created_at",
                        (account_id,)).fetchall()
    return [{"id": r[0], "kind": r[1], "label": r[2], "created_at": r[3], "last_used_at": r[4]} for r in rows]


def remove(conn, account_id, method_id):
    return conn.execute("DELETE FROM quick_unlock WHERE id = ? AND account_id = ?", (method_id, account_id)).rowcount == 1


def remove_all(conn, account_id):
    conn.execute("DELETE FROM quick_unlock WHERE account_id = ?", (account_id,))


def _add(conn, account_id, **columns):
    if len(methods(conn, account_id)) >= MAX_METHODS:
        raise UnlockError("too_many", "Remove an unused PIN or passkey first.", 409)
    columns = {"account_id": account_id, "created_at": time.time(), **columns}
    conn.execute(f"INSERT INTO quick_unlock ({', '.join(columns)}) VALUES ({', '.join('?' * len(columns))})", tuple(columns.values()))


def _proof_hash(proof):
    return hashlib.sha256(b"au1-pin-proof\0" + proof).hexdigest()


def enroll_pin(conn, account_id, pin_proof, label):
    proof = decode(pin_proof, "pin_proof", 32)
    pin_id, share = secrets.token_urlsafe(24), encode(secrets.token_bytes(32))
    _add(conn, account_id, id=pin_id, kind="pin", label=_label(label), pin_proof_hash=_proof_hash(proof), server_share=share)
    return {"id": pin_id, "server_share": share}


def try_pin(conn, pin_id, pin_proof):
    """Spend one attempt. Returns (account_id, server_share), or (None, attempts left) after a wrong PIN.

    Run inside a transaction that commits either way. The attempt is counted before the proof is looked at,
    so parallel guesses cannot share one attempt, and the last wrong one deletes the enrollment.
    """
    proof = decode(pin_proof, "pin_proof", 32)
    counted = conn.execute("UPDATE quick_unlock SET failures = failures + 1 WHERE id = ? AND kind = 'pin' AND failures < ?",
                           (str(pin_id), MAX_PIN_FAILURES))
    if counted.rowcount != 1:
        return None, 0
    account_id, expected, share, failures = conn.execute(
        "SELECT account_id, pin_proof_hash, server_share, failures FROM quick_unlock WHERE id = ?", (pin_id,)).fetchone()
    if hmac.compare_digest(_proof_hash(proof), expected):
        conn.execute("UPDATE quick_unlock SET failures = 0, last_used_at = ? WHERE id = ?", (time.time(), pin_id))
        return account_id, share
    if failures >= MAX_PIN_FAILURES:
        conn.execute("DELETE FROM quick_unlock WHERE id = ?", (pin_id,))
    return None, MAX_PIN_FAILURES - failures


def _check_client(client_data, expected_type, challenge, origin):
    try:
        data = json.loads(client_data)
        matches = (data["type"] == expected_type and data["origin"] == origin
                   and hmac.compare_digest(decode(data["challenge"], "challenge"), challenge) and not data.get("crossOrigin"))
    except (ValueError, KeyError, TypeError, AttributeError):
        matches = False
    if not matches:
        raise UnlockError("passkey_rejected", "The passkey answer does not belong to this request.", 403)


def _check_authenticator(auth_data, rp_id, required_flags):
    if len(auth_data) < 37 or not hmac.compare_digest(auth_data[:32], hashlib.sha256(rp_id.encode()).digest()):
        raise UnlockError("passkey_rejected", "The passkey belongs to another site.", 403)
    if auth_data[32] & required_flags != required_flags:
        raise UnlockError("passkey_rejected", "The passkey did not verify the user.", 403)
    return int.from_bytes(auth_data[33:37], "big")


def register_passkey(conn, account_id, answer, challenge, origin, rp_id):
    auth_data = decode(answer.get("authenticator_data"), "authenticator_data")
    _check_client(decode(answer.get("client_data"), "client_data"), "webauthn.create", challenge, origin)
    sign_count = _check_authenticator(auth_data, rp_id, USER_PRESENT | USER_VERIFIED | HAS_CREDENTIAL)
    credential_id = decode(answer.get("credential_id"), "credential_id")
    if not credential_id or auth_data[53:55] + auth_data[55:55 + len(credential_id)] != len(credential_id).to_bytes(2, "big") + credential_id:
        raise UnlockError("passkey_rejected", "The passkey answer is inconsistent.", 403)
    public_key = decode(answer.get("public_key"), "public_key")
    _load_key(public_key)
    if conn.execute("SELECT 1 FROM quick_unlock WHERE id = ?", (encode(credential_id),)).fetchone():
        raise UnlockError("passkey_exists", "This passkey is already set up.", 409)
    _add(conn, account_id, id=encode(credential_id), kind="passkey", label=_label(answer.get("label")),
         public_key=encode(public_key), sign_count=sign_count, wrapped_key=_wrapped_key(answer.get("wrapped_key")))
    return {"id": encode(credential_id)}


def _load_key(der):
    try:
        key = serialization.load_der_public_key(der)
    except (ValueError, UnsupportedAlgorithm):
        key = None
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
        return key
    if isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048:
        return key
    raise UnlockError("passkey_unsupported", "This kind of passkey is not supported.", 400)


def use_passkey(conn, answer, challenge, origin, rp_id):
    """Verify an assertion. Returns (account_id, wrapped_key)."""
    credential_id = encode(decode(answer.get("credential_id"), "credential_id"))
    client_data = decode(answer.get("client_data"), "client_data")
    auth_data = decode(answer.get("authenticator_data"), "authenticator_data")
    signature = decode(answer.get("signature"), "signature")
    _check_client(client_data, "webauthn.get", challenge, origin)
    sign_count = _check_authenticator(auth_data, rp_id, USER_PRESENT | USER_VERIFIED)
    row = conn.execute("SELECT account_id, public_key, sign_count, wrapped_key FROM quick_unlock WHERE id = ? AND kind = 'passkey'",
                       (credential_id,)).fetchone()
    if not row:
        raise UnlockError("passkey_unknown", "This passkey was removed or belongs to another account.", 403)
    account_id, public_key, last_count, wrapped_key = row
    key, signed = _load_key(decode(public_key, "public_key")), auth_data + hashlib.sha256(client_data).digest()
    try:
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise UnlockError("passkey_rejected", "The passkey signature is not valid.", 403) from None
    if (sign_count or last_count) and sign_count <= last_count:
        raise UnlockError("passkey_rejected", "This passkey may have been copied. Remove it and add it again.", 403)
    conn.execute("UPDATE quick_unlock SET sign_count = ?, last_used_at = ? WHERE id = ?", (sign_count, time.time(), credential_id))
    return account_id, wrapped_key
