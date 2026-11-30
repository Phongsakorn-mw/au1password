import base64
import binascii
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils


RECOVERY_WRAP_FORMAT = "au1password-recovery-wrap-v1"
VAULT_FORMAT = "au1password-vault-v1"
CHALLENGE_TTL_SECONDS = 300
BACKUP_STAGE_TTL_SECONDS = 600
RECOVERY_RATE_WINDOW_SECONDS = 900
RECOVERY_RATE_LIMIT = 5

_WRAPPER_FIELDS = {
    "format",
    "key_id",
    "generation",
    "vault_key_id",
    "vault_format",
    "kdf_algorithm",
    "wrap_algorithm",
    "salt_base64",
    "iv_base64",
    "ciphertext_base64",
}


class RecoveryProtocolError(ValueError):
    pass


def decode_base64url(value, field, expected_length=None):
    if not isinstance(value, str) or not value or "=" in value:
        raise RecoveryProtocolError("invalid request")
    try:
        raw = base64.b64decode(value + "=" * ((4 - len(value) % 4) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise RecoveryProtocolError("invalid request") from None
    if expected_length is not None and len(raw) != expected_length:
        raise RecoveryProtocolError("invalid request")
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        raise RecoveryProtocolError("invalid request")
    return raw


def encode_base64url(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def validate_account_id(value):
    if not isinstance(value, str):
        raise RecoveryProtocolError("invalid request")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        raise RecoveryProtocolError("invalid request") from None
    canonical = str(parsed)
    if canonical != value.lower():
        raise RecoveryProtocolError("invalid request")
    return canonical


def validate_uuid(value):
    return validate_account_id(value)


def validate_p256_public_key(value):
    raw = decode_base64url(value, "public_key", expected_length=65)
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError:
        raise RecoveryProtocolError("invalid request") from None
    return encode_base64url(raw)


def verify_p256_signature(public_key_base64url, signature_base64url, message):
    try:
        public_key_raw = decode_base64url(public_key_base64url, "public_key", expected_length=65)
        signature_raw = decode_base64url(signature_base64url, "signature", expected_length=64)
        public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key_raw)
        r = int.from_bytes(signature_raw[:32], "big")
        s = int.from_bytes(signature_raw[32:], "big")
        public_key.verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, RecoveryProtocolError, ValueError, TypeError):
        return False


def validate_recovery_wrapper(wrapper, generation):
    if not isinstance(wrapper, dict) or set(wrapper) != _WRAPPER_FIELDS:
        raise RecoveryProtocolError("invalid request")
    if wrapper.get("format") != RECOVERY_WRAP_FORMAT or wrapper.get("vault_format") != VAULT_FORMAT:
        raise RecoveryProtocolError("invalid request")
    if wrapper.get("kdf_algorithm") != "HKDF-SHA256" or wrapper.get("wrap_algorithm") != "AES-256-GCM":
        raise RecoveryProtocolError("invalid request")
    if isinstance(wrapper.get("generation"), bool) or wrapper.get("generation") != generation:
        raise RecoveryProtocolError("invalid request")
    validate_uuid(wrapper.get("key_id"))
    validate_uuid(wrapper.get("vault_key_id"))
    decode_base64url(wrapper.get("salt_base64"), "salt", expected_length=32)
    decode_base64url(wrapper.get("iv_base64"), "iv", expected_length=12)
    decode_base64url(wrapper.get("ciphertext_base64"), "ciphertext", expected_length=48)
    return dict(wrapper)


def challenge_message(purpose, account_id, generation, challenge_id, nonce, context_id="", proof_id=""):
    account_id = validate_account_id(account_id)
    challenge_id = validate_uuid(challenge_id)
    nonce_bytes = decode_base64url(nonce, "nonce", expected_length=32)
    if purpose == "recovery-proof":
        if generation is not None and (isinstance(generation, bool) or not isinstance(generation, int) or generation < 0):
            raise RecoveryProtocolError("invalid request")
        domain = b"au1password/recovery-proof/v1"
        fields = [
            domain,
            account_id.encode("ascii"),
            challenge_id.encode("ascii"),
            nonce_bytes,
        ]
        return b"\x00".join(fields)
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 0:
        raise RecoveryProtocolError("invalid request")
    if purpose == "recovery-rotation":
        domain = b"au1password/recovery-rotation/v1"
    elif purpose == "backup-activate":
        domain = b"au1password/backup-activate/v1"
    elif purpose == "backup-use":
        domain = b"au1password/backup-use/v1"
    else:
        raise RecoveryProtocolError("invalid request")
    fields = [
        domain,
        account_id.encode("ascii"),
        str(generation).encode("ascii"),
        challenge_id.encode("ascii"),
        nonce_bytes,
    ]
    if purpose in ("backup-activate", "backup-use"):
        fields.extend([validate_uuid(context_id).encode("ascii"), validate_uuid(proof_id).encode("ascii")])
    return b"\x00".join(fields)


def validate_code_list(codes):
    if not isinstance(codes, list) or len(codes) != 10:
        raise RecoveryProtocolError("invalid request")
    normalized = []
    seen = set()
    for entry in codes:
        if not isinstance(entry, dict) or set(entry) != {"code_id", "public_key_base64url"}:
            raise RecoveryProtocolError("invalid request")
        code_id = validate_uuid(entry.get("code_id"))
        public_key = validate_p256_public_key(entry.get("public_key_base64url"))
        if code_id in seen:
            raise RecoveryProtocolError("invalid request")
        seen.add(code_id)
        normalized.append({"code_id": code_id, "public_key_base64url": public_key})
    return normalized
