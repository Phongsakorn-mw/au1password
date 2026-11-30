"""
Pure, side-effect-free cryptographic, envelope validation, recovery wrapping,
and vault payload normalization helpers shared by Item #32 legacy migration.

IMPORTANT: Importing this module MUST NOT touch disk, read DEFAULT_DATA_DIR,
import app.server, or call init_db().
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
import secrets
import time
import uuid

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

try:
    from .recovery import (
        encode_base64url,
        validate_account_id,
        validate_p256_public_key,
        validate_recovery_wrapper,
    )
except ImportError:
    from recovery import (
        encode_base64url,
        validate_account_id,
        validate_p256_public_key,
        validate_recovery_wrapper,
    )


CURRENT_VAULT_FORMAT = "au1password-vault-v1"
LEGACY_VAULT_FORMAT = "otter-vault-v1"
DEFAULT_KDF_ITERATIONS = 600_000
LEGACY_KDF_ITERATIONS = 250_000
MIN_KDF_ITERATIONS = 100_000
MAX_KDF_ITERATIONS = 5_000_000

FORBIDDEN_PLAINTEXT_ENVELOPE_KEYS = frozenset({"items", "folders", "password", "vault"})
PROTOTYPE_POLLUTION_KEYS = frozenset({"__proto__", "constructor", "prototype"})
DEFAULT_FOLDERS = ("Personal", "Work", "Finance", "Social")


def derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    """Derive a 32-byte AES-256 / auth key via PBKDF2-HMAC-SHA256."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) == 0:
        raise ValueError("Salt must be non-empty bytes")
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations < 1:
        raise ValueError("Iterations must be a positive integer")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes(salt),
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_vault(
    vault_data: dict,
    password: str = None,
    key: bytes = None,
    salt: bytes = None,
    iterations: int = DEFAULT_KDF_ITERATIONS,
) -> tuple[dict, bytes, bytes]:
    """Encrypt a vault dict into an au1password-vault-v1 envelope."""
    if not isinstance(vault_data, dict):
        raise ValueError("Vault payload must be a JSON object")
    if isinstance(iterations, bool) or not isinstance(iterations, int) or not (1 <= iterations <= MAX_KDF_ITERATIONS):
        raise ValueError("Invalid KDF iterations")

    if key is None:
        if not password:
            raise ValueError("Either password or key must be provided")
        salt_bytes = os.urandom(32) if salt is None else bytes(salt)
        key_bytes = derive_key(password, salt_bytes, iterations)
    else:
        key_bytes = bytes(key)
        if len(key_bytes) != 32:
            raise ValueError("Vault key must be 32 bytes")
        salt_bytes = os.urandom(32) if salt is None else bytes(salt)

    iv = os.urandom(12)
    aesgcm = AESGCM(key_bytes)
    plaintext = json.dumps(vault_data).encode("utf-8")
    ciphertext_and_tag = aesgcm.encrypt(iv, plaintext, CURRENT_VAULT_FORMAT.encode("ascii"))

    split_idx = len(ciphertext_and_tag) - 16
    ciphertext = ciphertext_and_tag[:split_idx]
    tag = ciphertext_and_tag[split_idx:]

    envelope = {
        "version": 1,
        "format": CURRENT_VAULT_FORMAT,
        "kdf": {
            "algorithm": "PBKDF2-HMAC-SHA256",
            "salt_base64": base64.b64encode(salt_bytes).decode("ascii"),
            "iterations": iterations,
        },
        "cipher": {
            "algorithm": "AES-256-GCM",
            "iv_base64": base64.b64encode(iv).decode("ascii"),
            "tag_base64": base64.b64encode(tag).decode("ascii"),
        },
        "ciphertext_base64": base64.b64encode(ciphertext).decode("ascii"),
        "meta": {
            "last_modified": int(time.time()),
            "item_count": len(vault_data.get("items", [])) if isinstance(vault_data.get("items"), list) else 0,
        },
    }
    return envelope, key_bytes, salt_bytes


def decrypt_vault(
    envelope: dict,
    password: str = None,
    key: bytes = None,
) -> tuple[dict, bytes, bytes]:
    """
    Decrypt an au1password-vault-v1 or otter-vault-v1 envelope.
    Supports both AAD tags and deduplicated [env_iters, 250000, 600000] fallbacks.
    """
    if not isinstance(envelope, dict):
        raise ValueError("Envelope must be a JSON object")
    fmt = envelope.get("format")
    if fmt not in (CURRENT_VAULT_FORMAT, LEGACY_VAULT_FORMAT):
        raise ValueError(f"Unsupported format: {fmt}")

    kdf = envelope.get("kdf")
    cipher = envelope.get("cipher")
    if not isinstance(kdf, dict) or not isinstance(cipher, dict):
        raise ValueError("Envelope missing kdf or cipher block")

    salt = _decode_b64_strict(kdf.get("salt_base64"), "kdf.salt_base64")
    iterations = kdf.get("iterations")
    if isinstance(iterations, bool) or not isinstance(iterations, int) or not (1 <= iterations <= MAX_KDF_ITERATIONS):
        raise ValueError("Invalid KDF iterations in envelope")

    iv = _decode_b64_strict(cipher.get("iv_base64"), "cipher.iv_base64")
    tag = _decode_b64_strict(cipher.get("tag_base64"), "cipher.tag_base64")
    ciphertext = _decode_b64_strict(envelope.get("ciphertext_base64"), "ciphertext_base64")
    if len(iv) != 12:
        raise ValueError("Invalid IV length")
    if len(tag) != 16:
        raise ValueError("Invalid tag length")
    if len(ciphertext) == 0:
        raise ValueError("Empty ciphertext")
    ciphertext_and_tag = ciphertext + tag

    primary_aad = CURRENT_VAULT_FORMAT.encode("ascii") if fmt == CURRENT_VAULT_FORMAT else LEGACY_VAULT_FORMAT.encode("ascii")
    secondary_aad = LEGACY_VAULT_FORMAT.encode("ascii") if primary_aad == CURRENT_VAULT_FORMAT.encode("ascii") else CURRENT_VAULT_FORMAT.encode("ascii")
    candidate_aads = [primary_aad, secondary_aad]

    def _decode_plaintext(pt: bytes) -> dict:
        parsed = json.loads(pt.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Decrypted vault payload must be a JSON object")
        return parsed

    if key is not None:
        key_bytes = bytes(key)
        aesgcm = AESGCM(key_bytes)
        for aad in candidate_aads:
            try:
                plaintext = aesgcm.decrypt(iv, ciphertext_and_tag, aad)
                return _decode_plaintext(plaintext), key_bytes, salt
            except Exception:
                pass
        raise ValueError("Decryption failed with provided key")

    if not password or not isinstance(password, str):
        raise ValueError("Either password or key must be provided")

    candidate_iterations: list[int] = []
    for cand in (iterations, LEGACY_KDF_ITERATIONS, DEFAULT_KDF_ITERATIONS):
        if cand not in candidate_iterations:
            candidate_iterations.append(cand)

    last_error: Exception | None = None
    for it in candidate_iterations:
        candidate_key = derive_key(password, salt, it)
        aesgcm = AESGCM(candidate_key)
        for aad in candidate_aads:
            try:
                plaintext = aesgcm.decrypt(iv, ciphertext_and_tag, aad)
                return _decode_plaintext(plaintext), candidate_key, salt
            except Exception as exc:
                last_error = exc

    assert last_error is not None
    raise last_error


def _decode_b64_strict(val, field_name: str) -> bytes:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{field_name} must be a non-empty Base64 string")
    try:
        return base64.b64decode(val.strip(), validate=True)
    except Exception:
        raise ValueError(f"{field_name} is not valid Base64") from None


def build_auth_verifier(auth_proof_bytes: bytes) -> str:
    """Hash a 32-byte client auth proof with a per-user server salt (PBKDF2-HMAC-SHA256)."""
    if not isinstance(auth_proof_bytes, (bytes, bytearray)) or len(auth_proof_bytes) != 32:
        raise ValueError("auth_proof must be 32 bytes")
    server_salt = os.urandom(16)
    iterations = 100_000
    digest = hashlib.pbkdf2_hmac("sha256", bytes(auth_proof_bytes), server_salt, iterations, dklen=32)
    return (
        f"pbkdf2_sha256${iterations}$"
        f"{base64.b64encode(server_salt).decode('ascii')}$"
        f"{base64.b64encode(digest).decode('ascii')}"
    )


def verify_auth_proof(auth_proof_bytes: bytes, stored_verifier: str) -> bool:
    """Verify a 32-byte client auth proof against a stored pbkdf2_sha256 verifier."""
    if not isinstance(auth_proof_bytes, (bytes, bytearray)) or not isinstance(stored_verifier, str):
        return False
    parts = stored_verifier.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iters = int(parts[1])
        if not (MIN_KDF_ITERATIONS <= iters <= MAX_KDF_ITERATIONS):
            return False
        server_salt = base64.b64decode(parts[2], validate=True)
        expected_digest = base64.b64decode(parts[3], validate=True)
    except Exception:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", bytes(auth_proof_bytes), server_salt, iters, dklen=len(expected_digest))
    return secrets.compare_digest(candidate, expected_digest)


# Underscore aliases matching app/server.py internal naming
_build_auth_verifier = build_auth_verifier
_verify_auth_proof = verify_auth_proof


def validate_encrypted_envelope(env, allow_legacy_format: bool = False) -> dict:
    """Validate VaultEnvelope boundary: strict format, no plaintext keys, valid base64 sizes."""
    if not isinstance(env, dict):
        raise ValueError("Envelope must be a JSON object")
    if any(k in env for k in FORBIDDEN_PLAINTEXT_ENVELOPE_KEYS):
        raise ValueError("Plaintext vault fields (items, folders, password, vault) are forbidden in encrypted envelope")
    fmt = env.get("format")
    if allow_legacy_format:
        if fmt not in (CURRENT_VAULT_FORMAT, LEGACY_VAULT_FORMAT):
            raise ValueError("Unsupported envelope format")
    elif fmt != CURRENT_VAULT_FORMAT:
        raise ValueError("Envelope format must be 'au1password-vault-v1'")

    version = env.get("version")
    if isinstance(version, bool) or version != 1:
        raise ValueError("Envelope version must be 1")

    kdf = env.get("kdf")
    if not isinstance(kdf, dict) or kdf.get("algorithm") != "PBKDF2-HMAC-SHA256":
        raise ValueError("Envelope kdf.algorithm must be 'PBKDF2-HMAC-SHA256'")
    salt_bytes = _decode_b64_strict(kdf.get("salt_base64"), "kdf.salt_base64")
    if len(salt_bytes) < 16:
        raise ValueError("Envelope kdf.salt_base64 must decode to at least 16 bytes")
    iters = kdf.get("iterations")
    if isinstance(iters, bool) or not isinstance(iters, int) or not (MIN_KDF_ITERATIONS <= iters <= MAX_KDF_ITERATIONS):
        raise ValueError("Envelope kdf.iterations must be an integer between 100000 and 5000000")

    cipher = env.get("cipher")
    if not isinstance(cipher, dict) or cipher.get("algorithm") != "AES-256-GCM":
        raise ValueError("Envelope cipher.algorithm must be 'AES-256-GCM'")
    iv_bytes = _decode_b64_strict(cipher.get("iv_base64"), "cipher.iv_base64")
    if len(iv_bytes) != 12:
        raise ValueError("Envelope cipher.iv_base64 must decode to 12 bytes")
    tag_bytes = _decode_b64_strict(cipher.get("tag_base64"), "cipher.tag_base64")
    if len(tag_bytes) != 16:
        raise ValueError("Envelope cipher.tag_base64 must decode to 16 bytes")

    ct_bytes = _decode_b64_strict(env.get("ciphertext_base64"), "ciphertext_base64")
    if len(ct_bytes) == 0:
        raise ValueError("Envelope ciphertext_base64 must be non-empty")
    return env


def compute_envelope_etag(env_or_str) -> str:
    """Compute canonical SHA-256 ETag matching app/server.py:_compute_envelope_etag."""
    if isinstance(env_or_str, str):
        try:
            parsed = json.loads(env_or_str)
            canonical = json.dumps(parsed, sort_keys=True, separators=(",", ":")).encode("utf-8")
        except Exception:
            canonical = env_or_str.encode("utf-8")
    else:
        canonical = json.dumps(env_or_str, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


_compute_envelope_etag = compute_envelope_etag


def canonical_envelope_sha256(envelope: dict) -> str:
    """Return 64-char hex SHA-256 of canonical (sort_keys=True, compact) envelope JSON."""
    if not isinstance(envelope, dict):
        raise ValueError("Envelope must be a JSON object")
    canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_recovery_wrap_aad(account_id: str, wrapper: dict) -> bytes:
    """
    Build recovery-wrap AAD JSON bytes in strict insertion order matching
    extension/scripts/crypto.js:buildRecoveryWrapAad.
    """
    canon_account_id = validate_account_id(account_id)
    if not isinstance(wrapper, dict):
        raise ValueError("wrapper must be a dict")
    payload = {
        "format": wrapper["format"],
        "version": 1,
        "account_id": canon_account_id,
        "key_id": wrapper["key_id"],
        "generation": wrapper["generation"],
        "vault_key_id": wrapper["vault_key_id"],
        "vault_format": wrapper["vault_format"],
        "kdf_algorithm": wrapper["kdf_algorithm"],
        "wrap_algorithm": wrapper["wrap_algorithm"],
        "salt_base64": wrapper["salt_base64"],
        "iv_base64": wrapper["iv_base64"],
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=False).encode("utf-8")


def generate_recovery_keypair_and_wrapper(
    account_id: str,
    k_vault: bytes,
    generation: int = 1,
) -> tuple[str, str, dict]:
    """
    Generate a P-256 recovery keypair (`au1rk1_...` checksummed scalar + 65B uncompressed
    public key base64url) and wrap the 32-byte `k_vault` using HKDF-SHA256 + AES-256-GCM.
    """
    canon_account_id = validate_account_id(account_id)
    if not isinstance(k_vault, (bytes, bytearray)) or len(k_vault) != 32:
        raise ValueError("k_vault must be 32 bytes")
    if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
        raise ValueError("generation must be an integer >= 1")

    private_key = ec.generate_private_key(ec.SECP256R1())
    scalar = bytearray(private_key.private_numbers().private_value.to_bytes(32, "big"))
    wrap_key_buf = bytearray()
    try:
        pub_raw = private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        public_key_b64u = validate_p256_public_key(encode_base64url(pub_raw))

        check = hashlib.sha256(b"au1password/recovery-key/v1" + bytes(scalar)).digest()[:2]
        recovery_key_str = "au1rk1_" + encode_base64url(bytes(scalar) + check)

        key_id = str(uuid.uuid4())
        vault_key_id = str(uuid.uuid4())
        salt = os.urandom(32)
        iv = os.urandom(12)
        info = b"\x00".join(
            [
                b"au1password/recovery-wrap/v1",
                canon_account_id.encode("ascii"),
                vault_key_id.encode("ascii"),
                str(generation).encode("ascii"),
            ]
        )
        wrap_key_buf = bytearray(
            HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(bytes(scalar))
        )
        wrapper = {
            "format": "au1password-recovery-wrap-v1",
            "key_id": key_id,
            "generation": generation,
            "vault_key_id": vault_key_id,
            "vault_format": CURRENT_VAULT_FORMAT,
            "kdf_algorithm": "HKDF-SHA256",
            "wrap_algorithm": "AES-256-GCM",
            "salt_base64": encode_base64url(salt),
            "iv_base64": encode_base64url(iv),
            "ciphertext_base64": "",
        }
        aad = build_recovery_wrap_aad(canon_account_id, wrapper)
        ct = AESGCM(bytes(wrap_key_buf)).encrypt(iv, bytes(k_vault), aad)
        wrapper["ciphertext_base64"] = encode_base64url(ct)
        validated_wrapper = validate_recovery_wrapper(wrapper, generation)
        return recovery_key_str, public_key_b64u, validated_wrapper
    finally:
        for i in range(len(scalar)):
            scalar[i] = 0
        for i in range(len(wrap_key_buf)):
            wrap_key_buf[i] = 0


def _strip_prototype_pollution(value):
    if isinstance(value, dict):
        return {
            k: _strip_prototype_pollution(v)
            for k, v in value.items()
            if isinstance(k, str) and k not in PROTOTYPE_POLLUTION_KEYS
        }
    if isinstance(value, list):
        return [_strip_prototype_pollution(elem) for elem in value]
    return value


def _normalize_timestamp(value, fallback_ts: int) -> int:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value)
    if isinstance(value, str) and value.strip():
        raw = value.strip()
        try:
            iso = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp())
        except ValueError:
            try:
                return int(float(raw))
            except ValueError:
                pass
    return fallback_ts


def _normalize_rust_item(clean_item: dict, fallback_ts: int) -> dict:
    payload = clean_item["payload"]
    kind = str(payload.get("kind") or "").strip().lower()
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}

    out = {k: v for k, v in clean_item.items() if k != "payload"}
    out["id"] = str(out.get("id") or uuid.uuid4())
    out["title"] = out.get("title") if isinstance(out.get("title"), str) else "Untitled"
    out["created_at"] = _normalize_timestamp(out.get("created_at"), fallback_ts)
    out["updated_at"] = _normalize_timestamp(out.get("updated_at"), out["created_at"])
    out["favorite"] = bool(out.get("favorite", False))
    out["archived"] = bool(out.get("archived", False))
    out["trashed"] = bool(out.get("trashed", False))
    existing_notes = out.get("notes") if isinstance(out.get("notes"), str) else ""

    if kind == "login":
        out["type"] = "login"
        out["username"] = str(data.get("username") or "")
        out["password"] = str(data.get("password") or "")
        out["url"] = str(data.get("url") or "")
        out["totp"] = str(data.get("totp_secret") or out.get("totp") or "")
        out["notes"] = existing_notes
        consumed = {"username", "password", "url", "totp_secret"}
        for k, v in data.items():
            if k not in consumed and k not in out:
                out[k] = v
    elif kind == "note":
        out["type"] = "note"
        content = str(data.get("content") or "")
        if content and existing_notes and existing_notes != content:
            out["notes"] = f"{content}\n\n{existing_notes}"
        else:
            out["notes"] = content or existing_notes
        for k, v in data.items():
            if k != "content" and k not in out:
                out[k] = v
    elif kind in ("image", "file"):
        out["type"] = "note"
        out["otter_kind"] = kind
        out["notes"] = existing_notes
        filename = str(data.get("filename") or out["title"] or "attachment")
        mime_type = str(data.get("mime_type") or "application/octet-stream")
        data_b64 = str(data.get("data_base64") or "")
        size_bytes = data.get("size_bytes")
        if size_bytes is None and data_b64:
            try:
                size_bytes = len(base64.b64decode(data_b64, validate=False))
            except Exception:
                size_bytes = 0
        attachment = {
            "name": filename,
            "size": int(size_bytes or 0),
            "type": mime_type,
            "data": f"data:{mime_type};base64,{data_b64}" if data_b64 else "",
        }
        if data.get("checksum_sha256"):
            attachment["checksum_sha256"] = data["checksum_sha256"]
        if data.get("dimensions"):
            attachment["dimensions"] = data["dimensions"]
        existing_attachments = out.get("attachments") if isinstance(out.get("attachments"), list) else []
        out["attachments"] = [*existing_attachments, attachment]
        consumed = {"filename", "mime_type", "size_bytes", "data_base64", "checksum_sha256", "dimensions"}
        for k, v in data.items():
            if k not in consumed and k not in out:
                out[k] = v
    else:
        out["type"] = kind or "login"
        out["notes"] = existing_notes
        for k, v in data.items():
            if k not in out:
                out[k] = v

    return out


def normalize_legacy_vault_payload(vault_obj: dict) -> dict:
    """
    Losslessly normalize both Python/Web flat vault payloads and Rust otter-cli
    `payload: {kind, data}` items into canonical Web/Python flat vault schema,
    stripping prototype-pollution keys recursively without mutating input.
    """
    if not isinstance(vault_obj, dict):
        raise ValueError("Vault payload must be a JSON object")

    clean = _strip_prototype_pollution(vault_obj)
    now_ts = int(time.time())

    raw_items = clean.get("items", [])
    if not isinstance(raw_items, list):
        raise ValueError("Vault payload 'items' must be a list")

    created_at = _normalize_timestamp(clean.get("created_at"), now_ts)
    updated_at = _normalize_timestamp(clean.get("updated_at"), created_at)

    normalized_items = []
    for raw_item in raw_items:
        if not isinstance(raw_item, dict):
            raise ValueError("Each vault item must be a JSON object")
        if isinstance(raw_item.get("payload"), dict) and "kind" in raw_item["payload"]:
            normalized_items.append(_normalize_rust_item(raw_item, updated_at))
        else:
            item_copy = dict(raw_item)
            if not item_copy.get("id"):
                item_copy["id"] = str(uuid.uuid4())
            if not item_copy.get("type"):
                item_copy["type"] = "login"
            if "created_at" in item_copy and isinstance(item_copy["created_at"], str):
                item_copy["created_at"] = _normalize_timestamp(item_copy["created_at"], created_at)
            if "updated_at" in item_copy and isinstance(item_copy["updated_at"], str):
                item_copy["updated_at"] = _normalize_timestamp(item_copy["updated_at"], updated_at)
            normalized_items.append(item_copy)

    raw_folders = clean.get("folders")
    if isinstance(raw_folders, list):
        folders = []
        seen_folders = set()
        for folder in raw_folders:
            if isinstance(folder, str) and folder not in seen_folders:
                seen_folders.add(folder)
                folders.append(folder)
    else:
        folders = list(DEFAULT_FOLDERS)

    result = {k: v for k, v in clean.items() if k not in ("version", "items", "folders", "created_at", "updated_at")}
    result["version"] = int(clean.get("version") or 1)
    result["items"] = normalized_items
    result["folders"] = folders
    result["created_at"] = created_at
    result["updated_at"] = updated_at
    return result
