/**
 * Au1Password Pure WebCrypto Module (Zero-Knowledge Vault & Auth Cryptography)
 * Stateless, zero browser extension API or DOM dependencies.
 * Compatible with MV3 Service Workers (importScripts), Node CommonJS/ESM, and Node vm contexts.
 */
(function (root) {
  "use strict";

  const CURRENT_FORMAT_ID = "au1password-vault-v1";
  const LEGACY_FORMAT_ID = "otter-vault-v1";
  const LEGACY_EXPORT_FORMAT = "au1password-legacy-export-v1";
  const RECOVERY_WRAP_FORMAT = "au1password-recovery-wrap-v1";
  const RECOVERY_KEY_PREFIX = "au1rk1_";
  const BACKUP_CODE_PREFIX = "au1bc1_";
  const DEFAULT_KDF_ITERATIONS = 600000;
  const LEGACY_KDF_ITERATIONS = 250000;
  const MIN_KDF_ITERATIONS = 100000;
  const MAX_KDF_ITERATIONS = 5000000;

  const FORBIDDEN_PLAINTEXT_KEYS = ["items", "folders", "password", "vault"];
  const PROTOTYPE_POLLUTION_KEYS = new Set(["__proto__", "constructor", "prototype"]);
  const DEFAULT_VAULT_FOLDERS = ["Personal", "Work", "Finance", "Social"];

  const KDF_ALGORITHM = "PBKDF2-HMAC-SHA256";
  const HKDF_ALGORITHM = "HKDF-SHA256";
  const CIPHER_ALGORITHM = "AES-256-GCM";
  const GCM_IV_BYTES = 12;
  const GCM_TAG_BYTES = 16;
  const MIN_SALT_BYTES = 16;
  const BASE64_CHUNK_SIZE = 0x8000;
  const RANDOM_CHUNK_SIZE = 0x10000;
  const UUID_LOWER_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

  const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
  const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
  const P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
  const P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;

  function isValidStrictBase64(b64) {
    if (typeof b64 !== "string" || b64.length % 4 !== 0) {
      return false;
    }
    if (b64.length === 0) {
      return true;
    }
    let bodyEnd = b64.length;
    if (b64.charCodeAt(bodyEnd - 1) === 61) {
      bodyEnd -= 1;
      if (b64.charCodeAt(bodyEnd - 1) === 61) {
        bodyEnd -= 1;
      }
    }
    // Check character-by-character instead of a repeated regex group to avoid V8 stack overflow on >10MB strings
    for (let i = 0; i < bodyEnd; i += 1) {
      const c = b64.charCodeAt(i);
      const valid =
        (c >= 65 && c <= 90) ||
        (c >= 97 && c <= 122) ||
        (c >= 48 && c <= 57) ||
        c === 43 ||
        c === 47;
      if (!valid) {
        return false;
      }
    }
    return true;
  }

  function getWebCrypto() {
    if (root && root.crypto && root.crypto.subtle && root.crypto.getRandomValues) {
      return root.crypto;
    }
    if (typeof require === "function") {
      const nodeCrypto = require("node:crypto");
      if (nodeCrypto && nodeCrypto.webcrypto) {
        return nodeCrypto.webcrypto;
      }
    }
    throw new Error("WebCrypto API (crypto.subtle) is unavailable in this runtime");
  }

  function toUint8Array(input) {
    if (input instanceof Uint8Array) {
      return input;
    }
    if (ArrayBuffer.isView(input)) {
      return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    }
    if (input instanceof ArrayBuffer) {
      return new Uint8Array(input);
    }
    throw new TypeError("Expected Uint8Array, ArrayBuffer, or TypedArray");
  }

  function bytesToBase64(bytes) {
    const view = toUint8Array(bytes);
    if (typeof btoa !== "function") {
      if (typeof Buffer !== "undefined") {
        return Buffer.from(view.buffer, view.byteOffset, view.byteLength).toString("base64");
      }
      throw new Error("Base64 encoder (btoa) is unavailable");
    }
    const parts = [];
    for (let i = 0; i < view.length; i += BASE64_CHUNK_SIZE) {
      const chunk = view.subarray(i, i + BASE64_CHUNK_SIZE);
      parts.push(String.fromCharCode.apply(null, chunk));
    }
    return btoa(parts.join(""));
  }

  function base64ToBytes(b64) {
    if (!isValidStrictBase64(b64)) {
      throw new Error("Invalid Base64 string");
    }
    if (b64.length === 0) {
      return new Uint8Array(0);
    }
    if (typeof atob !== "function") {
      if (typeof Buffer !== "undefined") {
        return new Uint8Array(Buffer.from(b64, "base64"));
      }
      throw new Error("Base64 decoder (atob) is unavailable");
    }
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function randomBytes(length) {
    if (!Number.isInteger(length) || length < 0) {
      throw new RangeError("randomBytes length must be a non-negative integer");
    }
    const out = new Uint8Array(length);
    if (length === 0) {
      return out;
    }
    const webCrypto = getWebCrypto();
    for (let i = 0; i < length; i += RANDOM_CHUNK_SIZE) {
      const end = Math.min(i + RANDOM_CHUNK_SIZE, length);
      webCrypto.getRandomValues(out.subarray(i, end));
    }
    return out;
  }

  function assertValidIterations(iterations) {
    if (
      typeof iterations !== "number" ||
      !Number.isInteger(iterations) ||
      iterations < MIN_KDF_ITERATIONS ||
      iterations > MAX_KDF_ITERATIONS
    ) {
      throw new Error(
        `Invalid KDF iterations (${iterations}): expected integer in [${MIN_KDF_ITERATIONS}, ${MAX_KDF_ITERATIONS}]`
      );
    }
  }

  function assertPassword(password) {
    if (typeof password !== "string" || password.length === 0) {
      throw new Error("Master password must be a non-empty string");
    }
  }

  function assertSaltBytes(saltBytes) {
    const view = toUint8Array(saltBytes);
    if (view.length < MIN_SALT_BYTES) {
      throw new Error(`Invalid salt length (${view.length}): expected at least ${MIN_SALT_BYTES} bytes`);
    }
    return view;
  }

  function assertCryptoKey(key) {
    if (!key || typeof key !== "object" || key.type !== "secret" || !key.algorithm) {
      throw new Error("Expected a valid AES-GCM CryptoKey");
    }
  }

  async function derivePbkdf2Bits(password, saltBytes, iterations) {
    const webCrypto = getWebCrypto();
    const pwBytes = new TextEncoder().encode(password);
    try {
      const keyMaterial = await webCrypto.subtle.importKey(
        "raw",
        pwBytes,
        { name: "PBKDF2" },
        false,
        ["deriveBits"]
      );
      const bits = await webCrypto.subtle.deriveBits(
        { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
        keyMaterial,
        256
      );
      return new Uint8Array(bits);
    } finally {
      pwBytes.fill(0);
    }
  }

  async function deriveAuthProofBase64(password, authSaltB64, iterations = DEFAULT_KDF_ITERATIONS) {
    assertPassword(password);
    assertValidIterations(iterations);
    const saltBytes = assertSaltBytes(base64ToBytes(authSaltB64));
    const rawBits = await derivePbkdf2Bits(password, saltBytes, iterations);
    try {
      return bytesToBase64(rawBits);
    } finally {
      rawBits.fill(0);
    }
  }

  async function deriveVaultKey(
    password,
    vaultSaltBytes,
    iterations = DEFAULT_KDF_ITERATIONS,
    extractable = false
  ) {
    assertPassword(password);
    assertValidIterations(iterations);
    const salt = assertSaltBytes(vaultSaltBytes);
    const webCrypto = getWebCrypto();
    const pwBytes = new TextEncoder().encode(password);
    try {
      const keyMaterial = await webCrypto.subtle.importKey(
        "raw",
        pwBytes,
        { name: "PBKDF2" },
        false,
        ["deriveKey"]
      );
      return await webCrypto.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
        keyMaterial,
        { name: "AES-GCM", length: 256 },
        Boolean(extractable),
        ["encrypt", "decrypt"]
      );
    } finally {
      pwBytes.fill(0);
    }
  }

  async function deriveVaultKeyWithRaw(password, vaultSaltBytes, iterations = DEFAULT_KDF_ITERATIONS) {
    assertPassword(password);
    assertValidIterations(iterations);
    const salt = assertSaltBytes(vaultSaltBytes);
    const webCrypto = getWebCrypto();
    const rawBytes = await derivePbkdf2Bits(password, salt, iterations);
    try {
      const key = await webCrypto.subtle.importKey(
        "raw",
        rawBytes,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
      const rawB64 = bytesToBase64(rawBytes);
      return { key, rawB64 };
    } finally {
      rawBytes.fill(0);
    }
  }

  async function importVaultKeyFromB64(rawB64, extractable = false) {
    const rawBytes = base64ToBytes(rawB64);
    try {
      if (rawBytes.length !== 32) {
        throw new Error(`Invalid vault key length (${rawBytes.length}): expected 32 bytes`);
      }
      const webCrypto = getWebCrypto();
      return await webCrypto.subtle.importKey(
        "raw",
        rawBytes,
        { name: "AES-GCM", length: 256 },
        Boolean(extractable),
        ["encrypt", "decrypt"]
      );
    } finally {
      rawBytes.fill(0);
    }
  }

  function parseEnvelopeBoundary(envelope) {
    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
      throw new Error("Invalid vault envelope: expected object");
    }
    if (envelope.version !== 1) {
      throw new Error(`Unsupported envelope version: ${envelope.version}`);
    }
    if (envelope.format !== CURRENT_FORMAT_ID && envelope.format !== LEGACY_FORMAT_ID) {
      throw new Error(`Unsupported vault format: ${envelope.format}`);
    }
    if (!envelope.kdf || typeof envelope.kdf !== "object") {
      throw new Error("Invalid vault envelope: missing kdf");
    }
    if (envelope.kdf.algorithm !== KDF_ALGORITHM) {
      throw new Error(`Unsupported KDF algorithm: ${envelope.kdf.algorithm}`);
    }
    assertValidIterations(envelope.kdf.iterations);
    const salt = assertSaltBytes(base64ToBytes(envelope.kdf.salt_base64));

    if (!envelope.cipher || typeof envelope.cipher !== "object") {
      throw new Error("Invalid vault envelope: missing cipher");
    }
    if (envelope.cipher.algorithm !== CIPHER_ALGORITHM) {
      throw new Error(`Unsupported cipher algorithm: ${envelope.cipher.algorithm}`);
    }
    const iv = base64ToBytes(envelope.cipher.iv_base64);
    if (iv.length !== GCM_IV_BYTES) {
      throw new Error(`Invalid IV length (${iv.length}): expected ${GCM_IV_BYTES} bytes`);
    }
    const tag = base64ToBytes(envelope.cipher.tag_base64);
    if (tag.length !== GCM_TAG_BYTES) {
      throw new Error(`Invalid tag length (${tag.length}): expected ${GCM_TAG_BYTES} bytes`);
    }
    const ciphertext = base64ToBytes(envelope.ciphertext_base64);
    if (ciphertext.length === 0) {
      throw new Error("Invalid vault envelope: empty ciphertext");
    }

    const combined = new Uint8Array(ciphertext.length + tag.length);
    combined.set(ciphertext, 0);
    combined.set(tag, ciphertext.length);

    return {
      format: envelope.format,
      salt,
      iterations: envelope.kdf.iterations,
      iv,
      combined
    };
  }

  async function decryptWithAadFallback(webCrypto, key, iv, combined, primaryFormat) {
    const enc = new TextEncoder();
    const alternateFormat = primaryFormat === CURRENT_FORMAT_ID ? LEGACY_FORMAT_ID : CURRENT_FORMAT_ID;
    try {
      return await webCrypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: enc.encode(primaryFormat), tagLength: 128 },
        key,
        combined
      );
    } catch (err) {
      if (!err || err.name !== "OperationError") {
        throw err;
      }
      return await webCrypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: enc.encode(alternateFormat), tagLength: 128 },
        key,
        combined
      );
    }
  }

  function decodeVaultPlaintext(plaintextBuffer) {
    const jsonStr = new TextDecoder("utf-8", { fatal: true }).decode(plaintextBuffer);
    const vault = JSON.parse(jsonStr);
    if (!vault || typeof vault !== "object" || Array.isArray(vault)) {
      throw new Error("Decrypted vault payload is not a JSON object");
    }
    return vault;
  }

  async function decryptVaultEnvelope(envelope, passwordOrKey) {
    const parsed = parseEnvelopeBoundary(envelope);
    const webCrypto = getWebCrypto();

    if (typeof passwordOrKey !== "string") {
      assertCryptoKey(passwordOrKey);
      const plaintextBuf = await decryptWithAadFallback(
        webCrypto,
        passwordOrKey,
        parsed.iv,
        parsed.combined,
        parsed.format
      );
      return {
        vault: decodeVaultPlaintext(plaintextBuf),
        key: passwordOrKey
      };
    }

    assertPassword(passwordOrKey);
    const candidateIterations = [];
    for (const cand of [parsed.iterations, LEGACY_KDF_ITERATIONS, DEFAULT_KDF_ITERATIONS]) {
      if (!candidateIterations.includes(cand)) {
        candidateIterations.push(cand);
      }
    }

    let lastError;
    for (const iterations of candidateIterations) {
      const { key, rawB64 } = await deriveVaultKeyWithRaw(passwordOrKey, parsed.salt, iterations);
      try {
        const plaintextBuf = await decryptWithAadFallback(
          webCrypto,
          key,
          parsed.iv,
          parsed.combined,
          parsed.format
        );
        return {
          vault: decodeVaultPlaintext(plaintextBuf),
          key,
          rawKeyB64: rawB64
        };
      } catch (err) {
        if (!err || err.name !== "OperationError") {
          throw err;
        }
        lastError = err;
      }
    }

    throw lastError;
  }

  async function encryptVaultEnvelope(vault, key, kdfParams) {
    if (!vault || typeof vault !== "object" || Array.isArray(vault)) {
      throw new Error("Vault payload must be a JSON object");
    }
    assertCryptoKey(key);
    if (!kdfParams || typeof kdfParams !== "object") {
      throw new Error("Missing kdfParams for vault encryption");
    }
    if (kdfParams.algorithm !== KDF_ALGORITHM) {
      throw new Error(`Unsupported KDF algorithm: ${kdfParams.algorithm}`);
    }
    assertSaltBytes(base64ToBytes(kdfParams.salt_base64));
    assertValidIterations(kdfParams.iterations);

    const webCrypto = getWebCrypto();
    const enc = new TextEncoder();
    const iv = randomBytes(GCM_IV_BYTES);
    const plaintext = enc.encode(JSON.stringify(vault));
    const aad = enc.encode(CURRENT_FORMAT_ID);

    const encryptedBuf = await webCrypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      key,
      plaintext
    );
    const combined = new Uint8Array(encryptedBuf);
    const splitIdx = combined.length - GCM_TAG_BYTES;
    const ciphertext = combined.subarray(0, splitIdx);
    const tag = combined.subarray(splitIdx);

    const lastModified =
      typeof vault.updated_at === "number" && Number.isFinite(vault.updated_at)
        ? Math.floor(vault.updated_at)
        : Math.floor(Date.now() / 1000);
    const itemCount = Array.isArray(vault.items) ? vault.items.length : 0;

    return {
      version: 1,
      format: CURRENT_FORMAT_ID,
      kdf: {
        algorithm: KDF_ALGORITHM,
        salt_base64: kdfParams.salt_base64,
        iterations: kdfParams.iterations
      },
      cipher: {
        algorithm: CIPHER_ALGORITHM,
        iv_base64: bytesToBase64(iv),
        tag_base64: bytesToBase64(tag)
      },
      ciphertext_base64: bytesToBase64(ciphertext),
      meta: {
        last_modified: lastModified,
        item_count: itemCount
      }
    };
  }

  async function createEmptyEncryptedVault(password, iterations = DEFAULT_KDF_ITERATIONS) {
    assertPassword(password);
    assertValidIterations(iterations);

    const vaultSalt = randomBytes(32);
    const { key, rawB64 } = await deriveVaultKeyWithRaw(password, vaultSalt, iterations);
    const nowSec = Math.floor(Date.now() / 1000);
    const vault = {
      version: 1,
      items: [],
      folders: ["Personal", "Work", "Finance", "Social"],
      created_at: nowSec,
      updated_at: nowSec
    };
    const kdfParams = {
      algorithm: KDF_ALGORITHM,
      salt_base64: bytesToBase64(vaultSalt),
      iterations
    };
    const envelope = await encryptVaultEnvelope(vault, key, kdfParams);

    return {
      vault,
      envelope,
      key,
      rawKeyB64: rawB64
    };
  }

  function bytesToBase64Url(bytes) {
    return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function base64UrlToBytes(b64u, expectedLength = null) {
    if (typeof b64u !== "string" || b64u.length === 0) {
      throw new Error("Invalid Base64URL string");
    }
    for (let i = 0; i < b64u.length; i += 1) {
      const c = b64u.charCodeAt(i);
      const valid =
        (c >= 65 && c <= 90) ||
        (c >= 97 && c <= 122) ||
        (c >= 48 && c <= 57) ||
        c === 45 ||
        c === 95;
      if (!valid) {
        throw new Error("Invalid Base64URL string");
      }
    }
    const padLen = (4 - (b64u.length % 4)) % 4;
    if (padLen === 3) {
      throw new Error("Invalid Base64URL string");
    }
    const stdB64 = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
    const raw = base64ToBytes(stdB64);
    if (expectedLength !== null && raw.length !== expectedLength) {
      throw new Error(`Invalid Base64URL byte length (${raw.length}): expected ${expectedLength}`);
    }
    if (bytesToBase64Url(raw) !== b64u) {
      throw new Error("Non-canonical Base64URL string");
    }
    return raw;
  }

  function concatBytes(...chunks) {
    let total = 0;
    const views = chunks.map(c => {
      const v = toUint8Array(c);
      total += v.length;
      return v;
    });
    const out = new Uint8Array(total);
    let offset = 0;
    for (const v of views) {
      out.set(v, offset);
      offset += v.length;
    }
    return out;
  }

  function bytesToUuid(bytes16) {
    const view = toUint8Array(bytes16);
    if (view.length !== 16) {
      throw new Error("UUID must be 16 bytes");
    }
    let hex = "";
    for (let i = 0; i < 16; i += 1) {
      hex += view[i].toString(16).padStart(2, "0");
    }
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  function uuidToBytes(uuidStr) {
    if (typeof uuidStr !== "string" || !UUID_LOWER_RE.test(uuidStr)) {
      throw new Error("Invalid canonical UUID string");
    }
    const hex = uuidStr.replace(/-/g, "");
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i += 1) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function randomUuid() {
    const bytes = randomBytes(16);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    return bytesToUuid(bytes);
  }

  function assertCanonicalUuid(value, label = "UUID") {
    if (typeof value !== "string" || !UUID_LOWER_RE.test(value)) {
      throw new Error(`Invalid ${label}`);
    }
    return value;
  }

  function constantTimeEqual(a, b) {
    const va = toUint8Array(a);
    const vb = toUint8Array(b);
    if (va.length !== vb.length) return false;
    let diff = 0;
    for (let i = 0; i < va.length; i += 1) {
      diff |= va[i] ^ vb[i];
    }
    return diff === 0;
  }

  async function computeCheckTag(domain, payloadBytes) {
    const webCrypto = getWebCrypto();
    const input = concatBytes(new TextEncoder().encode(domain), payloadBytes);
    const digest = new Uint8Array(await webCrypto.subtle.digest("SHA-256", input));
    return digest.subarray(0, 2);
  }

  function p256Mod(x, m = P256_P) {
    const r = x % m;
    return r >= 0n ? r : r + m;
  }

  function p256ModPow(base, exp, mod) {
    let result = 1n;
    let cur = p256Mod(base, mod);
    let e = exp;
    while (e > 0n) {
      if ((e & 1n) === 1n) {
        result = (result * cur) % mod;
      }
      cur = (cur * cur) % mod;
      e >>= 1n;
    }
    return result;
  }

  function p256Double(pt) {
    const [X1, Y1, Z1] = pt;
    if (Z1 === 0n || Y1 === 0n) return [0n, 1n, 0n];
    const Z1_2 = (Z1 * Z1) % P256_P;
    const M = p256Mod(3n * (X1 - Z1_2) * (X1 + Z1_2));
    const Y1_2 = (Y1 * Y1) % P256_P;
    const S = (4n * X1 * Y1_2) % P256_P;
    const X3 = p256Mod(M * M - 2n * S);
    const Y3 = p256Mod(M * (S - X3) - 8n * Y1_2 * Y1_2);
    const Z3 = (2n * Y1 * Z1) % P256_P;
    return [X3, Y3, Z3];
  }

  function p256Add(p1, p2) {
    const [X1, Y1, Z1] = p1;
    const [X2, Y2, Z2] = p2;
    if (Z1 === 0n) return p2;
    if (Z2 === 0n) return p1;
    const Z1_2 = (Z1 * Z1) % P256_P;
    const Z2_2 = (Z2 * Z2) % P256_P;
    const U1 = (X1 * Z2_2) % P256_P;
    const U2 = (X2 * Z1_2) % P256_P;
    const S1 = (Y1 * Z2 * Z2_2) % P256_P;
    const S2 = (Y2 * Z1 * Z1_2) % P256_P;
    if (U1 === U2) {
      if (S1 !== S2) return [0n, 1n, 0n];
      return p256Double(p1);
    }
    const H = p256Mod(U2 - U1);
    const R = p256Mod(S2 - S1);
    const H2 = (H * H) % P256_P;
    const H3 = (H * H2) % P256_P;
    const U1H2 = (U1 * H2) % P256_P;
    const X3 = p256Mod(R * R - H3 - 2n * U1H2);
    const Y3 = p256Mod(R * (U1H2 - X3) - S1 * H3);
    const Z3 = (H * Z1 * Z2) % P256_P;
    return [X3, Y3, Z3];
  }

  function bytesToBigInt(bytes) {
    let val = 0n;
    for (let i = 0; i < bytes.length; i += 1) {
      val = (val << 8n) | BigInt(bytes[i]);
    }
    return val;
  }

  function bigIntTo32Bytes(val) {
    const out = new Uint8Array(32);
    let cur = val;
    for (let i = 31; i >= 0; i -= 1) {
      out[i] = Number(cur & 0xffn);
      cur >>= 8n;
    }
    return out;
  }

  function deriveP256PublicCoords(scalarBytes) {
    const dBytes = toUint8Array(scalarBytes);
    if (dBytes.length !== 32) {
      throw new Error("P-256 private scalar must be 32 bytes");
    }
    const d = bytesToBigInt(dBytes);
    if (d < 1n || d >= P256_N) {
      throw new Error("P-256 private scalar out of curve order range");
    }
    let acc = [0n, 1n, 0n];
    const base = [P256_GX, P256_GY, 1n];
    for (let bit = 255; bit >= 0; bit -= 1) {
      acc = p256Double(acc);
      if (((d >> BigInt(bit)) & 1n) === 1n) {
        acc = p256Add(acc, base);
      }
    }
    const [X, Y, Z] = acc;
    if (Z === 0n) {
      throw new Error("Invalid P-256 point at infinity");
    }
    const zInv = p256ModPow(Z, P256_P - 2n, P256_P);
    const zInv2 = (zInv * zInv) % P256_P;
    const x = (X * zInv2) % P256_P;
    const y = (Y * zInv2 * zInv) % P256_P;
    const lhs = (y * y) % P256_P;
    const rhs = p256Mod(x * x * x - 3n * x + P256_B);
    if (lhs !== rhs) {
      throw new Error("Derived P-256 point failed curve validation");
    }
    const xBytes = bigIntTo32Bytes(x);
    const yBytes = bigIntTo32Bytes(y);
    const uncompressed = new Uint8Array(65);
    uncompressed[0] = 0x04;
    uncompressed.set(xBytes, 1);
    uncompressed.set(yBytes, 33);
    return { dBytes: new Uint8Array(dBytes), xBytes, yBytes, uncompressed };
  }

  async function importP256PrivateKeyFromScalar(scalarBytes) {
    const { dBytes, xBytes, yBytes, uncompressed } = deriveP256PublicCoords(scalarBytes);
    const webCrypto = getWebCrypto();
    const jwk = {
      kty: "EC",
      crv: "P-256",
      d: bytesToBase64Url(dBytes),
      x: bytesToBase64Url(xBytes),
      y: bytesToBase64Url(yBytes),
      ext: true
    };
    const privateKey = await webCrypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign"]
    );
    return {
      privateKey,
      scalarBytes: dBytes,
      publicKeyB64u: bytesToBase64Url(uncompressed)
    };
  }

  async function generateRecoveryKeyPair() {
    const webCrypto = getWebCrypto();
    const kp = await webCrypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const jwk = await webCrypto.subtle.exportKey("jwk", kp.privateKey);
    const scalarBytes = base64UrlToBytes(jwk.d, 32);
    const pubRaw = new Uint8Array(await webCrypto.subtle.exportKey("raw", kp.publicKey));
    const check = await computeCheckTag("au1password/recovery-key/v1", scalarBytes);
    const recoveryKeyString = RECOVERY_KEY_PREFIX + bytesToBase64Url(concatBytes(scalarBytes, check));
    return {
      recoveryKeyString,
      publicKeyB64u: bytesToBase64Url(pubRaw),
      privateKey: kp.privateKey,
      scalarBytes
    };
  }

  async function parseRecoveryKeyString(rawKey) {
    if (typeof rawKey !== "string") {
      throw new Error("Invalid recovery key");
    }
    const normalized = rawKey.replace(/\s+/g, "");
    if (!normalized.startsWith(RECOVERY_KEY_PREFIX)) {
      throw new Error("Invalid recovery key format");
    }
    const payload = base64UrlToBytes(normalized.slice(RECOVERY_KEY_PREFIX.length), 34);
    const scalarBytes = payload.subarray(0, 32);
    const check = payload.subarray(32, 34);
    const expectedCheck = await computeCheckTag("au1password/recovery-key/v1", scalarBytes);
    if (!constantTimeEqual(check, expectedCheck)) {
      throw new Error("Invalid recovery key checksum");
    }
    const imported = await importP256PrivateKeyFromScalar(scalarBytes);
    return {
      recoveryKeyString: normalized,
      ...imported
    };
  }

  async function generateBackupCodeSet(count = 10) {
    const webCrypto = getWebCrypto();
    const setId = randomUuid();
    const codes = [];
    for (let i = 0; i < count; i += 1) {
      const kp = await webCrypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"]
      );
      const jwk = await webCrypto.subtle.exportKey("jwk", kp.privateKey);
      const scalarBytes = base64UrlToBytes(jwk.d, 32);
      const pubRaw = new Uint8Array(await webCrypto.subtle.exportKey("raw", kp.publicKey));
      const codeId = randomUuid();
      const idBytes = uuidToBytes(codeId);
      const bodyBytes = concatBytes(idBytes, scalarBytes);
      const check = await computeCheckTag("au1password/backup-code/v1", bodyBytes);
      const codeString = BACKUP_CODE_PREFIX + bytesToBase64Url(concatBytes(bodyBytes, check));
      codes.push({
        codeId,
        codeString,
        publicKeyB64u: bytesToBase64Url(pubRaw),
        privateKey: kp.privateKey
      });
    }
    return { setId, codes };
  }

  async function parseBackupCodeString(rawCode) {
    if (typeof rawCode !== "string") {
      throw new Error("Invalid backup code");
    }
    const normalized = rawCode.replace(/\s+/g, "");
    if (!normalized.startsWith(BACKUP_CODE_PREFIX)) {
      throw new Error("Invalid backup code format");
    }
    const payload = base64UrlToBytes(normalized.slice(BACKUP_CODE_PREFIX.length), 50);
    const bodyBytes = payload.subarray(0, 48);
    const check = payload.subarray(48, 50);
    const expectedCheck = await computeCheckTag("au1password/backup-code/v1", bodyBytes);
    if (!constantTimeEqual(check, expectedCheck)) {
      throw new Error("Invalid backup code checksum");
    }
    const codeId = bytesToUuid(bodyBytes.subarray(0, 16));
    const scalarBytes = bodyBytes.subarray(16, 48);
    const imported = await importP256PrivateKeyFromScalar(scalarBytes);
    return {
      codeString: normalized,
      codeId,
      ...imported
    };
  }

  async function signChallengeBase64Url(privateKey, messageBase64Url) {
    if (!privateKey || typeof privateKey !== "object") {
      throw new Error("Expected P-256 CryptoKey for signing");
    }
    const webCrypto = getWebCrypto();
    const msgBytes = base64UrlToBytes(messageBase64Url);
    const sigBuf = await webCrypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      msgBytes
    );
    return bytesToBase64Url(new Uint8Array(sigBuf));
  }

  function buildRecoveryWrapInfo(accountId, vaultKeyId, generation) {
    const enc = new TextEncoder();
    return concatBytes(
      enc.encode("au1password/recovery-wrap/v1"),
      new Uint8Array([0]),
      enc.encode(assertCanonicalUuid(accountId, "account_id")),
      new Uint8Array([0]),
      enc.encode(assertCanonicalUuid(vaultKeyId, "vault_key_id")),
      new Uint8Array([0]),
      enc.encode(String(generation))
    );
  }

  function buildRecoveryWrapAad(accountId, wrapper) {
    return new TextEncoder().encode(JSON.stringify({
      format: wrapper.format,
      version: 1,
      account_id: assertCanonicalUuid(accountId, "account_id"),
      key_id: wrapper.key_id,
      generation: wrapper.generation,
      vault_key_id: wrapper.vault_key_id,
      vault_format: wrapper.vault_format,
      kdf_algorithm: wrapper.kdf_algorithm,
      wrap_algorithm: wrapper.wrap_algorithm,
      salt_base64: wrapper.salt_base64,
      iv_base64: wrapper.iv_base64
    }));
  }

  async function deriveRecoveryWrapAesKey(scalarBytes, saltBytes, infoBytes, usage) {
    const scalar = toUint8Array(scalarBytes);
    if (scalar.length !== 32) {
      throw new Error("Recovery scalar must be 32 bytes");
    }
    const webCrypto = getWebCrypto();
    const ikm = await webCrypto.subtle.importKey("raw", scalar, "HKDF", false, ["deriveKey"]);
    return await webCrypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: saltBytes, info: infoBytes },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      [usage]
    );
  }

  async function wrapVaultKeyWithRecovery({
    scalarBytes,
    accountId,
    generation,
    rawVaultKeyB64,
    keyId = null,
    vaultKeyId = null
  }) {
    if (!Number.isInteger(generation) || generation < 1) {
      throw new Error("Invalid recovery generation");
    }
    const canonAccountId = assertCanonicalUuid(accountId, "account_id");
    const resolvedKeyId = keyId ? assertCanonicalUuid(keyId, "key_id") : randomUuid();
    const resolvedVaultKeyId = vaultKeyId ? assertCanonicalUuid(vaultKeyId, "vault_key_id") : randomUuid();
    const kVaultBytes = base64ToBytes(rawVaultKeyB64);
    if (kVaultBytes.length !== 32) {
      kVaultBytes.fill(0);
      throw new Error("Vault key must be 32 bytes");
    }
    const salt = randomBytes(32);
    const iv = randomBytes(GCM_IV_BYTES);
    const wrapper = {
      format: RECOVERY_WRAP_FORMAT,
      key_id: resolvedKeyId,
      generation,
      vault_key_id: resolvedVaultKeyId,
      vault_format: CURRENT_FORMAT_ID,
      kdf_algorithm: HKDF_ALGORITHM,
      wrap_algorithm: CIPHER_ALGORITHM,
      salt_base64: bytesToBase64Url(salt),
      iv_base64: bytesToBase64Url(iv),
      ciphertext_base64: ""
    };
    try {
      const info = buildRecoveryWrapInfo(canonAccountId, resolvedVaultKeyId, generation);
      const wrapKey = await deriveRecoveryWrapAesKey(scalarBytes, salt, info, "encrypt");
      const aad = buildRecoveryWrapAad(canonAccountId, wrapper);
      const ctBuf = await getWebCrypto().subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        wrapKey,
        kVaultBytes
      );
      wrapper.ciphertext_base64 = bytesToBase64Url(new Uint8Array(ctBuf));
      return wrapper;
    } finally {
      kVaultBytes.fill(0);
    }
  }

  async function unwrapVaultKeyWithRecovery({ scalarBytes, accountId, wrapper }) {
    if (!wrapper || typeof wrapper !== "object" || Array.isArray(wrapper)) {
      throw new Error("Invalid recovery wrapper");
    }
    if (
      wrapper.format !== RECOVERY_WRAP_FORMAT ||
      wrapper.vault_format !== CURRENT_FORMAT_ID ||
      wrapper.kdf_algorithm !== HKDF_ALGORITHM ||
      wrapper.wrap_algorithm !== CIPHER_ALGORITHM ||
      !Number.isInteger(wrapper.generation) ||
      wrapper.generation < 1
    ) {
      throw new Error("Unsupported recovery wrapper parameters");
    }
    const canonAccountId = assertCanonicalUuid(accountId, "account_id");
    assertCanonicalUuid(wrapper.key_id, "key_id");
    assertCanonicalUuid(wrapper.vault_key_id, "vault_key_id");
    const salt = base64UrlToBytes(wrapper.salt_base64, 32);
    const iv = base64UrlToBytes(wrapper.iv_base64, GCM_IV_BYTES);
    const ciphertext = base64UrlToBytes(wrapper.ciphertext_base64, 48);
    const info = buildRecoveryWrapInfo(canonAccountId, wrapper.vault_key_id, wrapper.generation);
    const wrapKey = await deriveRecoveryWrapAesKey(scalarBytes, salt, info, "decrypt");
    const aad = buildRecoveryWrapAad(canonAccountId, wrapper);
    const ptBuf = await getWebCrypto().subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      wrapKey,
      ciphertext
    );
    const kVaultBytes = new Uint8Array(ptBuf);
    try {
      if (kVaultBytes.length !== 32) {
        throw new Error("Unwrapped vault key has invalid length");
      }
      const rawVaultKeyB64 = bytesToBase64(kVaultBytes);
      const vaultKey = await getWebCrypto().subtle.importKey(
        "raw",
        kVaultBytes,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
      return { rawVaultKeyB64, vaultKey };
    } finally {
      kVaultBytes.fill(0);
    }
  }

  function isPlainObject(val) {
    return Boolean(val) && typeof val === "object" && !Array.isArray(val);
  }

  function escapeJsonStringPythonStyle(str) {
    return JSON.stringify(str).replace(/[\u007f-\uffff]/g, (ch) =>
      "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0")
    );
  }

  /**
   * Canonical compact JSON serializer matching Python `json.dumps(..., sort_keys=True, separators=(",", ":"))`.
   */
  function canonicalJsonStringify(obj) {
    if (obj === null) return "null";
    const typ = typeof obj;
    if (typ === "boolean") return obj ? "true" : "false";
    if (typ === "number") return Number.isFinite(obj) ? String(obj) : "null";
    if (typ === "string") return escapeJsonStringPythonStyle(obj);
    if (Array.isArray(obj)) {
      const items = obj.map((elem) => {
        if (elem === undefined || typeof elem === "function" || typeof elem === "symbol") {
          return "null";
        }
        return canonicalJsonStringify(elem);
      });
      return `[${items.join(",")}]`;
    }
    if (typ === "object") {
      const keys = Object.keys(obj).sort();
      const parts = [];
      for (const k of keys) {
        const v = obj[k];
        if (v === undefined || typeof v === "function" || typeof v === "symbol") continue;
        parts.push(`${escapeJsonStringPythonStyle(k)}:${canonicalJsonStringify(v)}`);
      }
      return `{${parts.join(",")}}`;
    }
    return "null";
  }

  function assertNoForbiddenPlaintextKeys(obj, label = "envelope") {
    if (!isPlainObject(obj)) {
      throw new Error(`Invalid ${label}: expected JSON object`);
    }
    for (const key of FORBIDDEN_PLAINTEXT_KEYS) {
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        throw new Error(`Invalid ${label}: plaintext key '${key}' is forbidden`);
      }
    }
  }

  /**
   * Validate an `au1password-legacy-export-v1` v1 export bundle and verify its
   * canonical envelope SHA-256 checksum in constant time.
   */
  async function verifyLegacyExportBundle(bundle) {
    if (!isPlainObject(bundle)) {
      throw new Error("Invalid legacy export bundle: expected JSON object");
    }
    assertNoForbiddenPlaintextKeys(bundle, "legacy export bundle");
    if (Object.prototype.hasOwnProperty.call(bundle, "totp_secret")) {
      throw new Error("Invalid legacy export bundle: totp_secret is forbidden");
    }
    if (bundle.format !== LEGACY_EXPORT_FORMAT) {
      throw new Error(`Unsupported legacy export format: ${bundle.format}`);
    }
    if (bundle.version !== 1) {
      throw new Error(`Unsupported legacy export version: ${bundle.version}`);
    }
    if (bundle.source !== undefined) {
      if (!isPlainObject(bundle.source)) {
        throw new Error("Invalid legacy export bundle: source must be an object");
      }
      if (Object.prototype.hasOwnProperty.call(bundle.source, "totp_secret")) {
        throw new Error("Invalid legacy export bundle: source.totp_secret is forbidden");
      }
    }
    assertNoForbiddenPlaintextKeys(bundle.envelope, "bundle.envelope");
    parseEnvelopeBoundary(bundle.envelope);

    if (!isPlainObject(bundle.integrity) || typeof bundle.integrity.envelope_sha256 !== "string") {
      throw new Error("Invalid legacy export bundle: missing integrity.envelope_sha256");
    }
    const expectedHex = bundle.integrity.envelope_sha256.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(expectedHex)) {
      throw new Error("Invalid legacy export bundle: malformed integrity.envelope_sha256");
    }

    const canonicalBytes = new TextEncoder().encode(canonicalJsonStringify(bundle.envelope));
    const digestBuf = await getWebCrypto().subtle.digest("SHA-256", canonicalBytes);
    const computedBytes = new Uint8Array(digestBuf);
    const expectedBytes = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      expectedBytes[i] = parseInt(expectedHex.slice(i * 2, i * 2 + 2), 16);
    }
    let diff = 0;
    for (let i = 0; i < 32; i += 1) {
      diff |= computedBytes[i] ^ expectedBytes[i];
    }
    if (diff !== 0) {
      throw new Error("Legacy export bundle integrity check failed (SHA-256 mismatch)");
    }
    return {
      format: bundle.format,
      version: bundle.version,
      source: bundle.source || {},
      envelope: bundle.envelope,
      envelopeSha256: expectedHex
    };
  }

  function stripPrototypePollution(value) {
    if (Array.isArray(value)) {
      return value.map(stripPrototypePollution);
    }
    if (isPlainObject(value)) {
      const out = {};
      for (const k of Object.keys(value)) {
        if (!PROTOTYPE_POLLUTION_KEYS.has(k)) {
          out[k] = stripPrototypePollution(value[k]);
        }
      }
      return out;
    }
    return value;
  }

  function normalizeVaultTimestamp(value, fallbackTs) {
    if (typeof value === "number" && Number.isFinite(value)) {
      return Math.trunc(value);
    }
    if (typeof value === "string" && value.trim()) {
      const raw = value.trim();
      if (/^-?\d+(?:\.\d+)?$/.test(raw)) {
        const num = Number(raw);
        if (Number.isFinite(num)) return Math.trunc(num);
      }
      const parsedMs = Date.parse(raw);
      if (Number.isFinite(parsedMs)) {
        return Math.floor(parsedMs / 1000);
      }
      const numFallback = Number(raw);
      if (Number.isFinite(numFallback)) {
        return Math.trunc(numFallback);
      }
    }
    return fallbackTs;
  }

  function normalizeRustVaultItem(cleanItem, fallbackTs) {
    const payload = cleanItem.payload;
    const kind = String(payload.kind || "").trim().toLowerCase();
    const data = isPlainObject(payload.data) ? payload.data : {};

    const out = {};
    for (const k of Object.keys(cleanItem)) {
      if (k !== "payload") out[k] = cleanItem[k];
    }
    out.id = String(out.id || randomUuid());
    out.title = typeof out.title === "string" ? out.title : "Untitled";
    out.created_at = normalizeVaultTimestamp(out.created_at, fallbackTs);
    out.updated_at = normalizeVaultTimestamp(out.updated_at, out.created_at);
    out.favorite = Boolean(out.favorite);
    out.archived = Boolean(out.archived);
    out.trashed = Boolean(out.trashed);
    const existingNotes = typeof out.notes === "string" ? out.notes : "";

    if (kind === "login") {
      out.type = "login";
      out.username = String(data.username || "");
      out.password = String(data.password || "");
      out.url = String(data.url || "");
      out.totp = String(data.totp_secret || out.totp || "");
      out.notes = existingNotes;
      const consumed = new Set(["username", "password", "url", "totp_secret"]);
      for (const k of Object.keys(data)) {
        if (!consumed.has(k) && !Object.prototype.hasOwnProperty.call(out, k)) {
          out[k] = data[k];
        }
      }
    } else if (kind === "note") {
      out.type = "note";
      const content = String(data.content || "");
      if (content && existingNotes && existingNotes !== content) {
        out.notes = `${content}\n\n${existingNotes}`;
      } else {
        out.notes = content || existingNotes;
      }
      for (const k of Object.keys(data)) {
        if (k !== "content" && !Object.prototype.hasOwnProperty.call(out, k)) {
          out[k] = data[k];
        }
      }
    } else if (kind === "image" || kind === "file") {
      out.type = "note";
      out.otter_kind = kind;
      out.notes = existingNotes;
      const filename = String(data.filename || out.title || "attachment");
      const mimeType = String(data.mime_type || "application/octet-stream");
      const dataB64 = String(data.data_base64 || "");
      let sizeBytes = data.size_bytes;
      if (sizeBytes == null && dataB64) {
        try {
          sizeBytes = base64ToBytes(dataB64.replace(/\s+/g, "")).length;
        } catch (_) {
          sizeBytes = 0;
        }
      }
      const attachment = {
        name: filename,
        size: Number(sizeBytes || 0),
        type: mimeType,
        data: dataB64 ? `data:${mimeType};base64,${dataB64}` : ""
      };
      if (data.checksum_sha256) attachment.checksum_sha256 = data.checksum_sha256;
      if (data.dimensions) attachment.dimensions = data.dimensions;
      const existingAttachments = Array.isArray(out.attachments) ? out.attachments : [];
      out.attachments = [...existingAttachments, attachment];
      const consumed = new Set(["filename", "mime_type", "size_bytes", "data_base64", "checksum_sha256", "dimensions"]);
      for (const k of Object.keys(data)) {
        if (!consumed.has(k) && !Object.prototype.hasOwnProperty.call(out, k)) {
          out[k] = data[k];
        }
      }
    } else {
      out.type = kind || "login";
      out.notes = existingNotes;
      for (const k of Object.keys(data)) {
        if (!Object.prototype.hasOwnProperty.call(out, k)) {
          out[k] = data[k];
        }
      }
    }
    return out;
  }

  /**
   * Losslessly normalize both Python/Web flat vault payloads and Rust otter-cli
   * `payload: {kind, data}` items while stripping prototype-pollution keys.
   */
  function normalizeMigratedVault(vaultObj) {
    if (!isPlainObject(vaultObj)) {
      throw new Error("Vault payload must be a JSON object");
    }
    const clean = stripPrototypePollution(vaultObj);
    const nowTs = Math.floor(Date.now() / 1000);
    const rawItems = clean.items === undefined ? [] : clean.items;
    if (!Array.isArray(rawItems)) {
      throw new Error("Vault payload 'items' must be a list");
    }
    const createdAt = normalizeVaultTimestamp(clean.created_at, nowTs);
    const updatedAt = normalizeVaultTimestamp(clean.updated_at, createdAt);

    const normalizedItems = rawItems.map((rawItem) => {
      if (!isPlainObject(rawItem)) {
        throw new Error("Each vault item must be a JSON object");
      }
      if (isPlainObject(rawItem.payload) && Object.prototype.hasOwnProperty.call(rawItem.payload, "kind")) {
        return normalizeRustVaultItem(rawItem, updatedAt);
      }
      const itemCopy = { ...rawItem };
      if (!itemCopy.id) itemCopy.id = randomUuid();
      if (!itemCopy.type) itemCopy.type = "login";
      if (typeof itemCopy.created_at === "string") {
        itemCopy.created_at = normalizeVaultTimestamp(itemCopy.created_at, createdAt);
      }
      if (typeof itemCopy.updated_at === "string") {
        itemCopy.updated_at = normalizeVaultTimestamp(itemCopy.updated_at, updatedAt);
      }
      return itemCopy;
    });

    let folders;
    if (Array.isArray(clean.folders)) {
      const seen = new Set();
      folders = [];
      for (const f of clean.folders) {
        if (typeof f === "string" && !seen.has(f)) {
          seen.add(f);
          folders.push(f);
        }
      }
    } else {
      folders = [...DEFAULT_VAULT_FOLDERS];
    }

    const result = {};
    const topReserved = new Set(["version", "items", "folders", "created_at", "updated_at"]);
    for (const k of Object.keys(clean)) {
      if (!topReserved.has(k)) {
        result[k] = clean[k];
      }
    }
    result.version = Number(clean.version) || 1;
    result.items = normalizedItems;
    result.folders = folders;
    result.created_at = createdAt;
    result.updated_at = updatedAt;
    return result;
  }

  const Au1Crypto = {
    CURRENT_FORMAT_ID,
    LEGACY_FORMAT_ID,
    LEGACY_EXPORT_FORMAT,
    RECOVERY_WRAP_FORMAT,
    RECOVERY_KEY_PREFIX,
    BACKUP_CODE_PREFIX,
    DEFAULT_KDF_ITERATIONS,
    MIN_KDF_ITERATIONS,
    MAX_KDF_ITERATIONS,
    bytesToBase64,
    base64ToBytes,
    bytesToBase64Url,
    base64UrlToBytes,
    randomBytes,
    randomUuid,
    deriveAuthProofBase64,
    deriveVaultKey,
    deriveVaultKeyWithRaw,
    importVaultKeyFromB64,
    parseEnvelopeBoundary,
    assertNoForbiddenPlaintextKeys,
    canonicalJsonStringify,
    verifyLegacyExportBundle,
    normalizeMigratedVault,
    decryptVaultEnvelope,
    encryptVaultEnvelope,
    createEmptyEncryptedVault,
    generateRecoveryKeyPair,
    parseRecoveryKeyString,
    generateBackupCodeSet,
    parseBackupCodeString,
    signChallengeBase64Url,
    wrapVaultKeyWithRecovery,
    unwrapVaultKeyWithRecovery
  };

  root.Au1Crypto = Au1Crypto;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = Au1Crypto;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
