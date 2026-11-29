/**
 * Au1Password Pure WebCrypto Module (Zero-Knowledge Vault & Auth Cryptography)
 * Stateless, zero browser extension API or DOM dependencies.
 * Compatible with MV3 Service Workers (importScripts), Node CommonJS/ESM, and Node vm contexts.
 */
(function (root) {
  "use strict";

  const CURRENT_FORMAT_ID = "au1password-vault-v1";
  const LEGACY_FORMAT_ID = "otter-vault-v1";
  const DEFAULT_KDF_ITERATIONS = 600000;
  const LEGACY_KDF_ITERATIONS = 250000;
  const MIN_KDF_ITERATIONS = 100000;
  const MAX_KDF_ITERATIONS = 5000000;

  const KDF_ALGORITHM = "PBKDF2-HMAC-SHA256";
  const CIPHER_ALGORITHM = "AES-256-GCM";
  const GCM_IV_BYTES = 12;
  const GCM_TAG_BYTES = 16;
  const MIN_SALT_BYTES = 16;
  const BASE64_CHUNK_SIZE = 0x8000;
  const RANDOM_CHUNK_SIZE = 0x10000;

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
    const candidateIterations = [parsed.iterations];
    if (parsed.iterations !== DEFAULT_KDF_ITERATIONS && parsed.iterations !== LEGACY_KDF_ITERATIONS) {
      candidateIterations.push(DEFAULT_KDF_ITERATIONS, LEGACY_KDF_ITERATIONS);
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

  const Au1Crypto = {
    CURRENT_FORMAT_ID,
    LEGACY_FORMAT_ID,
    DEFAULT_KDF_ITERATIONS,
    MIN_KDF_ITERATIONS,
    MAX_KDF_ITERATIONS,
    bytesToBase64,
    base64ToBytes,
    randomBytes,
    deriveAuthProofBase64,
    deriveVaultKey,
    deriveVaultKeyWithRaw,
    importVaultKeyFromB64,
    decryptVaultEnvelope,
    encryptVaultEnvelope,
    createEmptyEncryptedVault
  };

  root.Au1Crypto = Au1Crypto;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = Au1Crypto;
  }
})(typeof globalThis !== "undefined" ? globalThis : self);
