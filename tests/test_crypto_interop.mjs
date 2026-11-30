#!/usr/bin/env node
/**
 * Cross-Runtime Cryptographic Interoperability QA Suite
 * Proves 1:1 compatibility across:
 *   - Extension WebCrypto module (extension/scripts/crypto.js)
 *   - Python server crypto (app/server.py: encrypt_vault, decrypt_vault, derive_key)
 *   - Rust CLI/crypto reference (crates/otter-crypto via otter-cli)
 *   - Node VM & CommonJS/ESM contexts
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { webcrypto } from "node:crypto";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const cryptoJsPath = path.join(repoRoot, "extension/scripts/crypto.js");
const serverPyPath = path.join(repoRoot, "app/server.py");

const Au1Crypto = require(cryptoJsPath);

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  \x1b[32m✔ PASS\x1b[0m: ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  \x1b[31m✖ FAIL\x1b[0m: ${name}`);
    console.log(`    \x1b[33mError\x1b[0m: ${err.stack || err.message}`);
  }
}

/**
 * Load Python's derive_key, encrypt_vault, decrypt_vault from app/server.py
 * without importing/starting HTTP server side effects if any.
 */
function runPythonCrypto(script, inputObj) {
  const pyHelper = `
import ast, base64, hashlib, json, os, sys, time
from pathlib import Path
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

src = Path(${JSON.stringify(serverPyPath)}).read_text(encoding="utf-8")
tree = ast.parse(src)
ns = {
    "os": os, "json": json, "base64": base64, "time": time, "hashlib": hashlib,
    "PBKDF2HMAC": PBKDF2HMAC, "hashes": hashes, "AESGCM": AESGCM, "Path": Path,
}
targets = {"derive_key", "encrypt_vault", "decrypt_vault"}
for node in tree.body:
    if isinstance(node, ast.FunctionDef) and node.name in targets:
        mod = ast.Module(body=[node], type_ignores=[])
        exec(compile(mod, ${JSON.stringify(serverPyPath)}, "exec"), ns)

ns["payload"] = json.loads(sys.stdin.read())
exec(${JSON.stringify(script)}, ns)
`;
  const out = execFileSync("python3", ["-c", pyHelper], {
    input: JSON.stringify(inputObj),
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024
  });
  return JSON.parse(out);
}

console.log("\n=== Au1Crypto Cross-Language Interop Suite ===");

await test("Module loading: works in Node CommonJS, Node VM (importScripts style), and has zero chrome/DOM refs", async () => {
  const source = fs.readFileSync(cryptoJsPath, "utf8");
  assert.equal(/\bchrome\s*\./.test(source), false, "crypto.js must not reference chrome.*");
  assert.equal(/\bdocument\s*\./.test(source), false, "crypto.js must not reference DOM document");
  assert.equal(/\bwindow\s*\./.test(source), false, "crypto.js must not reference window");

  const sandbox = {
    globalThis: null,
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    btoa,
    atob,
    Uint8Array,
    ArrayBuffer,
    Number,
    String,
    Array,
    Object,
    Math,
    JSON,
    Date,
    Error,
    TypeError
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(source, sandbox, { filename: "extension/scripts/crypto.js" });
  assert.ok(sandbox.Au1Crypto, "globalThis.Au1Crypto must be exposed in VM context");
  assert.equal(sandbox.Au1Crypto.CURRENT_FORMAT_ID, "au1password-vault-v1");
  assert.equal(sandbox.Au1Crypto.LEGACY_FORMAT_ID, "otter-vault-v1");
  assert.equal(sandbox.Au1Crypto.DEFAULT_KDF_ITERATIONS, 600000);
  assert.equal(sandbox.Au1Crypto.MIN_KDF_ITERATIONS, 100000);
  assert.equal(sandbox.Au1Crypto.MAX_KDF_ITERATIONS, 5000000);

  // Also verify ESM dynamic import and node:crypto fallback when globalThis.crypto is absent
  const esmMod = await import("../extension/scripts/crypto.js");
  assert.equal(esmMod.default.CURRENT_FORMAT_ID, "au1password-vault-v1");

  const fallbackMod = { exports: {} };
  const fallbackSandbox = {
    module: fallbackMod,
    exports: fallbackMod.exports,
    require,
    TextEncoder,
    TextDecoder,
    btoa,
    atob,
    Uint8Array,
    ArrayBuffer,
    Number,
    String,
    Array,
    Object,
    Math,
    JSON,
    Date,
    Error,
    TypeError,
    RangeError
  };
  vm.runInNewContext(source, fallbackSandbox, { filename: "extension/scripts/crypto.js" });
  const fallbackRand = fallbackMod.exports.randomBytes(16);
  assert.equal(fallbackRand.length, 16);
});

await test("Base64 helpers: chunked roundtrip for >10MB payload & strict validation", async () => {
  const big = Au1Crypto.randomBytes(10 * 1024 * 1024 + 7);
  const b64 = Au1Crypto.bytesToBase64(big);
  const roundtrip = Au1Crypto.base64ToBytes(b64);
  assert.equal(roundtrip.length, big.length);
  assert.equal(Buffer.compare(roundtrip, big), 0);

  assert.throws(() => Au1Crypto.base64ToBytes("not!valid@base64"), /Base64/i);
  assert.throws(() => Au1Crypto.base64ToBytes("QUJD\nRA=="), /Base64/i);
  assert.throws(() => Au1Crypto.base64ToBytes("ABC"), /Base64/i);
  assert.throws(() => Au1Crypto.base64ToBytes("===="), /Base64/i);
  assert.throws(() => Au1Crypto.base64ToBytes("A==="), /Base64/i);
  assert.throws(() => Au1Crypto.base64ToBytes("AB=C"), /Base64/i);
});

await test("deriveVaultKey & iteration fallback [600000, 250000] compatibility", async () => {
  const password = "FallbackPassword!2026";
  const salt = Au1Crypto.randomBytes(32);
  const key250k = await Au1Crypto.deriveVaultKey(password, salt, 250000, false);
  assert.equal(key250k.extractable, false);

  const env = await Au1Crypto.encryptVaultEnvelope(
    { version: 1, items: [{ id: "fb-1", title: "Fallback" }] },
    key250k,
    { algorithm: "PBKDF2-HMAC-SHA256", salt_base64: Au1Crypto.bytesToBase64(salt), iterations: 250000 }
  );
  // Simulate mismatched metadata iterations (neither 600k nor 250k) matching server.py fallback
  env.kdf.iterations = 150000;
  const dec = await Au1Crypto.decryptVaultEnvelope(env, password);
  assert.equal(dec.vault.items[0].title, "Fallback");
});

await test("KDF: deriveAuthProofBase64 matches Python derive_key and is domain-separated by salt", async () => {
  const password = "Master_รหัสผ่าน_2026!🔐";
  const authSalt = Au1Crypto.randomBytes(32);
  const vaultSalt = Au1Crypto.randomBytes(32);
  const authSaltB64 = Au1Crypto.bytesToBase64(authSalt);

  const jsAuthProof = await Au1Crypto.deriveAuthProofBase64(password, authSaltB64, 120000);
  const pyOut = runPythonCrypto(
    `
k = derive_key(payload["password"], base64.b64decode(payload["salt_b64"]), payload["iterations"])
print(json.dumps({"proof_b64": base64.b64encode(k).decode("ascii")}))
`,
    { password, salt_b64: authSaltB64, iterations: 120000 }
  );

  assert.equal(jsAuthProof, pyOut.proof_b64);

  const { rawB64: vaultKeyB64 } = await Au1Crypto.deriveVaultKeyWithRaw(password, vaultSalt, 120000);
  assert.notEqual(jsAuthProof, vaultKeyB64);
});

await test("Python (app/server.py) -> Au1Crypto: decrypts Thai UTF-8 & >120KB payload", async () => {
  const password = "MyMaster!รหัสผ่าน#2026";
  const largeBlob = "กขคงจฉชซ-payload-".repeat(8000); // >120 KB UTF-8
  const vault = {
    version: 1,
    items: [
      {
        id: "thai-1",
        title: "บัญชีกสิกรไทย",
        type: "login",
        username: "somchai@example.co.th",
        password: "Superรหัส!@#",
        url: "https://kasikornbank.com",
        notes: largeBlob
      }
    ],
    folders: ["Personal", "Work"],
    created_at: 1732272000,
    updated_at: 1732272050
  };

  const pyRes = runPythonCrypto(
    `
env, _, _ = encrypt_vault(payload["vault"], password=payload["password"], iterations=600000)
print(json.dumps({"envelope": env}))
`,
    { vault, password }
  );

  const { vault: decrypted, key, rawKeyB64 } = await Au1Crypto.decryptVaultEnvelope(pyRes.envelope, password);
  assert.equal(decrypted.items.length, 1);
  assert.equal(decrypted.items[0].title, "บัญชีกสิกรไทย");
  assert.equal(decrypted.items[0].password, "Superรหัส!@#");
  assert.equal(decrypted.items[0].notes.length, largeBlob.length);
  assert.equal(decrypted.items[0].notes, largeBlob);
  assert.equal(key.extractable, false);
  assert.equal(Au1Crypto.base64ToBytes(rawKeyB64).length, 32);

  // Also test decrypting with re-imported non-extractable key
  const importedKey = await Au1Crypto.importVaultKeyFromB64(rawKeyB64, false);
  assert.equal(importedKey.extractable, false);
  const { vault: decrypted2, rawKeyB64: raw2 } = await Au1Crypto.decryptVaultEnvelope(pyRes.envelope, importedKey);
  assert.equal(raw2, undefined);
  assert.equal(decrypted2.items[0].title, "บัญชีกสิกรไทย");
});

await test("Au1Crypto -> Python (app/server.py): re-encrypted envelope decrypts in Python", async () => {
  const password = "CrossRuntime_Password!99";
  const created = await Au1Crypto.createEmptyEncryptedVault(password, 600000);
  const mutatedVault = {
    ...created.vault,
    items: [
      {
        id: "js-1",
        title: "ธนาคารไทยพาณิชย์",
        type: "login",
        username: "user@scb.co.th",
        password: "รหัสลับ!88",
        notes: "A".repeat(125 * 1024),
        custom_unknown_field: { keep: true }
      }
    ],
    updated_at: created.vault.created_at + 42
  };

  const reencrypted = await Au1Crypto.encryptVaultEnvelope(
    mutatedVault,
    created.key,
    created.envelope.kdf
  );
  assert.equal(reencrypted.kdf.salt_base64, created.envelope.kdf.salt_base64);
  assert.notEqual(reencrypted.cipher.iv_base64, created.envelope.cipher.iv_base64);

  const pyDec = runPythonCrypto(
    `
vault, _, _ = decrypt_vault(payload["envelope"], password=payload["password"])
print(json.dumps({"vault": vault}))
`,
    { envelope: reencrypted, password }
  );

  assert.equal(pyDec.vault.items.length, 1);
  assert.equal(pyDec.vault.items[0].title, "ธนาคารไทยพาณิชย์");
  assert.equal(pyDec.vault.items[0].password, "รหัสลับ!88");
  assert.equal(pyDec.vault.items[0].notes.length, 125 * 1024);
  assert.deepEqual(pyDec.vault.items[0].custom_unknown_field, { keep: true });
});

await test("Au1Crypto <-> Rust (otter-crypto via otter-cli): bidirectional interop", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "au1-rust-interop-"));
  const rustVaultPath = path.join(tmpDir, "rust_vault.enc");
  const jsToRustPath = path.join(tmpDir, "js_to_rust_vault.enc");
  const password = "RustInteropMaster!2026";

  try {
    // 1. Rust -> Au1Crypto
    execFileSync(
      "cargo",
      ["run", "-q", "-p", "otter-cli", "--", "--vault", rustVaultPath, "init"],
      {
        cwd: repoRoot,
        env: { ...process.env, OTTER_MASTER_PASSWORD: password },
        stdio: "pipe"
      }
    );
    execFileSync(
      "cargo",
      [
        "run",
        "-q",
        "-p",
        "otter-cli",
        "--",
        "--vault",
        rustVaultPath,
        "add-login",
        "--title",
        "บัญชีกสิกร Rust",
        "--username",
        "rust@example.com",
        "--password",
        "RustPass!77"
      ],
      {
        cwd: repoRoot,
        env: { ...process.env, OTTER_MASTER_PASSWORD: password },
        stdio: "pipe"
      }
    );

    const rustEnvelope = JSON.parse(fs.readFileSync(rustVaultPath, "utf8"));
    const fromRust = await Au1Crypto.decryptVaultEnvelope(rustEnvelope, password);
    assert.equal(fromRust.vault.items.length, 1);
    assert.equal(fromRust.vault.items[0].title, "บัญชีกสิกร Rust");
    assert.equal(fromRust.vault.items[0].payload.data.password, "RustPass!77");

    // 2. Au1Crypto -> Rust
    const nowIso = new Date().toISOString();
    const rustSchemaVault = {
      version: 1,
      items: [
        {
          id: "550e8400-e29b-41d4-a716-446655440000",
          title: "WebCrypto Created Item ไทย",
          tags: ["interop"],
          notes: null,
          payload: {
            kind: "login",
            data: {
              username: "webcrypto@au1.dev",
              password: "WebCryptoSecret!88",
              url: "https://au1password.example"
            }
          },
          created_at: nowIso,
          updated_at: nowIso
        }
      ],
      created_at: nowIso,
      updated_at: nowIso
    };

    const salt = Au1Crypto.randomBytes(32);
    const { key } = await Au1Crypto.deriveVaultKeyWithRaw(password, salt, 600000);
    const jsEnvelope = await Au1Crypto.encryptVaultEnvelope(rustSchemaVault, key, {
      algorithm: "PBKDF2-HMAC-SHA256",
      salt_base64: Au1Crypto.bytesToBase64(salt),
      iterations: 600000
    });
    fs.writeFileSync(jsToRustPath, JSON.stringify(jsEnvelope, null, 2));

    const cliOutput = execFileSync(
      "cargo",
      ["run", "-q", "-p", "otter-cli", "--", "--vault", jsToRustPath, "get", "WebCrypto", "--reveal"],
      {
        cwd: repoRoot,
        env: { ...process.env, OTTER_MASTER_PASSWORD: password },
        encoding: "utf8"
      }
    );
    assert.ok(cliOutput.includes("WebCrypto Created Item ไทย"), "Rust CLI should decode title");
    assert.ok(cliOutput.includes("webcrypto@au1.dev"), "Rust CLI should decode username");
    assert.ok(cliOutput.includes("WebCryptoSecret!88"), "Rust CLI should decode password");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

await test("Legacy otter-vault-v1 (250,000 iterations) decrypts and upgrades to au1password-vault-v1", async () => {
  const password = "LegacyVaultPassword!250k";
  const vault = { version: 1, items: [{ id: "leg-1", title: "Old Vault Entry" }] };

  const pyLegacy = runPythonCrypto(
    `
env, _, _ = encrypt_vault(payload["vault"], password=payload["password"], iterations=250000)
# Simulate historical otter-vault-v1 envelope encrypted with otter-vault-v1 AAD
salt = base64.b64decode(env["kdf"]["salt_base64"])
key = derive_key(payload["password"], salt, 250000)
iv = os.urandom(12)
ct_tag = AESGCM(key).encrypt(iv, json.dumps(payload["vault"]).encode("utf-8"), b"otter-vault-v1")
env["format"] = "otter-vault-v1"
env["cipher"]["iv_base64"] = base64.b64encode(iv).decode("ascii")
env["cipher"]["tag_base64"] = base64.b64encode(ct_tag[-16:]).decode("ascii")
env["ciphertext_base64"] = base64.b64encode(ct_tag[:-16]).decode("ascii")
print(json.dumps({"envelope": env}))
`,
    { vault, password }
  );

  const dec = await Au1Crypto.decryptVaultEnvelope(pyLegacy.envelope, password);
  assert.equal(dec.vault.items[0].title, "Old Vault Entry");

  const upgraded = await Au1Crypto.encryptVaultEnvelope(dec.vault, dec.key, pyLegacy.envelope.kdf);
  assert.equal(upgraded.format, "au1password-vault-v1");
  assert.equal(upgraded.kdf.salt_base64, pyLegacy.envelope.kdf.salt_base64);
  assert.equal(upgraded.kdf.iterations, 250000);
  assert.notEqual(upgraded.cipher.iv_base64, pyLegacy.envelope.cipher.iv_base64);

  const pyVerify = runPythonCrypto(
    `
v, _, _ = decrypt_vault(payload["envelope"], password=payload["password"])
print(json.dumps({"vault": v}))
`,
    { envelope: upgraded, password }
  );
  assert.equal(pyVerify.vault.items[0].id, "leg-1");
});

await test("Tamper & policy rejections: wrong password, flipped ciphertext/tag/IV/format, out-of-range iterations", async () => {
  const password = "CorrectPassword!2026";
  const { envelope } = await Au1Crypto.createEmptyEncryptedVault(password, 150000);

  await assert.rejects(() => Au1Crypto.decryptVaultEnvelope(envelope, "WrongPassword!2026"));

  const flipFirstByte = (b64) => {
    const bytes = Au1Crypto.base64ToBytes(b64);
    bytes[0] ^= 0xff;
    return Au1Crypto.bytesToBase64(bytes);
  };

  // Tampered ciphertext
  const badCt = structuredClone(envelope);
  badCt.ciphertext_base64 = flipFirstByte(badCt.ciphertext_base64);
  await assert.rejects(() => Au1Crypto.decryptVaultEnvelope(badCt, password));

  // Tampered tag
  const badTag = structuredClone(envelope);
  badTag.cipher.tag_base64 = flipFirstByte(badTag.cipher.tag_base64);
  await assert.rejects(() => Au1Crypto.decryptVaultEnvelope(badTag, password));

  // Tampered IV
  const badIv = structuredClone(envelope);
  badIv.cipher.iv_base64 = flipFirstByte(badIv.cipher.iv_base64);
  await assert.rejects(() => Au1Crypto.decryptVaultEnvelope(badIv, password));

  // Unsupported format
  const badFmt = structuredClone(envelope);
  badFmt.format = "unknown-format-v9";
  await assert.rejects(() => Au1Crypto.decryptVaultEnvelope(badFmt, password));

  // Out-of-range iterations (< 100,000 and > 5,000,000)
  const lowIter = structuredClone(envelope);
  lowIter.kdf.iterations = 99999;
  await assert.rejects(() => Au1Crypto.decryptVaultEnvelope(lowIter, password), /iterations/i);

  const highIter = structuredClone(envelope);
  highIter.kdf.iterations = 5000001;
  await assert.rejects(() => Au1Crypto.decryptVaultEnvelope(highIter, password), /iterations/i);
});

await test("Recovery P-256 Key & Backup Codes: WebCrypto <-> Python app/recovery.py signature and wrapper interop", async () => {
  const accountId = Au1Crypto.randomUuid();
  const challengeId = Au1Crypto.randomUuid();
  const nonceB64u = Au1Crypto.bytesToBase64Url(Au1Crypto.randomBytes(32));

  // 1. Generate recovery keypair & verify string roundtrip + Python signature verification
  const kp = await Au1Crypto.generateRecoveryKeyPair();
  assert.ok(kp.recoveryKeyString.startsWith("au1rk1_"));
  assert.equal(Au1Crypto.base64UrlToBytes(kp.publicKeyB64u).length, 65);
  assert.equal(kp.scalarBytes.length, 32);

  const imported = await Au1Crypto.parseRecoveryKeyString(kp.recoveryKeyString);
  assert.equal(imported.publicKeyB64u, kp.publicKeyB64u);
  assert.equal(Buffer.compare(imported.scalarBytes, kp.scalarBytes), 0);

  // Corrupted checksum must reject (mutate a non-terminal body char so Base64URL padding bits stay valid)
  const mutateIdx = 10;
  const origChar = kp.recoveryKeyString[mutateIdx];
  const mutatedChar = origChar === "A" ? "B" : "A";
  const badKeyStr = kp.recoveryKeyString.slice(0, mutateIdx) + mutatedChar + kp.recoveryKeyString.slice(mutateIdx + 1);
  await assert.rejects(() => Au1Crypto.parseRecoveryKeyString(badKeyStr), /checksum/i);

  const msgInfo = execFileSync("python3", [
    "-c",
    `
import json, sys
sys.path.insert(0, ${JSON.stringify(repoRoot)})
from app.recovery import challenge_message, encode_base64url
p = json.loads(sys.stdin.read())
msg = challenge_message("recovery-proof", p["account_id"], 0, p["challenge_id"], p["nonce"])
msg_alt_gen = challenge_message("recovery-proof", p["account_id"], 9, p["challenge_id"], p["nonce"])
assert msg == msg_alt_gen, "recovery-proof challenge bytes must not vary with generation"
print(json.dumps({"message_b64u": encode_base64url(msg)}))
`
  ], {
    input: JSON.stringify({ account_id: accountId, challenge_id: challengeId, nonce: nonceB64u }),
    encoding: "utf8"
  });
  const { message_b64u: msgB64u } = JSON.parse(msgInfo);
  const sigB64u = await Au1Crypto.signChallengeBase64Url(imported.privateKey, msgB64u);
  assert.equal(Au1Crypto.base64UrlToBytes(sigB64u).length, 64);

  // 2. Wrap K_vault in JS -> validate & unwrap in Python
  const password = "RecoveryInteropPassword!2026";
  const created = await Au1Crypto.createEmptyEncryptedVault(password, 100000);
  const wrapper = await Au1Crypto.wrapVaultKeyWithRecovery({
    scalarBytes: imported.scalarBytes,
    accountId,
    generation: 1,
    rawVaultKeyB64: created.rawKeyB64
  });

  const pyCheck = JSON.parse(execFileSync("python3", [
    "-c",
    `
import base64, json, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
sys.path.insert(0, ${JSON.stringify(repoRoot)})
from app.recovery import challenge_message, decode_base64url, validate_p256_public_key, validate_recovery_wrapper, verify_p256_signature

p = json.loads(sys.stdin.read())
pub = validate_p256_public_key(p["public_key_b64u"])
msg = challenge_message("recovery-proof", p["account_id"], 0, p["challenge_id"], p["nonce"])
sig_ok = verify_p256_signature(pub, p["signature_b64u"], msg)
w = validate_recovery_wrapper(p["wrapper"], 1)
scalar = decode_base64url(p["scalar_b64u"], "scalar", 32)
info = b"\\x00".join([b"au1password/recovery-wrap/v1", p["account_id"].encode("ascii"), w["vault_key_id"].encode("ascii"), b"1"])
wrap_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=decode_base64url(w["salt_base64"], "salt", 32), info=info).derive(scalar)
aad = json.dumps({
    "format": w["format"], "version": 1, "account_id": p["account_id"], "key_id": w["key_id"],
    "generation": w["generation"], "vault_key_id": w["vault_key_id"], "vault_format": w["vault_format"],
    "kdf_algorithm": w["kdf_algorithm"], "wrap_algorithm": w["wrap_algorithm"],
    "salt_base64": w["salt_base64"], "iv_base64": w["iv_base64"],
}, separators=(",", ":"), sort_keys=False).encode("utf-8")
k_vault = AESGCM(wrap_key).decrypt(decode_base64url(w["iv_base64"], "iv", 12), decode_base64url(w["ciphertext_base64"], "ct", 48), aad)
print(json.dumps({"sig_ok": sig_ok, "k_vault_b64": base64.b64encode(k_vault).decode("ascii")}))
`
  ], {
    input: JSON.stringify({
      public_key_b64u: imported.publicKeyB64u,
      account_id: accountId,
      challenge_id: challengeId,
      nonce: nonceB64u,
      signature_b64u: sigB64u,
      wrapper,
      scalar_b64u: Au1Crypto.bytesToBase64Url(imported.scalarBytes)
    }),
    encoding: "utf8"
  }));
  assert.equal(pyCheck.sig_ok, true);
  assert.equal(pyCheck.k_vault_b64, created.rawKeyB64);

  // 3. Unwrap in JS and reject tampered wrapper fields
  const unwrapped = await Au1Crypto.unwrapVaultKeyWithRecovery({
    scalarBytes: imported.scalarBytes,
    accountId,
    wrapper
  });
  assert.equal(unwrapped.rawVaultKeyB64, created.rawKeyB64);
  const dec = await Au1Crypto.decryptVaultEnvelope(created.envelope, unwrapped.vaultKey);
  assert.equal(dec.vault.version, 1);

  await assert.rejects(() => Au1Crypto.unwrapVaultKeyWithRecovery({
    scalarBytes: imported.scalarBytes,
    accountId: Au1Crypto.randomUuid(),
    wrapper
  }));
  await assert.rejects(() => Au1Crypto.unwrapVaultKeyWithRecovery({
    scalarBytes: imported.scalarBytes,
    accountId,
    wrapper: { ...wrapper, generation: 2 }
  }));

  // 4. Backup codes set (10 codes) + Python backup-use verification
  const backupSet = await Au1Crypto.generateBackupCodeSet(10);
  assert.equal(backupSet.codes.length, 10);
  const uniqueIds = new Set(backupSet.codes.map(c => c.codeId));
  assert.equal(uniqueIds.size, 10);
  const parsedCode = await Au1Crypto.parseBackupCodeString(backupSet.codes[3].codeString);
  assert.equal(parsedCode.codeId, backupSet.codes[3].codeId);
  assert.equal(parsedCode.publicKeyB64u, backupSet.codes[3].publicKeyB64u);

  const backupMsgInfo = JSON.parse(execFileSync("python3", [
    "-c",
    `
import json, sys
sys.path.insert(0, ${JSON.stringify(repoRoot)})
from app.recovery import challenge_message, encode_base64url
p = json.loads(sys.stdin.read())
msg = challenge_message("backup-use", p["account_id"], 1, p["challenge_id"], p["nonce"], p["set_id"], p["code_id"])
print(json.dumps({"message_b64u": encode_base64url(msg)}))
`
  ], {
    input: JSON.stringify({
      account_id: accountId,
      challenge_id: challengeId,
      nonce: nonceB64u,
      set_id: backupSet.setId,
      code_id: parsedCode.codeId
    }),
    encoding: "utf8"
  }));
  const backupSig = await Au1Crypto.signChallengeBase64Url(parsedCode.privateKey, backupMsgInfo.message_b64u);
  const backupVerify = JSON.parse(execFileSync("python3", [
    "-c",
    `
import json, sys
sys.path.insert(0, ${JSON.stringify(repoRoot)})
from app.recovery import challenge_message, verify_p256_signature
p = json.loads(sys.stdin.read())
msg = challenge_message("backup-use", p["account_id"], 1, p["challenge_id"], p["nonce"], p["set_id"], p["code_id"])
print(json.dumps({"ok": verify_p256_signature(p["pub"], p["sig"], msg)}))
`
  ], {
    input: JSON.stringify({
      account_id: accountId,
      challenge_id: challengeId,
      nonce: nonceB64u,
      set_id: backupSet.setId,
      code_id: parsedCode.codeId,
      pub: parsedCode.publicKeyB64u,
      sig: backupSig
    }),
    encoding: "utf8"
  }));
  assert.equal(backupVerify.ok, true);
});

console.log(`\nCrypto Interop Summary: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  process.exit(1);
}
