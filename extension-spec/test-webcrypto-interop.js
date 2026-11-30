const assert = require("node:assert/strict");
const Au1Crypto = require("../extension/scripts/crypto.js");

async function testWebCryptoInterop() {
  const password = "test_master_pass_123_ไทย!";

  // 1. Create empty encrypted vault with au1password-vault-v1 (600,000 iterations)
  const created = await Au1Crypto.createEmptyEncryptedVault(password);
  assert.equal(created.envelope.format, "au1password-vault-v1");
  assert.equal(created.envelope.version, 1);
  assert.equal(created.envelope.kdf.algorithm, "PBKDF2-HMAC-SHA256");
  assert.equal(created.envelope.kdf.iterations, 600000);
  assert.equal(Au1Crypto.base64ToBytes(created.envelope.kdf.salt_base64).length, 32);
  assert.equal(created.envelope.cipher.algorithm, "AES-256-GCM");
  assert.equal(Au1Crypto.base64ToBytes(created.envelope.cipher.iv_base64).length, 12);
  assert.equal(Au1Crypto.base64ToBytes(created.envelope.cipher.tag_base64).length, 16);
  assert.ok(created.rawKeyB64 && Au1Crypto.base64ToBytes(created.rawKeyB64).length === 32);

  // 2. Mutate vault and re-encrypt preserving kdf.salt_base64 and rotating 12B IV
  const updatedVault = {
    ...created.vault,
    items: [
      { id: "1", title: "Google Account", username: "alice@example.com", password: "secret" },
      { id: "2", title: "บัญชีกสิกรไทย", username: "bob@kbank.co.th", password: "รหัสผ่าน!@#" }
    ],
    updated_at: created.vault.created_at + 10
  };
  const reencrypted = await Au1Crypto.encryptVaultEnvelope(
    updatedVault,
    created.key,
    created.envelope.kdf
  );
  assert.equal(reencrypted.format, "au1password-vault-v1");
  assert.equal(reencrypted.kdf.salt_base64, created.envelope.kdf.salt_base64);
  assert.equal(reencrypted.kdf.iterations, 600000);
  assert.notEqual(reencrypted.cipher.iv_base64, created.envelope.cipher.iv_base64);
  assert.equal(reencrypted.meta.item_count, 2);

  // 3. Decrypt using rawKeyB64 re-imported non-extractable key + using password
  const reimportedKey = await Au1Crypto.importVaultKeyFromB64(created.rawKeyB64, false);
  const decryptedByKey = await Au1Crypto.decryptVaultEnvelope(reencrypted, reimportedKey);
  assert.equal(decryptedByKey.vault.items.length, 2);
  assert.equal(decryptedByKey.vault.items[0].title, "Google Account");
  assert.equal(decryptedByKey.vault.items[1].title, "บัญชีกสิกรไทย");

  const decryptedByPw = await Au1Crypto.decryptVaultEnvelope(reencrypted, password);
  assert.equal(decryptedByPw.vault.items[1].password, "รหัสผ่าน!@#");

  // 4. Legacy otter-vault-v1 (250,000 iterations) decrypt + upgrade to au1password-vault-v1
  const legacySalt = Au1Crypto.randomBytes(32);
  const { key: legacyKey } = await Au1Crypto.deriveVaultKeyWithRaw(password, legacySalt, 250000);
  const legacyIv = Au1Crypto.randomBytes(12);
  const enc = new TextEncoder();
  const legacyPlain = enc.encode(JSON.stringify({ version: 1, items: [{ id: "legacy-1", title: "Legacy Login" }] }));
  const cryptoApi = globalThis.crypto?.subtle ? globalThis.crypto : require("node:crypto").webcrypto;
  const legacyCombined = new Uint8Array(
    await cryptoApi.subtle.encrypt(
      { name: "AES-GCM", iv: legacyIv, additionalData: enc.encode("otter-vault-v1"), tagLength: 128 },
      legacyKey,
      legacyPlain
    )
  );
  const legacyCt = legacyCombined.subarray(0, legacyCombined.length - 16);
  const legacyTag = legacyCombined.subarray(legacyCombined.length - 16);
  const legacyEnvelope = {
    version: 1,
    format: "otter-vault-v1",
    kdf: {
      algorithm: "PBKDF2-HMAC-SHA256",
      salt_base64: Au1Crypto.bytesToBase64(legacySalt),
      iterations: 250000
    },
    cipher: {
      algorithm: "AES-256-GCM",
      iv_base64: Au1Crypto.bytesToBase64(legacyIv),
      tag_base64: Au1Crypto.bytesToBase64(legacyTag)
    },
    ciphertext_base64: Au1Crypto.bytesToBase64(legacyCt),
    meta: { last_modified: 1732272000, item_count: 1 }
  };

  const legacyDecrypted = await Au1Crypto.decryptVaultEnvelope(legacyEnvelope, password);
  assert.equal(legacyDecrypted.vault.items[0].title, "Legacy Login");

  const upgradedEnvelope = await Au1Crypto.encryptVaultEnvelope(
    legacyDecrypted.vault,
    legacyDecrypted.key,
    legacyEnvelope.kdf
  );
  assert.equal(upgradedEnvelope.format, "au1password-vault-v1");
  assert.equal(upgradedEnvelope.kdf.salt_base64, legacyEnvelope.kdf.salt_base64);
  assert.equal(upgradedEnvelope.kdf.iterations, 250000);
  assert.notEqual(upgradedEnvelope.cipher.iv_base64, legacyEnvelope.cipher.iv_base64);

  const verifiedUpgraded = await Au1Crypto.decryptVaultEnvelope(upgradedEnvelope, password);
  assert.equal(verifiedUpgraded.vault.items[0].id, "legacy-1");

  console.log("WebCrypto interop & legacy upgrade assertions PASSED!");
}

testWebCryptoInterop().catch((err) => {
  console.error("WebCrypto interop failed:", err);
  process.exit(1);
});
